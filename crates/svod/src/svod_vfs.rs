use std::fmt::Debug;
use std::io;
use std::io::Cursor;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::sync::Arc;
use std::sync::PoisonError;
use std::sync::RwLock;
use std::sync::RwLockReadGuard;
use std::sync::RwLockWriteGuard;

use fskit::ReadAt;
use vfs::FileSystem;
use vfs::VfsError;
use vfs::VfsFileType;
use vfs::VfsMetadata;
use vfs::error::VfsErrorKind;
use xenon_io::Access;
use xenon_io::SharedBytes;
use xenon_io::WriteAt;
use xenon_io::access::ReadOnly;
use xenon_io::access::ReadWrite;

use crate::commit::SvodCommitted;
use crate::error::SvodError;
use crate::file_system::FileContents;
use crate::file_system::SvodFileSystem;
use crate::gdf::Extent;
use crate::io::SingleDataFile;
use crate::layout::DataFileIndex;
use crate::layout::SvodLayout;
use crate::package::SvodEntry;
use crate::read::HashCache;
use crate::read::read_data;

/// An [`SvodFileSystem`] as a [`vfs::FileSystem`], reading stored files from `source` on
/// demand.
///
/// The file system is shared: [`SvodVfs::file_system`] returns a handle that sees the changes
/// made through the VFS, such as for a commit. With [`ReadOnly`] access every change fails
/// with [`VfsErrorKind::NotSupported`]. With [`ReadWrite`] access, changes are staged in the
/// file system until a commit; a writer from [`FileSystem::create_file`] or
/// [`FileSystem::append_file`] holds the whole file in memory and stores it in the file system
/// when flushed or dropped. Only a flush reports a failure.
#[derive(Debug)]
pub struct SvodVfs<S, A: Access> {
	source: Arc<S>,
	file_system: Arc<RwLock<SvodFileSystem<A>>>,
}

impl<S, A> SvodVfs<S, A>
where
	A: Access,
{
	pub fn new(source: S, file_system: SvodFileSystem<A>) -> Self {
		Self { source: Arc::new(source), file_system: Arc::new(RwLock::new(file_system)) }
	}

	/// A VFS over a file system shared with other handles.
	pub fn from_shared(source: Arc<S>, file_system: Arc<RwLock<SvodFileSystem<A>>>) -> Self {
		Self { source, file_system }
	}

	pub fn source(&self) -> &S {
		&self.source
	}

	/// The shared file system the VFS reads and changes.
	pub fn file_system(&self) -> Arc<RwLock<SvodFileSystem<A>>> {
		Arc::clone(&self.file_system)
	}

	fn read_lock(&self) -> RwLockReadGuard<'_, SvodFileSystem<A>> {
		// Each change to the file system validates first and then updates it in one step.
		self.file_system.read().unwrap_or_else(PoisonError::into_inner)
	}
}

impl<S, A> SvodVfs<S, A>
where
	S: ReadAt<DataFileIndex> + Send + Sync + 'static,
	A: Access,
{
	fn read_dir_entries(&self, path: &str) -> vfs::VfsResult<Box<dyn Iterator<Item = String> + Send>> {
		let entries = self.read_lock().read_dir(path).map_err(to_vfs_error)?;
		let names: Vec<String> =
			entries.into_iter().map(|entry| entry.path.rsplit('/').next().unwrap_or(&entry.path).to_owned()).collect();

		Ok(Box::new(names.into_iter()))
	}

	fn open(&self, path: &str) -> vfs::VfsResult<Box<dyn vfs::SeekAndRead + Send>> {
		let file_system = self.read_lock();
		let reader: Box<dyn vfs::SeekAndRead + Send> = match file_system.contents(path).map_err(to_vfs_error)? {
			FileContents::Staged(contents) => Box::new(Cursor::new(contents)),
			FileContents::Stored(extent) => Box::new(
				SvodFileReader::from_extent(Arc::clone(&self.source), *file_system.layout(), extent)
					.map_err(to_vfs_error)?,
			),
		};

		Ok(reader)
	}

	fn entry_metadata(&self, path: &str) -> vfs::VfsResult<VfsMetadata> {
		let entry = self.read_lock().entry(path).map_err(to_vfs_error)?;
		let file_type = if entry.is_directory() { VfsFileType::Directory } else { VfsFileType::File };

		Ok(VfsMetadata { file_type, len: entry.len, created: None, modified: None, accessed: None })
	}

	fn entry_exists(&self, path: &str) -> bool {
		self.read_lock().entry(path).is_ok()
	}
}

impl<S> SvodVfs<S, ReadWrite> {
	fn write_lock(&self) -> RwLockWriteGuard<'_, SvodFileSystem<ReadWrite>> {
		// Each change to the file system validates first and then updates it in one step.
		self.file_system.write().unwrap_or_else(PoisonError::into_inner)
	}

	fn require(&self, path: &str, directory: bool) -> vfs::VfsResult<()> {
		let entry = self.read_lock().entry(path).map_err(to_vfs_error)?;
		if entry.is_directory() != directory {
			let message = if directory { "not a directory" } else { "not a file" };
			return Err(VfsErrorKind::Other(message.into()).into());
		}

		Ok(())
	}

	fn change(
		&self,
		change: impl FnOnce(&mut SvodFileSystem<ReadWrite>) -> Result<(), SvodError>,
	) -> vfs::VfsResult<()> {
		change(&mut self.write_lock()).map_err(to_vfs_error)
	}
}

impl<T> SvodVfs<SingleDataFile<T>, ReadWrite>
where
	T: xenon_io::ReadAt + WriteAt,
{
	/// Writes the staged changes to the data file the VFS reads; see
	/// [`SvodFileSystem::commit`]. Bytes held by open writers are not part of the commit.
	pub fn commit(&self) -> Result<SvodCommitted, SvodError> {
		self.write_lock().commit(self.source.as_ref())
	}
}

impl<S> FileSystem for SvodVfs<S, ReadOnly>
where
	S: ReadAt<DataFileIndex> + Debug + Send + Sync + 'static,
{
	fn read_dir(&self, path: &str) -> vfs::VfsResult<Box<dyn Iterator<Item = String> + Send>> {
		self.read_dir_entries(path)
	}

	fn open_file(&self, path: &str) -> vfs::VfsResult<Box<dyn vfs::SeekAndRead + Send>> {
		self.open(path)
	}

	fn metadata(&self, path: &str) -> vfs::VfsResult<VfsMetadata> {
		self.entry_metadata(path)
	}

	fn exists(&self, path: &str) -> vfs::VfsResult<bool> {
		Ok(self.entry_exists(path))
	}

	fskit::read_only_fs_stubs!();
}

impl<S> FileSystem for SvodVfs<S, ReadWrite>
where
	S: ReadAt<DataFileIndex> + Debug + Send + Sync + 'static,
{
	fn read_dir(&self, path: &str) -> vfs::VfsResult<Box<dyn Iterator<Item = String> + Send>> {
		self.read_dir_entries(path)
	}

	fn create_dir(&self, path: &str) -> vfs::VfsResult<()> {
		match self.change(|file_system| file_system.create_dir(path)) {
			Err(error) if matches!(error.kind(), VfsErrorKind::FileExists) => Err(VfsErrorKind::DirectoryExists.into()),
			result => result,
		}
	}

	fn open_file(&self, path: &str) -> vfs::VfsResult<Box<dyn vfs::SeekAndRead + Send>> {
		self.open(path)
	}

	fn create_file(&self, path: &str) -> vfs::VfsResult<Box<dyn vfs::SeekAndWrite + Send>> {
		self.change(|file_system| file_system.write_file(path, SharedBytes::from(Vec::new())))?;

		Ok(Box::new(SvodFileWriter::new(Arc::clone(&self.file_system), path, Vec::new())))
	}

	fn append_file(&self, path: &str) -> vfs::VfsResult<Box<dyn vfs::SeekAndWrite + Send>> {
		let mut contents = Vec::new();
		self.read_lock().read_file(self.source.as_ref(), path, &mut contents).map_err(to_vfs_error)?;

		Ok(Box::new(SvodFileWriter::new(Arc::clone(&self.file_system), path, contents)))
	}

	fn metadata(&self, path: &str) -> vfs::VfsResult<VfsMetadata> {
		self.entry_metadata(path)
	}

	fn exists(&self, path: &str) -> vfs::VfsResult<bool> {
		Ok(self.entry_exists(path))
	}

	fn remove_file(&self, path: &str) -> vfs::VfsResult<()> {
		self.require(path, false)?;
		self.change(|file_system| file_system.remove(path))
	}

	fn remove_dir(&self, path: &str) -> vfs::VfsResult<()> {
		self.require(path, true)?;
		self.change(|file_system| file_system.remove(path))
	}

	fn move_file(&self, from: &str, to: &str) -> vfs::VfsResult<()> {
		self.require(from, false)?;
		self.change(|file_system| file_system.rename(from, to))
	}

	fn move_dir(&self, from: &str, to: &str) -> vfs::VfsResult<()> {
		self.require(from, true)?;
		self.change(|file_system| file_system.rename(from, to))
	}
}

/// Reads one stored file of an SVOD package without buffering it. A failed hash check surfaces
/// as an [`io::Error`] wrapping the [`SvodError`].
#[derive(Debug)]
pub struct SvodFileReader<S> {
	source: Arc<S>,
	layout: SvodLayout,
	cache: HashCache,

	/// Data offset of the first byte of the file.
	start: u64,
	len: u64,
	position: u64,
}

impl<S> SvodFileReader<S> {
	pub fn new(source: Arc<S>, layout: SvodLayout, entry: &SvodEntry) -> Result<Self, SvodError> {
		if entry.is_directory() {
			return Err(SvodError::NotAFile { path: entry.path.clone() });
		}

		Self::from_extent(source, layout, entry.extent)
	}

	/// A reader of the file stored at `extent`.
	pub fn from_extent(source: Arc<S>, layout: SvodLayout, extent: Extent) -> Result<Self, SvodError> {
		let len = u64::from(extent.size);

		// An empty file reads nothing, so its sector is not mapped.
		let start = match len {
			0 => 0,
			_ => layout.data_offset(extent.sector.image_offset())?,
		};

		Ok(Self { source, layout, cache: HashCache::default(), start, len, position: 0 })
	}
}

impl<S> Read for SvodFileReader<S>
where
	S: ReadAt<DataFileIndex>,
{
	fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
		let remaining = self.len.saturating_sub(self.position);
		if remaining == 0 || buf.is_empty() {
			return Ok(0);
		}

		let wanted = remaining.min(buf.len() as u64);
		let mut copied = 0;
		read_data(self.source.as_ref(), &self.layout, &mut self.cache, self.start + self.position, wanted, |bytes| {
			buf[copied..copied + bytes.len()].copy_from_slice(bytes);
			copied += bytes.len();
			Ok(())
		})
		.map_err(io::Error::other)?;
		self.position += copied as u64;

		Ok(copied)
	}
}

impl<S> Seek for SvodFileReader<S> {
	fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
		let target = match position {
			SeekFrom::Start(offset) => Some(offset),
			SeekFrom::End(delta) => self.len.checked_add_signed(delta),
			SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
		};

		let Some(target) = target else {
			return Err(io::Error::new(io::ErrorKind::InvalidInput, "seek before the start of the file"));
		};

		self.position = target;

		Ok(target)
	}
}

/// A file opened for writing through [`SvodVfs`]. It holds the whole file and stores it in
/// the file system when flushed or dropped, if it changed since the last store.
#[derive(Debug)]
struct SvodFileWriter {
	file_system: Arc<RwLock<SvodFileSystem<ReadWrite>>>,
	path: String,
	contents: Cursor<Vec<u8>>,
	changed: bool,
}

impl SvodFileWriter {
	/// A writer positioned at the end of `contents`.
	fn new(file_system: Arc<RwLock<SvodFileSystem<ReadWrite>>>, path: &str, contents: Vec<u8>) -> Self {
		let end = contents.len() as u64;
		let mut contents = Cursor::new(contents);
		contents.set_position(end);

		Self { file_system, path: path.to_owned(), contents, changed: false }
	}

	fn store(&mut self) -> Result<(), SvodError> {
		if !self.changed {
			return Ok(());
		}

		// A failed store is reported once; a drop must not retry it over a changed tree.
		self.changed = false;
		let contents = SharedBytes::from(self.contents.get_ref().clone());
		let mut file_system = self.file_system.write().unwrap_or_else(PoisonError::into_inner);

		file_system.write_file(&self.path, contents)
	}
}

impl Write for SvodFileWriter {
	fn write(&mut self, data: &[u8]) -> io::Result<usize> {
		self.changed = true;

		self.contents.write(data)
	}

	fn flush(&mut self) -> io::Result<()> {
		self.store().map_err(io::Error::other)
	}
}

impl Seek for SvodFileWriter {
	fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
		self.contents.seek(position)
	}
}

impl Drop for SvodFileWriter {
	fn drop(&mut self) {
		// The documented contract: a flush reports failures, a drop cannot.
		let _ = self.store();
	}
}

fn to_vfs_error(error: SvodError) -> VfsError {
	match error {
		SvodError::NotFound { .. } => VfsErrorKind::FileNotFound.into(),
		SvodError::AlreadyExists { .. } => VfsErrorKind::FileExists.into(),
		error => VfsErrorKind::IoError(io::Error::other(error)).into(),
	}
}

#[cfg(test)]
mod tests {
	use vfs::VfsPath;
	use xenon_io::MemorySource;
	use xenon_io::WriteMachine;

	use super::*;
	use crate::io::SliceDataFiles;
	use crate::layout::BLOCK_SIZE;
	use crate::package::SvodPackage;
	use crate::package::tests::synthetic_package;

	fn read(root: &VfsPath, path: &str) -> Vec<u8> {
		let mut out = Vec::new();
		root.join(path).unwrap().open_file().unwrap().read_to_end(&mut out).unwrap();

		out
	}

	fn walk(root: &VfsPath) -> Vec<String> {
		let mut paths: Vec<_> = root.walk_dir().unwrap().map(|path| path.unwrap().as_str().to_owned()).collect();
		paths.sort();

		paths
	}

	#[test]
	fn files_read_through_the_vfs() {
		let (layout, source, big) = synthetic_package();
		let file_system = SvodFileSystem::open(&source, layout).unwrap();
		let root = VfsPath::new(SvodVfs::new(source, file_system));

		assert_eq!(walk(&root), ["/empty", "/small.txt", "/sub", "/sub/big.xex"]);
		assert_eq!(read(&root, "SUB/Big.xex"), big);

		let mut reader = root.join("sub/big.xex").unwrap().open_file().unwrap();
		reader.seek(SeekFrom::End(-3)).unwrap();
		let mut tail = Vec::new();
		reader.read_to_end(&mut tail).unwrap();
		assert_eq!(tail, big[big.len() - 3..]);
	}

	#[test]
	fn unchanged_append_stages_nothing() {
		let (layout, source, _) = synthetic_package();
		let file_system = SvodFileSystem::open(&source, layout).unwrap().into_writable();
		let stored = file_system.entry("small.txt").unwrap().extent;
		let vfs = SvodVfs::new(source, file_system);
		let shared = vfs.file_system();

		let mut append = vfs.append_file("/small.txt").unwrap();
		append.flush().unwrap();
		drop(append);

		let mut commit = {
			let file_system = shared.read().unwrap();
			assert_eq!(file_system.entry("small.txt").unwrap().extent, stored);
			assert!(matches!(file_system.contents("small.txt").unwrap(), FileContents::Stored(_)));
			file_system.committer()
		};
		let effect = commit.step().unwrap();
		assert!(matches!(effect, xenon_io::Effect::Done(_)), "nothing to write, got {effect:?}");
	}

	#[test]
	fn read_only_vfs_refuses_writes() {
		let (layout, source, _) = synthetic_package();
		let file_system = SvodFileSystem::open(&source, layout).unwrap();
		let vfs = SvodVfs::new(source, file_system);

		let not_supported =
			|result: vfs::VfsResult<()>| matches!(result.unwrap_err().kind(), VfsErrorKind::NotSupported);
		assert!(not_supported(vfs.create_dir("/new")));
		assert!(not_supported(vfs.create_file("/new.txt").map(drop)));
		assert!(not_supported(vfs.append_file("/small.txt").map(drop)));
		assert!(not_supported(vfs.remove_file("/small.txt")));
		assert!(not_supported(vfs.remove_dir("/empty")));
		assert!(not_supported(vfs.move_file("/small.txt", "/moved.txt")));
		assert!(not_supported(vfs.move_dir("/sub", "/moved")));
		assert!(vfs.exists("/small.txt").unwrap());
	}

	#[test]
	fn vfs_writes_then_commit() {
		let (layout, source, big) = synthetic_package();
		let file_system = SvodFileSystem::open(&source, layout).unwrap().into_writable();
		let mut file = source.into_files().remove(0);
		file.resize(file.len() + 0x10 * BLOCK_SIZE as usize, 0);
		let data_file = Arc::new(SingleDataFile(MemorySource::new(file)));
		let shared = Arc::new(RwLock::new(file_system));
		let vfs = SvodVfs::from_shared(Arc::clone(&data_file), Arc::clone(&shared));
		let root = VfsPath::new(SvodVfs::from_shared(Arc::clone(&data_file), shared));

		root.join("docs").unwrap().create_dir().unwrap();
		let duplicate = root.join("DOCS").unwrap().create_dir().unwrap_err();
		assert!(matches!(duplicate.kind(), VfsErrorKind::DirectoryExists), "{duplicate:?}");
		root.join("docs/a.txt").unwrap().create_file().unwrap().write_all(b"abc").unwrap();
		let mut append = root.join("small.txt").unwrap().append_file().unwrap();
		append.write_all(b" world").unwrap();
		append.flush().unwrap();
		drop(append);
		root.join("sub/big.xex").unwrap().move_file(&root.join("docs/big.xex").unwrap()).unwrap();
		root.join("empty").unwrap().remove_dir().unwrap();

		let expected = ["/docs", "/docs/a.txt", "/docs/big.xex", "/small.txt", "/sub"];
		assert_eq!(read(&root, "small.txt"), b"hello world");
		assert_eq!(read(&root, "docs/a.txt"), b"abc");
		assert_eq!(walk(&root), expected);

		let volume = vfs.commit().unwrap().volume;

		// The VFS reads the committed image.
		assert_eq!(read(&root, "docs/a.txt"), b"abc");
		assert_eq!(read(&root, "docs/big.xex"), big);
		assert_eq!(walk(&root), expected);

		let layout = SvodLayout::new(volume).unwrap();
		let mut bytes = data_file.0.to_vec();
		bytes.truncate(volume.data_file_combined_size as usize);
		let files = SliceDataFiles::new(&layout, vec![bytes]).unwrap();
		let package = SvodPackage::open(&files, layout).unwrap();
		let paths: Vec<&str> = package.entries.iter().map(|entry| entry.path.as_str()).collect();
		assert_eq!(paths, ["docs", "small.txt", "sub", "docs/a.txt", "docs/big.xex"]);

		let small = package.entries.iter().find(|entry| entry.path == "small.txt").unwrap();
		let mut out = Vec::new();
		package.extract_file(&files, &mut out, small).unwrap();
		assert_eq!(out, b"hello world");
	}
}
