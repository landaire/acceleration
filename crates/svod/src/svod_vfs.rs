use std::fmt::Debug;
use std::io;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::sync::Arc;

use fskit::Metadata;
use fskit::ReadAt;
use fskit::VfsEntry;
use fskit::VfsTree;
use vfs::FileSystem;
use vfs::VfsMetadata;
use vfs::error::VfsErrorKind;

use crate::error::SvodError;
use crate::layout::DataFileIndex;
use crate::layout::SvodLayout;
use crate::package::SvodEntry;
use crate::package::SvodPackage;
use crate::read::HashCache;
use crate::read::read_data;

#[derive(Debug, Clone)]
pub struct SvodFileMeta {
	pub entry: SvodEntry,
}

impl Metadata for SvodFileMeta {
	fn len(&self) -> u64 {
		u64::from(self.entry.extent.size)
	}
}

/// An SVOD package as a read-only [`vfs::FileSystem`]. Opened files read their data runs
/// from the source on demand.
#[derive(Debug)]
pub struct SvodVfs<S> {
	source: Arc<S>,
	package: SvodPackage,
	tree: VfsTree<SvodFileMeta>,
}

impl<S> SvodVfs<S> {
	pub fn new(source: S, package: SvodPackage) -> Self {
		let tree = build_tree(&package);

		Self { source: Arc::new(source), package, tree }
	}

	pub fn package(&self) -> &SvodPackage {
		&self.package
	}

	pub fn source(&self) -> &S {
		&self.source
	}

	pub fn tree(&self) -> &VfsTree<SvodFileMeta> {
		&self.tree
	}
}

impl<S> FileSystem for SvodVfs<S>
where
	S: ReadAt<DataFileIndex> + Debug + Send + Sync + 'static,
{
	fn read_dir(&self, path: &str) -> vfs::VfsResult<Box<dyn Iterator<Item = String> + Send>> {
		self.tree.vfs_read_dir(path)
	}

	fn open_file(&self, path: &str) -> vfs::VfsResult<Box<dyn vfs::SeekAndRead + Send>> {
		let entry = self.tree.vfs_lookup(path)?;
		let VfsEntry::File(meta) = entry else {
			return Err(VfsErrorKind::Other("not a file".into()).into());
		};

		let reader = SvodFileReader::new(Arc::clone(&self.source), self.package.layout, &meta.entry)
			.map_err(|e| vfs::VfsError::from(VfsErrorKind::IoError(io::Error::other(e))))?;

		Ok(Box::new(reader))
	}

	fn metadata(&self, path: &str) -> vfs::VfsResult<VfsMetadata> {
		self.tree.vfs_metadata(path)
	}

	fn exists(&self, path: &str) -> vfs::VfsResult<bool> {
		self.tree.vfs_exists(path)
	}

	fskit::read_only_fs_stubs!();
}

/// Reads one file of an SVOD package without buffering it. A failed hash check surfaces as an
/// [`io::Error`] wrapping the [`SvodError`].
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

		let len = u64::from(entry.extent.size);

		// An empty file reads nothing, so its sector is not mapped.
		let start = match len {
			0 => 0,
			_ => layout.data_offset(entry.extent.sector.image_offset())?,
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

fn build_tree(package: &SvodPackage) -> VfsTree<SvodFileMeta> {
	let mut builder = VfsTree::builder();
	for entry in &package.entries {
		builder = if entry.is_directory() {
			builder.insert_dir(entry.path.clone(), None)
		} else {
			builder.insert(entry.path.clone(), SvodFileMeta { entry: entry.clone() })
		};
	}

	builder.build()
}

#[cfg(test)]
mod tests {
	use vfs::VfsPath;

	use super::*;
	use crate::package::tests::synthetic_package;

	#[test]
	fn files_read_through_the_vfs() {
		let (layout, source, big) = synthetic_package();
		let package = SvodPackage::open(&source, layout).unwrap();
		let root = VfsPath::new(SvodVfs::new(source, package));

		let mut paths: Vec<_> = root.walk_dir().unwrap().map(|path| path.unwrap().as_str().to_owned()).collect();
		paths.sort();
		assert_eq!(paths, ["/empty", "/small.txt", "/sub", "/sub/big.xex"]);

		let mut reader = root.join("sub/big.xex").unwrap().open_file().unwrap();
		let mut out = Vec::new();
		reader.read_to_end(&mut out).unwrap();
		assert_eq!(out, big);

		reader.seek(SeekFrom::End(-3)).unwrap();
		let mut tail = Vec::new();
		reader.read_to_end(&mut tail).unwrap();
		assert_eq!(tail, big[big.len() - 3..]);
	}
}
