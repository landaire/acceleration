use std::borrow::Cow;
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::ops::Range;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use xenon_io::FileSource;
use xenon_io::ReadAt;
use xenon_io::WriteAt;

use crate::io::FileFilter;
use crate::io::FileHandle;
use crate::io::FolderAccess;
use crate::io::LinkedFile;
use crate::io::OutputFile;
use crate::io::SaveOutcome;
use crate::io::output_components;
use crate::tasks::Task;

/// A file on the local file system, or a block device such as a USB drive.
#[derive(Debug, Clone)]
pub struct NativeFile {
	path: PathBuf,
}

impl NativeFile {
	pub fn new(path: PathBuf) -> Self {
		Self { path }
	}

	pub fn path(&self) -> &Path {
		&self.path
	}

	pub fn name(&self) -> String {
		self.path
			.file_name()
			.map_or_else(|| self.path.display().to_string(), |name| name.to_string_lossy().into_owned())
	}

	/// The length of the file, or of the device a block device path names.
	pub fn len(&self) -> io::Result<u64> {
		use std::io::Seek;

		let metadata = std::fs::metadata(&self.path)?;
		if metadata.is_file() {
			return Ok(metadata.len());
		}

		// Block devices report a zero length in their metadata.
		let mut file = File::open(&self.path)?;

		file.seek(io::SeekFrom::End(0))
	}

	pub fn read_all(&self) -> io::Result<Vec<u8>> {
		std::fs::read(&self.path)
	}

	pub fn read_range(&self, range: Range<u64>) -> io::Result<Vec<u8>> {
		let source = FileSource::new(File::open(&self.path)?);
		let len = self.len()?;
		let end = range.end.min(len);
		let start = range.start.min(end);

		source.read_range(start..end)
	}
}

/// Positional reads from a file or from memory.
pub enum FileReader {
	File(FileSource),
	Memory(Arc<[u8]>),
	Linked(LinkedFile),
}

impl FileReader {
	pub(super) fn open(file: &NativeFile) -> io::Result<Self> {
		Ok(Self::File(FileSource::new(File::open(file.path())?)))
	}

	pub(super) fn from_memory(bytes: Arc<[u8]>) -> Self {
		Self::Memory(bytes)
	}

	pub(super) fn from_linked(file: LinkedFile) -> Self {
		Self::Linked(file)
	}

	/// The bytes of `range`: borrowed from a file held in memory, read into a new buffer
	/// otherwise.
	pub fn read_range(&self, range: Range<u64>) -> io::Result<Cow<'_, [u8]>> {
		let bytes = match self {
			Self::File(source) => Cow::Owned(source.read_range(range)?),
			Self::Memory(bytes) => {
				let start = usize::try_from(range.start).map_err(io::Error::other)?;
				let end = usize::try_from(range.end).map_err(io::Error::other)?;
				let Some(slice) = bytes.get(start..end) else {
					return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "read past the end of the file"));
				};
				Cow::Borrowed(slice)
			}
			Self::Linked(file) => {
				// The remote device's connection runs on its own thread, so blocking here is safe on
				// any thread but that one.
				let Some(expected) = range.end.checked_sub(range.start) else {
					return Err(io::Error::new(io::ErrorKind::InvalidInput, "range ends before it starts"));
				};
				let bytes = futures::executor::block_on(file.read_range(range))?;
				if (bytes.len() as u64) < expected {
					return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "read past the end of the device"));
				}
				Cow::Owned(bytes)
			}
		};

		Ok(bytes)
	}
}

impl ReadAt for FileReader {
	fn read_at(&self, _context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		self.read_range(range)
	}
}

/// Positional writes to a file opened for reading and writing.
pub struct FileWriter {
	source: FileSource,
}

impl FileWriter {
	pub(super) fn open(file: &NativeFile) -> io::Result<Self> {
		let file = OpenOptions::new().read(true).write(true).open(file.path())?;

		Ok(Self { source: FileSource::new(file) })
	}
}

impl ReadAt for FileWriter {
	fn read_at(&self, context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		ReadAt::read_at(&self.source, context, range)
	}
}

impl WriteAt for FileWriter {
	fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
		WriteAt::write_at(&self.source, offset, data)
	}

	fn flush(&self) -> io::Result<()> {
		WriteAt::flush(&self.source)
	}

	fn set_len(&self, len: u64) -> io::Result<()> {
		WriteAt::set_len(&self.source, len)
	}
}

/// A folder on the local file system.
#[derive(Debug, Clone)]
pub struct FolderHandle {
	path: PathBuf,
}

/// One entry of a folder listing.
#[derive(Debug, Clone)]
pub struct FolderEntry {
	pub name: String,
	pub is_dir: bool,
}

impl FolderHandle {
	pub fn new(path: PathBuf) -> Self {
		Self { path }
	}

	pub fn name(&self) -> String {
		self.path
			.file_name()
			.map_or_else(|| self.path.display().to_string(), |name| name.to_string_lossy().into_owned())
	}

	pub fn path(&self) -> &Path {
		&self.path
	}

	pub async fn entries(&self) -> io::Result<Vec<FolderEntry>> {
		let mut entries = Vec::new();
		for entry in std::fs::read_dir(&self.path)? {
			let entry = entry?;
			entries.push(FolderEntry {
				name: entry.file_name().to_string_lossy().into_owned(),
				is_dir: entry.file_type()?.is_dir(),
			});
		}

		Ok(entries)
	}

	pub async fn file(&self, name: &str) -> io::Result<FileHandle> {
		let path = self.path.join(name);
		if !path.is_file() {
			return Err(io::Error::new(io::ErrorKind::NotFound, format!("{name} is not a file")));
		}

		Ok(FileHandle::Native(NativeFile::new(path)))
	}

	pub async fn folder(&self, name: &str) -> io::Result<FolderHandle> {
		let path = self.path.join(name);
		if !path.is_dir() {
			return Err(io::Error::new(io::ErrorKind::NotFound, format!("{name} is not a folder")));
		}

		Ok(FolderHandle::new(path))
	}

	/// Creates the file at `path`, `/`-separated under this folder, with the folders leading to
	/// it, replacing a file of that name. Write it through [`FileHandle::writer`], for output too
	/// large to hold in memory.
	pub async fn create_file(&self, path: &str) -> io::Result<FileHandle> {
		let (folders, name) = output_components(path)?;
		let mut target = self.path.clone();
		target.extend(folders);
		std::fs::create_dir_all(&target)?;
		let target = target.join(name);
		File::create(&target)?;

		Ok(FileHandle::Native(NativeFile::new(target)))
	}

	/// The folder at `path`, `/`-separated under this folder, created with the folders leading
	/// to it when missing.
	pub async fn create_folder(&self, path: &str) -> io::Result<FolderHandle> {
		let (folders, name) = output_components(path)?;
		let mut target = self.path.clone();
		target.extend(folders);
		target.push(name);
		std::fs::create_dir_all(&target)?;

		Ok(FolderHandle::new(target))
	}
}

fn dialog(filters: &[FileFilter]) -> rfd::AsyncFileDialog {
	let mut dialog = rfd::AsyncFileDialog::new();
	for filter in filters {
		dialog = dialog.add_filter(filter.name, filter.extensions);
	}

	dialog
}

pub fn pick_file(ctx: &egui::Context, filters: &'static [FileFilter]) -> Task<Option<FileHandle>> {
	Task::spawn(ctx, async move {
		let picked = dialog(filters).pick_file().await?;

		Some(FileHandle::Native(NativeFile::new(picked.path().to_path_buf())))
	})
}

pub fn pick_files(ctx: &egui::Context, filters: &'static [FileFilter]) -> Task<Vec<FileHandle>> {
	Task::spawn(ctx, async move {
		let picked = dialog(filters).pick_files().await.unwrap_or_default();

		picked.into_iter().map(|file| FileHandle::Native(NativeFile::new(file.path().to_path_buf()))).collect()
	})
}

pub fn pick_folder(ctx: &egui::Context, _access: FolderAccess) -> Task<io::Result<Option<FolderHandle>>> {
	Task::spawn(ctx, async move {
		let picked = rfd::AsyncFileDialog::new().pick_folder().await;

		Ok(picked.map(|folder| FolderHandle::new(folder.path().to_path_buf())))
	})
}

pub fn save_file(ctx: &egui::Context, name: String, bytes: Vec<u8>) -> Task<io::Result<SaveOutcome>> {
	Task::spawn(ctx, async move {
		let Some(target) = rfd::AsyncFileDialog::new().set_file_name(&name).save_file().await else {
			return Ok(SaveOutcome::Cancelled);
		};
		std::fs::write(target.path(), &bytes)?;

		Ok(SaveOutcome::Saved(target.path().display().to_string()))
	})
}

pub fn create_file(ctx: &egui::Context, name: String) -> Task<io::Result<Option<FileHandle>>> {
	Task::spawn(ctx, async move {
		let Some(target) = rfd::AsyncFileDialog::new().set_file_name(&name).save_file().await else {
			return Ok(None);
		};
		let path = target.path().to_path_buf();
		OpenOptions::new().write(true).create(true).truncate(false).open(&path)?;

		Ok(Some(FileHandle::Native(NativeFile::new(path))))
	})
}

pub fn save_files(ctx: &egui::Context, _archive_name: String, files: Vec<OutputFile>) -> Task<io::Result<SaveOutcome>> {
	Task::spawn(ctx, async move {
		let Some(folder) = rfd::AsyncFileDialog::new().pick_folder().await else {
			return Ok(SaveOutcome::Cancelled);
		};
		let root = folder.path().to_path_buf();
		for file in &files {
			let (folders, name) = output_components(&file.path)?;
			let mut target = root.clone();
			target.extend(folders);
			std::fs::create_dir_all(&target)?;
			std::fs::write(target.join(name), &file.bytes)?;
		}

		Ok(SaveOutcome::Saved(root.display().to_string()))
	})
}
