//! Files and folders the user opens or saves, on the desktop and in the browser.
//!
//! A [`FileHandle`] reads lazily, so a disk image is never loaded whole. [`FileReader`] adapts a
//! handle to the positional read traits the storage crates drive their machines with.

#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(target_arch = "wasm32")]
mod web;

use std::io;
use std::ops::Range;
use std::path::Component;
use std::path::Path;
use std::sync::Arc;

#[cfg(not(target_arch = "wasm32"))]
pub use native::FileReader;
#[cfg(not(target_arch = "wasm32"))]
pub use native::FileWriter;
#[cfg(not(target_arch = "wasm32"))]
pub use native::FolderEntry;
#[cfg(not(target_arch = "wasm32"))]
pub use native::FolderHandle;
#[cfg(not(target_arch = "wasm32"))]
pub use native::NativeFile;
#[cfg(target_arch = "wasm32")]
pub use web::FileReader;
#[cfg(target_arch = "wasm32")]
pub use web::FileWriter;
#[cfg(target_arch = "wasm32")]
pub use web::FolderEntry;
#[cfg(target_arch = "wasm32")]
pub use web::FolderHandle;
#[cfg(target_arch = "wasm32")]
pub use web::WebFile;
#[cfg(target_arch = "wasm32")]
pub(crate) use web::drag_pointer;
#[cfg(target_arch = "wasm32")]
pub(crate) use web::guard_unload;
#[cfg(target_arch = "wasm32")]
pub(crate) use web::js_message;

use crate::tasks::Task;

/// A file chooser filter: a label and the extensions it admits, without dots.
#[derive(Debug, Clone, Copy)]
pub struct FileFilter {
	pub name: &'static str,
	pub extensions: &'static [&'static str],
}

/// A file opened by the user, dropped on the window, or produced in memory.
#[derive(Clone)]
pub enum FileHandle {
	#[cfg(not(target_arch = "wasm32"))]
	Native(NativeFile),
	#[cfg(target_arch = "wasm32")]
	Web(WebFile),
	Memory(MemoryFile),
	/// A file that lives elsewhere: on a console, inside a FATX volume or inside a package. It
	/// is read through its source and, when the source allows it, saved back to where it lives.
	Linked(LinkedFile),
}

/// File contents held in memory, such as a file extracted from a package.
#[derive(Clone)]
pub struct MemoryFile {
	name: String,
	bytes: Arc<[u8]>,
}

impl MemoryFile {
	pub fn new(name: impl Into<String>, bytes: impl Into<Arc<[u8]>>) -> Self {
		Self { name: name.into(), bytes: bytes.into() }
	}
}

/// Bytes read from a [`LinkedSource`].
#[cfg(not(target_arch = "wasm32"))]
pub type LinkedRead<'a> = std::pin::Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type LinkedRead<'a> = std::pin::Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + 'a>>;

/// Completion of a write back to a [`LinkedSource`].
#[cfg(not(target_arch = "wasm32"))]
pub type LinkedWrite<'a> = std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type LinkedWrite<'a> = std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + 'a>>;

/// `Send + Sync` on native targets, where readers move between threads; nothing on the web.
#[cfg(not(target_arch = "wasm32"))]
pub trait LinkedBounds: Send + Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T> LinkedBounds for T where T: Send + Sync {}
#[cfg(target_arch = "wasm32")]
pub trait LinkedBounds {}
#[cfg(target_arch = "wasm32")]
impl<T> LinkedBounds for T {}

/// Where a linked file lives and how to reach it: a console path over XBDM, a disk read over the
/// network, a file in an open FATX volume or package.
pub trait LinkedSource: LinkedBounds {
	fn name(&self) -> String;

	/// Where the file is, for display, such as `HDD:\Content\...` on a named console.
	fn location(&self) -> String;

	fn len(&self) -> u64;

	/// Reads `range`, which lies within the file.
	fn read_range(&self, range: Range<u64>) -> LinkedRead<'_>;

	/// Whether [`LinkedSource::write_back`] can replace the file where it lives.
	fn is_writable(&self) -> bool {
		false
	}

	/// Replaces the whole file where it lives with `bytes`.
	fn write_back(&self, bytes: Vec<u8>) -> LinkedWrite<'_> {
		let _ = bytes;
		Box::pin(async {
			Err(io::Error::new(io::ErrorKind::Unsupported, "this file cannot be saved back to where it lives"))
		})
	}
}

/// A [`LinkedSource`] as a file.
#[derive(Clone)]
pub struct LinkedFile {
	#[cfg(not(target_arch = "wasm32"))]
	source: Arc<dyn LinkedSource>,
	#[cfg(target_arch = "wasm32")]
	source: web::Local<Arc<dyn LinkedSource>>,
}

impl LinkedFile {
	pub fn new(source: Arc<dyn LinkedSource>) -> Self {
		#[cfg(not(target_arch = "wasm32"))]
		return Self { source };

		#[cfg(target_arch = "wasm32")]
		return Self { source: web::Local(source) };
	}

	fn source(&self) -> &dyn LinkedSource {
		#[cfg(not(target_arch = "wasm32"))]
		return self.source.as_ref();

		#[cfg(target_arch = "wasm32")]
		return self.source.0.as_ref();
	}

	pub fn location(&self) -> String {
		self.source().location()
	}

	pub fn len(&self) -> u64 {
		self.source().len()
	}

	/// Reads `range`, shortened to the end of the device.
	pub async fn read_range(&self, range: Range<u64>) -> io::Result<Vec<u8>> {
		let end = range.end.min(self.len());
		let start = range.start.min(end);
		if start == end {
			return Ok(Vec::new());
		}

		self.source().read_range(start..end).await
	}

	pub fn is_writable(&self) -> bool {
		self.source().is_writable()
	}

	pub async fn write_back(&self, bytes: Vec<u8>) -> io::Result<()> {
		self.source().write_back(bytes).await
	}
}

fn linked_positional_writes() -> io::Error {
	io::Error::new(io::ErrorKind::Unsupported, "a linked file can only be saved whole")
}

impl FileHandle {
	/// A file from a drag and drop. Desktop drops carry a path, web drops carry the bytes.
	pub fn from_dropped(file: &egui::DroppedFileHandle) -> Option<Self> {
		#[cfg(not(target_arch = "wasm32"))]
		return Some(Self::Native(NativeFile::new(file.path().to_path_buf())));

		#[cfg(target_arch = "wasm32")]
		return file.web_file().map(|file| Self::Web(WebFile::from_file(file.clone())));
	}

	pub fn name(&self) -> String {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::Native(file) => file.name(),
			#[cfg(target_arch = "wasm32")]
			Self::Web(file) => file.name(),
			Self::Memory(file) => file.name.clone(),
			Self::Linked(file) => file.source().name(),
		}
	}

	/// Where the file lives, for display: a path on the desktop, the name elsewhere.
	pub fn location(&self) -> String {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::Native(file) => file.path().display().to_string(),
			Self::Linked(file) => file.location(),
			_ => self.name(),
		}
	}

	pub fn len(&self) -> io::Result<u64> {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::Native(file) => file.len(),
			#[cfg(target_arch = "wasm32")]
			Self::Web(file) => Ok(file.len()),
			Self::Memory(file) => Ok(file.bytes.len() as u64),
			Self::Linked(file) => Ok(file.len()),
		}
	}

	pub async fn read_all(&self) -> io::Result<Vec<u8>> {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::Native(file) => file.read_all(),
			#[cfg(target_arch = "wasm32")]
			Self::Web(file) => file.read_range(0..file.len()).await,
			Self::Memory(file) => Ok(file.bytes.to_vec()),
			Self::Linked(file) => file.read_range(0..file.len()).await,
		}
	}

	/// Reads `range`, shortened to the end of the file.
	pub async fn read_range(&self, range: Range<u64>) -> io::Result<Vec<u8>> {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::Native(file) => file.read_range(range),
			#[cfg(target_arch = "wasm32")]
			Self::Web(file) => file.read_range(range).await,
			Self::Memory(file) => {
				let end = (range.end.min(file.bytes.len() as u64)) as usize;
				let start = (range.start as usize).min(end);
				Ok(file.bytes[start..end].to_vec())
			}
			Self::Linked(file) => file.read_range(range).await,
		}
	}

	/// A positional reader for the storage crates' machines.
	pub fn reader(&self) -> io::Result<FileReader> {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::Native(file) => FileReader::open(file),
			#[cfg(target_arch = "wasm32")]
			Self::Web(file) => Ok(FileReader::from_web(file)),
			Self::Memory(file) => Ok(FileReader::from_memory(Arc::clone(&file.bytes))),
			Self::Linked(file) => Ok(FileReader::from_linked(file.clone())),
		}
	}

	/// Whether the file can be saved where it lives. Memory files, browser files opened without
	/// the File System Access API, and linked files whose source is read-only cannot.
	pub fn is_writable(&self) -> bool {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::Native(_) => true,
			#[cfg(target_arch = "wasm32")]
			Self::Web(file) => file.is_writable(),
			Self::Memory(_) => false,
			Self::Linked(file) => file.is_writable(),
		}
	}

	/// A positional writer that changes the file in place.
	pub fn writer(&self) -> io::Result<FileWriter> {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::Native(file) => FileWriter::open(file),
			#[cfg(target_arch = "wasm32")]
			Self::Web(file) => FileWriter::open(file),
			Self::Memory(_) => Err(io::Error::new(io::ErrorKind::Unsupported, "the file is held in memory")),
			Self::Linked(_) => Err(linked_positional_writes()),
		}
	}

	/// Replaces the whole file with `bytes`.
	pub async fn overwrite(&self, bytes: &[u8]) -> io::Result<()> {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::Native(file) => std::fs::write(file.path(), bytes),
			#[cfg(target_arch = "wasm32")]
			Self::Web(file) => file.overwrite(bytes).await,
			Self::Memory(_) => Err(io::Error::new(io::ErrorKind::Unsupported, "the file is held in memory")),
			Self::Linked(file) => file.write_back(bytes.to_vec()).await,
		}
	}

	/// The file as it is now. A browser file is a snapshot that cannot be read once the file
	/// changes, so after writing one, reopen it from its handle; other files come back as they are.
	pub async fn reopen(&self) -> io::Result<Self> {
		match self {
			#[cfg(target_arch = "wasm32")]
			Self::Web(file) => Ok(Self::Web(file.reopen().await?)),
			_ => Ok(self.clone()),
		}
	}
}

/// How a save ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveOutcome {
	/// Saved to the place named.
	Saved(String),
	Cancelled,
}

/// One file of a multi-file save, at a `/`-separated path relative to the chosen folder.
pub struct OutputFile {
	pub path: String,
	pub bytes: Vec<u8>,
}

pub fn pick_file(ctx: &egui::Context, filters: &'static [FileFilter]) -> Task<Option<FileHandle>> {
	#[cfg(not(target_arch = "wasm32"))]
	return native::pick_file(ctx, filters);

	#[cfg(target_arch = "wasm32")]
	return web::pick_file(ctx, filters);
}

pub fn pick_files(ctx: &egui::Context, filters: &'static [FileFilter]) -> Task<Vec<FileHandle>> {
	#[cfg(not(target_arch = "wasm32"))]
	return native::pick_files(ctx, filters);

	#[cfg(target_arch = "wasm32")]
	return web::pick_files(ctx, filters);
}

/// Whether a picked folder will be written to. The browser asks for write permission up front.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderAccess {
	Read,
	ReadWrite,
}

pub fn pick_folder(ctx: &egui::Context, access: FolderAccess) -> Task<io::Result<Option<FolderHandle>>> {
	// Desktop folders are accessed under the file system's own permissions.
	#[cfg(not(target_arch = "wasm32"))]
	return native::pick_folder(ctx, access);

	#[cfg(target_arch = "wasm32")]
	return web::pick_folder(ctx, access);
}

/// Asks where to save `bytes`, suggesting `name`. The browser downloads the file.
pub fn save_file(ctx: &egui::Context, name: String, bytes: Vec<u8>) -> Task<io::Result<SaveOutcome>> {
	#[cfg(not(target_arch = "wasm32"))]
	return native::save_file(ctx, name, bytes);

	#[cfg(target_arch = "wasm32")]
	return web::save_file(ctx, name, bytes);
}

/// Asks for a folder and writes `files` under it. A browser without folder access downloads
/// them as `archive_name`.zip.
pub fn save_files(ctx: &egui::Context, archive_name: String, files: Vec<OutputFile>) -> Task<io::Result<SaveOutcome>> {
	#[cfg(not(target_arch = "wasm32"))]
	return native::save_files(ctx, archive_name, files);

	#[cfg(target_arch = "wasm32")]
	return web::save_files(ctx, archive_name, files);
}

/// Asks where to create a file, suggesting `name`, for output written in place through
/// [`FileHandle::writer`], such as a disk image too large to hold in memory. An existing file is
/// kept as it is, so the caller can resume into it. `None` when the user cancels. The browser
/// needs the File System Access API.
pub fn create_file(ctx: &egui::Context, name: String) -> Task<io::Result<Option<FileHandle>>> {
	#[cfg(not(target_arch = "wasm32"))]
	return native::create_file(ctx, name);

	#[cfg(target_arch = "wasm32")]
	return web::create_file(ctx, name);
}

/// Packs `files` into a zip archive, for browsers that cannot write to a folder.
#[cfg(target_arch = "wasm32")]
fn zip_files(files: &[OutputFile]) -> io::Result<Vec<u8>> {
	use std::io::Write;

	let mut archive = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
	let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
	for file in files {
		archive.start_file(file.path.as_str(), options).map_err(io::Error::other)?;
		archive.write_all(&file.bytes)?;
	}

	let cursor = archive.finish().map_err(io::Error::other)?;

	Ok(cursor.into_inner())
}

/// Splits a relative output path, `/` or `\` separated, into its folders and file name. Every
/// part must be a plain name: a rooted path, a drive or other prefix, `.`, `..` and any name with
/// a `:` (a drive or an alternate data stream on Windows) are refused on every platform, so the
/// file stays inside the chosen folder.
fn output_components(path: &str) -> io::Result<(Vec<&str>, &str)> {
	let invalid = || io::Error::new(io::ErrorKind::InvalidInput, format!("invalid output path {path}"));
	if path.starts_with(['/', '\\']) {
		return Err(invalid());
	}

	let mut parts: Vec<&str> = path.split(['/', '\\']).filter(|part| !part.is_empty()).collect();
	for part in &parts {
		let mut components = Path::new(part).components();
		let plain = matches!((components.next(), components.next()), (Some(Component::Normal(_)), None));
		if !plain || part.contains(':') {
			return Err(invalid());
		}
	}

	let Some(name) = parts.pop() else {
		return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty output path"));
	};

	Ok((parts, name))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn output_paths_stay_inside_the_folder() {
		assert_eq!(output_components("a/b\\c.bin").unwrap(), (vec!["a", "b"], "c.bin"));
		assert_eq!(output_components("dir//file").unwrap(), (vec!["dir"], "file"));
		for escaping in [
			"D:\\outside\\file",
			"C:file",
			"/etc/passwd",
			"\\\\server\\share\\file",
			"a/../../b",
			"./a",
			"a/.",
			"file:stream",
			"",
		] {
			assert!(output_components(escaping).is_err(), "{escaping:?} is refused");
		}
	}
}
