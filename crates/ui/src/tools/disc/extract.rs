//! Copies files out of a disc image: to a folder, to one file, or into a zip archive, streamed a
//! chunk at a time so multi-gigabyte files never sit in memory.

use std::io;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use gdf::DirectoryEntry;
use parking_lot::Mutex;
use xenon_io::AsyncWriteAt;

use crate::io::FileHandle;
use crate::io::FileWriter;
use crate::io::FolderHandle;
use crate::io::OutputFile;
use crate::tasks::Progress;
use crate::tasks::yield_now;
use crate::tools::disc::image::DiscError;
use crate::tools::disc::image::DiscImage;
use crate::widgets::common::format_size;

/// Bytes read from the image per step.
const CHUNK: u64 = 4 * 1024 * 1024;

/// Most bytes collected in memory for a browser that cannot write to a folder.
pub const MEMORY_LIMIT: u64 = 1024 * 1024 * 1024;

/// Set by the UI to stop a running copy between chunks.
#[derive(Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
	pub fn cancel(&self) {
		self.0.store(true, Ordering::Relaxed);
	}

	pub fn is_cancelled(&self) -> bool {
		self.0.load(Ordering::Relaxed)
	}
}

#[derive(Debug, thiserror::Error)]
pub enum ExtractError {
	#[error(transparent)]
	Disc(#[from] DiscError),
	#[error("writing {path} failed: {source}")]
	Write { path: String, source: io::Error },
	#[error("the zip archive cannot be written: {0}")]
	Zip(#[from] zip::result::ZipError),
	#[error("{} is more than this browser can save without folder access ({}); use Chrome or Edge", format_size(*.size), format_size(MEMORY_LIMIT))]
	TooLargeForMemory { size: u64 },
	#[error("cancelled")]
	Cancelled,
	#[error("{} cannot be a file name on this computer", .path.escape_ascii())]
	InvalidName { path: Vec<u8> },
	#[error("{} and another entry of its folder would be written to the same file", .path.escape_ascii())]
	DuplicateName { path: Vec<u8> },
}

impl ExtractError {
	fn write(path: &str) -> impl FnOnce(io::Error) -> Self + '_ {
		move |source| Self::Write { path: path.to_owned(), source }
	}
}

/// A file or folder to copy, at a `/`-separated path relative to the output.
#[derive(Debug, Clone)]
pub struct Item {
	pub path: String,
	pub entry: DirectoryEntry,
}

impl Item {
	pub fn size(&self) -> u64 {
		if self.entry.is_directory() { 0 } else { u64::from(self.entry.extent.size) }
	}
}

/// What a copy wrote.
#[derive(Debug, Clone)]
pub struct Copied {
	pub files: usize,
	pub bytes: u64,
	pub location: String,
}

/// `roots` and everything below them, each folder before its contents. A root's path is its
/// name, so a copy recreates the selection under the output. Every name must be a usable host
/// file name, and names of one folder must differ without regard to case, as they do on the hosts
/// that compare names that way.
pub async fn collect(image: &DiscImage, roots: Vec<DirectoryEntry>) -> Result<Vec<Item>, ExtractError> {
	let mut items = Vec::new();
	let mut pending = named("", roots)?;
	pending.reverse();
	let mut seen = std::collections::HashSet::new();
	while let Some(item) = pending.pop() {
		if item.entry.is_directory() && item.entry.extent.size != 0 && seen.insert(item.entry.extent.sector) {
			let children = named(&item.path, image.read_dir(item.entry.extent).await?)?;
			pending.extend(children.into_iter().rev());
		}
		items.push(item);
	}

	Ok(items)
}

/// `entries` of the folder at `folder` as items, each at the path of its validated name.
fn named(folder: &str, entries: Vec<DirectoryEntry>) -> Result<Vec<Item>, ExtractError> {
	let full = |name: &[u8]| if folder.is_empty() { name.to_vec() } else { [folder.as_bytes(), b"/", name].concat() };
	let mut keys = std::collections::HashSet::new();
	let mut items = Vec::with_capacity(entries.len());
	for entry in entries {
		let Some(name) = host_name(&entry.name) else {
			return Err(ExtractError::InvalidName { path: full(&entry.name) });
		};
		if !keys.insert(name.to_lowercase()) {
			return Err(ExtractError::DuplicateName { path: full(&entry.name) });
		}
		let path = if folder.is_empty() { name.to_owned() } else { format!("{folder}/{name}") };
		items.push(Item { path, entry });
	}

	Ok(items)
}

/// `name` when it can name a file on the hosts the output goes to: UTF-8, not `.` or `..`, and
/// without separators, control characters or the characters Windows reserves.
fn host_name(name: &[u8]) -> Option<&str> {
	let name = std::str::from_utf8(name).ok()?;
	let reserved = name.is_empty() || name == "." || name == ".." || name.ends_with([' ', '.']);
	if reserved || name.chars().any(|character| character < ' ' || "/\\:*?\"<>|".contains(character)) {
		return None;
	}

	Some(name)
}

/// Total bytes of the files among `items`.
pub fn total_size(items: &[Item]) -> u64 {
	items.iter().map(Item::size).sum()
}

/// Streams the contents of `item` to `write`, a chunk at a time.
async fn stream<F, Fut>(
	image: &DiscImage,
	item: &Item,
	progress: &Progress,
	cancel: &Cancel,
	mut write: F,
) -> Result<(), ExtractError>
where
	F: FnMut(u64, Vec<u8>) -> Fut,
	Fut: Future<Output = Result<(), ExtractError>>,
{
	let size = item.size();
	let mut offset = 0;
	while offset < size {
		if cancel.is_cancelled() {
			return Err(ExtractError::Cancelled);
		}
		let len = CHUNK.min(size - offset);
		let bytes = image.read_file(item.entry.extent, offset..offset + len).await?;
		write(offset, bytes).await?;
		offset += len;
		progress.advance(len);
		yield_now().await;
	}

	Ok(())
}

/// Copies one file into `target`, a writable file, replacing its contents.
pub async fn to_file(
	image: &DiscImage,
	item: &Item,
	target: &FileHandle,
	progress: &Progress,
	cancel: &Cancel,
) -> Result<Copied, ExtractError> {
	let name = target.name();
	progress.set_total(item.size());
	let writer = target.writer().map_err(ExtractError::write(&name))?;
	let streamed = stream(image, item, progress, cancel, |offset, bytes| {
		let writer = &writer;
		let name = &name;
		async move { writer.write_at(offset, &bytes).await.map_err(ExtractError::write(name)) }
	})
	.await;
	if let Err(error) = streamed {
		// A browser applies the writes when the writer closes; the cut-short file keeps them.
		let _ = writer.flush().await;
		return Err(error);
	}
	writer.set_len(item.size()).await.map_err(ExtractError::write(&name))?;
	writer.flush().await.map_err(ExtractError::write(&name))?;

	Ok(Copied { files: 1, bytes: item.size(), location: target.location() })
}

/// Copies `items` under `folder`.
pub async fn to_folder(
	image: &DiscImage,
	folder: &FolderHandle,
	items: &[Item],
	progress: &Progress,
	cancel: &Cancel,
) -> Result<Copied, ExtractError> {
	progress.set_total(total_size(items));
	let mut files = 0;
	for item in items {
		progress.set_status(item.path.clone());
		if item.entry.is_directory() {
			folder.create_folder(&item.path).await.map_err(ExtractError::write(&item.path))?;
			continue;
		}
		let target = folder.create_file(&item.path).await.map_err(ExtractError::write(&item.path))?;
		let writer = target.writer().map_err(ExtractError::write(&item.path))?;
		let streamed = stream(image, item, progress, cancel, |offset, bytes| {
			let writer = &writer;
			let path = item.path.as_str();
			async move { writer.write_at(offset, &bytes).await.map_err(ExtractError::write(path)) }
		})
		.await;
		// A browser applies the writes when the writer closes, so a cut-short file keeps them too.
		let flushed = writer.flush().await.map_err(ExtractError::write(&item.path));
		streamed?;
		flushed?;
		files += 1;
	}

	Ok(Copied { files, bytes: total_size(items), location: folder.name() })
}

/// The files among `items` read into memory, for [`crate::io::save_files`] in a browser that
/// cannot write to a folder.
pub async fn to_memory(
	image: &DiscImage,
	items: &[Item],
	progress: &Progress,
	cancel: &Cancel,
) -> Result<Vec<OutputFile>, ExtractError> {
	let size = total_size(items);
	if size > MEMORY_LIMIT {
		return Err(ExtractError::TooLargeForMemory { size });
	}
	progress.set_total(size);

	let mut files = Vec::new();
	for item in items.iter().filter(|item| !item.entry.is_directory()) {
		let mut bytes = Vec::with_capacity(item.size() as usize);
		stream(image, item, progress, cancel, |_, chunk| {
			bytes.extend_from_slice(&chunk);
			async { Ok(()) }
		})
		.await?;
		files.push(OutputFile { path: item.path.clone(), bytes });
	}

	Ok(files)
}

/// The output of a streaming zip writer, drained to the target file after each step.
#[derive(Clone, Default)]
struct Spool(Arc<Mutex<Vec<u8>>>);

impl Spool {
	/// Writes what the archive produced since the last drain at `*written` of `writer`. The
	/// buffer goes back to the spool emptied, so the next chunk fills it without growing it.
	async fn drain(&self, writer: &FileWriter, written: &mut u64, name: &str) -> Result<(), ExtractError> {
		let mut bytes = std::mem::take(&mut *self.0.lock());
		if !bytes.is_empty() {
			writer.write_at(*written, &bytes).await.map_err(ExtractError::write(name))?;
			*written += bytes.len() as u64;
		}
		bytes.clear();
		*self.0.lock() = bytes;

		Ok(())
	}
}

impl Write for Spool {
	fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
		self.0.lock().extend_from_slice(bytes);
		Ok(bytes.len())
	}

	fn flush(&mut self) -> io::Result<()> {
		Ok(())
	}
}

/// Writes `items` as a zip archive to `target`, stored without compression: game data is
/// already compressed, and a stored archive extracts at disk speed.
pub async fn to_zip(
	image: &DiscImage,
	items: &[Item],
	target: &FileHandle,
	progress: &Progress,
	cancel: &Cancel,
) -> Result<Copied, ExtractError> {
	const LARGE_FILE: u64 = 0xFFFF_FFFF;

	let name = target.name();
	progress.set_total(total_size(items));
	let writer = target.writer().map_err(ExtractError::write(&name))?;
	let spool = Spool::default();
	let mut archive = zip::ZipWriter::new_stream(spool.clone()).set_auto_large_file();
	let mut written = 0u64;

	let mut files = 0;
	for item in items {
		progress.set_status(item.path.clone());
		let options = zip::write::SimpleFileOptions::default()
			.compression_method(zip::CompressionMethod::Stored)
			.large_file(item.size() >= LARGE_FILE);
		if item.entry.is_directory() {
			archive.add_directory(item.path.as_str(), options)?;
			continue;
		}
		archive.start_file(item.path.as_str(), options)?;
		let mut offset = 0;
		while offset < item.size() {
			if cancel.is_cancelled() {
				return Err(ExtractError::Cancelled);
			}
			let len = CHUNK.min(item.size() - offset);
			let bytes = image.read_file(item.entry.extent, offset..offset + len).await?;
			archive.write_all(&bytes).map_err(ExtractError::write(&name))?;
			spool.drain(&writer, &mut written, &name).await?;
			offset += len;
			progress.advance(len);
			yield_now().await;
		}
		files += 1;
	}
	archive.finish()?;
	spool.drain(&writer, &mut written, &name).await?;
	writer.set_len(written).await.map_err(ExtractError::write(&name))?;
	writer.flush().await.map_err(ExtractError::write(&name))?;

	Ok(Copied { files, bytes: total_size(items), location: target.location() })
}

#[cfg(test)]
mod tests {
	use std::io::Read;

	use futures::executor::block_on;
	use gdf::test_image::Item as TestItem;
	use gdf::test_image::TestImage;

	use super::*;
	use crate::io::MemoryFile;
	use crate::tools::disc::image::tests::xgd3_disc;

	/// The items of every root entry of a game partition whose root holds `names`.
	fn collect_root(names: &[&[u8]]) -> Result<Vec<Item>, ExtractError> {
		let mut partition = TestImage::new();
		let entries: Vec<(&[u8], TestItem)> = names.iter().map(|name| (*name, TestItem::File(0x10))).collect();
		partition.root(&entries);
		let file = FileHandle::Memory(MemoryFile::new("game.iso", partition.finish()));
		let image = block_on(DiscImage::open(file)).unwrap();
		let root = block_on(image.read_dir(image.volume.root_directory())).unwrap();

		block_on(collect(&image, root))
	}

	#[test]
	fn names_that_are_not_host_file_names_are_refused() {
		assert!(collect_root(&[b"default.xex", b"Readme.txt"]).is_ok());

		// Two names that read alike once their invalid UTF-8 is replaced.
		let error = collect_root(&[b"a\xFF", b"a\xFE"]).unwrap_err();
		assert!(matches!(&error, ExtractError::InvalidName { path } if path.len() == 2 && path[0] == b'a'), "{error}");
		assert!(error.to_string().contains("a\\xf"), "{error}");

		let error = collect_root(&[b"Readme.txt", b"README.TXT"]).unwrap_err();
		assert!(
			matches!(&error, ExtractError::DuplicateName { path } if path.eq_ignore_ascii_case(b"readme.txt")),
			"{error}"
		);
		assert!(matches!(collect_root(&[b"con:"]), Err(ExtractError::InvalidName { .. })));
	}

	#[test]
	fn selections_extract_with_their_contents_and_zip() {
		let disc = xgd3_disc();
		let image = block_on(DiscImage::open(FileHandle::Memory(MemoryFile::new("game.iso", disc)))).unwrap();
		let root = block_on(image.read_dir(image.volume.root_directory())).unwrap();
		let roots = root;
		let items = block_on(collect(&image, roots)).unwrap();
		let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
		// Table order, each folder followed by its contents.
		assert_eq!(paths, ["media", "media/intro.bik", "default.xex"]);
		assert_eq!(total_size(&items), 0x1800 + 0x2345);

		let directory = std::env::temp_dir().join(format!("disc-extract-{}", std::process::id()));
		let folder = FolderHandle::new(directory.clone());
		std::fs::create_dir_all(&directory).unwrap();
		let copied = block_on(to_folder(&image, &folder, &items, &Progress::new(), &Cancel::default())).unwrap();
		assert_eq!(copied.files, 2);
		let intro = std::fs::read(directory.join("media/intro.bik")).unwrap();
		let expected = block_on(image.read_file(items[1].entry.extent, 0..u64::MAX)).unwrap();
		assert_eq!(intro, expected);

		let zip_path = directory.join("game.zip");
		std::fs::File::create(&zip_path).unwrap();
		let target = FileHandle::Native(crate::io::NativeFile::new(zip_path.clone()));
		block_on(to_zip(&image, &items, &target, &Progress::new(), &Cancel::default())).unwrap();
		let mut archive = zip::ZipArchive::new(std::fs::File::open(&zip_path).unwrap()).unwrap();
		let mut contents = Vec::new();
		archive.by_name("media/intro.bik").unwrap().read_to_end(&mut contents).unwrap();
		assert_eq!(contents, expected);
		assert!(archive.by_name("media/").unwrap().is_dir());

		let cancel = Cancel::default();
		cancel.cancel();
		let cancelled = block_on(to_folder(&image, &folder, &items, &Progress::new(), &cancel));
		assert!(matches!(cancelled, Err(ExtractError::Cancelled)));
		std::fs::remove_dir_all(&directory).unwrap();
	}
}
