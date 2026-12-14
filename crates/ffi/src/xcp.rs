//! Bridge over the `xenon_xcp` crate, in the `xcp` namespace: XCP files, the Xbox Live
//! Marketplace download format.

// Diplomat iterators are `next` methods, and `len` backs `__len__` without a Python `is_empty`.
#[allow(clippy::len_without_is_empty, clippy::should_implement_trait)]
#[diplomat::bridge]
#[diplomat::abi_rename = "xex2_xcp_{0}"]
pub mod ffi {
	use crate::common::ffi::Bytes;
	use crate::common::ffi::Error;
	use diplomat_runtime::DiplomatWrite;
	use std::fmt::Write;
	use std::sync::Arc;

	/// What an XCP is made of.
	#[diplomat::attr(auto, namespace = "xcp")]
	pub enum XcpKind {
		/// A Microsoft cabinet, encrypted with the package key or plain.
		Cabinet,
		/// A run of zlib streams.
		Compressed,
	}

	/// How the files of an XCP form the package it delivers.
	#[diplomat::attr(auto, namespace = "xcp")]
	pub enum XcpLayout {
		/// The files, concatenated in order, are an STFS package.
		Concatenated,
		/// Each file is a file of an SVOD package: its header file, then its data files.
		Separate,
	}

	/// An XCP. Reads of its files decode the archive again each time.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xcp")]
	pub struct XcpArchive {
		pub(crate) xcp: xcp::Xcp,
		pub(crate) entries: Arc<[xcp::Entry]>,
		pub(crate) storage: crate::xcontent::Storage,
		/// Bytes of the archive, which bound the bytes it decodes to.
		pub(crate) archive_len: u64,
	}

	impl XcpArchive {
		/// Opens the XCP `bytes`. An encrypted cabinet needs its package key, which comes with
		/// the content's license.
		#[diplomat::attr(auto, named_constructor = "from_bytes")]
		pub fn from_bytes(bytes: &[u8], package_key: Option<&[u8]>) -> Result<Box<XcpArchive>, Box<Error>> {
			Self::boxed(crate::xcontent::Storage::Memory(bytes.to_vec()), package_key)
		}

		/// Opens the XCP at `path`. An encrypted cabinet needs its package key, which comes with
		/// the content's license.
		#[diplomat::attr(auto, named_constructor = "open")]
		pub fn open(path: &str, package_key: Option<&[u8]>) -> Result<Box<XcpArchive>, Box<Error>> {
			Self::boxed(crate::xcontent::Storage::open(std::path::Path::new(path))?, package_key)
		}

		#[diplomat::attr(auto, getter)]
		pub fn kind(&self) -> XcpKind {
			match self.xcp.kind() {
				xcp::XcpKind::Cabinet { .. } => XcpKind::Cabinet,
				xcp::XcpKind::Compressed => XcpKind::Compressed,
			}
		}

		/// The cabinet is encrypted with a package key.
		#[diplomat::attr(auto, getter)]
		pub fn is_encrypted(&self) -> bool {
			matches!(self.xcp.kind(), xcp::XcpKind::Cabinet { encrypted: true })
		}

		#[diplomat::attr(auto, getter)]
		pub fn layout(&self) -> XcpLayout {
			match self.xcp.layout() {
				xcp::Layout::Concatenated => XcpLayout::Concatenated,
				xcp::Layout::Separate => XcpLayout::Separate,
			}
		}

		/// Bytes of every file together.
		#[diplomat::attr(auto, getter)]
		pub fn total_size(&self) -> u64 {
			self.xcp.total_len()
		}

		#[diplomat::attr(auto, getter)]
		pub fn entries(&self) -> Box<XcpEntries> {
			Box::new(XcpEntries(self.entries.clone()))
		}

		/// The bytes of the file at `index` of `entries`.
		pub fn read_entry(&self, index: usize) -> Result<Box<Bytes>, Box<Error>> {
			let Some(entry) = self.entries.get(index) else {
				return Err(Error::boxed(format!(
					"the XCP has {} files; there is no file {index}",
					self.entries.len()
				)));
			};

			let mut contents = self.allocate(entry.len())?;
			self.extract([xcp::EntryIndex(index)], |chunk| {
				contents.extend_from_slice(chunk.data);
				Ok(())
			})?;

			Ok(Bytes::boxed(contents))
		}

		/// The STFS package a cabinet XCP delivers: its files concatenated, with a `LIVE` magic
		/// when it starts with no XContent magic, as the reference unpacker writes it. Fails for
		/// an XCP whose files are separate.
		pub fn read_package(&self) -> Result<Box<Bytes>, Box<Error>> {
			let starts = self.package_starts()?;

			// Grown as chunks arrive, so only bytes the archive decodes to are touched.
			let mut package = self.allocate(self.xcp.total_len())?;
			self.extract_all(|chunk| {
				let start = (starts[chunk.entry.0] + chunk.offset) as usize;
				let end = start + chunk.data.len();
				if package.len() < end {
					package.resize(end, 0);
				}
				package[start..end].copy_from_slice(chunk.data);
				Ok(())
			})?;
			xcp::restore_magic(&mut package);

			Ok(Bytes::boxed(package))
		}

		/// Writes the package of `read_package` to the file at `path` without holding it in
		/// memory. The package is written beside `path` and replaces it once complete; `path`
		/// must not be the archive.
		pub fn write_package(&self, path: &str) -> Result<(), Box<Error>> {
			let path = std::path::Path::new(path);
			let starts = self.package_starts()?;
			self.refuse_source(path)?;

			let output = super::PendingFile::create(path)?;
			self.extract_all(|chunk| output.write_at(starts[chunk.entry.0] + chunk.offset, chunk.data))?;

			// The first four bytes can span chunks, so the magic is restored once they are
			// written.
			if self.xcp.total_len() >= 4 {
				let mut head = output.source.read_range(0..4).map_err(|error| super::io_failure(path, error))?;
				let stored = head.clone();
				xcp::restore_magic(&mut head);
				if head != stored {
					output.write_at(0, &head)?;
				}
			}

			output.finish()
		}

		/// Writes each file under `directory` at its stored path, creating the directories it
		/// names. Stored paths may not leave `directory`, and symbolic links under it are not
		/// followed. Each file is written beside its path and replaces it once every file is
		/// complete. The files of a compressed XCP are those of an installed SVOD package, which
		/// `XContentPackage.open` opens at the path of the header file.
		pub fn write_entries(&self, directory: &str) -> Result<(), Box<Error>> {
			let directory = std::path::Path::new(directory);
			let mut outputs = Vec::with_capacity(self.entries.len());
			for entry in self.entries.iter() {
				let path = super::entry_path(directory, entry.path())?;
				self.refuse_source(&path)?;
				outputs.push(super::PendingFile::create(&path)?);
			}

			self.extract_all(|chunk| outputs[chunk.entry.0].write_at(chunk.offset, chunk.data))?;

			outputs.into_iter().try_for_each(super::PendingFile::finish)
		}
	}

	/// The files of an XCP, in archive order.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xcp")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(location = "init_block", source = "opaque.def(\"__len__\", &xex2::xcp::XcpEntries::len);")
	)]
	pub struct XcpEntries(pub(crate) Arc<[xcp::Entry]>);

	impl XcpEntries {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<XcpEntry>> {
			(index < self.0.len()).then(|| Box::new(XcpEntry { entries: self.0.clone(), index }))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<XcpEntryIter> {
			Box::new(XcpEntryIter { entries: self.0.clone(), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "xcp")]
	pub struct XcpEntryIter {
		entries: Arc<[xcp::Entry]>,
		next: usize,
	}

	impl XcpEntryIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<XcpEntry>> {
			let index = self.next;
			(index < self.entries.len()).then(|| {
				self.next += 1;
				Box::new(XcpEntry { entries: self.entries.clone(), index })
			})
		}
	}

	/// A file of an XCP.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xcp")]
	pub struct XcpEntry {
		pub(crate) entries: Arc<[xcp::Entry]>,
		pub(crate) index: usize,
	}

	impl XcpEntry {
		/// The stored path, with `/` separators. A compressed XCP names its files for where a
		/// console keeps them: `TITLEID/CONTENTTYPE/CONTENTID`, and its data files in
		/// `CONTENTID.data`.
		#[diplomat::attr(auto, getter)]
		pub fn path(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(self.entries[self.index].path());
		}

		#[diplomat::attr(auto, getter)]
		pub fn size(&self) -> u64 {
			self.entries[self.index].len()
		}
	}
}

use std::ffi::OsString;
use std::fs;
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use xcp::Chunk;
use xcp::EntryIndex;
use xcp::ExtractStep;
use xcp::Layout;
use xcp::PackageKey;
use xenon_io::FileSource;
use xenon_io::ReadAt;
use xenon_io::ReadError;
use xenon_io::ReadErrorKind;
use xenon_io::WriteAt;

use crate::common::ffi::Error;
use crate::xcontent::Storage;
use crate::xcontent::failure;
use crate::xcontent::io_failure;

impl ffi::XcpArchive {
	fn boxed(storage: Storage, package_key: Option<&[u8]>) -> Result<Box<Self>, Box<Error>> {
		let key = package_key.map(|key| PackageKey::new(key.to_vec())).transpose().map_err(failure)?;
		let archive_len = storage.len()?;
		let xcp = xcp::Xcp::open(&storage, archive_len, key.as_ref()).map_err(failure)?;
		let entries = xcp.entries().into();

		Ok(Box::new(Self { xcp, entries, storage, archive_len }))
	}

	/// An empty buffer for `len` decoded bytes, or an error when the archive cannot decode to
	/// that many bytes or they cannot be held in memory. A cabinet data block takes at least
	/// its 8-byte header and decodes to at most 0x8000 bytes; deflate expands a byte to at most
	/// 1032.
	fn allocate(&self, len: u64) -> Result<Vec<u8>, Box<Error>> {
		const CABINET_EXPANSION: u64 = 0x8000 / 8;
		const DEFLATE_EXPANSION: u64 = 1032;

		let expansion = match self.xcp.kind() {
			xcp::XcpKind::Cabinet { .. } => CABINET_EXPANSION,
			xcp::XcpKind::Compressed => DEFLATE_EXPANSION,
		};
		let limit = self.archive_len.saturating_mul(expansion);
		if len > limit {
			return Err(Error::boxed(format!(
				"the XCP declares {len:#x} bytes, more than the {limit:#x} its {:#x} bytes can decode to",
				self.archive_len
			)));
		}

		let unavailable = || Error::boxed(format!("{len:#x} bytes cannot be held in memory"));
		let capacity = usize::try_from(len).map_err(|_| unavailable())?;
		let mut buffer = Vec::new();
		buffer.try_reserve_exact(capacity).map_err(|_| unavailable())?;

		Ok(buffer)
	}

	/// Fails when `destination` is the archive being read, through any link.
	fn refuse_source(&self, destination: &Path) -> Result<(), Box<Error>> {
		let Storage::File { path, source } = &self.storage else {
			return Ok(());
		};
		if same_file(source.file(), path, destination).map_err(|error| io_failure(destination, error))? {
			return Err(Error::boxed(format!("{} is the XCP being read", destination.display())));
		}

		Ok(())
	}

	/// Offset in the concatenated package of each file.
	fn package_starts(&self) -> Result<Vec<u64>, Box<Error>> {
		if self.xcp.layout() != Layout::Concatenated {
			return Err(Error::boxed("the XCP holds the separate files of an SVOD package, not one package"));
		}

		let starts = self
			.entries
			.iter()
			.scan(0, |start, entry| {
				let entry_start = *start;
				*start += entry.len();
				Some(entry_start)
			})
			.collect();

		Ok(starts)
	}

	fn extract_all(&self, sink: impl FnMut(Chunk<'_>) -> Result<(), Box<Error>>) -> Result<(), Box<Error>> {
		self.extract((0..self.entries.len()).map(EntryIndex), sink)
	}

	/// Passes each run of the bytes of `entries` to `sink`, in archive order.
	fn extract(
		&self,
		entries: impl IntoIterator<Item = EntryIndex>,
		mut sink: impl FnMut(Chunk<'_>) -> Result<(), Box<Error>>,
	) -> Result<(), Box<Error>> {
		let mut extraction = self.xcp.extract(entries);
		loop {
			let range = match extraction.step().map_err(failure)? {
				ExtractStep::Read(range) => range,
				ExtractStep::Data(chunk) => {
					sink(chunk)?;
					continue;
				}
				ExtractStep::Done => return Ok(()),
			};
			let bytes = self
				.storage
				.read_at(&(), range.clone())
				.map_err(|error| failure(ReadError { range, kind: ReadErrorKind::Io(error) }))?;
			extraction.feed(bytes.as_ref()).map_err(failure)?;
		}
	}
}

/// The path under `directory` of the stored path `stored`, creating the directories it names.
/// The path must stay inside `directory`, and its directories may not be symbolic links.
fn entry_path(directory: &Path, stored: &str) -> Result<PathBuf, Box<Error>> {
	let relative = Path::new(stored);
	let inside = relative.components().all(|component| matches!(component, Component::Normal(_)));
	if !inside || stored.is_empty() {
		return Err(Error::boxed(format!("the stored path {stored:?} leaves the output directory")));
	}

	let mut path = directory.to_owned();
	let mut components = relative.components().peekable();
	while let Some(component) = components.next() {
		path.push(component);
		// The file itself is created beside its path and renamed over it, which replaces a
		// link rather than following it.
		if components.peek().is_none() {
			break;
		}

		match fs::symlink_metadata(&path) {
			Ok(metadata) if metadata.file_type().is_symlink() => {
				return Err(Error::boxed(format!(
					"{} is a symbolic link, which extraction does not follow",
					path.display()
				)));
			}
			Ok(metadata) if metadata.is_dir() => {}
			Ok(_) => return Err(Error::boxed(format!("{} is not a directory", path.display()))),
			Err(error) if error.kind() == io::ErrorKind::NotFound => {
				fs::create_dir(&path).map_err(|error| io_failure(&path, error))?;
			}
			Err(error) => return Err(io_failure(&path, error)),
		}
	}

	Ok(path)
}

/// A file written beside `destination` and renamed over it once complete, so a failed write
/// leaves `destination` as it was. Dropped unfinished, it removes what it wrote.
struct PendingFile {
	destination: PathBuf,
	temporary: PathBuf,
	source: FileSource,
	finished: bool,
}

impl PendingFile {
	fn create(destination: &Path) -> Result<Self, Box<Error>> {
		let Some(name) = destination.file_name() else {
			return Err(Error::boxed(format!("{} names no file", destination.display())));
		};
		let mut temporary_name = OsString::from(".");
		temporary_name.push(name);
		temporary_name.push(format!(".{}.partial", std::process::id()));
		let temporary = destination.with_file_name(temporary_name);

		// A new file, never one a link names. It is read back to restore a package's magic.
		let file = OpenOptions::new()
			.read(true)
			.write(true)
			.create_new(true)
			.open(&temporary)
			.map_err(|error| io_failure(&temporary, error))?;

		Ok(Self { destination: destination.to_owned(), temporary, source: FileSource::new(file), finished: false })
	}

	fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), Box<Error>> {
		self.source.write_at(offset, data).map_err(|error| io_failure(&self.temporary, error))
	}

	fn finish(mut self) -> Result<(), Box<Error>> {
		fs::rename(&self.temporary, &self.destination).map_err(|error| io_failure(&self.destination, error))?;
		self.finished = true;

		Ok(())
	}
}

impl Drop for PendingFile {
	fn drop(&mut self) {
		if !self.finished {
			// The write already failed, and that error is the one reported.
			let _ = fs::remove_file(&self.temporary);
		}
	}
}

/// Whether `destination` is the file `source`, opened from `source_path`.
#[cfg(unix)]
fn same_file(source: &File, _source_path: &Path, destination: &Path) -> io::Result<bool> {
	use std::os::unix::fs::MetadataExt;

	let destination = match fs::metadata(destination) {
		Ok(metadata) => metadata,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
		Err(error) => return Err(error),
	};
	let source = source.metadata()?;

	Ok(source.dev() == destination.dev() && source.ino() == destination.ino())
}

/// Whether `destination` is the file `source`, opened from `source_path`. Without a file
/// identity in `std`, the paths are compared with their links resolved, which does not detect
/// a hard link.
#[cfg(not(unix))]
fn same_file(_source: &File, source_path: &Path, destination: &Path) -> io::Result<bool> {
	let destination = match fs::canonicalize(destination) {
		Ok(path) => path,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
		Err(error) => return Err(error),
	};

	Ok(fs::canonicalize(source_path)? == destination)
}
