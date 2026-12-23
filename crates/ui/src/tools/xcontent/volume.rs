//! The package a tab holds: its header and file system, the bytes they were read from, and the
//! file operations both volume kinds support. Changes are staged in the package until a commit
//! rehashes and signs them into a copy of the bytes, which the tab then saves.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::ops::Range;
use std::sync::Arc;

use stfs::BlockNumber;
use stfs::EntryKind;
use stfs::SliceSource;
use stfs::StfsError;
use stfs::StfsFileSystem;
use stfs::StfsTimestamp;
use svod::DataFileIndex;
use svod::SvodError;
use svod::SvodFileSystem;
use xcontent::FileSystemKind;
use xcontent::Package;
use xcontent::Stfs;
use xcontent::Svod;
use xcontent::XContentError;
use xcontent::XContentHeader;
use xenon_io::ReadAt;
use xenon_io::SharedBytes;
use xenon_io::access::ReadWrite;

use crate::io::FileHandle;
use crate::tasks::Progress;
use crate::tools::xcontent::drive::Pacer;
use crate::tools::xcontent::drive::run;
use crate::tools::xcontent::jobs::AnalyzeJob;
use crate::tools::xcontent::jobs::CommitJob;
use crate::tools::xcontent::jobs::CommitOutput;
use crate::tools::xcontent::jobs::FileOp;
use crate::tools::xcontent::jobs::HeaderEdit;
use crate::tools::xcontent::jobs::ScanReport;
use crate::tools::xcontent::jobs::SignerSpec;
use crate::tools::xcontent::jobs::StfsBase;
use crate::tools::xcontent::jobs::StfsCommitJob;
use crate::tools::xcontent::jobs::StfsReport;
use crate::tools::xcontent::jobs::SvodCommitJob;
use crate::tools::xcontent::jobs::SvodFiles;
use crate::tools::xcontent::signing::FormatChoice;
use crate::widgets::explorer::ExplorerEntry;
use crate::widgets::explorer::join_path;

pub enum Volume {
	Stfs(StfsVolume),
	Svod(SvodVolume),
}

pub struct StfsVolume {
	/// The committed package; empty for a new package not yet committed.
	pub bytes: Arc<[u8]>,
	pub package: Package<Stfs, ReadWrite>,
	pub format: FormatChoice,
	/// Drop the free blocks of a read-only volume at the next commit.
	pub compact: bool,
}

pub struct SvodVolume {
	/// The header file.
	pub header: Arc<[u8]>,
	/// `Data0000`, which commits write.
	pub data: DataSource,
	/// `Data0001` on, for packages of more than one data file, which are read only.
	pub more: Vec<DataSource>,
	/// The file the user chose as the data file, which a commit to copies is saved back to.
	pub data_file: Option<FileHandle>,
	pub package: Package<Svod, ReadWrite>,
}

/// One data file of an SVOD package.
#[derive(Clone)]
pub enum DataSource {
	/// Read whole, as browsers give files, or produced by a commit to a copy.
	Bytes { name: String, bytes: Arc<[u8]> },
	/// Read as needed.
	#[cfg(not(target_arch = "wasm32"))]
	File(FileHandle),
}

impl DataSource {
	pub fn name(&self) -> String {
		match self {
			Self::Bytes { name, .. } => name.clone(),
			#[cfg(not(target_arch = "wasm32"))]
			Self::File(file) => file.location(),
		}
	}

	pub fn len(&self) -> io::Result<u64> {
		match self {
			Self::Bytes { bytes, .. } => Ok(bytes.len() as u64),
			#[cfg(not(target_arch = "wasm32"))]
			Self::File(file) => file.len(),
		}
	}

	pub fn reader(&self) -> io::Result<DataReader> {
		match self {
			Self::Bytes { bytes, .. } => Ok(DataReader::Bytes(Arc::clone(bytes))),
			#[cfg(not(target_arch = "wasm32"))]
			Self::File(file) => Ok(DataReader::File(file.reader()?)),
		}
	}

	async fn read_all(&self) -> io::Result<Vec<u8>> {
		match self {
			Self::Bytes { bytes, .. } => Ok(bytes.to_vec()),
			#[cfg(not(target_arch = "wasm32"))]
			Self::File(file) => file.read_all().await,
		}
	}
}

/// Positional reads of a data file.
pub enum DataReader {
	Bytes(Arc<[u8]>),
	#[cfg(not(target_arch = "wasm32"))]
	File(crate::io::FileReader),
}

impl ReadAt for DataReader {
	fn read_at(&self, _context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		match self {
			Self::Bytes(bytes) => {
				let slice = usize::try_from(range.start)
					.ok()
					.zip(usize::try_from(range.end).ok())
					.and_then(|(start, end)| bytes.get(start..end));
				let Some(slice) = slice else {
					return Err(io::Error::new(
						io::ErrorKind::UnexpectedEof,
						format!("range {range:#x?} exceeds the {:#x} bytes of the data file", bytes.len()),
					));
				};
				Ok(Cow::Borrowed(slice))
			}
			#[cfg(not(target_arch = "wasm32"))]
			Self::File(reader) => reader.read_range(range),
		}
	}
}

/// Positional reads of every data file of a package, by index.
pub struct DataFiles(Vec<DataReader>);

impl DataFiles {
	pub fn open(data: &DataSource, more: &[DataSource]) -> Result<Self, LoadError> {
		std::iter::once(data)
			.chain(more)
			.map(|source| source.reader().map_err(|error| LoadError::DataFile { name: source.name(), source: error }))
			.collect::<Result<Vec<_>, _>>()
			.map(Self)
	}
}

impl ReadAt<DataFileIndex> for DataFiles {
	fn read_at(&self, file: &DataFileIndex, range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		let Some(reader) = self.0.get(file.0 as usize) else {
			return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} was not opened", file.file_name())));
		};

		ReadAt::read_at(reader, &(), range)
	}
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
	#[error("cannot read {name}: {source}")]
	Read { name: String, source: io::Error },
	#[error("cannot read the data file {name}: {source}")]
	DataFile { name: String, source: io::Error },
	#[error("the package is truncated")]
	Truncated { source: io::Error },
	#[error(transparent)]
	Package(XContentError),
}

impl From<XContentError> for LoadError {
	fn from(error: XContentError) -> Self {
		match error {
			XContentError::Io(source) if source.kind() == io::ErrorKind::UnexpectedEof => Self::Truncated { source },
			error => Self::Package(error),
		}
	}
}

#[derive(Debug, thiserror::Error)]
pub enum FsError {
	#[error(transparent)]
	Stfs(#[from] StfsError),
	#[error(transparent)]
	Svod(#[from] SvodError),
	#[error("cannot read the data file: {0}")]
	Io(#[from] io::Error),
}

/// What opening a package found.
pub enum Opened {
	Ready(Volume),
	/// An SVOD package whose data files were not all found next to its header file.
	NeedsData {
		header: Arc<[u8]>,
		/// Data files the header declares.
		count: u32,
	},
}

/// Reads the package `file`. An SVOD package's data file is looked for in the `.data` folder
/// next to it.
pub async fn open(file: &FileHandle, progress: &Progress) -> Result<Opened, LoadError> {
	progress.set_status("Reading");
	let bytes = file.read_all().await.map_err(|source| LoadError::Read { name: file.name(), source })?;
	let header = XContentHeader::parse(&bytes)?;

	match header.metadata.volume_kind {
		FileSystemKind::Stfs => {
			let mut package = Package::open_stfs(&SliceSource(bytes.as_slice()))?.into_writable();
			package.filesystem_mut().set_time_stamp(now());
			Ok(Opened::Ready(Volume::Stfs(StfsVolume {
				bytes: bytes.into(),
				package,
				format: FormatChoice::Auto,
				compact: false,
			})))
		}
		FileSystemKind::Svod => {
			let count = header.metadata.data_file_count.max(1);
			let header: Arc<[u8]> = bytes.into();
			match sibling_data_files(file, count) {
				Some(mut files) => {
					let data = files.remove(0);
					Ok(Opened::Ready(open_svod(header, data, files, None)?))
				}
				None => Ok(Opened::NeedsData { header, count }),
			}
		}
		kind @ FileSystemKind::Fatx => Err(XContentError::UnsupportedFilesystem { kind }.into()),
	}
}

/// Opens an SVOD package from its header file, `data` (`Data0000`) and the data files after it,
/// with `data_file` the file the user chose as `Data0000`.
pub fn open_svod(
	header: Arc<[u8]>,
	data: DataSource,
	more: Vec<DataSource>,
	data_file: Option<FileHandle>,
) -> Result<Volume, LoadError> {
	let files = DataFiles::open(&data, &more)?;
	let package = Package::open_svod(&SliceSource(&header[..]), &files)?.into_writable();

	Ok(Volume::Svod(SvodVolume { header, data, more, data_file, package }))
}

/// `<header>.data/Data0000` to the last of the `count` data files next to a header file on disk,
/// when they are all there.
fn sibling_data_files(file: &FileHandle, count: u32) -> Option<Vec<DataSource>> {
	#[cfg(not(target_arch = "wasm32"))]
	if let FileHandle::Native(native) = file {
		let mut folder = native.path().as_os_str().to_owned();
		folder.push(".data");
		let folder = std::path::PathBuf::from(folder);
		return (0..count)
			.map(|index| {
				let path = folder.join(DataFileIndex(index).file_name());
				path.is_file().then(|| DataSource::File(FileHandle::Native(crate::io::NativeFile::new(path))))
			})
			.collect();
	}

	let _ = (file, count);
	None
}

/// Where the committed files of an STFS volume lie, from an [`AnalysisReport`].
pub struct StfsMap {
	/// Committed files, by path.
	pub files: Vec<FileChain>,
	pub index: HashMap<String, usize>,
	/// The owner of each data block.
	pub owners: Vec<Option<BlockOwner>>,
	pub scan: Result<ScanReport, String>,
}

impl StfsMap {
	pub fn new(report: StfsReport, filesystem: &StfsFileSystem<ReadWrite>) -> Self {
		let mut owners = vec![None; filesystem.block_count()];
		for block in filesystem.file_table_blocks() {
			if let Some(owner) = owners.get_mut(block.0) {
				*owner = Some(BlockOwner::FileTable);
			}
		}

		let mut files = Vec::with_capacity(report.files.len());
		let mut index = HashMap::with_capacity(report.files.len());
		for chain in report.files {
			let blocks: Result<Vec<BlockNumber>, String> =
				chain.blocks.map(|blocks| blocks.into_iter().map(BlockNumber::from).collect());
			if let Ok(blocks) = &blocks {
				for block in blocks {
					if let Some(owner) = owners.get_mut(block.0) {
						*owner = Some(BlockOwner::File(files.len()));
					}
				}
			}
			index.insert(chain.path.clone(), files.len());
			files.push(FileChain { path: chain.path, len: chain.len, blocks });
		}

		Self { files, index, owners, scan: report.scan }
	}
}

pub struct FileChain {
	pub path: String,
	pub len: u64,
	pub blocks: Result<Vec<BlockNumber>, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockOwner {
	FileTable,
	File(usize),
}

/// Where the committed files and directory tables of an SVOD image lie in the data blocks.
pub struct SvodMap {
	/// Sorted by first data block.
	pub extents: Vec<SvodExtent>,
}

pub struct SvodExtent {
	pub path: String,
	pub is_dir: bool,
	pub len: u64,
	/// Data blocks holding the bytes; empty for an empty file.
	pub blocks: Range<u64>,
}

impl SvodMap {
	/// The file or directory table stored in `data_block`.
	pub fn owner(&self, data_block: u64) -> Option<&SvodExtent> {
		let after = self.extents.partition_point(|extent| extent.blocks.start <= data_block);
		self.extents[..after].iter().rev().find(|extent| extent.blocks.contains(&data_block))
	}
}

impl Volume {
	pub fn header(&self) -> &xcontent::HeaderImage {
		match self {
			Self::Stfs(volume) => volume.package.header(),
			Self::Svod(volume) => volume.package.header(),
		}
	}

	pub fn create_dir(&mut self, path: &str) -> Result<(), FsError> {
		match self {
			Self::Stfs(volume) => volume.package.filesystem_mut().create_dir(path)?,
			Self::Svod(volume) => volume.package.filesystem_mut().create_dir(path)?,
		}

		Ok(())
	}

	pub fn write_file(&mut self, path: &str, contents: SharedBytes) -> Result<(), FsError> {
		match self {
			Self::Stfs(volume) => volume.package.filesystem_mut().write_file(path, contents)?,
			Self::Svod(volume) => volume.package.filesystem_mut().write_file(path, contents)?,
		}

		Ok(())
	}

	pub fn rename(&mut self, from: &str, to: &str) -> Result<(), FsError> {
		match self {
			Self::Stfs(volume) => volume.package.filesystem_mut().rename(from, to)?,
			Self::Svod(volume) => volume.package.filesystem_mut().rename(from, to)?,
		}

		Ok(())
	}

	/// Removes the file or directory at `path`, and everything a directory holds. Returns the
	/// paths removed, in the order they were removed.
	pub fn remove_all(&mut self, path: &str) -> Result<Vec<String>, FsError> {
		let prefix = format!("{path}/");
		let mut doomed: Vec<String> =
			self.entries(None).into_iter().map(|entry| entry.path).filter(|entry| entry.starts_with(&prefix)).collect();
		// Deepest first, so that each directory is empty when it is removed.
		doomed.sort_by_key(|entry| std::cmp::Reverse(entry.matches('/').count()));
		doomed.push(path.to_owned());

		for entry in &doomed {
			match self {
				Self::Stfs(volume) => volume.package.filesystem_mut().remove(entry)?,
				Self::Svod(volume) => volume.package.filesystem_mut().remove(entry)?,
			}
		}

		Ok(doomed)
	}

	pub fn is_dir(&self, path: &str) -> bool {
		if path.is_empty() {
			return true;
		}

		match self {
			Self::Stfs(volume) => {
				volume.package.filesystem().metadata(path).is_ok_and(|meta| meta.kind == EntryKind::Directory)
			}
			Self::Svod(volume) => volume.package.filesystem().entry(path).is_ok_and(|entry| entry.is_directory()),
		}
	}

	pub fn exists(&self, path: &str) -> bool {
		match self {
			Self::Stfs(volume) => volume.package.filesystem().exists(path),
			Self::Svod(volume) => volume.package.filesystem().entry(path).is_ok(),
		}
	}

	/// Creates the folders of `dir` that do not exist, and returns them, outermost first.
	pub fn ensure_dir(&mut self, dir: &str) -> Result<Vec<String>, FsError> {
		let mut created = Vec::new();
		let mut path = String::new();
		for component in dir.split('/').filter(|component| !component.is_empty()) {
			path = join_path(&path, component);
			if !self.exists(&path) {
				self.create_dir(&path)?;
				created.push(path.clone());
			}
		}

		Ok(created)
	}

	/// Every file and folder as the staged changes leave them. `map` names the first block of
	/// committed STFS files.
	pub fn entries(&self, map: Option<&StfsMap>) -> Vec<ExplorerEntry> {
		match self {
			Self::Stfs(volume) => stfs_entries(&volume.package.filesystem(), map),
			Self::Svod(volume) => svod_entries(&volume.package.filesystem()),
		}
	}

	/// A copy of the file system and its source, to read files off the UI thread.
	pub fn reader(&self) -> Reader {
		match self {
			Self::Stfs(volume) => {
				Reader::Stfs { filesystem: volume.package.filesystem().clone(), bytes: Arc::clone(&volume.bytes) }
			}
			Self::Svod(volume) => Reader::Svod {
				filesystem: volume.package.filesystem().clone(),
				data: volume.data.clone(),
				more: volume.more.clone(),
			},
		}
	}

	/// Where the committed files and directory tables of an SVOD image lie.
	pub fn svod_map(&self) -> Option<SvodMap> {
		match self {
			Self::Stfs(_) => None,
			Self::Svod(volume) => Some(svod_map(&volume.package.filesystem())),
		}
	}

	/// The input of the analysis job: the whole STFS package, or the SVOD header file. `None`
	/// for a new package, which has nothing committed to check.
	pub fn analyze_job(&self) -> Option<AnalyzeJob> {
		match self {
			Self::Stfs(volume) if volume.bytes.is_empty() => None,
			Self::Stfs(volume) => Some(AnalyzeJob { package: volume.bytes.to_vec(), stfs: true }),
			Self::Svod(volume) => Some(AnalyzeJob { package: volume.header.to_vec(), stfs: false }),
		}
	}

	/// What a commit starts from. `file` is the package's header file.
	pub fn commit_source(&self, file: Option<&FileHandle>) -> CommitSource {
		match self {
			Self::Stfs(volume) => CommitSource::Stfs {
				bytes: (!volume.bytes.is_empty()).then(|| Arc::clone(&volume.bytes)),
				format: volume.format,
				compact: volume.compact,
			},
			Self::Svod(volume) => {
				#[cfg(not(target_arch = "wasm32"))]
				let in_place = match (file, &volume.data) {
					(Some(FileHandle::Native(header)), DataSource::File(FileHandle::Native(data))) => {
						Some((header.path().to_path_buf(), data.path().to_path_buf()))
					}
					_ => None,
				};
				let _ = file;
				CommitSource::Svod {
					header: Arc::clone(&volume.header),
					data: volume.data.clone(),
					#[cfg(not(target_arch = "wasm32"))]
					in_place,
				}
			}
		}
	}

	/// The package a commit wrote, opened with nothing staged, and what is left to save.
	pub fn reopen(&self, output: CommitOutput) -> Result<(Volume, Save), LoadError> {
		match output {
			CommitOutput::Stfs(bytes) => {
				let mut package = Package::open_stfs(&SliceSource(bytes.as_slice()))?.into_writable();
				package.filesystem_mut().set_time_stamp(now());
				let bytes: Arc<[u8]> = bytes.into();
				let volume =
					StfsVolume { bytes: Arc::clone(&bytes), package, format: FormatChoice::Auto, compact: false };
				Ok((Volume::Stfs(volume), Save::Package(bytes)))
			}
			CommitOutput::SvodCopy { header, data } => {
				let header: Arc<[u8]> = header.into();
				let data: Arc<[u8]> = data.into();
				let source = DataSource::Bytes { name: svod::DataFileIndex(0).file_name(), bytes: Arc::clone(&data) };
				let data_file = match self {
					Self::Svod(previous) => previous.data_file.clone(),
					Self::Stfs(_) => None,
				};
				// A commit writes packages of one data file.
				let volume = open_svod(Arc::clone(&header), source, Vec::new(), data_file)?;
				Ok((volume, Save::SvodCopy { header, data }))
			}
			#[cfg(not(target_arch = "wasm32"))]
			CommitOutput::SvodInPlace { header } => {
				let Self::Svod(previous) = self else {
					unreachable!("only an SVOD package is committed in place");
				};
				let volume =
					open_svod(header.into(), previous.data.clone(), previous.more.clone(), previous.data_file.clone())?;
				Ok((volume, Save::InPlace))
			}
		}
	}
}

/// What a commit starts from, gathered on the UI thread.
pub enum CommitSource {
	Stfs {
		/// `None` for a new package.
		bytes: Option<Arc<[u8]>>,
		format: FormatChoice,
		compact: bool,
	},
	Svod {
		header: Arc<[u8]>,
		data: DataSource,
		/// The header file and data file on disk, which the commit changes in place.
		#[cfg(not(target_arch = "wasm32"))]
		in_place: Option<(std::path::PathBuf, std::path::PathBuf)>,
	},
}

impl CommitSource {
	/// The commit job for the staged `ops` and `header` edit. An SVOD data file committed to a
	/// copy is read here.
	pub async fn job(self, ops: Vec<FileOp>, header: HeaderEdit, signer: SignerSpec) -> io::Result<CommitJob> {
		match self {
			Self::Stfs { bytes, format, compact } => Ok(CommitJob::Stfs(StfsCommitJob {
				base: bytes.map_or(StfsBase::New, |bytes| StfsBase::Existing(bytes.to_vec())),
				ops,
				header,
				format,
				compact,
				signer,
				time_stamp: now().map(|stamp| stamp.0),
			})),
			Self::Svod {
				header: header_bytes,
				data,
				#[cfg(not(target_arch = "wasm32"))]
				in_place,
			} => {
				#[cfg(not(target_arch = "wasm32"))]
				if let Some((header_path, data_path)) = in_place {
					let files = SvodFiles::InPlace { header: header_path, data: data_path };
					return Ok(CommitJob::Svod(SvodCommitJob { files, ops, header, signer }));
				}

				let files = SvodFiles::Copy { header: header_bytes.to_vec(), data: data.read_all().await? };
				Ok(CommitJob::Svod(SvodCommitJob { files, ops, header, signer }))
			}
		}
	}
}

/// What is left to save after a commit.
pub enum Save {
	/// The package, to write over the file or save as a copy.
	Package(Arc<[u8]>),
	/// The header file and data file were changed in place. Desktop only: the browser reads
	/// SVOD data files whole.
	#[cfg(not(target_arch = "wasm32"))]
	InPlace,
	/// The header file and `Data0000` of an SVOD package, to save as copies.
	SvodCopy { header: Arc<[u8]>, data: Arc<[u8]> },
}

/// A copy of a file system and its source, for reading files off the UI thread.
pub enum Reader {
	Stfs { filesystem: StfsFileSystem<ReadWrite>, bytes: Arc<[u8]> },
	Svod { filesystem: SvodFileSystem<ReadWrite>, data: DataSource, more: Vec<DataSource> },
}

impl Reader {
	/// Reads the files at `paths`, in order.
	pub async fn read(
		&self,
		paths: &[String],
		progress: &Progress,
		pacer: &mut Pacer,
	) -> Result<Vec<Vec<u8>>, FsError> {
		let mut contents = Vec::with_capacity(paths.len());
		match self {
			Self::Stfs { filesystem, bytes } => {
				let source = SliceSource(&bytes[..]);
				for path in paths {
					progress.set_status(path.clone());
					contents.push(run(filesystem.file_reader(path)?, &source, progress, pacer).await?);
				}
			}
			Self::Svod { filesystem, data, more } => {
				let source =
					DataFiles(std::iter::once(data).chain(more).map(DataSource::reader).collect::<io::Result<_>>()?);
				for path in paths {
					progress.set_status(path.clone());
					let mut file = Vec::new();
					filesystem.read_file(&source, path, &mut file)?;
					progress.advance(file.len() as u64);
					contents.push(file);
					pacer.tick().await;
				}
			}
		}

		Ok(contents)
	}
}

fn stfs_entries(filesystem: &StfsFileSystem<ReadWrite>, map: Option<&StfsMap>) -> Vec<ExplorerEntry> {
	let mut entries = Vec::new();
	let mut pending = vec![String::new()];
	while let Some(dir) = pending.pop() {
		let Ok(names) = filesystem.read_dir(&dir) else {
			continue;
		};
		for name in names {
			let path = join_path(&dir, &name);
			let Ok(metadata) = filesystem.metadata(&path) else {
				continue;
			};
			let is_dir = metadata.kind == EntryKind::Directory;
			let detail = if is_dir {
				None
			} else {
				match filesystem.chain_reader(&path) {
					Err(StfsError::Staged { .. }) => Some("staged".to_owned()),
					_ => first_block(map, &path).map(|block| format!("{:06X}", block.0)),
				}
			};
			if is_dir {
				pending.push(path.clone());
			}
			entries.push(ExplorerEntry {
				path,
				name,
				is_dir,
				size: (!is_dir).then_some(metadata.len),
				modified: timestamp(metadata.modified),
				detail,
			});
		}
	}

	entries
}

fn first_block(map: Option<&StfsMap>, path: &str) -> Option<BlockNumber> {
	let map = map?;
	let chain = &map.files[*map.index.get(path)?];

	chain.blocks.as_ref().ok()?.first().copied()
}

fn svod_entries(filesystem: &SvodFileSystem<ReadWrite>) -> Vec<ExplorerEntry> {
	filesystem
		.entries()
		.into_iter()
		.map(|entry| {
			let is_dir = entry.is_directory();
			let name = entry.path.rsplit('/').next().unwrap_or(&entry.path).to_owned();
			let detail = match entry.extent {
				Some(extent) => Some(format!("{:X}", extent.sector.0)),
				None if is_dir => None,
				None => Some("staged".to_owned()),
			};
			ExplorerEntry {
				name,
				is_dir,
				size: (!is_dir).then_some(entry.len),
				modified: None,
				detail,
				path: entry.path,
			}
		})
		.collect()
}

fn svod_map(filesystem: &SvodFileSystem<ReadWrite>) -> SvodMap {
	const BLOCK_SIZE: u64 = svod::layout::BLOCK_SIZE;

	let layout = filesystem.layout();
	let mut extents: Vec<SvodExtent> = filesystem
		.entries()
		.into_iter()
		.filter_map(|entry| {
			let extent = entry.extent?;
			let start = layout.data_offset(extent.sector.image_offset()).ok()?;
			let first = start / BLOCK_SIZE;
			let end = if extent.size == 0 { first } else { (start + u64::from(extent.size)).div_ceil(BLOCK_SIZE) };
			let blocks = first..end;
			Some(SvodExtent { is_dir: entry.is_directory(), len: u64::from(extent.size), blocks, path: entry.path })
		})
		.collect();
	extents.sort_by_key(|extent| extent.blocks.start);

	SvodMap { extents }
}

/// The time stamp of an STFS entry, read as UTC since the console stores local time without a
/// zone; `None` for an entry without one.
fn timestamp(stamp: StfsTimestamp) -> Option<jiff::Timestamp> {
	let packed = stamp.0;
	if packed == 0 {
		return None;
	}

	let year = 1980 + (packed >> 25) as i16;
	let month = ((packed >> 21) & 0xF) as i8;
	let day = ((packed >> 16) & 0x1F) as i8;
	let hour = ((packed >> 11) & 0x1F) as i8;
	let minute = ((packed >> 5) & 0x3F) as i8;
	let second = ((packed & 0x1F) * 2) as i8;
	let time = jiff::civil::DateTime::new(year, month, day, hour, minute, second, 0).ok()?;

	time.to_zoned(jiff::tz::TimeZone::UTC).ok().map(|zoned| zoned.timestamp())
}

/// The local time, stamped on entries a commit creates or changes.
pub fn now() -> Option<StfsTimestamp> {
	#[cfg(not(target_arch = "wasm32"))]
	{
		let now = jiff::Zoned::now();
		StfsTimestamp::new(
			u16::try_from(now.year()).ok()?,
			u8::try_from(now.month()).ok()?,
			u8::try_from(now.day()).ok()?,
			u8::try_from(now.hour()).ok()?,
			u8::try_from(now.minute()).ok()?,
			u8::try_from(now.second()).ok()?,
		)
	}

	#[cfg(target_arch = "wasm32")]
	{
		let now = js_sys::Date::new_0();
		StfsTimestamp::new(
			u16::try_from(now.get_full_year()).ok()?,
			u8::try_from(now.get_month() + 1).ok()?,
			u8::try_from(now.get_date()).ok()?,
			u8::try_from(now.get_hours()).ok()?,
			u8::try_from(now.get_minutes()).ok()?,
			u8::try_from(now.get_seconds()).ok()?,
		)
	}
}

/// A new STFS package's file system takes time stamps as an opened one does.
pub fn stamp_new(package: &mut Package<Stfs, ReadWrite>) {
	package.filesystem_mut().set_time_stamp(now());
}

/// `path` relative to the folder `parent`, for the output path of an extracted file.
pub fn relative_to(path: &str, parent: &str) -> String {
	match path.strip_prefix(parent) {
		Some(rest) if !parent.is_empty() => rest.trim_start_matches('/').to_owned(),
		_ => path.to_owned(),
	}
}

#[cfg(test)]
mod tests {
	use futures::executor::block_on;
	use gdf::test_image::Item;
	use gdf::test_image::TestImage;
	use svod::god::GodWriter;
	use svod::god::GroupHashBlock;
	use xcontent::ContentType;
	use xcontent::HeaderImage;
	use xcontent::PackageSigner;
	use xcontent::RequiredMetadata;
	use xcontent::xecrypt::ConsoleKind;
	use xcontent::xecrypt::StrongSigningKey;
	use xenon_io::FileSource;
	use xenon_io::WriteAt;
	use xenon_types::TitleId;

	use super::*;

	/// Writes a Games on Demand package of `image` under `directory` as `header`,
	/// `header.data/Data0000`, ... Neighboring equal groups share a hash block, so an image of
	/// repeated bytes hashes quickly.
	fn write_package(image: &[u8], directory: &std::path::Path) -> std::path::PathBuf {
		let mut writer = GodWriter::new(image.len() as u64).unwrap();
		let data_folder = directory.join("header.data");
		std::fs::create_dir_all(&data_folder).unwrap();
		let files: Vec<FileSource> = (0..writer.data_file_count())
			.map(|file| {
				FileSource::new(std::fs::File::create(data_folder.join(DataFileIndex(file).file_name())).unwrap())
			})
			.collect();
		let mut previous: Option<(std::ops::Range<u64>, GroupHashBlock)> = None;
		while let Some(range) = writer.next_group() {
			let data = &image[range.start as usize..range.end as usize];
			let hash_block = match previous.take() {
				Some((last, hash_block)) if image[last.start as usize..last.end as usize] == *data => hash_block,
				_ => GroupHashBlock::of(data),
			};
			for write in writer.push_group(data, &hash_block).unwrap() {
				files[write.file.0 as usize].write_at(write.offset, &write.bytes).unwrap();
			}
			previous = Some((range, hash_block));
		}
		let finished = writer.finish().unwrap();
		for write in &finished.top_blocks {
			files[write.file.0 as usize].write_at(write.offset, &write.bytes).unwrap();
		}

		let required = RequiredMetadata {
			content_type: ContentType::GameOnDemand,
			title_id: TitleId(0x4D53_07E6),
			display_name: "Game".to_owned(),
		};
		let mut header = HeaderImage::new(&required, FileSystemKind::Svod).unwrap();
		header.set_svod_volume(&finished.volume);
		header.sign(&PackageSigner::Live(StrongSigningKey::builtin(ConsoleKind::Devkit))).unwrap();
		let path = directory.join("header");
		std::fs::write(&path, header.as_bytes()).unwrap();

		path
	}

	#[test]
	fn packages_of_more_than_one_data_file_open_with_their_siblings() {
		// A file larger than one data file pushes the files after it into the second.
		let mut image = TestImage::new();
		image.root(&[
			("big.bin", Item::File((svod::layout::DATA_BLOCK_CAPACITY * svod::layout::BLOCK_SIZE) as u32)),
			("tail.txt", Item::File(0x2001)),
		]);
		let image = image.finish();
		let directory = std::env::temp_dir().join(format!("xcontent-god-{}", std::process::id()));
		let header = write_package(&image, &directory);

		let file = FileHandle::Native(crate::io::NativeFile::new(header));
		let Ok(Opened::Ready(volume)) = block_on(open(&file, &Progress::new())) else {
			panic!("the package opens with its data files");
		};
		let Volume::Svod(svod) = &volume else {
			panic!("an SVOD package");
		};
		assert_eq!(svod.more.len(), 1);
		let mut pacer = Pacer::new();
		let contents = block_on(volume.reader().read(&["tail.txt".to_owned()], &Progress::new(), &mut pacer)).unwrap();
		let source = xenon_io::SliceSource(&image[..]);
		let gdf = gdf::GdfVolume::open(&source, image.len() as u64).unwrap();
		let range = gdf.image_range(gdf.find(&source, "tail.txt").unwrap().extent).unwrap();
		assert_eq!(contents[0], image[range.start as usize..range.end as usize]);

		std::fs::remove_file(directory.join("header.data/Data0001")).unwrap();
		assert!(matches!(block_on(open(&file, &Progress::new())), Ok(Opened::NeedsData { count: 2, .. })));
		std::fs::remove_dir_all(&directory).unwrap();
	}
}
