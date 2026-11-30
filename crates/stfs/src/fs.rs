//! An STFS volume as a file system that can be read and, with [`ReadWrite`] access, changed.
//!
//! Changes are staged in memory: new file contents are kept as [`SharedBytes`], and moves,
//! renames and removals change the staged directory records. Reads see the staged state. A
//! commit (see [`crate::commit`]) then writes only what changed to the package.

use std::marker::PhantomData;
use std::sync::Mutex;
use std::sync::PoisonError;

use xenon_io::SharedBytes;
use xenon_io::access::Access;
use xenon_io::access::ReadOnly;
use xenon_io::access::ReadWrite;

use crate::error::StfsError;
use crate::geometry::Geometry;
use crate::header::StfsVolumeDescriptor;
use crate::record::EntryIndex;
use crate::record::NAME_SIZE;
use crate::record::Parent;
use crate::record::Record;
use crate::record::StfsTimestamp;
use crate::table::Allocation;
use crate::table::LoadedTables;
use crate::table::VolumeState;
use crate::types::BlockNumber;
use crate::types::StfsFormat;

/// The largest file the console's STFS driver allocates.
pub const MAX_FILE_SIZE: u64 = 0xFFFF_F000;

/// An STFS volume. Read operations work with any [`Access`]; changes need [`ReadWrite`], which
/// [`StfsFileSystem::into_writable`] gives without I/O.
///
/// A read-only volume has no changes to make:
///
/// ```compile_fail
/// # let source = xenon_io::SliceSource(Vec::<u8>::new());
/// let mut volume = stfs::StfsFileSystem::open(&source).unwrap();
/// volume.remove("default.xex");
/// ```
#[derive(Debug)]
pub struct StfsFileSystem<A: Access> {
	pub(crate) volume: VolumeState,
	/// Blocks of the file table, in chain order.
	pub(crate) file_table: Vec<BlockNumber>,
	/// The committed records, by index.
	pub(crate) base: Vec<Option<Entry>>,
	/// The staged records, by index.
	pub(crate) entries: Vec<Option<Entry>>,
	/// Chains of committed files that are removed, which a commit frees.
	pub(crate) released: Vec<Allocation>,
	/// Stamped on entries that are created or changed.
	pub(crate) time_stamp: Option<StfsTimestamp>,

	/// Verified hash tables of the committed volume, kept between reads.
	pub(crate) tables: Mutex<LoadedTables>,
	pub(crate) access: PhantomData<A>,
}

#[derive(Debug, Clone)]
pub(crate) struct Entry {
	pub(crate) name: Vec<u8>,
	pub(crate) parent: Parent,
	pub(crate) created: StfsTimestamp,
	pub(crate) modified: StfsTimestamp,
	pub(crate) node: Node,
}

#[derive(Debug, Clone)]
pub(crate) enum Node {
	Directory,
	File { size: u32, data: FileData },
}

#[derive(Debug, Clone)]
pub(crate) enum FileData {
	/// Data in the committed volume.
	Stored(StoredFile),
	/// New contents, and the committed chain they replace, which a commit reuses or frees.
	Staged { contents: SharedBytes, previous: Option<Allocation> },
}

/// The block fields of a committed file's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StoredFile {
	pub(crate) first_block: BlockNumber,
	pub(crate) valid_blocks: u32,
	pub(crate) allocation_blocks: u32,
	pub(crate) contiguous: bool,
}

impl StoredFile {
	pub(crate) fn allocation(self) -> Allocation {
		Allocation {
			first_block: self.first_block,
			blocks: self.valid_blocks.max(self.allocation_blocks) as usize,
			contiguous: self.contiguous,
		}
	}
}

impl Entry {
	pub(crate) fn from_record(record: Record) -> Self {
		let node = if record.directory {
			Node::Directory
		} else {
			let stored = StoredFile {
				first_block: record.first_block,
				valid_blocks: record.valid_blocks,
				allocation_blocks: record.allocation_blocks,
				contiguous: record.contiguous,
			};
			Node::File { size: record.size, data: FileData::Stored(stored) }
		};

		Self { name: record.name, parent: record.parent, created: record.created, modified: record.modified, node }
	}

	/// The record of a committed entry. A staged file has no record until a commit gives it
	/// blocks.
	pub(crate) fn record(&self) -> Option<Record> {
		let (directory, size, stored) = match &self.node {
			Node::Directory => (true, 0, None),
			Node::File { size, data: FileData::Stored(stored) } => (false, *size, Some(*stored)),
			Node::File { data: FileData::Staged { .. }, .. } => return None,
		};

		Some(Record {
			name: self.name.clone(),
			directory,
			contiguous: stored.is_some_and(|stored| stored.contiguous),
			valid_blocks: stored.map_or(0, |stored| stored.valid_blocks),
			allocation_blocks: stored.map_or(0, |stored| stored.allocation_blocks),
			first_block: stored.map_or(BlockNumber(0), |stored| stored.first_block),
			parent: self.parent,
			size,
			created: self.created,
			modified: self.modified,
		})
	}

	fn is_directory(&self) -> bool {
		matches!(self.node, Node::Directory)
	}
}

/// What a path names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
	Root,
	Entry(EntryIndex),
}

/// A file or a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
	File,
	Directory,
}

/// What [`StfsFileSystem::metadata`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryMetadata {
	pub kind: EntryKind,
	/// Bytes of a file; zero for a directory.
	pub len: u64,
	pub created: StfsTimestamp,
	pub modified: StfsTimestamp,
}

impl StfsFileSystem<ReadOnly> {
	pub fn into_writable(self) -> StfsFileSystem<ReadWrite> {
		self.with_access()
	}
}

impl<A: Access> StfsFileSystem<A> {
	/// The volume `volume`, whose file table lies in `file_table` and holds `records`.
	pub(crate) fn from_parts(
		volume: VolumeState,
		tables: LoadedTables,
		file_table: Vec<BlockNumber>,
		records: Vec<Option<Entry>>,
	) -> Self {
		Self {
			volume,
			file_table,
			base: records.clone(),
			entries: records,
			released: Vec::new(),
			time_stamp: None,
			tables: Mutex::new(tables),
			access: PhantomData,
		}
	}

	fn with_access<B: Access>(self) -> StfsFileSystem<B> {
		StfsFileSystem {
			volume: self.volume,
			file_table: self.file_table,
			base: self.base,
			entries: self.entries,
			released: self.released,
			time_stamp: self.time_stamp,
			tables: self.tables,
			access: PhantomData,
		}
	}

	pub fn into_read_only(self) -> StfsFileSystem<ReadOnly> {
		self.with_access()
	}

	pub fn format(&self) -> StfsFormat {
		self.volume.format()
	}

	/// The descriptor of the committed volume.
	pub fn descriptor(&self) -> &StfsVolumeDescriptor {
		&self.volume.descriptor
	}

	/// Bytes of the package from the first hash table to the end of the committed volume.
	pub fn volume_len(&self) -> u64 {
		self.volume.geometry.volume_len(self.volume.total_blocks()) as u64
	}

	/// Offset in the package of the first hash table.
	pub fn first_table_address(&self) -> usize {
		self.volume.geometry.first_table_address
	}

	/// Whether staged changes wait for a commit.
	pub fn has_changes(&self) -> bool {
		!self.released.is_empty()
			|| self.entries.len() != self.base.len()
			|| self.entries.iter().zip(&self.base).any(|(entry, base)| match (entry, base) {
				(None, None) => false,
				(Some(entry), Some(base)) => entry.record().is_none_or(|record| Some(record) != base.record()),
				_ => true,
			})
	}

	pub fn exists(&self, path: &str) -> bool {
		self.resolve(path).is_ok()
	}

	pub fn metadata(&self, path: &str) -> Result<EntryMetadata, StfsError> {
		let Target::Entry(index) = self.resolve(path)? else {
			return Ok(EntryMetadata {
				kind: EntryKind::Directory,
				len: 0,
				created: StfsTimestamp::default(),
				modified: StfsTimestamp::default(),
			});
		};

		let entry = self.entry(index);
		let (kind, len) = match &entry.node {
			Node::Directory => (EntryKind::Directory, 0),
			Node::File { size, .. } => (EntryKind::File, u64::from(*size)),
		};

		Ok(EntryMetadata { kind, len, created: entry.created, modified: entry.modified })
	}

	/// Names of the entries of the directory at `path`, in file table order.
	pub fn read_dir(&self, path: &str) -> Result<Vec<String>, StfsError> {
		let parent = self.directory(path)?;

		Ok(self.children(parent).map(|(_, entry)| display_name(&entry.name)).collect())
	}

	/// Paths of every file, depth first, with components joined by `/`.
	pub fn files(&self) -> Vec<String> {
		let mut files = Vec::new();
		let mut pending = vec![(Parent::Root, String::new())];
		while let Some((parent, prefix)) = pending.pop() {
			for (index, entry) in self.children(parent) {
				let path = format!("{prefix}{}", display_name(&entry.name));
				if entry.is_directory() {
					pending.push((Parent::Directory(index), format!("{path}/")));
				} else {
					files.push(path);
				}
			}
		}

		files
	}

	/// The file at `path`.
	pub(crate) fn file(&self, path: &str) -> Result<EntryIndex, StfsError> {
		let Target::Entry(index) = self.resolve(path)? else {
			return Err(StfsError::IsADirectory { path: path.to_owned() });
		};

		Ok(index)
	}

	pub(crate) fn entry(&self, index: EntryIndex) -> &Entry {
		self.entries[usize::from(index.0)].as_ref().expect("a resolved index names an entry")
	}

	pub(crate) fn loaded_tables(&self) -> LoadedTables {
		self.tables.lock().unwrap_or_else(PoisonError::into_inner).clone()
	}

	fn children(&self, parent: Parent) -> impl Iterator<Item = (EntryIndex, &Entry)> {
		self.entries.iter().enumerate().filter_map(move |(index, entry)| {
			let entry = entry.as_ref()?;
			(entry.parent == parent).then_some((EntryIndex(index as u16), entry))
		})
	}

	fn child(&self, parent: Parent, name: &[u8]) -> Option<EntryIndex> {
		self.children(parent).find(|(_, entry)| entry.name.eq_ignore_ascii_case(name)).map(|(index, _)| index)
	}

	fn resolve(&self, path: &str) -> Result<Target, StfsError> {
		let mut target = Target::Root;
		for component in components(path) {
			let parent = match target {
				Target::Root => Parent::Root,
				Target::Entry(index) if self.entry(index).is_directory() => Parent::Directory(index),
				Target::Entry(_) => return Err(StfsError::NotADirectory { path: path.to_owned() }),
			};
			let index = self
				.child(parent, component.as_bytes())
				.ok_or_else(|| StfsError::NotFound { path: path.to_owned() })?;
			target = Target::Entry(index);
		}

		Ok(target)
	}

	/// The directory at `path`, as the parent of its entries.
	fn directory(&self, path: &str) -> Result<Parent, StfsError> {
		match self.resolve(path)? {
			Target::Root => Ok(Parent::Root),
			Target::Entry(index) if self.entry(index).is_directory() => Ok(Parent::Directory(index)),
			Target::Entry(_) => Err(StfsError::NotADirectory { path: path.to_owned() }),
		}
	}
}

impl StfsFileSystem<ReadWrite> {
	/// An empty volume, for a new package whose header ends before `first_table_address`.
	pub fn new(format: StfsFormat, first_table_address: usize) -> Self {
		let volume = VolumeState {
			geometry: Geometry { format, first_table_address },
			descriptor: StfsVolumeDescriptor::empty(format),
		};

		Self::from_parts(volume, LoadedTables::default(), Vec::new(), Vec::new())
	}

	/// Stamps entries created or changed from now on with `time`. Without a time stamp, new
	/// entries record no time and changed entries keep theirs.
	pub fn set_time_stamp(&mut self, time: Option<StfsTimestamp>) {
		self.time_stamp = time;
	}

	pub fn create_dir(&mut self, path: &str) -> Result<(), StfsError> {
		let (parent, name) = self.new_entry_location(path)?;
		let time = self.time_stamp.unwrap_or_default();
		self.insert(Entry { name, parent, created: time, modified: time, node: Node::Directory })
	}

	/// Creates the file at `path` with `contents`, or replaces the contents of the file there.
	/// The contents may have any length up to [`MAX_FILE_SIZE`].
	pub fn write_file(&mut self, path: &str, contents: SharedBytes) -> Result<(), StfsError> {
		let len = contents.len() as u64;
		if len > MAX_FILE_SIZE {
			return Err(StfsError::FileTooLarge { path: path.to_owned(), len, limit: MAX_FILE_SIZE });
		}
		let size = len as u32;

		match self.resolve(path) {
			Ok(Target::Root) => Err(StfsError::RootDirectory { path: path.to_owned() }),
			Ok(Target::Entry(index)) => {
				let time_stamp = self.time_stamp;
				let entry = self.entries[usize::from(index.0)].as_mut().expect("a resolved index names an entry");
				let Node::File { data, .. } = &entry.node else {
					return Err(StfsError::IsADirectory { path: path.to_owned() });
				};
				let previous = match data {
					FileData::Stored(stored) => Some(stored.allocation()),
					FileData::Staged { previous, .. } => *previous,
				};
				entry.node = Node::File { size, data: FileData::Staged { contents, previous } };
				if let Some(time) = time_stamp {
					entry.modified = time;
				}

				Ok(())
			}
			Err(StfsError::NotFound { .. }) => {
				let (parent, name) = self.new_entry_location(path)?;
				let time = self.time_stamp.unwrap_or_default();
				let node = Node::File { size, data: FileData::Staged { contents, previous: None } };
				self.insert(Entry { name, parent, created: time, modified: time, node })
			}
			Err(error) => Err(error),
		}
	}

	/// Removes the file or empty directory at `path`.
	pub fn remove(&mut self, path: &str) -> Result<(), StfsError> {
		let Target::Entry(index) = self.resolve(path)? else {
			return Err(StfsError::RootDirectory { path: path.to_owned() });
		};

		if self.entry(index).is_directory() && self.children(Parent::Directory(index)).next().is_some() {
			return Err(StfsError::DirectoryNotEmpty { path: path.to_owned() });
		}

		let entry = self.entries[usize::from(index.0)].take().expect("a resolved index names an entry");
		let released = match entry.node {
			Node::Directory => None,
			Node::File { data: FileData::Stored(stored), .. } => Some(stored.allocation()),
			Node::File { data: FileData::Staged { previous, .. }, .. } => previous,
		};
		self.released.extend(released);

		Ok(())
	}

	/// Moves the file or directory at `from` to `to`, which must not exist. Only the entry's
	/// directory record changes; a directory keeps its contents and a file its data blocks.
	pub fn rename(&mut self, from: &str, to: &str) -> Result<(), StfsError> {
		let Target::Entry(index) = self.resolve(from)? else {
			return Err(StfsError::RootDirectory { path: from.to_owned() });
		};
		let (parent, name) = self.new_entry_location(to)?;

		if self.entry(index).is_directory() {
			let mut ancestor = parent;
			while let Parent::Directory(directory) = ancestor {
				if directory == index {
					return Err(StfsError::MoveIntoDescendant { from: from.to_owned(), to: to.to_owned() });
				}
				ancestor = self.entry(directory).parent;
			}
		}

		let time_stamp = self.time_stamp;
		let entry = self.entries[usize::from(index.0)].as_mut().expect("a resolved index names an entry");
		entry.parent = parent;
		entry.name = name;
		if let Some(time) = time_stamp {
			entry.modified = time;
		}

		Ok(())
	}

	/// The parent directory and validated name of a new entry at `path`, which must not exist.
	fn new_entry_location(&self, path: &str) -> Result<(Parent, Vec<u8>), StfsError> {
		let mut components: Vec<&str> = components(path).collect();
		let Some(name) = components.pop() else {
			return Err(StfsError::RootDirectory { path: path.to_owned() });
		};
		let name = validate_name(name)?;
		let parent = self.directory(&components.join("/"))?;
		if self.child(parent, &name).is_some() {
			return Err(StfsError::AlreadyExists { path: path.to_owned() });
		}

		Ok((parent, name))
	}

	/// Stores `entry` in the first free record.
	fn insert(&mut self, entry: Entry) -> Result<(), StfsError> {
		let limit = usize::from(EntryIndex::MAX.0) + 1;
		match self.entries.iter().position(Option::is_none) {
			Some(free) => self.entries[free] = Some(entry),
			None if self.entries.len() < limit => self.entries.push(Some(entry)),
			None => return Err(StfsError::TooManyEntries { limit }),
		}

		Ok(())
	}

	/// Makes the state a commit wrote the committed state.
	pub(crate) fn apply(&mut self, committed: crate::commit::CommittedState) {
		self.volume = VolumeState { geometry: committed.geometry, descriptor: committed.descriptor };
		self.file_table = committed.file_table;
		self.base = committed.entries.clone();
		self.entries = committed.entries;
		self.released.clear();
		*self.tables.get_mut().unwrap_or_else(PoisonError::into_inner) = LoadedTables::default();
	}
}

impl<A: Access> Clone for StfsFileSystem<A> {
	fn clone(&self) -> Self {
		Self {
			volume: self.volume.clone(),
			file_table: self.file_table.clone(),
			base: self.base.clone(),
			entries: self.entries.clone(),
			released: self.released.clone(),
			time_stamp: self.time_stamp,
			tables: Mutex::new(self.loaded_tables()),
			access: PhantomData,
		}
	}
}

fn components(path: &str) -> impl Iterator<Item = &str> {
	path.split('/').filter(|component| !component.is_empty())
}

/// A name the console's driver accepts: 1 to 40 bytes, not `.` or `..`, without control
/// characters or any of `"*+,/:;<=>?\|`.
fn validate_name(name: &str) -> Result<Vec<u8>, StfsError> {
	const INVALID: &[u8] = b"\"*+,/:;<=>?\\|";

	let bytes = name.as_bytes();
	let valid = !bytes.is_empty()
		&& bytes.len() <= NAME_SIZE
		&& name != "."
		&& name != ".."
		&& !bytes.iter().any(|byte| *byte < 0x20 || INVALID.contains(byte));
	if !valid {
		return Err(StfsError::InvalidName { name: name.to_owned() });
	}

	Ok(bytes.to_vec())
}

fn display_name(name: &[u8]) -> String {
	String::from_utf8_lossy(name).into_owned()
}
