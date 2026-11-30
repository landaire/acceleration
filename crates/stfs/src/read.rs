//! Sans-io reads of a committed volume. Each read is a [`Machine`] that names the byte ranges
//! of the package it needs; [`xenon_io::drive`] and [`xenon_io::drive_async`] run one against a
//! source, and the methods of [`StfsFileSystem`] here do so for the common cases.
//!
//! Opening a volume and reading a file check every hash table they read against the hash above
//! it, and stop at the first mismatch. [`ScanVolume`] reads the whole hash tree and every
//! allocated data block, and reports each mismatch without stopping, for inspecting a damaged
//! volume. [`ReadTable`] reads one copy of a hash table as stored, unchecked.

use std::collections::VecDeque;
use std::ops::Range;
use std::sync::PoisonError;

use xenon_io::AsyncReadAt;
use xenon_io::Checked;
use xenon_io::Machine;
use xenon_io::ReadAt;
use xenon_io::Step;
use xenon_io::access::Access;
use xenon_io::access::ReadOnly;
use xenon_io::expect_len;

use crate::error::HashMismatch;
use crate::error::HashedBlock;
use crate::error::StfsError;
use crate::fs::Entry;
use crate::fs::FileData;
use crate::fs::Node;
use crate::fs::StfsFileSystem;
use crate::geometry::TableCopy;
use crate::geometry::TableId;
use crate::geometry::table_count;
use crate::header::FileSystem;
use crate::header::StfsVolumeDescriptor;
use crate::header::XContentHeader;
use crate::inspect::HashTable;
use crate::record::RECORD_SIZE;
use crate::record::Record;
use crate::table::Allocation;
use crate::table::Block;
use crate::table::Chain;
use crate::table::LoadedTables;
use crate::table::TableRead;
use crate::table::VolumeState;
use crate::table::follow_chain;
use crate::table::hash_block;
use crate::types::BLOCK_SIZE;
use crate::types::BlockNumber;
use crate::types::HASHES_PER_HASH_TABLE;
use crate::types::HashTableLevel;

/// Bytes of the package that hold the XContent header and its metadata.
const HEADER_READ: u64 = 0x9800;
/// The largest read a [`ReadFile`] requests.
const MAX_READ: usize = 0x10_0000;

impl StfsFileSystem<ReadOnly> {
	/// Opens the volume of the XContent package `source`.
	pub fn open<S>(source: &S) -> Result<Self, StfsError>
	where
		S: ReadAt,
	{
		xenon_io::drive(OpenPackage::new(), source)
	}

	pub async fn open_async<S>(source: &S) -> Result<Self, StfsError>
	where
		S: AsyncReadAt,
	{
		xenon_io::drive_async(OpenPackage::new(), source).await
	}

	/// Opens the volume that `descriptor` describes, whose first hash table is at
	/// `first_table_address` of `source`. The volume need not be in an XContent package.
	pub fn open_volume<S>(
		source: &S,
		first_table_address: usize,
		descriptor: StfsVolumeDescriptor,
	) -> Result<Self, StfsError>
	where
		S: ReadAt,
	{
		xenon_io::drive(OpenVolume::new(first_table_address, descriptor), source)
	}

	pub async fn open_volume_async<S>(
		source: &S,
		first_table_address: usize,
		descriptor: StfsVolumeDescriptor,
	) -> Result<Self, StfsError>
	where
		S: AsyncReadAt,
	{
		xenon_io::drive_async(OpenVolume::new(first_table_address, descriptor), source).await
	}
}

impl<A: Access> StfsFileSystem<A> {
	/// A machine that reads the file at `path`: the staged contents, or the committed data.
	pub fn file_reader(&self, path: &str) -> Result<ReadFile<'_, A>, StfsError> {
		let index = self.file(path)?;
		let Node::File { size, data } = &self.entry(index).node else {
			return Err(StfsError::IsADirectory { path: path.to_owned() });
		};

		let state = match data {
			FileData::Staged { contents, .. } => FileState::Done(contents.to_vec()),
			FileData::Stored(stored) => {
				let size = *size as usize;
				let mut allocation = stored.allocation();
				allocation.blocks = size.div_ceil(BLOCK_SIZE).min(allocation.blocks);
				FileState::Chain { chain: ReadChain::new(self, allocation), size }
			}
		};

		Ok(ReadFile { state: Some(state) })
	}

	pub fn read_file<S>(&self, source: &S, path: &str) -> Result<Vec<u8>, StfsError>
	where
		S: ReadAt,
	{
		xenon_io::drive(self.file_reader(path)?, source)
	}

	pub async fn read_file_async<S>(&self, source: &S, path: &str) -> Result<Vec<u8>, StfsError>
	where
		S: AsyncReadAt,
	{
		xenon_io::drive_async(self.file_reader(path)?, source).await
	}

	/// A machine that follows the committed chain of the file at `path`, as its record
	/// allocates it, and returns its blocks in order.
	pub fn chain_reader(&self, path: &str) -> Result<ReadChain<'_, A>, StfsError> {
		let index = self.file(path)?;
		let Node::File { data, .. } = &self.entry(index).node else {
			return Err(StfsError::IsADirectory { path: path.to_owned() });
		};
		let FileData::Stored(stored) = data else {
			return Err(StfsError::Staged { path: path.to_owned() });
		};

		Ok(ReadChain::new(self, stored.allocation()))
	}

	pub fn file_blocks<S>(&self, source: &S, path: &str) -> Result<Vec<BlockNumber>, StfsError>
	where
		S: ReadAt,
	{
		xenon_io::drive(self.chain_reader(path)?, source)
	}

	pub async fn file_blocks_async<S>(&self, source: &S, path: &str) -> Result<Vec<BlockNumber>, StfsError>
	where
		S: AsyncReadAt,
	{
		xenon_io::drive_async(self.chain_reader(path)?, source).await
	}

	/// A machine that checks the committed volume; see [`ScanVolume`].
	pub fn scanner(&self) -> ScanVolume {
		ScanVolume::new(self.volume.clone(), ScanExtent::Whole)
	}

	pub fn scan<S>(&self, source: &S) -> Result<Checked<ScanSummary, HashMismatch>, StfsError>
	where
		S: ReadAt,
	{
		xenon_io::drive(self.scanner(), source)
	}

	pub async fn scan_async<S>(&self, source: &S) -> Result<Checked<ScanSummary, HashMismatch>, StfsError>
	where
		S: AsyncReadAt,
	{
		xenon_io::drive_async(self.scanner(), source).await
	}

	/// Checks every hash table of the committed volume against the hash above it and every
	/// allocated data block against its level-0 entry, and fails with the first mismatch.
	pub fn verify<S>(&self, source: &S) -> Result<(), StfsError>
	where
		S: ReadAt,
	{
		first_mismatch(xenon_io::drive(ScanVolume::new(self.volume.clone(), ScanExtent::UntilMismatch), source)?)
	}

	pub async fn verify_async<S>(&self, source: &S) -> Result<(), StfsError>
	where
		S: AsyncReadAt,
	{
		let scan = ScanVolume::new(self.volume.clone(), ScanExtent::UntilMismatch);

		first_mismatch(xenon_io::drive_async(scan, source).await?)
	}

	/// A machine that reads `copy` of `table` as stored, without checking it.
	pub fn table_reader(&self, table: TableId, copy: TableCopy) -> Result<ReadTable, StfsError> {
		if !self.volume.has_table(table) || (copy == TableCopy::Second && self.format().table_copies() == 1) {
			return Err(StfsError::NoSuchTable { table, copy });
		}

		Ok(ReadTable { table, copy, address: self.volume.geometry.table_address(table, copy), bytes: None })
	}

	pub fn read_table<S>(&self, source: &S, table: TableId, copy: TableCopy) -> Result<HashTable, StfsError>
	where
		S: ReadAt,
	{
		xenon_io::drive(self.table_reader(table, copy)?, source)
	}

	pub async fn read_table_async<S>(&self, source: &S, table: TableId, copy: TableCopy) -> Result<HashTable, StfsError>
	where
		S: AsyncReadAt,
	{
		xenon_io::drive_async(self.table_reader(table, copy)?, source).await
	}

	/// A machine that reads every record slot of the committed file table as stored, by
	/// index, with `None` for a free slot. A reserved last block, see
	/// [`StfsFileSystem::file_table_blocks`], is read as well.
	pub fn records_reader(&self) -> ReadRecords {
		let blocks = self.file_table_blocks().iter();
		let addresses = blocks.map(|block| self.volume.geometry.data_block_address(*block) as u64).collect();

		ReadRecords { addresses, records: Vec::new(), requested: None }
	}

	pub fn read_records<S>(&self, source: &S) -> Result<Vec<Option<Record>>, StfsError>
	where
		S: ReadAt,
	{
		xenon_io::drive(self.records_reader(), source)
	}

	pub async fn read_records_async<S>(&self, source: &S) -> Result<Vec<Option<Record>>, StfsError>
	where
		S: AsyncReadAt,
	{
		xenon_io::drive_async(self.records_reader(), source).await
	}
}

/// Reads the records of file table blocks as stored.
#[derive(Debug)]
pub struct ReadRecords {
	/// Addresses of the blocks not read yet.
	addresses: VecDeque<u64>,
	records: Vec<Option<Record>>,
	requested: Option<Range<u64>>,
}

impl Machine for ReadRecords {
	type Output = Vec<Option<Record>>;
	type Error = StfsError;

	fn step(&mut self) -> Result<Step<Self::Output>, StfsError> {
		assert!(self.requested.is_none(), "ReadRecords stepped before the requested read was fed");

		let Some(address) = self.addresses.pop_front() else {
			return Ok(Step::Done(std::mem::take(&mut self.records)));
		};
		let range = address..address + BLOCK_SIZE as u64;
		self.requested = Some(range.clone());

		Ok(Step::Read(range))
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), StfsError> {
		let range = self.requested.take().expect("ReadRecords fed without a requested read");
		expect_len(&range, bytes)?;
		self.records.extend(bytes.as_chunks::<RECORD_SIZE>().0.iter().map(Record::decode));

		Ok(())
	}
}

/// Opens the volume of an XContent package: reads the header, then runs an [`OpenVolume`].
#[derive(Debug)]
pub struct OpenPackage {
	volume: Option<OpenVolume>,
	requested: bool,
}

impl OpenPackage {
	pub fn new() -> Self {
		Self { volume: None, requested: false }
	}
}

impl Default for OpenPackage {
	fn default() -> Self {
		Self::new()
	}
}

impl Machine for OpenPackage {
	type Output = StfsFileSystem<ReadOnly>;
	type Error = StfsError;

	fn step(&mut self) -> Result<Step<Self::Output>, StfsError> {
		if let Some(volume) = &mut self.volume {
			return volume.step();
		}

		self.requested = true;

		Ok(Step::Read(0..HEADER_READ))
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), StfsError> {
		if let Some(volume) = &mut self.volume {
			return volume.feed(bytes);
		}

		assert!(self.requested, "OpenPackage fed without a requested read");
		expect_len(&(0..HEADER_READ), bytes)?;
		let header = XContentHeader::parse(bytes)?;
		let FileSystem::STFS(descriptor) = header.volume_descriptor else {
			return Err(StfsError::InvalidPackageType);
		};
		let first_table_address = (header.header_size as usize).next_multiple_of(BLOCK_SIZE);
		self.volume = Some(OpenVolume::new(first_table_address, descriptor));

		Ok(())
	}
}

/// Opens a volume: follows the file table's chain through the hash tables, then reads its
/// records.
#[derive(Debug)]
pub struct OpenVolume {
	volume: VolumeState,
	tables: LoadedTables,
	/// The blocks of the file table, once its chain is followed.
	file_table: Option<Vec<BlockNumber>>,
	records: Vec<Option<Entry>>,
	requested: Option<OpenRead>,
}

#[derive(Debug)]
enum OpenRead {
	Table(TableRead),
	Records(Range<u64>),
}

impl OpenVolume {
	pub fn new(first_table_address: usize, descriptor: StfsVolumeDescriptor) -> Self {
		Self {
			volume: VolumeState::new(first_table_address, descriptor),
			tables: LoadedTables::default(),
			file_table: None,
			records: Vec::new(),
			requested: None,
		}
	}

	/// Blocks of the file table that hold records. A reserved last block holds no records the
	/// console reads, only stale bytes.
	fn record_blocks(&self, file_table: &[BlockNumber]) -> usize {
		let overallocated =
			self.volume.descriptor.block_separation & StfsVolumeDescriptor::DIRECTORY_OVERALLOCATED != 0;
		if overallocated { file_table.len().saturating_sub(1) } else { file_table.len() }
	}
}

impl Machine for OpenVolume {
	type Output = StfsFileSystem<ReadOnly>;
	type Error = StfsError;

	fn step(&mut self) -> Result<Step<Self::Output>, StfsError> {
		assert!(self.requested.is_none(), "OpenVolume stepped before the requested read was fed");

		let Some(file_table) = &self.file_table else {
			let allocation = Allocation {
				first_block: self.volume.descriptor.file_table_block_num,
				blocks: usize::from(self.volume.descriptor.file_table_block_count),
				contiguous: false,
			};
			match follow_chain(&self.volume, &self.tables, allocation)? {
				Chain::Complete(blocks) => self.file_table = Some(blocks),
				Chain::Needs(table) => {
					let read = self.tables.next_read(&self.volume, table).expect("a needed table is not loaded");
					self.requested = Some(OpenRead::Table(read));
					return Ok(Step::Read(read.block_range()));
				}
			}
			return self.step();
		};

		let read_blocks = self.records.len() / (BLOCK_SIZE / RECORD_SIZE);
		if let Some(block) = file_table[..self.record_blocks(file_table)].get(read_blocks) {
			let address = self.volume.geometry.data_block_address(*block) as u64;
			let range = address..address + BLOCK_SIZE as u64;
			self.requested = Some(OpenRead::Records(range.clone()));
			return Ok(Step::Read(range));
		}

		let file_table = self.file_table.take().expect("checked above");
		let records = std::mem::take(&mut self.records);
		let tables = std::mem::take(&mut self.tables);

		Ok(Step::Done(StfsFileSystem::from_parts(self.volume.clone(), tables, file_table, records)))
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), StfsError> {
		match self.requested.take().expect("OpenVolume fed without a requested read") {
			OpenRead::Table(read) => {
				expect_len(&read.block_range(), bytes)?;
				self.tables.insert(read, bytes)?;
			}
			OpenRead::Records(range) => {
				expect_len(&range, bytes)?;
				for record in bytes.as_chunks::<RECORD_SIZE>().0 {
					self.records.push(Record::decode(record).map(Entry::from_record));
				}
			}
		}

		Ok(())
	}
}

/// Follows a committed chain through the level-0 tables, loading and checking each table it
/// needs, and returns the chain's blocks in order. Tables it loads stay with the file system
/// for later reads.
#[derive(Debug)]
pub struct ReadChain<'a, A: Access> {
	filesystem: &'a StfsFileSystem<A>,
	allocation: Allocation,
	requested: Option<TableRead>,
}

impl<'a, A: Access> ReadChain<'a, A> {
	fn new(filesystem: &'a StfsFileSystem<A>, allocation: Allocation) -> Self {
		Self { filesystem, allocation, requested: None }
	}
}

impl<A: Access> Machine for ReadChain<'_, A> {
	type Output = Vec<BlockNumber>;
	type Error = StfsError;

	fn step(&mut self) -> Result<Step<Self::Output>, StfsError> {
		assert!(self.requested.is_none(), "ReadChain stepped before the requested read was fed");

		let volume = &self.filesystem.volume;
		let tables = self.filesystem.tables.lock().unwrap_or_else(PoisonError::into_inner);
		let table = match follow_chain(volume, &tables, self.allocation)? {
			Chain::Complete(blocks) => return Ok(Step::Done(blocks)),
			Chain::Needs(table) => table,
		};
		let read = tables.next_read(volume, table).expect("a needed table is not loaded");
		self.requested = Some(read);

		Ok(Step::Read(read.block_range()))
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), StfsError> {
		let read = self.requested.take().expect("ReadChain fed without a requested read");
		expect_len(&read.block_range(), bytes)?;

		self.filesystem.tables.lock().unwrap_or_else(PoisonError::into_inner).insert(read, bytes)
	}
}

/// Reads a file: follows its chain, then reads its blocks, one read per run of physically
/// consecutive blocks.
#[derive(Debug)]
pub struct ReadFile<'a, A: Access> {
	state: Option<FileState<'a, A>>,
}

#[derive(Debug)]
enum FileState<'a, A: Access> {
	Chain { chain: ReadChain<'a, A>, size: usize },
	Data { runs: VecDeque<Range<u64>>, contents: Vec<u8>, requested: Option<Range<u64>> },
	Done(Vec<u8>),
}

impl<A: Access> Machine for ReadFile<'_, A> {
	type Output = Vec<u8>;
	type Error = StfsError;

	fn step(&mut self) -> Result<Step<Self::Output>, StfsError> {
		let state = self.state.as_mut().expect("ReadFile stepped after completion");
		match state {
			FileState::Chain { chain, size } => {
				let blocks = match chain.step()? {
					Step::Read(range) => return Ok(Step::Read(range)),
					Step::Done(blocks) => blocks,
				};
				let size = *size;
				let filesystem = chain.filesystem;
				if blocks.len() * BLOCK_SIZE < size {
					let first = chain.allocation.first_block.0;
					return Err(StfsError::CorruptChain { first, expected: size.div_ceil(BLOCK_SIZE) });
				}
				let runs = data_runs(filesystem, &blocks, size);
				*state = FileState::Data { runs, contents: Vec::with_capacity(size), requested: None };

				self.step()
			}
			FileState::Data { runs, contents, requested } => {
				assert!(requested.is_none(), "ReadFile stepped before the requested read was fed");
				let Some(range) = runs.pop_front() else {
					let contents = std::mem::take(contents);
					self.state = None;
					return Ok(Step::Done(contents));
				};
				*requested = Some(range.clone());

				Ok(Step::Read(range))
			}
			FileState::Done(contents) => {
				let contents = std::mem::take(contents);
				self.state = None;

				Ok(Step::Done(contents))
			}
		}
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), StfsError> {
		match self.state.as_mut().expect("ReadFile fed after completion") {
			FileState::Chain { chain, .. } => chain.feed(bytes),
			FileState::Data { contents, requested, .. } => {
				let range = requested.take().expect("ReadFile fed without a requested read");
				expect_len(&range, bytes)?;
				contents.extend_from_slice(bytes);

				Ok(())
			}
			FileState::Done(_) => panic!("ReadFile fed without a requested read"),
		}
	}
}

/// The reads that cover the first `size` bytes of `blocks`, merging physically consecutive
/// blocks up to [`MAX_READ`] bytes.
fn data_runs<A: Access>(filesystem: &StfsFileSystem<A>, blocks: &[BlockNumber], size: usize) -> VecDeque<Range<u64>> {
	let mut runs: VecDeque<Range<u64>> = VecDeque::new();
	let mut remaining = size;
	for block in blocks {
		if remaining == 0 {
			break;
		}

		let len = BLOCK_SIZE.min(remaining) as u64;
		remaining -= len as usize;
		let address = filesystem.volume.geometry.data_block_address(*block) as u64;
		match runs.back_mut() {
			Some(run) if run.end == address && run.end - run.start + len <= MAX_READ as u64 => run.end += len,
			_ => runs.push_back(address..address + len),
		}
	}

	runs
}

/// What a [`ScanVolume`] checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanSummary {
	/// Hash tables read, each at its active copy.
	pub tables: usize,
	/// Allocated data blocks hashed. Free blocks have no recorded hash.
	pub data_blocks: usize,
}

/// Checks the whole committed volume: every hash table against the hash above it, and every
/// allocated data block against its level-0 entry. A mismatch does not stop the scan. The
/// tables below a mismatched table are found and checked through its stored entries, as the
/// console would read them. The output holds each mismatch as a warning, in the order found.
///
/// The level-0 tables are scanned in order, each after the tables above it, and each followed
/// by its data blocks in one read. Only the tables on the path to the current level-0 table are
/// held.
#[derive(Debug)]
pub struct ScanVolume {
	volume: VolumeState,
	extent: ScanExtent,
	tables: LoadedTables,
	/// The next level-0 table to scan.
	next_table: usize,
	summary: ScanSummary,
	mismatches: Vec<HashMismatch>,
	requested: Option<ScanRead>,
	done: bool,
}

/// How far a [`ScanVolume`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanExtent {
	Whole,
	/// Stop once a mismatch is found, for a check that fails on the first.
	UntilMismatch,
}

#[derive(Debug)]
enum ScanRead {
	Table(TableRead),
	/// The data blocks of a level-0 table, which lie consecutively after it.
	Data {
		table: TableId,
		range: Range<u64>,
	},
}

impl ScanVolume {
	fn new(volume: VolumeState, extent: ScanExtent) -> Self {
		Self {
			volume,
			extent,
			tables: LoadedTables::default(),
			next_table: 0,
			summary: ScanSummary::default(),
			mismatches: Vec::new(),
			requested: None,
			done: false,
		}
	}

	fn data_blocks(&self, table: TableId) -> Range<usize> {
		let first = table.first_block().0;

		first..self.volume.total_blocks().min(first + HASHES_PER_HASH_TABLE)
	}

	fn check_data(&mut self, table: TableId, bytes: &[u8]) {
		let blocks = self.data_blocks(table);
		for (block, data) in blocks.map(BlockNumber).zip(bytes.as_chunks::<BLOCK_SIZE>().0) {
			let (expected, entry) = self.tables.data_entry(block).expect("the scanned table is loaded");
			if entry.state.is_free() {
				continue;
			}

			self.summary.data_blocks += 1;
			let actual = hash_block(data);
			if actual != expected {
				let address = self.volume.geometry.data_block_address(block);
				self.mismatches.push(HashMismatch {
					hashed: HashedBlock::Data { block: block.0 },
					address,
					expected,
					actual,
				});
			}
		}
	}

	/// Drops `table`, whose data blocks are scanned, and each table above it whose last child
	/// it was.
	fn release(&mut self, table: TableId) {
		let level0_tables = table_count(HashTableLevel::First, self.volume.total_blocks());
		let next = TableId { level: HashTableLevel::First, index: self.next_table };
		let next = (self.next_table < level0_tables).then_some(next);
		self.tables.remove(table);
		let mut finished = table;
		while let Some((parent, _)) = finished.parent() {
			if next.is_some_and(|next| TableId::covering(parent.level, next.first_block()) == parent) {
				break;
			}
			self.tables.remove(parent);
			finished = parent;
		}
	}
}

impl Machine for ScanVolume {
	type Output = Checked<ScanSummary, HashMismatch>;
	type Error = StfsError;

	fn step(&mut self) -> Result<Step<Self::Output>, StfsError> {
		assert!(self.requested.is_none(), "ScanVolume stepped before the requested read was fed");
		assert!(!self.done, "ScanVolume stepped after completion");

		let level0_tables = table_count(HashTableLevel::First, self.volume.total_blocks());
		let stopped = self.extent == ScanExtent::UntilMismatch && !self.mismatches.is_empty();
		if self.next_table == level0_tables || stopped {
			self.done = true;
			let mismatches = std::mem::take(&mut self.mismatches);
			return Ok(Step::Done(Checked::new(self.summary, mismatches)));
		}

		let table = TableId { level: HashTableLevel::First, index: self.next_table };
		if let Some(read) = self.tables.next_read(&self.volume, table) {
			self.requested = Some(ScanRead::Table(read));
			return Ok(Step::Read(read.block_range()));
		}

		let blocks = self.data_blocks(table);
		let start = self.volume.geometry.data_block_address(BlockNumber(blocks.start)) as u64;
		let range = start..start + (blocks.len() * BLOCK_SIZE) as u64;
		self.requested = Some(ScanRead::Data { table, range: range.clone() });

		Ok(Step::Read(range))
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), StfsError> {
		match self.requested.take().expect("ScanVolume fed without a requested read") {
			ScanRead::Table(read) => {
				expect_len(&read.block_range(), bytes)?;
				self.summary.tables += 1;
				let actual = hash_block(bytes);
				if actual != read.expected {
					self.mismatches.push(HashMismatch {
						hashed: HashedBlock::Table { level: read.table.level, index: read.table.index },
						address: read.address,
						expected: read.expected,
						actual,
					});
				}
				self.tables.insert_laid_out(read.table, block_of(bytes), read.copy);
			}
			ScanRead::Data { table, range } => {
				expect_len(&range, bytes)?;
				self.check_data(table, bytes);
				self.next_table += 1;
				self.release(table);
			}
		}

		Ok(())
	}
}

/// Reads one copy of a hash table as stored.
#[derive(Debug)]
pub struct ReadTable {
	table: TableId,
	copy: TableCopy,
	address: usize,
	bytes: Option<Box<Block>>,
}

impl ReadTable {
	fn range(&self) -> Range<u64> {
		self.address as u64..(self.address + BLOCK_SIZE) as u64
	}
}

impl Machine for ReadTable {
	type Output = HashTable;
	type Error = StfsError;

	fn step(&mut self) -> Result<Step<Self::Output>, StfsError> {
		let Some(bytes) = self.bytes.take() else {
			return Ok(Step::Read(self.range()));
		};

		Ok(Step::Done(HashTable::new(self.table, self.copy, self.address, bytes)))
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), StfsError> {
		expect_len(&self.range(), bytes)?;
		self.bytes = Some(block_of(bytes));

		Ok(())
	}
}

fn first_mismatch(scan: Checked<ScanSummary, HashMismatch>) -> Result<(), StfsError> {
	let (_, mismatches) = scan.into_parts();
	match mismatches.into_iter().next() {
		Some(mismatch) => Err(StfsError::HashMismatch(mismatch)),
		None => Ok(()),
	}
}

fn block_of(bytes: &[u8]) -> Box<Block> {
	let mut block = Box::new([0u8; BLOCK_SIZE]);
	block.copy_from_slice(bytes);
	block
}
