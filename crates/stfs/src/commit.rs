//! Writing the staged changes of a [`StfsFileSystem`] to its package.
//!
//! A commit runs in two phases. It first reads, through [`Effect::Read`], the hash tables and
//! file table blocks it needs, checking each against the hash above it. It then plans where
//! every staged file goes and writes only what changed:
//!
//! - A replaced file keeps the blocks of its chain that its new contents fill. A file that
//!   shrinks frees the rest of its chain; one that grows, and a new file, takes blocks freed by
//!   this commit first, then free blocks of the volume, then blocks appended to the volume.
//!   Existing blocks never move, since every block and table has a fixed position.
//! - A moved, renamed or removed entry rewrites its 0x40-byte directory record only.
//! - Hash tables are rewritten in place (in their active copy) from the changed entries up to
//!   the top table; a table whose bytes come out unchanged is not written.
//!
//! Data blocks are written whole, with the bytes after the end of a file zero. The data, the
//! records and the tables are written before a final [`Effect::Flush`]. The new volume
//! descriptor is the output; the XContent header that holds it is written by the caller.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::ops::Range;

use xenon_io::Effect;
use xenon_io::ReadAt;
use xenon_io::SharedBytes;
use xenon_io::WriteAt;
use xenon_io::WriteMachine;
use xenon_io::access::ReadWrite;

use crate::error::HashMismatch;
use crate::error::HashedBlock;
use crate::error::StfsError;
use crate::fs::Entry;
use crate::fs::FileData;
use crate::fs::Node;
use crate::fs::StfsFileSystem;
use crate::fs::StoredFile;
use crate::geometry::Geometry;
use crate::geometry::HASH_TABLE_LEVELS;
use crate::geometry::INITIALIZED_BLOCKS_OFFSET;
use crate::geometry::MAX_BLOCKS;
use crate::geometry::TableCopy;
use crate::geometry::TableId;
use crate::geometry::blocks_per_table;
use crate::geometry::table_count;
use crate::geometry::top_level;
use crate::header::StfsVolumeDescriptor;
use crate::record::RECORD_SIZE;
use crate::record::RECORDS_PER_BLOCK;
use crate::record::Record;
use crate::table::Allocation;
use crate::table::Block;
use crate::table::BlockState;
use crate::table::Chain;
use crate::table::DataEntry;
use crate::table::END_OF_CHAIN;
use crate::table::LoadedTables;
use crate::table::TableEntry;
use crate::table::TableRead;
use crate::table::VolumeState;
use crate::table::entry_info;
use crate::table::follow_chain;
use crate::table::free_counts;
use crate::table::hash_block;
use crate::table::set_entry_hash;
use crate::table::set_entry_info;
use crate::types::BLOCK_SIZE;
use crate::types::BlockNumber;
use crate::types::HASHES_PER_HASH_TABLE;
use crate::types::HashTableLevel;
use crate::types::Sha1Digest;
use crate::types::StfsFormat;

impl StfsFileSystem<ReadWrite> {
	/// A machine that writes the staged changes to the package; see the module documentation.
	/// The file system is unchanged until [`StfsFileSystem::apply_commit`] takes the machine's
	/// output.
	pub fn committer(&self) -> StfsCommit {
		StfsCommit {
			volume: self.volume.clone(),
			file_table: self.file_table.clone(),
			base: self.base.clone(),
			entries: self.entries.clone(),
			released: self.released.clone(),
			tables: self.loaded_tables(),
			blocks: BTreeMap::new(),
			needs: VecDeque::new(),
			pending: None,
			state: State::Planning,
		}
	}

	/// Makes the state a [`StfsCommit`] wrote the committed state, so the file system describes
	/// the package as written.
	pub fn apply_commit(&mut self, committed: &StfsCommitted) {
		self.apply(committed.state.clone());
	}

	/// The committed volume, as the commit that wrote it returned it.
	pub fn committed(&self) -> StfsCommitted {
		let descriptor = self.volume.descriptor.clone();
		let state = CommittedState {
			geometry: self.volume.geometry,
			descriptor: descriptor.clone(),
			file_table: self.file_table.clone(),
			entries: self.base.clone(),
		};

		StfsCommitted { descriptor, volume_len: self.volume_len(), state }
	}

	/// Gives a volume that holds no blocks `format`, which moves nothing. A volume with blocks
	/// changes format by a relayout; see [`StfsFileSystem::relayouter`].
	pub fn set_empty_format(&mut self, format: StfsFormat) -> Result<(), StfsError> {
		let blocks = self.volume.total_blocks();
		if blocks != 0 {
			return Err(StfsError::VolumeNotEmpty { blocks });
		}

		self.volume = VolumeState {
			geometry: Geometry { format, ..self.volume.geometry },
			descriptor: StfsVolumeDescriptor::empty(format),
		};

		Ok(())
	}

	/// Writes the staged changes to `source`, the package, and makes them the committed state.
	pub fn commit<S>(&mut self, source: &S) -> Result<StfsCommitted, StfsError>
	where
		S: ReadAt + WriteAt,
	{
		let committed = xenon_io::drive_write(self.committer(), source)?;
		self.apply_commit(&committed);

		Ok(committed)
	}

	pub async fn commit_async<S>(&mut self, source: &S) -> Result<StfsCommitted, StfsError>
	where
		S: xenon_io::AsyncReadAt + xenon_io::AsyncWriteAt,
	{
		let committed = xenon_io::drive_write_async(self.committer(), source).await?;
		self.apply_commit(&committed);

		Ok(committed)
	}
}

/// What a commit wrote.
#[derive(Debug, Clone)]
pub struct StfsCommitted {
	/// The descriptor to store in the package header.
	pub descriptor: StfsVolumeDescriptor,
	/// Bytes of the package from the first hash table to the end of the volume.
	pub volume_len: u64,
	pub(crate) state: CommittedState,
}

#[derive(Debug, Clone)]
pub(crate) struct CommittedState {
	pub(crate) geometry: Geometry,
	pub(crate) descriptor: StfsVolumeDescriptor,
	pub(crate) file_table: Vec<BlockNumber>,
	pub(crate) entries: Vec<Option<Entry>>,
}

/// Writes the staged changes of a file system; see the module documentation.
#[derive(Debug)]
pub struct StfsCommit {
	volume: VolumeState,
	file_table: Vec<BlockNumber>,
	base: Vec<Option<Entry>>,
	entries: Vec<Option<Entry>>,
	released: Vec<Allocation>,

	tables: LoadedTables,
	/// Committed file table blocks, as read.
	blocks: BTreeMap<BlockNumber, Box<Block>>,
	needs: VecDeque<Need>,
	pending: Option<PendingRead>,
	state: State,
}

#[derive(Debug)]
enum State {
	Planning,
	Writing { writes: VecDeque<PendingWrite>, current: Option<PendingWrite>, committed: Box<StfsCommitted> },
	Finished(Option<Box<StfsCommitted>>),
}

/// A read the plan waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
	Table(TableId),
	/// A committed file table block, to patch some of its records.
	Block(BlockNumber),
}

#[derive(Debug, Clone, Copy)]
enum PendingRead {
	Table(TableRead),
	Block { block: BlockNumber, address: usize, expected: Sha1Digest },
}

impl PendingRead {
	fn range(&self) -> Range<u64> {
		let address = match self {
			Self::Table(read) => read.address,
			Self::Block { address, .. } => *address,
		};

		address as u64..(address + BLOCK_SIZE) as u64
	}
}

#[derive(Debug)]
pub(crate) enum PendingWrite {
	Owned { offset: usize, data: Box<[u8]> },
	Shared { offset: usize, data: SharedBytes, range: Range<usize> },
	Flush,
	SetLen(u64),
}

impl PendingWrite {
	pub(crate) fn effect<T>(&self) -> Effect<'_, T> {
		match self {
			Self::Owned { offset, data } => Effect::Write { offset: *offset as u64, data },
			Self::Shared { offset, data, range } => {
				Effect::Write { offset: *offset as u64, data: &data[range.clone()] }
			}
			Self::Flush => Effect::Flush,
			Self::SetLen(len) => Effect::SetLen(*len),
		}
	}
}

/// Where the planned changes go, once every read they depend on is done.
#[derive(Debug)]
struct Plan {
	entries: Vec<Option<Entry>>,
	file_table: Vec<BlockNumber>,
	/// Staged contents and the blocks they fill.
	files: Vec<(SharedBytes, Vec<BlockNumber>)>,
	changed_records: BTreeSet<usize>,
	/// File table blocks written whole: new blocks, and a reserved block that now holds records.
	whole_blocks: BTreeSet<usize>,
	/// The last file table block stays reserved.
	keeps_reservation: bool,
	level0: BTreeMap<BlockNumber, Level0Change>,
	new_total: usize,
	/// Blocks that were free before and are now allocated.
	consumed_free: usize,
	/// Blocks that were allocated before and are now free.
	freed: usize,
}

#[derive(Debug, Clone, Copy)]
enum Level0Change {
	Allocated { next: u32, hash: HashSource },
	Freed,
}

#[derive(Debug, Clone, Copy)]
enum HashSource {
	File {
		file: usize,
		index: usize,
	},
	FileTable {
		index: usize,
	},
	/// The block's data does not change.
	Keep,
}

enum Planned {
	Needs(Vec<Need>),
	Ready(Plan),
}

impl StfsCommit {
	/// Whether the machine has issued every write, so the next step gives its output.
	pub fn is_finished(&self) -> bool {
		match &self.state {
			State::Planning => false,
			State::Writing { writes, .. } => writes.is_empty(),
			State::Finished(output) => output.is_some(),
		}
	}

	/// The output of a finished machine; see [`StfsCommit::is_finished`].
	pub fn take_output(&mut self) -> StfsCommitted {
		self.finish_writes();
		let State::Finished(output) = &mut self.state else {
			panic!("the commit has writes left");
		};

		*output.take().expect("the output is taken once")
	}

	fn finish_writes(&mut self) {
		if !matches!(&self.state, State::Writing { writes, .. } if writes.is_empty()) {
			return;
		}

		let State::Writing { committed, .. } = std::mem::replace(&mut self.state, State::Finished(None)) else {
			unreachable!("matched Writing");
		};
		self.state = State::Finished(Some(committed));
	}

	/// The index of the file table's reserved last block, whose records the console does not
	/// read.
	fn reserved_file_table_block(&self) -> Option<usize> {
		let overallocated =
			self.volume.descriptor.block_separation & StfsVolumeDescriptor::DIRECTORY_OVERALLOCATED != 0;

		self.file_table.len().checked_sub(1).filter(|_| overallocated)
	}

	/// The next read the plan needs, or `None` once it needs none.
	fn next_read(&mut self) -> Result<Option<PendingRead>, StfsError> {
		loop {
			if self.needs.is_empty() {
				match self.plan()? {
					Planned::Ready(_) => return Ok(None),
					Planned::Needs(needs) => self.needs = needs.into(),
				}
			}

			let need = *self.needs.front().expect("a need is queued");
			let table = match need {
				Need::Table(table) => table,
				Need::Block(block) if self.blocks.contains_key(&block) => {
					self.needs.pop_front();
					continue;
				}
				Need::Block(block) => TableId::covering(HashTableLevel::First, block),
			};

			if let Some(read) = self.tables.next_read(&self.volume, table) {
				return Ok(Some(PendingRead::Table(read)));
			}

			let Need::Block(block) = need else {
				self.needs.pop_front();
				continue;
			};
			let (expected, _) = self.tables.data_entry(block).expect("the block's table is loaded");
			let address = self.volume.geometry.data_block_address(block);

			return Ok(Some(PendingRead::Block { block, address, expected }));
		}
	}

	fn plan(&self) -> Result<Planned, StfsError> {
		let volume = &self.volume;
		let old_total = volume.total_blocks();
		let mut needs = Vec::new();

		// Chains of removed files, and of replaced files, whose blocks are freed or reused.
		let chains = |allocation: Allocation, needs: &mut Vec<Need>| -> Result<Option<Vec<BlockNumber>>, StfsError> {
			match follow_chain(volume, &self.tables, allocation)? {
				Chain::Complete(blocks) => Ok(Some(blocks)),
				Chain::Needs(table) => {
					needs.push(Need::Table(table));
					Ok(None)
				}
			}
		};
		let mut released = Vec::new();
		for allocation in &self.released {
			released.extend(chains(*allocation, &mut needs)?);
		}
		let mut staged = Vec::new();
		for (index, entry) in self.entries.iter().enumerate() {
			let Some(Entry { node: Node::File { data: FileData::Staged { contents, previous }, .. }, .. }) = entry
			else {
				continue;
			};
			let previous = match previous {
				Some(allocation) => chains(*allocation, &mut needs)?,
				None => Some(Vec::new()),
			};
			staged.push((index, contents.clone(), previous));
		}
		if !needs.is_empty() {
			return Ok(Planned::Needs(needs));
		}

		let mut used = HashSet::new();
		let mut pool = BTreeSet::new();
		let mut files = Vec::with_capacity(staged.len());
		for blocks in &released {
			for block in blocks {
				if !used.insert(*block) {
					return Err(StfsError::CorruptChain { first: blocks[0].0, expected: blocks.len() });
				}
				pool.insert(*block);
			}
		}
		for (index, contents, previous) in staged {
			let previous = previous.expect("every chain is complete");
			for block in &previous {
				if !used.insert(*block) {
					return Err(StfsError::CorruptChain { first: previous[0].0, expected: previous.len() });
				}
			}
			let needed = contents.len().div_ceil(BLOCK_SIZE);
			let kept = needed.min(previous.len());
			pool.extend(&previous[kept..]);
			files.push((index, contents, previous[..kept].to_vec(), needed));
		}
		let freed_before = pool.len();

		// The file table keeps its blocks and grows to hold every record. A table whose last
		// block is reserved, beyond the records the console reads, keeps the reservation while
		// the records fit before it; otherwise the reserved block is written whole as records.
		let records = self.entries.iter().rposition(Option::is_some).map_or(0, |last| last + 1);
		let record_blocks = records.div_ceil(RECORDS_PER_BLOCK);
		let reserved = self.reserved_file_table_block();
		let keeps_reservation = reserved.is_some_and(|reserved| record_blocks <= reserved);
		let file_table_len = self.file_table.len().max(record_blocks).max(1);
		let mut whole_blocks: BTreeSet<usize> = (self.file_table.len()..file_table_len).collect();
		if let Some(reserved) = reserved
			&& !keeps_reservation
		{
			whole_blocks.insert(reserved);
		}
		let demand = (file_table_len - self.file_table.len())
			+ files.iter().map(|(_, _, kept, needed)| needed - kept.len()).sum::<usize>();

		// Free blocks of the volume, when the blocks freed here do not cover the demand.
		let mut consumed_free = 0;
		let mut free = Vec::new();
		if demand > pool.len() && volume.descriptor.unallocated_block_count > 0 {
			let wanted = demand - pool.len();
			for index in 0..table_count(HashTableLevel::First, old_total) {
				let table = TableId { level: HashTableLevel::First, index };
				let Some(loaded) = self.tables.get(table) else {
					return Ok(Planned::Needs(vec![Need::Table(table)]));
				};
				let first = table.first_block().0;
				for slot in 0..HASHES_PER_HASH_TABLE.min(old_total - first) {
					let block = BlockNumber(first + slot);
					let state = DataEntry::from_info(entry_info(&loaded.bytes, slot)).state;
					if state.is_free() && !used.contains(&block) {
						free.push(block);
					}
				}
				if free.len() >= wanted {
					break;
				}
			}
			free.truncate(wanted);
			consumed_free = free.len();
		}

		let appended = demand.saturating_sub(pool.len() + free.len());
		let new_total = old_total + appended;
		if new_total > MAX_BLOCKS {
			return Err(StfsError::VolumeFull { required: new_total, limit: MAX_BLOCKS });
		}
		let mut supply = pool.into_iter().chain(free).chain((old_total..new_total).map(BlockNumber));

		let mut file_table = self.file_table.clone();
		while file_table.len() < file_table_len {
			file_table.push(supply.next().expect("the supply covers the demand"));
		}
		let mut entries = self.entries.clone();
		let mut placed = Vec::with_capacity(files.len());
		for (index, contents, mut blocks, needed) in files {
			while blocks.len() < needed {
				blocks.push(supply.next().expect("the supply covers the demand"));
			}
			let entry = entries[index].as_mut().expect("a staged file has an entry");
			let contiguous = !blocks.is_empty() && blocks.windows(2).all(|pair| pair[1].0 == pair[0].0 + 1);
			let stored = StoredFile {
				first_block: blocks.first().copied().unwrap_or(BlockNumber(0)),
				valid_blocks: blocks.len() as u32,
				allocation_blocks: blocks.len() as u32,
				contiguous,
			};
			entry.node = Node::File { size: contents.len() as u32, data: FileData::Stored(stored) };
			placed.push((contents, blocks));
		}
		let unassigned: Vec<BlockNumber> = supply.take_while(|block| block.0 < old_total).collect();
		let freed = unassigned.len();
		debug_assert!(freed <= freed_before);

		let mut changed_records = BTreeSet::new();
		for slot in 0..file_table_len * RECORDS_PER_BLOCK {
			let record = |entries: &[Option<Entry>]| {
				Record::encode(entries.get(slot).and_then(Option::as_ref).and_then(Entry::record).as_ref())
			};
			if record(&self.base) != record(&entries) {
				changed_records.insert(slot);
				let block = slot / RECORDS_PER_BLOCK;
				let patched = block < self.file_table.len() && !whole_blocks.contains(&block);
				if patched && !self.blocks.contains_key(&self.file_table[block]) {
					needs.push(Need::Block(self.file_table[block]));
				}
			}
		}

		let mut level0 = BTreeMap::new();
		let mut chain_changes = |blocks: &[BlockNumber], hash: &dyn Fn(usize) -> HashSource| {
			for (position, block) in blocks.iter().enumerate() {
				let next = blocks.get(position + 1).map_or(END_OF_CHAIN, |next| next.0 as u32);
				level0.insert(*block, Level0Change::Allocated { next, hash: hash(position) });
			}
		};
		for (file, (_, blocks)) in placed.iter().enumerate() {
			chain_changes(blocks, &|index| HashSource::File { file, index });
		}
		let changed_blocks: BTreeSet<usize> =
			changed_records.iter().map(|slot| slot / RECORDS_PER_BLOCK).chain(whole_blocks.iter().copied()).collect();
		let first_new = self.file_table.len();
		let file_table_hashes = |index: usize| {
			if index >= first_new || changed_blocks.contains(&index) {
				HashSource::FileTable { index }
			} else {
				HashSource::Keep
			}
		};
		// New file table blocks, those whose records change, and the old last block when the
		// table grows, since its next link changes.
		for index in 0..file_table.len() {
			let relinked = index + 1 == first_new && file_table.len() > first_new;
			if index < first_new && !changed_blocks.contains(&index) && !relinked {
				continue;
			}
			let next = file_table.get(index + 1).map_or(END_OF_CHAIN, |next| next.0 as u32);
			level0.insert(file_table[index], Level0Change::Allocated { next, hash: file_table_hashes(index) });
		}
		for block in &unassigned {
			level0.insert(*block, Level0Change::Freed);
		}

		// Every table that changes, and above it every table up to the new top.
		let Some(new_top) = top_level(new_total) else {
			return Err(StfsError::VolumeFull { required: new_total, limit: MAX_BLOCKS });
		};
		let mut touched_tables: BTreeSet<TableId> =
			level0.keys().map(|block| TableId::covering(HashTableLevel::First, *block)).collect();
		for level in &HASH_TABLE_LEVELS[..new_top as usize] {
			let parents: Vec<TableId> = touched_tables
				.iter()
				.filter(|table| table.level == *level)
				.map(|table| table.parent().expect("a table below the top has a parent").0)
				.collect();
			touched_tables.extend(parents);
		}
		if let Some(old_top) = volume.top_table()
			&& old_top.level < new_top
		{
			touched_tables.insert(old_top);
		}
		for table in touched_tables {
			if volume.has_table(table) && self.tables.get(table).is_none() {
				needs.push(Need::Table(table));
			}
		}

		if !needs.is_empty() {
			return Ok(Planned::Needs(needs));
		}

		Ok(Planned::Ready(Plan {
			entries,
			file_table,
			files: placed,
			changed_records,
			whole_blocks,
			keeps_reservation,
			level0,
			new_total,
			consumed_free,
			freed,
		}))
	}

	/// The writes of `plan` and the state they leave.
	fn build(&mut self, plan: Plan) -> Result<State, StfsError> {
		let geometry = self.volume.geometry;
		let mut writes = VecDeque::new();

		let mut file_hashes = Vec::with_capacity(plan.files.len());
		for (contents, blocks) in &plan.files {
			file_hashes.push(write_file(&mut writes, geometry, contents, blocks));
		}

		let mut file_table_hashes = BTreeMap::new();
		for (index, block) in plan.file_table.iter().enumerate() {
			let slots = index * RECORDS_PER_BLOCK..(index + 1) * RECORDS_PER_BLOCK;
			let existing = index < self.file_table.len() && !plan.whole_blocks.contains(&index);
			if existing && !plan.changed_records.iter().any(|slot| slots.contains(slot)) {
				continue;
			}

			let mut bytes = match self.blocks.get(block) {
				Some(bytes) if existing => bytes.clone(),
				_ => Box::new([0u8; BLOCK_SIZE]),
			};
			let address = geometry.data_block_address(*block);
			for slot in slots.clone() {
				if existing && !plan.changed_records.contains(&slot) {
					continue;
				}
				let record =
					Record::encode(plan.entries.get(slot).and_then(Option::as_ref).and_then(Entry::record).as_ref());
				let offset = (slot - slots.start) * RECORD_SIZE;
				bytes[offset..offset + RECORD_SIZE].copy_from_slice(&record);
				if existing {
					writes.push_back(PendingWrite::Owned { offset: address + offset, data: Box::new(record) });
				}
			}
			file_table_hashes.insert(index, hash_block(bytes.as_slice()));
			if !existing {
				writes.push_back(PendingWrite::Owned { offset: address, data: bytes });
			}
		}

		let (top_hash, top_copy) = self.write_tables(&mut writes, &plan, &file_hashes, &file_table_hashes);

		let mut descriptor = self.volume.descriptor.clone();
		descriptor.block_separation = match top_copy {
			TableCopy::First => descriptor.block_separation & !StfsVolumeDescriptor::ROOT_ACTIVE_INDEX,
			TableCopy::Second => descriptor.block_separation | StfsVolumeDescriptor::ROOT_ACTIVE_INDEX,
		};
		if !plan.keeps_reservation {
			descriptor.block_separation &= !StfsVolumeDescriptor::DIRECTORY_OVERALLOCATED;
		}
		// The per-directory index ranges recorded for a read-only volume no longer hold once
		// records change; without the flag, the console scans the whole file table.
		if !plan.changed_records.is_empty() || !plan.whole_blocks.is_empty() {
			descriptor.block_separation &= !StfsVolumeDescriptor::DIRECTORY_INDEX_BOUNDS_VALID;
		}
		descriptor.file_table_block_count = plan.file_table.len() as u16;
		descriptor.file_table_block_num = plan.file_table[0];
		descriptor.top_hash_table_hash = top_hash;
		descriptor.allocated_block_count = plan.new_total as u32;
		descriptor.unallocated_block_count =
			(descriptor.unallocated_block_count as usize + plan.freed - plan.consumed_free) as u32;

		writes.push_back(PendingWrite::Flush);
		let state = CommittedState {
			geometry,
			descriptor: descriptor.clone(),
			file_table: plan.file_table,
			entries: plan.entries,
		};
		let committed = StfsCommitted { descriptor, volume_len: geometry.volume_len(plan.new_total) as u64, state };

		Ok(State::Writing { writes, current: None, committed: Box::new(committed) })
	}

	/// Applies the level-0 changes to the tables, rehashes every table above them, queues the
	/// writes of the tables whose bytes changed, and returns the top table's hash and copy.
	fn write_tables(
		&self,
		writes: &mut VecDeque<PendingWrite>,
		plan: &Plan,
		file_hashes: &[Vec<Sha1Digest>],
		file_table_hashes: &BTreeMap<usize, Sha1Digest>,
	) -> (Sha1Digest, TableCopy) {
		let volume = &self.volume;
		let geometry = volume.geometry;
		let new_top = top_level(plan.new_total).expect("the plan checked the volume size");
		let mut working: BTreeMap<TableId, WorkingTable> = BTreeMap::new();
		for (block, change) in &plan.level0 {
			let slot = block.0 % HASHES_PER_HASH_TABLE;
			let target = working_table(&mut working, &self.tables, TableId::covering(HashTableLevel::First, *block));
			let mut entry = DataEntry::from_info(entry_info(&target.bytes, slot));
			match change {
				Level0Change::Allocated { next, hash } => {
					let hash = match hash {
						HashSource::File { file, index } => Some(file_hashes[*file][*index]),
						HashSource::FileTable { index } => Some(file_table_hashes[index]),
						HashSource::Keep => None,
					};
					if let Some(hash) = hash {
						set_entry_hash(&mut target.bytes, slot, hash);
					}
					entry.state = BlockState::Allocated;
					entry.next = *next;
				}
				Level0Change::Freed => entry.state = BlockState::Free,
			}
			set_entry_info(&mut target.bytes, slot, entry.info());
		}
		if let Some(old_top) = volume.top_table()
			&& old_top.level < new_top
		{
			working_table(&mut working, &self.tables, old_top);
		}

		let mut top = None;
		for level in &HASH_TABLE_LEVELS[..=new_top as usize] {
			let tables: Vec<TableId> = working.keys().filter(|table| table.level == *level).copied().collect();
			for id in tables {
				let first_block = id.first_block().0;
				let covered = (plan.new_total - first_block).min(blocks_per_table(id.level));
				if id.level != HashTableLevel::First {
					working.get_mut(&id).expect("listed").bytes
						[INITIALIZED_BLOCKS_OFFSET..INITIALIZED_BLOCKS_OFFSET + 4]
						.copy_from_slice(&(covered as u32).to_be_bytes());
				}

				let current = &working[&id];
				let hash = hash_block(current.bytes.as_slice());
				let copy = current.copy;
				let counts = free_counts(id.level, &current.bytes, covered);
				let unchanged = current.original == Some(hash);
				if !unchanged {
					writes.push_back(PendingWrite::Owned {
						offset: geometry.table_address(id, copy),
						data: current.bytes.clone(),
					});
					if current.original.is_none() && volume.format() == StfsFormat::ReadWrite {
						writes.push_back(PendingWrite::Owned {
							offset: geometry.table_address(id, TableCopy::Second),
							data: Box::new([0u8; BLOCK_SIZE]),
						});
					}
				}

				if id.level == new_top {
					top = Some((hash, copy));
					continue;
				}
				let (parent, slot) = id.parent().expect("a table below the top has a parent");
				let parent = working_table(&mut working, &self.tables, parent);
				set_entry_hash(&mut parent.bytes, slot, hash);
				let entry = TableEntry { writeable: false, copy, counts };
				set_entry_info(&mut parent.bytes, slot, entry.info());
			}
		}

		match top {
			Some(top) => top,
			None => {
				// Nothing below the top changed.
				(volume.descriptor.top_hash_table_hash, volume.top_copy())
			}
		}
	}
}

/// The working copy of `id`: the committed table as read, or an empty new one.
fn working_table<'a>(
	working: &'a mut BTreeMap<TableId, WorkingTable>,
	tables: &LoadedTables,
	id: TableId,
) -> &'a mut WorkingTable {
	working.entry(id).or_insert_with(|| match tables.get(id) {
		Some(loaded) => WorkingTable {
			bytes: loaded.bytes.clone(),
			copy: loaded.copy,
			original: Some(hash_block(loaded.bytes.as_slice())),
		},
		None => WorkingTable { bytes: Box::new([0u8; BLOCK_SIZE]), copy: TableCopy::First, original: None },
	})
}

#[derive(Debug)]
struct WorkingTable {
	bytes: Box<Block>,
	copy: TableCopy,
	/// The hash of the committed table, or `None` for a new one.
	original: Option<Sha1Digest>,
}

/// Queues the writes of `contents` over `blocks` and returns the hash of each block. Blocks
/// that follow each other in the package are written together straight from `contents`; the
/// last block is padded with zeros.
fn write_file(
	writes: &mut VecDeque<PendingWrite>,
	geometry: crate::geometry::Geometry,
	contents: &SharedBytes,
	blocks: &[BlockNumber],
) -> Vec<Sha1Digest> {
	let mut hashes = Vec::with_capacity(blocks.len());
	let mut run: Option<(usize, Range<usize>)> = None;
	for (index, block) in blocks.iter().enumerate() {
		let start = index * BLOCK_SIZE;
		let end = (start + BLOCK_SIZE).min(contents.len());
		let address = geometry.data_block_address(*block);
		let chunk = &contents[start..end];

		if chunk.len() < BLOCK_SIZE {
			let mut padded = Box::new([0u8; BLOCK_SIZE]);
			padded[..chunk.len()].copy_from_slice(chunk);
			hashes.push(hash_block(padded.as_slice()));
			flush_run(writes, contents, run.take());
			writes.push_back(PendingWrite::Owned { offset: address, data: padded });
			continue;
		}

		hashes.push(hash_block(chunk));
		run = match run.take() {
			Some((run_address, range)) if run_address + range.len() == address => Some((run_address, range.start..end)),
			previous => {
				flush_run(writes, contents, previous);
				Some((address, start..end))
			}
		};
	}
	flush_run(writes, contents, run);

	hashes
}

fn flush_run(writes: &mut VecDeque<PendingWrite>, contents: &SharedBytes, run: Option<(usize, Range<usize>)>) {
	if let Some((offset, range)) = run {
		writes.push_back(PendingWrite::Shared { offset, data: contents.clone(), range });
	}
}

impl WriteMachine for StfsCommit {
	type Output = StfsCommitted;
	type Error = StfsError;

	fn step(&mut self) -> Result<Effect<'_, StfsCommitted>, StfsError> {
		if matches!(self.state, State::Planning) {
			if let Some(read) = self.next_read()? {
				let range = read.range();
				self.pending = Some(read);
				return Ok(Effect::Read(range));
			}

			let Planned::Ready(plan) = self.plan()? else {
				unreachable!("every read the plan needs is done");
			};
			self.state = self.build(plan)?;
		}

		self.finish_writes();
		match &mut self.state {
			State::Planning => unreachable!("planned above"),
			State::Writing { writes, current, .. } => {
				*current = writes.pop_front();
				Ok(current.as_ref().expect("a write is queued").effect())
			}
			State::Finished(output) => {
				Ok(Effect::Done(*output.take().expect("the commit was stepped after it finished")))
			}
		}
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), StfsError> {
		let read = self.pending.take().expect("a read was requested");
		let range = read.range();
		xenon_io::expect_len(&range, bytes)?;

		match read {
			PendingRead::Table(read) => {
				self.tables.insert(read, bytes)?;
			}
			PendingRead::Block { block, address, expected } => {
				let actual = hash_block(bytes);
				if actual != expected {
					return Err(StfsError::HashMismatch(HashMismatch {
						hashed: HashedBlock::Data { block: block.0 },
						address,
						expected,
						actual,
					}));
				}
				let mut data = Box::new([0u8; BLOCK_SIZE]);
				data.copy_from_slice(bytes);
				self.blocks.insert(block, data);
			}
		}

		Ok(())
	}
}
