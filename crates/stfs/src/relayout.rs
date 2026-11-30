//! Laying a committed volume out again, in place: in the other format, or compacted.
//!
//! Every block's position depends on the volume's format, so a change of format moves every data
//! block and rebuilds every hash table. A volume laid out read-only is compacted: its allocated
//! blocks are renumbered in order and its free blocks dropped, since a volume the console never
//! writes has no use for them. A volume laid out read-write keeps its block numbers, and its
//! free blocks for the console to allocate.
//!
//! Blocks move in an order that never overwrites a block still to be moved: compacting and
//! becoming read-only move every block toward the start of the volume, so blocks move in
//! ascending order; becoming read-write moves every block toward the end, so they move in
//! descending order. Every read that can fail a check comes before the first write: the old
//! hash tables, and the file table blocks, which are checked against their level-0 entries and
//! patched in memory with the new first block of each renumbered file. Other data blocks keep
//! their contents and hashes. The new tables follow the moves, and the source is cut or
//! extended to the new end of the volume.
//!
//! A relayout writes most of the package and cannot be undone part way. Relay out a copy when
//! the original must survive a failure.

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::marker::PhantomData;
use std::sync::Mutex;
use std::sync::PoisonError;

use xenon_io::Effect;
use xenon_io::WriteMachine;
use xenon_io::access::ReadWrite;

use crate::commit::PendingWrite;
use crate::error::HashMismatch;
use crate::error::HashedBlock;
use crate::error::StfsError;
use crate::fs::Entry;
use crate::fs::FileData;
use crate::fs::Node;
use crate::fs::StfsFileSystem;
use crate::geometry::Geometry;
use crate::geometry::HASH_TABLE_LEVELS;
use crate::geometry::INITIALIZED_BLOCKS_OFFSET;
use crate::geometry::TableCopy;
use crate::geometry::TableId;
use crate::geometry::blocks_per_table;
use crate::geometry::table_count;
use crate::geometry::top_level;
use crate::header::StfsVolumeDescriptor;
use crate::record::RECORD_SIZE;
use crate::record::RECORDS_PER_BLOCK;
use crate::table::Allocation;
use crate::table::Block;
use crate::table::BlockState;
use crate::table::DataEntry;
use crate::table::END_OF_CHAIN;
use crate::table::LoadedTables;
use crate::table::TableEntry;
use crate::table::TableRead;
use crate::table::VolumeState;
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

/// Offset in a directory record of its first block number.
const FIRST_BLOCK_OFFSET: usize = 0x2F;

impl StfsFileSystem<ReadWrite> {
	/// A machine that lays the committed volume out again in `format`, compacted when `format`
	/// is read-only; see the module documentation. Staged changes are kept, with the block
	/// numbers they refer to renumbered, for a commit after the relayout.
	pub fn relayouter(&self, format: StfsFormat) -> StfsRelayout {
		StfsRelayout {
			filesystem: self.clone(),
			format,
			tables: self.loaded_tables(),
			file_table_blocks: Vec::new(),
			check_only: false,
			pending: None,
			state: State::Loading,
		}
	}

	/// A machine that reads and checks everything a relayout in `format` reads, and writes
	/// nothing. Its output is the file system, keeping the tables it read for a commit. Run it
	/// before a commit that a relayout follows, so that the relayout cannot fail on a check after
	/// the commit has written.
	pub fn relayout_checker(&self, format: StfsFormat) -> StfsRelayout {
		StfsRelayout { check_only: true, ..self.relayouter(format) }
	}

	/// Lays the committed volume of `source` out again in `format`; see
	/// [`StfsFileSystem::relayouter`].
	pub fn relayout<S>(&mut self, source: &S, format: StfsFormat) -> Result<(), StfsError>
	where
		S: xenon_io::ReadAt + xenon_io::WriteAt,
	{
		*self = xenon_io::drive_write(self.relayouter(format), source)?;

		Ok(())
	}

	pub async fn relayout_async<S>(&mut self, source: &S, format: StfsFormat) -> Result<(), StfsError>
	where
		S: xenon_io::AsyncReadAt + xenon_io::AsyncWriteAt,
	{
		*self = xenon_io::drive_write_async(self.relayouter(format), source).await?;

		Ok(())
	}

	/// Whether the volume needs a relayout to be in `format`, and compacted if `compact`.
	pub fn needs_relayout(&self, format: StfsFormat, compact: bool) -> bool {
		format != self.format() || (compact && self.descriptor().unallocated_block_count > 0)
	}
}

/// Moves a committed volume to a new layout; see the module documentation.
#[derive(Debug)]
pub struct StfsRelayout {
	filesystem: StfsFileSystem<ReadWrite>,
	format: StfsFormat,
	/// The old volume's tables, as read.
	tables: LoadedTables,
	/// The file table blocks read so far, in chain order; patched once planned.
	file_table_blocks: Vec<Box<Block>>,
	/// Finish once planned, without writing.
	check_only: bool,
	pending: Option<Read>,
	state: State,
}

#[derive(Debug, Clone, Copy)]
enum Read {
	Table(TableRead),
	FileTable { block: BlockNumber, address: usize },
}

#[derive(Debug)]
enum State {
	Loading,
	Moving(Box<Moving>),
	Writing { writes: VecDeque<PendingWrite>, current: Option<PendingWrite>, output: Box<StfsFileSystem<ReadWrite>> },
	Finished(Option<Box<StfsFileSystem<ReadWrite>>>),
}

#[derive(Debug)]
struct Moving {
	plan: Plan,
	/// The hashes of the patched file table blocks, by new block number.
	file_table_hashes: BTreeMap<BlockNumber, Sha1Digest>,
	moves: VecDeque<Move>,
	/// The move whose block was requested, or whose block waits to be written.
	current: Option<Move>,
	block: Box<Block>,
	/// The block of `current` was read and is written next.
	read: bool,
}

#[derive(Debug, Clone, Copy)]
struct Move {
	from: usize,
	to: usize,
	/// The index of the file table block this is, which is written from memory.
	file_table: Option<usize>,
}

/// The new volume, apart from the hashes of the patched file table blocks.
#[derive(Debug)]
struct Plan {
	geometry: Geometry,
	new_total: usize,
	/// The new block of each old block that the new volume keeps.
	map: Vec<Option<BlockNumber>>,
	/// The hash and information word of each new block's level-0 entry.
	entries: Vec<(Sha1Digest, u32)>,
	/// Per file table block, the record offsets and the new first blocks to store at them.
	patches: BTreeMap<usize, Vec<(usize, BlockNumber)>>,
	free: usize,
	/// The file system's block references, renumbered.
	file_table: Vec<BlockNumber>,
	base: Vec<Option<Entry>>,
	staged: Vec<Option<Entry>>,
	released: Vec<Allocation>,
}

impl StfsRelayout {
	/// Whether the machine has issued every write, so the next step gives its output.
	pub fn is_finished(&self) -> bool {
		match &self.state {
			State::Loading | State::Moving(_) => false,
			State::Writing { writes, .. } => writes.is_empty(),
			State::Finished(output) => output.is_some(),
		}
	}

	/// The file system as laid out, from a finished machine; see [`StfsRelayout::is_finished`].
	pub fn take_output(&mut self) -> StfsFileSystem<ReadWrite> {
		self.finish_writes();
		let State::Finished(output) = &mut self.state else {
			panic!("the relayout has writes left");
		};

		*output.take().expect("the output is taken once")
	}

	fn finish_writes(&mut self) {
		if !matches!(&self.state, State::Writing { writes, .. } if writes.is_empty()) {
			return;
		}

		let State::Writing { output, .. } = std::mem::replace(&mut self.state, State::Finished(None)) else {
			unreachable!("matched Writing");
		};
		self.state = State::Finished(Some(output));
	}

	/// The next block to read before planning: every level-0 table and the tables above them,
	/// then the file table blocks.
	fn next_read(&self) -> Option<Read> {
		let volume = &self.filesystem.volume;
		let table = (0..table_count(HashTableLevel::First, volume.total_blocks()))
			.map(|index| TableId { level: HashTableLevel::First, index })
			.find_map(|table| self.tables.next_read(volume, table));
		if let Some(table) = table {
			return Some(Read::Table(table));
		}

		let block = *self.filesystem.file_table.get(self.file_table_blocks.len())?;
		Some(Read::FileTable { block, address: volume.geometry.data_block_address(block) })
	}

	/// Patches the file table blocks per `plan` and returns the hashes of the patched ones, by
	/// new block number.
	fn patch_file_table(&mut self, plan: &Plan) -> BTreeMap<BlockNumber, Sha1Digest> {
		let mut hashes = BTreeMap::new();
		for (index, patches) in &plan.patches {
			let block = &mut self.file_table_blocks[*index];
			for (offset, first) in patches {
				block[*offset..*offset + 3].copy_from_slice(&(first.0 as u32).to_le_bytes()[..3]);
			}
			let new_block = plan.map[self.filesystem.file_table[*index].0].expect("the file table is allocated");
			hashes.insert(new_block, hash_block(block.as_slice()));
		}

		hashes
	}

	fn plan(&self) -> Result<Plan, StfsError> {
		let volume = &self.filesystem.volume;
		let old_total = volume.total_blocks();
		let compact = self.format == StfsFormat::ReadOnly;

		let mut old_entries = Vec::with_capacity(old_total);
		for block in (0..old_total).map(BlockNumber) {
			old_entries.push(self.tables.data_entry(block).expect("every level-0 table is loaded"));
		}

		let mut map = vec![None; old_total];
		let mut new_total = 0;
		for (block, (_, entry)) in old_entries.iter().enumerate() {
			if compact && entry.state.is_free() {
				continue;
			}
			map[block] = Some(BlockNumber(new_total));
			new_total += 1;
		}

		let mut entries =
			vec![(Sha1Digest::default(), DataEntry { state: BlockState::Free, next: END_OF_CHAIN }.info()); new_total];
		let mut free = 0;
		for (block, (hash, entry)) in old_entries.iter().enumerate() {
			let Some(new_block) = map[block] else {
				continue;
			};
			let state = if entry.state.is_free() { BlockState::Free } else { BlockState::Allocated };
			let next = match (state, entry.next) {
				(BlockState::Free, _) | (_, END_OF_CHAIN) => END_OF_CHAIN,
				(_, next) => {
					// A chain links allocated blocks only.
					let allocated = old_entries.get(next as usize).is_some_and(|(_, next)| !next.state.is_free());
					if !allocated {
						return Err(StfsError::BrokenLink { block, next: next as usize });
					}
					remap(&map, BlockNumber(next as usize))?.0 as u32
				}
			};
			if state == BlockState::Free {
				free += 1;
			}
			entries[new_block.0] = (*hash, DataEntry { state, next }.info());
		}

		let mut patches: BTreeMap<usize, Vec<(usize, BlockNumber)>> = BTreeMap::new();
		for (slot, entry) in self.filesystem.base.iter().enumerate() {
			let Some(Entry { node: Node::File { data: FileData::Stored(stored), .. }, .. }) = entry else {
				continue;
			};
			if stored.allocation().blocks == 0 {
				continue;
			}
			let new_first = remap(&map, stored.first_block)?;
			if new_first != stored.first_block {
				let offset = (slot % RECORDS_PER_BLOCK) * RECORD_SIZE + FIRST_BLOCK_OFFSET;
				patches.entry(slot / RECORDS_PER_BLOCK).or_default().push((offset, new_first));
			}
		}

		let old = &self.filesystem;
		let file_table = old.file_table.iter().map(|block| remap(&map, *block)).collect::<Result<Vec<_>, _>>()?;
		let released =
			old.released.iter().map(|allocation| remap_allocation(&map, *allocation)).collect::<Result<Vec<_>, _>>()?;
		let base = old.base.iter().map(|entry| remap_entry(&map, entry)).collect::<Result<Vec<_>, _>>()?;
		let staged = old.entries.iter().map(|entry| remap_entry(&map, entry)).collect::<Result<Vec<_>, _>>()?;

		Ok(Plan {
			geometry: Geometry { format: self.format, first_table_address: volume.geometry.first_table_address },
			new_total,
			map,
			entries,
			patches,
			free,
			file_table,
			base,
			staged,
			released,
		})
	}

	/// The moves of `plan`, in an order that never overwrites a block still to be moved.
	fn moves(&self, plan: &Plan) -> VecDeque<Move> {
		let old = self.filesystem.volume.geometry;
		let file_table: BTreeMap<BlockNumber, usize> =
			self.filesystem.file_table.iter().enumerate().map(|(index, block)| (*block, index)).collect();

		let mut moves: Vec<Move> = Vec::new();
		for (block, new_block) in plan.map.iter().enumerate() {
			let Some(new_block) = new_block else {
				continue;
			};
			let (_, info) = plan.entries[new_block.0];
			if DataEntry::from_info(info).state.is_free() {
				continue;
			}
			let index = file_table.get(&BlockNumber(block)).copied();
			let from = old.data_block_address(BlockNumber(block));
			let to = plan.geometry.data_block_address(*new_block);
			let patched = index.is_some_and(|index| plan.patches.contains_key(&index));
			if from == to && !patched {
				continue;
			}
			moves.push(Move { from, to, file_table: index });
		}

		let forward = moves.iter().any(|block| block.to > block.from);
		assert!(
			!forward || moves.iter().all(|block| block.to >= block.from),
			"a relayout moves every block the same way"
		);
		if forward {
			moves.reverse();
		}

		moves.into()
	}

	/// The new tables and the descriptor, from `plan` and the hashes of the patched file table
	/// blocks, and the writes that store them.
	fn finish(
		&self,
		plan: Plan,
		file_table_hashes: &BTreeMap<BlockNumber, Sha1Digest>,
	) -> (VecDeque<PendingWrite>, Box<StfsFileSystem<ReadWrite>>) {
		let geometry = plan.geometry;
		let mut writes = VecDeque::new();
		let mut tables = LoadedTables::default();
		let mut top_hash = Sha1Digest::default();

		// Hashes of the tables of the level below, by index; level 0 starts from the entries.
		let mut below: Vec<(Sha1Digest, u32)> = plan
			.entries
			.iter()
			.enumerate()
			.map(|(block, (hash, info))| (*file_table_hashes.get(&BlockNumber(block)).unwrap_or(hash), *info))
			.collect();
		let top = (plan.new_total > 0).then(|| top_level(plan.new_total)).flatten();
		for level in top.map_or(&[][..], |top| &HASH_TABLE_LEVELS[..=top as usize]) {
			let mut level_hashes = Vec::new();
			for (index, children) in below.chunks(HASHES_PER_HASH_TABLE).enumerate() {
				let table = TableId { level: *level, index };
				let mut bytes = Box::new([0u8; BLOCK_SIZE]);
				for (slot, (hash, info)) in children.iter().enumerate() {
					set_entry_hash(&mut bytes, slot, *hash);
					set_entry_info(&mut bytes, slot, *info);
				}
				let covered = (plan.new_total - table.first_block().0).min(blocks_per_table(*level));
				if *level != HashTableLevel::First {
					bytes[INITIALIZED_BLOCKS_OFFSET..INITIALIZED_BLOCKS_OFFSET + 4]
						.copy_from_slice(&(covered as u32).to_be_bytes());
				}

				let hash = hash_block(bytes.as_slice());
				let counts = free_counts(*level, &bytes, covered);
				let info = TableEntry { writeable: false, copy: TableCopy::First, counts }.info();
				writes.push_back(PendingWrite::Owned {
					offset: geometry.table_address(table, TableCopy::First),
					data: bytes.clone(),
				});
				if geometry.format == StfsFormat::ReadWrite {
					writes.push_back(PendingWrite::Owned {
						offset: geometry.table_address(table, TableCopy::Second),
						data: Box::new([0u8; BLOCK_SIZE]),
					});
				}
				tables.insert_laid_out(table, bytes, TableCopy::First);
				level_hashes.push((hash, info));
			}
			if Some(*level) == top {
				top_hash = level_hashes[0].0;
			}
			below = level_hashes;
		}

		let volume_len = geometry.volume_len(plan.new_total);
		writes.push_back(PendingWrite::Flush);
		writes.push_back(PendingWrite::SetLen((geometry.first_table_address + volume_len) as u64));
		writes.push_back(PendingWrite::Flush);

		let old = &self.filesystem;
		let mut descriptor = old.volume.descriptor.clone();
		descriptor.block_separation &= !StfsVolumeDescriptor::ROOT_ACTIVE_INDEX;
		match geometry.format {
			StfsFormat::ReadOnly => descriptor.block_separation |= StfsVolumeDescriptor::READ_ONLY_FORMAT,
			StfsFormat::ReadWrite => {
				descriptor.block_separation &=
					!(StfsVolumeDescriptor::READ_ONLY_FORMAT | StfsVolumeDescriptor::DIRECTORY_INDEX_BOUNDS_VALID);
			}
		}
		descriptor.top_hash_table_hash = top_hash;
		descriptor.allocated_block_count = plan.new_total as u32;
		descriptor.unallocated_block_count = plan.free as u32;

		if let Some(first) = plan.file_table.first() {
			descriptor.file_table_block_num = *first;
		}

		let output = StfsFileSystem {
			volume: VolumeState { geometry, descriptor },
			file_table: plan.file_table,
			base: plan.base,
			entries: plan.staged,
			released: plan.released,
			time_stamp: old.time_stamp,
			tables: Mutex::new(tables),
			access: PhantomData,
		};

		(writes, Box::new(output))
	}
}

/// The new number of the kept block `block`.
fn remap(map: &[Option<BlockNumber>], block: BlockNumber) -> Result<BlockNumber, StfsError> {
	map.get(block.0).copied().flatten().ok_or(StfsError::FreeBlockInUse { block: block.0 })
}

/// `allocation` with its first block renumbered. An empty allocation names no block.
fn remap_allocation(map: &[Option<BlockNumber>], allocation: Allocation) -> Result<Allocation, StfsError> {
	if allocation.blocks == 0 {
		return Ok(allocation);
	}

	Ok(Allocation { first_block: remap(map, allocation.first_block)?, ..allocation })
}

/// `entry` with the blocks it names renumbered.
fn remap_entry(map: &[Option<BlockNumber>], entry: &Option<Entry>) -> Result<Option<Entry>, StfsError> {
	let Some(mut entry) = entry.clone() else {
		return Ok(None);
	};

	if let Node::File { data, .. } = &mut entry.node {
		match data {
			FileData::Stored(stored) => {
				let allocation = remap_allocation(map, stored.allocation())?;
				stored.first_block = allocation.first_block;
			}
			FileData::Staged { previous: Some(previous), .. } => *previous = remap_allocation(map, *previous)?,
			FileData::Staged { previous: None, .. } => {}
		}
	}

	Ok(Some(entry))
}

impl WriteMachine for StfsRelayout {
	type Output = StfsFileSystem<ReadWrite>;
	type Error = StfsError;

	fn step(&mut self) -> Result<Effect<'_, StfsFileSystem<ReadWrite>>, StfsError> {
		if matches!(self.state, State::Loading) {
			if let Some(read) = self.next_read() {
				self.pending = Some(read);
				let address = match read {
					Read::Table(table) => table.address,
					Read::FileTable { address, .. } => address,
				};
				return Ok(Effect::Read(address as u64..(address + BLOCK_SIZE) as u64));
			}

			let plan = self.plan()?;
			if self.check_only {
				let mut filesystem = self.filesystem.clone();
				*filesystem.tables.get_mut().unwrap_or_else(PoisonError::into_inner) = std::mem::take(&mut self.tables);
				return Ok(Effect::Done(filesystem));
			}
			let file_table_hashes = self.patch_file_table(&plan);
			let moves = self.moves(&plan);
			self.state = State::Moving(Box::new(Moving {
				plan,
				file_table_hashes,
				moves,
				current: None,
				block: Box::new([0u8; BLOCK_SIZE]),
				read: false,
			}));
		}

		if let State::Moving(moving) = &mut self.state
			&& !moving.read
		{
			moving.current = moving.moves.pop_front();
			match moving.current {
				Some(Move { to, file_table: Some(index), .. }) => {
					return Ok(Effect::Write { offset: to as u64, data: self.file_table_blocks[index].as_slice() });
				}
				Some(block) => return Ok(Effect::Read(block.from as u64..(block.from + BLOCK_SIZE) as u64)),
				None => {}
			}

			let State::Moving(moving) = std::mem::replace(&mut self.state, State::Loading) else {
				unreachable!("matched Moving");
			};
			let Moving { plan, file_table_hashes, .. } = *moving;
			let (writes, output) = self.finish(plan, &file_table_hashes);
			self.state = State::Writing { writes, current: None, output };
		}

		self.finish_writes();
		match &mut self.state {
			State::Loading => unreachable!("planned above"),
			State::Moving(moving) => {
				moving.read = false;
				let block = moving.current.expect("a block was read");
				Ok(Effect::Write { offset: block.to as u64, data: moving.block.as_slice() })
			}
			State::Writing { writes, current, .. } => {
				*current = writes.pop_front();
				Ok(current.as_ref().expect("a write is queued").effect())
			}
			State::Finished(output) => {
				Ok(Effect::Done(*output.take().expect("the relayout was stepped after it finished")))
			}
		}
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), StfsError> {
		match &mut self.state {
			State::Loading => match self.pending.take().expect("a read was requested") {
				Read::Table(read) => {
					xenon_io::expect_len(&(read.address as u64..(read.address + BLOCK_SIZE) as u64), bytes)?;
					self.tables.insert(read, bytes)
				}
				Read::FileTable { block, address } => {
					xenon_io::expect_len(&(address as u64..(address + BLOCK_SIZE) as u64), bytes)?;
					let (expected, _) = self.tables.data_entry(block).expect("the tables are loaded first");
					let actual = hash_block(bytes);
					if actual != expected {
						return Err(StfsError::HashMismatch(HashMismatch {
							hashed: HashedBlock::Data { block: block.0 },
							address,
							expected,
							actual,
						}));
					}
					self.file_table_blocks.push(Box::new(bytes.try_into().expect("the length was checked")));

					Ok(())
				}
			},
			State::Moving(moving) => {
				let block = moving.current.expect("a block read was requested");
				xenon_io::expect_len(&(block.from as u64..(block.from + BLOCK_SIZE) as u64), bytes)?;
				moving.block.copy_from_slice(bytes);
				moving.read = true;

				Ok(())
			}
			State::Writing { .. } | State::Finished(_) => panic!("the relayout was fed without a requested read"),
		}
	}
}
