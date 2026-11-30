//! Hash table blocks: reading their entries, finding the active copy of a table, and following
//! block chains through the level-0 entries.

use std::collections::BTreeMap;
use std::collections::HashSet;

use crate::error::HashedBlock;
use crate::error::StfsError;
use crate::geometry::Geometry;
use crate::geometry::HASH_ENTRY_SIZE;
use crate::geometry::TableCopy;
use crate::geometry::TableId;
use crate::geometry::top_level;
use crate::hashing::StfsHasher;
use crate::header::StfsVolumeDescriptor;
use crate::io::ReadAt;
use crate::io::read_range;
use crate::types::BLOCK_SIZE;
use crate::types::BlockNumber;
use crate::types::DATA_BLOCKS_PER_HASH_TREE_LEVEL;
use crate::types::HASHES_PER_HASH_TABLE;
use crate::types::HashTableLevel;
use crate::types::Sha1Digest;
use crate::types::StfsFormat;

pub(crate) type Block = [u8; BLOCK_SIZE];

/// The next block of the last block of a chain.
pub(crate) const END_OF_CHAIN: u32 = 0x00FF_FFFF;
const DIGEST_SIZE: usize = 20;
const LEVEL_N_ACTIVE_INDEX: u32 = 0x4000_0000;
const LEVEL_N_WRITEABLE: u32 = 0x8000_0000;
const COUNT_MASK: u32 = 0x7FFF;
const PENDING_SHIFT: u32 = 15;

/// Allocation state of a data block in its level-0 entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockState {
	Free,
	/// Freed by the last transaction of a writeable volume, and free once the next one starts.
	FreePending,
	Allocated,
	/// Allocated by the current transaction of a writeable volume.
	AllocatedWriteable,
}

impl BlockState {
	fn from_bits(bits: u32) -> Self {
		match bits & 3 {
			0 => Self::Free,
			1 => Self::FreePending,
			2 => Self::Allocated,
			_ => Self::AllocatedWriteable,
		}
	}

	fn bits(self) -> u32 {
		match self {
			Self::Free => 0,
			Self::FreePending => 1,
			Self::Allocated => 2,
			Self::AllocatedWriteable => 3,
		}
	}

	pub(crate) fn is_free(self) -> bool {
		matches!(self, Self::Free | Self::FreePending)
	}
}

/// The information word of a level-0 entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DataEntry {
	pub(crate) state: BlockState,
	/// The next block of the chain, or [`END_OF_CHAIN`].
	pub(crate) next: u32,
}

impl DataEntry {
	pub(crate) fn from_info(info: u32) -> Self {
		Self { state: BlockState::from_bits(info >> 30), next: info & END_OF_CHAIN }
	}

	pub(crate) fn info(self) -> u32 {
		(self.state.bits() << 30) | (self.next & END_OF_CHAIN)
	}
}

/// Free data blocks below a table, counted in the entry that covers the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct FreeCounts {
	pub(crate) free: u32,
	pub(crate) pending: u32,
}

impl FreeCounts {
	pub(crate) fn add(self, other: Self) -> Self {
		Self { free: self.free + other.free, pending: self.pending + other.pending }
	}
}

/// The information word of an entry above level 0, which covers a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TableEntry {
	pub(crate) writeable: bool,
	pub(crate) copy: TableCopy,
	pub(crate) counts: FreeCounts,
}

impl TableEntry {
	pub(crate) fn from_info(info: u32) -> Self {
		let copy = if info & LEVEL_N_ACTIVE_INDEX != 0 { TableCopy::Second } else { TableCopy::First };
		let counts = FreeCounts { free: info & COUNT_MASK, pending: (info >> PENDING_SHIFT) & COUNT_MASK };

		Self { writeable: info & LEVEL_N_WRITEABLE != 0, copy, counts }
	}

	pub(crate) fn info(self) -> u32 {
		let mut info = (self.counts.pending.min(COUNT_MASK) << PENDING_SHIFT) | self.counts.free.min(COUNT_MASK);
		if self.writeable {
			info |= LEVEL_N_WRITEABLE;
		}
		if self.copy == TableCopy::Second {
			info |= LEVEL_N_ACTIVE_INDEX;
		}

		info
	}
}

pub(crate) fn entry_hash(table: &Block, slot: usize) -> Sha1Digest {
	let offset = slot * HASH_ENTRY_SIZE;
	let mut hash = Sha1Digest::default();
	hash.0.copy_from_slice(&table[offset..offset + DIGEST_SIZE]);

	hash
}

pub(crate) fn set_entry_hash(table: &mut Block, slot: usize, hash: Sha1Digest) {
	let offset = slot * HASH_ENTRY_SIZE;
	table[offset..offset + DIGEST_SIZE].copy_from_slice(hash.as_bytes());
}

pub(crate) fn entry_info(table: &Block, slot: usize) -> u32 {
	let offset = slot * HASH_ENTRY_SIZE + DIGEST_SIZE;

	u32::from_be_bytes(table[offset..offset + 4].try_into().expect("four bytes"))
}

pub(crate) fn set_entry_info(table: &mut Block, slot: usize, info: u32) {
	let offset = slot * HASH_ENTRY_SIZE + DIGEST_SIZE;
	table[offset..offset + 4].copy_from_slice(&info.to_be_bytes());
}

pub(crate) fn hash_block(block: &[u8]) -> Sha1Digest {
	StfsHasher::hash_block(block)
}

/// The committed layout of a volume: where its blocks lie and what its descriptor records.
#[derive(Debug, Clone)]
pub(crate) struct VolumeState {
	pub(crate) geometry: Geometry,
	pub(crate) descriptor: StfsVolumeDescriptor,
}

impl VolumeState {
	pub(crate) fn format(&self) -> StfsFormat {
		self.geometry.format
	}

	pub(crate) fn total_blocks(&self) -> usize {
		self.descriptor.allocated_block_count as usize
	}

	/// The top table, or `None` for a volume without blocks.
	pub(crate) fn top_table(&self) -> Option<TableId> {
		if self.total_blocks() == 0 {
			return None;
		}

		let level = top_level(self.total_blocks())?;

		Some(TableId { level, index: 0 })
	}

	pub(crate) fn top_copy(&self) -> TableCopy {
		let second = self.format() == StfsFormat::ReadWrite
			&& self.descriptor.block_separation & StfsVolumeDescriptor::ROOT_ACTIVE_INDEX != 0;
		if second { TableCopy::Second } else { TableCopy::First }
	}

	/// Whether `table` exists in the committed volume.
	pub(crate) fn has_table(&self, table: TableId) -> bool {
		let Some(top) = self.top_table() else {
			return false;
		};

		table.level <= top.level && table.first_block().0 < self.total_blocks()
	}
}

/// A table to read, at the address of its active copy, and the hash its parent records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TableRead {
	pub(crate) table: TableId,
	pub(crate) address: usize,
	pub(crate) copy: TableCopy,
	pub(crate) expected: Sha1Digest,
}

/// Verified tables of the committed volume, as read.
#[derive(Debug, Default, Clone)]
pub(crate) struct LoadedTables {
	tables: BTreeMap<TableId, LoadedTable>,
}

#[derive(Debug, Clone)]
pub(crate) struct LoadedTable {
	pub(crate) bytes: Box<Block>,
	pub(crate) copy: TableCopy,
}

impl LoadedTables {
	pub(crate) fn get(&self, table: TableId) -> Option<&LoadedTable> {
		self.tables.get(&table)
	}

	/// The next read on the way to `table`: the highest table on the path from the top that is
	/// not loaded yet, or `None` when `table` is loaded.
	pub(crate) fn next_read(&self, volume: &VolumeState, table: TableId) -> Option<TableRead> {
		if self.tables.contains_key(&table) {
			return None;
		}

		let mut path = vec![table];
		while let Some((parent, _)) = path.last().and_then(|table| table.parent()) {
			if !volume.has_table(parent) {
				break;
			}
			path.push(parent);
		}

		// `path` runs from `table` up to the top table.
		let top = *path.last().expect("the path holds the table");
		if !self.tables.contains_key(&top) {
			let copy = volume.top_copy();
			return Some(TableRead {
				table: top,
				address: volume.geometry.table_address(top, copy),
				copy,
				expected: volume.descriptor.top_hash_table_hash,
			});
		}

		let child = path.into_iter().rev().find(|table| !self.tables.contains_key(table))?;
		let (parent, slot) = child.parent().expect("a table below the top has a parent");
		let parent_bytes = &self.tables[&parent].bytes;
		let copy = match volume.format() {
			StfsFormat::ReadOnly => TableCopy::First,
			StfsFormat::ReadWrite => TableEntry::from_info(entry_info(parent_bytes, slot)).copy,
		};

		Some(TableRead {
			table: child,
			address: volume.geometry.table_address(child, copy),
			copy,
			expected: entry_hash(parent_bytes, slot),
		})
	}

	/// Keeps a table this crate laid out, whose hash its parent records by construction.
	pub(crate) fn insert_laid_out(&mut self, table: TableId, bytes: Box<Block>, copy: TableCopy) {
		self.tables.insert(table, LoadedTable { bytes, copy });
	}

	/// Checks the bytes read for `read` against the hash above them and keeps them.
	pub(crate) fn insert(&mut self, read: TableRead, bytes: &[u8]) -> Result<(), StfsError> {
		let actual = hash_block(bytes);
		if actual != read.expected {
			return Err(StfsError::HashMismatch {
				hashed: HashedBlock::Table { level: read.table.level, index: read.table.index },
				address: read.address,
				expected: read.expected,
				actual,
			});
		}

		let mut table = Box::new([0u8; BLOCK_SIZE]);
		table.copy_from_slice(bytes);
		self.tables.insert(read.table, LoadedTable { bytes: table, copy: read.copy });

		Ok(())
	}

	/// Reads and verifies `table` and the tables above it from `source`.
	pub(crate) fn load<S>(&mut self, volume: &VolumeState, source: &S, table: TableId) -> Result<(), StfsError>
	where
		S: ReadAt,
	{
		while let Some(read) = self.next_read(volume, table) {
			let bytes = read_range(source, read.address..read.address + BLOCK_SIZE)?;
			self.insert(read, bytes.as_ref())?;
		}

		Ok(())
	}

	/// The level-0 entry of `block`, if its table is loaded.
	pub(crate) fn data_entry(&self, block: BlockNumber) -> Option<(Sha1Digest, DataEntry)> {
		let table = self.get(TableId::covering(HashTableLevel::First, block))?;
		let slot = block.0 % HASHES_PER_HASH_TABLE;

		Some((entry_hash(&table.bytes, slot), DataEntry::from_info(entry_info(&table.bytes, slot))))
	}
}

/// Free and free-pending blocks below `table`, of whose entries the first `covered` blocks' are
/// in use.
pub(crate) fn free_counts(level: HashTableLevel, table: &Block, covered: usize) -> FreeCounts {
	let entries = covered.div_ceil(DATA_BLOCKS_PER_HASH_TREE_LEVEL[level as usize]);
	let mut counts = FreeCounts::default();
	for slot in 0..entries.min(HASHES_PER_HASH_TABLE) {
		let info = entry_info(table, slot);
		counts = match level {
			HashTableLevel::First => match DataEntry::from_info(info).state {
				BlockState::Free => counts.add(FreeCounts { free: 1, pending: 0 }),
				BlockState::FreePending => counts.add(FreeCounts { free: 0, pending: 1 }),
				BlockState::Allocated | BlockState::AllocatedWriteable => counts,
			},
			HashTableLevel::Second | HashTableLevel::Third => counts.add(TableEntry::from_info(info).counts),
		};
	}

	counts
}

/// The blocks a file occupies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Allocation {
	pub(crate) first_block: BlockNumber,
	/// Blocks the chain holds; at least the blocks the file's data fills.
	pub(crate) blocks: usize,
	/// The blocks are consecutive, so the chain needs no level-0 entries to follow.
	pub(crate) contiguous: bool,
}

/// Progress of following a chain through the loaded tables.
pub(crate) enum Chain {
	Complete(Vec<BlockNumber>),
	/// The level-0 table holding the next link is not loaded.
	Needs(TableId),
}

/// The blocks of `allocation`, in order.
pub(crate) fn follow_chain(
	volume: &VolumeState,
	tables: &LoadedTables,
	allocation: Allocation,
) -> Result<Chain, StfsError> {
	let total = volume.total_blocks();
	let first = allocation.first_block.0;
	let corrupt = || StfsError::CorruptChain { first, expected: allocation.blocks };
	if allocation.blocks == 0 {
		return Ok(Chain::Complete(Vec::new()));
	}

	if allocation.contiguous {
		if first + allocation.blocks > total {
			return Err(corrupt());
		}

		return Ok(Chain::Complete((first..first + allocation.blocks).map(BlockNumber).collect()));
	}

	let mut blocks = Vec::with_capacity(allocation.blocks);
	let mut seen = HashSet::with_capacity(allocation.blocks);
	let mut block = BlockNumber(first);
	loop {
		if block.0 >= total || !seen.insert(block) {
			return Err(corrupt());
		}
		blocks.push(block);
		if blocks.len() == allocation.blocks {
			return Ok(Chain::Complete(blocks));
		}

		let Some((_, entry)) = tables.data_entry(block) else {
			return Ok(Chain::Needs(TableId::covering(HashTableLevel::First, block)));
		};
		block = BlockNumber(entry.next as usize);
	}
}

/// Follows `allocation` through `source`, loading the tables it needs.
pub(crate) fn read_chain<S>(
	volume: &VolumeState,
	tables: &mut LoadedTables,
	source: &S,
	allocation: Allocation,
) -> Result<Vec<BlockNumber>, StfsError>
where
	S: ReadAt,
{
	loop {
		match follow_chain(volume, tables, allocation)? {
			Chain::Complete(blocks) => return Ok(blocks),
			Chain::Needs(table) => tables.load(volume, source, table)?,
		}
	}
}
