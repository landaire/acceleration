//! The structure of a committed volume as stored, for inspecting one: where its blocks and hash
//! tables lie, the entries of a hash table, and the records of the file table. A damaged volume
//! is best inspected after a [`crate::read::ScanVolume`] names its mismatched blocks.

use xenon_io::access::Access;

use crate::fs::StfsFileSystem;
use crate::geometry::TableCopy;
use crate::geometry::TableId;
use crate::geometry::table_count;
use crate::table::Block;
use crate::table::BlockState;
use crate::table::DataEntry;
use crate::table::END_OF_CHAIN;
use crate::table::TableEntry;
use crate::table::entry_hash;
use crate::table::entry_info;
use crate::table::hash_block;
use crate::types::BLOCK_SIZE;
use crate::types::BlockNumber;
use crate::types::HASHES_PER_HASH_TABLE;
use crate::types::HashTableLevel;
use crate::types::Sha1Digest;

/// One copy of a hash table, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashTable {
	table: TableId,
	copy: TableCopy,
	address: usize,
	bytes: Box<Block>,
}

/// An entry of a hash table: the hash of the block or table it covers, and its information
/// word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashEntry {
	pub hash: Sha1Digest,
	pub info: EntryInfo,
}

/// The information word of a hash entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryInfo {
	/// A level-0 entry, which covers a data block.
	Data {
		state: BlockState,
		/// The next block of the chain, or `None` at the end of a chain.
		next: Option<BlockNumber>,
	},
	/// An entry above level 0, which covers a table.
	Table {
		writeable: bool,
		/// The copy of the covered table that is current. Read-only volumes store only the
		/// first.
		active_copy: TableCopy,
		/// Free data blocks below the covered table.
		free: u32,
		/// Data blocks below the covered table that are free once the next transaction starts.
		free_pending: u32,
	},
}

impl HashTable {
	pub(crate) fn new(table: TableId, copy: TableCopy, address: usize, bytes: Box<Block>) -> Self {
		Self { table, copy, address, bytes }
	}

	pub fn table(&self) -> TableId {
		self.table
	}

	pub fn copy(&self) -> TableCopy {
		self.copy
	}

	/// Offset of the table in the package.
	pub fn address(&self) -> usize {
		self.address
	}

	pub fn bytes(&self) -> &[u8; BLOCK_SIZE] {
		&self.bytes
	}

	/// The hash of the table, which the entry above it or the volume descriptor records.
	pub fn hash(&self) -> Sha1Digest {
		hash_block(self.bytes.as_slice())
	}

	/// The entry in `slot`, or `None` past the last slot.
	pub fn entry(&self, slot: usize) -> Option<HashEntry> {
		if slot >= HASHES_PER_HASH_TABLE {
			return None;
		}

		let info = entry_info(&self.bytes, slot);
		let info = match self.table.level {
			HashTableLevel::First => {
				let entry = DataEntry::from_info(info);
				let next = (entry.next != END_OF_CHAIN).then_some(BlockNumber(entry.next as usize));
				EntryInfo::Data { state: entry.state, next }
			}
			HashTableLevel::Second | HashTableLevel::Third => {
				let entry = TableEntry::from_info(info);
				EntryInfo::Table {
					writeable: entry.writeable,
					active_copy: entry.copy,
					free: entry.counts.free,
					free_pending: entry.counts.pending,
				}
			}
		};

		Some(HashEntry { hash: entry_hash(&self.bytes, slot), info })
	}

	/// Every entry, in slot order. Entries past the blocks the volume holds are unused.
	pub fn entries(&self) -> impl Iterator<Item = HashEntry> + '_ {
		(0..HASHES_PER_HASH_TABLE).map(|slot| self.entry(slot).expect("the slot is in the table"))
	}
}

impl<A: Access> StfsFileSystem<A> {
	/// Data blocks in the committed volume.
	pub fn block_count(&self) -> usize {
		self.volume.total_blocks()
	}

	/// The top hash table, whose hash the volume descriptor records, or `None` for a volume
	/// without blocks.
	pub fn top_table(&self) -> Option<TableId> {
		self.volume.top_table()
	}

	/// The current copy of the top table, which the volume descriptor selects.
	pub fn top_table_copy(&self) -> TableCopy {
		self.volume.top_copy()
	}

	/// Tables of `level` in the committed volume.
	pub fn table_count(&self, level: HashTableLevel) -> usize {
		if self.top_table().is_none_or(|top| level > top.level) {
			return 0;
		}

		table_count(level, self.block_count())
	}

	/// Offset in the package of data block `block`.
	pub fn data_block_address(&self, block: BlockNumber) -> usize {
		self.volume.geometry.data_block_address(block)
	}

	/// Offset in the package of `copy` of `table`.
	pub fn table_address(&self, table: TableId, copy: TableCopy) -> usize {
		self.volume.geometry.table_address(table, copy)
	}

	/// Blocks of the committed file table, in chain order. When the volume descriptor marks the
	/// directory overallocated, the last block is reserved and holds only stale records.
	pub fn file_table_blocks(&self) -> &[BlockNumber] {
		&self.file_table
	}
}
