//! Where the data blocks and hash tables of an STFS volume lie in the package.
//!
//! Positions depend only on the block number and the volume's format, never on how many blocks
//! the volume holds, so a volume grows by appending blocks and tables after its end.

use crate::types::BLOCK_SIZE;
use crate::types::BlockNumber;
use crate::types::DATA_BLOCKS_PER_HASH_TREE_LEVEL;
use crate::types::HASHES_PER_HASH_TABLE;
use crate::types::HashTableLevel;
use crate::types::StfsFormat;

pub(crate) const HASH_ENTRY_SIZE: usize = 0x18;
pub(crate) const HASH_TABLE_LEVELS: [HashTableLevel; 3] =
	[HashTableLevel::First, HashTableLevel::Second, HashTableLevel::Third];
/// Offset in a hash table of the number of data blocks below it whose entries are initialized.
/// Volumes record it in the tables above level 0.
pub(crate) const INITIALIZED_BLOCKS_OFFSET: usize = HASHES_PER_HASH_TABLE * HASH_ENTRY_SIZE;
/// Block numbers are 24 bits, and three levels of tables cover at most 170^3 blocks.
pub(crate) const MAX_BLOCKS: usize = HASHES_PER_HASH_TABLE * HASHES_PER_HASH_TABLE * HASHES_PER_HASH_TABLE;

/// A hash table, counted across its level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TableId {
	pub level: HashTableLevel,
	pub index: usize,
}

impl TableId {
	/// The table of `level` whose entries cover data block `block`.
	pub fn covering(level: HashTableLevel, block: BlockNumber) -> Self {
		Self { level, index: block.0 / blocks_per_table(level) }
	}

	/// The first data block the table covers.
	pub fn first_block(self) -> BlockNumber {
		BlockNumber(self.index * blocks_per_table(self.level))
	}

	/// The table one level up, and the slot of this table's entry in it.
	pub fn parent(self) -> Option<(TableId, usize)> {
		let level = *HASH_TABLE_LEVELS.get(self.level as usize + 1)?;

		Some((Self { level, index: self.index / HASHES_PER_HASH_TABLE }, self.index % HASHES_PER_HASH_TABLE))
	}
}

/// One of the two stored copies of a hash table. Read-only volumes store only the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableCopy {
	First,
	Second,
}

/// Data blocks covered by one table of `level`.
pub(crate) fn blocks_per_table(level: HashTableLevel) -> usize {
	DATA_BLOCKS_PER_HASH_TREE_LEVEL[level as usize] * HASHES_PER_HASH_TABLE
}

/// The level of the top table of a volume of `total` blocks, or `None` past three levels.
pub(crate) fn top_level(total: usize) -> Option<HashTableLevel> {
	HASH_TABLE_LEVELS.into_iter().find(|level| total <= blocks_per_table(*level))
}

/// Tables of `level` in a volume of `total` blocks.
pub(crate) fn table_count(level: HashTableLevel, total: usize) -> usize {
	total.div_ceil(blocks_per_table(level))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Geometry {
	pub(crate) format: StfsFormat,
	/// Offset in the package of the first hash table, the first page after the header.
	pub(crate) first_table_address: usize,
}

impl Geometry {
	pub(crate) fn data_block_address(&self, block: BlockNumber) -> usize {
		data_block_position(self.format, block.0) * BLOCK_SIZE + self.first_table_address
	}

	pub(crate) fn table_address(&self, table: TableId, copy: TableCopy) -> usize {
		let position = table_position(self.format, table.level, table.first_block().0);
		let copy = match copy {
			TableCopy::First => 0,
			TableCopy::Second => 1,
		};

		(position + copy) * BLOCK_SIZE + self.first_table_address
	}

	/// Bytes of the package from the first hash table to the end of a volume of `total` blocks.
	pub(crate) fn volume_len(&self, total: usize) -> usize {
		let Some(top) = top_level(total) else {
			panic!("a volume of {total:#x} blocks has more than three levels of tables");
		};

		let copies = self.format.table_copies();
		let mut end = match total.checked_sub(1) {
			Some(last) => data_block_position(self.format, last) + 1,
			None => 0,
		};
		for level in &HASH_TABLE_LEVELS[..=top as usize] {
			let Some(last) = table_count(*level, total).checked_sub(1) else {
				continue;
			};
			let table = TableId { level: *level, index: last };
			end = end.max(table_position(self.format, *level, table.first_block().0) + copies);
		}

		end * BLOCK_SIZE
	}
}

/// The block's position counted in blocks from the first hash table. Each group of
/// [`HASHES_PER_HASH_TABLE`] data blocks follows its level-0 table. The first level-1 table
/// follows the first group of data blocks, each later level-1 table precedes the level-0 table of
/// its first group, and the level-2 table precedes the second level-1 table. Read-write volumes
/// store two copies of each table.
pub(crate) fn data_block_position(format: StfsFormat, block: usize) -> usize {
	let copies = format.table_copies();
	let level0_tables = ((block + HASHES_PER_HASH_TABLE) / HASHES_PER_HASH_TABLE) * copies;
	let level1_tables = ((block + DATA_BLOCKS_PER_HASH_TREE_LEVEL[2]) / DATA_BLOCKS_PER_HASH_TREE_LEVEL[2]) * copies;
	if block < HASHES_PER_HASH_TABLE {
		block + level0_tables
	} else if block < DATA_BLOCKS_PER_HASH_TREE_LEVEL[2] {
		block + level0_tables + level1_tables
	} else {
		// The level-2 table.
		copies + block + level0_tables + level1_tables
	}
}

/// Position of the first copy of the `level` table covering data block `block`, counted in
/// blocks from the first hash table.
pub(crate) fn table_position(format: StfsFormat, level: HashTableLevel, block: usize) -> usize {
	let [step0, step1] = format.block_step();
	let copies = format.table_copies();
	match level {
		HashTableLevel::First if block < HASHES_PER_HASH_TABLE => 0,
		HashTableLevel::First => {
			let position =
				(block / HASHES_PER_HASH_TABLE) * step0 + ((block / DATA_BLOCKS_PER_HASH_TREE_LEVEL[2]) + 1) * copies;
			if block / DATA_BLOCKS_PER_HASH_TREE_LEVEL[2] == 0 { position } else { position + copies }
		}
		HashTableLevel::Second if block < DATA_BLOCKS_PER_HASH_TREE_LEVEL[2] => step0,
		HashTableLevel::Second => copies + (block / DATA_BLOCKS_PER_HASH_TREE_LEVEL[2]) * step1,
		HashTableLevel::Third => step1,
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Lays out every data block and hash table of a volume with three levels of tables and
	/// checks that they fill the package without overlapping.
	#[test]
	fn data_blocks_and_hash_tables_tile_the_volume() {
		let total = 2 * DATA_BLOCKS_PER_HASH_TREE_LEVEL[2] + 2 * HASHES_PER_HASH_TABLE + 7;
		for format in [StfsFormat::ReadOnly, StfsFormat::ReadWrite] {
			let geometry = Geometry { format, first_table_address: 0 };
			let mut owners = Vec::new();
			for block in 0..total {
				owners.push((geometry.data_block_address(BlockNumber(block)) / BLOCK_SIZE, format!("data {block}")));
			}
			for level in HASH_TABLE_LEVELS {
				for index in 0..table_count(level, total) {
					let table = TableId { level, index };
					owners.push((geometry.table_address(table, TableCopy::First) / BLOCK_SIZE, format!("{table:?}")));
					if format == StfsFormat::ReadWrite {
						let second = geometry.table_address(table, TableCopy::Second) / BLOCK_SIZE;
						owners.push((second, format!("{table:?} second copy")));
					}
				}
			}

			owners.sort();
			for (expected, (position, owner)) in owners.iter().enumerate() {
				assert_eq!(*position, expected, "{format:?}: {owner} is misplaced");
			}
			assert_eq!(owners.len() * BLOCK_SIZE, geometry.volume_len(total), "{format:?}");
		}
	}
}
