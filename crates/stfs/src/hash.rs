use byteorder::BigEndian;
use byteorder::ReadBytesExt;
use serde::Serialize;
use std::io::Cursor;
use std::io::Read;

use crate::error::StfsError;
use crate::geometry::HASH_ENTRY_SIZE;
use crate::geometry::HASH_TABLE_LEVELS;
use crate::geometry::data_block_position;
use crate::geometry::table_position;
use crate::header::StfsVolumeDescriptor;
use crate::header::XContentHeader;
use crate::io::ReadAt;
use crate::io::read_range;
use crate::types::*;

const HASH_ENTRY_STATUS_OFFSET: usize = 0x14;
/// Set in a hash entry's status when the second copy of the table the entry covers is active.
const SECOND_TABLE_ACTIVE: u8 = 0x40;

#[derive(Default, Debug, Serialize, Clone)]
pub struct HashEntry {
	pub block_hash: Sha1Digest,
	pub status: u8,
	pub next_block: BlockNumber,
}

#[derive(Debug, Serialize)]
pub struct HashTable {
	pub level: HashTableLevel,
	pub true_block_number: usize,
	pub entry_count: usize,
	pub address_in_file: usize,
	pub entries: Vec<HashEntry>,
}

impl Default for HashTable {
	fn default() -> Self {
		Self {
			level: HashTableLevel::First,
			true_block_number: 0,
			entry_count: 0,
			address_in_file: 0,
			entries: Vec::new(),
		}
	}
}

#[derive(Default, Debug, Serialize)]
pub struct HashTableMeta {
	pub block_step: [usize; 2],
	pub tables_per_level: [usize; 3],
	pub top_table: HashTable,
	pub first_table_address: usize,
	#[serde(skip)]
	pub allocated_block_count: usize,
}

impl HashTableMeta {
	pub fn from_header(header: &XContentHeader, format: StfsFormat) -> Result<Self, StfsError> {
		let block_step = format.block_step();
		let first_table_address = ((header.header_size as usize) + 0x0FFF) & 0xFFFF_F000;

		let stfs_vol = header.volume_descriptor.stfs_ref();
		let allocated_block_count = stfs_vol.allocated_block_count as usize;

		let tables_per_level = [
			(allocated_block_count / HASHES_PER_HASH_TABLE)
				+ if !allocated_block_count.is_multiple_of(HASHES_PER_HASH_TABLE) { 1 } else { 0 },
			0,
			0,
		];

		let top_level = header.root_hash_table_level()?;

		let mut meta = HashTableMeta {
			block_step,
			tables_per_level,
			first_table_address,
			allocated_block_count,
			top_table: HashTable { level: top_level, ..Default::default() },
		};

		meta.top_table.true_block_number = meta.compute_backing_hash_block_number_for_level(0, top_level, format);

		let base_address = (meta.top_table.true_block_number * BLOCK_SIZE) + first_table_address;
		let second_copy_active = matches!(format, StfsFormat::ReadWrite) && stfs_vol.block_separation & 2 != 0;
		meta.top_table.address_in_file = base_address + if second_copy_active { BLOCK_SIZE } else { 0 };

		meta.top_table.entry_count = allocated_block_count / DATA_BLOCKS_PER_HASH_TREE_LEVEL[top_level as usize];

		if (allocated_block_count > DATA_BLOCKS_PER_HASH_TREE_LEVEL[2]
			&& !allocated_block_count.is_multiple_of(DATA_BLOCKS_PER_HASH_TREE_LEVEL[2]))
			|| (allocated_block_count > HASHES_PER_HASH_TABLE
				&& !allocated_block_count.is_multiple_of(HASHES_PER_HASH_TABLE))
		{
			meta.top_table.entry_count += 1;
		}

		Ok(meta)
	}

	pub fn read_top_table<R: ReadAt>(&mut self, source: &R) -> Result<(), StfsError> {
		let entry_size = 0x18;
		let range_start = self.top_table.address_in_file;
		let range_end = range_start + self.top_table.entry_count * entry_size;
		let data = read_range(source, range_start..range_end)?;
		let data = data.as_ref();

		let mut cursor = Cursor::new(data);
		self.top_table.entries.reserve(self.top_table.entry_count);

		for _ in 0..self.top_table.entry_count {
			let mut hash_bytes = [0u8; 0x14];
			cursor.read_exact(&mut hash_bytes)?;
			let status = cursor.read_u8()?;
			let next_block = BlockNumber(cursor.read_u24::<BigEndian>()? as usize);
			self.top_table.entries.push(HashEntry { block_hash: Sha1Digest(hash_bytes), status, next_block });
		}

		Ok(())
	}

	pub(crate) fn compute_backing_hash_block_number_for_level(
		&self,
		block: usize,
		level: HashTableLevel,
		format: StfsFormat,
	) -> usize {
		table_position(format, level, block)
	}

	/// File offset of data block `block`. Blocks are numbered from zero up to
	/// the allocated block count, and block numbers are 24 bits.
	pub fn block_to_addr(&self, block: BlockNumber, format: StfsFormat) -> Result<usize, StfsError> {
		let block = block.0;
		if block >= self.allocated_block_count || block >= 1 << 24 {
			return Err(StfsError::InvalidBlock { block, allocated: self.allocated_block_count });
		}

		Ok((self.compute_data_block_num(block, format) * BLOCK_SIZE) + self.first_table_address)
	}

	fn compute_data_block_num(&self, block: usize, format: StfsFormat) -> usize {
		data_block_position(format, block)
	}

	pub fn read_block_hash_entry<R: ReadAt>(
		&self,
		source: &R,
		block: BlockNumber,
		format: StfsFormat,
		stfs_vol: &StfsVolumeDescriptor,
	) -> Result<HashEntry, StfsError> {
		if block.0 > stfs_vol.allocated_block_count as usize {
			return Err(StfsError::InvalidBlock { block: block.0, allocated: stfs_vol.allocated_block_count as usize });
		}

		let addr = self.block_hash_address(block.0, format, stfs_vol, source)?;
		let data = read_range(source, addr..addr + 0x18)?;
		let data = data.as_ref();

		let mut cursor = Cursor::new(data);
		let mut hash_bytes = [0u8; 0x14];
		cursor.read_exact(&mut hash_bytes)?;
		let status = cursor.read_u8()?;
		let next_block = BlockNumber(cursor.read_u24::<BigEndian>()? as usize);

		Ok(HashEntry { block_hash: Sha1Digest(hash_bytes), status, next_block })
	}

	pub(crate) fn block_hash_address<R: ReadAt>(
		&self,
		block: usize,
		format: StfsFormat,
		stfs_vol: &StfsVolumeDescriptor,
		source: &R,
	) -> Result<usize, StfsError> {
		if block > stfs_vol.allocated_block_count as usize {
			return Err(StfsError::InvalidBlock { block, allocated: stfs_vol.allocated_block_count as usize });
		}

		Ok(self.table_address(source, HashTableLevel::First, block, format, stfs_vol)?
			+ (block % HASHES_PER_HASH_TABLE) * HASH_ENTRY_SIZE)
	}

	/// File offset of the active copy of the `level` hash table that covers data block `block`.
	///
	/// Read-only volumes store one copy of each table. Read-write volumes store two, and the
	/// entry covering a table in the table above it marks the second copy active; the volume
	/// descriptor's block separation marks the top table's.
	pub fn table_address<R: ReadAt>(
		&self,
		source: &R,
		level: HashTableLevel,
		block: usize,
		format: StfsFormat,
		stfs_vol: &StfsVolumeDescriptor,
	) -> Result<usize, StfsError> {
		let base = self.compute_backing_hash_block_number_for_level(block, level, format) * BLOCK_SIZE
			+ self.first_table_address;

		let second_copy_active = match format {
			StfsFormat::ReadOnly => false,
			StfsFormat::ReadWrite if level == self.top_table.level => stfs_vol.block_separation & 2 != 0,
			StfsFormat::ReadWrite => {
				debug_assert!((level as u8) < (self.top_table.level as u8), "{level:?} is above the top table");
				let parent = HASH_TABLE_LEVELS[level as usize + 1];
				// The entry of the table in its parent, counted across the parent's level.
				let entry = block / DATA_BLOCKS_PER_HASH_TREE_LEVEL[parent as usize];
				let status = if parent == self.top_table.level {
					self.top_table
						.entries
						.get(entry)
						.ok_or(StfsError::InvalidBlock { block, allocated: self.allocated_block_count })?
						.status
				} else {
					let address = self.table_address(source, parent, block, format, stfs_vol)?
						+ (entry % HASHES_PER_HASH_TABLE) * HASH_ENTRY_SIZE
						+ HASH_ENTRY_STATUS_OFFSET;
					read_range(source, address..address + 1)?.as_ref()[0]
				};
				status & SECOND_TABLE_ACTIVE != 0
			}
		};

		Ok(if second_copy_active { base + BLOCK_SIZE } else { base })
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn block_addresses_end_at_the_allocated_count() {
		let meta = HashTableMeta {
			block_step: StfsFormat::ReadOnly.block_step(),
			allocated_block_count: 2,
			..HashTableMeta::default()
		};

		assert!(meta.block_to_addr(BlockNumber(1), StfsFormat::ReadOnly).is_ok());
		assert!(matches!(
			meta.block_to_addr(BlockNumber(2), StfsFormat::ReadOnly),
			Err(StfsError::InvalidBlock { block: 2, allocated: 2 })
		));
	}

	/// Lays out every data block and hash table of a package with three levels of tables and checks
	/// that they fill the file without overlapping.
	#[test]
	fn data_blocks_and_hash_tables_tile_the_file() {
		let allocated = 2 * DATA_BLOCKS_PER_HASH_TREE_LEVEL[2] + 2 * HASHES_PER_HASH_TABLE + 7;
		for format in [StfsFormat::ReadOnly, StfsFormat::ReadWrite] {
			let meta = HashTableMeta {
				block_step: format.block_step(),
				allocated_block_count: allocated,
				..HashTableMeta::default()
			};
			let copies = format.table_copies();

			let mut owners = Vec::new();
			for block in 0..allocated {
				owners.push((
					meta.block_to_addr(BlockNumber(block), format).unwrap() / BLOCK_SIZE,
					format!("data {block}"),
				));
			}
			let levels = [HashTableLevel::First, HashTableLevel::Second, HashTableLevel::Third];
			for (level, blocks_per_table) in levels.into_iter().zip([
				HASHES_PER_HASH_TABLE,
				DATA_BLOCKS_PER_HASH_TREE_LEVEL[2],
				HASHES_PER_HASH_TABLE_LEVEL[2],
			]) {
				for table in 0..allocated.div_ceil(blocks_per_table) {
					let position =
						meta.compute_backing_hash_block_number_for_level(table * blocks_per_table, level, format);
					for copy in 0..copies {
						owners.push((position + copy, format!("{level:?} table {table} copy {copy}")));
					}
				}
			}

			owners.sort();
			for (expected, (position, owner)) in owners.iter().enumerate() {
				assert_eq!(*position, expected, "{format:?}: {owner} is misplaced");
			}
		}
	}
}
