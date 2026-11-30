use serde::Serialize;
use std::io::Write;

use crate::error::HashedBlock;
use crate::error::StfsError;
use crate::file_table::StfsFileEntry;
use crate::file_table::StfsFileTable;
use crate::geometry::HASH_ENTRY_SIZE;
use crate::geometry::HASH_TABLE_LEVELS;
use crate::hash::HashTableMeta;
use crate::hashing::StfsHasher;
use crate::header::FileSystem;
use crate::header::XContentHeader;
use crate::io::ReadAt;
use crate::io::read_range;
use crate::types::*;

#[derive(Debug, Serialize)]
pub struct StfsPackage {
	pub header: XContentHeader,
	pub format: StfsFormat,
	pub hash_table_meta: HashTableMeta,
	pub file_table: StfsFileTable,
}

impl StfsPackage {
	pub fn open<R: ReadAt>(source: &R) -> Result<Self, StfsError> {
		// Read enough for the header (conservatively up to 0x9800 bytes)
		let header_data = read_range(source, 0..0x9800)?;
		let header = XContentHeader::parse(header_data.as_ref())?;

		let format = StfsFormat::from_header(&header)?;
		let mut hash_table_meta = HashTableMeta::from_header(&header, format)?;
		hash_table_meta.read_top_table(source)?;

		let stfs_vol = header.volume_descriptor.stfs_ref();
		let file_table = StfsFileTable::read(source, &hash_table_meta, stfs_vol, format)?;

		Ok(StfsPackage { header, format, hash_table_meta, file_table })
	}

	/// Checks the active copy of every hash table against the hash recorded above it, from the top
	/// hash table hash in the volume descriptor down, and every allocated data block against its
	/// level-0 entry. Reads one block at a time.
	pub fn verify_hash_tree<R: ReadAt>(&self, source: &R) -> Result<(), StfsError> {
		let stfs_vol = self.header.volume_descriptor.stfs_ref();
		self.verify_hash_table(source, self.hash_table_meta.top_table.level, 0, stfs_vol.top_hash_table_hash)
	}

	/// Checks the `level` table with index `index`, counted across its level, against `expected`,
	/// then everything below it.
	fn verify_hash_table<R: ReadAt>(
		&self,
		source: &R,
		level: HashTableLevel,
		index: usize,
		expected: Sha1Digest,
	) -> Result<(), StfsError> {
		let meta = &self.hash_table_meta;
		let stfs_vol = self.header.volume_descriptor.stfs_ref();
		let blocks_per_entry = DATA_BLOCKS_PER_HASH_TREE_LEVEL[level as usize];
		let first_block = index * HASHES_PER_HASH_TABLE * blocks_per_entry;

		let address = meta.table_address(source, level, first_block, self.format, stfs_vol)?;
		let mut table = [0u8; BLOCK_SIZE];
		table.copy_from_slice(read_range(source, address..address + BLOCK_SIZE)?.as_ref());
		check_hash(HashedBlock::Table { level, index }, address, expected, &table)?;

		let entries = (meta.allocated_block_count - first_block).div_ceil(blocks_per_entry).min(HASHES_PER_HASH_TABLE);
		for (slot, entry) in table.as_chunks::<HASH_ENTRY_SIZE>().0.iter().take(entries).enumerate() {
			let mut recorded = Sha1Digest::default();
			recorded.0.copy_from_slice(&entry[..size_of::<Sha1Digest>()]);
			if level == HashTableLevel::First {
				let block = first_block + slot;
				let address = meta.block_to_addr(BlockNumber(block), self.format)?;
				let data = read_range(source, address..address + BLOCK_SIZE)?;
				check_hash(HashedBlock::Data { block }, address, recorded, data.as_ref())?;
			} else {
				let child = HASH_TABLE_LEVELS[level as usize - 1];
				self.verify_hash_table(source, child, index * HASHES_PER_HASH_TABLE + slot, recorded)?;
			}
		}

		Ok(())
	}

	pub fn extract_file<R: ReadAt, W: Write>(
		&self,
		source: &R,
		writer: &mut W,
		entry: &StfsFileEntry,
	) -> Result<(), StfsError> {
		if entry.file_size == 0 {
			return Ok(());
		}

		if entry.flags & 1 != 0 {
			self.extract_consecutive_blocks(source, writer, entry)?;
		} else {
			self.extract_chained_blocks(source, writer, entry)?;
		}

		Ok(())
	}

	fn extract_consecutive_blocks<R: ReadAt, W: Write>(
		&self,
		source: &R,
		writer: &mut W,
		entry: &StfsFileEntry,
	) -> Result<(), StfsError> {
		let mut data_remaining = entry.file_size;
		let mut block = entry.starting_block_num.0;

		// Hash tables interrupt the data blocks, so read each physically contiguous run of blocks separately.
		while data_remaining > 0 {
			let run_start = self.hash_table_meta.block_to_addr(BlockNumber(block), self.format)?;
			let mut run_len = 0;
			loop {
				run_len += std::cmp::min(BLOCK_SIZE, data_remaining - run_len);
				block += 1;
				if run_len == data_remaining
					|| self.hash_table_meta.block_to_addr(BlockNumber(block), self.format)? != run_start + run_len
				{
					break;
				}
			}

			let data = read_range(source, run_start..run_start + run_len)?;
			writer.write_all(data.as_ref())?;
			data_remaining -= run_len;
		}

		Ok(())
	}

	fn extract_chained_blocks<R: ReadAt, W: Write>(
		&self,
		source: &R,
		writer: &mut W,
		entry: &StfsFileEntry,
	) -> Result<(), StfsError> {
		let mut data_remaining = entry.file_size;
		let mut block_count = data_remaining / BLOCK_SIZE;
		if !data_remaining.is_multiple_of(BLOCK_SIZE) {
			block_count += 1;
		}

		let stfs_vol = self.header.volume_descriptor.stfs_ref();
		let mut block = entry.starting_block_num;

		for _ in 0..block_count {
			let read_len = std::cmp::min(BLOCK_SIZE, data_remaining);
			let block_address = self.hash_table_meta.block_to_addr(block, self.format)?;

			let data = read_range(source, block_address..block_address + read_len)?;
			writer.write_all(data.as_ref())?;

			let hash_entry = self.hash_table_meta.read_block_hash_entry(source, block, self.format, stfs_vol)?;
			block = hash_entry.next_block;
			data_remaining -= read_len;
		}

		Ok(())
	}
}

fn check_hash(hashed: HashedBlock, address: usize, expected: Sha1Digest, data: &[u8]) -> Result<(), StfsError> {
	let actual = StfsHasher::hash_block(data);
	if actual == expected { Ok(()) } else { Err(StfsError::HashMismatch { hashed, address, expected, actual }) }
}

impl StfsFormat {
	pub fn from_header(header: &XContentHeader) -> Result<Self, StfsError> {
		if let FileSystem::STFS(stfs) = &header.volume_descriptor {
			if (!stfs.block_separation) & 1 == 0 { Ok(StfsFormat::ReadOnly) } else { Ok(StfsFormat::ReadWrite) }
		} else {
			Err(StfsError::InvalidPackageType)
		}
	}
}
