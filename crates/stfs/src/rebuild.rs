//! Rewriting the contents of files in an STFS volume.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;

use crate::error::StfsError;
use crate::file_table::StfsFileEntry;
use crate::hash::HASH_ENTRY_SIZE;
use crate::hash::HASH_TABLE_LEVELS;
use crate::hashing::StfsHasher;
use crate::io::ReadAt;
use crate::package::StfsPackage;
use crate::types::*;

/// Offset in the XContent header of the volume descriptor's top hash table hash. The descriptor
/// starts at 0x379, and the hash follows its first eight bytes.
pub const TOP_HASH_TABLE_HASH_OFFSET: usize = 0x381;

/// Rewrites the contents of files in an STFS volume and rebuilds the hash tree above them.
///
/// `source` is the original package, and the output passed to each method holds a byte-for-byte
/// copy of it. Only the rewritten data, the hashes covering it and the top hash table hash in the
/// volume descriptor change: file sizes, block allocation and the file table stay as they are.
pub struct StfsRebuilder<'a, R> {
	package: &'a StfsPackage,
	source: &'a R,
	/// The new hash of each rewritten data block.
	block_hashes: BTreeMap<usize, Sha1Digest>,
}

impl<'a, R: ReadAt> StfsRebuilder<'a, R> {
	pub fn new(package: &'a StfsPackage, source: &'a R) -> Self {
		Self { package, source, block_hashes: BTreeMap::new() }
	}

	/// Writes the bytes `contents` yields over the data of `entry`, one block at a time. `contents`
	/// must yield exactly as many bytes as the file holds. The bytes after the end of the file in
	/// its last block keep their values.
	pub fn replace_file<W: Write + Seek>(
		&mut self,
		output: &mut W,
		entry: &StfsFileEntry,
		contents: &mut dyn Read,
	) -> Result<(), StfsError> {
		let meta = &self.package.hash_table_meta;
		let sex = self.package.sex;
		let stfs_vol = self.package.header.volume_descriptor.stfs_ref();
		let mut block = entry.starting_block_num;
		let mut block_data = [0u8; BLOCK_SIZE];
		let mut written = 0;
		while written < entry.file_size {
			let address = meta.block_to_addr(block, sex)?;
			let len = BLOCK_SIZE.min(entry.file_size - written);
			block_data.copy_from_slice(self.source.read_at(address..address + BLOCK_SIZE)?.as_ref());
			let read = read_full(contents, &mut block_data[..len])?;
			if read < len {
				return Err(StfsError::ContentsTooShort {
					name: entry.name.clone(),
					expected: entry.file_size,
					actual: written + read,
				});
			}
			write_at(output, address, &block_data[..len])?;

			if self.block_hashes.insert(block.0, StfsHasher::hash_block(&block_data)).is_some() {
				return Err(StfsError::BlockRewrittenTwice { block: block.0 });
			}
			written += len;
			if written < entry.file_size {
				block = if entry.flags & 1 != 0 {
					BlockNumber(block.0 + 1)
				} else {
					meta.read_block_hash_entry(self.source, block, sex, stfs_vol)?.next_block
				};
			}
		}

		if read_full(contents, &mut [0])? != 0 {
			return Err(StfsError::ContentsTooLong { name: entry.name.clone(), expected: entry.file_size });
		}

		Ok(())
	}

	/// Writes the hash entries of the rewritten blocks and of every hash table above them, up to the
	/// top hash table hash in the volume descriptor, and returns the new top hash table hash.
	pub fn finish<W: Write + Seek>(mut self, output: &mut W) -> Result<Sha1Digest, StfsError> {
		let top_level = self.package.hash_table_meta.top_table.level;
		let mut hashes = std::mem::take(&mut self.block_hashes);
		if hashes.is_empty() {
			return Ok(self.package.header.volume_descriptor.stfs_ref().top_hash_table_hash);
		}

		// At each level, `hashes` maps the index of a block or hash table, counted across the level,
		// to its new hash. The tables holding those entries become the next level's entries.
		for level in &HASH_TABLE_LEVELS[..=top_level as usize] {
			hashes = self.write_tables(output, *level, &hashes)?;
		}

		let (_, top_hash) = hashes.pop_first().expect("the top level has one hash table");
		write_at(output, TOP_HASH_TABLE_HASH_OFFSET, top_hash.as_bytes())?;

		Ok(top_hash)
	}

	/// Writes `hashes` into the tables of `level` and returns the new hash of each table changed.
	fn write_tables<W: Write + Seek>(
		&self,
		output: &mut W,
		level: HashTableLevel,
		hashes: &BTreeMap<usize, Sha1Digest>,
	) -> Result<BTreeMap<usize, Sha1Digest>, StfsError> {
		let mut table_hashes = BTreeMap::new();
		let mut entries = hashes.iter().peekable();
		while let Some(&(&index, _)) = entries.peek() {
			let table_index = index / HASHES_PER_HASH_TABLE;
			let first_block = table_index * HASHES_PER_HASH_TABLE * DATA_BLOCKS_PER_HASH_TREE_LEVEL[level as usize];
			let address = self.package.hash_table_meta.table_address(
				self.source,
				level,
				first_block,
				self.package.sex,
				self.package.header.volume_descriptor.stfs_ref(),
			)?;

			let mut table = [0u8; BLOCK_SIZE];
			table.copy_from_slice(self.source.read_at(address..address + BLOCK_SIZE)?.as_ref());
			while let Some((index, hash)) = entries.next_if(|(index, _)| *index / HASHES_PER_HASH_TABLE == table_index)
			{
				let offset = (index % HASHES_PER_HASH_TABLE) * HASH_ENTRY_SIZE;
				table[offset..offset + hash.0.len()].copy_from_slice(hash.as_bytes());
			}

			write_at(output, address, &table)?;
			table_hashes.insert(table_index, StfsHasher::hash_block(&table));
		}

		Ok(table_hashes)
	}
}

fn write_at<W: Write + Seek>(output: &mut W, offset: usize, bytes: &[u8]) -> Result<(), StfsError> {
	output.seek(SeekFrom::Start(offset as u64))?;
	output.write_all(bytes)?;
	Ok(())
}

/// Fills `buffer` from `reader` until it is full or the reader ends, and returns how many bytes it
/// read.
fn read_full(reader: &mut dyn Read, buffer: &mut [u8]) -> Result<usize, StfsError> {
	let mut filled = 0;
	while filled < buffer.len() {
		match reader.read(&mut buffer[filled..]) {
			Ok(0) => break,
			Ok(read) => filled += read,
			Err(error) if error.kind() == ErrorKind::Interrupted => {}
			Err(error) => return Err(error.into()),
		}
	}
	Ok(filled)
}
