//! Checks of a package's hash tree for callers that read the data files themselves, a group at a
//! time, such as the check of a package just written. The checks hash the data, so a caller can
//! run them on another thread.

use crate::error::SvodError;
use crate::hash::HashTable;
use crate::hash::HashedBlock;
use crate::hash::Sha1Digest;
use crate::layout::BLOCK_SIZE;
use crate::layout::HASHES_PER_BLOCK;
use crate::layout::SvodLayout;
use crate::layout::TOP_HASHES;
use crate::read::verify;

/// Checks the top hash block of every data file of `layout`, `tops[i]` of data file `i`, against
/// the root hash and the chain they record. Returns the digest each group hash block must have,
/// in group order.
pub fn check_top_blocks<T>(layout: &SvodLayout, tops: &[T]) -> Result<Vec<Sha1Digest>, SvodError>
where
	T: AsRef<[u8]>,
{
	let expected_files = layout.data_file_count() as usize;
	if tops.len() != expected_files {
		return Err(SvodError::DataFileCount { expected: expected_files, actual: tops.len() });
	}

	let mut digests = Vec::with_capacity(layout.group_count() as usize);
	let mut expected = layout.root_hash();
	for (file, top) in layout.data_files().zip(tops) {
		let top = top.as_ref();
		if top.len() as u64 != BLOCK_SIZE {
			return Err(SvodError::ShortRead { file, range: layout.top_hash_block_of(file).range, actual: top.len() });
		}
		verify(HashedBlock::Top { file }, expected, top)?;

		let table = HashTable::parse(top);
		let first = u64::from(file.0) * TOP_HASHES;
		let groups = (layout.group_count() - first).min(TOP_HASHES);
		digests.extend((0..groups).map(|group| table.entry(group)));
		expected = table.entry(TOP_HASHES);
	}

	Ok(digests)
}

/// Checks group `group` read back from its data file: its hash block against `expected`, the
/// digest the top hash block records for it, and each of its data blocks against the hash block.
pub fn check_group(group: u64, expected: Sha1Digest, hash_block: &[u8], data: &[u8]) -> Result<(), SvodError> {
	verify(HashedBlock::Group { group }, expected, hash_block)?;

	let table = HashTable::parse(hash_block);
	let first = group * HASHES_PER_BLOCK;
	for (index, block) in data.chunks(BLOCK_SIZE as usize).enumerate() {
		verify(HashedBlock::Data { data_block: first + index as u64 }, table.entry(index as u64), block)?;
	}

	Ok(())
}
