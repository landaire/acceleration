use fskit::ReadAt;

use crate::error::SvodError;
use crate::hash::HashTable;
use crate::hash::HashedBlock;
use crate::hash::Sha1Digest;
use crate::hash::Verification;
use crate::layout::BLOCK_SIZE;
use crate::layout::DataFileIndex;
use crate::layout::DataRun;
use crate::layout::HASHES_PER_BLOCK;
use crate::layout::SvodLayout;
use crate::layout::TOP_HASHES;

/// Verified hash tables kept between reads: the top tables of the data files up to the last
/// one read, and the most recently used group table.
#[derive(Debug, Default)]
pub(crate) struct HashCache {
	tops: Vec<HashTable>,
	group: Option<(u64, HashTable)>,
}

impl HashCache {
	/// The verified top table of `file`, verifying the top tables of the files before it first:
	/// each file's top table holds the digest of the next file's.
	fn top_table<S>(&mut self, source: &S, layout: &SvodLayout, file: DataFileIndex) -> Result<&HashTable, SvodError>
	where
		S: ReadAt<DataFileIndex>,
	{
		while self.tops.len() <= file.0 as usize {
			let next = DataFileIndex(self.tops.len() as u32);
			let expected = match self.tops.last() {
				Some(previous) => previous.entry(TOP_HASHES),
				None => layout.root_hash(),
			};
			let run = layout.top_hash_block_of(next);
			let bytes = read_run(source, &run)?;
			verify(HashedBlock::Top { file: next }, expected, bytes.as_ref())?;
			self.tops.push(HashTable::parse(bytes.as_ref()));
		}

		Ok(&self.tops[file.0 as usize])
	}

	/// The verified hash table of `group`, verifying the top tables first if needed.
	fn group_table<S>(&mut self, source: &S, layout: &SvodLayout, group: u64) -> Result<&HashTable, SvodError>
	where
		S: ReadAt<DataFileIndex>,
	{
		let table = match self.group.take() {
			Some((cached, table)) if cached == group => table,
			_ => {
				let run = layout.group_hash_block(group);
				let expected = self.top_table(source, layout, run.file)?.entry(group % TOP_HASHES);
				let bytes = read_run(source, &run)?;
				verify(HashedBlock::Group { group }, expected, bytes.as_ref())?;
				HashTable::parse(bytes.as_ref())
			}
		};

		Ok(&self.group.insert((group, table)).1)
	}
}

/// Reads one physically contiguous run.
pub(crate) fn read_run<'a, S>(source: &'a S, run: &'a DataRun) -> Result<impl AsRef<[u8]> + 'a, SvodError>
where
	S: ReadAt<DataFileIndex>,
{
	let bytes = source.read_at(&run.file, run.range.clone()).map_err(|source| SvodError::Read {
		file: run.file,
		range: run.range.clone(),
		source,
	})?;

	let actual = bytes.as_ref().len();
	if actual as u64 != run.range.end - run.range.start {
		return Err(SvodError::ShortRead { file: run.file, range: run.range.clone(), actual });
	}

	Ok(bytes)
}

/// Passes `len` bytes of data blocks from data offset `start` to `sink`, one run at a time.
///
/// With [`Verification::Checked`], each run is widened to whole data blocks and every block is
/// checked against its group table before any of its bytes reach `sink`.
pub(crate) fn read_data<S, F>(
	source: &S,
	layout: &SvodLayout,
	cache: &mut HashCache,
	start: u64,
	len: u64,
	mut sink: F,
) -> Result<(), SvodError>
where
	S: ReadAt<DataFileIndex>,
	F: FnMut(&[u8]) -> Result<(), SvodError>,
{
	let end = start.saturating_add(len);
	let mut position = start;

	while position < end {
		let run = layout.run(position, end - position)?;
		let run_len = run.range.end - run.range.start;

		match layout.verification() {
			Verification::Unchecked => {
				let bytes = read_run(source, &run)?;
				sink(bytes.as_ref())?;
			}
			Verification::Checked => {
				let first_block = position / BLOCK_SIZE;
				let blocks_end = (position + run_len).div_ceil(BLOCK_SIZE);
				let aligned_start = first_block * BLOCK_SIZE;

				// Whole blocks of one group, so the widened run stays physically contiguous.
				let aligned = layout.run(aligned_start, blocks_end * BLOCK_SIZE - aligned_start)?;
				let table = cache.group_table(source, layout, first_block / HASHES_PER_BLOCK)?;
				let bytes = read_run(source, &aligned)?;
				let bytes = bytes.as_ref();

				for (data_block, block) in (first_block..).zip(bytes.chunks(BLOCK_SIZE as usize)) {
					let expected = table.entry(data_block % HASHES_PER_BLOCK);
					verify(HashedBlock::Data { data_block }, expected, block)?;
				}

				let offset = (position - aligned_start) as usize;
				sink(&bytes[offset..offset + run_len as usize])?;
			}
		}

		position += run_len;
	}

	Ok(())
}

pub(crate) fn verify(block: HashedBlock, expected: Sha1Digest, bytes: &[u8]) -> Result<(), SvodError> {
	let calculated = Sha1Digest::of(bytes);
	if calculated != expected {
		return Err(SvodError::HashMismatch { block, expected, calculated });
	}

	Ok(())
}
