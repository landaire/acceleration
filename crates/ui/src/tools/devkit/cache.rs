//! The block cache in front of a console block device: reads are served in whole 128 KiB
//! blocks, the blocks several queued reads need are fetched once in contiguous runs, and
//! sequential reads fetch the blocks after them before they are asked for.

use std::collections::HashMap;
use std::ops::Range;

/// Bytes per cached block: the most one `gethddblk` returns, so a block is one request.
pub const BLOCK_LEN: u64 = 0x2_0000;

/// Blocks fetched ahead of a sequential read.
pub const READ_AHEAD_BLOCKS: u64 = 8;
/// Blocks kept, 32 MiB.
pub const CAPACITY_BLOCKS: usize = 256;
/// Longest run fetched in one read, so a reply stays a few MiB.
const MAX_RUN_BLOCKS: u64 = 32;

struct Block {
	bytes: Box<[u8]>,
	/// Tick of the last read that used the block, for evicting the least recently used.
	used: u64,
}

pub struct BlockCache {
	/// Device length in bytes.
	size: u64,
	capacity: usize,
	read_ahead: u64,
	blocks: HashMap<u64, Block>,
	tick: u64,
	/// Where the previous read ended.
	last_end: Option<u64>,
}

impl BlockCache {
	pub fn new(size: u64, capacity: usize, read_ahead: u64) -> Self {
		Self { size, capacity, read_ahead, blocks: HashMap::new(), tick: 0, last_end: None }
	}

	fn block_count(&self) -> u64 {
		self.size.div_ceil(BLOCK_LEN)
	}

	/// The blocks `range` touches, cut at the end of the device.
	fn blocks_of(&self, range: &Range<u64>) -> Range<u64> {
		let end = range.end.min(self.size);
		if range.start >= end {
			return 0..0;
		}

		range.start / BLOCK_LEN..end.div_ceil(BLOCK_LEN)
	}

	/// The device bytes of a run of blocks, sector-aligned because blocks and the device are.
	pub fn byte_range(&self, blocks: &Range<u64>) -> Range<u64> {
		blocks.start * BLOCK_LEN..(blocks.end * BLOCK_LEN).min(self.size)
	}

	/// The runs of blocks to fetch before `ranges` can be served: the blocks they need that are
	/// not cached, with read-ahead after a read that continues the previous one, merged into
	/// contiguous runs in ascending order.
	pub fn plan(&mut self, ranges: &[Range<u64>]) -> Vec<Range<u64>> {
		let count = self.block_count();
		let mut wanted = Vec::new();
		for range in ranges {
			let blocks = self.blocks_of(range);
			if blocks.is_empty() {
				continue;
			}

			wanted.extend(blocks.clone());
			// A read that starts at or shortly after where the last one ended; reads that go back,
			// such as lookups in a table, are not.
			let sequential = self.last_end.is_some_and(|end| range.start >= end && range.start - end < BLOCK_LEN);
			if sequential && !self.blocks.contains_key(&blocks.end) {
				wanted.extend(blocks.end..(blocks.end + self.read_ahead).min(count));
			}
			self.last_end = Some(range.end);
		}

		wanted.sort_unstable();
		wanted.dedup();
		wanted.retain(|block| !self.blocks.contains_key(block));

		let mut runs: Vec<Range<u64>> = Vec::new();
		for block in wanted {
			match runs.last_mut() {
				Some(run) if run.end == block && run.end - run.start < MAX_RUN_BLOCKS => run.end += 1,
				_ => runs.push(block..block + 1),
			}
		}

		runs
	}

	/// Stores the bytes of the blocks from `first`, as fetched for a run of [`BlockCache::plan`].
	pub fn insert(&mut self, first: u64, bytes: &[u8]) {
		self.tick += 1;
		for (index, chunk) in bytes.chunks(BLOCK_LEN as usize).enumerate() {
			self.blocks.insert(first + index as u64, Block { bytes: chunk.into(), used: self.tick });
		}
	}

	/// The bytes of `range`, cut at the end of the device; `None` while a block of it is missing.
	pub fn read(&mut self, range: &Range<u64>) -> Option<Vec<u8>> {
		let blocks = self.blocks_of(range);
		if blocks.clone().any(|block| !self.blocks.contains_key(&block)) {
			return None;
		}

		self.tick += 1;
		let end = range.end.min(self.size);
		let mut bytes = Vec::with_capacity(end.saturating_sub(range.start) as usize);
		for index in blocks {
			let block = self.blocks.get_mut(&index)?;
			block.used = self.tick;
			let base = index * BLOCK_LEN;
			let from = range.start.max(base) - base;
			let to = end.min(base + block.bytes.len() as u64) - base;
			bytes.extend_from_slice(&block.bytes[from as usize..to as usize]);
		}

		Some(bytes)
	}

	/// Drops the least recently used blocks beyond the capacity.
	pub fn evict(&mut self) {
		while self.blocks.len() > self.capacity {
			let Some(oldest) = self.blocks.iter().min_by_key(|(_, block)| block.used).map(|(index, _)| *index) else {
				return;
			};
			self.blocks.remove(&oldest);
		}
	}
}

#[cfg(test)]
#[expect(clippy::single_range_in_vec_init, reason = "batch APIs take a list of ranges")]
mod tests {
	use super::*;

	fn pattern(offset: u64) -> u8 {
		(offset.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8
	}

	/// Fetches every planned run from the pattern device, as the reader does.
	fn fill(cache: &mut BlockCache, runs: &[Range<u64>]) {
		for run in runs {
			let bytes: Vec<u8> = cache.byte_range(run).map(pattern).collect();
			cache.insert(run.start, &bytes);
		}
	}

	#[test]
	fn queued_reads_of_the_same_blocks_fetch_them_once() {
		let mut cache = BlockCache::new(64 * BLOCK_LEN, 64, 0);

		let runs =
			cache.plan(&[0x10..0x20, 0x100..0x200, BLOCK_LEN - 1..BLOCK_LEN + 1, 3 * BLOCK_LEN..3 * BLOCK_LEN + 5]);

		assert_eq!(runs, vec![0..2, 3..4]);
	}

	#[test]
	fn cached_blocks_are_not_fetched_again() {
		let mut cache = BlockCache::new(64 * BLOCK_LEN, 64, 0);
		let runs = cache.plan(&[2 * BLOCK_LEN..3 * BLOCK_LEN]);
		fill(&mut cache, &runs);

		let runs = cache.plan(&[0..5 * BLOCK_LEN]);

		assert_eq!(runs, vec![0..2, 3..5]);
	}

	#[test]
	fn sequential_reads_fetch_ahead_up_to_the_end_of_the_device() {
		let mut cache = BlockCache::new(6 * BLOCK_LEN, 64, 8);
		let runs = cache.plan(&[0..0x1000]);
		assert_eq!(runs, vec![0..1], "a first read has nothing to continue");
		fill(&mut cache, &runs);

		let runs = cache.plan(&[0x1000..0x2000]);

		assert_eq!(runs, vec![1..6]);
	}

	#[test]
	fn read_ahead_waits_until_the_fetched_blocks_are_used() {
		let mut cache = BlockCache::new(64 * BLOCK_LEN, 64, 4);
		for range in [0..BLOCK_LEN, BLOCK_LEN..2 * BLOCK_LEN] {
			let runs = cache.plan(&[range]);
			fill(&mut cache, &runs);
		}

		for block in 2..5 {
			let range = block * BLOCK_LEN..(block + 1) * BLOCK_LEN;
			assert_eq!(cache.plan(&[range]), Vec::<Range<u64>>::new(), "block {block}");
		}
		assert_eq!(cache.plan(&[5 * BLOCK_LEN..6 * BLOCK_LEN]), vec![6..10]);
	}

	#[test]
	fn random_reads_do_not_fetch_ahead() {
		let mut cache = BlockCache::new(64 * BLOCK_LEN, 64, 8);
		let runs = cache.plan(&[0..0x200]);
		fill(&mut cache, &runs);

		assert_eq!(cache.plan(&[40 * BLOCK_LEN..40 * BLOCK_LEN + 0x200]), vec![40..41]);
	}

	#[test]
	fn long_runs_are_split() {
		let mut cache = BlockCache::new(100 * BLOCK_LEN, 128, 0);

		let runs = cache.plan(&[0..70 * BLOCK_LEN]);

		assert_eq!(runs, vec![0..32, 32..64, 64..70]);
	}

	#[test]
	fn reads_return_exact_bytes_across_blocks_and_the_short_last_block() {
		let size = 3 * BLOCK_LEN + 0x400;
		let mut cache = BlockCache::new(size, 64, 0);
		let ranges = [0..1, BLOCK_LEN - 3..2 * BLOCK_LEN + 9, size - 0x10..size, size - 1..size + 0x1000, 0..size];
		let runs = cache.plan(&ranges);
		assert_eq!(cache.byte_range(runs.last().unwrap()).end, size, "the last run ends at the device end");
		fill(&mut cache, &runs);

		for range in ranges {
			let expected: Vec<u8> = (range.start..range.end.min(size)).map(pattern).collect();
			assert!(cache.read(&range) == Some(expected), "{range:x?}");
		}
	}

	#[test]
	fn reads_of_missing_blocks_are_none() {
		let mut cache = BlockCache::new(8 * BLOCK_LEN, 64, 0);
		fill(&mut cache, &[0..1]);

		assert!(cache.read(&(BLOCK_LEN - 1..BLOCK_LEN + 1)).is_none());
	}

	#[test]
	fn eviction_drops_the_least_recently_used_blocks() {
		let mut cache = BlockCache::new(16 * BLOCK_LEN, 2, 0);
		fill(&mut cache, &[0..1]);
		fill(&mut cache, &[1..2]);
		assert!(cache.read(&(0..1)).is_some());
		fill(&mut cache, &[2..3]);

		cache.evict();

		assert!(cache.read(&(0..1)).is_some());
		assert!(cache.read(&(BLOCK_LEN..BLOCK_LEN + 1)).is_none());
		assert!(cache.read(&(2 * BLOCK_LEN..2 * BLOCK_LEN + 1)).is_some());
	}
}
