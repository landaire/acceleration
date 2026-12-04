//! Hash-chain match finder that collects every useful match candidate per
//! position for the optimal parser.
//!
//! [`MatchFinder`] is **stateful across calls**: it keeps a sliding-window
//! history of previously seen bytes plus hash chains rooted in that history,
//! so matches can reference bytes up to the LZX window back, spanning chunk
//! boundaries.
//!
//! For each position the finder reports a list of `(length, offset)` pairs
//! with strictly increasing length; each entry carries the smallest offset
//! found for lengths in `(previous.length, length]`. A direct-mapped table
//! keyed on two bytes supplies the nearest length-2 candidate, and a chain
//! keyed on a three-byte hash supplies longer ones.

use std::ops::Range;

const HASH_BITS: u32 = 16;
const HASH_SIZE: usize = 1 << HASH_BITS;

/// Candidates inspected per chain walk.
const MAX_CHAIN_DEPTH: usize = 1024;

/// A match at least this long ends the chain walk, and the parser does not
/// search the positions it covers.
pub const NICE_LEN: usize = 128;

pub const MAX_MATCH: usize = crate::block::MAX_MATCH_LEN;

const NONE: u32 = u32::MAX;

/// One candidate match: `length` bytes at distance `offset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
	pub length: u32,
	pub offset: u32,
}

/// Candidates for each position of one frame, stored flat.
pub struct CandidateTable {
	/// `items[starts[i]..starts[i + 1]]` belong to frame position `i`.
	starts: Vec<u32>,
	items: Vec<Candidate>,
}

impl CandidateTable {
	pub fn at(&self, i: usize) -> &[Candidate] {
		&self.items[self.starts[i] as usize..self.starts[i + 1] as usize]
	}
}

fn hash3(bytes: &[u8]) -> usize {
	let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]);
	(v.wrapping_mul(2654435761) >> (32 - HASH_BITS)) as usize
}

fn hash2(bytes: &[u8]) -> usize {
	u16::from_le_bytes([bytes[0], bytes[1]]) as usize
}

/// Length of the longest common prefix of `a` and `b`, capped at `max`.
///
/// Compares 8 bytes at a time via native-endian `u64` loads + XOR, finding
/// the first mismatching byte by bit-scanning the XOR.
pub fn common_prefix_len(a: &[u8], b: &[u8], max: usize) -> usize {
	let max = max.min(a.len()).min(b.len());
	let mut len = 0;
	while len + 8 <= max {
		let aw = u64::from_ne_bytes(a[len..len + 8].try_into().unwrap());
		let bw = u64::from_ne_bytes(b[len..len + 8].try_into().unwrap());
		let diff = aw ^ bw;
		if diff == 0 {
			len += 8;
			continue;
		}
		// The first mismatching byte in memory order is the low byte on LE
		// and the high byte on BE.
		let bit = if cfg!(target_endian = "little") { diff.trailing_zeros() } else { diff.leading_zeros() };
		return len + (bit / 8) as usize;
	}
	while len < max && a[len] == b[len] {
		len += 1;
	}
	len
}

/// Stateful, cross-chunk match finder.
///
/// ## 4 GiB input limit
///
/// Absolute byte positions stored in the hash tables are truncated to
/// `u32`. Once more than `u32::MAX` bytes have been fed through a single
/// `MatchFinder`, stored positions no longer compare correctly against
/// `base`, every candidate is rejected as stale, and the encoder falls back
/// to all-literal output. The stream stays valid; only the ratio degrades.
pub struct MatchFinder {
	/// Largest offset the target window can encode.
	max_offset: usize,
	/// Window history followed by bytes not yet trimmed. Absolute position
	/// `base + i` lives at `history[i]`.
	history: Vec<u8>,
	base: u64,
	/// Most recent absolute position per three-byte hash, or `NONE`.
	head3: Vec<u32>,
	/// Most recent absolute position per two-byte value, or `NONE`.
	head2: Vec<u32>,
	/// `prev[i]` links `base + i` to the previous position with the same
	/// three-byte hash, or `NONE`.
	prev: Vec<u32>,
}

impl MatchFinder {
	pub fn new(max_offset: usize) -> Self {
		Self {
			max_offset,
			history: Vec::new(),
			base: 0,
			head3: vec![NONE; HASH_SIZE],
			head2: vec![NONE; 1 << 16],
			prev: Vec::new(),
		}
	}

	/// Append `data` to the history and return its starting index in
	/// [`history`][Self::history].
	pub fn append(&mut self, data: &[u8]) -> usize {
		let start = self.history.len();
		self.history.extend_from_slice(data);
		self.prev.resize(self.history.len(), NONE);
		debug_assert!(
			self.base + self.history.len() as u64 <= u32::MAX as u64,
			"lzxc MatchFinder: input crossed 4 GiB; construct a fresh Encoder per segment"
		);
		start
	}

	pub fn history(&self) -> &[u8] {
		&self.history
	}

	/// Collect the candidates of each of `frames`, history ranges in order, inserting their
	/// positions into the hash tables. Match lengths are capped at the end of each frame, so no
	/// match crosses it.
	///
	/// The positions are inserted first, which records each position's three-byte chain head;
	/// the searches then only read the tables, so runs of frames are searched on separate
	/// threads where the target has them. Each run starts from a copy of the two-byte table as it
	/// was before its first frame, which keeps the candidates those of a search in order.
	pub fn collect_frames(&mut self, frames: &[Range<usize>]) -> Vec<CandidateTable> {
		let run_len = frames.len().div_ceil(parallelism(frames.len())).max(1);
		let mut runs = Vec::with_capacity(frames.len().div_ceil(run_len));
		for run in frames.chunks(run_len) {
			runs.push((run, self.head2.clone()));
			for frame in run {
				self.insert(frame.clone());
			}
		}

		let search =
			Search { history: &self.history, prev: &self.prev, base: self.base, max_offset: self.max_offset as u64 };
		if runs.len() <= 1 {
			return runs.into_iter().flat_map(|(run, head2)| search.frames(run, head2)).collect();
		}
		let search = &search;
		std::thread::scope(|scope| {
			let handles: Vec<_> =
				runs.into_iter().map(|(run, head2)| scope.spawn(move || search.frames(run, head2))).collect();
			handles.into_iter().flat_map(|handle| handle.join().expect("a candidate search does not panic")).collect()
		})
	}

	/// Record the chain heads of history positions `range` and make each the head of its chains.
	fn insert(&mut self, range: Range<usize>) {
		for p in range {
			let p_abs = (self.base + p as u64) as u32;
			if p + 2 <= self.history.len() {
				self.head2[hash2(&self.history[p..])] = p_abs;
			}
			if p + 3 <= self.history.len() {
				let h = hash3(&self.history[p..]);
				self.prev[p] = self.head3[h];
				self.head3[h] = p_abs;
			}
		}
	}

	/// Drop history older than the window. The drain shifts every retained
	/// byte, so it only runs once the history has grown to twice the
	/// retained size; stale table entries are rejected lazily by `collect_frames`.
	pub fn trim(&mut self) {
		let keep = self.max_offset + crate::MAX_CHUNK_SIZE;
		if self.history.len() >= keep.saturating_mul(2) {
			let drop = self.history.len() - keep;
			self.history.drain(0..drop);
			self.prev.drain(0..drop);
			self.base += drop as u64;
		}
	}
}

/// Threads to search `frames` frames on: at most half the cores, at least one.
fn parallelism(frames: usize) -> usize {
	if cfg!(target_family = "wasm") {
		return 1;
	}

	let cores = std::thread::available_parallelism().map_or(1, usize::from);
	(cores / 2).min(frames).max(1)
}

/// The read-only search of history positions whose chain heads are recorded.
struct Search<'a> {
	history: &'a [u8],
	prev: &'a [u32],
	base: u64,
	max_offset: u64,
}

impl Search<'_> {
	/// The history index of `candidate` when it precedes `p_abs` within the window.
	fn in_window(&self, candidate: u32, p_abs: u64) -> Option<usize> {
		if candidate == NONE {
			return None;
		}
		let c = candidate as u64;
		if c < self.base || c >= p_abs || p_abs - c > self.max_offset {
			return None;
		}
		Some((c - self.base) as usize)
	}

	/// The candidates of each of `frames`, with `head2` the two-byte table before the first.
	fn frames(&self, frames: &[Range<usize>], mut head2: Vec<u32>) -> Vec<CandidateTable> {
		frames.iter().map(|frame| self.frame(frame.clone(), &mut head2)).collect()
	}

	fn frame(&self, frame: Range<usize>, head2: &mut [u32]) -> CandidateTable {
		let history = self.history;
		let end = frame.end;
		let mut out = CandidateTable { starts: Vec::with_capacity(frame.len() + 1), items: Vec::new() };
		for p in frame {
			out.starts.push(out.items.len() as u32);
			let p_abs = self.base + p as u64;
			let max_len = MAX_MATCH.min(end - p);
			let mut best = 1usize;

			if p + 2 <= history.len() {
				let h = hash2(&history[p..]);
				if max_len >= 2
					&& let Some(c) = self.in_window(head2[h], p_abs)
				{
					let len = common_prefix_len(&history[c..], &history[p..], max_len);
					if len >= 2 {
						out.items.push(Candidate { length: len as u32, offset: (p - c) as u32 });
						best = len;
					}
				}
				head2[h] = p_abs as u32;
			}

			if p + 3 > history.len() {
				continue;
			}
			let mut candidate = self.prev[p];
			let mut depth = 0;
			while best < max_len.min(NICE_LEN) && depth < MAX_CHAIN_DEPTH {
				let Some(c) = self.in_window(candidate, p_abs) else { break };
				candidate = self.prev[c];
				depth += 1;
				// A candidate can only beat `best` if it matches at index `best`.
				if history[c + best] != history[p + best] {
					continue;
				}
				let len = common_prefix_len(&history[c..], &history[p..], max_len);
				if len > best {
					out.items.push(Candidate { length: len as u32, offset: (p - c) as u32 });
					best = len;
				}
			}
		}
		out.starts.push(out.items.len() as u32);

		out
	}
}

#[cfg(test)]
#[expect(clippy::single_range_in_vec_init, reason = "collect_frames takes a list of frame ranges")]
mod tests {
	use super::*;

	fn candidates(input: &[u8]) -> CandidateTable {
		let mut mf = MatchFinder::new(1 << 16);
		let start = mf.append(input);
		mf.collect_frames(&[start..start + input.len()]).pop().unwrap()
	}

	#[test]
	fn no_matches_short_input() {
		let table = candidates(b"ab");
		assert!(table.at(0).is_empty());
		assert!(table.at(1).is_empty());
	}

	#[test]
	fn finds_simple_repeat() {
		let table = candidates(b"abcdabcd");
		assert_eq!(table.at(4), &[Candidate { length: 4, offset: 4 }]);
	}

	#[test]
	fn lengths_increase_and_offsets_are_nearest() {
		// At the final "abcX", "ab" occurs 4 back and "abcX" 12 back.
		let table = candidates(b"abcXabYYabZZabcX");
		assert_eq!(table.at(12), &[Candidate { length: 2, offset: 4 }, Candidate { length: 4, offset: 12 }]);
	}

	#[test]
	fn cross_call_match_detected() {
		let mut mf = MatchFinder::new(1 << 16);
		let first = b"filler-bytes-here..WXYZ";
		let start = mf.append(first);
		mf.collect_frames(&[start..start + first.len()]);
		let second = b"more-WXYZ";
		let start = mf.append(second);
		let table = mf.collect_frames(&[start..start + second.len()]).pop().unwrap();
		assert!(table.at(5).iter().any(|c| c.length == 4 && c.offset == 9));
	}

	#[test]
	fn lengths_stop_at_end() {
		let mut mf = MatchFinder::new(1 << 16);
		let input = [7u8; 64];
		let start = mf.append(&input);
		let table = mf.collect_frames(&[start..start + 32]).pop().unwrap();
		assert_eq!(table.at(10), &[Candidate { length: 22, offset: 1 }]);
	}

	/// Frames searched in parallel runs find what frames searched one at a time find.
	#[test]
	fn parallel_runs_match_a_search_in_order() {
		let mut state = 0x2545_f491u32;
		let input: Vec<u8> = (0..40 * 1024)
			.map(|i| {
				state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
				if state >> 28 < 6 { (i / 7) as u8 } else { (state >> 16) as u8 }
			})
			.collect();
		let frames: Vec<Range<usize>> = (0..input.len()).step_by(1024).map(|start| start..start + 1024).collect();

		let mut parallel = MatchFinder::new(1 << 15);
		parallel.append(&input);
		let parallel = parallel.collect_frames(&frames);
		let mut serial = MatchFinder::new(1 << 15);
		serial.append(&input);
		for (frame, table) in frames.iter().zip(&parallel) {
			let expected = serial.collect_frames(std::slice::from_ref(frame)).pop().unwrap();
			assert_eq!(table.starts, expected.starts);
			assert_eq!(table.items, expected.items);
		}
	}
}
