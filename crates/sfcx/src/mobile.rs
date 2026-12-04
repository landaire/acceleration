//! Mobile file blocks of big-block flash, as the kernel's flash file system writes and reads them.
//!
//! The settings files `MobileB.dat` to `MobileJ.dat` (file indices 1 to 9) live outside the file
//! allocation table, together in one flash block. Every write of a file appends a version of it in
//! whole 2 KiB pages (`SfcxWriteMobileFile`); when the block has no room, the kernel allocates the
//! next free block, copies the newest version of every other file into it in file index order
//! and then writes the new version (`SfcxCompactLargeMobileBlock`). The mount takes the block
//! with the highest sequence number and the last version of each file in it
//! (`SfcxInspectLargeMobileBlock`).
//!
//! Each version's sectors record its file, its size and the free pages of the block after the
//! write that wrote it, and every sector of the block records the block's sequence number. A
//! logical image holds none of this, so [`MobileBlockPlan`] rebuilds it from the contents:
//!
//! - A version starts on a page boundary and spans `ceil(size / 2048)` pages (one page for an
//!   empty file). The kernel fills a page after the file's data with ones, so a version's size is
//!   the length of its data without trailing ones.
//! - The file of a version comes from the raw image of the same console: a version stored there
//!   gives its file and size. A version the raw image does not hold takes the file of the stored
//!   versions that agree with it in the most bytes.
//! - The kernel allocates each new block after the previous one, so the blocks are numbered in
//!   block order from 1, and the oldest one is the first block written after the flash was
//!   formatted, when no file existed.
//! - The first write into a block (one fragment) copies the newest version of every file that
//!   exists except the one it writes, in file index order, then writes that file's new version.
//!   Every later write is a fragment of one version.
//!
//! Copied versions are written in whole pages of four sectors; a new version is written in the
//! sectors that hold its data.

use std::collections::HashMap;

use crate::raw::BlockIndex;
use crate::raw::RAW_SECTOR_SIZE;
use crate::raw::RawLayout;
use crate::raw::SECTOR_DATA_SIZE;
use crate::raw::SPARE_SIZE;
use crate::raw::is_erased;

/// Root directory and mobile file pages of big-block flash (`SFCX_LARGE_PAGE_SIZE`).
pub const LARGE_PAGE_SIZE: usize = 0x800;
/// Sectors of a large page.
pub const PAGE_SECTORS: usize = LARGE_PAGE_SIZE / SECTOR_DATA_SIZE;
/// Block type of mobile file `i` is the base plus `i` (`SFCX_BLOCK_TYPE_MOBILE_FILE_BASE`).
const BLOCK_TYPE_MOBILE_FILE_BASE: u8 = 48;
const MOBILE_FILE_COUNT: u8 = 10;
/// A file size with this bit set marks a deleted file (`SFCX_MOBILE_FILE_ABSENT`).
const FILE_SIZE_ABSENT: u16 = 0x8000;
const BLOCK_TYPE_MASK: u8 = 0x3f;

/// One of the mobile files `MobileB.dat` (index 1) to `MobileJ.dat` (index 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MobileFile(u8);

impl MobileFile {
	/// The file of a sector's block type.
	fn from_block_type(block_type: u8) -> Option<Self> {
		let index = block_type.checked_sub(BLOCK_TYPE_MOBILE_FILE_BASE)?;
		(1..MOBILE_FILE_COUNT).contains(&index).then_some(Self(index))
	}

	pub const fn index(self) -> u8 {
		self.0
	}

	/// The letter of the file name: `B` for `MobileB.dat`.
	pub const fn letter(self) -> char {
		(b'A' + self.0) as char
	}

	pub const fn block_type(self) -> u8 {
		BLOCK_TYPE_MOBILE_FILE_BASE + self.0
	}
}

/// A set of mobile files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct FileSet(u16);

impl FileSet {
	fn insert(&mut self, file: MobileFile) {
		self.0 |= 1 << file.0;
	}

	fn contains(self, file: MobileFile) -> bool {
		self.0 & 1 << file.0 != 0
	}

	fn is_empty(self) -> bool {
		self.0 == 0
	}

	/// The files in index order.
	fn iter(self) -> impl Iterator<Item = MobileFile> {
		(1..MOBILE_FILE_COUNT).map(MobileFile).filter(move |file| self.contains(*file))
	}
}

/// A version of a mobile file stored in a raw image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StoredVersion {
	file: MobileFile,
	size: u16,
}

/// The versions of mobile files that the mobile file blocks of a raw image hold, by their data
/// without trailing ones.
#[derive(Debug, Default)]
pub struct VersionCatalog {
	/// `None` for data that versions of different files or sizes share.
	versions: HashMap<Vec<u8>, Option<StoredVersion>>,
}

impl VersionCatalog {
	/// Reads every version of the mobile file blocks of the logical device of `raw`, following
	/// each version's metadata as the mount does.
	pub fn from_raw(raw: &[u8], layout: &RawLayout) -> Self {
		let geometry = layout.geometry();
		let pages = geometry.block_size() / LARGE_PAGE_SIZE;
		let mut catalog = Self::default();
		for block in (0..geometry.logical_block_count()).map(BlockIndex::new) {
			let Some(physical) = layout.translate(block) else {
				continue;
			};
			let records = geometry.first_sector(physical).records(geometry.sectors_per_block());
			let Some(records) = raw.get(records.start as usize..records.end as usize) else {
				continue;
			};
			let records = records.as_chunks::<RAW_SECTOR_SIZE>().0;
			if MobileFile::from_block_type(spare(&records[0])[12] & BLOCK_TYPE_MASK).is_none() {
				continue;
			}

			let mut page = 0;
			while page < pages {
				let first = spare(&records[page * PAGE_SECTORS]);
				let Some(file) = MobileFile::from_block_type(first[12] & BLOCK_TYPE_MASK) else {
					page += 1;
					continue;
				};
				let size = u16::from_le_bytes([first[7], first[8]]);
				if size == 0 || size & FILE_SIZE_ABSENT != 0 {
					page += 1;
					continue;
				}

				let page_count = usize::from(size).div_ceil(LARGE_PAGE_SIZE).min(pages - page);
				let sectors = &records[page * PAGE_SECTORS..(page + page_count) * PAGE_SECTORS];
				let mut data: Vec<u8> =
					sectors.iter().flat_map(|record| record[..SECTOR_DATA_SIZE].iter().copied()).collect();
				data.truncate(usize::from(size));
				data.truncate(trimmed_len(&data));
				catalog.insert(data, StoredVersion { file, size });
				page += page_count;
			}
		}

		catalog
	}

	fn insert(&mut self, data: Vec<u8>, version: StoredVersion) {
		self.versions
			.entry(data)
			.and_modify(|stored| {
				if *stored != Some(version) {
					*stored = None;
				}
			})
			.or_insert(Some(version));
	}

	/// The stored version whose data is `data`, when only one file and size have it.
	fn lookup(&self, data: &[u8]) -> Option<StoredVersion> {
		self.versions.get(data).copied().flatten()
	}

	/// For each file, the best agreement of a stored version with `data`: the bytes at equal
	/// offsets that agree, less those that differ or that only one of the two has.
	fn agreement(&self, data: &[u8]) -> [Option<i64>; MOBILE_FILE_COUNT as usize] {
		let mut best = [None; MOBILE_FILE_COUNT as usize];
		for (stored, version) in &self.versions {
			let Some(version) = version else {
				continue;
			};
			let equal = stored.iter().zip(data).filter(|(a, b)| a == b).count() as i64;
			let total = stored.len().max(data.len()) as i64;
			let score = 2 * equal - total;
			let entry = &mut best[usize::from(version.file.0)];
			if entry.is_none_or(|best| score > best) {
				*entry = Some(score);
			}
		}

		best
	}
}

/// How the file of a version was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identification {
	/// The raw image stores a version with this data.
	Stored,
	/// The raw image's versions of this file agree with it in the most bytes.
	Nearest,
}

/// A version of a mobile file in a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MobileVersion {
	pub first_page: usize,
	pub page_count: usize,
	pub file: MobileFile,
	pub size: u16,
	pub identification: Identification,
}

impl MobileVersion {
	fn end_page(&self) -> usize {
		self.first_page + self.page_count
	}
}

/// The versions in a logical block that holds mobile files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileBlock {
	versions: Vec<MobileVersion>,
}

impl MobileBlock {
	/// Splits the data of a logical block into versions from its first page to its first erased
	/// page, after which every page must be erased. `None` when a version has no file.
	fn parse(data: &[u8], catalog: &VersionCatalog) -> Option<Self> {
		let pages: Vec<&[u8]> = data.chunks(LARGE_PAGE_SIZE).collect();
		let mut versions = Vec::new();
		let mut page = 0;
		while page < pages.len() && !is_erased(pages[page]) {
			let version = identify(&pages, page, catalog)?;
			page = version.end_page();
			versions.push(version);
		}
		if versions.is_empty() || !pages[page..].iter().all(|page| is_erased(page)) {
			return None;
		}

		Some(Self { versions })
	}

	pub fn versions(&self) -> &[MobileVersion] {
		&self.versions
	}

	fn files(&self) -> FileSet {
		let mut files = FileSet::default();
		for version in &self.versions {
			files.insert(version.file);
		}
		files
	}

	/// The number of versions of the block's first fragment when `existing` files exist before
	/// it: the copies of the other existing files in index order and the new version.
	fn first_fragment(&self, existing: FileSet) -> Option<usize> {
		if existing.is_empty() {
			return Some(1);
		}

		(1..MOBILE_FILE_COUNT).map(MobileFile).find_map(|written| {
			let copied: Vec<MobileFile> = existing.iter().filter(|file| *file != written).collect();
			let files = self.versions.iter().map(|version| version.file);
			let head_matches = files.clone().take(copied.len()).eq(copied.iter().copied());
			let new_matches = files.clone().nth(copied.len()) == Some(written);
			(head_matches && new_matches).then_some(copied.len() + 1)
		})
	}
}

/// What one page of a mobile file block holds: the sectors written in it and their metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageWrite {
	pub page: usize,
	/// The leading sectors of the page that the write programmed.
	pub sectors: usize,
	pub file: MobileFile,
	pub file_size: u16,
	/// Free pages of the block after the write (`FreePages`).
	pub free_pages: u8,
}

/// A mobile file block of a logical image and its place in the kernel's write history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedMobileBlock {
	pub block: BlockIndex,
	pub sequence: u32,
	pub mobile: MobileBlock,
	first_fragment: usize,
}

impl PlannedMobileBlock {
	/// The pages the kernel wrote, in page order. Pages missing from it are erased.
	pub fn page_writes(&self, pages_per_block: usize) -> Vec<PageWrite> {
		let versions = self.mobile.versions();
		let fragment_end = versions[self.first_fragment - 1].end_page();
		let mut writes = Vec::new();
		for (index, version) in versions.iter().enumerate() {
			let copied = index + 1 < self.first_fragment;
			let end = if index < self.first_fragment { fragment_end } else { version.end_page() };
			let free_pages = (pages_per_block - end) as u8;
			for page in 0..version.page_count {
				let sectors = if copied {
					PAGE_SECTORS
				} else {
					let written = usize::from(version.size).saturating_sub(page * LARGE_PAGE_SIZE);
					written.clamp(1, LARGE_PAGE_SIZE).div_ceil(SECTOR_DATA_SIZE)
				};
				writes.push(PageWrite {
					page: version.first_page + page,
					sectors,
					file: version.file,
					file_size: version.size,
					free_pages,
				});
			}
		}

		writes
	}
}

/// The mobile file blocks among the candidate blocks of a logical image.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MobileBlockPlan {
	blocks: Vec<PlannedMobileBlock>,
}

impl MobileBlockPlan {
	/// Takes as mobile file blocks the candidates, in block order, that split into versions that
	/// all have a file, at least one of them stored in the raw image, and whose first fragment
	/// follows from the files of the blocks before them.
	pub fn new<'a>(candidates: impl Iterator<Item = (BlockIndex, &'a [u8])>, catalog: &VersionCatalog) -> Self {
		let mut plan = Self::default();
		let mut existing = FileSet::default();
		for (block, data) in candidates {
			let Some(mobile) = MobileBlock::parse(data, catalog) else {
				continue;
			};
			if !mobile.versions.iter().any(|version| version.identification == Identification::Stored) {
				continue;
			}
			let Some(first_fragment) = mobile.first_fragment(existing) else {
				continue;
			};

			for file in mobile.files().iter() {
				existing.insert(file);
			}
			let sequence = plan.blocks.len() as u32 + 1;
			plan.blocks.push(PlannedMobileBlock { block, sequence, mobile, first_fragment });
		}

		plan
	}

	pub fn blocks(&self) -> &[PlannedMobileBlock] {
		&self.blocks
	}

	pub fn get(&self, block: BlockIndex) -> Option<&PlannedMobileBlock> {
		self.blocks.iter().find(|planned| planned.block == block)
	}
}

fn spare(record: &[u8; RAW_SECTOR_SIZE]) -> &[u8; SPARE_SIZE] {
	record[SECTOR_DATA_SIZE..].try_into().expect("a sector record ends in its spare area")
}

/// The length of `data` without its trailing ones.
fn trimmed_len(data: &[u8]) -> usize {
	data.iter().rposition(|byte| *byte != 0xff).map_or(0, |last| last + 1)
}

/// The version that starts at `page`. It spans one page, or more when the pages before its last
/// are full. A stored version with the same data decides, the shortest first; otherwise the file
/// whose stored versions agree best with one of the spans, when no other file agrees as well.
fn identify(pages: &[&[u8]], page: usize, catalog: &VersionCatalog) -> Option<MobileVersion> {
	let spans: Vec<Vec<u8>> = {
		let mut spans = Vec::new();
		let mut data = Vec::new();
		for next in &pages[page..] {
			if !data.is_empty() && is_erased(next) {
				break;
			}

			data.extend_from_slice(next);
			let len = trimmed_len(&data);
			spans.push(data[..len].to_vec());
			if len != data.len() {
				break;
			}
		}
		spans
	};

	for (index, data) in spans.iter().enumerate() {
		let page_count = index + 1;
		let Some(stored) = catalog.lookup(data) else {
			continue;
		};
		if usize::from(stored.size).div_ceil(LARGE_PAGE_SIZE).max(1) != page_count {
			continue;
		}
		return Some(MobileVersion {
			first_page: page,
			page_count,
			file: stored.file,
			size: stored.size,
			identification: Identification::Stored,
		});
	}

	let mut best: Option<(i64, usize, MobileFile)> = None;
	let mut tied = false;
	for (index, data) in spans.iter().enumerate() {
		for (file, score) in catalog.agreement(data).into_iter().enumerate() {
			let Some(score) = score else {
				continue;
			};
			let file = MobileFile(file as u8);
			match best {
				Some((best_score, _, best_file)) if score == best_score && file != best_file => tied = true,
				Some((best_score, _, _)) if score <= best_score => {}
				_ => {
					best = Some((score, index + 1, file));
					tied = false;
				}
			}
		}
	}
	let (_, page_count, file) = best?;
	if tied {
		return None;
	}

	Some(MobileVersion {
		first_page: page,
		page_count,
		file,
		size: spans[page_count - 1].len() as u16,
		identification: Identification::Nearest,
	})
}
