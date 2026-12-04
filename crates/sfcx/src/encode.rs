//! Raw big-block NAND images built from a logical image, with the spare areas the console's
//! flash driver writes.
//!
//! A logical image holds only the flash data. The spare area of every sector also records its
//! logical block number, and in the file system the block type, the sequence number and the
//! flash regions (`SfcxInitializeMetadata`). [`encode_raw`] derives these from the data and from
//! a raw image of the same console, the reference, which supplies what the logical image cannot:
//! the geometry, the bad and spare blocks, the flash regions of the file system and the blocks
//! past the logical device (the memory unit).
//!
//! The rules follow the spare areas of a raw dump of a big-block devkit flash:
//!
//! - Outside the file system (the boot region, the reserved blocks after the file system), a
//!   4 KiB unit that holds data is written with block type 0 and sequence number 0. A unit of
//!   all ones is left erased.
//! - In the file system, a block is written in 16 KiB slots up to its last slot that holds data,
//!   and the remaining slots are left erased. Every written sector carries the flash regions.
//!   The last written slot of a block holds a root directory copy (block type 44) when it parses
//!   as one; every other written slot is file data (block type 42, sequence number 0).
//! - Root directory copies get increasing sequence numbers in block order, so the mount adopts
//!   the copy in the highest block, as it adopts the newest copy on the console. A copy's number
//!   is one more than the previous copy's, and at least one more than the count of written file
//!   system blocks before it that hold no root directory copy and no data block that the newest
//!   copy allocates: the blocks of mobile files take numbers from the same counter.
//! - Mobile files (the settings files the kernel keeps in their own blocks, block types 49 to 57)
//!   record their file, size and free pages only in the spare areas. A written file system block
//!   that holds no root directory copy and no data block that the newest copy allocates is a
//!   mobile file block when its pages split into versions of mobile files the way the kernel
//!   writes them; [`crate::mobile`] rebuilds their metadata, with the files of the versions
//!   that the reference's mobile file blocks hold. Other such blocks are encoded as file data.
//!
//! With [`Reuse::UnchangedBlocks`], a logical block whose data equals the reference's is copied
//! from the reference as stored. Mobile file blocks are always encoded, so their sequence numbers
//! are consistent among themselves.

use std::ops::Range;

use crate::checked::Checked;
use crate::error::EncodeError;
use crate::error::ParseError;
use crate::error::RawError;
use crate::error::SfcxError;
use crate::format::FormatSelection;
use crate::fs::ClusterId;
use crate::fs::FAT_FREE;
use crate::fs::FAT_LINK_MASK;
use crate::fs::Filesystem;
use crate::fs::FilesystemLayout;
use crate::image::FlashImage;
use crate::image::Layout;
use crate::io;
use crate::io::SliceSource;
use crate::mobile::Identification;
use crate::mobile::LARGE_PAGE_SIZE;
use crate::mobile::MobileBlockPlan;
use crate::mobile::PAGE_SECTORS;
use crate::mobile::PlannedMobileBlock;
use crate::mobile::VersionCatalog;
use crate::raw::BlockIndex;
use crate::raw::Geometry;
use crate::raw::RAW_SECTOR_SIZE;
use crate::raw::SECTOR_DATA_SIZE;
use crate::raw::SPARE_SIZE;
use crate::raw::SpareLayout;
use crate::raw::is_erased;
use crate::root::DATA_BLOCK_SHIFT;
use crate::root::FlashRegions;
use crate::root::LocateRoot;
use crate::root::ROOT_DIRECTORY_SIZE;

const SLOT_SIZE: usize = ROOT_DIRECTORY_SIZE;
const SLOT_SECTORS: usize = SLOT_SIZE / SECTOR_DATA_SIZE;
/// Outside the file system, writes cover whole 4 KiB units.
const UNIT_SIZE: usize = 0x1000;
const UNIT_SECTORS: usize = UNIT_SIZE / SECTOR_DATA_SIZE;
const BLOCK_TYPE_RESERVED: u8 = 0;
const BLOCK_TYPE_DATA: u8 = 42;
const BLOCK_TYPE_ROOT_DIRECTORY: u8 = 44;

/// Whether blocks that the logical image does not change are copied from the reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reuse {
	/// Copy the reference's records of a logical block whose data is unchanged.
	UnchangedBlocks,
	/// Encode every logical block from its data.
	Nothing,
}

/// How a logical block was encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockEncoding {
	/// Copied from the reference as stored.
	Reused,
	/// All ones: every sector left erased.
	Erased,
	/// Outside the file system, in 4 KiB units.
	Reserved,
	/// File system data slots, the last of them a root directory copy when `root` is set.
	FileSystem { written_slots: usize, root: Option<RootCopy> },
	/// A mobile file block with `versions` versions, `nearest` of them identified by the stored
	/// versions they agree with best rather than by a stored version with the same data.
	Mobile { sequence: u32, versions: usize, nearest: usize },
}

/// A root directory copy in the last written slot of a file system block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootCopy {
	pub slot: usize,
	pub sequence: u32,
}

/// A raw image and how each logical block was encoded.
#[derive(Debug)]
pub struct RawEncoding {
	raw: Vec<u8>,
	blocks: Vec<BlockEncoding>,
}

impl RawEncoding {
	pub fn raw(&self) -> &[u8] {
		&self.raw
	}

	pub fn into_raw(self) -> Vec<u8> {
		self.raw
	}

	/// Entry `i` describes logical block `i`.
	pub fn blocks(&self) -> &[BlockEncoding] {
		&self.blocks
	}
}

/// Builds the raw image of `logical` on the console that `reference` was dumped from. The
/// warnings are those of the reference's reads.
pub fn encode_raw(reference: &[u8], logical: &[u8], reuse: Reuse) -> Result<Checked<RawEncoding>, SfcxError> {
	let source = SliceSource(reference);
	let (image, mut warnings) = FlashImage::open(&source, reference.len() as u64, FormatSelection::Raw)?.into_parts();
	let Layout::Raw(layout) = image.layout() else {
		unreachable!("a raw format selection opens a raw layout");
	};
	let geometry = layout.geometry();
	if geometry.kind().layout() != SpareLayout::BigBlock {
		return Err(EncodeError::UnsupportedKind { kind: geometry.kind() }.into());
	}
	if logical.len() as u64 != geometry.logical_size() {
		return Err(
			EncodeError::SizeMismatch { actual: logical.len() as u64, expected: geometry.logical_size() }.into()
		);
	}

	let (scan, scan_warnings) = io::drive(LocateRoot::new(layout), &source)?.into_parts();
	warnings.extend(scan_warnings);
	if scan.root().is_none() {
		return Err(ParseError::RootDirectoryNotFound { kind: geometry.kind() }.into());
	}
	let regions = scan.regions();

	let unchanged = match reuse {
		Reuse::UnchangedBlocks => {
			let (stored, read_warnings) = image.read(&source, 0..geometry.logical_size())?.into_parts();
			warnings.extend(read_warnings);
			let block_size = geometry.block_size();
			stored.chunks_exact(block_size).zip(logical.chunks_exact(block_size)).map(|(a, b)| a == b).collect()
		}
		Reuse::Nothing => vec![false; geometry.logical_block_count()],
	};
	warnings.sort_unstable();
	warnings.dedup();

	let catalog = VersionCatalog::from_raw(reference, layout);
	let plan = FileSystemPlan::new(geometry, regions, logical, &catalog);
	let mut raw = reference.to_vec();
	let mut blocks = Vec::with_capacity(geometry.logical_block_count());
	for (index, unchanged) in unchanged.into_iter().enumerate() {
		let block = BlockIndex::new(index);
		if unchanged && plan.mobile.get(block).is_none() {
			blocks.push(BlockEncoding::Reused);
			continue;
		}

		let physical = layout.translate(block).ok_or(RawError::UntranslatedBlock { block })?;
		let records = block_records(geometry, physical);
		let encoding = plan.encode_block(block, &mut raw[records]);
		blocks.push(encoding);
	}

	Ok(Checked::new(RawEncoding { raw, blocks }, warnings))
}

fn block_records(geometry: Geometry, block: BlockIndex) -> Range<usize> {
	let records = geometry.first_sector(block).records(geometry.sectors_per_block());
	records.start as usize..records.end as usize
}

/// The file system layout of a logical image and its root directory copies.
struct FileSystemPlan<'a> {
	geometry: Geometry,
	regions: FlashRegions,
	logical: &'a [u8],
	/// The root directory copies, by logical block.
	roots: Vec<(BlockIndex, RootCopy)>,
	mobile: MobileBlockPlan,
}

impl<'a> FileSystemPlan<'a> {
	fn new(geometry: Geometry, regions: FlashRegions, logical: &'a [u8], catalog: &VersionCatalog) -> Self {
		let mut plan = Self { geometry, regions, logical, roots: Vec::new(), mobile: MobileBlockPlan::default() };

		let mut candidates = Vec::new();
		for block in plan.file_system_blocks() {
			let written = plan.written_slots(block);
			if written == 0 {
				continue;
			}
			let slot = written - 1;
			if let Some(clusters) = plan.root_directory_clusters(block, slot) {
				candidates.push((block, slot, clusters));
			}
		}

		// The mount adopts the copy with the highest sequence number, which the numbering below
		// gives to the copy in the highest block.
		let allocated: Vec<bool> = {
			let mut allocated = vec![false; geometry.logical_block_count()];
			if let Some((_, _, newest)) = candidates.last() {
				for cluster in newest {
					allocated[plan.cluster_block(*cluster).get()] = true;
				}
			}
			allocated
		};

		let mobile = MobileBlockPlan::new(
			plan.file_system_blocks()
				.filter(|block| {
					plan.written_slots(*block) != 0
						&& !allocated[block.get()]
						&& !candidates.iter().any(|(root, _, _)| root == block)
				})
				.map(|block| (block, plan.block_data(block))),
			catalog,
		);
		plan.mobile = mobile;
		if candidates.is_empty() {
			return plan;
		}

		let mut unallocated_before = 0u32;
		let mut sequence = 0u32;
		let mut candidate = candidates.iter().peekable();
		for block in plan.file_system_blocks() {
			if let Some((_, slot, _)) = candidate.next_if(|(root, _, _)| *root == block) {
				sequence = (sequence + 1).max(unallocated_before + 1);
				plan.roots.push((block, RootCopy { slot: *slot, sequence }));
				continue;
			}
			if plan.written_slots(block) != 0 && !allocated[block.get()] {
				unallocated_before += 1;
			}
		}

		plan
	}

	fn file_system_blocks(&self) -> impl Iterator<Item = BlockIndex> + use<> {
		let first = self.regions.file_system_first_block().get();
		(first..first + self.regions.file_system_block_count()).map(BlockIndex::new)
	}

	fn contains(&self, block: BlockIndex) -> bool {
		let first = self.regions.file_system_first_block().get();
		(first..first + self.regions.file_system_block_count()).contains(&block.get())
	}

	fn block_data(&self, block: BlockIndex) -> &'a [u8] {
		let size = self.geometry.block_size();
		&self.logical[block.get() * size..(block.get() + 1) * size]
	}

	/// Slots up to the last one that holds data.
	fn written_slots(&self, block: BlockIndex) -> usize {
		self.block_data(block)
			.as_chunks::<SLOT_SIZE>()
			.0
			.iter()
			.rposition(|slot| !is_erased(slot))
			.map_or(0, |last| last + 1)
	}

	fn cluster_block(&self, cluster: ClusterId) -> BlockIndex {
		let offset = self.regions.data_offset() + (u64::from(cluster.get()) << DATA_BLOCK_SHIFT);
		BlockIndex::new((offset >> self.geometry.block_shift()) as usize)
	}

	/// The allocated data blocks of `slot` of `block` when it is a root directory copy: every
	/// directory record names a file whose cluster chain is valid, and the allocation table
	/// allocates exactly the clusters of those chains.
	fn root_directory_clusters(&self, block: BlockIndex, slot: usize) -> Option<Vec<ClusterId>> {
		let offset = ((block.get() as u64) << self.geometry.block_shift()) + (slot * SLOT_SIZE) as u64;
		let start = offset as usize;
		let layout = FilesystemLayout::at(&self.regions, offset);
		let filesystem = Filesystem::parse(layout, self.logical[start..start + SLOT_SIZE].to_vec()).ok()?;

		let count = self.regions.data_block_count();
		let mut chained = vec![false; usize::from(count)];
		for entry in filesystem.entries() {
			// A valid chain holds one cluster per started data block of the file.
			filesystem.file_ranges(entry).ok()?;
			let mut cluster = entry.start_cluster();
			for _ in 0..entry.size().div_ceil(SLOT_SIZE as u64) {
				chained[usize::from(cluster.get())] = true;
				cluster = ClusterId::new(filesystem.allocation_entry(cluster).ok()? & FAT_LINK_MASK);
			}
		}

		let mut allocated = Vec::new();
		for index in 0..count {
			let cluster = ClusterId::new(index);
			let Ok(entry) = filesystem.allocation_entry(cluster) else {
				break;
			};
			let in_use = entry & FAT_LINK_MASK != FAT_FREE;
			if in_use != chained[usize::from(index)] {
				return None;
			}
			if in_use {
				allocated.push(cluster);
			}
		}

		Some(allocated)
	}

	/// Writes the records of logical block `block` into `records`.
	fn encode_block(&self, block: BlockIndex, records: &mut [u8]) -> BlockEncoding {
		let data = self.block_data(block);
		let records = records.as_chunks_mut::<RAW_SECTOR_SIZE>().0;
		if is_erased(data) {
			records.as_flattened_mut().fill(0xff);
			return BlockEncoding::Erased;
		}

		let sectors = data.as_chunks::<SECTOR_DATA_SIZE>().0;
		if let Some(planned) = self.mobile.get(block) {
			return self.encode_mobile_block(planned, sectors, records);
		}

		if !self.contains(block) {
			let metadata = Metadata { block, block_type: BLOCK_TYPE_RESERVED, sequence: 0, fields: [0; 3] };
			for (unit, records) in sectors.chunks(UNIT_SECTORS).zip(records.chunks_mut(UNIT_SECTORS)) {
				let written = !is_erased(unit.as_flattened());
				write_sectors(unit, records, written.then_some(&metadata));
			}
			return BlockEncoding::Reserved;
		}

		let written_slots = self.written_slots(block);
		let root = self.roots.iter().find(|(root, _)| *root == block).map(|(_, copy)| *copy);
		let regions = region_metadata(self.geometry, self.regions);
		for (slot, (sectors, records)) in sectors.chunks(SLOT_SECTORS).zip(records.chunks_mut(SLOT_SECTORS)).enumerate()
		{
			let metadata = match root {
				Some(copy) if copy.slot == slot => {
					Metadata { block, block_type: BLOCK_TYPE_ROOT_DIRECTORY, sequence: copy.sequence, fields: regions }
				}
				_ => Metadata { block, block_type: BLOCK_TYPE_DATA, sequence: 0, fields: regions },
			};
			write_sectors(sectors, records, (slot < written_slots).then_some(&metadata));
		}

		BlockEncoding::FileSystem { written_slots, root }
	}

	/// Writes the pages of a mobile file block that the kernel wrote and erases the others.
	fn encode_mobile_block(
		&self,
		planned: &PlannedMobileBlock,
		sectors: &[[u8; SECTOR_DATA_SIZE]],
		records: &mut [[u8; RAW_SECTOR_SIZE]],
	) -> BlockEncoding {
		records.as_flattened_mut().fill(0xff);
		let pages_per_block = self.geometry.block_size() / LARGE_PAGE_SIZE;
		for write in planned.page_writes(pages_per_block) {
			let [size_low, size_high] = write.file_size.to_le_bytes();
			let metadata = Metadata {
				block: planned.block,
				block_type: write.file.block_type(),
				sequence: planned.sequence,
				fields: [size_low, size_high, write.free_pages],
			};
			let first = write.page * PAGE_SECTORS;
			let range = first..first + write.sectors;
			write_sectors(&sectors[range.clone()], &mut records[range], Some(&metadata));
		}

		let versions = planned.mobile.versions();
		let nearest = versions.iter().filter(|version| version.identification == Identification::Nearest).count();
		BlockEncoding::Mobile { sequence: planned.sequence, versions: versions.len(), nearest }
	}
}

/// The flash region bytes of file system metadata (`BigBlockRootDirectory`).
fn region_metadata(geometry: Geometry, regions: FlashRegions) -> [u8; 3] {
	let trailing =
		geometry.logical_block_count() - regions.file_system_first_block().get() - regions.file_system_block_count();
	[regions.kernel_reserved_block_count() as u8, (regions.file_system_block_count() / 4) as u8, trailing as u8]
}

/// The metadata of a written sector, in the big-block spare layout.
struct Metadata {
	block: BlockIndex,
	block_type: u8,
	sequence: u32,
	/// Bytes 7 to 9: the flash regions in file system blocks, the file size and free pages in
	/// mobile file blocks.
	fields: [u8; 3],
}

impl Metadata {
	fn spare(&self) -> [u8; SPARE_SIZE] {
		let number = self.block.get() as u16;
		let sequence = self.sequence.to_le_bytes();
		let mut spare = [0u8; SPARE_SIZE];
		spare[0] = 0xff;
		spare[1] = number as u8;
		spare[2] = (number >> 8) as u8 & 0x0f;
		spare[3] = sequence[1];
		spare[4] = sequence[2];
		spare[5] = sequence[0];
		spare[6] = sequence[3];
		spare[7..10].copy_from_slice(&self.fields);
		spare[12] = self.block_type & 0x3f;
		spare
	}
}

/// Writes each sector's data with `metadata` and its ECC, or erases the sectors.
fn write_sectors(
	sectors: &[[u8; SECTOR_DATA_SIZE]],
	records: &mut [[u8; RAW_SECTOR_SIZE]],
	metadata: Option<&Metadata>,
) {
	let Some(metadata) = metadata else {
		records.as_flattened_mut().fill(0xff);
		return;
	};

	let template = metadata.spare();
	for (data, record) in sectors.iter().zip(records) {
		let mut spare = template;
		let ecc = crate::retail::sector_ecc(data, &spare);
		let word = u32::from_le_bytes(spare[12..].try_into().expect("four ECC bytes")) & 0x3f | ecc << 6;
		spare[12..].copy_from_slice(&word.to_le_bytes());
		record[..SECTOR_DATA_SIZE].copy_from_slice(data);
		record[SECTOR_DATA_SIZE..].copy_from_slice(&spare);
	}
}
