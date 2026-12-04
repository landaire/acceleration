//! The block map: every block of an image with its state, ECC failures and the regions it holds.
//! A [`BlockMapPlan`] holds what the map needs besides the image bytes, so the map can be built
//! where the bytes are, such as on another thread or in a worker.

use std::ops::Range;

use crate::raw::RAW_SECTOR_SIZE;
use crate::raw::SPARE_SIZE;
use crate::raw::SectorRecord;
use crate::raw::is_erased;
use crate::retail::ecc::record_fails_ecc;

/// The block size the block map uses for a logical image, which records none.
pub const LOGICAL_BLOCK_SIZE: usize = 0x4000;

/// A part of the flash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FlashRegion {
	Header,
	Smc,
	KeyVault,
	BootLoaders,
	PatchSlots,
	FileSystem,
	/// A spare block that replaces no bad block.
	Spare,
	/// A block past the configured flash size, which holds the memory unit.
	MemoryUnit,
}

impl FlashRegion {
	pub const ALL: [Self; 8] = [
		Self::Header,
		Self::Smc,
		Self::KeyVault,
		Self::BootLoaders,
		Self::PatchSlots,
		Self::FileSystem,
		Self::Spare,
		Self::MemoryUnit,
	];

	pub const fn name(self) -> &'static str {
		match self {
			Self::Header => "Header",
			Self::Smc => "SMC",
			Self::KeyVault => "Keyvault",
			Self::BootLoaders => "Boot loaders",
			Self::PatchSlots => "Patch slots",
			Self::FileSystem => "File system",
			Self::Spare => "Spare",
			Self::MemoryUnit => "Memory unit",
		}
	}

	const fn bit(self) -> u16 {
		1 << self as u16
	}
}

/// The regions a block holds part of.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RegionSet(u16);

impl RegionSet {
	pub const fn contains(self, region: FlashRegion) -> bool {
		self.0 & region.bit() != 0
	}

	pub const fn is_empty(self) -> bool {
		self.0 == 0
	}

	fn insert(&mut self, region: FlashRegion) {
		self.0 |= region.bit();
	}

	pub fn iter(self) -> impl Iterator<Item = FlashRegion> {
		FlashRegion::ALL.into_iter().filter(move |region| self.contains(*region))
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum BlockState {
	Good,
	/// Every byte of the block, spare areas included, is erased.
	Erased,
	/// The bad-block marker is set.
	Bad,
}

/// One block of the block map: a physical block of a raw image, or a 16 KiB block of a logical
/// image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BlockInfo {
	pub index: usize,
	pub state: BlockState,
	/// Sectors whose stored ECC disagrees with their contents; `None` for a logical image.
	pub ecc_errors: Option<u32>,
	/// The logical block the block holds.
	pub holds: Option<usize>,
	pub regions: RegionSet,
}

/// The raw geometry and bad-block map that a raw image's block map needs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct RawBlocks {
	/// Logical bytes per block.
	pub block_size: usize,
	pub sectors_per_block: usize,
	pub block_count: usize,
	pub logical_block_count: usize,
	/// Offset in the spare area of the bad-block marker.
	pub bad_block_marker: usize,
	/// Entry `p` names the logical block that physical block `p` holds.
	pub holder: Vec<Option<usize>>,
}

/// What the block map of an image needs besides its bytes. See [`crate::retail::FlashReport::block_map_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BlockMapPlan {
	pub(crate) raw: Option<RawBlocks>,
	pub(crate) regions: Vec<(FlashRegion, Range<u64>)>,
}

impl BlockMapPlan {
	/// Every block of the image `bytes`.
	pub fn block_map(&self, bytes: &[u8]) -> Vec<BlockInfo> {
		let Some(raw) = &self.raw else {
			return bytes
				.chunks(LOGICAL_BLOCK_SIZE)
				.enumerate()
				.map(|(index, block)| BlockInfo {
					index,
					state: if is_erased(block) { BlockState::Erased } else { BlockState::Good },
					ecc_errors: None,
					holds: Some(index),
					regions: self.regions_of(index, LOGICAL_BLOCK_SIZE),
				})
				.collect();
		};

		bytes
			.chunks_exact(raw.sectors_per_block * RAW_SECTOR_SIZE)
			.enumerate()
			.map(|(index, block)| {
				let records = block.as_chunks::<RAW_SECTOR_SIZE>().0;
				let spare: &[u8; SPARE_SIZE] = SectorRecord::new(&records[0]).spare;
				let erased = records.iter().all(|record| SectorRecord::new(record).is_erased());
				let state = if erased {
					BlockState::Erased
				} else if spare[raw.bad_block_marker] != 0xff {
					BlockState::Bad
				} else {
					BlockState::Good
				};
				let ecc_errors = records.iter().filter(|record| record_fails_ecc(record)).count() as u32;
				let holds = raw.holder.get(index).copied().flatten();
				let regions = match holds {
					Some(logical) => self.regions_of(logical, raw.block_size),
					// A bad logical block that no spare replaces still has its place in the layout.
					None if index < raw.logical_block_count => self.regions_of(index, raw.block_size),
					None => {
						let mut set = RegionSet::default();
						if index >= raw.block_count {
							set.insert(FlashRegion::MemoryUnit);
						} else {
							set.insert(FlashRegion::Spare);
						}
						set
					}
				};
				BlockInfo { index, state, ecc_errors: Some(ecc_errors), holds, regions }
			})
			.collect()
	}

	/// The regions of logical block `logical`; a block outside every located region belongs to
	/// the file system.
	fn regions_of(&self, logical: usize, block_size: usize) -> RegionSet {
		let block = (logical * block_size) as u64..((logical + 1) * block_size) as u64;
		let mut set = RegionSet::default();
		for (region, range) in &self.regions {
			if range.start < block.end && block.start < range.end {
				set.insert(*region);
			}
		}
		if set.is_empty() {
			set.insert(FlashRegion::FileSystem);
		}
		set
	}
}
