use std::fmt;
use std::ops::Range;

use serde::Serialize;

use crate::error::SvodError;
use crate::hash::Sha1Digest;
use crate::hash::Verification;

/// Size of a data file block and of a GDF image block.
pub const BLOCK_SIZE: u64 = 0x1000;

/// SHA-1 digests in a group hash block.
pub(crate) const HASHES_PER_BLOCK: u64 = BLOCK_SIZE / 20;

/// Group digests in the top hash block, which ends with a 36-byte trailer.
pub(crate) const TOP_HASHES: u64 = (BLOCK_SIZE - 36) / 20;

/// Data blocks one data file holds: as many groups as the top hash block covers.
pub(crate) const DATA_BLOCK_CAPACITY: u64 = TOP_HASHES * HASHES_PER_BLOCK;

/// Index of a data file in the `<header>.data` directory of an installed package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct DataFileIndex(pub u32);

impl DataFileIndex {
	/// Name of the data file. Only `Data0000` occurs, since packages with more than one data
	/// file are rejected by [`SvodLayout::new`].
	pub fn file_name(self) -> String {
		format!("Data{:04}", self.0)
	}
}

impl fmt::Display for DataFileIndex {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{}", self.0)
	}
}

/// Volume descriptor flags of an SVOD package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SvodFlags(pub u8);

impl SvodFlags {
	/// The data blocks hold the GDF volume descriptor followed by the image from
	/// `data_block_offset` on. Every measured package sets this flag alone.
	pub const DESCRIPTOR_THEN_IMAGE: Self = Self(0x40);
}

/// The fields of an XContent header that select an SVOD data layout.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SvodVolume {
	pub flags: SvodFlags,
	/// Data blocks that follow the descriptor block.
	pub data_block_count: u32,
	/// Image block stored in data block 1.
	pub data_block_offset: u32,
	pub data_file_count: u32,
	/// Bytes of all data files.
	pub data_file_combined_size: u64,
	/// SHA-1 of the top hash block of the first data file.
	pub root_hash: Sha1Digest,
}

/// Maps GDF image offsets to data file byte ranges.
///
/// A data file starts with one top hash block over the group hash blocks. Each group is a hash
/// block followed by up to [`HASHES_PER_BLOCK`] data blocks. Data block 0 holds the GDF volume
/// descriptor; data block `d >= 1` holds image block `data_block_offset + d - 1`.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SvodLayout {
	data_block_total: u64,
	data_block_offset: u64,

	root_hash: Sha1Digest,
	verification: Verification,
}

/// A physically contiguous byte range of one data file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataRun {
	pub file: DataFileIndex,
	pub range: Range<u64>,
}

impl SvodLayout {
	pub fn new(volume: SvodVolume) -> Result<Self, SvodError> {
		if volume.flags != SvodFlags::DESCRIPTOR_THEN_IMAGE {
			return Err(SvodError::UnsupportedFlags { flags: volume.flags.0 });
		}

		if volume.data_file_count != 1 {
			return Err(SvodError::UnsupportedDataFileCount { count: volume.data_file_count });
		}

		let data_block_total = u64::from(volume.data_block_count) + 1;
		if data_block_total > DATA_BLOCK_CAPACITY {
			return Err(SvodError::DataBlockCountTooLarge {
				count: volume.data_block_count,
				capacity: DATA_BLOCK_CAPACITY,
			});
		}

		let layout = Self {
			data_block_total,
			data_block_offset: u64::from(volume.data_block_offset),
			root_hash: volume.root_hash,
			verification: Verification::Checked,
		};

		let required = layout.data_file_len(DataFileIndex(0));
		if volume.data_file_combined_size != required {
			return Err(SvodError::CombinedSizeMismatch { declared: volume.data_file_combined_size, required });
		}

		Ok(layout)
	}

	/// The layout reading with `verification` instead of the default [`Verification::Checked`].
	pub fn with_verification(self, verification: Verification) -> Self {
		Self { verification, ..self }
	}

	pub fn verification(&self) -> Verification {
		self.verification
	}

	pub fn root_hash(&self) -> Sha1Digest {
		self.root_hash
	}

	pub fn data_files(&self) -> impl Iterator<Item = DataFileIndex> + use<> {
		std::iter::once(DataFileIndex(0))
	}

	/// Bytes of the data file `file`: the top hash block, one hash block per group, and the
	/// data blocks.
	pub fn data_file_len(&self, file: DataFileIndex) -> u64 {
		debug_assert_eq!(file, DataFileIndex(0));

		data_file_len(self.data_block_total)
	}

	/// Data blocks, the descriptor block included.
	pub(crate) fn data_block_total(&self) -> u64 {
		self.data_block_total
	}

	/// Image block stored in data block 1.
	pub(crate) fn data_block_offset(&self) -> u64 {
		self.data_block_offset
	}

	pub(crate) fn group_count(&self) -> u64 {
		self.data_block_total.div_ceil(HASHES_PER_BLOCK)
	}

	/// Bytes of the data blocks, hash blocks excluded.
	pub fn data_len(&self) -> u64 {
		self.data_block_total * BLOCK_SIZE
	}

	/// Offset in the data blocks of the image byte at `image_offset`.
	pub fn data_offset(&self, image_offset: u64) -> Result<u64, SvodError> {
		let image_block = image_offset / BLOCK_SIZE;
		let Some(data_block) = image_block.checked_sub(self.data_block_offset) else {
			return Err(SvodError::BeforeDataRegion { image_offset });
		};

		Ok((data_block + 1) * BLOCK_SIZE + image_offset % BLOCK_SIZE)
	}

	/// The longest physically contiguous run of at most `len` bytes starting at data offset
	/// `start`.
	pub fn run(&self, start: u64, len: u64) -> Result<DataRun, SvodError> {
		let end = start.saturating_add(len);
		if end > self.data_len() {
			return Err(SvodError::OutsideDataBlocks { range: start..end, limit: self.data_len() });
		}

		let data_block = start / BLOCK_SIZE;
		let group = data_block / HASHES_PER_BLOCK;
		let group_end = (group + 1) * HASHES_PER_BLOCK * BLOCK_SIZE;
		let run_len = len.min(group_end - start);

		let physical_start = data_block_position(data_block) + start % BLOCK_SIZE;

		Ok(DataRun { file: DataFileIndex(0), range: physical_start..physical_start + run_len })
	}

	pub fn top_hash_block(&self) -> DataRun {
		DataRun { file: DataFileIndex(0), range: 0..BLOCK_SIZE }
	}

	/// The hash block of `group`, which precedes the group's data blocks.
	pub fn group_hash_block(&self, group: u64) -> DataRun {
		let start = group_hash_block_position(group);

		DataRun { file: DataFileIndex(0), range: start..start + BLOCK_SIZE }
	}
}

/// Bytes of a data file holding `data_block_total` data blocks: the top hash block, one hash
/// block per group, and the data blocks.
pub(crate) fn data_file_len(data_block_total: u64) -> u64 {
	let groups = data_block_total.div_ceil(HASHES_PER_BLOCK);

	(1 + groups + data_block_total) * BLOCK_SIZE
}

/// Data file offset of `data_block`. The layout before a block does not depend on the blocks
/// after it, so a data file grows by appending.
pub(crate) fn data_block_position(data_block: u64) -> u64 {
	// One top hash block, then one hash block per group before this one's data.
	(data_block + 2 + data_block / HASHES_PER_BLOCK) * BLOCK_SIZE
}

/// Data file offset of the hash block of `group`.
pub(crate) fn group_hash_block_position(group: u64) -> u64 {
	(1 + group * (HASHES_PER_BLOCK + 1)) * BLOCK_SIZE
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Data file length for `data_block_count` blocks after the descriptor block.
	fn physical_len(data_block_count: u32) -> u64 {
		let total = u64::from(data_block_count) + 1;

		(1 + total.div_ceil(204) + total) * BLOCK_SIZE
	}

	fn layout(data_block_count: u32) -> SvodLayout {
		SvodLayout::new(SvodVolume {
			flags: SvodFlags::DESCRIPTOR_THEN_IMAGE,
			data_block_count,
			data_block_offset: 0x84,
			data_file_count: 1,
			data_file_combined_size: physical_len(data_block_count),
			root_hash: Sha1Digest([0; 20]),
		})
		.expect("layout is supported")
	}

	#[test]
	fn image_offsets_follow_the_descriptor_block() {
		let layout = layout(0x7D7F);

		assert_eq!(layout.data_offset(0x84000).unwrap(), 0x1000);
		assert_eq!(layout.data_offset(0x85800).unwrap(), 0x2800);
		assert!(matches!(layout.data_offset(0x83FFF), Err(SvodError::BeforeDataRegion { image_offset: 0x83FFF })));
	}

	#[test]
	fn runs_skip_group_hash_blocks() {
		let layout = layout(0x7D7F);

		assert_eq!(layout.run(0, 0x800).unwrap().range, 0x2000..0x2800);

		let last_in_group = 203 * BLOCK_SIZE;
		let run = layout.run(last_in_group + 0x10, 0x2000).unwrap();
		assert_eq!(run.range, 205 * BLOCK_SIZE + 0x10..206 * BLOCK_SIZE);

		let next = layout.run(204 * BLOCK_SIZE, 0x10).unwrap();
		assert_eq!(next.range, 207 * BLOCK_SIZE..207 * BLOCK_SIZE + 0x10);
	}

	#[test]
	fn runs_stop_at_the_data_blocks() {
		let layout = layout(1);

		assert!(layout.run(0, 2 * BLOCK_SIZE).is_ok());
		assert!(matches!(layout.run(BLOCK_SIZE, BLOCK_SIZE + 1), Err(SvodError::OutsideDataBlocks { .. })));
	}

	#[test]
	fn top_hash_block_holds_203_groups() {
		let volume = |data_block_count: u32| SvodVolume {
			flags: SvodFlags::DESCRIPTOR_THEN_IMAGE,
			data_block_count,
			data_block_offset: 0x84,
			data_file_count: 1,
			data_file_combined_size: physical_len(data_block_count),
			root_hash: Sha1Digest([0; 20]),
		};

		// Data block totals: 203 full groups, then one block into a 204th group.
		let full = 203 * 204 - 1;
		assert!(SvodLayout::new(volume(full)).is_ok());
		assert!(SvodLayout::new(volume(202 * 204)).is_ok());
		let error = SvodLayout::new(volume(full + 1)).unwrap_err();
		assert!(matches!(error, SvodError::DataBlockCountTooLarge { capacity: 41_412, .. }));
	}

	#[test]
	fn unsupported_volumes_are_rejected() {
		let supported = SvodVolume {
			flags: SvodFlags::DESCRIPTOR_THEN_IMAGE,
			data_block_count: 1,
			data_block_offset: 0x84,
			data_file_count: 1,
			data_file_combined_size: physical_len(1),
			root_hash: Sha1Digest([0; 20]),
		};

		let flags = SvodLayout::new(SvodVolume { flags: SvodFlags(0), ..supported });
		assert!(matches!(flags, Err(SvodError::UnsupportedFlags { flags: 0 })));

		let files = SvodLayout::new(SvodVolume { data_file_count: 2, ..supported });
		assert!(matches!(files, Err(SvodError::UnsupportedDataFileCount { count: 2 })));

		let blocks = SvodLayout::new(SvodVolume { data_block_count: 204 * 204, ..supported });
		assert!(matches!(blocks, Err(SvodError::DataBlockCountTooLarge { .. })));

		let size = SvodLayout::new(SvodVolume { data_file_combined_size: physical_len(1) + 1, ..supported });
		assert!(matches!(size, Err(SvodError::CombinedSizeMismatch { .. })));
	}
}
