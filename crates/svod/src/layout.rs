use std::fmt;
use std::ops::Range;

use serde::Serialize;

use crate::error::SvodError;
use crate::gdf::Sector;
use crate::hash::Sha1Digest;
use crate::hash::Verification;

/// Size of a data file block and of a GDF image block.
pub const BLOCK_SIZE: u64 = 0x1000;

/// SHA-1 digests in a group hash block.
pub const HASHES_PER_BLOCK: u64 = BLOCK_SIZE / 20;

/// Group digests in the top hash block, which ends with a 36-byte trailer. A data file that is
/// followed by another stores the SHA-1 of the next file's top hash block at the start of the
/// trailer.
pub const TOP_HASHES: u64 = (BLOCK_SIZE - 36) / 20;

/// Data blocks one data file holds: as many groups as the top hash block covers.
pub const DATA_BLOCK_CAPACITY: u64 = TOP_HASHES * HASHES_PER_BLOCK;

/// GDF sector of the volume descriptor.
const VOLUME_DESCRIPTOR_SECTOR: Sector = Sector(32);

/// Index of a data file in the `<header>.data` directory of an installed package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct DataFileIndex(pub u32);

impl DataFileIndex {
	/// Name of the data file: `Data0000`, `Data0001`, ...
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
	/// The data blocks hold the GDF image from image block `data_block_offset` on. Games on
	/// Demand packages written by iso2god set no flags and store the game partition from its
	/// first block.
	pub const IMAGE: Self = Self(0);

	/// The data blocks hold the GDF volume descriptor followed by the image from
	/// `data_block_offset` on. Every measured console-installed package sets this flag alone.
	pub const DESCRIPTOR_THEN_IMAGE: Self = Self(0x40);
}

/// The fields of an XContent header that select an SVOD data layout.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SvodVolume {
	pub flags: SvodFlags,
	/// Data blocks, after the descriptor block when the flags store one.
	pub data_block_count: u32,
	/// Image block stored in the first data block of the image.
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
/// block followed by up to [`HASHES_PER_BLOCK`] data blocks, and a data file holds up to
/// [`DATA_BLOCK_CAPACITY`] data blocks; the data blocks continue in the next data file.
///
/// With [`SvodFlags::DESCRIPTOR_THEN_IMAGE`], data block 0 holds the GDF volume descriptor and
/// data block `d >= 1` holds image block `data_block_offset + d - 1`. With [`SvodFlags::IMAGE`],
/// data block `d` holds image block `data_block_offset + d`.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SvodLayout {
	data_block_total: u64,
	data_block_offset: u64,

	root_hash: Sha1Digest,
	verification: Verification,

	flags: SvodFlags,
	data_file_count: u32,
}

/// A physically contiguous byte range of one data file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataRun {
	pub file: DataFileIndex,
	pub range: Range<u64>,
}

impl SvodLayout {
	pub fn new(volume: SvodVolume) -> Result<Self, SvodError> {
		let data_block_total = match volume.flags {
			SvodFlags::DESCRIPTOR_THEN_IMAGE => u64::from(volume.data_block_count) + 1,
			SvodFlags::IMAGE => u64::from(volume.data_block_count),
			flags => return Err(SvodError::UnsupportedFlags { flags: flags.0 }),
		};

		if volume.data_file_count == 0 {
			return Err(SvodError::UnsupportedDataFileCount { count: volume.data_file_count });
		}

		let capacity = u64::from(volume.data_file_count) * DATA_BLOCK_CAPACITY;
		if data_block_total > capacity {
			return Err(SvodError::DataBlockCountTooLarge { count: volume.data_block_count, capacity });
		}

		let required = data_block_total.div_ceil(DATA_BLOCK_CAPACITY).max(1);
		if u64::from(volume.data_file_count) != required {
			return Err(SvodError::DataFileCountMismatch { declared: volume.data_file_count, required });
		}

		let layout = Self {
			data_block_total,
			data_block_offset: u64::from(volume.data_block_offset),
			root_hash: volume.root_hash,
			verification: Verification::Checked,
			flags: volume.flags,
			data_file_count: volume.data_file_count,
		};

		let required: u64 = layout.data_files().map(|file| layout.data_file_len(file)).sum();
		let accepted = match layout.flags {
			// iso2god writes the last data file from the image file, not from the block count: it
			// may run on to the end of a data file past a trimmed image, or end inside its last
			// block when the image ends there. The field records those files, rounded down to
			// 0x100 bytes.
			SvodFlags::IMAGE => {
				let full = u64::from(volume.data_file_count) * data_file_len(DATA_BLOCK_CAPACITY);
				volume.data_file_combined_size + BLOCK_SIZE > required && volume.data_file_combined_size <= full
			}
			_ => volume.data_file_combined_size == required,
		};
		if !accepted {
			return Err(SvodError::CombinedSizeMismatch { declared: volume.data_file_combined_size, required });
		}

		Ok(layout)
	}

	/// Whether a data file of `len` bytes can be `file` of this layout: the length the layout
	/// requires, or for the last data file of an [`SvodFlags::IMAGE`] package, as iso2god writes
	/// it, anything from inside its last block to a full data file. Reads stay within the blocks
	/// the layout counts.
	pub fn accepts_data_file_len(&self, file: DataFileIndex, len: u64) -> bool {
		let required = self.data_file_len(file);
		let last = file.0 + 1 == self.data_file_count;
		if self.flags != SvodFlags::IMAGE || !last {
			return len == required;
		}

		len + BLOCK_SIZE > required && len <= data_file_len(DATA_BLOCK_CAPACITY)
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

	pub fn flags(&self) -> SvodFlags {
		self.flags
	}

	/// Whether [`crate::SvodCommit`] can write to the package: one data file holding the
	/// descriptor block and the image.
	pub fn supports_commits(&self) -> bool {
		self.flags == SvodFlags::DESCRIPTOR_THEN_IMAGE && self.data_file_count == 1
	}

	pub fn data_file_count(&self) -> u32 {
		self.data_file_count
	}

	pub fn data_files(&self) -> impl Iterator<Item = DataFileIndex> + use<> {
		(0..self.data_file_count).map(DataFileIndex)
	}

	/// Bytes of the data file `file`: the top hash block, one hash block per group, and the
	/// data blocks.
	pub fn data_file_len(&self, file: DataFileIndex) -> u64 {
		let first = u64::from(file.0) * DATA_BLOCK_CAPACITY;
		let blocks = self.data_block_total.saturating_sub(first).min(DATA_BLOCK_CAPACITY);

		data_file_len(blocks)
	}

	/// Data blocks, the descriptor block included.
	pub fn data_block_total(&self) -> u64 {
		self.data_block_total
	}

	/// Image block stored in the first data block of the image: data block 1 with
	/// [`SvodFlags::DESCRIPTOR_THEN_IMAGE`], data block 0 with [`SvodFlags::IMAGE`].
	pub fn data_block_offset(&self) -> u64 {
		self.data_block_offset
	}

	/// Groups of data blocks, each led by its hash block. Data files hold whole groups, so
	/// group `g` is in data file `g / TOP_HASHES`.
	pub fn group_count(&self) -> u64 {
		self.data_block_total.div_ceil(HASHES_PER_BLOCK)
	}

	/// Where data block `data_block` lies in the data files.
	pub fn data_block_run(&self, data_block: u64) -> DataRun {
		let (file, block) = split_data_block(data_block);
		let start = data_block_position(block);

		DataRun { file, range: start..start + BLOCK_SIZE }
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
		let data_block = match self.flags {
			SvodFlags::DESCRIPTOR_THEN_IMAGE => data_block + 1,
			_ => data_block,
		};

		Ok(data_block * BLOCK_SIZE + image_offset % BLOCK_SIZE)
	}

	/// Offset in the data blocks of the GDF volume descriptor.
	pub fn descriptor_offset(&self) -> Result<u64, SvodError> {
		match self.flags {
			SvodFlags::DESCRIPTOR_THEN_IMAGE => Ok(0),
			_ => self.data_offset(VOLUME_DESCRIPTOR_SECTOR.image_offset()),
		}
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

		let (file, block) = split_data_block(data_block);
		let physical_start = data_block_position(block) + start % BLOCK_SIZE;

		Ok(DataRun { file, range: physical_start..physical_start + run_len })
	}

	/// The top hash block of the first data file, which the root hash covers.
	pub fn top_hash_block(&self) -> DataRun {
		self.top_hash_block_of(DataFileIndex(0))
	}

	/// The top hash block of `file`, covered by the root hash for the first data file and by the
	/// trailer of the previous file's top hash block for the others.
	pub fn top_hash_block_of(&self, file: DataFileIndex) -> DataRun {
		DataRun { file, range: 0..BLOCK_SIZE }
	}

	/// The hash block of `group`, which precedes the group's data blocks.
	pub fn group_hash_block(&self, group: u64) -> DataRun {
		let file = DataFileIndex((group / TOP_HASHES) as u32);
		let start = group_hash_block_position(group % TOP_HASHES);

		DataRun { file, range: start..start + BLOCK_SIZE }
	}
}

/// The data file holding `data_block`, and the block's index in it.
pub(crate) fn split_data_block(data_block: u64) -> (DataFileIndex, u64) {
	(DataFileIndex((data_block / DATA_BLOCK_CAPACITY) as u32), data_block % DATA_BLOCK_CAPACITY)
}

/// Bytes of a data file holding `data_block_total` data blocks: the top hash block, one hash
/// block per group, and the data blocks.
pub(crate) fn data_file_len(data_block_total: u64) -> u64 {
	let groups = data_block_total.div_ceil(HASHES_PER_BLOCK);

	(1 + groups + data_block_total) * BLOCK_SIZE
}

/// Data file offset of `data_block`, counted within its data file. The layout before a block
/// does not depend on the blocks after it, so a data file grows by appending.
pub(crate) fn data_block_position(data_block: u64) -> u64 {
	// One top hash block, then one hash block per group before this one's data.
	(data_block + 2 + data_block / HASHES_PER_BLOCK) * BLOCK_SIZE
}

/// Data file offset of the hash block of `group`, counted within its data file.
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
	fn data_blocks_and_hash_blocks_tile_the_data_file() {
		let layout = layout(0x7D7F);
		let mut blocks: Vec<(u64, String)> = vec![(layout.top_hash_block().range.start, "top".to_owned())];
		for group in 0..layout.group_count() {
			blocks.push((layout.group_hash_block(group).range.start, format!("group {group}")));
		}
		for data_block in 0..layout.data_block_total() {
			let run = layout.data_block_run(data_block);
			assert_eq!(run.range.end - run.range.start, BLOCK_SIZE);
			assert_eq!(run, layout.run(data_block * BLOCK_SIZE, BLOCK_SIZE).unwrap());
			blocks.push((run.range.start, format!("data {data_block}")));
		}

		blocks.sort();
		for (index, (start, owner)) in blocks.iter().enumerate() {
			assert_eq!(*start, index as u64 * BLOCK_SIZE, "{owner} is misplaced");
		}
		assert_eq!(blocks.len() as u64 * BLOCK_SIZE, layout.data_file_len(DataFileIndex(0)));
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

		let flags = SvodLayout::new(SvodVolume { flags: SvodFlags(0x41), ..supported });
		assert!(matches!(flags, Err(SvodError::UnsupportedFlags { flags: 0x41 })));

		let files = SvodLayout::new(SvodVolume { data_file_count: 2, ..supported });
		assert!(matches!(files, Err(SvodError::DataFileCountMismatch { declared: 2, required: 1 })));

		let no_files = SvodLayout::new(SvodVolume { data_file_count: 0, ..supported });
		assert!(matches!(no_files, Err(SvodError::UnsupportedDataFileCount { count: 0 })));

		let blocks = SvodLayout::new(SvodVolume { data_block_count: 204 * 204, ..supported });
		assert!(matches!(blocks, Err(SvodError::DataBlockCountTooLarge { .. })));

		let size = SvodLayout::new(SvodVolume { data_file_combined_size: physical_len(1) + 1, ..supported });
		assert!(matches!(size, Err(SvodError::CombinedSizeMismatch { .. })));
	}

	#[test]
	fn image_layout_stores_the_image_from_data_block_0() {
		let layout = SvodLayout::new(SvodVolume {
			flags: SvodFlags::IMAGE,
			data_block_count: 0x20,
			data_block_offset: 0,
			data_file_count: 1,
			data_file_combined_size: data_file_len(0x20),
			root_hash: Sha1Digest([0; 20]),
		})
		.unwrap();

		assert_eq!(layout.data_block_total(), 0x20);
		assert_eq!(layout.data_offset(0x10800).unwrap(), 0x10800);
		assert_eq!(layout.descriptor_offset().unwrap(), 0x10000);
		assert_eq!(layout.run(0x10000, 0x800).unwrap().range, 0x12000..0x12800);
		assert!(!layout.supports_commits());
	}

	#[test]
	fn data_blocks_continue_in_the_next_data_file() {
		let total = DATA_BLOCK_CAPACITY + 5;
		let volume = SvodVolume {
			flags: SvodFlags::IMAGE,
			data_block_count: total as u32,
			data_block_offset: 0,
			data_file_count: 2,
			data_file_combined_size: data_file_len(DATA_BLOCK_CAPACITY) + data_file_len(5),
			root_hash: Sha1Digest([0; 20]),
		};
		let layout = SvodLayout::new(volume).unwrap();

		// A full data file is 0xA290000 bytes, the size iso2god writes.
		assert_eq!(layout.data_file_len(DataFileIndex(0)), 0xA29_0000);
		assert_eq!(layout.data_file_len(DataFileIndex(1)), 7 * BLOCK_SIZE);

		let last_of_first = layout.run((DATA_BLOCK_CAPACITY - 1) * BLOCK_SIZE, 2 * BLOCK_SIZE).unwrap();
		assert_eq!(last_of_first, DataRun { file: DataFileIndex(0), range: 0xA28_F000..0xA29_0000 });

		let first_of_second = layout.data_block_run(DATA_BLOCK_CAPACITY);
		assert_eq!(first_of_second, DataRun { file: DataFileIndex(1), range: 0x2000..0x3000 });
		assert_eq!(layout.group_hash_block(TOP_HASHES), DataRun { file: DataFileIndex(1), range: 0x1000..0x2000 });

		let too_many = SvodLayout::new(SvodVolume { data_file_count: 3, ..volume });
		assert!(matches!(too_many, Err(SvodError::DataFileCountMismatch { declared: 3, required: 2 })));
	}
}
