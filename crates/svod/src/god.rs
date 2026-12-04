//! Games on Demand packages: the game partition of a disc image stored as SVOD data files, in the
//! layout iso2god writes and consoles with patched kernels run.
//!
//! The data blocks hold the game partition from its first byte ([`SvodFlags::IMAGE`]). A data
//! file holds [`DATA_BLOCK_CAPACITY`] data blocks, 0xA290000 bytes with its hash blocks, and the
//! last one holds the rest. Each top hash block records the group hash blocks of its file and,
//! after them, the SHA-1 of the next file's top hash block, so the root hash in the header covers
//! every file.
//!
//! [`GodWriter`] does no I/O. The caller reads the image a group at a time where
//! [`GodWriter::next_group`] says, hashes it with [`GroupHashBlock::of`] (on another thread if
//! it likes), and writes the [`DataWrite`]s that [`GodWriter::push_group`] returns. Each data
//! file is so written front to back, except its top hash block, which [`GodWriter::finish`]
//! returns with the volume fields for the header: a top hash block holds the digest of the next
//! file's, so they are known last.

use std::borrow::Cow;
use std::ops::Range;

use crate::error::SvodError;
use crate::gdf::Extent;
use crate::gdf::SECTOR_SIZE;
use crate::hash::Sha1Digest;
use crate::layout::BLOCK_SIZE;
use crate::layout::DATA_BLOCK_CAPACITY;
use crate::layout::DataFileIndex;
use crate::layout::HASHES_PER_BLOCK;
use crate::layout::SvodFlags;
use crate::layout::SvodVolume;
use crate::layout::TOP_HASHES;
use crate::layout::data_block_position;
use crate::layout::data_file_len;
use crate::layout::group_hash_block_position;
use crate::layout::split_data_block;

const BLOCK: usize = BLOCK_SIZE as usize;

/// Image bytes of a full group.
pub const GROUP_SIZE: u64 = HASHES_PER_BLOCK * BLOCK_SIZE;

/// The volume descriptor ends with sector 32; an image must reach it.
const MIN_IMAGE_LEN: u64 = 33 * SECTOR_SIZE;

/// Data blocks a volume descriptor counts in its 24-bit field.
const MAX_DATA_BLOCKS: u64 = 0xFF_FFFF;

/// The hash block of a group: the SHA-1 of each data block, zero after the last.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupHashBlock(Box<[u8; BLOCK]>);

impl GroupHashBlock {
	/// The hash block of the image bytes of a group, at most [`GROUP_SIZE`] of them. A last block
	/// shorter than [`BLOCK_SIZE`] is hashed as it is stored, padded with zero bytes.
	pub fn of(data: &[u8]) -> Self {
		let mut block = Box::new([0u8; BLOCK]);
		let (whole, rest) = data.as_chunks::<BLOCK>();
		for (entry, data_block) in block.as_chunks_mut::<20>().0.iter_mut().zip(whole) {
			*entry = Sha1Digest::of(data_block).0;
		}
		if !rest.is_empty() {
			let mut padded = [0u8; BLOCK];
			padded[..rest.len()].copy_from_slice(rest);
			block[whole.len() * 20..whole.len() * 20 + 20].copy_from_slice(&Sha1Digest::of(&padded).0);
		}

		Self(block)
	}

	/// A hash block computed elsewhere, such as on a worker thread, from its bytes.
	pub fn from_bytes(bytes: &[u8; BLOCK]) -> Self {
		Self(Box::new(*bytes))
	}

	pub fn as_bytes(&self) -> &[u8; BLOCK] {
		&self.0
	}
}

/// Bytes to write at `offset` of a data file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataWrite<'a> {
	pub file: DataFileIndex,
	pub offset: u64,
	pub bytes: Cow<'a, [u8]>,
}

/// What a finished writer leaves to write: the top hash block of every data file, in file
/// order, and the volume fields the XContent header stores.
#[derive(Debug, Clone)]
pub struct GodFinished {
	pub top_blocks: Vec<DataWrite<'static>>,
	pub volume: SvodVolume,
}

/// Writes the data files of a Games on Demand package from the image bytes of a game partition;
/// see the [module documentation](self).
#[derive(Debug, Clone)]
pub struct GodWriter {
	image_len: u64,
	data_block_total: u64,
	/// The SHA-1 of each group hash block written, in group order.
	group_digests: Vec<Sha1Digest>,
}

impl GodWriter {
	/// A writer storing the first `image_len` bytes of a game partition, which must hold its
	/// volume descriptor. A last partial block is stored padded with zero bytes.
	pub fn new(image_len: u64) -> Result<Self, SvodError> {
		if image_len < MIN_IMAGE_LEN {
			return Err(SvodError::ImageTooShort { len: image_len, required: MIN_IMAGE_LEN });
		}

		let data_block_total = image_len.div_ceil(BLOCK_SIZE);
		if data_block_total > MAX_DATA_BLOCKS {
			return Err(SvodError::ImageTooLong { data_blocks: data_block_total, limit: MAX_DATA_BLOCKS });
		}

		let groups = data_block_total.div_ceil(HASHES_PER_BLOCK) as usize;

		Ok(Self { image_len, data_block_total, group_digests: Vec::with_capacity(groups) })
	}

	/// Image bytes the package stores.
	pub fn image_len(&self) -> u64 {
		self.image_len
	}

	pub fn data_block_count(&self) -> u64 {
		self.data_block_total
	}

	pub fn group_count(&self) -> u64 {
		self.data_block_total.div_ceil(HASHES_PER_BLOCK)
	}

	/// Groups pushed so far.
	pub fn groups_written(&self) -> u64 {
		self.group_digests.len() as u64
	}

	pub fn data_file_count(&self) -> u32 {
		self.data_block_total.div_ceil(DATA_BLOCK_CAPACITY) as u32
	}

	/// Bytes of the data file `file` once written.
	pub fn data_file_len(&self, file: DataFileIndex) -> u64 {
		let first = u64::from(file.0) * DATA_BLOCK_CAPACITY;

		data_file_len(self.data_block_total.saturating_sub(first).min(DATA_BLOCK_CAPACITY))
	}

	/// Bytes of all data files once written.
	pub fn data_files_len(&self) -> u64 {
		(0..self.data_file_count()).map(|file| self.data_file_len(DataFileIndex(file))).sum()
	}

	/// The image bytes of the next group to push, or `None` when every group is pushed.
	pub fn next_group(&self) -> Option<Range<u64>> {
		let group = self.groups_written();
		if group == self.group_count() {
			return None;
		}

		let start = group * GROUP_SIZE;

		Some(start..(start + GROUP_SIZE).min(self.image_len))
	}

	/// Takes the image bytes [`GodWriter::next_group`] named and their hash block from
	/// [`GroupHashBlock::of`]. Returns the writes that store the group: its hash block, its data
	/// blocks, and the zero bytes that pad a last partial block.
	pub fn push_group<'a>(
		&mut self,
		data: &'a [u8],
		hash_block: &'a GroupHashBlock,
	) -> Result<Vec<DataWrite<'a>>, SvodError> {
		let group = self.groups_written();
		let Some(expected) = self.next_group() else {
			return Err(SvodError::GroupLength { group, expected: 0, actual: data.len() as u64 });
		};
		let expected = expected.end - expected.start;
		if data.len() as u64 != expected {
			return Err(SvodError::GroupLength { group, expected, actual: data.len() as u64 });
		}

		let (file, first_block) = split_data_block(group * HASHES_PER_BLOCK);
		let mut writes = vec![
			DataWrite {
				file,
				offset: group_hash_block_position(group % TOP_HASHES),
				bytes: Cow::Borrowed(hash_block.as_bytes()),
			},
			DataWrite { file, offset: data_block_position(first_block), bytes: Cow::Borrowed(data) },
		];

		let padding = data.len().next_multiple_of(BLOCK) - data.len();
		if padding > 0 {
			let offset = data_block_position(first_block) + data.len() as u64;
			writes.push(DataWrite { file, offset, bytes: Cow::Owned(vec![0; padding]) });
		}

		self.group_digests.push(Sha1Digest::of(hash_block.as_bytes()));

		Ok(writes)
	}

	/// The top hash blocks and the volume fields, once every group is pushed.
	pub fn finish(self) -> Result<GodFinished, SvodError> {
		if self.groups_written() != self.group_count() {
			return Err(SvodError::Unfinished { written: self.groups_written(), groups: self.group_count() });
		}

		let file_count = self.data_file_count();
		let mut top_blocks = Vec::with_capacity(file_count as usize);
		let mut next: Option<Sha1Digest> = None;
		for (file, digests) in self.group_digests.chunks(TOP_HASHES as usize).enumerate().rev() {
			let mut block = vec![0u8; BLOCK];
			for (entry, digest) in block.as_chunks_mut::<20>().0.iter_mut().zip(digests) {
				*entry = digest.0;
			}
			if let Some(next) = next {
				let at = TOP_HASHES as usize * 20;
				block[at..at + 20].copy_from_slice(&next.0);
			}

			next = Some(Sha1Digest::of(&block));
			top_blocks.push(DataWrite { file: DataFileIndex(file as u32), offset: 0, bytes: Cow::Owned(block) });
		}
		top_blocks.reverse();

		let root_hash = next.expect("an image holds at least one group");
		let volume = SvodVolume {
			flags: SvodFlags::IMAGE,
			data_block_count: self.data_block_total as u32,
			data_block_offset: 0,
			data_file_count: file_count,
			data_file_combined_size: self.data_files_len(),
			root_hash,
		};

		Ok(GodFinished { top_blocks, volume })
	}
}

/// Bytes of an image that its file system uses: through the volume descriptor, and through the
/// end of the last of `extents`, the extents of the root directory table and of every entry. A
/// package of this prefix leaves out the unused end of the game partition, as iso2god's trim
/// does.
pub fn used_image_len(extents: impl IntoIterator<Item = Extent>) -> u64 {
	extents
		.into_iter()
		.map(|extent| extent.sector.image_offset() + u64::from(extent.size))
		.fold(MIN_IMAGE_LEN, u64::max)
}

#[cfg(test)]
mod tests {
	use std::io;

	use fskit::ReadAt;
	use gdf::test_image::Item;
	use gdf::test_image::TestImage;

	use super::*;
	use crate::check;
	use crate::gdf::Sector;
	use crate::hash::HashedBlock;
	use crate::layout::DataRun;
	use crate::layout::SvodLayout;
	use crate::package::SvodPackage;

	/// Data files assembled from the writes of a writer, which may borrow from the image.
	#[derive(Default)]
	struct WrittenFiles<'a> {
		writes: Vec<DataWrite<'a>>,
	}

	impl<'a> WrittenFiles<'a> {
		fn apply(&mut self, writes: impl IntoIterator<Item = DataWrite<'a>>) {
			self.writes.extend(writes);
		}

		/// The end of the furthest write to `file`.
		fn len(&self, file: DataFileIndex) -> u64 {
			self.writes
				.iter()
				.filter(|write| write.file == file)
				.map(|write| write.offset + write.bytes.len() as u64)
				.max()
				.unwrap_or(0)
		}

		fn bytes(&self, run: DataRun) -> Vec<u8> {
			self.read_at(&run.file, run.range).unwrap().as_ref().to_vec()
		}
	}

	impl ReadAt<DataFileIndex> for WrittenFiles<'_> {
		fn read_at(&self, file: &DataFileIndex, range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
			let mut bytes = vec![0u8; (range.end - range.start) as usize];
			let mut covered = 0;
			for write in self.writes.iter().filter(|write| write.file == *file) {
				let start = write.offset.max(range.start);
				let end = (write.offset + write.bytes.len() as u64).min(range.end);
				if start < end {
					let source = &write.bytes[(start - write.offset) as usize..(end - write.offset) as usize];
					bytes[(start - range.start) as usize..(end - range.start) as usize].copy_from_slice(source);
					covered += end - start;
				}
			}
			if covered < range.end - range.start {
				return Err(io::Error::new(
					io::ErrorKind::UnexpectedEof,
					format!("{range:#x?} of data file {file} was not written"),
				));
			}

			Ok(bytes)
		}
	}

	/// Pushes every group of the first `len` bytes of `image`. Equal neighboring groups share a
	/// hash block, so a large image of repeated bytes hashes quickly.
	fn write<'a>(
		image: &'a [u8],
		len: u64,
		hash_blocks: &'a mut Vec<GroupHashBlock>,
	) -> (WrittenFiles<'a>, GodFinished) {
		let groups = len.div_ceil(GROUP_SIZE);
		let ranges: Vec<Range<usize>> = (0..groups)
			.map(|group| (group * GROUP_SIZE) as usize..((group + 1) * GROUP_SIZE).min(len) as usize)
			.collect();
		let mut indices = Vec::with_capacity(ranges.len());
		for (index, range) in ranges.iter().enumerate() {
			let repeated = index > 0 && image[ranges[index - 1].clone()] == image[range.clone()];
			if !repeated {
				hash_blocks.push(GroupHashBlock::of(&image[range.clone()]));
			}
			indices.push(hash_blocks.len() - 1);
		}
		let hash_blocks: &'a [GroupHashBlock] = hash_blocks;

		let mut written = WrittenFiles::default();
		let mut writer = GodWriter::new(len).unwrap();
		for (range, index) in ranges.into_iter().zip(indices) {
			assert_eq!(writer.next_group(), Some(range.start as u64..range.end as u64));
			written.apply(writer.push_group(&image[range], &hash_blocks[index]).unwrap());
		}
		let finished = writer.finish().unwrap();
		written.apply(finished.top_blocks.clone());

		(written, finished)
	}

	fn sample_image() -> Vec<u8> {
		let mut image = TestImage::new();
		let media = image.directory(&[("intro.bik", Item::File(0x1_2345))]);
		image.root(&[
			("default.xex", Item::File(0x3000)),
			("media", Item::Directory(media)),
			("readme.txt", Item::File(5)),
		]);

		image.finish()
	}

	fn extract(package: &SvodPackage, source: &WrittenFiles<'_>, path: &str) -> Vec<u8> {
		let entry = package.entries.iter().find(|entry| entry.path == path).unwrap();
		let mut out = Vec::new();
		package.extract_file(source, &mut out, entry).unwrap();

		out
	}

	fn gdf_contents(image: &[u8], path: &str) -> Vec<u8> {
		let source = xenon_io::SliceSource(image);
		let volume = gdf::GdfVolume::open(&source, image.len() as u64).unwrap();
		let entry = volume.find(&source, path).unwrap();
		let range = volume.image_range(entry.extent).unwrap();

		image[range.start as usize..range.end as usize].to_vec()
	}

	#[test]
	fn package_reads_back_as_the_image() {
		let image = sample_image();
		let mut hash_blocks = Vec::new();
		let (written, finished) = write(&image, image.len() as u64, &mut hash_blocks);

		let volume = finished.volume;
		assert_eq!(volume.flags, SvodFlags::IMAGE);
		assert_eq!(volume.data_block_count as usize, image.len().div_ceil(BLOCK));
		assert_eq!(volume.data_file_count, 1);
		assert_eq!(volume.data_file_combined_size, written.len(DataFileIndex(0)));
		assert_eq!(volume.root_hash, Sha1Digest::of(&finished.top_blocks[0].bytes));

		let layout = SvodLayout::new(volume).unwrap();
		let package = SvodPackage::open(&written, layout).unwrap();
		let paths: Vec<&str> = package.entries.iter().map(|entry| entry.path.as_str()).collect();
		assert_eq!(paths, ["default.xex", "media", "readme.txt", "media/intro.bik"]);
		for path in ["default.xex", "readme.txt", "media/intro.bik"] {
			assert_eq!(extract(&package, &written, path), gdf_contents(&image, path), "{path}");
		}
	}

	#[test]
	fn a_partial_last_block_is_stored_padded() {
		let image = sample_image();
		let len = (image.len() as u64 / BLOCK_SIZE) * BLOCK_SIZE - 0x800;
		let mut hash_blocks = Vec::new();
		let (written, finished) = write(&image, len, &mut hash_blocks);

		let layout = SvodLayout::new(finished.volume).unwrap();
		assert_eq!(layout.data_len(), len.next_multiple_of(BLOCK_SIZE));
		assert_eq!(written.len(DataFileIndex(0)), layout.data_file_len(DataFileIndex(0)));

		let last = layout.data_block_run(layout.data_block_total() - 1);
		let stored = written.bytes(last);
		assert_eq!(&stored[..0x800], &image[len as usize - 0x800..len as usize]);
		assert_eq!(&stored[0x800..], &[0u8; 0x800][..]);
	}

	#[test]
	fn data_files_chain_their_top_hash_blocks() {
		// A file larger than one data file pushes the files after it into the second.
		let mut image = TestImage::new();
		image.root(&[
			("big.bin", Item::File((DATA_BLOCK_CAPACITY * BLOCK_SIZE) as u32)),
			("default.xex", Item::File(0x10)),
			("tail.txt", Item::File(0x2001)),
		]);
		let image = image.finish();
		let mut hash_blocks = Vec::new();
		let (written, finished) = write(&image, image.len() as u64, &mut hash_blocks);

		let volume = finished.volume;
		assert_eq!(volume.data_file_count, 2);
		assert_eq!(written.len(DataFileIndex(0)), 0xA29_0000);
		assert_eq!(volume.data_file_combined_size, 0xA29_0000 + written.len(DataFileIndex(1)));
		let first_top = &finished.top_blocks[0].bytes;
		let trailer = TOP_HASHES as usize * 20;
		assert_eq!(&first_top[trailer..trailer + 20], &Sha1Digest::of(&finished.top_blocks[1].bytes).0);

		let layout = SvodLayout::new(volume).unwrap();
		let package = SvodPackage::open(&written, layout).unwrap();
		let tail = package.entries.iter().find(|entry| entry.path == "tail.txt").unwrap();
		assert!(layout.data_offset(tail.extent.sector.image_offset()).unwrap() >= DATA_BLOCK_CAPACITY * BLOCK_SIZE);
		assert_eq!(extract(&package, &written, "tail.txt"), gdf_contents(&image, "tail.txt"));

		// A changed second top hash block breaks the chain the first one records. The root
		// directory table follows the files, in the second data file.
		let mut corrupted = written;
		let mut second_top = finished.top_blocks[1].bytes.to_vec();
		second_top[0] ^= 1;
		corrupted.apply([DataWrite { file: DataFileIndex(1), offset: 0, bytes: Cow::Owned(second_top) }]);
		let error = SvodPackage::open(&corrupted, layout).unwrap_err();
		assert!(
			matches!(error, SvodError::HashMismatch { block: HashedBlock::Top { file: DataFileIndex(1) }, .. }),
			"{error:?}"
		);
	}

	#[test]
	fn written_groups_pass_the_hash_tree_check() {
		let image = sample_image();
		let mut hash_blocks = Vec::new();
		let (mut written, finished) = write(&image, image.len() as u64, &mut hash_blocks);
		let layout = SvodLayout::new(finished.volume).unwrap();

		let tops: Vec<Vec<u8>> =
			layout.data_files().map(|file| written.bytes(layout.top_hash_block_of(file))).collect();
		let digests = check::check_top_blocks(&layout, &tops).unwrap();
		assert_eq!(digests.len() as u64, layout.group_count());
		let read_group = |written: &WrittenFiles<'_>, group: u64| {
			let hash_run = layout.group_hash_block(group);
			let start = group * GROUP_SIZE;
			let data_run = layout.run(start, GROUP_SIZE.min(layout.data_len() - start)).unwrap();
			(written.bytes(hash_run), written.bytes(data_run))
		};
		for group in 0..layout.group_count() {
			let (hash_block, data) = read_group(&written, group);
			check::check_group(group, digests[group as usize], &hash_block, &data).unwrap();
		}

		let block = layout.data_block_run(3);
		written.apply([DataWrite {
			file: block.file,
			offset: block.range.start,
			bytes: Cow::Owned(vec![0xEE; BLOCK]),
		}]);
		let (hash_block, data) = read_group(&written, 0);
		let error = check::check_group(0, digests[0], &hash_block, &data).unwrap_err();
		assert!(
			matches!(error, SvodError::HashMismatch { block: HashedBlock::Data { data_block: 3 }, .. }),
			"{error:?}"
		);
	}

	#[test]
	fn writer_checks_the_groups_it_is_given() {
		assert!(matches!(GodWriter::new(0x10000), Err(SvodError::ImageTooShort { .. })));
		assert!(matches!(GodWriter::new((MAX_DATA_BLOCKS + 1) * BLOCK_SIZE), Err(SvodError::ImageTooLong { .. })));

		let mut writer = GodWriter::new(GROUP_SIZE + 0x800).unwrap();
		assert_eq!(writer.next_group(), Some(0..GROUP_SIZE));
		let short = vec![0u8; 0x1000];
		let hash_block = GroupHashBlock::of(&short);
		assert!(matches!(writer.push_group(&short, &hash_block), Err(SvodError::GroupLength { group: 0, .. })));
		assert!(matches!(writer.clone().finish(), Err(SvodError::Unfinished { written: 0, groups: 2 })));

		let full = vec![0u8; GROUP_SIZE as usize];
		let hash_block = GroupHashBlock::of(&full);
		writer.push_group(&full, &hash_block).unwrap();
		assert_eq!(writer.next_group(), Some(GROUP_SIZE..GROUP_SIZE + 0x800));
	}

	#[test]
	fn used_length_reaches_the_last_extent() {
		let extent = |sector: u32, size: u32| Extent { sector: Sector(sector), size };

		assert_eq!(used_image_len([]), 33 * SECTOR_SIZE);
		assert_eq!(used_image_len([extent(40, 0x10), extent(34, 0x800)]), 40 * SECTOR_SIZE + 0x10);
	}
}
