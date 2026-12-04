use std::fmt;
use std::ops::Range;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use serde::Serialize;
use xenon_io::ReadAt;

use crate::error::GdfError;

/// Size of a GDF sector.
pub const SECTOR_SIZE: u64 = 0x800;

const VOLUME_DESCRIPTOR_SECTOR: u64 = 32;

const SIGNATURE: &[u8; 20] = b"MICROSOFT*XBOX*MEDIA";

/// A sector number, counted from the start of the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Sector(pub u32);

impl Sector {
	/// Byte offset of the sector from the start of the volume.
	pub fn byte_offset(self) -> u64 {
		u64::from(self.0) * SECTOR_SIZE
	}
}

impl fmt::Display for Sector {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{:#x}", self.0)
	}
}

/// Bytes of the volume starting at a sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct Extent {
	pub sector: Sector,
	pub size: u32,
}

impl Extent {
	fn sector_count(self) -> u64 {
		u64::from(self.size).div_ceil(SECTOR_SIZE)
	}
}

/// Windows FILETIME: 100-nanosecond intervals since 1601-01-01 UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FileTime(pub u64);

impl FileTime {
	/// The time as a [`SystemTime`], or `None` when the platform cannot represent it.
	pub fn to_system_time(self) -> Option<SystemTime> {
		const INTERVALS_PER_SECOND: u64 = 10_000_000;
		const SECONDS_FROM_1601_TO_1970: u64 = 11_644_473_600;

		let nanoseconds = (self.0 % INTERVALS_PER_SECOND) * 100;
		let since_1601 = Duration::new(self.0 / INTERVALS_PER_SECOND, nanoseconds as u32);
		let epoch_1601 = UNIX_EPOCH.checked_sub(Duration::from_secs(SECONDS_FROM_1601_TO_1970))?;

		epoch_1601.checked_add(since_1601)
	}
}

/// Where the volume sits in the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DiscLayout {
	/// The image holds only the game partition, which starts at byte 0.
	GamePartition,
	/// A whole Xbox disc (XGD1).
	Xgd1,
	/// A whole Xbox 360 disc of the XGD2 layout.
	Xgd2,
	/// A whole Xbox 360 disc of the XGD3 layout.
	Xgd3,
}

impl DiscLayout {
	const ALL: [Self; 4] = [Self::GamePartition, Self::Xgd3, Self::Xgd2, Self::Xgd1];

	/// Byte offset of the game partition in the image.
	pub fn partition_offset(self) -> u64 {
		match self {
			Self::GamePartition => 0,
			Self::Xgd1 => 0x1830_0000,
			Self::Xgd2 => 0x0FD9_0000,
			Self::Xgd3 => 0x0208_0000,
		}
	}
}

/// A mounted GDF volume: where it is in the image and its root directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GdfVolume {
	layout: DiscLayout,
	sector_count: u64,
	root: Extent,
	creation_time: FileTime,
}

impl GdfVolume {
	/// Finds the volume in an image of `image_len` bytes: at the start of the image, or at the
	/// game partition of a whole disc.
	pub fn open<S>(source: &S, image_len: u64) -> Result<Self, GdfError>
	where
		S: ReadAt,
	{
		for layout in DiscLayout::ALL {
			if let Some(volume) = Self::open_at(source, image_len, layout)? {
				return Ok(volume);
			}
		}

		Err(GdfError::UnrecognizedVolume)
	}

	/// Mounts the volume of the given layout, or returns `None` when its volume descriptor is
	/// absent.
	pub fn open_at<S>(source: &S, image_len: u64, layout: DiscLayout) -> Result<Option<Self>, GdfError>
	where
		S: ReadAt,
	{
		let Some(volume_len) = image_len.checked_sub(layout.partition_offset()) else {
			return Ok(None);
		};

		// The kernel refuses a volume that ends at or before its descriptor sector.
		let sector_count = volume_len / SECTOR_SIZE;
		if sector_count <= VOLUME_DESCRIPTOR_SECTOR {
			return Ok(None);
		}

		let offset = layout.partition_offset() + VOLUME_DESCRIPTOR_SECTOR * SECTOR_SIZE;
		let descriptor = read_exact(source, offset, SECTOR_SIZE)?;
		let descriptor = descriptor.as_ref();
		if &descriptor[..0x14] != SIGNATURE || &descriptor[0x7EC..] != SIGNATURE {
			return Ok(None);
		}

		let word = |offset: usize| u32::from_le_bytes(descriptor[offset..offset + 4].try_into().expect("4 bytes"));
		let root = Extent { sector: Sector(word(0x14)), size: word(0x18) };
		let creation_time = FileTime(u64::from(word(0x1C)) | (u64::from(word(0x20)) << 32));
		let volume = Self { layout, sector_count, root, creation_time };
		volume.check_extent(root)?;

		Ok(Some(volume))
	}

	pub fn layout(&self) -> DiscLayout {
		self.layout
	}

	/// Whole sectors of the volume in the image.
	pub fn sector_count(&self) -> u64 {
		self.sector_count
	}

	/// The table of the root directory.
	pub fn root_directory(&self) -> Extent {
		self.root
	}

	/// When the volume was created. GDF stores no other times; the kernel reports this time for
	/// every file.
	pub fn creation_time(&self) -> FileTime {
		self.creation_time
	}

	/// Checks that an extent ends inside the volume.
	pub fn check_extent(&self, extent: Extent) -> Result<(), GdfError> {
		let start = u64::from(extent.sector.0);
		if start < self.sector_count && self.sector_count - start >= extent.sector_count() {
			return Ok(());
		}

		Err(GdfError::ExtentOutOfRange { sector: extent.sector, size: extent.size, sector_count: self.sector_count })
	}

	/// Byte range of an extent in the image.
	pub fn image_range(&self, extent: Extent) -> Result<Range<u64>, GdfError> {
		self.check_extent(extent)?;
		let start = self.layout.partition_offset() + extent.sector.byte_offset();

		Ok(start..start + u64::from(extent.size))
	}
}

/// Reads exactly `len` bytes at `offset` of the image.
pub(crate) fn read_exact<S>(source: &S, offset: u64, len: u64) -> Result<impl AsRef<[u8]>, GdfError>
where
	S: ReadAt,
{
	let read_error = |source| GdfError::Read { offset, len, source };
	let bytes = source.read_at(&(), offset..offset + len).map_err(read_error)?;
	if bytes.as_ref().len() as u64 != len {
		return Err(read_error(std::io::ErrorKind::UnexpectedEof.into()));
	}

	Ok(bytes)
}

#[cfg(test)]
mod tests {
	use std::io;

	use xenon_io::SliceSource;

	use super::*;
	use crate::test_image::Item;
	use crate::test_image::TestImage;

	/// An image holding a volume at a byte offset, zero elsewhere.
	struct Shifted<'a> {
		offset: u64,
		volume: &'a [u8],
	}

	impl ReadAt for Shifted<'_> {
		fn read_at(&self, _context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
			let mut bytes = vec![0; (range.end - range.start) as usize];
			for (index, byte) in bytes.iter_mut().enumerate() {
				let position = range.start + index as u64;
				if let Some(at) = position.checked_sub(self.offset) {
					*byte = self.volume.get(at as usize).copied().unwrap_or(0);
				}
			}

			Ok(bytes)
		}
	}

	fn sample() -> Vec<u8> {
		let mut image = TestImage::new();
		image.root(&[("default.xex", Item::File(0x10))]);

		image.finish()
	}

	#[test]
	fn open_finds_the_game_partition_of_a_whole_disc() {
		let volume_bytes = sample();
		let offset = DiscLayout::Xgd2.partition_offset();
		let source = Shifted { offset, volume: &volume_bytes };

		let volume = GdfVolume::open(&source, offset + volume_bytes.len() as u64).unwrap();
		let entry = volume.find(&source, "default.xex").unwrap();

		assert_eq!(volume.layout(), DiscLayout::Xgd2);
		assert_eq!(volume.sector_count(), volume_bytes.len() as u64 / SECTOR_SIZE);
		assert_eq!(volume.image_range(entry.extent).unwrap().start, offset + entry.extent.sector.byte_offset());
	}

	#[test]
	fn open_requires_both_signatures() {
		let mut bytes = sample();
		bytes[32 * SECTOR_SIZE as usize + 0x7EC] = b'm';
		let source = SliceSource(&bytes[..]);

		assert!(matches!(GdfVolume::open(&source, bytes.len() as u64), Err(GdfError::UnrecognizedVolume)));
	}

	#[test]
	fn root_must_end_inside_the_volume() {
		let mut bytes = sample();
		let sector_count = (bytes.len() as u64 / SECTOR_SIZE) as u32;
		let root_size = 32 * SECTOR_SIZE as usize + 0x18;
		bytes[root_size..root_size + 4].copy_from_slice(&0x10_0000u32.to_le_bytes());
		let source = SliceSource(&bytes[..]);

		let result = GdfVolume::open(&source, bytes.len() as u64);

		assert!(
			matches!(result, Err(GdfError::ExtentOutOfRange { size: 0x10_0000, sector_count: count, .. }) if count == u64::from(sector_count))
		);
	}

	#[test]
	fn file_time_counts_from_1601() {
		assert_eq!(FileTime(116_444_736_000_000_000).to_system_time(), Some(UNIX_EPOCH));
		assert_eq!(FileTime(116_444_736_000_000_015).to_system_time(), Some(UNIX_EPOCH + Duration::from_nanos(1_500)));
	}
}
