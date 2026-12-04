//! A disc image read through its file handle: each operation fetches the sectors it needs, then
//! parses them with the `gdf` crate. The image itself is never read whole.

use std::collections::BTreeMap;
use std::collections::HashSet;
use std::io;
use std::ops::Range;

use gdf::DirectoryEntry;
use gdf::DiscLayout;
use gdf::Extent;
use gdf::GdfError;
use gdf::GdfVolume;
use gdf::SECTOR_SIZE;
use xenon_io::ReadAt;

use crate::io::FileHandle;

/// GDF sector of the volume descriptor.
const VOLUME_DESCRIPTOR_SECTOR: u64 = 32;

/// The layouts to look for, most specific first, as [`GdfVolume::open`] tries them.
const LAYOUTS: [DiscLayout; 4] = [DiscLayout::GamePartition, DiscLayout::Xgd3, DiscLayout::Xgd2, DiscLayout::Xgd1];

#[derive(Debug, thiserror::Error)]
pub enum DiscError {
	#[error("reading the image failed: {0}")]
	Read(#[from] io::Error),
	#[error(transparent)]
	Gdf(#[from] GdfError),
}

/// Byte ranges of the image fetched ahead of a parse, served to the `gdf` crate's readers.
#[derive(Debug, Default)]
struct Fetched {
	ranges: BTreeMap<u64, Vec<u8>>,
}

impl Fetched {
	fn insert(&mut self, start: u64, bytes: Vec<u8>) {
		self.ranges.insert(start, bytes);
	}
}

impl ReadAt for Fetched {
	fn read_at(&self, _context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		let found = self.ranges.range(..=range.start).next_back().and_then(|(start, bytes)| {
			let offset = usize::try_from(range.start - start).ok()?;
			let len = usize::try_from(range.end - range.start).ok()?;
			bytes.get(offset..offset.checked_add(len)?)
		});
		let Some(bytes) = found else {
			return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("{range:#x?} was not fetched")));
		};

		Ok(bytes)
	}
}

/// An open disc image: the file and the GDF volume in it.
#[derive(Clone)]
pub struct DiscImage {
	pub file: FileHandle,
	pub len: u64,
	pub volume: GdfVolume,
}

/// The volume of `file`, when it is a disc image of a known layout.
pub async fn probe(file: &FileHandle, len: u64) -> Result<Option<GdfVolume>, DiscError> {
	for layout in LAYOUTS {
		let start = layout.partition_offset() + VOLUME_DESCRIPTOR_SECTOR * SECTOR_SIZE;
		if start + SECTOR_SIZE > len {
			continue;
		}
		let mut fetched = Fetched::default();
		fetched.insert(start, file.read_range(start..start + SECTOR_SIZE).await?);
		if let Some(volume) = GdfVolume::open_at(&fetched, len, layout)? {
			return Ok(Some(volume));
		}
	}

	Ok(None)
}

impl DiscImage {
	pub async fn open(file: FileHandle) -> Result<Self, DiscError> {
		let len = file.len()?;
		let Some(volume) = probe(&file, len).await? else {
			return Err(DiscError::Gdf(GdfError::UnrecognizedVolume));
		};

		Ok(Self { file, len, volume })
	}

	/// Bytes of the game partition in the image.
	pub fn partition_len(&self) -> u64 {
		self.volume.sector_count() * SECTOR_SIZE
	}

	/// Reads `len` bytes at `offset` of the game partition.
	pub async fn read_partition(&self, offset: u64, len: u64) -> io::Result<Vec<u8>> {
		let start = self.volume.layout().partition_offset() + offset;
		let bytes = self.file.read_range(start..start + len).await?;
		if bytes.len() as u64 != len {
			return Err(io::Error::new(
				io::ErrorKind::UnexpectedEof,
				format!("the image ends before {:#x}", start + len),
			));
		}

		Ok(bytes)
	}

	/// Reads `range` of the contents of the file with extent `extent`, cut at the end of the file.
	pub async fn read_file(&self, extent: Extent, range: Range<u64>) -> Result<Vec<u8>, DiscError> {
		let file = self.volume.image_range(extent)?;
		let end = file.start.saturating_add(range.end).min(file.end);
		let start = file.start.saturating_add(range.start).min(end);
		let bytes = self.file.read_range(start..end).await?;
		if bytes.len() as u64 != end - start {
			return Err(DiscError::Read(io::Error::new(
				io::ErrorKind::UnexpectedEof,
				format!("the image ends before {end:#x}"),
			)));
		}

		Ok(bytes)
	}

	/// Fetches the table of `directory` into `fetched`.
	async fn fetch_table(&self, fetched: &mut Fetched, directory: Extent) -> Result<(), DiscError> {
		if directory.size == 0 {
			return Ok(());
		}
		// Whole sectors, as the volume reads them.
		let start = self.volume.image_range(directory)?.start;
		let len = u64::from(directory.size).next_multiple_of(SECTOR_SIZE);
		fetched.insert(start, self.file.read_range(start..start + len).await?);

		Ok(())
	}

	/// The entries of a directory, in table order.
	pub async fn read_dir(&self, directory: Extent) -> Result<Vec<DirectoryEntry>, DiscError> {
		let mut fetched = Fetched::default();
		self.fetch_table(&mut fetched, directory).await?;

		Ok(self.volume.read_dir(&fetched, directory)?)
	}

	/// The entry named `name` in `directory`, found as the console finds it.
	pub async fn lookup(&self, directory: Extent, name: &str) -> Result<Option<DirectoryEntry>, DiscError> {
		let mut fetched = Fetched::default();
		self.fetch_table(&mut fetched, directory).await?;

		Ok(self.volume.lookup(&fetched, directory, name.as_bytes())?)
	}

	/// Every entry of the volume with its path, each directory before its entries, checked as
	/// [`GdfVolume::walk`] checks them. Reads each directory table once.
	pub async fn walk(&self) -> Result<Vec<(String, DirectoryEntry)>, DiscError> {
		let mut fetched = Fetched::default();
		let mut seen = HashSet::new();
		let mut pending = vec![self.volume.root_directory()];
		while let Some(directory) = pending.pop() {
			// A table reached twice is refused by the walk below; fetching it once is enough.
			if directory.size == 0 || !seen.insert(directory.sector) {
				continue;
			}
			self.fetch_table(&mut fetched, directory).await?;
			let entries = self.volume.read_dir(&fetched, directory)?;
			pending.extend(entries.into_iter().filter(DirectoryEntry::is_directory).map(|entry| entry.extent));
		}

		Ok(self.volume.walk(&fetched)?)
	}
}

/// Entry names as UTF-8 for display. Entries whose names a walk refuses still list.
pub fn display_name(name: &[u8]) -> String {
	String::from_utf8_lossy(name).into_owned()
}

/// The image bytes the volume uses: through the descriptor, the root table and every entry.
pub fn used_len(volume: &GdfVolume, entries: &[(String, DirectoryEntry)]) -> u64 {
	let extent = |extent: Extent| svod::Extent { sector: svod::Sector(extent.sector.0), size: extent.size };
	let extents = std::iter::once(volume.root_directory()).chain(entries.iter().map(|(_, entry)| entry.extent));

	svod::god::used_image_len(extents.map(extent))
}

#[cfg(test)]
pub(crate) mod tests {
	use futures::executor::block_on;
	use gdf::test_image::Item;
	use gdf::test_image::TestImage;

	use super::*;
	use crate::io::MemoryFile;

	/// A whole XGD3 disc whose game partition holds `default.xex` and `media/intro.bik`.
	pub(crate) fn xgd3_disc() -> Vec<u8> {
		let mut image = TestImage::new();
		let media = image.directory(&[("intro.bik", Item::File(0x2345))]);
		image.root(&[("default.xex", Item::File(0x1800)), ("media", Item::Directory(media))]);
		let partition = image.finish();

		let mut disc = vec![0u8; DiscLayout::Xgd3.partition_offset() as usize];
		disc.extend_from_slice(&partition);
		disc
	}

	#[test]
	fn opens_a_whole_disc_and_walks_it() {
		let disc = xgd3_disc();
		let file = FileHandle::Memory(MemoryFile::new("game.iso", disc.clone()));
		let image = block_on(DiscImage::open(file)).unwrap();

		assert_eq!(image.volume.layout(), DiscLayout::Xgd3);
		let paths: Vec<String> = block_on(image.walk()).unwrap().into_iter().map(|(path, _)| path).collect();
		assert_eq!(paths, ["media", "default.xex", "media/intro.bik"]);

		let xex = block_on(image.lookup(image.volume.root_directory(), "DEFAULT.XEX")).unwrap().unwrap();
		let contents = block_on(image.read_file(xex.extent, 0..u64::MAX)).unwrap();
		assert_eq!(contents.len(), 0x1800);
		let start = image.volume.image_range(xex.extent).unwrap().start as usize;
		assert_eq!(contents, disc[start..start + 0x1800]);
	}

	#[test]
	fn other_files_are_not_disc_images() {
		let file = FileHandle::Memory(MemoryFile::new("notes.bin", vec![0x5A; 0x20000]));

		assert!(block_on(probe(&file, 0x20000)).unwrap().is_none());
		assert!(matches!(block_on(DiscImage::open(file)), Err(DiscError::Gdf(GdfError::UnrecognizedVolume))));
	}
}
