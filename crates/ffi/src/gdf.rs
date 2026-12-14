//! Bridge over the `gdf` crate: Xbox and Xbox 360 game disc images.

// Diplomat iterators are `next` methods, and `len` backs `__len__` without a Python `is_empty`.
#[allow(clippy::len_without_is_empty, clippy::should_implement_trait)]
#[diplomat::bridge]
#[diplomat::abi_rename = "xex2_gdf_{0}"]
pub mod ffi {
	use std::fmt::Write;
	use std::fs::File;
	use std::sync::Arc;

	use diplomat_runtime::DiplomatWrite;
	use xenon_io::FileSource;

	use crate::common::ffi::Bytes;
	use crate::common::ffi::Error;

	/// Where the game partition is in the image.
	#[diplomat::attr(auto, namespace = "gdf")]
	pub enum GdfDiscLayout {
		/// The image holds only the game partition.
		GamePartition,
		/// A whole Xbox disc.
		Xgd1,
		/// A whole Xbox 360 disc of the XGD2 layout.
		Xgd2,
		/// A whole Xbox 360 disc of the XGD3 layout.
		Xgd3,
	}

	/// A game disc image file. The image is read on demand, so it is not held in memory.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "gdf")]
	pub struct GdfImage {
		pub(crate) source: FileSource,
		pub(crate) volume: gdf::GdfVolume,
	}

	impl GdfImage {
		/// Opens the image file at `path` and finds its volume: at the start of the image, or
		/// at the game partition of a whole disc.
		#[diplomat::attr(auto, named_constructor = "open")]
		pub fn open(path: &str) -> Result<Box<GdfImage>, Box<Error>> {
			let file = File::open(path).map_err(Error::boxed)?;
			let length = file.metadata().map_err(Error::boxed)?.len();
			let source = FileSource::new(file);
			let volume = gdf::GdfVolume::open(&source, length).map_err(Error::boxed)?;

			Ok(Box::new(GdfImage { source, volume }))
		}

		#[diplomat::attr(auto, getter)]
		pub fn layout(&self) -> GdfDiscLayout {
			self.volume.layout().into()
		}

		/// Byte offset of the game partition in the image.
		#[diplomat::attr(auto, getter)]
		pub fn partition_offset(&self) -> u64 {
			self.volume.layout().partition_offset()
		}

		/// Whole 2048-byte sectors of the volume in the image.
		#[diplomat::attr(auto, getter)]
		pub fn sector_count(&self) -> u64 {
			self.volume.sector_count()
		}

		/// When the volume was created, as a Windows FILETIME: 100-nanosecond intervals since
		/// 1601-01-01 UTC. GDF stores no other time.
		#[diplomat::attr(auto, getter)]
		pub fn creation_time(&self) -> u64 {
			self.volume.creation_time().0
		}

		/// Every entry of the volume with its `/`-separated path, each directory before its
		/// entries.
		pub fn walk(&self) -> Result<Box<GdfEntries>, Box<Error>> {
			let entries = self.volume.walk(&self.source).map_err(Error::boxed)?;

			Ok(Box::new(GdfEntries(entries.into())))
		}

		/// The contents of the file at the `/`-separated `path`. Names match without regard to
		/// case, as the console matches them.
		pub fn read_file(&self, path: &str) -> Result<Box<Bytes>, Box<Error>> {
			let range = self.file_range(path)?;

			self.source.read_range(range).map(Bytes::boxed).map_err(Error::boxed)
		}

		/// Up to `length` bytes of the file at `path` from byte `offset`; fewer when the file
		/// ends first.
		pub fn read_file_at(&self, path: &str, offset: u64, length: u64) -> Result<Box<Bytes>, Box<Error>> {
			let range = self.file_range(path)?;
			let start = range.start.saturating_add(offset).min(range.end);
			let end = start.saturating_add(length).min(range.end);

			self.source.read_range(start..end).map(Bytes::boxed).map_err(Error::boxed)
		}
	}

	/// Entries of a volume.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "gdf")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(location = "init_block", source = "opaque.def(\"__len__\", &xex2::gdf::GdfEntries::len);")
	)]
	pub struct GdfEntries(pub(crate) Arc<[(String, gdf::DirectoryEntry)]>);

	impl GdfEntries {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<GdfEntry>> {
			(index < self.0.len()).then(|| Box::new(GdfEntry { entries: Arc::clone(&self.0), index }))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<GdfEntryIter> {
			Box::new(GdfEntryIter { entries: Arc::clone(&self.0), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "gdf")]
	pub struct GdfEntryIter {
		entries: Arc<[(String, gdf::DirectoryEntry)]>,
		next: usize,
	}

	impl GdfEntryIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<GdfEntry>> {
			let index = self.next;
			(index < self.entries.len()).then(|| {
				self.next += 1;
				Box::new(GdfEntry { entries: Arc::clone(&self.entries), index })
			})
		}
	}

	/// A file or directory of a volume.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "gdf")]
	pub struct GdfEntry {
		pub(crate) entries: Arc<[(String, gdf::DirectoryEntry)]>,
		pub(crate) index: usize,
	}

	impl GdfEntry {
		/// The `/`-separated path from the root.
		#[diplomat::attr(auto, getter)]
		pub fn path(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(&self.entries[self.index].0);
		}

		/// The last component of the path.
		#[diplomat::attr(auto, getter)]
		pub fn name(&self, out: &mut DiplomatWrite) {
			let path = &self.entries[self.index].0;
			let _ = out.write_str(path.rsplit('/').next().unwrap_or(path));
		}

		/// Windows file attributes.
		#[diplomat::attr(auto, getter)]
		pub fn attributes(&self) -> u8 {
			self.entry().attributes.0
		}

		#[diplomat::attr(auto, getter)]
		pub fn is_directory(&self) -> bool {
			self.entry().is_directory()
		}

		/// First sector of the file data or the directory table, from the start of the volume.
		#[diplomat::attr(auto, getter)]
		pub fn sector(&self) -> u32 {
			self.entry().extent.sector.0
		}

		/// Bytes of the file, or of the directory table.
		#[diplomat::attr(auto, getter)]
		pub fn size(&self) -> u32 {
			self.entry().extent.size
		}
	}
}

use std::ops::Range;

use crate::common::ffi::Error;

impl ffi::GdfImage {
	/// The bytes of the file at `path` in the image.
	fn file_range(&self, path: &str) -> Result<Range<u64>, Box<Error>> {
		let entry = self.volume.find(&self.source, path).map_err(Error::boxed)?;
		if entry.is_directory() {
			return Err(Error::boxed(format!("{path:?} is a directory")));
		}

		self.volume.image_range(entry.extent).map_err(Error::boxed)
	}
}

impl ffi::GdfEntry {
	fn entry(&self) -> &gdf::DirectoryEntry {
		&self.entries[self.index].1
	}
}

impl From<gdf::DiscLayout> for ffi::GdfDiscLayout {
	fn from(layout: gdf::DiscLayout) -> Self {
		match layout {
			gdf::DiscLayout::GamePartition => Self::GamePartition,
			gdf::DiscLayout::Xgd1 => Self::Xgd1,
			gdf::DiscLayout::Xgd2 => Self::Xgd2,
			gdf::DiscLayout::Xgd3 => Self::Xgd3,
		}
	}
}
