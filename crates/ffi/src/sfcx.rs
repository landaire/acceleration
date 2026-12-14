//! Bridge over the `sfcx` crate: Xbox 360 NAND flash images.

// Diplomat iterators are `next` methods, and `len` backs `__len__` without a Python `is_empty`.
#[allow(clippy::len_without_is_empty, clippy::should_implement_trait)]
#[diplomat::bridge]
#[diplomat::abi_rename = "xex2_sfcx_{0}"]
pub mod ffi {
	use std::fmt::Write;
	use std::fs::File;
	use std::sync::Arc;

	use diplomat_runtime::DiplomatOption;
	use diplomat_runtime::DiplomatWrite;
	use sfcx::BootStage;
	use sfcx::DirectoryEntry;
	use sfcx::Filesystem;
	use sfcx::FlashImage;
	use sfcx::ImageFormat;
	use sfcx::RawWarning;
	use sfcx::StageRole;
	use xenon_io::FileSource;

	use super::ImageSource;
	use super::resolve;
	use crate::common::ffi::Bytes;
	use crate::common::ffi::Error;

	/// How to interpret an image.
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub enum SfcxFormatSelection {
		/// Detect the format.
		Auto,
		/// A logical flash device image without spare areas, as XBDM `getfile FLASH:\` returns
		/// it.
		Logical,
		/// A raw NAND image with a 16-byte spare area after every 512 bytes; detect the
		/// geometry.
		Raw,
		/// A raw NAND image of 16 KiB blocks with the small-block spare layout.
		RawSmallBlock,
		/// A raw NAND image of 16 KiB blocks with the big-on-small-block spare layout.
		RawBigOnSmallBlock,
		/// A raw NAND image of 128 KiB blocks with the big-block spare layout.
		RawBigBlock,
		/// A raw NAND image of 256 KiB blocks with the big-block spare layout.
		RawBigBlock256K,
	}

	/// A flash controller configuration of a raw image.
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub enum SfcxRawKind {
		/// 16 KiB blocks, small-block spare layout.
		SmallBlock,
		/// 16 KiB blocks, big-on-small-block spare layout.
		BigOnSmallBlock,
		/// 128 KiB blocks, big-block spare layout.
		BigBlock,
		/// 256 KiB blocks, big-block spare layout.
		BigBlock256K,
	}

	/// The block geometry of a raw image. Every block holds 512-byte sectors, each followed
	/// by a 16-byte spare area; the last `spare_block_count` configured blocks replace bad
	/// ones.
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub struct SfcxGeometry {
		pub kind: SfcxRawKind,
		/// Data bytes of a block, without the spare areas.
		pub block_size: u32,
		pub sectors_per_block: u32,
		/// Blocks in the image, including blocks past the configured count that a memory unit
		/// uses.
		pub physical_block_count: u32,
		/// Blocks the flash controller is configured for.
		pub block_count: u32,
		pub spare_block_count: u32,
		/// Blocks of the logical device.
		pub logical_block_count: u32,
	}

	/// Whether a boot chain belongs to a development kit or a retail console.
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub enum SfcxChainKind {
		Devkit,
		Retail,
	}

	/// The place of a boot loader in its chain.
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub enum SfcxStageRole {
		Sb,
		Sc,
		Sd,
		Se,
		/// A retail CB that is not split.
		Cb,
		/// The first block of a split retail CB.
		CbA,
		/// The second block of a split retail CB.
		CbB,
		/// The optional retail loader between CB and CD.
		Cc,
		Cd,
		Ce,
	}

	#[diplomat::attr(auto, namespace = "sfcx")]
	pub enum SfcxWarningKind {
		/// The stored ECC of a sector does not match its data and spare area. The sector is
		/// used as stored.
		EccMismatch,
		/// Two memory unit blocks hold the same logical block with the same sequence number.
		MuDuplicateSequence,
		/// A memory unit secondary block names a primary block that does not hold its logical
		/// block.
		MuOrphanedSecondary,
	}

	/// A byte range of the logical device.
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub struct SfcxRegion {
		pub offset: u64,
		pub size: u64,
	}

	/// An opened flash image: its format, its layout and its boot region. A raw image is read
	/// the way the console's flash driver reads it: spare areas removed, bad blocks replaced by
	/// their spare blocks and every sector checked against its ECC.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub struct SfcxImage {
		pub(crate) source: Arc<ImageSource>,
		pub(crate) image: Arc<FlashImage>,
		pub(crate) warnings: Arc<[RawWarning]>,
	}

	impl SfcxImage {
		/// Opens the image file at `path`, which is read on demand.
		#[diplomat::attr(auto, named_constructor = "open")]
		pub fn open(path: &str, selection: SfcxFormatSelection) -> Result<Box<SfcxImage>, Box<Error>> {
			let file = File::open(path).map_err(Error::boxed)?;
			let length = file.metadata().map_err(Error::boxed)?.len();

			SfcxImage::load(ImageSource::File(FileSource::new(file)), length, selection)
		}

		/// Opens an image held in memory. Keeps a copy of the bytes.
		#[diplomat::attr(auto, named_constructor = "parse")]
		pub fn parse(bytes: &[u8], selection: SfcxFormatSelection) -> Result<Box<SfcxImage>, Box<Error>> {
			SfcxImage::load(ImageSource::Memory(bytes.to_vec()), bytes.len() as u64, selection)
		}

		#[diplomat::attr(auto, getter)]
		pub fn is_raw(&self) -> bool {
			matches!(self.image.format(), ImageFormat::Raw(_))
		}

		/// The block geometry of a raw image; `None` for a logical image.
		#[diplomat::attr(auto, getter)]
		pub fn geometry(&self) -> Option<SfcxGeometry> {
			let ImageFormat::Raw(geometry) = self.image.format() else {
				return None;
			};

			Some(SfcxGeometry {
				kind: geometry.kind().into(),
				block_size: geometry.block_size() as u32,
				sectors_per_block: geometry.sectors_per_block() as u32,
				physical_block_count: geometry.physical_block_count() as u32,
				block_count: geometry.block_count() as u32,
				spare_block_count: geometry.spare_block_count() as u32,
				logical_block_count: geometry.logical_block_count() as u32,
			})
		}

		/// Bytes of the logical flash device.
		#[diplomat::attr(auto, getter)]
		pub fn logical_size(&self) -> u64 {
			self.image.logical_size()
		}

		/// The physical block of a raw image that holds logical block `block`: the block
		/// itself, or the spare block that replaces it when it is bad. `None` for a bad block
		/// that no spare replaces, a block outside the logical device, or a logical image.
		pub fn physical_block(&self, block: usize) -> Option<usize> {
			let sfcx::Layout::Raw(layout) = self.image.layout() else {
				return None;
			};

			layout.translate(sfcx::raw::BlockIndex::new(block)).map(sfcx::raw::BlockIndex::get)
		}

		/// Integrity checks the layout and the boot region failed.
		#[diplomat::attr(auto, getter)]
		pub fn warnings(&self) -> Box<SfcxWarnings> {
			Box::new(SfcxWarnings(Arc::clone(&self.warnings)))
		}

		/// Build number of the flash header.
		#[diplomat::attr(auto, getter)]
		pub fn build(&self) -> u16 {
			self.image.boot_region().header().build.get()
		}

		#[diplomat::attr(auto, getter)]
		pub fn qfe(&self) -> u16 {
			self.image.boot_region().header().qfe
		}

		#[diplomat::attr(auto, getter)]
		pub fn flags(&self) -> u16 {
			self.image.boot_region().header().flags
		}

		/// Offset of the first boot loader.
		#[diplomat::attr(auto, getter)]
		pub fn boot_chain_offset(&self) -> u32 {
			self.image.boot_region().header().entry
		}

		/// Bytes of the boot region: the size the flash header declares, or the whole image
		/// when it declares none.
		#[diplomat::attr(auto, getter)]
		pub fn boot_region_size(&self) -> u64 {
			self.image.boot_region().bytes().len() as u64
		}

		#[diplomat::attr(auto, getter)]
		pub fn chain_kind(&self) -> SfcxChainKind {
			match self.image.boot_region().chain().kind() {
				sfcx::ChainKind::Devkit => SfcxChainKind::Devkit,
				sfcx::ChainKind::Retail => SfcxChainKind::Retail,
			}
		}

		/// The boot loaders after the flash header, in flash order. Retail loaders are kept as
		/// stored, encrypted.
		#[diplomat::attr(auto, getter)]
		pub fn stages(&self) -> Box<SfcxBootStages> {
			let stages = self.image.boot_region().chain().stages().collect();

			Box::new(SfcxBootStages { image: Arc::clone(&self.image), stages })
		}

		/// Where the flash header places the encrypted SMC firmware; `None` when it places
		/// none.
		pub fn smc(&self) -> Result<DiplomatOption<SfcxRegion>, Box<Error>> {
			let smc = self.image.boot_region().smc().map_err(Error::boxed)?;

			Ok(smc.map(|smc| SfcxRegion { offset: smc.offset().get() as u64, size: smc.size().get() as u64 }).into())
		}

		/// The SMC firmware, decrypted when `decrypt` is set; `None` when the flash header
		/// places none.
		pub fn read_smc(&self, decrypt: bool) -> Result<Option<Box<Bytes>>, Box<Error>> {
			let region = self.image.boot_region();
			let Some(smc) = region.smc().map_err(Error::boxed)? else {
				return Ok(None);
			};

			let mut firmware = region.smc_data(&smc).to_vec();
			if decrypt {
				sfcx::smc::decrypt(&mut firmware);
			}

			Ok(Some(Bytes::boxed(firmware)))
		}

		/// Where the flash header places the keyvault; `None` when it places none.
		pub fn key_vault(&self) -> Result<DiplomatOption<SfcxRegion>, Box<Error>> {
			let range = self.image.boot_region().key_vault().map_err(Error::boxed)?;

			Ok(range.map(|range| SfcxRegion { offset: range.start as u64, size: range.len() as u64 }).into())
		}

		/// The keyvault as stored, encrypted with the console's CPU key; `None` when the flash
		/// header places none. With `deny_warnings`, a sector that fails its ECC check is an
		/// error.
		pub fn read_key_vault(
			&self,
			#[diplomat::attr(supports = defaults, default_value = true)] deny_warnings: bool,
		) -> Result<Option<Box<Bytes>>, Box<Error>> {
			let Some(range) = self.image.boot_region().key_vault().map_err(Error::boxed)? else {
				return Ok(None);
			};

			let bytes = self.image.read(&*self.source, range.start as u64..range.end as u64).map_err(Error::boxed)?;

			resolve(bytes, deny_warnings).map(Some)
		}

		/// `length` bytes of the logical device from byte `offset`. With `deny_warnings`, a
		/// sector that fails its ECC check is an error.
		pub fn read(
			&self,
			offset: u64,
			length: u64,
			#[diplomat::attr(supports = defaults, default_value = true)] deny_warnings: bool,
		) -> Result<Box<Bytes>, Box<Error>> {
			let end = offset.checked_add(length).ok_or_else(|| Error::boxed("the range ends past 2^64"))?;
			let bytes = self.image.read(&*self.source, offset..end).map_err(Error::boxed)?;

			resolve(bytes, deny_warnings)
		}

		/// Reads the root directory of the flash file system. A raw image locates it from the
		/// block metadata in the spare areas, as the console does; a logical image must be a
		/// 60 MiB devkit image, whose root directory location is known.
		pub fn filesystem(&self) -> Result<Box<SfcxFilesystem>, Box<Error>> {
			let (filesystem, warnings) = self.image.filesystem(&*self.source).map_err(Error::boxed)?.into_parts();

			Ok(Box::new(SfcxFilesystem {
				source: Arc::clone(&self.source),
				image: Arc::clone(&self.image),
				filesystem: Arc::new(filesystem),
				warnings: warnings.into(),
			}))
		}
	}

	/// The boot loaders of a boot chain.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "sfcx")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(
			location = "init_block",
			source = "opaque.def(\"__len__\", &xex2::sfcx::SfcxBootStages::len);"
		)
	)]
	pub struct SfcxBootStages {
		pub(crate) image: Arc<FlashImage>,
		pub(crate) stages: Arc<[(StageRole, BootStage)]>,
	}

	impl SfcxBootStages {
		pub fn len(&self) -> usize {
			self.stages.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<SfcxBootStage>> {
			let (role, stage) = *self.stages.get(index)?;

			Some(Box::new(SfcxBootStage { image: Arc::clone(&self.image), role, stage }))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<SfcxBootStageIter> {
			Box::new(SfcxBootStageIter { image: Arc::clone(&self.image), stages: Arc::clone(&self.stages), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub struct SfcxBootStageIter {
		image: Arc<FlashImage>,
		stages: Arc<[(StageRole, BootStage)]>,
		next: usize,
	}

	impl SfcxBootStageIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<SfcxBootStage>> {
			let (role, stage) = *self.stages.get(self.next)?;
			self.next += 1;

			Some(Box::new(SfcxBootStage { image: Arc::clone(&self.image), role, stage }))
		}
	}

	/// A boot loader of the boot region.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub struct SfcxBootStage {
		pub(crate) image: Arc<FlashImage>,
		pub(crate) role: StageRole,
		pub(crate) stage: BootStage,
	}

	impl SfcxBootStage {
		#[diplomat::attr(auto, getter)]
		pub fn role(&self) -> SfcxStageRole {
			self.role.into()
		}

		/// The unambiguous name of the role: the stage name, or `CB_A` and `CB_B` for a split
		/// CB.
		#[diplomat::attr(auto, getter)]
		pub fn label(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(self.role.label());
		}

		/// The two magic bytes of the header as stored, such as `SB`, with bytes outside
		/// printable ASCII escaped.
		#[diplomat::attr(auto, getter)]
		pub fn name(&self, out: &mut DiplomatWrite) {
			let _ = write!(out, "{}", self.stage.name().bytes().escape_ascii());
		}

		#[diplomat::attr(auto, getter)]
		pub fn build(&self) -> u16 {
			self.stage.build().get()
		}

		#[diplomat::attr(auto, getter)]
		pub fn qfe(&self) -> u16 {
			self.stage.qfe()
		}

		#[diplomat::attr(auto, getter)]
		pub fn flags(&self) -> u16 {
			self.stage.flags()
		}

		/// Entry point offset in the loader.
		#[diplomat::attr(auto, getter)]
		pub fn entry(&self) -> u32 {
			self.stage.entry()
		}

		/// Offset of the loader in the boot region.
		#[diplomat::attr(auto, getter)]
		pub fn offset(&self) -> u64 {
			self.stage.offset().get() as u64
		}

		/// Size of the loader, including its 16-byte header.
		#[diplomat::attr(auto, getter)]
		pub fn size(&self) -> u64 {
			self.stage.size().get() as u64
		}

		/// The loader as stored.
		pub fn data(&self) -> Box<Bytes> {
			Bytes::boxed(self.image.boot_region().boot_stage_data(&self.stage))
		}
	}

	/// The root directory and allocation table of the system flash file system.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub struct SfcxFilesystem {
		pub(crate) source: Arc<ImageSource>,
		pub(crate) image: Arc<FlashImage>,
		pub(crate) filesystem: Arc<Filesystem>,
		pub(crate) warnings: Arc<[RawWarning]>,
	}

	impl SfcxFilesystem {
		/// The files of the root directory, in stored order, without deleted records.
		#[diplomat::attr(auto, getter)]
		pub fn entries(&self) -> Box<SfcxFileEntries> {
			Box::new(SfcxFileEntries(Arc::clone(&self.filesystem)))
		}

		/// Where the root directory block is in the logical device.
		#[diplomat::attr(auto, getter)]
		pub fn root(&self) -> SfcxRegion {
			let range = self.filesystem.root_range();

			SfcxRegion { offset: range.start, size: range.end - range.start }
		}

		/// Integrity checks that locating and reading the root directory failed.
		#[diplomat::attr(auto, getter)]
		pub fn warnings(&self) -> Box<SfcxWarnings> {
			Box::new(SfcxWarnings(Arc::clone(&self.warnings)))
		}

		/// The file named `name`, matched without regard to ASCII case.
		pub fn find(&self, name: &str) -> Option<Box<SfcxFileEntry>> {
			self.filesystem.find(name).map(|entry| Box::new(SfcxFileEntry(entry.clone())))
		}

		/// The contents of the file named `name`. With `deny_warnings`, a sector that fails its
		/// ECC check is an error.
		pub fn read_file(
			&self,
			name: &str,
			#[diplomat::attr(supports = defaults, default_value = true)] deny_warnings: bool,
		) -> Result<Box<Bytes>, Box<Error>> {
			let Some(entry) = self.filesystem.find(name) else {
				return Err(Error::boxed(format!("the flash file system has no file named {name:?}")));
			};

			let bytes = self.image.read_file(&*self.source, &self.filesystem, entry).map_err(Error::boxed)?;

			resolve(bytes, deny_warnings)
		}
	}

	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "sfcx")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(
			location = "init_block",
			source = "opaque.def(\"__len__\", &xex2::sfcx::SfcxFileEntries::len);"
		)
	)]
	pub struct SfcxFileEntries(pub(crate) Arc<Filesystem>);

	impl SfcxFileEntries {
		pub fn len(&self) -> usize {
			self.0.entries().len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<SfcxFileEntry>> {
			self.0.entries().get(index).map(|entry| Box::new(SfcxFileEntry(entry.clone())))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<SfcxFileEntryIter> {
			Box::new(SfcxFileEntryIter { filesystem: Arc::clone(&self.0), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub struct SfcxFileEntryIter {
		filesystem: Arc<Filesystem>,
		next: usize,
	}

	impl SfcxFileEntryIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<SfcxFileEntry>> {
			let entry = self.filesystem.entries().get(self.next)?;
			self.next += 1;

			Some(Box::new(SfcxFileEntry(entry.clone())))
		}
	}

	/// A file of the flash file system.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub struct SfcxFileEntry(pub(crate) DirectoryEntry);

	impl SfcxFileEntry {
		#[diplomat::attr(auto, getter)]
		pub fn name(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(self.0.name());
		}

		#[diplomat::attr(auto, getter)]
		pub fn size(&self) -> u64 {
			self.0.size()
		}

		/// The first 16 KiB data block of the file, numbered from the file system's first
		/// block.
		#[diplomat::attr(auto, getter)]
		pub fn start_cluster(&self) -> u16 {
			self.0.start_cluster().get()
		}

		/// The timestamp field as stored.
		#[diplomat::attr(auto, getter)]
		pub fn timestamp(&self) -> u32 {
			self.0.timestamp()
		}

		/// Logical offset of the 32-byte directory record.
		#[diplomat::attr(auto, getter)]
		pub fn record_offset(&self) -> u64 {
			self.0.record_offset()
		}
	}

	/// Failed integrity checks of a raw image.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "sfcx")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(
			location = "init_block",
			source = "opaque.def(\"__len__\", &xex2::sfcx::SfcxWarnings::len);"
		)
	)]
	pub struct SfcxWarnings(pub(crate) Arc<[RawWarning]>);

	impl SfcxWarnings {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<SfcxWarning>> {
			self.0.get(index).map(|warning| Box::new(SfcxWarning(*warning)))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<SfcxWarningIter> {
			Box::new(SfcxWarningIter { warnings: Arc::clone(&self.0), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub struct SfcxWarningIter {
		warnings: Arc<[RawWarning]>,
		next: usize,
	}

	impl SfcxWarningIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<SfcxWarning>> {
			let warning = *self.warnings.get(self.next)?;
			self.next += 1;

			Some(Box::new(SfcxWarning(warning)))
		}
	}

	/// A failed integrity check. `str()` gives its message.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "sfcx")]
	pub struct SfcxWarning(pub(crate) RawWarning);

	impl SfcxWarning {
		#[diplomat::attr(auto, stringifier)]
		pub fn message(&self, out: &mut DiplomatWrite) {
			let _ = write!(out, "{}", self.0);
		}

		#[diplomat::attr(auto, getter)]
		pub fn kind(&self) -> SfcxWarningKind {
			match self.0 {
				RawWarning::EccMismatch { .. } => SfcxWarningKind::EccMismatch,
				RawWarning::MuDuplicateSequence { .. } => SfcxWarningKind::MuDuplicateSequence,
				RawWarning::MuOrphanedSecondary { .. } => SfcxWarningKind::MuOrphanedSecondary,
			}
		}

		/// The physical sector whose ECC check failed, counted from the start of the image.
		#[diplomat::attr(auto, getter)]
		pub fn sector(&self) -> Option<u64> {
			match self.0 {
				RawWarning::EccMismatch { sector, .. } => Some(sector.get() as u64),
				RawWarning::MuDuplicateSequence { .. } | RawWarning::MuOrphanedSecondary { .. } => None,
			}
		}

		/// The ECC the spare area stores.
		#[diplomat::attr(auto, getter)]
		pub fn stored_ecc(&self) -> Option<u32> {
			match self.0 {
				RawWarning::EccMismatch { stored, .. } => Some(stored.get()),
				RawWarning::MuDuplicateSequence { .. } | RawWarning::MuOrphanedSecondary { .. } => None,
			}
		}

		/// The ECC of the sector's data and spare area.
		#[diplomat::attr(auto, getter)]
		pub fn computed_ecc(&self) -> Option<u32> {
			match self.0 {
				RawWarning::EccMismatch { computed, .. } => Some(computed.get()),
				RawWarning::MuDuplicateSequence { .. } | RawWarning::MuOrphanedSecondary { .. } => None,
			}
		}
	}
}

use std::borrow::Cow;
use std::io;
use std::ops::Range;
use std::sync::Arc;

use sfcx::FormatSelection;
use sfcx::raw::RawKind;
use xenon_io::FileSource;
use xenon_io::ReadAt;

use crate::common::ffi::Bytes;
use crate::common::ffi::Error;

/// Where an image's bytes are: a file read on demand, or a copy in memory.
#[derive(Debug)]
pub(crate) enum ImageSource {
	File(FileSource),
	Memory(Vec<u8>),
}

impl ReadAt for ImageSource {
	fn read_at(&self, _context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		match self {
			Self::File(file) => file.read_range(range).map(Cow::Owned),
			Self::Memory(bytes) => {
				let past_end =
					|| io::Error::new(io::ErrorKind::UnexpectedEof, format!("range {range:#x?} is past the image"));
				let start = usize::try_from(range.start).map_err(|_| past_end())?;
				let end = usize::try_from(range.end).map_err(|_| past_end())?;

				bytes.get(start..end).map(Cow::Borrowed).ok_or_else(past_end)
			}
		}
	}
}

impl ffi::SfcxImage {
	fn load(source: ImageSource, length: u64, selection: ffi::SfcxFormatSelection) -> Result<Box<Self>, Box<Error>> {
		let opened = sfcx::FlashImage::open(&source, length, selection.into()).map_err(Error::boxed)?;
		let (image, warnings) = opened.into_parts();

		Ok(Box::new(Self { source: Arc::new(source), image: Arc::new(image), warnings: warnings.into() }))
	}
}

/// The bytes of a read, or an error when `deny_warnings` is set and a check failed.
fn resolve(bytes: sfcx::Checked<Vec<u8>>, deny_warnings: bool) -> Result<Box<Bytes>, Box<Error>> {
	let bytes = match deny_warnings {
		true => bytes.deny_warnings().map_err(Error::boxed)?,
		false => bytes.ignore_warnings(),
	};

	Ok(Bytes::boxed(bytes))
}

impl From<ffi::SfcxFormatSelection> for FormatSelection {
	fn from(selection: ffi::SfcxFormatSelection) -> Self {
		match selection {
			ffi::SfcxFormatSelection::Auto => Self::Auto,
			ffi::SfcxFormatSelection::Logical => Self::Logical,
			ffi::SfcxFormatSelection::Raw => Self::Raw,
			ffi::SfcxFormatSelection::RawSmallBlock => Self::RawSmallBlock,
			ffi::SfcxFormatSelection::RawBigOnSmallBlock => Self::RawBigOnSmallBlock,
			ffi::SfcxFormatSelection::RawBigBlock => Self::RawBigBlock,
			ffi::SfcxFormatSelection::RawBigBlock256K => Self::RawBigBlock256K,
		}
	}
}

impl From<RawKind> for ffi::SfcxRawKind {
	fn from(kind: RawKind) -> Self {
		match kind {
			RawKind::SmallBlock => Self::SmallBlock,
			RawKind::BigOnSmallBlock => Self::BigOnSmallBlock,
			RawKind::BigBlock => Self::BigBlock,
			RawKind::BigBlock256K => Self::BigBlock256K,
		}
	}
}

impl From<sfcx::StageRole> for ffi::SfcxStageRole {
	fn from(role: sfcx::StageRole) -> Self {
		match role {
			sfcx::StageRole::Sb => Self::Sb,
			sfcx::StageRole::Sc => Self::Sc,
			sfcx::StageRole::Sd => Self::Sd,
			sfcx::StageRole::Se => Self::Se,
			sfcx::StageRole::Cb => Self::Cb,
			sfcx::StageRole::CbA => Self::CbA,
			sfcx::StageRole::CbB => Self::CbB,
			sfcx::StageRole::Cc => Self::Cc,
			sfcx::StageRole::Cd => Self::Cd,
			sfcx::StageRole::Ce => Self::Ce,
		}
	}
}
