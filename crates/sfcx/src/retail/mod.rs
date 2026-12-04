//! Retail flash images as xeBuild and J-Runner present them: the flash header, the encrypted
//! boot chain and patch slots, the SMC firmware, the keyvault, the board, and the raw NAND
//! blocks. Operations return a new image and leave the input alone.
//!
//! A flash image is small enough to hold in memory, so everything here works on the whole image.

mod blocks;
mod board;
mod chain;
mod ecc;
mod firmware;
mod header;
mod keyvault;

use std::ops::Range;
use std::sync::Arc;

use thiserror::Error;
use xecrypt::keyvault::CpuKey;
use xecrypt::keyvault::KEYVAULT_SIZE_FULL;
use xecrypt::keyvault::KeyVaultCryptError;
use xecrypt::keyvault::KeyVaultError;

use crate::boot::FLASH_HEADER_SIZE;
use crate::boot::PatchSlot;
use crate::boot::StageRole;
use crate::checked::Checked;
use crate::error::ParseError;
use crate::error::RawError;
use crate::error::SfcxError;
use crate::format::FormatSelection;
use crate::image::FlashImage;
use crate::image::Layout;
use crate::io::SliceSource;
use crate::raw::BlockIndex;
use crate::raw::RawWarning;
use crate::smc;

pub use blocks::BlockInfo;
pub use blocks::BlockMapPlan;
pub use blocks::BlockState;
pub use blocks::FlashRegion;
pub use blocks::LOGICAL_BLOCK_SIZE;
pub use blocks::RegionSet;
pub use board::BoardDetection;
pub use board::EMMC_IMAGE_SIZE;
pub use board::FlashStorage;
pub use board::Motherboard;
pub use board::default_raw_kind;
pub use chain::CF_NONCE;
pub use chain::Decrypted;
pub use chain::Decryption;
pub use chain::Loader;
pub use chain::LoaderId;
pub use chain::STAGE_NONCE;
pub use chain::StageKey;
pub use chain::Verification;
pub use chain::boot_rom_key;
pub use chain::cb_b_key;
pub use chain::cb_b_needs_cpu_key;
pub use chain::cg_key;
pub use chain::child_key;
pub use chain::cpu_bound_key;
pub use chain::crypt;
pub use chain::decrypt_loaders;
pub use ecc::EccRemoval;
pub use ecc::add_ecc;
pub use ecc::recompute_ecc;
pub use ecc::record_fails_ecc;
pub use ecc::remove_ecc;
pub use ecc::sector_ecc;
pub use ecc::store_ecc;
pub use ecc::write_logical;
pub use firmware::SmcFirmware;
pub use firmware::SmcVersion;
pub use firmware::firmware_plaintext;
pub use header::FlashHeader;
pub use keyvault::KeyVaultDetails;
pub use keyvault::KeyVaultType;
pub use keyvault::region_name;

#[derive(Debug, Error)]
pub enum RetailError {
	#[error(transparent)]
	Sfcx(#[from] SfcxError),
	#[error("the flash header locates no keyvault")]
	NoKeyVault,
	#[error("the flash header locates no SMC firmware")]
	NoSmc,
	#[error(transparent)]
	KeyVaultCrypt(#[from] KeyVaultCryptError),
	#[error(transparent)]
	KeyVaultParse(#[from] KeyVaultError),
	#[error("the file is not SMC firmware: neither it nor its decryption ends in a zero word")]
	NotSmcFirmware,
	#[error("SMC firmware of {actual:#x} bytes does not fit the {expected:#x}-byte SMC area")]
	SmcSize { expected: usize, actual: usize },
	#[error("{size:#x} bytes of flash data are not a whole number of 0x200-byte sectors")]
	PartialSector { size: u64 },
	#[error("{len:#x} bytes at {offset:#x} extend past the {size:#x}-byte logical device")]
	OutOfBounds { offset: u64, len: usize, size: u64 },
	#[error("the image has no spare areas")]
	LogicalImage,
	#[error("the keyvault could not be read")]
	KeyVaultUnreadable(#[source] Arc<SfcxError>),
}

impl From<ParseError> for RetailError {
	fn from(error: ParseError) -> Self {
		Self::Sfcx(error.into())
	}
}

impl From<RawError> for RetailError {
	fn from(error: RawError) -> Self {
		Self::Sfcx(error.into())
	}
}

/// The keyvault the flash header locates.
#[derive(Debug)]
pub struct KeyVaultSlot {
	/// Logical offset.
	pub offset: u64,
	pub encrypted: Box<[u8; KEYVAULT_SIZE_FULL]>,
	/// The decryption with the CPU key, once one is given.
	pub decrypted: Option<Result<DecryptedKeyVault, RetailError>>,
}

#[derive(Debug)]
pub struct DecryptedKeyVault {
	pub bytes: Box<[u8; KEYVAULT_SIZE_FULL]>,
	pub details: KeyVaultDetails,
}

impl KeyVaultSlot {
	fn decrypt(&self, cpu_key: &CpuKey) -> Result<DecryptedKeyVault, RetailError> {
		let bytes = xecrypt::keyvault::decrypt(self.encrypted.as_slice(), cpu_key)?;
		let details = KeyVaultDetails::parse(&bytes)?;
		Ok(DecryptedKeyVault { bytes, details })
	}
}

/// The kernel versions of an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelVersion {
	/// The build of CE or SE, the base kernel.
	pub base: u16,
	/// The newest CF build in the patch slots, the kernel the console runs.
	pub patched: Option<u16>,
}

impl KernelVersion {
	pub fn current(&self) -> u16 {
		self.patched.unwrap_or(self.base)
	}
}

/// An analyzed flash image.
#[derive(Debug)]
pub struct FlashReport {
	image: FlashImage,
	warnings: Vec<RawWarning>,
	header: FlashHeader,
	patch_slots: Result<Vec<(PatchSlot, Vec<u8>)>, SfcxError>,
	loaders: Vec<Loader>,
	smc: Result<Option<SmcFirmware>, ParseError>,
	key_vault: Result<Option<KeyVaultSlot>, Arc<SfcxError>>,
	board: BoardDetection,
}

impl FlashReport {
	/// Opens and analyzes the image `bytes`. Failed integrity checks are kept as warnings.
	pub fn analyze(bytes: &[u8], cpu_key: Option<&CpuKey>) -> Result<Self, SfcxError> {
		let source = SliceSource(bytes);
		let (image, mut warnings) = FlashImage::open(&source, bytes.len() as u64, FormatSelection::Auto)?.into_parts();
		let region = image.boot_region();
		let header = FlashHeader::parse(region.bytes())?;

		let patch_slots = read_patch_slots(&image, &source, &mut warnings);
		let smc =
			region.smc().map(|smc| smc.map(|smc| SmcFirmware::new(smc.offset().get() as u64, region.smc_data(&smc))));
		let key_vault = read_key_vault(&image, &source, &mut warnings).map_err(Arc::new);
		warnings.sort_unstable();
		warnings.dedup();

		let chain = region.chain();
		let cb = chain.stage(StageRole::Cb).or(chain.stage(StageRole::CbA)).map(|stage| stage.build().get());
		let cb_b = chain.stage(StageRole::CbB).map(|stage| stage.build().get());
		let smc_type =
			smc.as_ref().ok().and_then(Option::as_ref).and_then(SmcFirmware::version).map(|version| version.board_type);
		let board = BoardDetection::new(smc_type, cb, cb_b, image.format(), bytes.len() as u64);

		let mut report = Self { image, warnings, header, patch_slots, loaders: Vec::new(), smc, key_vault, board };
		report.set_cpu_key(cpu_key);
		Ok(report)
	}

	/// Decrypts the loaders and the keyvault again with `cpu_key`.
	pub fn set_cpu_key(&mut self, cpu_key: Option<&CpuKey>) {
		let slots = self.patch_slots.as_deref().unwrap_or(&[]);
		self.loaders = decrypt_loaders(&self.image.boot_region(), slots, cpu_key);
		if let Ok(Some(slot)) = &mut self.key_vault {
			slot.decrypted = cpu_key.map(|cpu_key| slot.decrypt(cpu_key));
		}
	}

	pub const fn image(&self) -> &FlashImage {
		&self.image
	}

	/// Integrity checks the image failed while it was read, such as ECC mismatches.
	pub fn warnings(&self) -> &[RawWarning] {
		&self.warnings
	}

	pub const fn header(&self) -> &FlashHeader {
		&self.header
	}

	pub fn patch_slots(&self) -> Result<&[(PatchSlot, Vec<u8>)], &SfcxError> {
		self.patch_slots.as_deref()
	}

	pub fn loaders(&self) -> &[Loader] {
		&self.loaders
	}

	pub fn loader(&self, id: LoaderId) -> Option<&Loader> {
		self.loaders.iter().find(|loader| loader.id == id)
	}

	pub fn smc(&self) -> Result<Option<&SmcFirmware>, ParseError> {
		self.smc.as_ref().map(Option::as_ref).map_err(|error| *error)
	}

	pub fn key_vault(&self) -> Result<Option<&KeyVaultSlot>, &SfcxError> {
		self.key_vault.as_ref().map(Option::as_ref).map_err(Arc::as_ref)
	}

	pub const fn board(&self) -> BoardDetection {
		self.board
	}

	pub fn kernel(&self) -> KernelVersion {
		let base = self.image.boot_region().chain().last().build().get();
		let patched = self
			.loaders
			.iter()
			.filter(|loader| matches!(loader.id, LoaderId::Cf { .. }))
			.map(|loader| loader.stage.build().get())
			.max();
		KernelVersion { base, patched }
	}

	/// Whether `cpu_key` is the console's: the keyvault decrypts with a valid digest.
	pub fn verify_cpu_key(&self, cpu_key: &CpuKey) -> Result<bool, RetailError> {
		let slot = self.require_key_vault()?;
		match xecrypt::keyvault::decrypt(slot.encrypted.as_slice(), cpu_key) {
			Ok(_) => Ok(true),
			Err(KeyVaultCryptError::WrongCpuKey) => Ok(false),
			Err(error) => Err(error.into()),
		}
	}

	fn require_key_vault(&self) -> Result<&KeyVaultSlot, RetailError> {
		match &self.key_vault {
			Ok(Some(slot)) => Ok(slot),
			Ok(None) => Err(RetailError::NoKeyVault),
			Err(error) => Err(RetailError::KeyVaultUnreadable(Arc::clone(error))),
		}
	}

	/// The image with its keyvault replaced by `key_vault`, which is encrypted with `cpu_key`
	/// when it is decrypted. An encrypted keyvault must decrypt with `cpu_key`.
	pub fn replace_key_vault(&self, bytes: &[u8], key_vault: &[u8], cpu_key: &CpuKey) -> Result<Vec<u8>, RetailError> {
		let slot = self.require_key_vault()?;
		let encrypted = match xecrypt::keyvault::decrypt(key_vault, cpu_key) {
			Ok(_) => key_vault.to_vec(),
			Err(KeyVaultCryptError::WrongCpuKey | KeyVaultCryptError::InvalidSize { .. }) => {
				let full = xecrypt::keyvault::to_full_image(key_vault)?;
				xecrypt::keyvault::encrypt(&full, cpu_key).to_vec()
			}
		};

		let mut output = bytes.to_vec();
		write_logical(&mut output, self.image.layout(), slot.offset, &encrypted)?;
		Ok(output)
	}

	/// The image with its SMC firmware replaced by `firmware`, decrypted or encrypted, which
	/// must be as long as the firmware it replaces.
	pub fn replace_smc(&self, bytes: &[u8], firmware: &[u8]) -> Result<Vec<u8>, RetailError> {
		let current = match &self.smc {
			Ok(Some(current)) => current,
			Ok(None) => return Err(RetailError::NoSmc),
			Err(error) => return Err((*error).into()),
		};
		let mut encrypted = firmware_plaintext(firmware).ok_or(RetailError::NotSmcFirmware)?;
		if encrypted.len() != current.encrypted.len() {
			return Err(RetailError::SmcSize { expected: current.encrypted.len(), actual: encrypted.len() });
		}
		smc::encrypt(&mut encrypted);

		let mut output = bytes.to_vec();
		write_logical(&mut output, self.image.layout(), current.offset, &encrypted)?;
		Ok(output)
	}

	/// The image without spare areas. See [`remove_ecc`].
	pub fn remove_ecc(&self, bytes: &[u8]) -> Result<Vec<u8>, RetailError> {
		let Layout::Raw(layout) = self.image.layout() else {
			return Err(RetailError::LogicalImage);
		};
		Ok(remove_ecc(bytes, layout))
	}

	/// The image with the ECC of every written sector recomputed.
	pub fn recompute_ecc(&self, bytes: &[u8]) -> Result<Vec<u8>, RetailError> {
		if !matches!(self.image.layout(), Layout::Raw(_)) {
			return Err(RetailError::LogicalImage);
		}
		let mut output = bytes.to_vec();
		recompute_ecc(&mut output);
		Ok(output)
	}

	/// The logical ranges of the regions the flash header and boot chain locate.
	pub fn region_ranges(&self) -> Vec<(FlashRegion, Range<u64>)> {
		let region = self.image.boot_region();
		let mut ranges = vec![
			(FlashRegion::Header, 0..FLASH_HEADER_SIZE as u64),
			(FlashRegion::BootLoaders, u64::from(self.header.entry)..region.bytes().len() as u64),
		];
		if let Ok(Some(smc)) = &self.smc {
			ranges.push((FlashRegion::Smc, smc.offset..smc.offset + smc.encrypted.len() as u64));
		}
		if let Ok(Some(slot)) = &self.key_vault {
			ranges.push((FlashRegion::KeyVault, slot.offset..slot.offset + KEYVAULT_SIZE_FULL as u64));
		}
		if let Ok(Some(locations)) = region.patch_slots() {
			ranges.push((FlashRegion::PatchSlots, locations.ranges()));
		}
		ranges
	}

	/// What the block map needs besides the image bytes.
	pub fn block_map_plan(&self) -> BlockMapPlan {
		let raw = match self.image.layout() {
			Layout::Logical { .. } => None,
			Layout::Raw(layout) => {
				let geometry = layout.geometry();
				let mut holder = vec![None; geometry.physical_block_count()];
				for logical in 0..geometry.logical_block_count() {
					if let Some(physical) = layout.translate(BlockIndex::new(logical)) {
						holder[physical.get()] = Some(logical);
					}
				}
				let bad_block_marker = match geometry.kind().layout() {
					crate::raw::SpareLayout::BigBlock => 0,
					crate::raw::SpareLayout::SmallBlock | crate::raw::SpareLayout::BigOnSmallBlock => 5,
				};
				Some(blocks::RawBlocks {
					block_size: geometry.block_size(),
					sectors_per_block: geometry.sectors_per_block(),
					block_count: geometry.block_count(),
					logical_block_count: geometry.logical_block_count(),
					bad_block_marker,
					holder,
				})
			}
		};
		BlockMapPlan { raw, regions: self.region_ranges() }
	}

	/// Every block of the image `bytes` with its state, ECC failures and regions.
	pub fn block_map(&self, bytes: &[u8]) -> Vec<BlockInfo> {
		self.block_map_plan().block_map(bytes)
	}
}

fn read_patch_slots(
	image: &FlashImage,
	source: &SliceSource<&[u8]>,
	warnings: &mut Vec<RawWarning>,
) -> Result<Vec<(PatchSlot, Vec<u8>)>, SfcxError> {
	let Some(locations) = image.boot_region().patch_slots()? else {
		return Ok(Vec::new());
	};

	let (bytes, read_warnings) = image.read(source, locations.ranges())?.into_parts();
	warnings.extend(read_warnings);
	let size = locations.size().get();
	bytes
		.chunks_exact(size)
		.enumerate()
		.map(|(index, slot)| {
			let offset = crate::boot::FileOffset::new(locations.range(index).start as usize);
			Ok((PatchSlot::parse(offset, slot)?, slot.to_vec()))
		})
		.collect()
}

fn read_key_vault(
	image: &FlashImage,
	source: &SliceSource<&[u8]>,
	warnings: &mut Vec<RawWarning>,
) -> Result<Option<KeyVaultSlot>, SfcxError> {
	let Some(range) = image.boot_region().key_vault()? else {
		return Ok(None);
	};

	let offset = range.start as u64;
	let checked: Checked<Vec<u8>> = image.read(source, offset..range.end as u64)?;
	let (bytes, read_warnings) = checked.into_parts();
	warnings.extend(read_warnings);
	let encrypted = Box::new(bytes.try_into().expect("the keyvault range is 0x4000 bytes"));
	Ok(Some(KeyVaultSlot { offset, encrypted, decrypted: None }))
}
