//! The bytes of an XContent header, from the magic to the first page of the volume, edited one
//! field at a time. Fields the setters do not name keep their bytes, so a package rebuilt from
//! an existing one inherits every field it does not change.

use sha1::Digest;
use sha1::Sha1;
use svod::SvodVolume;
use xecrypt::RSA_2048_SIGNATURE_SIZE;
use xecrypt::XCONTENT_KEY_MATERIAL_SIZE;
use xenon_types::ConsoleId;
use xenon_types::ContentId;
use xenon_types::DeviceId;
use xenon_types::MediaId;
use xenon_types::ProfileId;
use xenon_types::SavegameId;
use xenon_types::TitleId;
use xenon_types::Version;

use crate::error::XContentError;
use crate::parse::ContentType;
use crate::parse::FileSystemKind;
use crate::parse::InstallerType;
use crate::parse::LicenseEntry;
use crate::parse::XContentHeader;
use crate::sign::PackageSigner;

pub(crate) mod offsets {
	pub const MAGIC: usize = 0;
	pub const KEY_MATERIAL: usize = 4;
	pub const LICENSES: usize = 0x22C;
	pub const CONTENT_ID: usize = 0x32C;
	pub const HEADER_SIZE: usize = 0x340;
	/// The metadata starts after the header size, which ends the signed bytes.
	pub const METADATA: usize = 0x344;
	pub const CONTENT_TYPE: usize = 0x344;
	pub const METADATA_VERSION: usize = 0x348;
	pub const CONTENT_SIZE: usize = 0x34C;
	pub const MEDIA_ID: usize = 0x354;
	pub const VERSION: usize = 0x358;
	pub const BASE_VERSION: usize = 0x35C;
	pub const TITLE_ID: usize = 0x360;
	pub const PLATFORM: usize = 0x364;
	pub const SAVEGAME_ID: usize = 0x368;
	pub const CONSOLE_ID: usize = 0x36C;
	pub const CREATOR: usize = 0x371;
	pub const VOLUME_DESCRIPTOR: usize = 0x379;
	pub const DATA_FILE_COUNT: usize = 0x39D;
	pub const DATA_FILE_COMBINED_SIZE: usize = 0x3A1;
	pub const VOLUME_KIND: usize = 0x3A9;
	pub const DEVICE_ID: usize = 0x3FD;
	pub const DISPLAY_NAMES: usize = 0x411;
	pub const DESCRIPTIONS: usize = 0xD11;
	pub const PUBLISHER: usize = 0x1611;
	pub const TITLE_NAME: usize = 0x1691;
	pub const TRANSFER_FLAGS: usize = 0x1711;
	pub const THUMBNAIL_SIZE: usize = 0x1712;
	pub const TITLE_THUMBNAIL_SIZE: usize = 0x1716;
	pub const THUMBNAIL: usize = 0x171A;
	/// Display names of the languages metadata version 2 adds, after its shorter thumbnail.
	pub const DISPLAY_NAMES_EX: usize = 0x541A;
	pub const TITLE_THUMBNAIL: usize = 0x571A;
	pub const DESCRIPTIONS_EX: usize = 0x941A;
	/// The end of a header of metadata version 2 without installer metadata.
	pub const END: usize = 0x971A;
	/// Installer metadata, in the header of an update package.
	pub const INSTALLER_TYPE: usize = END;
	/// The version an update brings its title to, after the system version it needs.
	pub const INSTALLER_VERSION: usize = 0x9722;
	/// The end of a header with installer metadata.
	pub const INSTALLER_END: usize = 0xAD0E;
}

/// Bytes of one localized string: 128 UTF-16 units.
pub(crate) const LOCALIZED_STRING_SIZE: usize = 0x100;
/// Bytes of the publisher and title names: 64 UTF-16 units.
const NAME_SIZE: usize = 0x80;
const LICENSE_SIZE: usize = 0x10;
const LICENSE_COUNT: usize = 0x10;
/// Thumbnail capacity of metadata version 1, and of version 2, which stores the added
/// languages' strings after each thumbnail.
const THUMBNAIL_CAPACITY_V1: usize = 0x4000;
const THUMBNAIL_CAPACITY_V2: usize = 0x3D00;
const PAGE_SIZE: usize = 0x1000;
const PRIMARY_LOCALES: usize = 9;

/// The languages of the localized display names and descriptions, in header order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Locale {
	English,
	Japanese,
	German,
	French,
	Spanish,
	Italian,
	Korean,
	TraditionalChinese,
	Portuguese,
	/// Metadata version 2 and later.
	SimplifiedChinese,
	/// Metadata version 2 and later.
	Polish,
	/// Metadata version 2 and later.
	Russian,
}

impl Locale {
	pub const ALL: [Self; 12] = [
		Self::English,
		Self::Japanese,
		Self::German,
		Self::French,
		Self::Spanish,
		Self::Italian,
		Self::Korean,
		Self::TraditionalChinese,
		Self::Portuguese,
		Self::SimplifiedChinese,
		Self::Polish,
		Self::Russian,
	];

	/// Offset of this locale's string in the table at `primary`, or in the table at `extended`
	/// for the languages metadata version 2 adds.
	pub(crate) fn offset(self, primary: usize, extended: usize) -> usize {
		let slot = self as usize;
		if slot < PRIMARY_LOCALES {
			primary + slot * LOCALIZED_STRING_SIZE
		} else {
			extended + (slot - PRIMARY_LOCALES) * LOCALIZED_STRING_SIZE
		}
	}

	fn is_extended(self) -> bool {
		self as usize >= PRIMARY_LOCALES
	}
}

/// The header fields a new package must have. Every other field starts empty, and an
/// unrestricted license is recorded.
#[derive(Debug, Clone)]
pub struct RequiredMetadata {
	pub content_type: ContentType,
	pub title_id: TitleId,
	/// The English display name, the content name the dashboard shows.
	pub display_name: String,
}

/// The header fields a new title update must have.
#[derive(Debug, Clone)]
pub struct TitleUpdateMetadata {
	pub title_id: TitleId,
	/// The English display name.
	pub display_name: String,
	/// The base version in the execution info of the executable the update applies to. XAM
	/// offers the update to no other.
	pub base_version: Version,
	/// The version the update brings the title to. Of several updates XAM applies the one with
	/// the highest.
	pub update_version: Version,
}

/// The execution fields of the metadata that name the disc a title runs from, as the execution
/// info of its executable records them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscInfo {
	pub platform: u8,
	pub executable_type: u8,
	pub disc_number: u8,
	pub disc_count: u8,
}

/// A header field, named in errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderField {
	DisplayName(Locale),
	Description(Locale),
	PublisherName,
	TitleName,
	Thumbnail,
	TitleThumbnail,
	Licenses,
}

impl LicenseEntry {
	/// A license any console and profile may use.
	pub const UNRESTRICTED: Self = Self { ty_raw: 0xFFFF, data: [0xFF; 6], bits: 0, flags: 0 };
}

/// An XContent header as bytes, from offset 0 to the first page after the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderImage {
	bytes: Vec<u8>,
}

impl HeaderImage {
	/// The header at the start of `bytes`, which must hold at least the page-aligned header.
	pub fn parse(bytes: &[u8]) -> Result<Self, XContentError> {
		let header = XContentHeader::parse(bytes)?;
		let end = header.data_start_offset();
		let bytes = bytes.get(..end).ok_or(XContentError::InvalidHeader)?.to_vec();

		Ok(Self { bytes })
	}

	/// A metadata version 2 header with `required` set, for a volume of `kind`. It has no
	/// magic or signature until a commit signs it.
	pub fn new(required: &RequiredMetadata, kind: FileSystemKind) -> Result<Self, XContentError> {
		let mut image = Self { bytes: vec![0; offsets::END.next_multiple_of(PAGE_SIZE)] };
		image.put(offsets::HEADER_SIZE, &(offsets::END as u32).to_be_bytes());
		image.put(offsets::METADATA_VERSION, &2u32.to_be_bytes());
		image.put(offsets::VOLUME_KIND, &(kind as u32).to_be_bytes());
		image.set_content_type(required.content_type);
		image.set_title_id(required.title_id);
		image.set_display_name(Locale::English, &required.display_name)?;
		image.set_licenses(&[LicenseEntry::UNRESTRICTED])?;

		Ok(image)
	}

	/// The header of an STFS title update for any system version, which ends with the installer
	/// metadata. It has no magic or signature until a commit signs it.
	///
	/// XAM (17489 `XamUpdateOpenPackage`) requires both package versions to be the base version,
	/// and otherwise destroys the signature of the package. The update version is in the
	/// installer metadata alone.
	pub fn new_title_update(update: &TitleUpdateMetadata) -> Result<Self, XContentError> {
		let required = RequiredMetadata {
			content_type: ContentType::Installer,
			title_id: update.title_id,
			display_name: update.display_name.clone(),
		};
		let mut image = Self::new(&required, FileSystemKind::Stfs)?;
		image.bytes.resize(offsets::INSTALLER_END.next_multiple_of(PAGE_SIZE), 0);
		image.put(offsets::HEADER_SIZE, &(offsets::INSTALLER_END as u32).to_be_bytes());
		// As in the updates Microsoft published.
		image.put(offsets::METADATA_VERSION, &0u32.to_be_bytes());
		image.set_version(update.base_version);
		image.set_base_version(update.base_version);
		image.put(offsets::INSTALLER_TYPE, &(InstallerType::TitleUpdate as u32).to_be_bytes());
		image.put(offsets::INSTALLER_VERSION, &u32::from(update.update_version).to_be_bytes());

		Ok(image)
	}

	pub fn as_bytes(&self) -> &[u8] {
		&self.bytes
	}

	/// The header as the parser reads it. A new header has no magic until a commit signs it.
	pub fn header(&self) -> Result<XContentHeader, XContentError> {
		XContentHeader::parse(&self.bytes)
	}

	/// Offset in the package of the first page after the header, where the volume of an STFS
	/// package starts.
	pub fn data_start_offset(&self) -> usize {
		self.bytes.len()
	}

	/// The bytes of content the header records after itself.
	pub fn content_size(&self) -> u64 {
		u64::from_be_bytes(
			self.bytes[offsets::CONTENT_SIZE..offsets::CONTENT_SIZE + 8].try_into().expect("eight bytes"),
		)
	}

	pub fn set_content_type(&mut self, content_type: ContentType) {
		self.put(offsets::CONTENT_TYPE, &(content_type as u32).to_be_bytes());
	}

	pub fn set_title_id(&mut self, title_id: TitleId) {
		self.put(offsets::TITLE_ID, &title_id.0.to_be_bytes());
	}

	pub fn set_media_id(&mut self, media_id: MediaId) {
		self.put(offsets::MEDIA_ID, &media_id.0.to_be_bytes());
	}

	pub fn set_version(&mut self, version: Version) {
		self.put(offsets::VERSION, &u32::from(version).to_be_bytes());
	}

	pub fn set_base_version(&mut self, version: Version) {
		self.put(offsets::BASE_VERSION, &u32::from(version).to_be_bytes());
	}

	pub fn set_savegame_id(&mut self, savegame_id: SavegameId) {
		self.put(offsets::SAVEGAME_ID, &savegame_id.0.to_be_bytes());
	}

	pub fn set_console_id(&mut self, console_id: ConsoleId) {
		self.put(offsets::CONSOLE_ID, &console_id.0);
	}

	/// The profile that created the content.
	pub fn set_creator(&mut self, profile: ProfileId) {
		self.put(offsets::CREATOR, &profile.0);
	}

	pub fn set_device_id(&mut self, device_id: DeviceId) {
		self.put(offsets::DEVICE_ID, &device_id.0);
	}

	pub fn set_transfer_flags(&mut self, flags: u8) {
		self.put(offsets::TRANSFER_FLAGS, &[flags]);
	}

	pub fn set_display_name(&mut self, locale: Locale, name: &str) -> Result<(), XContentError> {
		self.check_locale(HeaderField::DisplayName(locale), locale)?;
		let offset = locale.offset(offsets::DISPLAY_NAMES, offsets::DISPLAY_NAMES_EX);
		self.put_string(HeaderField::DisplayName(locale), offset, LOCALIZED_STRING_SIZE, name)
	}

	pub fn set_description(&mut self, locale: Locale, description: &str) -> Result<(), XContentError> {
		self.check_locale(HeaderField::Description(locale), locale)?;
		let offset = locale.offset(offsets::DESCRIPTIONS, offsets::DESCRIPTIONS_EX);
		self.put_string(HeaderField::Description(locale), offset, LOCALIZED_STRING_SIZE, description)
	}

	pub fn set_publisher_name(&mut self, name: &str) -> Result<(), XContentError> {
		self.put_string(HeaderField::PublisherName, offsets::PUBLISHER, NAME_SIZE, name)
	}

	pub fn set_title_name(&mut self, name: &str) -> Result<(), XContentError> {
		self.put_string(HeaderField::TitleName, offsets::TITLE_NAME, NAME_SIZE, name)
	}

	/// The content's thumbnail, a PNG image.
	pub fn set_thumbnail(&mut self, image: &[u8]) -> Result<(), XContentError> {
		self.put_image(HeaderField::Thumbnail, offsets::THUMBNAIL_SIZE, offsets::THUMBNAIL, image)
	}

	/// The title's thumbnail, a PNG image.
	pub fn set_title_thumbnail(&mut self, image: &[u8]) -> Result<(), XContentError> {
		self.put_image(HeaderField::TitleThumbnail, offsets::TITLE_THUMBNAIL_SIZE, offsets::TITLE_THUMBNAIL, image)
	}

	/// Replaces the license table with `licenses`, followed by unused entries.
	pub fn set_licenses(&mut self, licenses: &[LicenseEntry]) -> Result<(), XContentError> {
		if licenses.len() > LICENSE_COUNT {
			return Err(XContentError::FieldTooLong {
				field: HeaderField::Licenses,
				len: licenses.len(),
				limit: LICENSE_COUNT,
			});
		}

		let mut table = [0u8; LICENSE_SIZE * LICENSE_COUNT];
		for (entry, license) in table.as_chunks_mut::<LICENSE_SIZE>().0.iter_mut().zip(licenses) {
			entry[..2].copy_from_slice(&license.ty_raw.to_be_bytes());
			entry[2..8].copy_from_slice(&license.data);
			entry[8..12].copy_from_slice(&license.bits.to_be_bytes());
			entry[12..16].copy_from_slice(&license.flags.to_be_bytes());
		}
		self.put(offsets::LICENSES, &table);

		Ok(())
	}

	pub(crate) fn set_volume_descriptor(&mut self, descriptor: &[u8; stfs::StfsVolumeDescriptor::SIZE]) {
		self.put(offsets::VOLUME_DESCRIPTOR, descriptor);
	}

	pub(crate) fn set_content_size(&mut self, size: u64) {
		self.put(offsets::CONTENT_SIZE, &size.to_be_bytes());
	}

	/// The root hash and data block count of an SVOD volume descriptor.
	pub(crate) fn set_svod_root(&mut self, root_hash: &[u8; 20], data_block_count: u32) {
		const ROOT_HASH: usize = offsets::VOLUME_DESCRIPTOR + 4;
		const DATA_BLOCK_COUNT: usize = offsets::VOLUME_DESCRIPTOR + 0x19;

		self.put(ROOT_HASH, root_hash);
		self.put(DATA_BLOCK_COUNT, &data_block_count.to_be_bytes()[1..]);
	}

	pub(crate) fn set_data_files(&mut self, count: u32, combined_size: u64) {
		self.put(offsets::DATA_FILE_COUNT, &count.to_be_bytes());
		self.put(offsets::DATA_FILE_COMBINED_SIZE, &combined_size.to_be_bytes());
	}

	/// The SVOD volume descriptor and data file fields describing `volume`, with the block
	/// cache and worker thread fields of retail Games on Demand headers.
	pub fn set_svod_volume(&mut self, volume: &SvodVolume) {
		const DESCRIPTOR_SIZE: u8 = 0x24;
		const BLOCK_CACHE_ELEMENTS: u8 = 5;
		const WORKER_THREAD_PROCESSOR: u8 = 5;
		const WORKER_THREAD_PRIORITY: u8 = 0x11;

		let mut descriptor = [0u8; DESCRIPTOR_SIZE as usize];
		descriptor[..4].copy_from_slice(&[
			DESCRIPTOR_SIZE,
			BLOCK_CACHE_ELEMENTS,
			WORKER_THREAD_PROCESSOR,
			WORKER_THREAD_PRIORITY,
		]);
		descriptor[4..0x18].copy_from_slice(&volume.root_hash.0);
		descriptor[0x18] = volume.flags.0;
		descriptor[0x19..0x1C].copy_from_slice(&volume.data_block_count.to_be_bytes()[1..]);
		// Little-endian, unlike the block count.
		descriptor[0x1C..0x1F].copy_from_slice(&volume.data_block_offset.to_le_bytes()[..3]);
		self.put(offsets::VOLUME_DESCRIPTOR, &descriptor);
		self.set_data_files(volume.data_file_count, volume.data_file_combined_size);
	}

	pub fn set_disc(&mut self, disc: DiscInfo) {
		self.put(offsets::PLATFORM, &[disc.platform, disc.executable_type, disc.disc_number, disc.disc_count]);
	}

	/// Sets the magic and the content ID, and signs the header with `signer`. Commits sign the
	/// headers they write; a header written whole by its caller, such as that of a Games on
	/// Demand package, is signed with this.
	pub fn sign(&mut self, signer: &PackageSigner) -> Result<ContentId, XContentError> {
		self.put(offsets::MAGIC, signer.magic());

		let content_id = ContentId(Sha1::digest(&self.bytes[offsets::METADATA..]).into());
		self.put(offsets::CONTENT_ID, &content_id.0);

		let digest: [u8; 20] = Sha1::digest(&self.bytes[offsets::LICENSES..offsets::METADATA]).into();
		let key_material = signer.sign(&digest)?;
		self.put(offsets::KEY_MATERIAL, &key_material);

		Ok(content_id)
	}

	fn metadata_version(&self) -> u32 {
		u32::from_be_bytes(
			self.bytes[offsets::METADATA_VERSION..offsets::METADATA_VERSION + 4].try_into().expect("four bytes"),
		)
	}

	fn check_locale(&self, field: HeaderField, locale: Locale) -> Result<(), XContentError> {
		if locale.is_extended() && self.metadata_version() < 2 {
			return Err(XContentError::FieldUnavailable { field, metadata_version: self.metadata_version() });
		}

		Ok(())
	}

	fn put(&mut self, offset: usize, bytes: &[u8]) {
		self.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
	}

	/// Writes `value` as a NUL-terminated big-endian UTF-16 string in a field of `size` bytes.
	fn put_string(&mut self, field: HeaderField, offset: usize, size: usize, value: &str) -> Result<(), XContentError> {
		let units: Vec<u16> = value.encode_utf16().collect();
		let limit = size / 2 - 1;
		if units.len() > limit {
			return Err(XContentError::FieldTooLong { field, len: units.len(), limit });
		}

		let mut encoded = vec![0u8; size];
		for (target, unit) in encoded.as_chunks_mut::<2>().0.iter_mut().zip(units) {
			target.copy_from_slice(&unit.to_be_bytes());
		}
		self.put(offset, &encoded);

		Ok(())
	}

	fn put_image(
		&mut self,
		field: HeaderField,
		size_offset: usize,
		offset: usize,
		image: &[u8],
	) -> Result<(), XContentError> {
		let limit = if self.metadata_version() >= 2 { THUMBNAIL_CAPACITY_V2 } else { THUMBNAIL_CAPACITY_V1 };
		if image.len() > limit {
			return Err(XContentError::FieldTooLong { field, len: image.len(), limit });
		}

		let mut stored = vec![0u8; limit];
		stored[..image.len()].copy_from_slice(image);
		self.put(offset, &stored);
		self.put(size_offset, &(image.len() as u32).to_be_bytes());

		Ok(())
	}
}

/// Ranges of `new` that differ from `old`, joining changes closer than a small gap so that a
/// header edit becomes a few writes. Both slices have the same length.
pub(crate) fn changed_ranges(old: &[u8], new: &[u8]) -> Vec<std::ops::Range<usize>> {
	const JOIN_GAP: usize = 0x40;

	let mut ranges: Vec<std::ops::Range<usize>> = Vec::new();
	for (offset, _) in old.iter().zip(new).enumerate().filter(|(_, (old, new))| old != new) {
		match ranges.last_mut() {
			Some(last) if offset - last.end <= JOIN_GAP => last.end = offset + 1,
			_ => ranges.push(offset..offset + 1),
		}
	}

	ranges
}

/// The strong signature and the zero bytes after it, or a console signature, as stored.
pub(crate) fn strong_key_material(signature: &[u8; RSA_2048_SIGNATURE_SIZE]) -> [u8; XCONTENT_KEY_MATERIAL_SIZE] {
	let mut material = [0u8; XCONTENT_KEY_MATERIAL_SIZE];
	material[..RSA_2048_SIGNATURE_SIZE].copy_from_slice(signature);

	material
}
