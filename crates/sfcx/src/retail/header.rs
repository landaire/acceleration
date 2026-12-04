use std::ops::Range;

use crate::boot::FLASH_HEADER_SIZE;
use crate::boot::ImageHeader;
use crate::error::ParseError;

const COPYRIGHT: Range<usize> = 0x10..0x50;

/// Every field of the flash header (`XE_FLASH_HEADER`). Offsets are logical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlashHeader {
	pub magic: [u8; 2],
	pub build: u16,
	pub qfe: u16,
	pub flags: u16,
	/// Offset of the first boot loader.
	pub entry: u32,
	/// Size of the boot region.
	pub boot_size: u32,
	/// The copyright notice, decoded as Latin-1 up to its terminating NUL.
	pub copyright: String,
	pub key_vault_size: u32,
	/// Offset of the first kernel patch slot.
	pub patch_slot_offset: u32,
	pub patch_slot_count: u16,
	/// The keyvault version, 0x0712 on every shipped console; the keyvault digest covers it.
	pub key_vault_version: u16,
	pub key_vault_offset: u32,
	/// Size of one patch slot; zero means 0x10000.
	pub patch_slot_size: u32,
	pub smc_config_offset: u32,
	pub smc_size: u32,
	pub smc_offset: u32,
}

impl FlashHeader {
	/// Parses the 0x80-byte flash header area and checks its magic.
	pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
		let header = ImageHeader::parse(bytes)?;
		let area = bytes.get(..FLASH_HEADER_SIZE).ok_or(ParseError::HeaderTruncated)?;
		let word = |at: usize| u32::from_be_bytes([area[at], area[at + 1], area[at + 2], area[at + 3]]);
		let half = |at: usize| u16::from_be_bytes([area[at], area[at + 1]]);

		let copyright = &area[COPYRIGHT];
		let end = copyright.iter().position(|byte| *byte == 0).unwrap_or(copyright.len());
		let copyright = copyright[..end].iter().map(|byte| char::from(*byte)).collect();

		Ok(Self {
			magic: header.magic,
			build: header.build.get(),
			qfe: header.qfe,
			flags: header.flags,
			entry: header.entry,
			boot_size: word(0x0c),
			copyright,
			key_vault_size: word(0x60),
			patch_slot_offset: word(0x64),
			patch_slot_count: half(0x68),
			key_vault_version: half(0x6a),
			key_vault_offset: word(0x6c),
			patch_slot_size: word(0x70),
			smc_config_offset: word(0x74),
			smc_size: word(0x78),
			smc_offset: word(0x7c),
		})
	}
}
