use std::ops::Range;

use xecrypt::keyvault::KEYVAULT_SIZE_FULL;
use xecrypt::keyvault::KeyVault;
use xecrypt::keyvault::KeyVaultError;

/// The vendor, product and revision of the drive's SCSI inquiry data, as xeBuild shows it.
const OSIG: Range<usize> = 0xc92..0xcae;
/// The ODD feature word; either bit means the drive needs the FCRT to authenticate discs.
const ODD_FEATURES: Range<usize> = 0x1c..0x1e;
const FCRT_FEATURES: u16 = 0x0120;
/// Type 2 keyvaults fill these bytes; type 1 leave them erased or zero.
const TYPE_2_MARKER: Range<usize> = 0x1df8..0x1e00;

/// The layout generation of a keyvault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyVaultType {
	Type1,
	Type2,
}

/// A decrypted keyvault and the fields xeBuild's Keyvault Information shows beyond the parsed
/// structure.
#[derive(Debug)]
pub struct KeyVaultDetails {
	pub keyvault: KeyVault,
	/// The drive inquiry string, trimmed.
	pub osig: String,
	pub fcrt_required: bool,
	pub kind: KeyVaultType,
}

impl KeyVaultDetails {
	pub fn parse(decrypted: &[u8; KEYVAULT_SIZE_FULL]) -> Result<Self, KeyVaultError> {
		let keyvault = KeyVault::parse(decrypted)?;
		let osig = decrypted[OSIG]
			.iter()
			.map(|byte| if (0x20..0x7f).contains(byte) { char::from(*byte) } else { ' ' })
			.collect::<String>()
			.trim_end()
			.to_owned();
		let features = u16::from_be_bytes([decrypted[ODD_FEATURES.start], decrypted[ODD_FEATURES.start + 1]]);
		let marker = &decrypted[TYPE_2_MARKER];
		let kind = if marker.iter().all(|byte| *byte == 0xff) || marker.iter().all(|byte| *byte == 0) {
			KeyVaultType::Type1
		} else {
			KeyVaultType::Type2
		};

		Ok(Self { keyvault, osig, fcrt_required: features & FCRT_FEATURES != 0, kind })
	}
}

/// The name of a console game region, as J-Runner names them.
pub const fn region_name(region: u16) -> Option<&'static str> {
	match region {
		0x00ff => Some("NTSC/US"),
		0x01fe | 0x01ff => Some("NTSC/JAP"),
		0x01fc => Some("NTSC/KOR"),
		0x0101 => Some("NTSC/HK"),
		0x02fe => Some("PAL/EU"),
		0x0201 => Some("PAL/AUS"),
		0x7fff => Some("DEVKIT"),
		_ => None,
	}
}
