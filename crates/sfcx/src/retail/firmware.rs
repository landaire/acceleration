use std::fmt;

use crate::retail::board::Motherboard;
use crate::smc;

/// The byte of the decrypted firmware whose high nibble names the board, followed by the
/// major and minor version.
const VERSION_OFFSET: usize = 0x100;

/// The SMC firmware of a flash image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmcFirmware {
	/// Logical offset.
	pub offset: u64,
	pub encrypted: Vec<u8>,
	pub plaintext: Vec<u8>,
}

impl SmcFirmware {
	pub fn new(offset: u64, encrypted: &[u8]) -> Self {
		let mut plaintext = encrypted.to_vec();
		smc::decrypt(&mut plaintext);
		Self { offset, encrypted: encrypted.to_vec(), plaintext }
	}

	pub fn version(&self) -> Option<SmcVersion> {
		let bytes = self.plaintext.get(VERSION_OFFSET..VERSION_OFFSET + 3)?;
		Some(SmcVersion { board_type: bytes[0] >> 4, major: bytes[1], minor: bytes[2] })
	}

	pub fn board(&self) -> Option<Motherboard> {
		self.version().and_then(|version| Motherboard::from_smc_type(version.board_type))
	}

	/// Whether the firmware ends in the zero word the hypervisor requires.
	pub fn has_zero_trailer(&self) -> bool {
		smc::has_zero_trailer(&self.plaintext)
	}
}

/// The version bytes of an SMC firmware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmcVersion {
	pub board_type: u8,
	pub major: u8,
	pub minor: u8,
}

impl fmt::Display for SmcVersion {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(formatter, "{}.{:02}", self.major, self.minor)
	}
}

/// The decrypted firmware in `input`, which may be stored decrypted or encrypted: decrypted
/// firmware ends in a zero word. `None` when neither reading ends in one.
pub fn firmware_plaintext(input: &[u8]) -> Option<Vec<u8>> {
	if smc::has_zero_trailer(input) {
		return Some(input.to_vec());
	}

	let mut plaintext = input.to_vec();
	smc::decrypt(&mut plaintext);
	smc::has_zero_trailer(&plaintext).then_some(plaintext)
}
