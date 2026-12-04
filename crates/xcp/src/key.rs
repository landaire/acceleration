//! The RC4 encryption of a cabinet XCP. Each encrypted region is preceded by, or named in, an
//! RC4_SHA header: a 0x14-byte checksum and an 8-byte confounder. The region's RC4 key is
//! `HMAC-SHA1(package key, checksum)`, and its keystream starts by decrypting the confounder.

use std::fmt;

use xecrypt::symmetric::Rc4;
use xecrypt::symmetric::xe_crypt_hmac_sha;

use crate::error::KeyError;

/// The key that encrypts a cabinet XCP. It comes with the content's license, not with the
/// download.
#[derive(Clone, PartialEq, Eq)]
pub struct PackageKey(Vec<u8>);

impl PackageKey {
	pub fn new(bytes: Vec<u8>) -> Result<Self, KeyError> {
		if bytes.is_empty() {
			return Err(KeyError::Empty);
		}

		Ok(Self(bytes))
	}

	/// Parses hex digits, ignoring surrounding whitespace.
	pub fn from_hex(text: &str) -> Result<Self, KeyError> {
		let text = text.trim();
		if !text.len().is_multiple_of(2) {
			return Err(KeyError::OddLength);
		}

		let mut bytes = Vec::with_capacity(text.len() / 2);
		let mut chars = text.char_indices();
		while let (Some((high_at, high)), Some((low_at, low))) = (chars.next(), chars.next()) {
			let Some(high) = high.to_digit(16) else {
				return Err(KeyError::NotHex { position: high_at, character: high });
			};
			let Some(low) = low.to_digit(16) else {
				return Err(KeyError::NotHex { position: low_at, character: low });
			};
			bytes.push((high << 4 | low) as u8);
		}

		Self::new(bytes)
	}

	pub fn as_bytes(&self) -> &[u8] {
		&self.0
	}
}

impl fmt::Debug for PackageKey {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("PackageKey(..)")
	}
}

/// An RC4_SHA header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RegionHeader {
	checksum: [u8; 0x14],
	confounder: [u8; 8],
}

impl RegionHeader {
	pub(crate) const SIZE: usize = 0x1C;

	pub(crate) fn parse(bytes: &[u8; Self::SIZE]) -> Self {
		let (checksum, confounder) = bytes.split_at(0x14);

		Self {
			checksum: checksum.try_into().expect("the split is 0x14 bytes"),
			confounder: confounder.try_into().expect("the rest is 8 bytes"),
		}
	}

	/// The keystream positioned at the first byte of the region.
	pub(crate) fn cipher(&self, key: &PackageKey) -> RegionCipher {
		let mut rc4 = Rc4::new(&xe_crypt_hmac_sha(key.as_bytes(), &self.checksum));
		let mut confounder = self.confounder;
		rc4.apply(&mut confounder);

		RegionCipher(rc4)
	}
}

/// The keystream of one encrypted region.
#[derive(Clone)]
pub(crate) struct RegionCipher(Rc4);

impl RegionCipher {
	pub(crate) fn apply(&mut self, data: &mut [u8]) {
		self.0.apply(data);
	}
}

impl fmt::Debug for RegionCipher {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("RegionCipher(..)")
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn keys_parse_from_hex() {
		assert_eq!(PackageKey::from_hex(" 0aFf \n").unwrap().as_bytes(), [0x0A, 0xFF]);
		assert_eq!(PackageKey::from_hex(""), Err(KeyError::Empty));
		assert_eq!(PackageKey::from_hex("abc"), Err(KeyError::OddLength));
		assert_eq!(PackageKey::from_hex("0g"), Err(KeyError::NotHex { position: 1, character: 'g' }));
	}
}
