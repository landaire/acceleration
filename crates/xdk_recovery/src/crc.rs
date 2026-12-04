//! The file checksum the recovery tool sends with each upload: the reflected
//! CRC-32 (polynomial 0xEDB88320) with initial value 0xFFFFFFFF and no final
//! inversion.

const TABLE: [u32; 256] = table();

/// The upload checksum of a file, accumulated over its bytes in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UploadCrc(u32);

impl UploadCrc {
	pub fn new() -> Self {
		Self(0xFFFF_FFFF)
	}

	pub fn update(&mut self, bytes: &[u8]) {
		let mut crc = self.0;
		for &byte in bytes {
			crc = TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize] ^ (crc >> 8);
		}

		self.0 = crc;
	}

	pub fn value(self) -> u32 {
		self.0
	}
}

impl Default for UploadCrc {
	fn default() -> Self {
		Self::new()
	}
}

const fn table() -> [u32; 256] {
	let mut table = [0u32; 256];
	let mut index = 0;
	while index < 256 {
		let mut value = index as u32;
		let mut bit = 0;
		while bit < 8 {
			value = if value & 1 != 0 { 0xEDB8_8320 ^ (value >> 1) } else { value >> 1 };
			bit += 1;
		}

		table[index] = value;
		index += 1;
	}

	table
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn is_the_complement_of_the_standard_crc32() {
		// The standard CRC-32 of "123456789" is 0xCBF43926.
		let mut crc = UploadCrc::new();
		crc.update(b"1234");
		crc.update(b"56789");
		assert_eq!(crc.value(), !0xCBF4_3926);
		assert_eq!(UploadCrc::new().value(), 0xFFFF_FFFF);
	}
}
