//! The export table of a module image, which the loader resolves the imports
//! of other modules against by ordinal.
//!
//! ImageInfo records its address. The table is big-endian: three magic words,
//! two module number words, three version words, the image base address
//! shifted right 16 bits, the ordinal count and the first ordinal, then one
//! word per ordinal holding the offset of its export from the image base, 0
//! for an ordinal without an export.

use rootcause::IntoReport;
use xenon_types::VirtualAddress;

use crate::Xex2;
use crate::error::Result;
use crate::error::Xex2Error;

const MAGIC: [u32; 3] = [0x4800_0000, 0x0048_5645, 0x4800_0000];
const HEADER_SIZE: usize = 0x2C;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct ExportTable {
	/// Ordinal of the first entry.
	pub base_ordinal: u32,
	/// Address of the export of each ordinal from `base_ordinal`.
	pub addresses: Vec<Option<VirtualAddress>>,
}

impl ExportTable {
	/// Parse the table at `address` of `image`, an image loaded at
	/// `load_address`.
	pub fn parse(image: &[u8], load_address: VirtualAddress, address: VirtualAddress) -> Result<Self> {
		let outside = || Xex2Error::ExportTableOutsideImage { address: address.0 }.into_report();
		if !address.0.is_multiple_of(4) {
			return Err(Xex2Error::ExportTableUnaligned { address: address.0 }.into_report());
		}

		let start = address.0.checked_sub(load_address.0).ok_or_else(outside)? as usize;
		let header = image.get(start..).and_then(|rest| rest.first_chunk::<HEADER_SIZE>()).ok_or_else(outside)?;
		let word = |index: usize| u32::from_be_bytes(header[index * 4..index * 4 + 4].try_into().unwrap());
		if [word(0), word(1), word(2)] != MAGIC {
			return Err(Xex2Error::ExportTableMagic { address: address.0 }.into_report());
		}

		let image_base = word(8) << 16;
		let base_ordinal = word(10);
		let count = word(9);
		if count.checked_sub(1).is_some_and(|last| base_ordinal.checked_add(last).is_none()) {
			return Err(Xex2Error::ExportOrdinalRange { address: address.0, base_ordinal, count }.into_report());
		}

		let entries = (count as usize)
			.checked_mul(4)
			.and_then(|size| image.get(start + HEADER_SIZE..)?.get(..size))
			.ok_or_else(outside)?;
		let addresses = entries
			.as_chunks::<4>()
			.0
			.iter()
			.map(|entry| match u32::from_be_bytes(*entry) {
				0 => Ok(None),
				offset => image_base.checked_add(offset).map(|export| Some(VirtualAddress(export))).ok_or_else(outside),
			})
			.collect::<Result<_>>()?;

		Ok(Self { base_ordinal, addresses })
	}

	/// Address of the export of `ordinal`, `None` when the table has no
	/// export of that ordinal.
	pub fn address(&self, ordinal: u32) -> Option<VirtualAddress> {
		let index = ordinal.checked_sub(self.base_ordinal)?;

		*self.addresses.get(index as usize)?
	}
}

impl Xex2 {
	/// The export table of `image`, the extracted basefile. `None` when
	/// ImageInfo records no export table.
	pub fn export_table(&self, image: &[u8]) -> Result<Option<ExportTable>> {
		let image_info = &self.security_info.image_info;
		if image_info.export_table_address == 0 {
			return Ok(None);
		}

		ExportTable::parse(image, image_info.load_address, VirtualAddress(image_info.export_table_address)).map(Some)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	const LOAD_ADDRESS: u32 = 0x8200_0000;

	/// An image holding a table at offset 0 whose ordinals start at
	/// `base_ordinal`, with one export per entry of `offsets`.
	fn image(base_ordinal: u32, offsets: &[u32]) -> Vec<u8> {
		let mut words = MAGIC.to_vec();
		words.extend([0, 0, 0, 0, 0, LOAD_ADDRESS >> 16, offsets.len() as u32, base_ordinal]);
		words.extend_from_slice(offsets);

		words.iter().flat_map(|word| word.to_be_bytes()).collect()
	}

	fn parse(image: &[u8]) -> Result<ExportTable> {
		ExportTable::parse(image, VirtualAddress(LOAD_ADDRESS), VirtualAddress(LOAD_ADDRESS))
	}

	#[test]
	fn last_ordinal_may_be_the_largest() {
		let table = parse(&image(u32::MAX - 1, &[0x10, 0x20])).unwrap();

		assert_eq!(table.address(u32::MAX), Some(VirtualAddress(LOAD_ADDRESS + 0x20)));
	}

	#[test]
	fn rejects_ordinals_past_the_largest() {
		let error = parse(&image(u32::MAX, &[0x10, 0x20])).unwrap_err();

		assert!(matches!(
			error.current_context(),
			Xex2Error::ExportOrdinalRange { address: LOAD_ADDRESS, base_ordinal: u32::MAX, count: 2 }
		));
	}
}
