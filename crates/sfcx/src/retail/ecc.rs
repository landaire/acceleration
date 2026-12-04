//! Raw NAND conversions: stripping and adding spare areas, recomputing ECC, and writing logical
//! ranges through the bad-block map.

use crate::error::RawError;
use crate::image::Layout;
use crate::raw::BlockIndex;
use crate::raw::Geometry;
use crate::raw::RAW_SECTOR_SIZE;
use crate::raw::RawKind;
use crate::raw::RawLayout;
use crate::raw::SECTOR_DATA_SIZE;
use crate::raw::SPARE_SIZE;
use crate::raw::SectorRecord;
use crate::raw::SpareLayout;
use crate::raw::is_erased;
use crate::raw::stored_ecc;
use crate::retail::RetailError;

const POLYNOMIAL: u32 = 0x0695_4559;
/// The ECC register as a reflected CRC: a bit enters with its complement, and the polynomial
/// applies after the shift.
const REFLECTED: u32 = POLYNOMIAL >> 1;
const ECC_MASK: u32 = 0x03ff_ffff;
const SPARE_ECC_OFFSET: usize = 12;
/// Bits of the byte at [`SPARE_ECC_OFFSET`] that the ECC covers.
const SPARE_TAIL_BITS: u32 = 6;
const GOOD_BLOCK_MARKER: u8 = 0xff;

/// The byte table of the register, then seven tables that each advance an entry of the one
/// before by a further byte, so eight bytes enter in one step (slicing by eight).
static TABLES: [[u32; 256]; 8] = build_tables();

const fn build_tables() -> [[u32; 256]; 8] {
	let mut tables = [[0u32; 256]; 8];
	let mut index = 0;
	while index < 256 {
		let mut value = index as u32;
		let mut bit = 0;
		while bit < 8 {
			value = if value & 1 != 0 { (value >> 1) ^ REFLECTED } else { value >> 1 };
			bit += 1;
		}
		tables[0][index] = value;
		index += 1;
	}

	let mut table = 1;
	while table < 8 {
		let mut index = 0;
		while index < 256 {
			let previous = tables[table - 1][index];
			tables[table][index] = (previous >> 8) ^ tables[0][(previous & 0xff) as usize];
			index += 1;
		}
		table += 1;
	}
	tables
}

/// The register after `bytes` enter it, each complemented.
fn feed(mut value: u32, bytes: &[u8]) -> u32 {
	let [t0, t1, t2, t3, t4, t5, t6, t7] = &TABLES;
	let (words, rest) = bytes.as_chunks::<8>();
	for word in words {
		let low = value ^ !u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
		let high = !u32::from_le_bytes([word[4], word[5], word[6], word[7]]);
		value = t7[(low & 0xff) as usize]
			^ t6[(low >> 8 & 0xff) as usize]
			^ t5[(low >> 16 & 0xff) as usize]
			^ t4[(low >> 24) as usize]
			^ t3[(high & 0xff) as usize]
			^ t2[(high >> 8 & 0xff) as usize]
			^ t1[(high >> 16 & 0xff) as usize]
			^ t0[(high >> 24) as usize];
	}
	for byte in rest {
		value = (value >> 8) ^ t0[((value ^ u32::from(!byte)) & 0xff) as usize];
	}

	value
}

/// The ECC of a sector, as [`crate::raw::sector_ecc`] computes it a bit at a time.
pub fn sector_ecc(data: &[u8; SECTOR_DATA_SIZE], spare: &[u8; SPARE_SIZE]) -> u32 {
	let mut value = feed(feed(0, data), &spare[..SPARE_ECC_OFFSET]);
	let tail = spare[SPARE_ECC_OFFSET];
	for bit in 0..SPARE_TAIL_BITS {
		if (u32::from(tail >> bit) ^ value) & 1 == 0 {
			value ^= POLYNOMIAL;
		}
		value >>= 1;
	}

	!value & ECC_MASK
}

/// Writes the ECC of a sector into its spare area.
pub fn store_ecc(data: &[u8; SECTOR_DATA_SIZE], spare: &mut [u8; SPARE_SIZE]) {
	let ecc = sector_ecc(data, spare);
	let word = u32::from_le_bytes(spare[SPARE_ECC_OFFSET..].try_into().expect("four ECC bytes"));
	spare[SPARE_ECC_OFFSET..].copy_from_slice(&((word & 0x3f) | ecc << 6).to_le_bytes());
}

/// Whether a raw record's stored ECC disagrees with its contents. Erased records have none.
pub fn record_fails_ecc(record: &[u8; RAW_SECTOR_SIZE]) -> bool {
	let record = SectorRecord::new(record);
	!record.is_erased() && stored_ecc(record.spare).get() != sector_ecc(record.data, record.spare)
}

fn split_record(record: &mut [u8; RAW_SECTOR_SIZE]) -> (&mut [u8; SECTOR_DATA_SIZE], &mut [u8; SPARE_SIZE]) {
	let (data, spare) = record.split_at_mut(SECTOR_DATA_SIZE);
	(data.try_into().expect("512 data bytes"), spare.try_into().expect("16 spare bytes"))
}

/// Recomputes the ECC of every sector that is not erased.
pub fn recompute_ecc(raw: &mut [u8]) {
	for record in raw.as_chunks_mut::<RAW_SECTOR_SIZE>().0 {
		if SectorRecord::new(record).is_erased() {
			continue;
		}
		let (data, spare) = split_record(record);
		store_ecc(data, spare);
	}
}

/// Writes `data` at logical `offset`: directly into a logical image, or through the bad-block
/// map of a raw image, recomputing the ECC of every sector written.
pub fn write_logical(image: &mut [u8], layout: &Layout, offset: u64, data: &[u8]) -> Result<(), RetailError> {
	let out_of_bounds = || RetailError::OutOfBounds { offset, len: data.len(), size: layout.logical_size() };
	let end = offset.checked_add(data.len() as u64).ok_or_else(out_of_bounds)?;
	if end > layout.logical_size() {
		return Err(out_of_bounds());
	}

	let raw = match layout {
		Layout::Logical { .. } => {
			image[offset as usize..end as usize].copy_from_slice(data);
			return Ok(());
		}
		Layout::Raw(raw) => raw,
	};

	let geometry = raw.geometry();
	let block_size = geometry.block_size() as u64;
	let mut position = offset;
	while position < end {
		let logical = BlockIndex::new((position / block_size) as usize);
		let physical = raw.translate(logical).ok_or(RawError::UntranslatedBlock { block: logical })?;
		let within_block = (position % block_size) as usize;
		let sector = geometry.first_sector(physical).get() + within_block / SECTOR_DATA_SIZE;
		let within_sector = within_block % SECTOR_DATA_SIZE;
		let count = (SECTOR_DATA_SIZE - within_sector).min((end - position) as usize);
		let source = (position - offset) as usize;

		let start = sector * RAW_SECTOR_SIZE;
		let record: &mut [u8; RAW_SECTOR_SIZE] =
			(&mut image[start..start + RAW_SECTOR_SIZE]).try_into().expect("one raw record");
		let (sector_data, spare) = split_record(record);
		sector_data[within_sector..within_sector + count].copy_from_slice(&data[source..source + count]);
		store_ecc(sector_data, spare);
		position += count as u64;
	}

	Ok(())
}

/// The data of every sector of a raw image in physical order, as J-Runner and xeBuild strip
/// spare areas, with each bad logical block replaced by the spare block that holds it so the
/// boot region reads as the console reads it.
pub fn remove_ecc(raw: &[u8], layout: &RawLayout) -> Vec<u8> {
	EccRemoval::new(layout).apply(raw)
}

/// What [`remove_ecc`] needs besides the raw image: the block size and the blocks that spare
/// blocks replace.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct EccRemoval {
	block_size: usize,
	/// `(logical, physical)` for every logical block held by another physical block.
	moves: Vec<(usize, usize)>,
}

impl EccRemoval {
	pub fn new(layout: &RawLayout) -> Self {
		let geometry = layout.geometry();
		let moves = (0..geometry.logical_block_count())
			.filter_map(|logical| {
				let physical = layout.translate(BlockIndex::new(logical))?.get();
				(physical != logical).then_some((logical, physical))
			})
			.collect();
		Self { block_size: geometry.block_size(), moves }
	}

	pub fn apply(&self, raw: &[u8]) -> Vec<u8> {
		let mut data = Vec::with_capacity(raw.len() / RAW_SECTOR_SIZE * SECTOR_DATA_SIZE);
		for record in raw.as_chunks::<RAW_SECTOR_SIZE>().0 {
			data.extend_from_slice(&record[..SECTOR_DATA_SIZE]);
		}

		for (logical, physical) in &self.moves {
			let source = physical * self.block_size;
			data.copy_within(source..source + self.block_size, logical * self.block_size);
		}

		data
	}
}

/// Adds spare areas to stripped flash data, as J-Runner writes them: every sector of a block
/// that holds data gets a zero spare area with the good-block marker, the block number and its
/// ECC; erased blocks stay erased.
pub fn add_ecc(data: &[u8], kind: RawKind) -> Result<Vec<u8>, RetailError> {
	if !data.len().is_multiple_of(SECTOR_DATA_SIZE) {
		return Err(RetailError::PartialSector { size: data.len() as u64 });
	}
	let sectors = data.len() / SECTOR_DATA_SIZE;
	let geometry = Geometry::new(kind, (sectors * RAW_SECTOR_SIZE) as u64)?;

	let layout = kind.layout();
	let (number_offset, marker_offset) = match layout {
		SpareLayout::SmallBlock => (0, 5),
		SpareLayout::BigOnSmallBlock => (1, 5),
		SpareLayout::BigBlock => (1, 0),
	};
	let block_size = geometry.block_size();
	let mut raw = vec![0xffu8; sectors * RAW_SECTOR_SIZE];
	for (block, block_data) in data.chunks_exact(block_size).enumerate() {
		if is_erased(block_data) {
			continue;
		}

		let number = (block as u16 & 0x0fff).to_le_bytes();
		let raw_block = &mut raw[block * geometry.sectors_per_block() * RAW_SECTOR_SIZE..];
		let sectors = block_data.as_chunks::<SECTOR_DATA_SIZE>().0;
		for (sector_data, record) in sectors.iter().zip(raw_block.as_chunks_mut::<RAW_SECTOR_SIZE>().0) {
			let (record_data, spare) = split_record(record);
			record_data.copy_from_slice(sector_data);
			spare.fill(0);
			spare[marker_offset] = GOOD_BLOCK_MARKER;
			spare[number_offset..number_offset + 2].copy_from_slice(&number);
			store_ecc(record_data, spare);
		}
	}

	Ok(raw)
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A deterministic byte stream: a 64-bit LCG.
	fn bytes(seed: u64, len: usize) -> Vec<u8> {
		let mut state = seed;
		(0..len)
			.map(|_| {
				state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
				(state >> 33) as u8
			})
			.collect()
	}

	#[test]
	fn table_ecc_matches_the_bitwise_ecc() {
		for seed in 0..64 {
			let record = bytes(seed, RAW_SECTOR_SIZE);
			let data: &[u8; SECTOR_DATA_SIZE] = record[..SECTOR_DATA_SIZE].try_into().unwrap();
			let spare: &[u8; SPARE_SIZE] = record[SECTOR_DATA_SIZE..].try_into().unwrap();
			assert_eq!(sector_ecc(data, spare), crate::raw::sector_ecc(data, spare).get(), "seed {seed}");
		}
	}

	#[test]
	fn write_past_the_end_of_the_address_space_is_out_of_bounds() {
		let layout = Layout::Logical { size: 0x1000 };
		let mut image = vec![0u8; 0x1000];

		let result = write_logical(&mut image, &layout, u64::MAX - 1, &[0; 4]);

		assert!(matches!(
			result,
			Err(RetailError::OutOfBounds { offset, len: 4, size: 0x1000 }) if offset == u64::MAX - 1
		));
	}
}
