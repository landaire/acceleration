//! The 0x40-byte directory records of the file table.

use crate::types::BLOCK_SIZE;
use crate::types::BlockNumber;

pub(crate) const RECORD_SIZE: usize = 0x40;
pub(crate) const RECORDS_PER_BLOCK: usize = BLOCK_SIZE / RECORD_SIZE;
pub(crate) const NAME_SIZE: usize = 0x28;
const DIRECTORY: u8 = 0x80;
const CONTIGUOUS: u8 = 0x40;
const NAME_LENGTH_MASK: u8 = 0x3F;
const ROOT_PARENT: u16 = 0xFFFF;

/// The index of a directory record, counted across the file table blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryIndex(pub u16);

impl EntryIndex {
	/// The highest index; 0xFFFF names the root directory.
	pub const MAX: Self = Self(0xFFFE);
}

/// The directory an entry is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Parent {
	Root,
	Directory(EntryIndex),
}

impl Parent {
	fn from_raw(raw: u16) -> Self {
		match raw {
			ROOT_PARENT => Self::Root,
			index => Self::Directory(EntryIndex(index)),
		}
	}

	fn raw(self) -> u16 {
		match self {
			Self::Root => ROOT_PARENT,
			Self::Directory(index) => index.0,
		}
	}
}

/// A time stamp in the FAT layout the console uses: years since 1980, month, day, hour, minute
/// and two-second units, packed into 32 bits. Zero is no time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct StfsTimestamp(pub u32);

impl StfsTimestamp {
	/// The time stamp of a local time, rounded down to an even second, or `None` outside 1980
	/// to 2107 or for an invalid field.
	pub fn new(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Option<Self> {
		let valid = (1980..=2107).contains(&year)
			&& (1..=12).contains(&month)
			&& (1..=31).contains(&day)
			&& hour < 24
			&& minute < 60
			&& second < 60;
		if !valid {
			return None;
		}

		let packed = (u32::from(year - 1980) << 25)
			| (u32::from(month) << 21)
			| (u32::from(day) << 16)
			| (u32::from(hour) << 11)
			| (u32::from(minute) << 5)
			| u32::from(second / 2);

		Some(Self(packed))
	}
}

/// One record of the file table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
	/// The name as stored, at most 0x28 bytes.
	pub name: Vec<u8>,
	pub directory: bool,
	/// The file's blocks are consecutive, so its chain needs no level-0 entries to follow.
	pub contiguous: bool,
	/// Blocks holding the file's data.
	pub valid_blocks: u32,
	/// Blocks in the file's chain.
	pub allocation_blocks: u32,
	pub first_block: BlockNumber,
	pub parent: Parent,
	pub size: u32,
	pub created: StfsTimestamp,
	pub modified: StfsTimestamp,
}

impl Record {
	/// The record in `bytes`, or `None` for a free record.
	pub(crate) fn decode(bytes: &[u8; RECORD_SIZE]) -> Option<Self> {
		let flags = bytes[NAME_SIZE];
		let name_len = usize::from(flags & NAME_LENGTH_MASK);
		if name_len == 0 {
			return None;
		}

		Some(Self {
			name: bytes[..name_len.min(NAME_SIZE)].to_vec(),
			directory: flags & DIRECTORY != 0,
			contiguous: flags & CONTIGUOUS != 0,
			valid_blocks: le24(&bytes[0x29..0x2C]),
			allocation_blocks: le24(&bytes[0x2C..0x2F]),
			first_block: BlockNumber(le24(&bytes[0x2F..0x32]) as usize),
			parent: Parent::from_raw(u16::from_be_bytes([bytes[0x32], bytes[0x33]])),
			size: u32::from_be_bytes(bytes[0x34..0x38].try_into().expect("four bytes")),
			created: StfsTimestamp(u32::from_be_bytes(bytes[0x38..0x3C].try_into().expect("four bytes"))),
			modified: StfsTimestamp(u32::from_be_bytes(bytes[0x3C..0x40].try_into().expect("four bytes"))),
		})
	}

	/// The bytes of `record`, or a free record for `None`.
	pub(crate) fn encode(record: Option<&Self>) -> [u8; RECORD_SIZE] {
		let mut bytes = [0u8; RECORD_SIZE];
		let Some(record) = record else {
			return bytes;
		};

		bytes[..record.name.len()].copy_from_slice(&record.name);
		let mut flags = record.name.len() as u8;
		if record.directory {
			flags |= DIRECTORY;
		}
		if record.contiguous {
			flags |= CONTIGUOUS;
		}
		bytes[NAME_SIZE] = flags;
		bytes[0x29..0x2C].copy_from_slice(&record.valid_blocks.to_le_bytes()[..3]);
		bytes[0x2C..0x2F].copy_from_slice(&record.allocation_blocks.to_le_bytes()[..3]);
		bytes[0x2F..0x32].copy_from_slice(&(record.first_block.0 as u32).to_le_bytes()[..3]);
		bytes[0x32..0x34].copy_from_slice(&record.parent.raw().to_be_bytes());
		bytes[0x34..0x38].copy_from_slice(&record.size.to_be_bytes());
		bytes[0x38..0x3C].copy_from_slice(&record.created.0.to_be_bytes());
		bytes[0x3C..0x40].copy_from_slice(&record.modified.0.to_be_bytes());

		bytes
	}
}

fn le24(bytes: &[u8]) -> u32 {
	u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0])
}
