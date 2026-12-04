//! The Microsoft cabinet structures of a cabinet XCP.

use std::fmt;

use crate::error::XcpError;
use crate::key::RegionCipher;

pub(crate) const SIGNATURE: &[u8; 4] = b"MSCF";
pub(crate) const HEADER_SIZE: usize = 36;
const RESERVE_FIELDS_SIZE: usize = 4;
pub(crate) const FOLDER_SIZE: usize = 8;
const FILE_SIZE: usize = 16;
pub(crate) const DATA_HEADER_SIZE: usize = 8;
/// Largest uncompressed size of one data block, and the LZX frame size.
pub(crate) const MAX_BLOCK_SIZE: usize = 0x8000;

const PREVIOUS_CABINET: u16 = 0x1;
const NEXT_CABINET: u16 = 0x2;
const RESERVE_PRESENT: u16 = 0x4;
const NAME_IS_UTF8: u16 = 0x80;

/// File folder indexes at and above this continue a file from or into another cabinet.
const CONTINUED_FOLDER: u16 = 0xFFFD;

/// Index of a folder in its cabinet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FolderIndex(pub u16);

impl fmt::Display for FolderIndex {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		self.0.fmt(f)
	}
}

/// How a folder's data blocks are encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
	Stored,
	MsZip,
	/// A window of `1 << window_bits` bytes, 32 KiB to 2 MiB.
	Lzx {
		window_bits: u8,
	},
	/// Quantum or an unknown type, which can be listed but not extracted.
	Unsupported {
		kind: u16,
	},
}

/// The LZX window sizes a cabinet folder can declare.
const LZX_WINDOW_BITS: std::ops::RangeInclusive<u8> = 15..=21;

impl Compression {
	fn parse(kind: u16, folder: FolderIndex) -> Result<Self, XcpError> {
		let compression = match kind & 0xF {
			0 => Self::Stored,
			1 => Self::MsZip,
			3 => {
				let window_bits = ((kind >> 8) & 0x1F) as u8;
				if !LZX_WINDOW_BITS.contains(&window_bits) {
					return Err(XcpError::LzxWindow { folder, window_bits });
				}
				Self::Lzx { window_bits }
			}
			_ => Self::Unsupported { kind },
		};

		Ok(compression)
	}
}

/// A folder: a run of data blocks that decode to one stream holding its files.
#[derive(Debug, Clone)]
pub struct Folder {
	pub(crate) data_offset: u32,
	pub(crate) block_count: u16,
	pub(crate) compression: Compression,
	/// The keystream of the folder's data in an encrypted cabinet.
	pub(crate) cipher: Option<RegionCipher>,
}

impl Folder {
	/// Offset of the folder's first data block in the archive.
	pub fn data_offset(&self) -> u32 {
		self.data_offset
	}

	pub fn block_count(&self) -> u16 {
		self.block_count
	}

	pub fn compression(&self) -> Compression {
		self.compression
	}
}

/// The fixed header of a cabinet, after decryption.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CabinetHeader {
	pub(crate) files_offset: u32,
	pub(crate) folder_count: u16,
	pub(crate) file_count: u16,
	pub(crate) reserve_present: bool,
	pub(crate) header_reserve: u16,
	pub(crate) folder_reserve: u8,
	pub(crate) data_reserve: u8,
}

impl CabinetHeader {
	/// Parses the header at the start of `head`, which holds the signature.
	pub(crate) fn parse(head: &[u8], len: u64) -> Result<Self, XcpError> {
		let header = bytes_at(head, 0, HEADER_SIZE, len)?;
		let flags = read_u16(header, 30);
		if flags & (PREVIOUS_CABINET | NEXT_CABINET) != 0 {
			return Err(XcpError::Spanned { flags });
		}

		let mut parsed = Self {
			files_offset: read_u32(header, 16),
			folder_count: read_u16(header, 26),
			file_count: read_u16(header, 28),
			reserve_present: flags & RESERVE_PRESENT != 0,
			header_reserve: 0,
			folder_reserve: 0,
			data_reserve: 0,
		};
		if parsed.reserve_present {
			let reserve = bytes_at(head, HEADER_SIZE, RESERVE_FIELDS_SIZE, len)?;
			parsed.header_reserve = read_u16(reserve, 0);
			parsed.folder_reserve = reserve[2];
			parsed.data_reserve = reserve[3];
		}

		Ok(parsed)
	}

	pub(crate) fn folders_offset(&self) -> u64 {
		match self.reserve_present {
			true => (HEADER_SIZE + RESERVE_FIELDS_SIZE) as u64 + u64::from(self.header_reserve),
			false => HEADER_SIZE as u64,
		}
	}

	pub(crate) fn folder_entry_size(&self) -> usize {
		FOLDER_SIZE + usize::from(self.folder_reserve)
	}

	pub(crate) fn folder_table_len(&self) -> u64 {
		u64::from(self.folder_count) * self.folder_entry_size() as u64
	}

	/// The most bytes the file table can span: each record is followed by a name of at most
	/// 256 bytes and its terminator.
	pub(crate) fn max_file_table_len(&self) -> u64 {
		const MAX_NAME: usize = 256;

		u64::from(self.file_count) * (FILE_SIZE + MAX_NAME + 1) as u64
	}
}

/// Entry `index` of the folder table: the folder and its reserved bytes.
pub(crate) fn parse_folder(entry: &[u8], index: FolderIndex) -> Result<(Folder, &[u8]), XcpError> {
	let folder = Folder {
		data_offset: read_u32(entry, 0),
		block_count: read_u16(entry, 4),
		compression: Compression::parse(read_u16(entry, 6), index)?,
		cipher: None,
	};

	Ok((folder, &entry[FOLDER_SIZE..]))
}

/// One entry of the file table.
#[derive(Debug, Clone)]
pub(crate) struct CabinetFile {
	pub(crate) path: String,
	pub(crate) size: u32,
	pub(crate) folder_offset: u32,
	pub(crate) folder: FolderIndex,
}

/// Parses the file table at the start of `table`.
pub(crate) fn parse_files(table: &[u8], header: &CabinetHeader) -> Result<Vec<CabinetFile>, XcpError> {
	let mut files = Vec::with_capacity(usize::from(header.file_count));
	let mut offset = 0;
	for index in 0..usize::from(header.file_count) {
		let Some(entry) = table.get(offset..offset + FILE_SIZE) else {
			return Err(XcpError::UnterminatedName { file: index });
		};

		let folder = read_u16(entry, 8);
		if folder >= CONTINUED_FOLDER {
			return Err(XcpError::ContinuedFile { file: index });
		}
		if folder >= header.folder_count {
			return Err(XcpError::FolderOutOfRange { file: index, folder, count: header.folder_count });
		}

		let attributes = read_u16(entry, 14);
		let name_start = offset + FILE_SIZE;
		let name_bytes = &table[name_start..];
		let Some(name_len) = name_bytes.iter().position(|&byte| byte == 0) else {
			return Err(XcpError::UnterminatedName { file: index });
		};

		files.push(CabinetFile {
			path: decode_name(&name_bytes[..name_len], attributes & NAME_IS_UTF8 != 0),
			size: read_u32(entry, 0),
			folder_offset: read_u32(entry, 4),
			folder: FolderIndex(folder),
		});
		offset = name_start + name_len + 1;
	}

	Ok(files)
}

/// A stored name with `/` separators. Without the UTF-8 attribute the name is in the packer's
/// code page; each byte is read as the Latin-1 character of that value, which keeps ASCII names
/// as they are and loses no byte.
fn decode_name(bytes: &[u8], utf8: bool) -> String {
	let name = match utf8 {
		true => String::from_utf8_lossy(bytes).into_owned(),
		false => bytes.iter().map(|&byte| char::from(byte)).collect(),
	};

	name.replace('\\', "/")
}

/// The cabinet data block checksum: the XOR of the input's little-endian 32-bit words, with a
/// short tail packed into one word, first byte highest.
pub(crate) fn checksum(bytes: &[u8], seed: u32) -> u32 {
	let (words, tail) = bytes.as_chunks::<4>();
	let mut sum = seed;
	for word in words {
		sum ^= u32::from_le_bytes(*word);
	}

	let tail = tail.iter().fold(0u32, |value, &byte| (value << 8) | u32::from(byte));

	sum ^ tail
}

/// `len` bytes at `offset` of the archive's leading bytes `data`, which hold the whole archive
/// when they are shorter than requested.
fn bytes_at(data: &[u8], offset: usize, len: usize, archive_len: u64) -> Result<&[u8], XcpError> {
	let end = offset + len;
	data.get(offset..end).ok_or_else(|| XcpError::Truncated {
		offset: data.len() as u64,
		needed: (end - data.len()) as u64,
		len: archive_len,
	})
}

pub(crate) fn read_u16(bytes: &[u8], offset: usize) -> u16 {
	u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

pub(crate) fn read_u32(bytes: &[u8], offset: usize) -> u32 {
	u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn checksum_packs_tail_bytes_first_highest() {
		assert_eq!(checksum(&[0x01, 0x02, 0x03, 0x04, 0xAA, 0xBB, 0xCC], 0), 0x0403_0201 ^ 0x00AA_BBCC);
		assert_eq!(checksum(&[0xAA], 0x10), 0x10 ^ 0xAA);
	}
}
