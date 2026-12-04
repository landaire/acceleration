//! Microsoft cabinet files as the XDK setup packer writes them: each cabinet
//! stands alone (no spanning), and folders are stored or LZX compressed.
//!
//! Folders are solid: one compressed stream holds every file of the folder,
//! so a file is reached by decoding the folder from its start.
//! [`FolderReader`] decodes a folder once and hands out each file's bytes in
//! order.

use rootcause::IntoReport;
use rootcause::Report;
use xenon_lzx::Decoder;

use crate::error::CabinetError;

/// Largest uncompressed size of one data block, and the LZX frame size.
const MAX_BLOCK_SIZE: usize = 0x8000;

/// Index of a folder in its cabinet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FolderIndex(pub u16);

/// Index of a file in its cabinet's file table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileIndex(pub u16);

/// How a folder's data blocks are encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
	Stored,
	Lzx { window_bits: u8 },
}

/// A folder: a run of data blocks that decode to one stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Folder {
	first_block_offset: u32,
	block_count: u16,
	compression: Compression,
}

impl Folder {
	pub fn block_count(&self) -> u16 {
		self.block_count
	}

	pub fn compression(&self) -> Compression {
		self.compression
	}
}

/// An entry of the file table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CabinetFile<'a> {
	name: &'a str,
	size: u32,
	folder_offset: u32,
	folder: FolderIndex,
	attributes: u16,
}

impl<'a> CabinetFile<'a> {
	/// The stored path, with `\` separators.
	pub fn name(&self) -> &'a str {
		self.name
	}

	pub fn size(&self) -> u32 {
		self.size
	}

	pub fn folder(&self) -> FolderIndex {
		self.folder
	}

	/// The offset of the file's first byte in its decoded folder.
	pub fn folder_offset(&self) -> u32 {
		self.folder_offset
	}

	/// FAT attribute bits.
	pub fn attributes(&self) -> u16 {
		self.attributes
	}
}

/// A parsed cabinet over the caller's bytes.
#[derive(Debug, Clone)]
pub struct Cabinet<'a> {
	data: &'a [u8],
	data_reserve: usize,
	folders: Vec<Folder>,
	files: Vec<CabinetFile<'a>>,
}

impl<'a> Cabinet<'a> {
	/// Parse the cabinet at the start of `data`. `data` may extend past the
	/// cabinet; [`Cabinet::len`] gives the cabinet's own size.
	pub fn parse(data: &'a [u8]) -> Result<Self, Report<CabinetError>> {
		const SIGNATURE: &[u8; 4] = b"MSCF";
		const HEADER_SIZE: usize = 36;
		const FOLDER_SIZE: usize = 8;
		const FILE_SIZE: usize = 16;
		const PREVIOUS_CABINET: u16 = 0x1;
		const NEXT_CABINET: u16 = 0x2;
		const RESERVE_PRESENT: u16 = 0x4;
		const NAME_IS_UTF8: u16 = 0x80;

		let header = bytes_at(data, 0, HEADER_SIZE)?;
		if &header[..4] != SIGNATURE {
			return Err(CabinetError::Signature.into_report());
		}

		let cabinet_size = read_u32(header, 8) as usize;
		let Some(data) = data.get(..cabinet_size) else {
			return Err(
				CabinetError::Truncated { offset: 0, needed: cabinet_size, available: data.len() }.into_report()
			);
		};

		let files_offset = read_u32(header, 16) as usize;
		let folder_count = read_u16(header, 26);
		let file_count = read_u16(header, 28);
		let flags = read_u16(header, 30);
		if flags & (PREVIOUS_CABINET | NEXT_CABINET) != 0 {
			return Err(CabinetError::Spanned { flags }.into_report());
		}

		let mut offset = HEADER_SIZE;
		let mut folder_reserve = 0;
		let mut data_reserve = 0;
		if flags & RESERVE_PRESENT != 0 {
			let reserve = bytes_at(data, offset, 4)?;
			let header_reserve = read_u16(reserve, 0) as usize;
			folder_reserve = reserve[2] as usize;
			data_reserve = reserve[3] as usize;
			offset += 4 + header_reserve;
		}

		let mut folders = Vec::with_capacity(folder_count as usize);
		for index in 0..folder_count {
			let entry = bytes_at(data, offset, FOLDER_SIZE)?;
			let kind = read_u16(entry, 6);
			let compression = match kind & 0xF {
				0 => Compression::Stored,
				3 => Compression::Lzx { window_bits: ((kind >> 8) & 0x1F) as u8 },
				_ => {
					return Err(CabinetError::UnsupportedCompression { folder: FolderIndex(index), kind }.into_report());
				}
			};
			folders.push(Folder {
				first_block_offset: read_u32(entry, 0),
				block_count: read_u16(entry, 4),
				compression,
			});
			offset += FOLDER_SIZE + folder_reserve;
		}

		let mut files = Vec::with_capacity(file_count as usize);
		let mut offset = files_offset;
		for index in (0..file_count).map(FileIndex) {
			let entry = bytes_at(data, offset, FILE_SIZE)?;
			let folder = read_u16(entry, 8);
			if folder >= folder_count {
				return Err(CabinetError::FolderOutOfRange { file: index, folder }.into_report());
			}

			let attributes = read_u16(entry, 14);
			let name_start = offset + FILE_SIZE;
			let name_bytes = data.get(name_start..).unwrap_or_default();
			let Some(name_len) = name_bytes.iter().position(|&byte| byte == 0) else {
				return Err(CabinetError::UnterminatedName { file: index }.into_report());
			};

			// Without the UTF-8 attribute the name is in an unspecified code
			// page; only its ASCII subset is unambiguous.
			let name_bytes = &name_bytes[..name_len];
			let name = match core::str::from_utf8(name_bytes) {
				Ok(name) if attributes & NAME_IS_UTF8 != 0 || name.is_ascii() => name,
				_ => return Err(CabinetError::FileName { file: index }.into_report()),
			};

			files.push(CabinetFile {
				name,
				size: read_u32(entry, 0),
				folder_offset: read_u32(entry, 4),
				folder: FolderIndex(folder),
				attributes,
			});
			offset = name_start + name_len + 1;
		}

		Ok(Self { data, data_reserve, folders, files })
	}

	/// The cabinet's size in bytes, from its header.
	pub fn len(&self) -> usize {
		self.data.len()
	}

	pub fn is_empty(&self) -> bool {
		self.data.is_empty()
	}

	pub fn folders(&self) -> &[Folder] {
		&self.folders
	}

	pub fn files(&self) -> &[CabinetFile<'a>] {
		&self.files
	}

	pub fn file(&self, index: FileIndex) -> Option<&CabinetFile<'a>> {
		self.files.get(index.0 as usize)
	}

	/// The first file with the given stored name, compared without regard to
	/// ASCII case.
	pub fn find(&self, name: &str) -> Option<FileIndex> {
		let position = self.files.iter().position(|file| file.name.eq_ignore_ascii_case(name))?;

		Some(FileIndex(position as u16))
	}

	/// Start decoding a folder.
	pub fn folder_reader(&self, folder: FolderIndex) -> Result<FolderReader<'_, 'a>, Report<CabinetError>> {
		FolderReader::new(self, folder)
	}

	/// Decode one file into memory. This decodes its folder from the start,
	/// so it suits small files; use a [`FolderReader`] to visit every file.
	pub fn read_file(&self, index: FileIndex) -> Result<Vec<u8>, Report<CabinetError>> {
		let Some(file) = self.file(index) else {
			return Err(CabinetError::FileOutOfRange { file: index }.into_report());
		};

		let mut contents = Vec::with_capacity(file.size as usize);
		let mut reader = self.folder_reader(file.folder)?;
		while let Some(chunk) = reader.next_chunk()? {
			if chunk.file != index {
				continue;
			}

			contents.extend_from_slice(chunk.data);
			if contents.len() == file.size as usize {
				break;
			}
		}

		Ok(contents)
	}
}

/// A run of one file's bytes produced by a [`FolderReader`].
#[derive(Debug, Clone, Copy)]
pub struct FileChunk<'r> {
	pub file: FileIndex,
	/// Offset of `data` within the file.
	pub offset: u32,
	pub data: &'r [u8],
}

/// Decodes a folder's data blocks in order and splits the output by file.
/// Each data block's checksum is verified when the block carries one.
pub struct FolderReader<'c, 'a> {
	cabinet: &'c Cabinet<'a>,
	folder: FolderIndex,
	decoder: Option<Decoder<Vec<u8>>>,

	next_block_offset: usize,
	next_block: u16,

	block: Vec<u8>,
	block_position: usize,
	/// Folder offset of `block[block_position]`.
	position: u64,

	/// The folder's non-empty files, in folder offset order.
	files: Vec<FileIndex>,
	next_file: usize,
}

impl<'c, 'a> FolderReader<'c, 'a> {
	fn new(cabinet: &'c Cabinet<'a>, folder: FolderIndex) -> Result<Self, Report<CabinetError>> {
		let Some(entry) = cabinet.folders.get(folder.0 as usize) else {
			return Err(CabinetError::FolderIndexOutOfRange { folder }.into_report());
		};

		let decoder = match entry.compression {
			Compression::Stored => None,
			Compression::Lzx { window_bits } => {
				let window = vec![0; 1usize << window_bits];
				let decoder = Decoder::new(window, MAX_BLOCK_SIZE)
					.map_err(|source| CabinetError::Lzx { folder, block: 0, source }.into_report())?;
				Some(decoder)
			}
		};

		let mut files: Vec<FileIndex> = (0..cabinet.files.len())
			.map(|index| FileIndex(index as u16))
			.filter(|&index| {
				let file = &cabinet.files[index.0 as usize];
				file.folder == folder && file.size != 0
			})
			.collect();
		files.sort_by_key(|&index| cabinet.files[index.0 as usize].folder_offset);

		Ok(Self {
			cabinet,
			folder,
			decoder,
			next_block_offset: entry.first_block_offset as usize,
			next_block: 0,
			block: Vec::with_capacity(MAX_BLOCK_SIZE),
			block_position: 0,
			position: 0,
			files,
			next_file: 0,
		})
	}

	/// The file the next chunk belongs to, or `None` once every file of the
	/// folder has been produced. Empty files are never produced.
	pub fn next_file(&self) -> Option<FileIndex> {
		self.files.get(self.next_file).copied()
	}

	/// Decode and discard the rest of [`FolderReader::next_file`].
	pub fn skip_file(&mut self) -> Result<(), Report<CabinetError>> {
		let Some(index) = self.next_file() else {
			return Ok(());
		};

		let file = &self.cabinet.files[index.0 as usize];
		let end = u64::from(file.folder_offset) + u64::from(file.size);
		if self.position > end {
			return Err(CabinetError::OverlappingFiles { file: index }.into_report());
		}

		self.skip(end - self.position)?;
		self.next_file += 1;

		Ok(())
	}

	/// The next run of file bytes, or `None` once every file of the folder
	/// has been produced. Runs never cross a file or block boundary.
	pub fn next_chunk(&mut self) -> Result<Option<FileChunk<'_>>, Report<CabinetError>> {
		loop {
			let Some(&index) = self.files.get(self.next_file) else {
				return Ok(None);
			};

			let file = &self.cabinet.files[index.0 as usize];
			let start = u64::from(file.folder_offset);
			let end = start + u64::from(file.size);
			if self.position < start {
				// Bytes between files belong to no file.
				self.skip(start - self.position)?;
				continue;
			}

			if self.position >= end {
				return Err(CabinetError::OverlappingFiles { file: index }.into_report());
			}

			if self.block_position == self.block.len() {
				self.decode_block()?;
			}

			let available = (self.block.len() - self.block_position) as u64;
			let count = available.min(end - self.position) as usize;
			let offset = (self.position - start) as u32;
			let data_start = self.block_position;
			self.block_position += count;
			self.position += count as u64;
			if self.position == end {
				self.next_file += 1;
			}

			return Ok(Some(FileChunk { file: index, offset, data: &self.block[data_start..data_start + count] }));
		}
	}

	fn skip(&mut self, mut count: u64) -> Result<(), Report<CabinetError>> {
		while count > 0 {
			if self.block_position == self.block.len() {
				self.decode_block()?;
			}

			let step = ((self.block.len() - self.block_position) as u64).min(count);
			self.block_position += step as usize;
			self.position += step;
			count -= step;
		}

		Ok(())
	}

	fn decode_block(&mut self) -> Result<(), Report<CabinetError>> {
		const DATA_HEADER_SIZE: usize = 8;

		let folder = self.folder;
		let block = self.next_block;
		let block_count = self.cabinet.folders[folder.0 as usize].block_count;
		if block >= block_count {
			return Err(CabinetError::FolderEnded { folder, blocks: block_count }.into_report());
		}

		let data = self.cabinet.data;
		let header_len = DATA_HEADER_SIZE + self.cabinet.data_reserve;
		let header = bytes_at(data, self.next_block_offset, header_len)?;
		let stored_checksum = read_u32(header, 0);
		let compressed_size = read_u16(header, 4) as usize;
		let uncompressed_size = read_u16(header, 6) as usize;
		let payload = bytes_at(data, self.next_block_offset + header_len, compressed_size)?;
		if uncompressed_size > MAX_BLOCK_SIZE {
			return Err(CabinetError::BlockTooLarge { folder, block, size: uncompressed_size }.into_report());
		}

		// A zero checksum means the packer did not compute one.
		if stored_checksum != 0 {
			let computed = checksum(&header[4..], checksum(payload, 0));
			if computed != stored_checksum {
				return Err(CabinetError::Checksum { folder, block, stored: stored_checksum, computed }.into_report());
			}
		}

		self.block.clear();
		match &mut self.decoder {
			None => {
				if compressed_size != uncompressed_size {
					return Err(CabinetError::StoredSizeMismatch {
						folder,
						block,
						compressed: compressed_size,
						uncompressed: uncompressed_size,
					}
					.into_report());
				}

				self.block.extend_from_slice(payload);
			}
			Some(decoder) => {
				self.block.resize(uncompressed_size, 0);
				decoder
					.decompress(payload, &mut self.block)
					.map_err(|source| CabinetError::Lzx { folder, block, source }.into_report())?;
			}
		}

		self.block_position = 0;
		self.next_block += 1;
		self.next_block_offset += header_len + compressed_size;

		Ok(())
	}
}

impl core::fmt::Debug for FolderReader<'_, '_> {
	fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
		f.debug_struct("FolderReader")
			.field("folder", &self.folder)
			.field("next_block", &self.next_block)
			.field("position", &self.position)
			.finish_non_exhaustive()
	}
}

/// The cabinet data block checksum: the XOR of the input's little-endian
/// 32-bit words, with a short tail packed into one word, first byte highest.
fn checksum(bytes: &[u8], seed: u32) -> u32 {
	let (words, tail) = bytes.as_chunks::<4>();
	let mut sum = seed;
	for word in words {
		sum ^= u32::from_le_bytes(*word);
	}

	let tail = tail.iter().fold(0u32, |value, &byte| (value << 8) | u32::from(byte));

	sum ^ tail
}

fn bytes_at(data: &[u8], offset: usize, len: usize) -> Result<&[u8], Report<CabinetError>> {
	offset
		.checked_add(len)
		.and_then(|end| data.get(offset..end))
		.ok_or_else(|| CabinetError::Truncated { offset, needed: len, available: data.len() }.into_report())
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
	u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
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
