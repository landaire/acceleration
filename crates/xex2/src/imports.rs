//! XEX import library parsing.
//!
//! The `ImportLibraries` optional header (key `0x000103FF`) contains a list
//! of libraries this XEX depends on. Each library has a name (e.g.
//! `xboxkrnl.exe`, `xam.xex`), a SHA-1 digest, a version, and a table of
//! import records. Import records are raw 32-bit values -- alternating pairs
//! of IAT and thunk addresses.
//!
//! Use [`Xex2Header::import_table`][crate::header::Xex2Header::import_table]
//! to get the parsed table.

use byteorder::BigEndian;
use byteorder::ReadBytesExt;
use byteorder::WriteBytesExt;
#[cfg(feature = "serde")]
use serde::Serialize;
use std::io::Cursor;
use std::io::Read;

use crate::error::Result;
use crate::error::Xex2Error;
use crate::hashes::LIBRARY_ENTRY_HEADER_SIZE;
use crate::hashes::library_entry_offsets;
use crate::header::OptionalHeaderKey;
use crate::header::Xex2Header;
use byteorder::ByteOrder;
use rootcause::IntoReport;
use xenon_types::Sha1Hash;
use xenon_types::Version;

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct ImportLibrary {
	pub name: String,
	pub digest: Sha1Hash,
	pub import_id: u32,
	pub version: Version,
	pub version_min: Version,
	pub records: Vec<u32>,
}

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct ImportTable {
	pub libraries: Vec<ImportLibrary>,
}

impl Xex2Header {
	pub fn import_table(&self) -> Option<ImportTable> {
		let data = self.get_optional_data(OptionalHeaderKey::ImportLibraries)?;
		parse_import_table(data)
	}
}

/// Byte ranges of the library entries in the `ImportLibraries` blob (as
/// stored, starting at its size word), in the order
/// [`Xex2Header::import_table`] lists the libraries. `None` when the blob is
/// malformed.
pub fn library_entry_ranges(blob: &[u8]) -> Option<Vec<std::ops::Range<usize>>> {
	let spans = library_entry_offsets(blob)?;

	Some(spans.iter().map(|span| span.range()).collect())
}

fn parse_import_table(data: &[u8]) -> Option<ImportTable> {
	let spans = library_entry_offsets(data)?;

	// The walker checked that the string table lies within the declared size.
	let string_table_size = u32::from_be_bytes(data[4..8].try_into().ok()?) as usize;
	let names: Vec<String> = data[12..12 + string_table_size]
		.split(|b| *b == 0)
		.filter(|s| !s.is_empty())
		.map(|s| String::from_utf8_lossy(s).into_owned())
		.collect();

	let mut libraries = Vec::with_capacity(spans.len());
	for span in spans {
		let mut c = Cursor::new(&data[span.range()][4..]);
		let mut digest_bytes = [0u8; 20];
		c.read_exact(&mut digest_bytes).ok()?;
		let digest = Sha1Hash(digest_bytes);
		let import_id = c.read_u32::<BigEndian>().ok()?;
		let version = Version::from(c.read_u32::<BigEndian>().ok()?);
		let version_min = Version::from(c.read_u32::<BigEndian>().ok()?);
		let name_index = c.read_u16::<BigEndian>().ok()? as usize;
		let record_count = c.read_u16::<BigEndian>().ok()? as usize;

		let name = names.get(name_index)?.clone();
		let mut records = Vec::with_capacity(record_count);
		for _ in 0..record_count {
			records.push(c.read_u32::<BigEndian>().ok()?);
		}
		libraries.push(ImportLibrary { name, digest, import_id, version, version_min, records });
	}

	Some(ImportTable { libraries })
}

/// Layout is a 12-byte header (`total_size`, `string_table_size`,
/// `string_count`), a NUL-terminated name table padded to 4 bytes, then
/// variable-length library records through `total_size`. The string count is
/// not the library count; multiple records may reference one name.
pub fn serialize_import_libraries(libraries: &[ImportLibrary]) -> Vec<u8> {
	// Each name is NUL-terminated and padded to a 4-byte boundary; the loader
	// advances by `strlen + 1` then rounds up to 4, so names must start aligned.
	let mut strings: Vec<u8> = Vec::new();
	for lib in libraries {
		strings.extend_from_slice(lib.name.as_bytes());
		strings.push(0);
		while !strings.len().is_multiple_of(4) {
			strings.push(0);
		}
	}

	let mut lib_blobs: Vec<u8> = Vec::new();
	for (index, lib) in libraries.iter().enumerate() {
		let entry_size = LIBRARY_ENTRY_HEADER_SIZE + lib.records.len() * 4;
		lib_blobs.write_u32::<BigEndian>(entry_size as u32).unwrap();
		lib_blobs.extend_from_slice(&lib.digest.0);
		lib_blobs.write_u32::<BigEndian>(lib.import_id).unwrap();
		lib_blobs.write_u32::<BigEndian>(u32::from(lib.version)).unwrap();
		lib_blobs.write_u32::<BigEndian>(u32::from(lib.version_min)).unwrap();
		lib_blobs.write_u16::<BigEndian>(index as u16).unwrap();
		lib_blobs.write_u16::<BigEndian>(lib.records.len() as u16).unwrap();
		for &record in &lib.records {
			lib_blobs.write_u32::<BigEndian>(record).unwrap();
		}
	}

	let total_size = 12 + strings.len() + lib_blobs.len();
	let mut out: Vec<u8> = Vec::with_capacity(total_size);
	out.write_u32::<BigEndian>(total_size as u32).unwrap();
	out.write_u32::<BigEndian>(strings.len() as u32).unwrap();
	out.write_u32::<BigEndian>(libraries.len() as u32).unwrap();
	out.extend_from_slice(&strings);
	out.extend_from_slice(&lib_blobs);
	out
}

/// One import of a library: its name in the import table and the ordinal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportOrdinal {
	pub library: String,
	pub ordinal: u16,
}

/// What the image word at an import record holds, from its top byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub enum ImportRecordKind {
	/// An import address, which the loader replaces with the address of the export.
	Address,
	/// The first word of an import thunk.
	Thunk,
}

/// An import record read from the image: its address, its kind and the
/// ordinal it imports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct ImportRecord {
	pub address: u32,
	pub kind: ImportRecordKind,
	pub ordinal: u16,
}

/// An import record: the index of its library entry and the record's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ImportRecordRef {
	pub library_index: usize,
	pub address: u32,
}

/// Library entry header: size, digest, id, version, minimum version, name index, record count.
const LIBRARY_HEADER_SIZE: usize = 0x28;
const LIBRARY_RECORD_COUNT: usize = 0x26;

/// The records of `table` that name one of `imports`. Fails for an import
/// that no record names.
pub(crate) fn find_import_records(
	table: &ImportTable,
	image: &[u8],
	load_address: u32,
	imports: &[ImportOrdinal],
) -> Result<Vec<ImportRecordRef>> {
	let mut found = Vec::new();
	for import in imports {
		let start = found.len();
		for (library_index, library) in table.libraries.iter().enumerate() {
			if library.name != import.library {
				continue;
			}
			for &address in &library.records {
				if read_import_record(image, load_address, address)?.ordinal == import.ordinal {
					found.push(ImportRecordRef { library_index, address });
				}
			}
		}
		if found.len() == start {
			return Err(Xex2Error::ImportOrdinalNotFound { library: import.library.clone(), ordinal: import.ordinal }
				.into_report());
		}
	}
	Ok(found)
}

/// Read the import record at `address` of `image`, an image loaded at
/// `load_address`. The image word at a record address holds the record kind
/// in its top byte (0 import address, 1 thunk) and the ordinal in its low 16
/// bits.
pub fn read_import_record(image: &[u8], load_address: u32, address: u32) -> Result<ImportRecord> {
	let word = address
		.checked_sub(load_address)
		.and_then(|offset| image.get(offset as usize..offset as usize + 4))
		.ok_or_else(|| Xex2Error::ImportRecordOutOfRange { address, image_size: image.len() }.into_report())?;
	let word = BigEndian::read_u32(word);
	let kind = match word >> 24 {
		0 => ImportRecordKind::Address,
		1 => ImportRecordKind::Thunk,
		_ => return Err(Xex2Error::InvalidImportRecord { address, word }.into_report()),
	};

	Ok(ImportRecord { address, kind, ordinal: word as u16 })
}

/// Remove `removed` from the library entries of an ImportLibraries blob in place. The entries
/// move down over the removed records, the entry sizes, record counts and total size shrink, and
/// the vacated tail is zeroed. The digest chain is left to the caller.
pub(crate) fn remove_import_records(blob: &mut [u8], removed: &[ImportRecordRef]) -> Result<()> {
	let malformed = || Xex2Error::MalformedImportLibraries.into_report();
	let spans = library_entry_offsets(blob).ok_or_else(malformed)?;
	let Some(first) = spans.first() else {
		return Ok(());
	};
	let end = BigEndian::read_u32(&blob[0..4]) as usize;
	let mut write = first.offset;
	for (library_index, span) in spans.iter().enumerate() {
		if span.size < LIBRARY_HEADER_SIZE {
			return Err(malformed());
		}
		let count = BigEndian::read_u16(&blob[span.offset + LIBRARY_RECORD_COUNT..]) as usize;
		if span.size != LIBRARY_HEADER_SIZE + count * 4 {
			return Err(malformed());
		}
		blob.copy_within(span.offset..span.offset + LIBRARY_HEADER_SIZE, write);
		let mut kept = 0;
		for index in 0..count {
			let at = span.offset + LIBRARY_HEADER_SIZE + index * 4;
			let address = BigEndian::read_u32(&blob[at..]);
			if removed.contains(&ImportRecordRef { library_index, address }) {
				continue;
			}
			blob.copy_within(at..at + 4, write + LIBRARY_HEADER_SIZE + kept * 4);
			kept += 1;
		}
		let size = LIBRARY_HEADER_SIZE + kept * 4;
		BigEndian::write_u32(&mut blob[write..], size as u32);
		BigEndian::write_u16(&mut blob[write + LIBRARY_RECORD_COUNT..], kept as u16);
		write += size;
	}
	blob[write..end].fill(0);
	BigEndian::write_u32(&mut blob[0..4], write as u32);
	Ok(())
}

/// Header page size; the hypervisor reads each import record from one page of the header.
const HEADER_PAGE: usize = 0x1000;

/// True when every library record of the ImportLibraries `blob`, placed at header offset `offset`,
/// lies within one header page. The hypervisor reads a record from its digest field to its last
/// address and fails the load with 0xC0000141 when it crosses a page.
pub(crate) fn import_records_fit(blob: &[u8], offset: usize) -> bool {
	library_entry_offsets(blob).is_some_and(|spans| {
		spans.iter().all(|span| {
			let start = offset + span.offset + 4;
			let end = offset + span.offset + span.size;
			start / HEADER_PAGE == (end - 1) / HEADER_PAGE
		})
	})
}

/// The first 4-byte aligned header offset from `from` at which every record of `blob` fits a page.
pub(crate) fn place_import_table(blob: &[u8], from: usize) -> Result<usize> {
	(from..from + HEADER_PAGE)
		.step_by(4)
		.find(|&offset| import_records_fit(blob, offset))
		.ok_or_else(|| Xex2Error::ImportRecordTooLarge.into_report())
}

#[cfg(test)]
#[expect(clippy::single_range_in_vec_init, reason = "batch APIs take a list of ranges")]
mod tests {
	use super::*;

	#[test]
	fn parses_more_libraries_than_names() {
		let mut data = Vec::new();
		data.extend_from_slice(&96u32.to_be_bytes());
		data.extend_from_slice(&4u32.to_be_bytes());
		data.extend_from_slice(&1u32.to_be_bytes());
		data.extend_from_slice(b"x\0\0\0");
		for _ in 0..2 {
			data.extend_from_slice(&40u32.to_be_bytes());
			data.extend_from_slice(&[0u8; 32]);
			data.extend_from_slice(&0u16.to_be_bytes());
			data.extend_from_slice(&0u16.to_be_bytes());
		}

		let table = parse_import_table(&data).unwrap();
		assert_eq!(table.libraries.len(), 2);
		assert!(table.libraries.iter().all(|library| library.name == "x"));
	}

	#[test]
	fn rejects_string_table_past_declared_size() {
		let mut data = Vec::new();
		data.extend_from_slice(&12u32.to_be_bytes());
		data.extend_from_slice(&4u32.to_be_bytes());
		data.extend_from_slice(&1u32.to_be_bytes());
		data.extend_from_slice(b"x\0\0\0");

		assert!(parse_import_table(&data).is_none());
	}

	/// An import table naming `x` whose only library entry is `entry`.
	fn table_with_entry(entry: &[u8]) -> Vec<u8> {
		let mut data = Vec::new();
		data.extend_from_slice(&(16 + entry.len() as u32).to_be_bytes());
		data.extend_from_slice(&4u32.to_be_bytes());
		data.extend_from_slice(&1u32.to_be_bytes());
		data.extend_from_slice(b"x\0\0\0");
		data.extend_from_slice(entry);
		data
	}

	/// A library entry of `size` bytes as stored, declaring `record_count` records.
	fn entry(size: u32, record_count: u16) -> Vec<u8> {
		let mut entry = size.to_be_bytes().to_vec();
		entry.resize(36, 0);
		entry.extend_from_slice(&0u16.to_be_bytes());
		entry.extend_from_slice(&record_count.to_be_bytes());
		entry.resize(size as usize, 0);
		entry
	}

	#[test]
	fn entry_ranges_reject_entries_the_table_parser_rejects() {
		let mut truncated = entry(40, 0);
		truncated.truncate(24);
		truncated[..4].copy_from_slice(&24u32.to_be_bytes());
		let malformed = [table_with_entry(&truncated), table_with_entry(&entry(40, 1))];
		for data in malformed {
			assert_eq!(library_entry_ranges(&data), None);
			assert!(parse_import_table(&data).is_none());
		}

		let data = table_with_entry(&entry(44, 1));
		assert_eq!(library_entry_ranges(&data), Some(vec![16..60]));
		assert_eq!(parse_import_table(&data).unwrap().libraries[0].records, [0]);
	}
}
