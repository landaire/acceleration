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

use crate::hashes::LIBRARY_ENTRY_HEADER_SIZE;
use crate::hashes::library_entry_offsets;
use crate::header::OptionalHeaderKey;
use crate::header::Xex2Header;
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
