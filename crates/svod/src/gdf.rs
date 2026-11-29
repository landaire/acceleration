use std::collections::HashSet;
use std::fmt;

use serde::Serialize;

use crate::error::SvodError;

/// Size of a GDF sector.
pub const SECTOR_SIZE: u64 = 0x800;

/// Bytes of the GDF volume descriptor read from data block 0.
pub const VOLUME_DESCRIPTOR_SIZE: usize = 0x800;

const MAGIC: &[u8; 20] = b"MICROSOFT*XBOX*MEDIA";

const ENTRY_HEADER_SIZE: usize = 14;

/// Largest directory table whose bytes its entries can reach, rounded up to whole sectors.
/// Subtree links are 16-bit counts of 4-byte units, and an entry holds a name of up to 255
/// bytes after its header.
pub const MAX_DIRECTORY_TABLE_SIZE: u32 = {
	let reach = 0xFFFF * 4 + ENTRY_HEADER_SIZE as u32 + 0xFF;

	reach.div_ceil(SECTOR_SIZE as u32) * SECTOR_SIZE as u32
};

/// A GDF sector number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct Sector(pub u32);

impl Sector {
	pub fn image_offset(self) -> u64 {
		u64::from(self.0) * SECTOR_SIZE
	}
}

impl fmt::Display for Sector {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{:#x}", self.0)
	}
}

/// Bytes of the image starting at a sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Extent {
	pub sector: Sector,
	pub size: u32,
}

/// Windows FILETIME: 100-nanosecond intervals since 1601-01-01 UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FileTime(pub u64);

#[derive(Debug, Clone, Serialize)]
pub struct GdfVolumeDescriptor {
	pub root_directory: Extent,
	pub creation_time: FileTime,
}

impl GdfVolumeDescriptor {
	pub fn parse(bytes: &[u8; VOLUME_DESCRIPTOR_SIZE]) -> Result<Self, SvodError> {
		const TRAILING_MAGIC_OFFSET: usize = 0x7EC;

		if &bytes[..MAGIC.len()] != MAGIC || &bytes[TRAILING_MAGIC_OFFSET..] != MAGIC {
			return Err(SvodError::InvalidVolumeDescriptor);
		}

		let root_directory = Extent { sector: Sector(le_u32(bytes, 0x14)), size: le_u32(bytes, 0x18) };
		let creation_time = FileTime(u64::from(le_u32(bytes, 0x1C)) | (u64::from(le_u32(bytes, 0x20)) << 32));

		Ok(Self { root_directory, creation_time })
	}
}

/// GDF directory entry attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GdfAttributes(pub u8);

impl GdfAttributes {
	pub const DIRECTORY: Self = Self(0x10);

	pub fn is_directory(self) -> bool {
		self.0 & Self::DIRECTORY.0 != 0
	}
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DirectoryEntry {
	pub name: String,
	pub attributes: GdfAttributes,
	pub extent: Extent,
}

/// Parses the directory table of the directory at `directory`, returning its entries in tree
/// order.
///
/// A table is a binary search tree of entries. Each entry links its left and right subtrees by
/// their offsets in 4-byte units from the start of the table; offset 0 is no subtree. A table
/// whose first entry is all `0xFF` padding is empty.
pub fn parse_directory(directory: Sector, table: &[u8]) -> Result<Vec<DirectoryEntry>, SvodError> {
	const PADDING: u16 = 0xFFFF;

	let mut entries = Vec::new();
	if table.is_empty() || le_u16(table, 0) == Some(PADDING) {
		return Ok(entries);
	}

	let mut visited = HashSet::new();
	let mut pending = Vec::new();
	let mut next = Some(0usize);

	// In-order walk: descend left, emit, then continue with the right subtree.
	loop {
		while let Some(offset) = next {
			if !visited.insert(offset) {
				return Err(SvodError::DirectoryEntryCycle { directory, offset });
			}

			let Some(header) = table.get(offset..offset + ENTRY_HEADER_SIZE) else {
				return Err(SvodError::TruncatedDirectoryEntry { directory, offset });
			};

			let left = u16::from_le_bytes([header[0], header[1]]);
			pending.push(offset);
			next = subtree(left);
		}

		let Some(offset) = pending.pop() else {
			break;
		};

		let header = &table[offset..offset + ENTRY_HEADER_SIZE];
		let right = u16::from_le_bytes([header[2], header[3]]);
		let sector = Sector(u32::from_le_bytes([header[4], header[5], header[6], header[7]]));
		let size = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
		let attributes = GdfAttributes(header[12]);
		let name_len = usize::from(header[13]);

		let name_start = offset + ENTRY_HEADER_SIZE;
		let Some(name) = table.get(name_start..name_start + name_len) else {
			return Err(SvodError::TruncatedDirectoryEntry { directory, offset });
		};

		let Some(name) = valid_name(name) else {
			return Err(SvodError::InvalidName { directory, offset, name: name.to_vec() });
		};

		entries.push(DirectoryEntry { name, attributes, extent: Extent { sector, size } });
		next = subtree(right);
	}

	Ok(entries)
}

fn subtree(link: u16) -> Option<usize> {
	match link {
		0 => None,
		link => Some(usize::from(link) * 4),
	}
}

/// A name that names a file of its own when used as a host path component. A colon is
/// rejected because Windows reads it as a drive prefix or an alternate data stream. Windows
/// also drops a trailing dot or space and maps a device stem, with any extension, to the device.
fn valid_name(name: &[u8]) -> Option<String> {
	const DEVICES: [&str; 28] = [
		"CON",
		"PRN",
		"AUX",
		"NUL",
		"COM1",
		"COM2",
		"COM3",
		"COM4",
		"COM5",
		"COM6",
		"COM7",
		"COM8",
		"COM9",
		"COM\u{b9}",
		"COM\u{b2}",
		"COM\u{b3}",
		"LPT1",
		"LPT2",
		"LPT3",
		"LPT4",
		"LPT5",
		"LPT6",
		"LPT7",
		"LPT8",
		"LPT9",
		"LPT\u{b9}",
		"LPT\u{b2}",
		"LPT\u{b3}",
	];

	let name = std::str::from_utf8(name).ok()?;
	let reserved = name.is_empty() || name == "." || name == "..";
	if reserved || name.contains(['/', '\\', '\0', ':']) || name.ends_with(['.', ' ']) {
		return None;
	}

	let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
	if DEVICES.iter().any(|device| stem.eq_ignore_ascii_case(device)) {
		return None;
	}

	Some(name.to_owned())
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
	let bytes = bytes.get(offset..offset + 2)?;

	Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le_u32(bytes: &[u8; VOLUME_DESCRIPTOR_SIZE], offset: usize) -> u32 {
	u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
}

#[cfg(test)]
pub(crate) mod tests {
	use super::*;

	/// Appends a directory entry and returns its offset.
	pub(crate) fn push_entry(
		table: &mut Vec<u8>,
		links: [u16; 2],
		sector: u32,
		size: u32,
		attributes: u8,
		name: &str,
	) -> usize {
		let offset = table.len();
		table.extend_from_slice(&links[0].to_le_bytes());
		table.extend_from_slice(&links[1].to_le_bytes());
		table.extend_from_slice(&sector.to_le_bytes());
		table.extend_from_slice(&size.to_le_bytes());
		table.push(attributes);
		table.push(u8::try_from(name.len()).expect("short name"));
		table.extend_from_slice(name.as_bytes());
		while !table.len().is_multiple_of(4) {
			table.push(0xFF);
		}

		offset
	}

	#[test]
	fn entries_come_back_in_tree_order() {
		// Root "m" with left child "b" and right child "x".
		let mut table = Vec::new();
		push_entry(&mut table, [5, 9], 0x110, 0x10, 0x20, "m.bin");
		push_entry(&mut table, [0, 0], 0x111, 0x20, 0x10, "b");
		push_entry(&mut table, [0, 0], 0x112, 0x30, 0x20, "x.xex");
		table.resize(0x800, 0xFF);

		let names: Vec<_> = parse_directory(Sector(0x108), &table).unwrap().into_iter().map(|e| e.name).collect();

		assert_eq!(names, ["b", "m.bin", "x.xex"]);
	}

	#[test]
	fn padding_table_is_empty() {
		assert!(parse_directory(Sector(1), &[0xFF; 0x800]).unwrap().is_empty());
		assert!(parse_directory(Sector(1), &[]).unwrap().is_empty());
	}

	#[test]
	fn malformed_tables_are_rejected() {
		// Entries of 16 bytes each: "a" links left to "b", "b" to "c", and "c" back to "b".
		let mut cycle = Vec::new();
		push_entry(&mut cycle, [4, 0], 1, 1, 0x20, "a");
		push_entry(&mut cycle, [8, 0], 2, 1, 0x20, "b");
		push_entry(&mut cycle, [4, 0], 3, 1, 0x20, "c");
		assert!(matches!(parse_directory(Sector(1), &cycle), Err(SvodError::DirectoryEntryCycle { offset: 16, .. })));

		let mut truncated = Vec::new();
		push_entry(&mut truncated, [0, 0], 1, 1, 0x20, "name");
		truncated.truncate(16);
		assert!(matches!(parse_directory(Sector(1), &truncated), Err(SvodError::TruncatedDirectoryEntry { .. })));

		let mut traversal = Vec::new();
		push_entry(&mut traversal, [0, 0], 1, 1, 0x20, "..");
		assert!(matches!(parse_directory(Sector(1), &traversal), Err(SvodError::InvalidName { .. })));

		let invalid = [
			"C:",
			"C:file",
			"file:stream",
			"name.",
			"name ",
			"CON",
			"con",
			"Con.txt",
			"NUL.tar.gz",
			"aux .log",
			"COM1",
			"lpt9.bin",
			"PRN",
			"COM\u{b9}",
			"com\u{b2}.txt",
			"Com\u{b3}",
			"LPT\u{b9}.log",
			"lpt\u{b2}",
			"lPt\u{b3}.a.b",
		];
		for name in invalid {
			let mut colon = Vec::new();
			push_entry(&mut colon, [0, 0], 1, 1, 0x20, name);
			let error = parse_directory(Sector(1), &colon).unwrap_err();
			assert!(
				matches!(&error, SvodError::InvalidName { name: rejected, .. } if rejected == name.as_bytes()),
				"{name}"
			);
		}
	}

	#[test]
	fn ordinary_names_are_accepted() {
		let names = [
			"CONSOLE",
			"COM10",
			"LPT",
			"a.CON",
			"COM\u{b9}0",
			"COM\u{b4}",
			"caf\u{e9}.xex",
			"\u{30c7}\u{30fc}\u{30bf}",
			".hidden",
		];
		for name in names {
			let mut table = Vec::new();
			push_entry(&mut table, [0, 0], 1, 1, 0x20, name);
			let entries = parse_directory(Sector(1), &table).unwrap();
			assert_eq!(entries[0].name, name);
		}
	}

	#[test]
	fn volume_descriptor_requires_both_magics() {
		let mut bytes = [0u8; VOLUME_DESCRIPTOR_SIZE];
		bytes[..20].copy_from_slice(MAGIC);
		bytes[0x14..0x18].copy_from_slice(&0x108u32.to_le_bytes());
		bytes[0x18..0x1C].copy_from_slice(&0x1370u32.to_le_bytes());
		assert!(matches!(GdfVolumeDescriptor::parse(&bytes), Err(SvodError::InvalidVolumeDescriptor)));

		bytes[0x7EC..].copy_from_slice(MAGIC);
		let descriptor = GdfVolumeDescriptor::parse(&bytes).unwrap();
		assert_eq!(descriptor.root_directory, Extent { sector: Sector(0x108), size: 0x1370 });
	}
}
