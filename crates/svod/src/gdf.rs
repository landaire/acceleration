use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt;
use std::ops::Range;

use serde::Serialize;

use crate::error::SvodError;

/// Size of a GDF sector.
pub const SECTOR_SIZE: u64 = 0x800;

/// Bytes of the GDF volume descriptor read from data block 0.
pub const VOLUME_DESCRIPTOR_SIZE: usize = 0x800;

const MAGIC: &[u8; 20] = b"MICROSOFT*XBOX*MEDIA";

/// Offset in the volume descriptor of the root directory extent: its sector, then its size.
pub(crate) const ROOT_DIRECTORY_OFFSET: usize = 0x14;

/// Longest entry name, as its length is one byte.
pub(crate) const MAX_NAME_LEN: usize = 0xFF;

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

		let root_directory = Extent {
			sector: Sector(le_u32(bytes, ROOT_DIRECTORY_OFFSET)),
			size: le_u32(bytes, ROOT_DIRECTORY_OFFSET + 4),
		};
		let creation_time = FileTime(u64::from(le_u32(bytes, 0x1C)) | (u64::from(le_u32(bytes, 0x20)) << 32));

		Ok(Self { root_directory, creation_time })
	}
}

/// GDF directory entry attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GdfAttributes(pub u8);

impl GdfAttributes {
	pub const DIRECTORY: Self = Self(0x10);
	/// Set on the files the XDVDFS tools write.
	pub const ARCHIVE: Self = Self(0x20);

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

/// An entry of a directory table being serialized, with the entries rooting its subtrees.
struct TreeNode {
	entry: usize,
	left: Option<usize>,
	right: Option<usize>,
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

/// Serializes the entries of the directory `path`, sorted by [`compare_names`], as a directory
/// table: a balanced binary search tree whose root is the first entry, written in preorder.
///
/// An entry never crosses a sector boundary; one that does not fit in the rest of a sector
/// starts the next one. The gaps and the rest of the last sector are `0xFF` padding. A
/// directory without entries is one sector of padding, as the XDVDFS tools write it.
pub(crate) fn serialize_directory(path: &str, entries: &[DirectoryEntry]) -> Result<Vec<u8>, SvodError> {
	const SECTOR: usize = SECTOR_SIZE as usize;

	if entries.is_empty() {
		return Ok(vec![0xFF; SECTOR]);
	}

	let mut order = Vec::with_capacity(entries.len());
	let mut pending = Vec::new();
	pending.push(0..entries.len());
	while let Some(range) = pending.pop() {
		let middle = subtree_root(&range).expect("pending ranges are not empty");
		let left = range.start..middle;
		let right = middle + 1..range.end;
		order.push(TreeNode { entry: middle, left: subtree_root(&left), right: subtree_root(&right) });

		// The left subtree is popped first, so the table is in preorder.
		if !right.is_empty() {
			pending.push(right);
		}
		if !left.is_empty() {
			pending.push(left);
		}
	}

	let mut offsets = vec![0usize; entries.len()];
	let mut end = 0usize;
	for node in &order {
		let len = entry_len(&entries[node.entry]);
		if end % SECTOR + len > SECTOR {
			end = end.next_multiple_of(SECTOR);
		}
		offsets[node.entry] = end;
		end += len;
	}

	let size = end.next_multiple_of(SECTOR);
	let last_entry = offsets.iter().copied().max().unwrap_or(0);
	if last_entry / 4 > usize::from(u16::MAX) {
		return Err(SvodError::DirectoryTooLarge {
			path: path.to_owned(),
			size: size as u64,
			limit: u64::from(MAX_DIRECTORY_TABLE_SIZE),
		});
	}

	let link = |entry: Option<usize>| entry.map_or(0, |entry| (offsets[entry] / 4) as u16);
	let mut table = vec![0xFF; size];
	for node in &order {
		let entry = &entries[node.entry];
		let name_len = u8::try_from(entry.name.len()).expect("entry names are checked to fit a length byte");
		let start = offsets[node.entry];

		let header = &mut table[start..start + ENTRY_HEADER_SIZE];
		header[0..2].copy_from_slice(&link(node.left).to_le_bytes());
		header[2..4].copy_from_slice(&link(node.right).to_le_bytes());
		header[4..8].copy_from_slice(&entry.extent.sector.0.to_le_bytes());
		header[8..12].copy_from_slice(&entry.extent.size.to_le_bytes());
		header[12] = entry.attributes.0;
		header[13] = name_len;

		let name_start = start + ENTRY_HEADER_SIZE;
		table[name_start..name_start + entry.name.len()].copy_from_slice(entry.name.as_bytes());
	}

	Ok(table)
}

/// Orders entry names as directory tables do: bytewise, with ASCII letters uppercased.
pub(crate) fn compare_names(a: &str, b: &str) -> Ordering {
	a.bytes().map(|byte| byte.to_ascii_uppercase()).cmp(b.bytes().map(|byte| byte.to_ascii_uppercase()))
}

/// Checks a name for a new entry: valid as [`parse_directory`] requires, and short enough for
/// the length byte of an entry.
pub(crate) fn check_new_name(path: &str, name: &str) -> Result<(), SvodError> {
	if name.len() > MAX_NAME_LEN {
		return Err(SvodError::NameTooLong {
			path: path.to_owned(),
			name: name.to_owned(),
			len: name.len(),
			limit: MAX_NAME_LEN,
		});
	}

	if valid_name(name.as_bytes()).is_none() {
		return Err(SvodError::InvalidEntryName { path: path.to_owned(), name: name.to_owned() });
	}

	Ok(())
}

/// The entry at the root of the balanced subtree over `range`.
fn subtree_root(range: &Range<usize>) -> Option<usize> {
	if range.is_empty() {
		return None;
	}

	Some(range.start + (range.end - range.start) / 2)
}

/// Bytes of a serialized entry: its header and name, padded to 4 bytes.
fn entry_len(entry: &DirectoryEntry) -> usize {
	(ENTRY_HEADER_SIZE + entry.name.len()).next_multiple_of(4)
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

	#[test]
	fn serialized_tables_round_trip_without_crossing_sectors() {
		let mut entries: Vec<DirectoryEntry> = (0..40u32)
			.map(|index| DirectoryEntry {
				name: format!("{index:02}-{}", "x".repeat(37)),
				attributes: GdfAttributes::ARCHIVE,
				extent: Extent { sector: Sector(0x100 + index), size: index },
			})
			.collect();
		entries.sort_by(|a, b| compare_names(&a.name, &b.name));

		let table = serialize_directory("dir", &entries).unwrap();

		// 40-byte names make 56-byte entries: 36 fill the first sector up to 32 bytes of
		// padding, and the rest start the second.
		assert_eq!(table.len(), 0x1000);
		assert!(table[36 * 56..0x800].iter().all(|byte| *byte == 0xFF));
		assert!(table[0x800 + 4 * 56..].iter().all(|byte| *byte == 0xFF));
		assert_eq!(parse_directory(Sector(1), &table).unwrap(), entries);
	}

	#[test]
	fn serialized_tree_is_balanced_in_preorder() {
		let entries: Vec<DirectoryEntry> = ["a", "b", "c", "d"]
			.into_iter()
			.map(|name| DirectoryEntry {
				name: name.to_owned(),
				attributes: GdfAttributes::DIRECTORY,
				extent: Extent { sector: Sector(0), size: 0 },
			})
			.collect();

		let table = serialize_directory("dir", &entries).unwrap();

		// "c" roots the tree with "b" (and its left child "a") on the left and "d" on the right,
		// each entry 16 bytes: c, b, a, d.
		let mut expected = Vec::new();
		push_entry(&mut expected, [4, 12], 0, 0, 0x10, "c");
		push_entry(&mut expected, [8, 0], 0, 0, 0x10, "b");
		push_entry(&mut expected, [0, 0], 0, 0, 0x10, "a");
		push_entry(&mut expected, [0, 0], 0, 0, 0x10, "d");
		expected.resize(0x800, 0xFF);
		assert_eq!(table, expected);
	}

	#[test]
	fn empty_table_is_one_padding_sector() {
		assert_eq!(serialize_directory("dir", &[]).unwrap(), [0xFF; 0x800]);
	}

	#[test]
	fn names_order_by_ascii_uppercase() {
		assert_eq!(compare_names("abc", "ABD"), Ordering::Less);
		assert_eq!(compare_names("Readme", "README"), Ordering::Equal);
		// '_' sorts after the uppercase letters.
		assert_eq!(compare_names("_x", "a"), Ordering::Greater);
		assert_eq!(compare_names("ab", "abc"), Ordering::Less);
	}
}
