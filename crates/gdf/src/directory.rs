use std::cmp::Ordering;
use std::collections::HashSet;

use serde::Serialize;
use xenon_io::ReadAt;

use crate::error::GdfError;
use crate::volume::Extent;
use crate::volume::GdfVolume;
use crate::volume::SECTOR_SIZE;
use crate::volume::Sector;
use crate::volume::read_exact;

const ENTRY_HEADER_SIZE: u64 = 0xE;

/// Largest offset in a sector of the end of an entry header, and of its name.
const MAX_ENTRY_OFFSET: u64 = SECTOR_SIZE - ENTRY_HEADER_SIZE;

/// Subtree link value of both links of the padding that fills the rest of a sector.
const PADDING_LINK: u16 = 0xFFFF;

/// Windows file attributes of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Attributes(pub u8);

impl Attributes {
	pub const DIRECTORY: u8 = 0x10;

	pub fn is_directory(self) -> bool {
		self.0 & Self::DIRECTORY != 0
	}
}

/// An entry of a directory table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DirectoryEntry {
	/// The name as stored. The kernel compares names as single bytes.
	pub name: Vec<u8>,
	pub attributes: Attributes,
	/// The file data, or the table of a directory.
	pub extent: Extent,
}

impl DirectoryEntry {
	pub fn is_directory(&self) -> bool {
		self.attributes.is_directory()
	}
}

/// An entry with the offsets of the roots of its subtrees, in 4-byte units; 0 is no subtree.
struct TableEntry {
	left: u16,
	right: u16,
	entry: DirectoryEntry,
}

/// A directory table read one sector at a time, as the kernel maps it.
struct Table<'a, S> {
	source: &'a S,
	directory: Sector,
	/// Byte offset of the table in the image.
	start: u64,
	size: u64,
	/// The sector of the table in `bytes`.
	loaded: Option<u64>,
	bytes: Vec<u8>,
}

impl<S> Table<'_, S>
where
	S: ReadAt,
{
	/// The entries in the order they are stored. Padding fills the rest of a sector, and the
	/// next entry starts the next sector.
	fn entries(&mut self) -> Result<Vec<DirectoryEntry>, GdfError> {
		let mut entries = Vec::new();
		let mut offset = 0;
		while offset < self.size {
			if self.is_padding(offset)? {
				offset = offset - offset % SECTOR_SIZE + SECTOR_SIZE;
				continue;
			}

			let TableEntry { entry, .. } = self.entry(offset)?;
			offset += (ENTRY_HEADER_SIZE + entry.name.len() as u64).next_multiple_of(4);
			entries.push(entry);
		}

		Ok(entries)
	}

	/// Descends the search tree to the entry named `name`.
	fn search(&mut self, name: &[u8]) -> Result<Option<DirectoryEntry>, GdfError> {
		let mut offset = 0;
		loop {
			let TableEntry { left, right, entry } = self.entry(offset)?;
			let link = match compare_names(name, &entry.name) {
				Ordering::Equal => return Ok(Some(entry)),
				Ordering::Less => left,
				Ordering::Greater => right,
			};

			let next = u64::from(link) * 4;
			if next == 0 {
				return Ok(None);
			}

			// A subtree follows its parent entry. The kernel also accepts a link to the entry
			// itself, which never ends; this reader refuses it.
			if next <= offset || next >= self.size {
				return Err(GdfError::InvalidSubtree { directory: self.directory, from: offset, to: next });
			}

			offset = next;
		}
	}

	/// Reads the entry at a byte offset of the table, checking that it does not cross a sector.
	fn entry(&mut self, offset: u64) -> Result<TableEntry, GdfError> {
		let in_sector = offset % SECTOR_SIZE;
		let directory = self.directory;
		let sector = self.sector(offset)?;
		let header = &sector[in_sector as usize..];
		let name_len = u64::from(header[0xD]);
		if in_sector > MAX_ENTRY_OFFSET || in_sector + name_len > MAX_ENTRY_OFFSET {
			return Err(GdfError::EntryCrossesSector { directory, offset });
		}

		let half = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
		let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().expect("4 bytes"));
		let name = header[ENTRY_HEADER_SIZE as usize..(ENTRY_HEADER_SIZE + name_len) as usize].to_vec();
		let entry = DirectoryEntry {
			name,
			attributes: Attributes(header[0xC]),
			extent: Extent { sector: Sector(word(4)), size: word(8) },
		};

		Ok(TableEntry { left: half(0), right: half(2), entry })
	}

	fn is_padding(&mut self, offset: u64) -> Result<bool, GdfError> {
		let at = (offset % SECTOR_SIZE) as usize;
		let sector = self.sector(offset)?;
		let link = |at: usize| u16::from_le_bytes([sector[at], sector[at + 1]]);

		Ok(link(at) == PADDING_LINK && link(at + 2) == PADDING_LINK)
	}

	/// The sector of the table holding byte `offset`.
	fn sector(&mut self, offset: u64) -> Result<&[u8], GdfError> {
		let index = offset / SECTOR_SIZE;
		if self.loaded != Some(index) {
			let bytes = read_exact(self.source, self.start + index * SECTOR_SIZE, SECTOR_SIZE)?;
			self.bytes.clear();
			self.bytes.extend_from_slice(bytes.as_ref());
			self.loaded = Some(index);
		}

		Ok(&self.bytes)
	}
}

impl GdfVolume {
	/// Reads the entries of a directory in the order they are stored, as the kernel enumerates
	/// them.
	pub fn read_dir<S>(&self, source: &S, directory: Extent) -> Result<Vec<DirectoryEntry>, GdfError>
	where
		S: ReadAt,
	{
		match self.table(source, directory)? {
			Some(mut table) => table.entries(),
			None => Ok(Vec::new()),
		}
	}

	/// Finds the entry named `name` in a directory by descending its search tree, as the kernel
	/// does: names compare as bytes after the kernel's case mapping, and the entry found must
	/// end inside the volume.
	pub fn lookup<S>(&self, source: &S, directory: Extent, name: &[u8]) -> Result<Option<DirectoryEntry>, GdfError>
	where
		S: ReadAt,
	{
		let Some(mut table) = self.table(source, directory)? else {
			return Ok(None);
		};

		let found = table.search(name)?;
		if let Some(entry) = &found {
			self.check_extent(entry.extent)?;
		}

		Ok(found)
	}

	/// Finds the entry at a `/`-separated path from the root. The root itself has no entry; see
	/// [`GdfVolume::root_directory`].
	pub fn find<S>(&self, source: &S, path: &str) -> Result<DirectoryEntry, GdfError>
	where
		S: ReadAt,
	{
		let not_found = || GdfError::NotFound { path: path.to_owned() };
		let mut components = path.split('/').filter(|component| !component.is_empty());
		let first = components.next().ok_or_else(not_found)?;
		let mut entry = self.lookup(source, self.root_directory(), first.as_bytes())?.ok_or_else(not_found)?;
		for component in components {
			if !entry.is_directory() {
				return Err(GdfError::NotADirectory { path: path.to_owned() });
			}

			entry = self.lookup(source, entry.extent, component.as_bytes())?.ok_or_else(not_found)?;
		}

		Ok(entry)
	}

	/// Every entry of the volume with its `/`-separated path, each directory before its
	/// entries. Every name must name a file of its own on a host (see [`path_component`]), and
	/// no two names of a directory may be equal under the kernel's case mapping.
	pub fn walk<S>(&self, source: &S) -> Result<Vec<(String, DirectoryEntry)>, GdfError>
	where
		S: ReadAt,
	{
		let mut entries = Vec::new();
		let mut visited = HashSet::new();
		let mut pending = vec![(String::new(), self.root_directory())];
		while let Some((prefix, directory)) = pending.pop() {
			// An empty directory has no table to revisit.
			if directory.size != 0 && !visited.insert(directory.sector) {
				return Err(GdfError::DirectoryRevisited { directory: directory.sector });
			}

			let mut names = HashSet::new();
			for entry in self.read_dir(source, directory)? {
				let Some(name) = path_component(&entry.name) else {
					return Err(GdfError::InvalidName { directory: directory.sector, name: entry.name });
				};

				let folded: Vec<u8> = entry.name.iter().copied().map(upper_byte).collect();
				if !names.insert(folded) {
					return Err(GdfError::DuplicateName { directory: directory.sector, name: name.to_owned() });
				}

				let path = if prefix.is_empty() { name.to_owned() } else { format!("{prefix}/{name}") };
				if entry.is_directory() {
					pending.push((path.clone(), entry.extent));
				}

				entries.push((path, entry));
			}
		}

		Ok(entries)
	}

	/// Opens a directory table, or returns `None` for an empty directory.
	fn table<'a, S>(&self, source: &'a S, directory: Extent) -> Result<Option<Table<'a, S>>, GdfError>
	where
		S: ReadAt,
	{
		if directory.size == 0 {
			return Ok(None);
		}

		// The extent check covers whole sectors: the last entry may extend past the size.
		let range = self.image_range(directory)?;
		let table = Table {
			source,
			directory: directory.sector,
			start: range.start,
			size: u64::from(directory.size),
			loaded: None,
			bytes: Vec::with_capacity(SECTOR_SIZE as usize),
		};

		Ok(Some(table))
	}
}

/// The kernel's uppercase form of a byte (`RtlUpperChar`): Latin-1 letters map to their
/// uppercase letters, and a letter whose uppercase form is outside Latin-1 maps to `?`.
fn upper_byte(byte: u8) -> u8 {
	match byte {
		b'a'..=b'z' | 0xE0..=0xF6 | 0xF8..=0xFE => byte - 0x20,
		0xFF => b'?',
		_ => byte,
	}
}

/// Orders names as the kernel's case-insensitive comparison does: bytewise after
/// [`upper_byte`], a name before every longer name it is a prefix of.
pub(crate) fn compare_names(a: &[u8], b: &[u8]) -> Ordering {
	a.iter().copied().map(upper_byte).cmp(b.iter().copied().map(upper_byte))
}

/// A name that names a file of its own when used as a host path component: valid UTF-8, not
/// `.` or `..`, and without `/`, `\` or NUL. A colon is refused because Windows reads it as a
/// drive prefix or an alternate data stream. Windows also drops a trailing dot or space and
/// maps a device stem, with any extension, to the device.
fn path_component(name: &[u8]) -> Option<&str> {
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

	Some(name)
}

#[cfg(test)]
mod tests {
	use xenon_io::SliceSource;

	use super::*;
	use crate::test_image::Item;
	use crate::test_image::TestImage;

	fn sample() -> Vec<u8> {
		let mut image = TestImage::new();
		let music = image.directory::<&str>(&[]);
		let media = image.directory(&[("intro.bik", Item::File(0x1800)), ("Music", Item::Directory(music))]);
		image.root(&[
			("default.xex", Item::File(0x2345)),
			("media", Item::Directory(media)),
			("Readme.txt", Item::File(3)),
			("empty", Item::Directory(Extent { sector: Sector(0), size: 0 })),
		]);

		image.finish()
	}

	/// An image whose root table is one sector with entries at the given offsets, each with
	/// its offset, the byte its name repeats, the name length and the right subtree link. A
	/// name that runs past the sector is cut at its end. Every entry is an empty file.
	fn raw_root(entries: &[(u64, u8, u8, u16)]) -> Vec<u8> {
		let mut table = vec![0xFF; SECTOR_SIZE as usize];
		for &(offset, name, name_len, right) in entries {
			let at = offset as usize;
			table[at..at + 2].copy_from_slice(&0u16.to_le_bytes());
			table[at + 2..at + 4].copy_from_slice(&right.to_le_bytes());
			table[at + 4..at + 13].fill(0);
			table[at + 13] = name_len;
			let name_end = (at + 14 + usize::from(name_len)).min(table.len());
			table[at + 14..name_end].fill(name);
		}

		let mut image = TestImage::new();
		image.raw_root(&table);

		image.finish()
	}

	fn open(image: &[u8]) -> (SliceSource<&[u8]>, GdfVolume) {
		let source = SliceSource(image);
		let volume = GdfVolume::open(&source, image.len() as u64).unwrap();

		(source, volume)
	}

	#[test]
	fn walk_snapshot() {
		let image = sample();
		let (source, volume) = open(&image);
		let mut listing = format!("{volume:?}\n");
		for (path, entry) in volume.walk(&source).unwrap() {
			let Extent { sector, size } = entry.extent;
			listing += &format!("{path} attributes={:#04x} sector={sector} size={size:#x}\n", entry.attributes.0);
		}

		insta::assert_snapshot!(listing);
	}

	#[test]
	fn find_ignores_case_as_the_kernel_maps_it() {
		let mut image = TestImage::new();
		image.root(&[(b"caf\xE9".as_slice(), Item::File(1)), (b"b", Item::File(2)), (b"\xFF", Item::File(3))]);
		let latin1 = image.finish();
		let (source, volume) = open(&latin1);
		assert_eq!(volume.lookup(&source, volume.root_directory(), b"CAF\xC9").unwrap().unwrap().extent.size, 1);
		assert_eq!(volume.lookup(&source, volume.root_directory(), b"?").unwrap().unwrap().extent.size, 3);

		let image = sample();
		let (source, volume) = open(&image);
		assert_eq!(volume.find(&source, "MEDIA/INTRO.BIK").unwrap().extent.size, 0x1800);
		assert_eq!(volume.find(&source, "readme.TXT").unwrap().extent.size, 3);
		assert!(matches!(volume.find(&source, "media/missing"), Err(GdfError::NotFound { .. })));
		assert!(matches!(volume.find(&source, "empty/x"), Err(GdfError::NotFound { .. })));
		assert!(matches!(volume.find(&source, "Readme.txt/x"), Err(GdfError::NotADirectory { .. })));
	}

	#[test]
	fn table_spanning_sectors_is_enumerated_and_searched() {
		let names: Vec<String> = (0..80).map(|index| format!("file_with_a_long_name_{index:03}")).collect();
		let files: Vec<(&str, Item)> = names.iter().map(|name| (name.as_str(), Item::File(1))).collect();
		let mut image = TestImage::new();
		image.root(&files);
		let image = image.finish();
		let (source, volume) = open(&image);

		assert!(u64::from(volume.root_directory().size) > SECTOR_SIZE);
		assert_eq!(volume.read_dir(&source, volume.root_directory()).unwrap().len(), names.len());
		for name in &names {
			assert_eq!(volume.find(&source, &name.to_uppercase()).unwrap().name, name.as_bytes());
		}
	}

	#[test]
	fn entry_crossing_a_sector_is_corrupt() {
		// Seven entries with 255-byte names and one with a 114-byte name end at 0x7F0, where an
		// entry with a 4-byte name does not fit.
		let mut entries: Vec<(u64, u8, u8, u16)> = (0..7).map(|index| (index * 0x110, b'a', 255, 0)).collect();
		entries.push((0x770, b'b', 114, 0));
		entries.push((0x7F0, b'c', 4, 0));
		let image = raw_root(&entries);
		let (source, volume) = open(&image);

		let result = volume.read_dir(&source, volume.root_directory());

		assert!(matches!(result, Err(GdfError::EntryCrossesSector { offset: 0x7F0, .. })));
	}

	#[test]
	fn subtree_link_must_point_forward() {
		let image = raw_root(&[(0, b'a', 1, 4), (0x10, b'b', 1, 0)]);
		let (source, volume) = open(&image);
		let root = volume.root_directory();
		assert_eq!(volume.lookup(&source, root, b"b").unwrap().unwrap().name, b"b");
		assert_eq!(volume.lookup(&source, root, b"c").unwrap(), None);

		let image = raw_root(&[(0, b'a', 1, 4), (0x10, b'b', 1, 4)]);
		let (source, volume) = open(&image);
		let result = volume.lookup(&source, volume.root_directory(), b"c");
		assert!(matches!(result, Err(GdfError::InvalidSubtree { from: 0x10, to: 0x10, .. })));

		let image = raw_root(&[(0, b'a', 1, 0x200)]);
		let (source, volume) = open(&image);
		let result = volume.lookup(&source, volume.root_directory(), b"b");
		assert!(matches!(result, Err(GdfError::InvalidSubtree { from: 0, to: 0x800, .. })));
	}

	#[test]
	fn lookup_checks_the_extent_it_returns() {
		let mut image = TestImage::new();
		image.root(&[("far", Item::Directory(Extent { sector: Sector(0x10_0000), size: 1 }))]);
		let image = image.finish();
		let (source, volume) = open(&image);

		let result = volume.find(&source, "far");

		assert!(matches!(result, Err(GdfError::ExtentOutOfRange { sector: Sector(0x10_0000), .. })));
	}

	#[test]
	fn walk_refuses_names_a_host_cannot_hold_apart() {
		for name in ["..", "C:payload", "con.txt", "trailing.", "a\\b"] {
			let mut image = TestImage::new();
			image.root(&[(name, Item::File(1))]);
			let image = image.finish();
			let (source, volume) = open(&image);
			assert!(matches!(volume.walk(&source), Err(GdfError::InvalidName { .. })), "{name}");
		}

		let mut image = TestImage::new();
		image.root(&[("Readme", Item::File(1)), ("README", Item::File(1))]);
		let image = image.finish();
		let (source, volume) = open(&image);
		assert!(matches!(volume.walk(&source), Err(GdfError::DuplicateName { .. })));

		let mut image = TestImage::new();
		let shared = image.directory(&[("x", Item::File(1))]);
		image.root(&[("one", Item::Directory(shared)), ("two", Item::Directory(shared))]);
		let image = image.finish();
		let (source, volume) = open(&image);
		assert!(matches!(volume.walk(&source), Err(GdfError::DirectoryRevisited { .. })));
	}
}
