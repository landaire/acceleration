use std::collections::HashSet;
use std::io::Write;

use fskit::ReadAt;
use serde::Serialize;

use crate::error::SvodError;
use crate::gdf::DirectoryEntry;
use crate::gdf::Extent;
use crate::gdf::GdfAttributes;
use crate::gdf::GdfVolumeDescriptor;
use crate::gdf::MAX_DIRECTORY_TABLE_SIZE;
use crate::gdf::VOLUME_DESCRIPTOR_SIZE;
use crate::gdf::parse_directory;
use crate::layout::DataFileIndex;
use crate::layout::SvodLayout;
use crate::read::HashCache;
use crate::read::read_data;

/// A file or directory of the GDF image, with its path from the root joined by `/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SvodEntry {
	pub path: String,
	pub attributes: GdfAttributes,
	pub extent: Extent,
}

impl SvodEntry {
	pub fn is_directory(&self) -> bool {
		self.attributes.is_directory()
	}
}

/// The GDF file system stored in the data files of an SVOD package.
#[derive(Debug, Clone, Serialize)]
pub struct SvodPackage {
	pub layout: SvodLayout,
	pub volume_descriptor: GdfVolumeDescriptor,
	/// Every entry, each directory's entries in tree order following the directory itself.
	pub entries: Vec<SvodEntry>,
}

impl SvodPackage {
	pub fn open<S>(source: &S, layout: SvodLayout) -> Result<Self, SvodError>
	where
		S: ReadAt<DataFileIndex>,
	{
		let mut cache = HashCache::default();

		let mut descriptor = [0u8; VOLUME_DESCRIPTOR_SIZE];
		let mut filled = 0;
		let descriptor_offset = layout.descriptor_offset()?;
		read_data(source, &layout, &mut cache, descriptor_offset, VOLUME_DESCRIPTOR_SIZE as u64, |bytes| {
			descriptor[filled..filled + bytes.len()].copy_from_slice(bytes);
			filled += bytes.len();
			Ok(())
		})?;
		let volume_descriptor = GdfVolumeDescriptor::parse(&descriptor)?;

		let entries = read_entries(source, &layout, &mut cache, volume_descriptor.root_directory)?;

		Ok(Self { layout, volume_descriptor, entries })
	}

	/// Writes the contents of the file `entry` to `writer`, one data run at a time.
	pub fn extract_file<S, W>(&self, source: &S, writer: &mut W, entry: &SvodEntry) -> Result<(), SvodError>
	where
		S: ReadAt<DataFileIndex>,
		W: Write,
	{
		if entry.is_directory() {
			return Err(SvodError::NotAFile { path: entry.path.clone() });
		}

		if entry.extent.size == 0 {
			return Ok(());
		}

		let start = self.layout.data_offset(entry.extent.sector.image_offset())?;
		let mut cache = HashCache::default();
		read_data(source, &self.layout, &mut cache, start, u64::from(entry.extent.size), |bytes| {
			writer.write_all(bytes).map_err(SvodError::Write)
		})
	}
}

fn read_entries<S>(
	source: &S,
	layout: &SvodLayout,
	cache: &mut HashCache,
	root: Extent,
) -> Result<Vec<SvodEntry>, SvodError>
where
	S: ReadAt<DataFileIndex>,
{
	let mut entries = Vec::new();
	let mut paths = HashSet::new();
	let mut visited = HashSet::new();
	let mut pending = vec![(String::new(), root)];

	// Tables of a well-formed image occupy distinct data blocks, so together they fit in the
	// data blocks, and every path is shorter than the entries that name its components. Both
	// totals bound what overlapping or deeply nested tables can make the walk store.
	let mut table_bytes = 0u64;
	let mut path_bytes = 0u64;

	while let Some((path, directory)) = pending.pop() {
		if directory.size == 0 {
			continue;
		}

		if !visited.insert(directory.sector) {
			return Err(SvodError::DirectoryCycle { directory: directory.sector });
		}

		if directory.size > MAX_DIRECTORY_TABLE_SIZE {
			return Err(SvodError::DirectoryTableTooLarge {
				directory: directory.sector,
				size: directory.size,
				limit: MAX_DIRECTORY_TABLE_SIZE,
			});
		}

		table_bytes += u64::from(directory.size);
		if table_bytes > layout.data_len() {
			return Err(SvodError::DirectoryTablesExceedData { limit: layout.data_len() });
		}

		// The table grows only as its runs are read and verified.
		let start = layout.data_offset(directory.sector.image_offset())?;
		let mut table = Vec::new();
		read_data(source, layout, cache, start, u64::from(directory.size), |bytes| {
			table.extend_from_slice(bytes);
			Ok(())
		})?;

		for DirectoryEntry { name, attributes, extent } in parse_directory(directory.sector, &table)? {
			let path_len = if path.is_empty() { name.len() } else { path.len() + 1 + name.len() };
			path_bytes += path_len as u64;
			if path_bytes > layout.data_len() {
				return Err(SvodError::PathsExceedData { limit: layout.data_len() });
			}

			let path = if path.is_empty() { name } else { format!("{path}/{name}") };
			if !paths.insert(host_path_key(&path)) {
				return Err(SvodError::DuplicatePath { path });
			}

			if attributes.is_directory() {
				pending.push((path.clone(), extent));
			}
			entries.push(SvodEntry { path, attributes, extent });
		}
	}

	Ok(entries)
}

/// The key under which Windows compares host paths: each character replaced by its simple
/// uppercase mapping when that is one character of the Basic Multilingual Plane, as the
/// per-UTF-16-unit uppercase table of an ordinal case-insensitive comparison does. It does not
/// depend on the locale. Paths with equal keys would overwrite each other on extraction.
pub(crate) fn host_path_key(path: &str) -> String {
	path.chars()
		.map(|character| {
			let mut upper = character.to_uppercase();
			match (upper.next(), upper.next()) {
				(Some(mapped), None) if character.len_utf16() == 1 && mapped.len_utf16() == 1 => mapped,
				_ => character,
			}
		})
		.collect()
}

#[cfg(test)]
pub(crate) mod tests {
	use super::*;
	use crate::gdf::Sector;
	use crate::gdf::tests::push_entry;
	use crate::hash::HashedBlock;
	use crate::hash::Sha1Digest;
	use crate::hash::Verification;
	use crate::io::SliceDataFiles;
	use crate::layout::BLOCK_SIZE;
	use crate::layout::SvodFlags;
	use crate::layout::SvodVolume;

	const DATA_BLOCK_OFFSET: u32 = 0x84;
	const BLOCK: usize = BLOCK_SIZE as usize;

	/// Image block `DATA_BLOCK_OFFSET` is stored in data block 1, two GDF sectors per block.
	pub(crate) fn sector_of_data_block(data_block: u32) -> u32 {
		(DATA_BLOCK_OFFSET + data_block - 1) * 2
	}

	/// Data blocks of an image whose root holds `small.txt`, a `sub` directory holding
	/// `big.xex`, and an empty `empty` directory. `big.xex` spans the first group boundary.
	/// Returns the data blocks and the contents of `big.xex`.
	pub(crate) fn synthetic_data() -> (Vec<u8>, Vec<u8>) {
		let data_blocks = 0xD0usize;
		let big_start_block = 0xCA;
		let big: Vec<u8> = (0..0x2345u32).map(|i| (i % 251) as u8).collect();

		let mut data = vec![0u8; data_blocks * BLOCK];

		let descriptor = &mut data[..0x800];
		descriptor[..20].copy_from_slice(b"MICROSOFT*XBOX*MEDIA");
		descriptor[0x14..0x18].copy_from_slice(&sector_of_data_block(1).to_le_bytes());
		descriptor[0x18..0x1C].copy_from_slice(&0x800u32.to_le_bytes());
		descriptor[0x7EC..].copy_from_slice(b"MICROSOFT*XBOX*MEDIA");

		// Root entries "small.txt" (24 bytes) linking "sub" (20 bytes) and "empty" (20 bytes).
		let mut root = Vec::new();
		push_entry(&mut root, [11, 6], sector_of_data_block(3), 5, 0x20, "small.txt");
		push_entry(&mut root, [0, 0], sector_of_data_block(2), 0x800, 0x10, "sub");
		push_entry(&mut root, [0, 0], 0, 0, 0x10, "empty");
		root.resize(0x800, 0xFF);
		data[0x1000..0x1800].copy_from_slice(&root);

		let mut sub = Vec::new();
		push_entry(&mut sub, [0, 0], sector_of_data_block(big_start_block) + 1, big.len() as u32, 0x20, "big.xex");
		sub.resize(0x800, 0xFF);
		data[0x2000..0x2800].copy_from_slice(&sub);

		data[0x3000..0x3005].copy_from_slice(b"hello");

		let big_offset = big_start_block as usize * BLOCK + 0x800;
		data[big_offset..big_offset + big.len()].copy_from_slice(&big);

		(data, big)
	}

	/// A data file storing `data` with its hash tree, and the layout that reads it.
	pub(crate) fn build_package(data: &[u8]) -> (SvodLayout, SliceDataFiles<Vec<u8>>) {
		let groups: Vec<&[u8]> = data.chunks(204 * BLOCK).collect();

		let mut top = vec![0u8; BLOCK];
		let mut body = Vec::new();
		for (index, group) in groups.iter().enumerate() {
			let mut hashes = vec![0u8; BLOCK];
			for (entry, block) in group.chunks(BLOCK).enumerate() {
				hashes[entry * 20..entry * 20 + 20].copy_from_slice(&Sha1Digest::of(block).0);
			}
			top[index * 20..index * 20 + 20].copy_from_slice(&Sha1Digest::of(&hashes).0);
			body.extend_from_slice(&hashes);
			body.extend_from_slice(group);
		}

		let root_hash = Sha1Digest::of(&top);
		let mut file = top;
		file.extend_from_slice(&body);

		let layout = SvodLayout::new(SvodVolume {
			flags: SvodFlags::DESCRIPTOR_THEN_IMAGE,
			data_block_count: (data.len() / BLOCK - 1) as u32,
			data_block_offset: DATA_BLOCK_OFFSET,
			data_file_count: 1,
			data_file_combined_size: file.len() as u64,
			root_hash,
		})
		.expect("layout is supported");
		let source = SliceDataFiles::new(&layout, vec![file]).expect("data file matches the layout");

		(layout, source)
	}

	pub(crate) fn synthetic_package() -> (SvodLayout, SliceDataFiles<Vec<u8>>, Vec<u8>) {
		let (data, big) = synthetic_data();
		let (layout, source) = build_package(&data);

		(layout, source, big)
	}

	fn extract(package: &SvodPackage, source: &SliceDataFiles<Vec<u8>>, path: &str) -> Result<Vec<u8>, SvodError> {
		let entry = package.entries.iter().find(|entry| entry.path == path).unwrap();
		let mut out = Vec::new();
		package.extract_file(source, &mut out, entry)?;

		Ok(out)
	}

	#[test]
	fn entries_snapshot() {
		let (layout, source, _) = synthetic_package();
		let package = SvodPackage::open(&source, layout).unwrap();

		insta::assert_debug_snapshot!(package);
	}

	#[test]
	fn extraction_crosses_group_hash_blocks() {
		let (layout, source, big) = synthetic_package();
		let package = SvodPackage::open(&source, layout).unwrap();

		assert_eq!(extract(&package, &source, "sub/big.xex").unwrap(), big);
		assert_eq!(extract(&package, &source, "small.txt").unwrap(), b"hello");
	}

	/// The data file of `source`, with `corrupt` applied.
	fn corrupted(
		layout: &SvodLayout,
		source: SliceDataFiles<Vec<u8>>,
		corrupt: impl FnOnce(&mut [u8]),
	) -> SliceDataFiles<Vec<u8>> {
		let mut file = source.into_files().remove(0);
		corrupt(&mut file);

		SliceDataFiles::new(layout, vec![file]).expect("length is unchanged")
	}

	#[test]
	fn corrupt_top_hash_block_is_rejected() {
		let (layout, source, _) = synthetic_package();
		let source = corrupted(&layout, source, |file| file[0xFFF] ^= 1);
		let calculated = Sha1Digest::of(&source.files()[0][..BLOCK]);

		let error = SvodPackage::open(&source, layout).unwrap_err();

		let SvodError::HashMismatch { block, expected, calculated: reported } = error else {
			panic!("unexpected error {error:?}");
		};
		assert_eq!(block, HashedBlock::Top { file: DataFileIndex(0) });
		assert_eq!(expected, layout.root_hash());
		assert_eq!(reported, calculated);
	}

	#[test]
	fn corrupt_group_hash_block_is_rejected_when_read() {
		let (layout, source, big) = synthetic_package();
		let group_block = layout.group_hash_block(1).range;
		let group_block = group_block.start as usize..group_block.end as usize;
		let expected = Sha1Digest(source.files()[0][20..40].try_into().unwrap());
		let source = corrupted(&layout, source, |file| file[group_block.start] ^= 1);
		let calculated = Sha1Digest::of(&source.files()[0][group_block]);

		// Only big.xex reaches group 1.
		let package = SvodPackage::open(&source, layout).unwrap();
		assert_eq!(extract(&package, &source, "small.txt").unwrap(), b"hello");

		let error = extract(&package, &source, "sub/big.xex").unwrap_err();
		let SvodError::HashMismatch { block, expected: reported_expected, calculated: reported } = error else {
			panic!("unexpected error {error:?}");
		};
		assert_eq!(block, HashedBlock::Group { group: 1 });
		assert_eq!(reported_expected, expected);
		assert_eq!(reported, calculated);

		let unchecked = SvodPackage::open(&source, layout.with_verification(Verification::Unchecked)).unwrap();
		assert_eq!(extract(&unchecked, &source, "sub/big.xex").unwrap(), big);
	}

	#[test]
	fn corrupt_data_block_is_rejected() {
		let (layout, source, big) = synthetic_package();
		let data_block = 0xCBu64;
		let start = layout.run(data_block * BLOCK_SIZE, BLOCK_SIZE).unwrap().range.start as usize;
		let expected = Sha1Digest::of(&source.files()[0][start..start + BLOCK]);
		let source = corrupted(&layout, source, |file| file[start + 0x10] ^= 0xFF);
		let calculated = Sha1Digest::of(&source.files()[0][start..start + BLOCK]);

		let package = SvodPackage::open(&source, layout).unwrap();
		let error = extract(&package, &source, "sub/big.xex").unwrap_err();
		let SvodError::HashMismatch { block, expected: reported_expected, calculated: reported } = error else {
			panic!("unexpected error {error:?}");
		};
		assert_eq!(block, HashedBlock::Data { data_block });
		assert_eq!(reported_expected, expected);
		assert_eq!(reported, calculated);

		let unchecked = SvodPackage::open(&source, layout.with_verification(Verification::Unchecked)).unwrap();
		let out = extract(&unchecked, &source, "sub/big.xex").unwrap();
		assert_ne!(out, big);
	}

	#[test]
	fn directory_cycles_are_rejected() {
		let (mut data, _) = synthetic_data();

		// Point "sub" at the root directory table.
		let root_sector = Sector(sector_of_data_block(1));
		let sub_entry = 0x1000 + 24;
		data[sub_entry + 4..sub_entry + 8].copy_from_slice(&root_sector.0.to_le_bytes());
		let (layout, source) = build_package(&data);

		let error = SvodPackage::open(&source, layout).unwrap_err();
		assert!(matches!(error, SvodError::DirectoryCycle { directory } if directory == root_sector));
	}

	#[test]
	fn duplicate_paths_are_rejected() {
		let (mut data, _) = synthetic_data();

		// Name "sub" (name at entry offset 14) and "empty" so they differ only by ASCII case.
		let rename = |data: &mut [u8], first: &[u8], second: &[u8]| {
			let root = 0x1000;
			data[root + 24 + 13] = first.len() as u8;
			data[root + 24 + 14..root + 24 + 14 + first.len()].copy_from_slice(first);
			data[root + 44 + 13] = second.len() as u8;
			data[root + 44 + 14..root + 44 + 14 + second.len()].copy_from_slice(second);
		};

		rename(&mut data, b"EMP", b"emp");
		let (layout, source) = build_package(&data);
		let error = SvodPackage::open(&source, layout).unwrap_err();
		assert!(matches!(error, SvodError::DuplicatePath { path } if path.eq_ignore_ascii_case("emp")));

		rename(&mut data, "\u{c9}".as_bytes(), "\u{e9}".as_bytes());
		let (layout, source) = build_package(&data);
		let error = SvodPackage::open(&source, layout).unwrap_err();
		assert!(matches!(error, SvodError::DuplicatePath { path } if path == "\u{c9}" || path == "\u{e9}"));

		// Names without a case relation stay distinct.
		rename(&mut data, "\u{30c7}".as_bytes(), "\u{e9}".as_bytes());
		let (layout, source) = build_package(&data);
		let package = SvodPackage::open(&source, layout).unwrap();
		assert!(package.entries.iter().any(|entry| entry.path == "\u{30c7}"));
		assert!(package.entries.iter().any(|entry| entry.path == "\u{e9}"));
	}

	#[test]
	fn host_path_keys_fold_simple_case() {
		assert_eq!(host_path_key("Sub/\u{c9}t\u{e9}.XEX"), host_path_key("sUB/\u{e9}T\u{c9}.xex"));
		assert_eq!(host_path_key("\u{3c3}"), host_path_key("\u{3c2}"));
		assert_eq!(host_path_key("\u{444}\u{430}\u{439}\u{43b}"), host_path_key("\u{424}\u{410}\u{419}\u{41b}"));

		// Multi-character uppercase mappings and characters outside the BMP are left as they are.
		assert_ne!(host_path_key("stra\u{df}e"), host_path_key("STRASSE"));
		assert_ne!(host_path_key("\u{10428}"), host_path_key("\u{10400}"));
		assert_ne!(host_path_key("a/b"), host_path_key("a/c"));
	}

	#[test]
	fn device_names_are_rejected() {
		let (mut data, _) = synthetic_data();

		// Rename "small.txt" (the first root entry) to "CON.txt".
		let root = 0x1000;
		data[root + 13] = 7;
		data[root + 14..root + 21].copy_from_slice(b"CON.txt");
		let (layout, source) = build_package(&data);

		let error = SvodPackage::open(&source, layout).unwrap_err();
		assert!(matches!(error, SvodError::InvalidName { name, .. } if name == b"CON.txt"));
	}

	#[test]
	fn oversized_directory_table_is_rejected_before_reading() {
		let (mut data, _) = synthetic_data();

		// Give "sub" a table one sector past what its entries can link.
		let size = MAX_DIRECTORY_TABLE_SIZE + 0x800;
		let sub_entry = 0x1000 + 24;
		data[sub_entry + 8..sub_entry + 12].copy_from_slice(&size.to_le_bytes());
		let (layout, source) = build_package(&data);

		let error = SvodPackage::open(&source, layout).unwrap_err();
		assert!(matches!(error, SvodError::DirectoryTableTooLarge { size: s, limit: 0x40800, .. } if s == size));
	}

	#[test]
	fn data_files_must_match_the_layout() {
		let (layout, source, _) = synthetic_package();
		let mut file = source.into_files().remove(0);

		file.push(0);
		let error = SliceDataFiles::new(&layout, vec![file.clone()]).unwrap_err();
		assert!(matches!(error, SvodError::DataFileLength { actual, expected, .. } if actual == expected + 1));

		file.truncate(file.len() - 2);
		let error = SliceDataFiles::new(&layout, vec![file.clone()]).unwrap_err();
		assert!(matches!(error, SvodError::DataFileLength { actual, expected, .. } if actual + 1 == expected));

		let error = SliceDataFiles::new(&layout, vec![file.clone(), file]).unwrap_err();
		assert!(matches!(error, SvodError::DataFileCount { expected: 1, actual: 2 }));
	}
}
