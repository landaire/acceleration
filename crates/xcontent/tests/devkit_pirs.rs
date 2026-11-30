//! Rebuilds generated LIVE packages with replaced files as devkit PIRS packages.
//!
//! The generator lays packages out independently of the stfs crate. A rebuilt package must equal
//! the package generated with the new file contents, apart from its magic and signature.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::PathBuf;

use sha1::Digest;
use sha1::Sha1;
use stfs::BlockNumber;
use stfs::HashTableLevel;
use stfs::HashedBlock;
use stfs::SliceReader;
use stfs::StfsError;
use stfs::StfsPackage;
use stfs::hashing::HashVerifyContext;
use stfs::hashing::StfsHasher;
use xcontent::DevkitPirsRebuild;
use xcontent::FileReplacement;
use xcontent::XContentError;
use xcontent::XContentPackage;
use xcontent::xecrypt::ConsoleKind;
use xcontent::xecrypt::XContentSignatureType;
use xcontent::xecrypt::XContentVerification;

const BLOCK_SIZE: usize = 0x1000;
const HASHES_PER_TABLE: usize = 0xAA;
const BLOCKS_PER_LEVEL1_TABLE: usize = HASHES_PER_TABLE * HASHES_PER_TABLE;
const BLOCKS_PER_TABLE: [usize; 3] =
	[HASHES_PER_TABLE, BLOCKS_PER_LEVEL1_TABLE, BLOCKS_PER_LEVEL1_TABLE * HASHES_PER_TABLE];
const HEADER_SIZE: u32 = 0x971A;
const FIRST_TABLE_ADDRESS: usize = 0xA000;
const SIGNATURE_END: usize = 0x104;
const LICENSE_DATA: usize = 0x22C;
const CONTENT_ID: std::ops::Range<usize> = 0x32C..0x340;
const METADATA_START: usize = 0x344;
const TOP_HASH: std::ops::Range<usize> = 0x381..0x395;
const ROOT: u16 = 0xFFFF;
const LAST_BLOCK: u32 = 0xFF_FFFF;

#[derive(Clone, Copy, Debug)]
enum Sex {
	Female,
	Male,
}

impl Sex {
	fn shift(self) -> usize {
		match self {
			Sex::Female => 0,
			Sex::Male => 1,
		}
	}

	fn steps(self) -> [usize; 2] {
		match self {
			Sex::Female => [0xAB, 0x718F],
			Sex::Male => [0xAC, 0x723A],
		}
	}

	fn block_separation(self) -> u8 {
		match self {
			Sex::Female => 1,
			Sex::Male => 0,
		}
	}
}

/// Position of data block `block`, in blocks from the first hash table.
fn data_position(sex: Sex, block: usize) -> usize {
	let shift = sex.shift();
	let position = (((block + HASHES_PER_TABLE) / HASHES_PER_TABLE) << shift) + block;
	if block < HASHES_PER_TABLE {
		position
	} else if block < BLOCKS_PER_LEVEL1_TABLE {
		position + (1 << shift)
	} else {
		(1 << shift) + position + (((block + BLOCKS_PER_LEVEL1_TABLE) / BLOCKS_PER_LEVEL1_TABLE) << shift)
	}
}

/// Position of the hash table of `level` that covers data block `block`.
fn table_position(sex: Sex, level: usize, block: usize) -> usize {
	let shift = sex.shift();
	let [step0, step1] = sex.steps();
	match level {
		0 if block < HASHES_PER_TABLE => 0,
		0 => {
			let position = (block / HASHES_PER_TABLE) * step0 + (((block / BLOCKS_PER_LEVEL1_TABLE) + 1) << shift);
			if block < BLOCKS_PER_LEVEL1_TABLE { position } else { position + (1 << shift) }
		}
		1 if block < BLOCKS_PER_LEVEL1_TABLE => step0,
		1 => (1 << shift) + (block / BLOCKS_PER_LEVEL1_TABLE) * step1,
		_ => step1,
	}
}

fn sha1(bytes: &[u8]) -> [u8; 20] {
	Sha1::digest(bytes).into()
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
	(0..len).map(|i| (i.wrapping_mul(0x9E37) >> 5) as u8 ^ seed).collect()
}

#[derive(Clone)]
struct Entry {
	name: &'static str,
	parent: u16,
	directory: bool,
	blocks: Vec<usize>,
	contents: Vec<u8>,
}

impl Entry {
	fn file(name: &'static str, parent: u16, blocks: impl IntoIterator<Item = usize>, contents: Vec<u8>) -> Self {
		let blocks: Vec<usize> = blocks.into_iter().collect();
		assert_eq!(blocks.len(), contents.len().div_ceil(BLOCK_SIZE), "{name} has the wrong number of blocks");
		Self { name, parent, directory: false, blocks, contents }
	}

	fn directory(name: &'static str, parent: u16) -> Self {
		Self { name, parent, directory: true, blocks: Vec::new(), contents: Vec::new() }
	}
}

#[derive(Clone)]
struct Spec {
	magic: [u8; 4],
	sex: Sex,
	allocated: usize,
	/// The file table, stored in block 0.
	entries: Vec<Entry>,
	/// The hash tables, as (level, index counted across the level), whose second copy is active.
	/// Only male packages store a second copy.
	second_copies: Vec<(usize, usize)>,
}

impl Spec {
	fn with_contents(&self, name: &str, contents: Vec<u8>) -> Self {
		let mut spec = self.clone();
		spec.entries.iter_mut().find(|entry| entry.name == name).unwrap().contents = contents;
		spec
	}

	fn contents(&self, name: &str) -> &[u8] {
		&self.entries.iter().find(|entry| entry.name == name).unwrap().contents
	}
}

/// Lays out the package that `spec` describes. Blocks that no file uses are zero, and the bytes
/// after the end of each file in its last block depend only on the block number. In a male
/// package, the inactive copy of each hash table is stale: its hashes differ from the active
/// copy's, and its chains run on to the next block.
fn generate(spec: &Spec) -> Vec<u8> {
	let sex = spec.sex;
	let top_level = BLOCKS_PER_TABLE.iter().position(|&blocks| spec.allocated <= blocks).unwrap();
	let mut end = data_position(sex, spec.allocated - 1) + 1;
	for (level, &blocks_per_table) in BLOCKS_PER_TABLE[..=top_level].iter().enumerate() {
		for table in 0..spec.allocated.div_ceil(blocks_per_table) {
			end = end.max(table_position(sex, level, table * blocks_per_table) + (1 << sex.shift()));
		}
	}

	let mut image = vec![0u8; FIRST_TABLE_ADDRESS + end * BLOCK_SIZE];
	let block_offset = |block: usize| FIRST_TABLE_ADDRESS + data_position(sex, block) * BLOCK_SIZE;

	let mut next_blocks = BTreeMap::from([(0, LAST_BLOCK)]);
	let file_table = block_offset(0);
	for (index, entry) in spec.entries.iter().enumerate() {
		let record = &mut image[file_table + index * 0x40..][..0x40];
		record[..entry.name.len()].copy_from_slice(entry.name.as_bytes());
		let consecutive = entry.blocks.windows(2).all(|pair| pair[1] == pair[0] + 1);
		let flags = if entry.directory {
			0x80
		} else if consecutive {
			0x40
		} else {
			0
		};
		record[0x28] = entry.name.len() as u8 | flags;
		let block_count = (entry.blocks.len() as u32).to_le_bytes();
		record[0x29..0x2C].copy_from_slice(&block_count[..3]);
		record[0x2C..0x2F].copy_from_slice(&block_count[..3]);
		let start = (entry.blocks.first().copied().unwrap_or(0) as u32).to_le_bytes();
		record[0x2F..0x32].copy_from_slice(&start[..3]);
		record[0x32..0x34].copy_from_slice(&entry.parent.to_be_bytes());
		record[0x34..0x38].copy_from_slice(&(entry.contents.len() as u32).to_be_bytes());
		record[0x38..0x3C].copy_from_slice(&0x3C21_5A10u32.to_be_bytes());
		record[0x3C..0x40].copy_from_slice(&0x3C21_5A11u32.to_be_bytes());

		for (position, (&block, chunk)) in entry.blocks.iter().zip(entry.contents.chunks(BLOCK_SIZE)).enumerate() {
			let data = &mut image[block_offset(block)..][..BLOCK_SIZE];
			data[..chunk.len()].copy_from_slice(chunk);
			data[chunk.len()..].fill(0xA0 ^ block as u8);
			let next = entry.blocks.get(position + 1).map_or(LAST_BLOCK, |&next| next as u32);
			assert!(next_blocks.insert(block, next).is_none(), "block {block} is used twice");
		}
	}

	let zero_hash = sha1(&[0; BLOCK_SIZE]);
	let mut entries: Vec<([u8; 20], u8, u32)> = (0..spec.allocated)
		.map(|block| match next_blocks.get(&block) {
			Some(&next) => (sha1(&image[block_offset(block)..][..BLOCK_SIZE]), 0x80, next),
			None => (zero_hash, 0x80, LAST_BLOCK),
		})
		.collect();
	for (level, &blocks_per_table) in BLOCKS_PER_TABLE[..=top_level].iter().enumerate() {
		let mut table_entries = Vec::new();
		for (table, covered) in entries.chunks(HASHES_PER_TABLE).enumerate() {
			let mut data = [0u8; BLOCK_SIZE];
			for (slot, (hash, status, next)) in covered.iter().enumerate() {
				let entry = &mut data[slot * 0x18..][..0x18];
				entry[..0x14].copy_from_slice(hash);
				entry[0x14] = *status;
				entry[0x15..].copy_from_slice(&next.to_be_bytes()[1..]);
			}
			let first_block = table * blocks_per_table;
			if level > 0 {
				// Tables above level 0 end with the number of data blocks they cover.
				let blocks = (spec.allocated - first_block).min(blocks_per_table) as u32;
				data[0xFF0..0xFF4].copy_from_slice(&blocks.to_be_bytes());
			}

			let second = spec.second_copies.contains(&(level, table));
			let position = FIRST_TABLE_ADDRESS + table_position(sex, level, first_block) * BLOCK_SIZE;
			let (active, stale) =
				if second { (position + BLOCK_SIZE, position) } else { (position, position + BLOCK_SIZE) };
			image[active..active + BLOCK_SIZE].copy_from_slice(&data);
			match sex {
				Sex::Female => assert!(!second, "a female package stores one copy of each table"),
				Sex::Male => {
					// A stale table records other hashes and the same statuses, and its chains run on
					// to the next block. It does not depend on file contents, so a rebuild keeps it.
					let stale = &mut image[stale..stale + BLOCK_SIZE];
					stale.copy_from_slice(&data);
					for (slot, entry) in stale.as_chunks_mut::<0x18>().0.iter_mut().take(covered.len()).enumerate() {
						entry[..0x14].fill(0xEE ^ slot as u8);
						let next = (first_block + slot + 1) as u32;
						entry[0x15..].copy_from_slice(&next.to_be_bytes()[1..]);
					}
				}
			}
			table_entries.push((sha1(&data), if second { 0x40 } else { 0 }, 0));
		}
		entries = table_entries;
	}
	assert_eq!(entries.len(), 1);

	image[..4].copy_from_slice(&spec.magic);
	// An unchecked signature and the reserved bytes after it.
	for (index, byte) in image[4..0x22C].iter_mut().enumerate() {
		*byte = (index * 13) as u8;
	}
	// An unrestricted license.
	image[0x22C..0x234].copy_from_slice(&u64::MAX.to_be_bytes());
	image[0x340..0x344].copy_from_slice(&HEADER_SIZE.to_be_bytes());
	// Arcade title, metadata version 2.
	image[0x344..0x348].copy_from_slice(&0xD_0000u32.to_be_bytes());
	image[0x348..0x34C].copy_from_slice(&2u32.to_be_bytes());
	let content_size = (image.len() - FIRST_TABLE_ADDRESS) as u64;
	image[0x34C..0x354].copy_from_slice(&content_size.to_be_bytes());
	image[0x354..0x358].copy_from_slice(&0x1234_5678u32.to_be_bytes());
	image[0x358..0x35C].copy_from_slice(&0x2000_0100u32.to_be_bytes());
	image[0x360..0x364].copy_from_slice(&0x5841_1234u32.to_be_bytes());
	image[0x364..0x368].copy_from_slice(&[2, 0, 1, 1]);
	image[0x371..0x379].copy_from_slice(&0x0009_0000_0123_4567u64.to_be_bytes());
	image[0x379] = 0x24;
	// The top table's second copy is active when the block separation has bit 1 set.
	image[0x37B] = sex.block_separation() | if entries[0].1 & 0x40 != 0 { 2 } else { 0 };
	image[0x37C..0x37E].copy_from_slice(&1u16.to_le_bytes());
	image[TOP_HASH].copy_from_slice(&entries[0].0);
	image[0x395..0x399].copy_from_slice(&(spec.allocated as u32).to_be_bytes());
	for (offset, text) in [(0x411, "Generated package"), (0xD11, "Description"), (0x1691, "acceleration")] {
		for (index, unit) in text.encode_utf16().enumerate() {
			image[offset + index * 2..][..2].copy_from_slice(&unit.to_be_bytes());
		}
	}
	image[0x1711] = 0x40;

	let content_id = sha1(&image[METADATA_START..FIRST_TABLE_ADDRESS]);
	image[CONTENT_ID].copy_from_slice(&content_id);
	image
}

fn single_table_spec() -> Spec {
	Spec {
		magic: *b"LIVE",
		sex: Sex::Female,
		allocated: 9,
		entries: vec![
			Entry::file("default.xex", ROOT, 1..=3, pattern(1, 0x2345)),
			Entry::directory("media", ROOT),
			Entry::file("song.bin", 1, [7, 4, 6], pattern(2, 0x2A00)),
			Entry::file("readme.txt", ROOT, [5], pattern(3, 0x123)),
		],
		second_copies: Vec::new(),
	}
}

/// A package with two levels of hash tables, whose files cross level-0 tables.
fn two_level_spec(sex: Sex) -> Spec {
	Spec {
		magic: *b"LIVE",
		sex,
		allocated: 400,
		entries: vec![
			Entry::file("default.xex", ROOT, 165..=176, pattern(1, 0xB321)),
			Entry::directory("media", ROOT),
			Entry::file("song.bin", 1, [350, 20, 200], pattern(2, 0x2A00)),
			Entry::file("readme.txt", ROOT, [5], pattern(3, 0x123)),
		],
		second_copies: Vec::new(),
	}
}

/// A package with three levels of hash tables, whose files cross level-1 tables.
///
/// In the male package, the second copy is active for the top table, the second level-1 table,
/// and the level-0 tables holding the blocks of song.bin (0, 168 and 171) and the second half of
/// default.xex (170). The level-0 tables whose index is the slot of each of those blocks in its
/// table (20, 140 and 80) keep their first copy active, so a chain followed through the wrong
/// level-1 entry reads a stale table.
fn three_level_spec(sex: Sex) -> Spec {
	let second_copies = match sex {
		Sex::Female => Vec::new(),
		Sex::Male => vec![(0, 0), (0, 168), (0, 170), (0, 171), (1, 1), (2, 0)],
	};
	Spec {
		magic: *b"LIVE",
		sex,
		allocated: BLOCKS_PER_LEVEL1_TABLE + 300,
		entries: vec![
			Entry::file("default.xex", ROOT, 28_880..=28_921, pattern(1, 0x29777)),
			Entry::directory("media", ROOT),
			Entry::file("song.bin", 1, [29_150, 20, 28_700], pattern(2, 0x2A00)),
			Entry::file("readme.txt", ROOT, [5], pattern(3, 0x123)),
		],
		second_copies,
	}
}

/// Offset of data block `block` in the package generated from `spec`.
fn block_offset(spec: &Spec, block: usize) -> usize {
	FIRST_TABLE_ADDRESS + data_position(spec.sex, block) * BLOCK_SIZE
}

fn replacement<'a>(path: &'a str, contents: &'a [u8]) -> FileReplacement<'a> {
	FileReplacement { path, len: contents.len() as u64, contents: Box::new(contents) }
}

fn rebuild(input: &[u8], replacements: Vec<FileReplacement>) -> Vec<u8> {
	let mut output = Cursor::new(Vec::with_capacity(input.len()));
	let rebuilt = DevkitPirsRebuild::new(input, replacements).unwrap().write_to(&mut output).unwrap();
	let output = output.into_inner();

	assert_eq!(output.len(), input.len());
	assert_eq!(rebuilt.content_id.0, output[CONTENT_ID]);
	assert_eq!(rebuilt.top_hash_table_hash.0, output[TOP_HASH]);
	output
}

/// Checks the magic, the signature and the content ID, the active copy of every hash table and
/// every allocated data block against the hash tree, and the hash chains of `blocks` up to the
/// top hash table hash.
fn assert_valid_devkit_pirs(data: &[u8], blocks: impl IntoIterator<Item = usize>) {
	assert_eq!(&data[..4], b"PIRS");
	let package = XContentPackage::parse(data).unwrap();
	assert_eq!(package.header.signature_type, XContentSignatureType::Pirs);
	assert_eq!(package.verify_signature(data).unwrap(), XContentVerification::Strong(ConsoleKind::Devkit));
	assert_eq!(package.header.content_id.0, sha1(&data[METADATA_START..package.header.data_start_offset()]));

	let source = SliceReader(data);
	let stfs = StfsPackage::open(&source).unwrap();
	stfs.verify_hash_tree(&source).unwrap();
	let ctx = HashVerifyContext {
		sex: stfs.sex,
		hash_meta: &stfs.hash_table_meta,
		stfs_vol: stfs.header.volume_descriptor.stfs_ref(),
	};
	let mut hasher = StfsHasher::new();
	for block in blocks {
		for report in hasher.verify_data_block(&source, BlockNumber(block), &ctx).unwrap() {
			assert!(report.is_valid, "block {block}: {report:?}");
		}
		let report = hasher.verify_data_block_content(&source, BlockNumber(block), &ctx).unwrap();
		assert!(report.is_valid, "block {block}: {report:?}");
	}
}

/// Checks that `output` holds the package generated from `expected` apart from its magic and
/// signature. A console signature gives way to zeroed bytes after the strong signature.
fn assert_matches(output: &[u8], expected: &Spec) {
	let start = if expected.magic == *b"CON " {
		assert!(output[SIGNATURE_END..LICENSE_DATA].iter().all(|&byte| byte == 0));
		LICENSE_DATA
	} else {
		SIGNATURE_END
	};
	let expected = generate(expected);
	assert_eq!(output.len(), expected.len());
	if output[start..] != expected[start..] {
		let offset = output.iter().zip(&expected).skip(start).position(|(a, b)| a != b).unwrap();
		panic!("the rebuilt package differs at {:#X}", offset + start);
	}
}

fn extract(data: &[u8], path: &str) -> Vec<u8> {
	let source = SliceReader(data);
	let stfs = StfsPackage::open(&source).unwrap();
	let mut contents = Vec::new();
	stfs.extract_file(&source, &mut contents, stfs.file_table.find(path).unwrap()).unwrap();
	contents
}

#[test]
fn generated_packages_verify() {
	for spec in
		[single_table_spec(), two_level_spec(Sex::Female), two_level_spec(Sex::Male), three_level_spec(Sex::Male)]
	{
		let input = generate(&spec);
		let mut rebuilt = input.clone();
		rebuilt[..4].copy_from_slice(b"PIRS");
		// Only the signature is missing.
		let package = XContentPackage::parse(&rebuilt).unwrap();
		assert!(package.verify_signature(&rebuilt).is_err());
		assert_eq!(extract(&input, "media/song.bin"), spec.contents("song.bin"));

		let source = SliceReader(input.as_slice());
		let stfs = StfsPackage::open(&source).unwrap();
		stfs.verify_hash_tree(&source).unwrap();
		let ctx = HashVerifyContext {
			sex: stfs.sex,
			hash_meta: &stfs.hash_table_meta,
			stfs_vol: stfs.header.volume_descriptor.stfs_ref(),
		};
		let mut hasher = StfsHasher::new();
		for block in 0..spec.allocated {
			assert!(hasher.verify_data_block(&source, BlockNumber(block), &ctx).unwrap().iter().all(|r| r.is_valid));
			assert!(hasher.verify_data_block_content(&source, BlockNumber(block), &ctx).unwrap().is_valid);
		}
	}
}

#[test]
fn replaces_default_xex_in_a_single_table_package() {
	let spec = single_table_spec();
	let input = generate(&spec);
	let xex = pattern(0x5C, spec.contents("default.xex").len());

	let output = rebuild(&input, vec![replacement("default.xex", &xex)]);

	assert_valid_devkit_pirs(&output, 0..spec.allocated);
	assert_matches(&output, &spec.with_contents("default.xex", xex.clone()));
	assert_eq!(extract(&output, "default.xex"), xex);
	assert_eq!(extract(&output, "media/song.bin"), spec.contents("song.bin"));
	assert_eq!(extract(&output, "readme.txt"), spec.contents("readme.txt"));
}

#[test]
fn replaces_files_across_level_zero_tables() {
	for sex in [Sex::Female, Sex::Male] {
		let spec = two_level_spec(sex);
		let input = generate(&spec);
		let xex = pattern(0x5C, spec.contents("default.xex").len());
		let song = pattern(0x77, spec.contents("song.bin").len());

		let output = rebuild(&input, vec![replacement("DEFAULT.XEX", &xex), replacement("/media/song.bin", &song)]);

		assert_valid_devkit_pirs(&output, 0..spec.allocated);
		assert_matches(
			&output,
			&spec.with_contents("default.xex", xex.clone()).with_contents("song.bin", song.clone()),
		);
		assert_eq!(extract(&output, "default.xex"), xex);
		assert_eq!(extract(&output, "media/song.bin"), song);
	}
}

/// The male package's chained song.bin runs through level-0 tables whose active copy differs from
/// that of the table at the block's slot, so following the chain through the wrong level-1 entry
/// rewrites the wrong blocks.
#[test]
fn replaces_files_across_level_one_tables() {
	for sex in [Sex::Female, Sex::Male] {
		let spec = three_level_spec(sex);
		let input = generate(&spec);
		let xex = pattern(0x5C, spec.contents("default.xex").len());
		let song = pattern(0x77, spec.contents("song.bin").len());

		let output = rebuild(&input, vec![replacement("default.xex", &xex), replacement("media/song.bin", &song)]);

		let checked = (28_700..28_960).chain([0, 5, 20, 29_150, spec.allocated - 1]);
		assert_valid_devkit_pirs(&output, checked);
		assert_matches(
			&output,
			&spec.with_contents("default.xex", xex.clone()).with_contents("song.bin", song.clone()),
		);
		assert_eq!(extract(&output, "default.xex"), xex);
		assert_eq!(extract(&output, "media/song.bin"), song);
	}
}

#[test]
fn resigns_a_package_without_replacements() {
	let spec = single_table_spec();
	let input = generate(&spec);

	let output = rebuild(&input, Vec::new());

	assert_valid_devkit_pirs(&output, 0..spec.allocated);
	assert_matches(&output, &spec);
}

fn rebuild_error<'a>(input: &'a [u8], replacements: Vec<FileReplacement<'a>>) -> XContentError {
	DevkitPirsRebuild::new(input, replacements).err().expect("the rebuild should be refused")
}

#[test]
fn rejects_a_replacement_of_another_size() {
	let input = generate(&single_table_spec());
	for len in [0x2344, 0x2346] {
		let replacement = FileReplacement { path: "default.xex", len, contents: Box::new(std::io::empty()) };
		let error = rebuild_error(&input, vec![replacement]);
		assert!(
			matches!(&error, XContentError::ReplacementSize { path, expected: 0x2345, actual } if path == "default.xex" && *actual == len),
			"{error:?}"
		);
	}
}

/// The declared length matches the file, but the contents end early or run on.
#[test]
fn rejects_contents_of_another_length_than_declared() {
	let scratch = Scratch::new("contents-length");
	let spec = single_table_spec();
	let input = generate(&spec);
	let expected = spec.contents("default.xex").len();
	let path = scratch.path("rebuilt.pirs");
	for actual in [expected - 1, expected + 1] {
		let xex = pattern(0x5C, actual);
		let replacement =
			FileReplacement { path: "default.xex", len: expected as u64, contents: Box::new(xex.as_slice()) };

		let error = DevkitPirsRebuild::new(&input, vec![replacement]).unwrap().create(&path).unwrap_err();

		if actual < expected {
			assert!(
				matches!(&error, XContentError::Rebuild(StfsError::ContentsTooShort { expected: e, actual: a, .. }) if *e == expected && *a == actual),
				"{error:?}"
			);
		} else {
			assert!(
				matches!(&error, XContentError::Rebuild(StfsError::ContentsTooLong { expected: e, .. }) if *e == expected),
				"{error:?}"
			);
		}
		assert!(!path.exists(), "the incomplete output is removed");
	}
}

#[test]
fn rejects_a_missing_file() {
	let input = generate(&single_table_spec());
	for path in ["missing.xex", "media/default.xex", "readme.txt/default.xex", ""] {
		let error = rebuild_error(&input, vec![replacement(path, &[])]);
		assert!(matches!(&error, XContentError::FileNotFound { path: missing } if missing == path), "{error:?}");
	}
}

#[test]
fn rejects_a_directory() {
	let input = generate(&single_table_spec());
	let error = rebuild_error(&input, vec![replacement("media", &[])]);
	assert!(matches!(&error, XContentError::NotAFile { path } if path == "media"), "{error:?}");
}

#[test]
fn rejects_a_file_replaced_twice() {
	let spec = single_table_spec();
	let input = generate(&spec);
	let xex = spec.contents("default.xex");
	let error = rebuild_error(&input, vec![replacement("default.xex", xex), replacement("Default.xex", xex)]);
	assert!(matches!(&error, XContentError::DuplicateReplacement { path } if path == "Default.xex"), "{error:?}");
}

/// A console-signed package, which stores two copies of each hash table.
fn console_spec() -> Spec {
	Spec { magic: *b"CON ", ..two_level_spec(Sex::Male) }
}

fn assert_corrupt(error: XContentError, expected: HashedBlock) {
	assert!(
		matches!(&error, XContentError::CorruptPackage(StfsError::HashMismatch { hashed, .. }) if *hashed == expected),
		"expected a hash mismatch in {expected:?}, got {error:?}"
	);
}

/// A data block that differs from its hash is refused whether or not anything is replaced: a
/// console would reject the signed package when it reads the block.
#[test]
fn rejects_corrupt_data() {
	for spec in [single_table_spec(), console_spec()] {
		let input = generate(&spec);
		let xex = spec.contents("default.xex");
		// The block of readme.txt, and a block no file uses.
		for block in [5, 8] {
			let mut corrupt = input.clone();
			corrupt[block_offset(&spec, block) + 0x7FF] ^= 1;

			assert_corrupt(rebuild_error(&corrupt, Vec::new()), HashedBlock::Data { block });
			assert_corrupt(rebuild_error(&corrupt, vec![replacement("default.xex", xex)]), HashedBlock::Data { block });
		}
	}
}

#[test]
fn rejects_corrupt_hash_tables() {
	let spec = console_spec();
	let input = generate(&spec);
	let level0_table =
		|table: usize| FIRST_TABLE_ADDRESS + table_position(spec.sex, 0, table * HASHES_PER_TABLE) * BLOCK_SIZE;

	// The next block after block 200, in the entry of the active level-0 table that holds it.
	let mut corrupt = input.clone();
	corrupt[level0_table(1) + (200 - HASHES_PER_TABLE) * 0x18 + 0x17] ^= 1;
	assert_corrupt(rebuild_error(&corrupt, Vec::new()), HashedBlock::Table { level: HashTableLevel::First, index: 1 });

	// The top hash table hash in the volume descriptor.
	let mut corrupt = input.clone();
	corrupt[TOP_HASH.start] ^= 1;
	assert_corrupt(rebuild_error(&corrupt, Vec::new()), HashedBlock::Table { level: HashTableLevel::Second, index: 0 });
}

#[test]
fn rejects_a_truncated_package() {
	for spec in [single_table_spec(), console_spec()] {
		let input = generate(&spec);
		let xex = spec.contents("default.xex");
		for missing in [1, BLOCK_SIZE] {
			let truncated = &input[..input.len() - missing];
			for replacements in [Vec::new(), vec![replacement("default.xex", xex)]] {
				let error = rebuild_error(truncated, replacements);
				assert!(
					matches!(&error, XContentError::CorruptPackage(StfsError::Truncated { len, .. }) if *len == truncated.len()),
					"{error:?}"
				);
			}
		}
	}
}

#[test]
fn converts_a_console_package_with_a_replacement() {
	let spec = console_spec();
	let input = generate(&spec);
	let xex = pattern(0x5C, spec.contents("default.xex").len());

	let output = rebuild(&input, vec![replacement("default.xex", &xex)]);

	assert_valid_devkit_pirs(&output, 0..spec.allocated);
	assert_matches(&output, &spec.with_contents("default.xex", xex.clone()));
	assert_eq!(extract(&output, "default.xex"), xex);
	assert_eq!(extract(&output, "media/song.bin"), spec.contents("song.bin"));
}

#[test]
fn converts_a_console_package_unchanged() {
	let spec = console_spec();
	let input = generate(&spec);

	let output = rebuild(&input, Vec::new());

	assert_valid_devkit_pirs(&output, 0..spec.allocated);
	assert_matches(&output, &spec);
	assert_eq!(output[CONTENT_ID], input[CONTENT_ID]);
}

/// A directory for a test's files, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
	fn new(test: &str) -> Self {
		let directory = std::env::temp_dir().join(format!("xcontent-{test}-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&directory);
		std::fs::create_dir(&directory).unwrap();
		Self(directory)
	}

	fn path(&self, name: &str) -> PathBuf {
		self.0.join(name)
	}
}

impl Drop for Scratch {
	fn drop(&mut self) {
		let _ = std::fs::remove_dir_all(&self.0);
	}
}

#[test]
fn create_writes_a_new_file() {
	let scratch = Scratch::new("create");
	let spec = single_table_spec();
	let input = generate(&spec);
	let xex = pattern(0x5C, spec.contents("default.xex").len());
	let path = scratch.path("rebuilt.pirs");

	DevkitPirsRebuild::new(&input, vec![replacement("default.xex", &xex)]).unwrap().create(&path).unwrap();

	assert_eq!(std::fs::read(&path).unwrap(), rebuild(&input, vec![replacement("default.xex", &xex)]));
}

#[test]
fn create_refuses_an_existing_output() {
	let scratch = Scratch::new("existing-output");
	let spec = single_table_spec();
	let input = generate(&spec);
	let path = scratch.path("rebuilt.pirs");
	std::fs::write(&path, b"keep").unwrap();

	let error = DevkitPirsRebuild::new(&input, Vec::new()).unwrap().create(&path).unwrap_err();

	assert!(matches!(&error, XContentError::OutputExists { path: existing } if *existing == path), "{error:?}");
	assert_eq!(std::fs::read(&path).unwrap(), b"keep");
}

#[test]
fn create_refuses_to_overwrite_the_input() {
	let scratch = Scratch::new("overwrite-input");
	let spec = single_table_spec();
	let path = scratch.path("input.live");
	std::fs::write(&path, generate(&spec)).unwrap();
	let input = std::fs::read(&path).unwrap();
	let xex = pattern(0x5C, spec.contents("default.xex").len());

	let error =
		DevkitPirsRebuild::new(&input, vec![replacement("default.xex", &xex)]).unwrap().create(&path).unwrap_err();

	assert!(matches!(error, XContentError::OutputExists { .. }), "{error:?}");
	assert_eq!(std::fs::read(&path).unwrap(), input);
}

fn fixture(name: &str) -> Vec<u8> {
	let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("the test runner sets CARGO_MANIFEST_DIR");
	std::fs::read(PathBuf::from(manifest_dir).join("tests/fixtures").join(name)).unwrap()
}

/// The parser's CON and LIVE fixtures pass the integrity check and convert unchanged to packages
/// that pass it.
#[test]
fn converts_intact_fixture_packages() {
	for name in ["con_a.bin", "con_b.bin", "live_large.bin", "live_small_a.bin", "live_small_b.bin"] {
		let input = fixture(name);
		let allocated =
			StfsPackage::open(&SliceReader(input.as_slice())).unwrap().hash_table_meta.allocated_block_count;

		let output = rebuild(&input, Vec::new());

		assert_valid_devkit_pirs(&output, 0..allocated);
	}
}

/// A LIVE package from the parser's fixtures, with two levels of hash tables.
#[test]
fn replaces_a_file_in_a_live_package() {
	let input = fixture("live_large.bin");
	let stfs = StfsPackage::open(&SliceReader(input.as_slice())).unwrap();
	let walk = stfs.file_table.walk_files();
	let largest = walk.iter().max_by_key(|file| file.entry.file_size).unwrap();
	let contents = pattern(0x5C, largest.entry.file_size);

	let output = rebuild(&input, vec![replacement(&largest.path, &contents)]);

	assert_valid_devkit_pirs(&output, 0..stfs.hash_table_meta.allocated_block_count);
	for file in &walk {
		let expected = if file.path == largest.path { contents.clone() } else { extract(&input, &file.path) };
		assert_eq!(extract(&output, &file.path), expected, "{}", file.path);
	}
}
