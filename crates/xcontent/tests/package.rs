//! Builds, edits and signs packages through [`Package`], and checks the results with the
//! package parser and the STFS reader, which follow the hash tree independently of the writer.
//!
//! The generator lays packages out independently of the stfs crate. A package rewritten in
//! place must equal the package generated with the new file contents, apart from its magic and
//! signature.

use std::collections::BTreeMap;
use std::io;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::PoisonError;

use rsa::BigUint;
use rsa::RsaPrivateKey;
use sha1::Digest;
use sha1::Sha1;
use stfs::BlockNumber;
use stfs::EntryInfo;
use stfs::HashEntry;
use stfs::HashMismatch;
use stfs::HashTableLevel;
use stfs::HashedBlock;
use stfs::ReadOnly;
use stfs::SliceSource;
use stfs::StfsError;
use stfs::StfsFileSystem;
use stfs::StfsFormat;
use stfs::TableId;
use svod::SingleDataFile;
use xcontent::CommittedPackage;
use xcontent::ContentType;
use xcontent::FileSystemKind;
use xcontent::HeaderImage;
use xcontent::Locale;
use xcontent::Package;
use xcontent::PackageSigner;
use xcontent::RequiredMetadata;
use xcontent::Stfs;
use xcontent::StfsFormatChoice;
use xcontent::Svod;
use xcontent::XContentError;
use xcontent::XContentPackage;
use xcontent::xecrypt::ConsoleCertificate;
use xcontent::xecrypt::ConsoleKind;
use xcontent::xecrypt::ConsoleSigningKey;
use xcontent::xecrypt::StrongSigningKey;
use xcontent::xecrypt::XContentSignatureType;
use xcontent::xecrypt::XContentVerification;
use xcontent::xecrypt::console::CONSOLE_CERTIFICATE_SIZE;
use xenon_io::MemorySource;
use xenon_io::ReadAt;
use xenon_io::SharedBytes;
use xenon_io::WriteAt;
use xenon_io::access::ReadWrite;
use xenon_types::ConsoleId;
use xenon_types::DeviceId;
use xenon_types::ProfileId;
use xenon_types::TitleId;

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
enum Format {
	ReadOnly,
	ReadWrite,
}

impl Format {
	fn shift(self) -> usize {
		match self {
			Format::ReadOnly => 0,
			Format::ReadWrite => 1,
		}
	}

	fn steps(self) -> [usize; 2] {
		match self {
			Format::ReadOnly => [0xAB, 0x718F],
			Format::ReadWrite => [0xAC, 0x723A],
		}
	}

	fn block_separation(self) -> u8 {
		match self {
			Format::ReadOnly => 1,
			Format::ReadWrite => 0,
		}
	}
}

/// Position of data block `block`, in blocks from the first hash table.
fn data_position(format: Format, block: usize) -> usize {
	let shift = format.shift();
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
fn table_position(format: Format, level: usize, block: usize) -> usize {
	let shift = format.shift();
	let [step0, step1] = format.steps();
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
	/// Rewritten by a commit, which writes zero bytes after the end of the file.
	rewritten: bool,
}

impl Entry {
	fn file(name: &'static str, parent: u16, blocks: impl IntoIterator<Item = usize>, contents: Vec<u8>) -> Self {
		let blocks: Vec<usize> = blocks.into_iter().collect();
		assert_eq!(blocks.len(), contents.len().div_ceil(BLOCK_SIZE), "{name} has the wrong number of blocks");
		Self { name, parent, directory: false, blocks, contents, rewritten: false }
	}

	fn directory(name: &'static str, parent: u16) -> Self {
		Self { name, parent, directory: true, blocks: Vec::new(), contents: Vec::new(), rewritten: false }
	}
}

#[derive(Clone)]
struct Spec {
	magic: [u8; 4],
	format: Format,
	allocated: usize,
	/// The file table, stored in block 0.
	entries: Vec<Entry>,
	/// The hash tables, as (level, index counted across the level), whose second copy is active.
	/// Only read-write packages store a second copy.
	second_copies: Vec<(usize, usize)>,
}

impl Spec {
	fn with_contents(&self, name: &str, contents: Vec<u8>) -> Self {
		let mut spec = self.clone();
		let entry = spec.entries.iter_mut().find(|entry| entry.name == name).unwrap();
		entry.contents = contents;
		entry.rewritten = true;
		spec
	}

	fn contents(&self, name: &str) -> &[u8] {
		&self.entries.iter().find(|entry| entry.name == name).unwrap().contents
	}
}

/// Lays out the package that `spec` describes. Blocks that no file uses are zero, and the bytes
/// after the end of each file in its last block depend only on the block number, or are zero
/// for a rewritten file. In a read-write
/// package, the inactive copy of each hash table is stale: its hashes differ from the active
/// copy's, and its chains run on to the next block.
fn generate(spec: &Spec) -> Vec<u8> {
	let format = spec.format;
	let top_level = BLOCKS_PER_TABLE.iter().position(|&blocks| spec.allocated <= blocks).unwrap();
	let mut end = data_position(format, spec.allocated - 1) + 1;
	for (level, &blocks_per_table) in BLOCKS_PER_TABLE[..=top_level].iter().enumerate() {
		for table in 0..spec.allocated.div_ceil(blocks_per_table) {
			end = end.max(table_position(format, level, table * blocks_per_table) + (1 << format.shift()));
		}
	}

	let mut image = vec![0u8; FIRST_TABLE_ADDRESS + end * BLOCK_SIZE];
	let block_offset = |block: usize| FIRST_TABLE_ADDRESS + data_position(format, block) * BLOCK_SIZE;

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
			data[chunk.len()..].fill(if entry.rewritten { 0 } else { 0xA0 ^ block as u8 });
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
			let position = FIRST_TABLE_ADDRESS + table_position(format, level, first_block) * BLOCK_SIZE;
			let (active, stale) =
				if second { (position + BLOCK_SIZE, position) } else { (position, position + BLOCK_SIZE) };
			image[active..active + BLOCK_SIZE].copy_from_slice(&data);
			match format {
				Format::ReadOnly => assert!(!second, "a read-only package stores one copy of each table"),
				Format::ReadWrite => {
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
	image[0x37B] = format.block_separation() | if entries[0].1 & 0x40 != 0 { 2 } else { 0 };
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
		format: Format::ReadOnly,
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
fn two_level_spec(format: Format) -> Spec {
	Spec {
		magic: *b"LIVE",
		format,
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
/// In the read-write package, the second copy is active for the top table, the second level-1 table,
/// and the level-0 tables holding the blocks of song.bin (0, 168 and 171) and the second half of
/// default.xex (170). The level-0 tables whose index is the slot of each of those blocks in its
/// table (20, 140 and 80) keep their first copy active, so a chain followed through the wrong
/// level-1 entry reads a stale table.
fn three_level_spec(format: Format) -> Spec {
	let second_copies = match format {
		Format::ReadOnly => Vec::new(),
		Format::ReadWrite => vec![(0, 0), (0, 168), (0, 170), (0, 171), (1, 1), (2, 0)],
	};
	Spec {
		magic: *b"LIVE",
		format,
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
	FIRST_TABLE_ADDRESS + data_position(spec.format, block) * BLOCK_SIZE
}

/// An in-memory package that grows when written past its end and records every write.
#[derive(Debug)]
struct Recorder {
	bytes: Mutex<Vec<u8>>,
	writes: Mutex<Vec<Range<usize>>>,
	/// Lengths the source was set to.
	lengths: Mutex<Vec<u64>>,
}

impl Recorder {
	fn new(bytes: Vec<u8>) -> Self {
		Self { bytes: Mutex::new(bytes), writes: Mutex::new(Vec::new()), lengths: Mutex::new(Vec::new()) }
	}

	fn bytes(&self) -> Vec<u8> {
		self.bytes.lock().unwrap_or_else(PoisonError::into_inner).clone()
	}

	fn take_writes(&self) -> Vec<Range<usize>> {
		std::mem::take(&mut self.writes.lock().unwrap_or_else(PoisonError::into_inner))
	}
}

impl ReadAt for Recorder {
	fn read_at(&self, _context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		let bytes = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
		bytes
			.get(range.start as usize..range.end as usize)
			.map(<[u8]>::to_vec)
			.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, format!("{range:#x?} is past the end")))
	}
}

impl WriteAt for Recorder {
	fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
		let range = offset as usize..offset as usize + data.len();
		let mut bytes = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
		if bytes.len() < range.end {
			bytes.resize(range.end, 0);
		}
		bytes[range.clone()].copy_from_slice(data);
		self.writes.lock().unwrap_or_else(PoisonError::into_inner).push(range);

		Ok(())
	}

	fn flush(&self) -> io::Result<()> {
		Ok(())
	}

	fn set_len(&self, len: u64) -> io::Result<()> {
		self.bytes.lock().unwrap_or_else(PoisonError::into_inner).resize(len as usize, 0);
		self.lengths.lock().unwrap_or_else(PoisonError::into_inner).push(len);

		Ok(())
	}
}

fn devkit_pirs() -> PackageSigner {
	PackageSigner::Pirs(StrongSigningKey::builtin(ConsoleKind::Devkit))
}

/// Opens `input`, applies `edit`, and commits it in place as a devkit PIRS package that keeps
/// its volume format.
fn rebuild(input: &[u8], edit: impl FnOnce(&mut Package<Stfs, ReadWrite>)) -> Vec<u8> {
	let source = Recorder::new(input.to_vec());
	let mut package = Package::open_stfs(&source).unwrap().into_writable();
	let format = package.filesystem().format();
	package.set_format(StfsFormatChoice::Explicit(format));
	edit(&mut package);

	let committed = package.commit(&source, &devkit_pirs()).unwrap();

	let output = source.bytes();
	assert_eq!(committed.content_id.0, output[CONTENT_ID]);
	assert_eq!(committed.header.as_bytes(), &output[..committed.header.as_bytes().len()]);
	output
}

fn replace(package: &mut Package<Stfs, ReadWrite>, path: &str, contents: &[u8]) {
	package.filesystem_mut().write_file(path, SharedBytes::from(contents.to_vec())).unwrap();
}

/// Checks the signature type and key, the content ID, every hash table and allocated data
/// block, and the hash chains of `blocks` from the top hash table hash down to their data.
fn assert_valid(data: &[u8], signature_type: XContentSignatureType, blocks: impl IntoIterator<Item = usize>) {
	let package = XContentPackage::parse(data).unwrap();
	assert_eq!(package.header.signature_type, signature_type);
	let verification = package.verify_signature(data).unwrap();
	match verification {
		XContentVerification::Strong(kind) => assert_eq!(kind, ConsoleKind::Devkit),
		XContentVerification::Console(console) => assert_eq!(console.signature, Ok(())),
	}
	assert_eq!(package.header.content_id.0, sha1(&data[METADATA_START..package.header.data_start_offset()]));

	let source = SliceSource(data);
	let volume = StfsFileSystem::open(&source).unwrap();
	let scan = volume.scan(&source).unwrap();
	assert_eq!(scan.warnings(), []);
	Package::open_stfs(&source).unwrap().verify(&source).unwrap();
	for block in blocks {
		let entry = level0_entry(&volume, &source, BlockNumber(block));
		let address = volume.data_block_address(BlockNumber(block));
		assert_eq!(entry.hash, stfs::hash_block(&data[address..address + BLOCK_SIZE]), "block {block}");
	}
}

/// The level-0 entry of `block`, found from the top table down through the active copy of
/// each table, checking each table against the hash above it.
fn level0_entry(volume: &StfsFileSystem<ReadOnly>, source: &SliceSource<&[u8]>, block: BlockNumber) -> HashEntry {
	let top = volume.top_table().unwrap();
	let mut table = volume.read_table(source, top, volume.top_table_copy()).unwrap();
	assert_eq!(table.hash(), volume.descriptor().top_hash_table_hash);
	loop {
		let level = table.table().level;
		let child = match level {
			HashTableLevel::First => return table.entry(block.0 % HASHES_PER_TABLE).unwrap(),
			HashTableLevel::Second => HashTableLevel::First,
			HashTableLevel::Third => HashTableLevel::Second,
		};
		let child = TableId::covering(child, block);
		let entry = table.entry(child.index % HASHES_PER_TABLE).unwrap();
		let EntryInfo::Table { active_copy, .. } = entry.info else {
			panic!("{level:?} entries cover tables");
		};
		table = volume.read_table(source, child, active_copy).unwrap();
		assert_eq!(table.hash(), entry.hash, "{child:?}");
	}
}

fn assert_valid_devkit_pirs(data: &[u8], blocks: impl IntoIterator<Item = usize>) {
	assert_eq!(&data[..4], b"PIRS");
	assert_valid(data, XContentSignatureType::Pirs, blocks);
}

/// Checks that `output` holds the package generated from `expected` apart from its magic and
/// signature, which zero bytes follow.
fn assert_matches(output: &[u8], expected: &Spec) {
	assert!(output[SIGNATURE_END..LICENSE_DATA].iter().all(|&byte| byte == 0));
	let start = LICENSE_DATA;
	let expected = generate(expected);
	assert_eq!(output.len(), expected.len());
	if output[start..] != expected[start..] {
		let offset = output.iter().zip(&expected).skip(start).position(|(a, b)| a != b).unwrap();
		panic!("the rebuilt package differs at {:#X}", offset + start);
	}
}

fn extract(data: &[u8], path: &str) -> Vec<u8> {
	let source = SliceSource(data);
	StfsFileSystem::open(&source).unwrap().read_file(&source, path).unwrap()
}

/// Every file of the package, read with the STFS reader.
fn all_files(data: &[u8]) -> BTreeMap<String, Vec<u8>> {
	let source = SliceSource(data);
	let volume = StfsFileSystem::open(&source).unwrap();
	volume.files().into_iter().map(|path| (path.clone(), volume.read_file(&source, &path).unwrap())).collect()
}

#[test]
fn generated_packages_verify() {
	for spec in [
		single_table_spec(),
		two_level_spec(Format::ReadOnly),
		two_level_spec(Format::ReadWrite),
		three_level_spec(Format::ReadWrite),
	] {
		let input = generate(&spec);
		let mut resigned = input.clone();
		resigned[..4].copy_from_slice(b"PIRS");
		// Only the signature is missing.
		let package = XContentPackage::parse(&resigned).unwrap();
		assert!(package.verify_signature(&resigned).is_err());
		assert_eq!(extract(&input, "media/song.bin"), spec.contents("song.bin"));

		let source = SliceSource(input.as_slice());
		StfsFileSystem::open(&source).unwrap().verify(&source).unwrap();
	}
}

#[test]
fn replaces_default_xex_in_a_single_table_package() {
	let spec = single_table_spec();
	let input = generate(&spec);
	let xex = pattern(0x5C, spec.contents("default.xex").len());

	let output = rebuild(&input, |package| replace(package, "default.xex", &xex));

	assert_valid_devkit_pirs(&output, 0..spec.allocated);
	assert_matches(&output, &spec.with_contents("default.xex", xex.clone()));
	assert_eq!(extract(&output, "media/song.bin"), spec.contents("song.bin"));
}

#[test]
fn replaces_files_across_level_zero_tables() {
	for format in [Format::ReadOnly, Format::ReadWrite] {
		let spec = two_level_spec(format);
		let input = generate(&spec);
		let xex = pattern(0x5C, spec.contents("default.xex").len());
		let song = pattern(0x77, spec.contents("song.bin").len());

		let output = rebuild(&input, |package| {
			replace(package, "DEFAULT.XEX", &xex);
			replace(package, "/media/song.bin", &song);
		});

		assert_valid_devkit_pirs(&output, 0..spec.allocated);
		assert_matches(&output, &spec.with_contents("default.xex", xex).with_contents("song.bin", song));
	}
}

/// The read-write package's chained song.bin runs through level-0 tables whose active copy differs from
/// that of the table at the block's slot, so following the chain through the wrong level-1 entry
/// rewrites the wrong blocks.
#[test]
fn replaces_files_across_level_one_tables() {
	for format in [Format::ReadOnly, Format::ReadWrite] {
		let spec = three_level_spec(format);
		let input = generate(&spec);
		let xex = pattern(0x5C, spec.contents("default.xex").len());
		let song = pattern(0x77, spec.contents("song.bin").len());

		let output = rebuild(&input, |package| {
			replace(package, "default.xex", &xex);
			replace(package, "media/song.bin", &song);
		});

		let checked = (28_700..28_960).chain([0, 5, 20, 29_150, spec.allocated - 1]);
		assert_valid_devkit_pirs(&output, checked);
		assert_matches(&output, &spec.with_contents("default.xex", xex).with_contents("song.bin", song));
	}
}

/// Re-signing writes the magic, the signature and the content ID, and nothing in the volume.
#[test]
fn resigns_a_package_without_changes() {
	let spec = single_table_spec();
	let input = generate(&spec);
	let source = Recorder::new(input.clone());
	let mut package = Package::open_stfs(&source).unwrap().into_writable();

	package.commit(&source, &devkit_pirs()).unwrap();

	let output = source.bytes();
	assert_valid_devkit_pirs(&output, 0..spec.allocated);
	assert_matches(&output, &spec);
	for write in source.take_writes() {
		assert!(write.end <= METADATA_START, "unexpected write {write:#x?}");
	}
}

/// A header edit rewrites the edited field and the signed fields that cover it.
#[test]
fn header_edits_write_only_their_fields() {
	let spec = single_table_spec();
	let source = Recorder::new(generate(&spec));
	let mut package = Package::open_stfs(&source).unwrap().into_writable();
	package.commit(&source, &devkit_pirs()).unwrap();
	source.take_writes();

	package.header_mut().set_title_name("Edited title").unwrap();
	package.header_mut().set_display_name(Locale::Russian, "Russian name").unwrap();
	package.header_mut().set_title_id(TitleId(0x5841_0001));
	package.commit(&source, &devkit_pirs()).unwrap();

	let output = source.bytes();
	assert_valid_devkit_pirs(&output, 0..spec.allocated);
	let header = XContentPackage::parse(&output).unwrap().header;
	assert_eq!(header.metadata.title_name, "Edited title");
	assert_eq!(&*header.metadata.display_name[Locale::Russian as usize], "Russian name");
	assert_eq!(&*header.metadata.display_name[Locale::English as usize], "Generated package");
	assert_eq!(header.metadata.title_id, TitleId(0x5841_0001));
	// The content ID and the title ID are close enough to be written together.
	let allowed = [4..0x104, 0x32C..0x364, 0x1691..0x1711, 0x541A + 0x200..0x541A + 0x300];
	for write in source.take_writes() {
		assert!(allowed.iter().any(|range| range.start <= write.start && write.end <= range.end), "{write:#x?}");
	}
}

/// A console-signed package, which stores two copies of each hash table.
fn console_spec() -> Spec {
	Spec { magic: *b"CON ", ..two_level_spec(Format::ReadWrite) }
}

#[test]
fn converts_a_console_package_in_its_own_format() {
	let spec = console_spec();
	let input = generate(&spec);
	let xex = pattern(0x5C, spec.contents("default.xex").len());

	let unchanged = rebuild(&input, |_| {});
	let replaced = rebuild(&input, |package| replace(package, "default.xex", &xex));

	assert_valid_devkit_pirs(&unchanged, 0..spec.allocated);
	assert_matches(&unchanged, &spec);
	assert_eq!(unchanged[CONTENT_ID], input[CONTENT_ID]);
	assert_valid_devkit_pirs(&replaced, 0..spec.allocated);
	assert_matches(&replaced, &spec.with_contents("default.xex", xex));
}

/// Moving, growing, adding and removing files through a package.
#[test]
fn structural_changes_produce_a_valid_package() {
	for spec in [single_table_spec(), console_spec(), three_level_spec(Format::ReadWrite)] {
		let input = generate(&spec);
		let mut expected = all_files(&input);
		let grown = pattern(9, 3 * spec.contents("default.xex").len() + 11);

		let output = rebuild(&input, |package| {
			let mut filesystem = package.filesystem_mut();
			filesystem.rename("media/song.bin", "song.bin").unwrap();
			filesystem.remove("media").unwrap();
			filesystem.write_file("default.xex", SharedBytes::from(grown.clone())).unwrap();
			filesystem.create_dir("saves").unwrap();
			filesystem.write_file("saves/slot.sav", SharedBytes::from(pattern(10, 0x5000))).unwrap();
			filesystem.remove("readme.txt").unwrap();
		});

		let song = expected.remove("media/song.bin").unwrap();
		expected.insert("song.bin".to_owned(), song);
		expected.insert("default.xex".to_owned(), grown);
		expected.insert("saves/slot.sav".to_owned(), pattern(10, 0x5000));
		expected.remove("readme.txt");
		assert_valid_devkit_pirs(&output, [0]);
		assert_eq!(all_files(&output), expected);
	}
}

#[test]
fn writes_through_the_vfs_are_committed() {
	use std::io::Write;

	use vfs::FileSystem;

	let spec = single_table_spec();
	let source = std::sync::Arc::new(Recorder::new(generate(&spec)));
	let mut package = Package::open_stfs(&*source).unwrap().into_writable();
	let vfs = package.vfs(std::sync::Arc::clone(&source));

	vfs.create_dir("dlc").unwrap();
	let mut writer = vfs.create_file("dlc/extra.bin").unwrap();
	writer.write_all(&pattern(11, 0x1801)).unwrap();
	drop(writer);
	vfs.move_file("readme.txt", "dlc/readme.txt").unwrap();
	drop(vfs);
	package.commit(&*source, &devkit_pirs()).unwrap();

	let output = source.bytes();
	assert_valid_devkit_pirs(&output, [0]);
	assert_eq!(extract(&output, "dlc/extra.bin"), pattern(11, 0x1801));
	assert_eq!(extract(&output, "dlc/readme.txt"), spec.contents("readme.txt"));
}

#[test]
fn verify_finds_corrupt_data() {
	let spec = single_table_spec();
	let mut input = generate(&spec);
	input[block_offset(&spec, 5) + 0x7FF] ^= 1;
	let source = SliceSource(input.as_slice());

	let error = Package::open_stfs(&source).unwrap().verify(&source).unwrap_err();

	assert!(
		matches!(
			error,
			XContentError::InvalidStfs(StfsError::HashMismatch(HashMismatch {
				hashed: HashedBlock::Data { block: 5 },
				..
			}))
		),
		"{error:?}"
	);
}

/// A commit checks every table it reads, and refuses a corrupt one before writing.
#[test]
fn commit_refuses_corrupt_tables() {
	let spec = console_spec();
	let mut input = generate(&spec);
	let level0_table =
		|table: usize| FIRST_TABLE_ADDRESS + table_position(spec.format, 0, table * HASHES_PER_TABLE) * BLOCK_SIZE;
	input[level0_table(1) + (200 - HASHES_PER_TABLE) * 0x18 + 0x17] ^= 1;
	let source = Recorder::new(input);
	let mut package = Package::open_stfs(&source).unwrap().into_writable();
	replace(&mut package, "media/song.bin", &pattern(1, spec.contents("song.bin").len()));

	let error = package.commit(&source, &devkit_pirs()).unwrap_err();

	assert!(
		matches!(
			error,
			XContentError::InvalidStfs(StfsError::HashMismatch(HashMismatch {
				hashed: HashedBlock::Table { level: HashTableLevel::First, index: 1 },
				..
			}))
		),
		"{error:?}"
	);
	assert!(source.take_writes().is_empty());
}

fn fixture(name: &str) -> Vec<u8> {
	let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("the test runner sets CARGO_MANIFEST_DIR");
	std::fs::read(PathBuf::from(manifest_dir).join("tests/fixtures").join(name)).unwrap()
}

/// The parser's CON and LIVE fixtures convert unchanged to packages that pass every check.
#[test]
fn converts_intact_fixture_packages() {
	for name in ["con_a.bin", "con_b.bin", "live_large.bin", "live_small_a.bin", "live_small_b.bin"] {
		let input = fixture(name);
		let allocated = StfsFileSystem::open(&SliceSource(input.as_slice())).unwrap().block_count();

		let output = rebuild(&input, |_| {});

		assert_valid_devkit_pirs(&output, 0..allocated);
		// The CON fixtures record no content size, which a rebuild keeps.
		let content_size = |data: &[u8]| XContentPackage::parse(data).unwrap().header.metadata.content_size;
		assert_eq!(content_size(&output), content_size(&input), "{name}");
	}
}

/// A LIVE package from the parser's fixtures, with two levels of hash tables.
#[test]
fn replaces_a_file_in_a_live_package() {
	let input = fixture("live_large.bin");
	let mut expected = all_files(&input);
	let largest = expected.iter().max_by_key(|(_, data)| data.len()).unwrap().0.clone();
	let contents = pattern(0x5C, expected[&largest].len() + 0x3000);

	let output = rebuild(&input, |package| replace(package, &largest, &contents));

	expected.insert(largest, contents);
	assert_valid_devkit_pirs(&output, [0]);
	assert_eq!(all_files(&output), expected);
}

/// A console's save rebound to another profile, device and console, as a resigner does: the
/// fixture is edited in a copy in memory, signed as CON, and reopened.
#[test]
fn rebinds_a_console_package_to_new_ids() {
	let input = fixture("con_a.bin");
	let mut expected = all_files(&input);
	let profile = ProfileId([0xE0, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB]);
	let device = DeviceId([0x5A; 0x14]);
	let console = ConsoleId([0x09, 0x12, 0x34, 0x56, 0x78]);

	let mut package = Package::open_stfs(&SliceSource(input.as_slice())).unwrap().into_writable();
	let header = package.header_mut();
	header.set_creator(profile);
	header.set_device_id(device);
	header.set_console_id(console);
	header.set_title_name("Rebound").unwrap();
	package.filesystem_mut().create_dir("notes").unwrap();
	package.filesystem_mut().write_file("notes/added.bin", SharedBytes::from(pattern(0x21, 0x1800))).unwrap();
	let source = MemorySource::growable(input.clone());
	let committed = package.commit(&source, &test_console_signer()).unwrap();
	let output = source.into_inner();

	assert_valid(&output, XContentSignatureType::Console, [0]);
	let reopened = XContentPackage::parse(&output).unwrap();
	let metadata = &reopened.header.metadata;
	assert_eq!(reopened.header.content_id, committed.content_id);
	assert_eq!(metadata.creator_xuid, u64::from_be_bytes(profile.0));
	assert_eq!(metadata.device_id, device);
	assert_eq!(metadata.console_id, console);
	assert_eq!(metadata.title_name, "Rebound");
	let original = XContentPackage::parse(&input).unwrap();
	assert_eq!(metadata.title_id, original.header.metadata.title_id);
	assert_eq!(&*metadata.display_name[0], &*original.header.metadata.display_name[0]);
	expected.insert("notes/added.bin".to_owned(), pattern(0x21, 0x1800));
	assert_eq!(all_files(&output), expected);
}

const TEST_CONSOLE_P: &str = "e0804d89009418ce858118335b2ce0190a1c57e6d1ab62cbaf71e9b25c04f22d888c12df8cde6c2f07ec64ab4ef154fcbc971ca31069f7aad6c4fd230021df85";
const TEST_CONSOLE_Q: &str = "c6b6e7a2b97d46707e61b5a2bcc34bcb9ba6907564137b21c910930b5bcf6c8ce7a3c433c050f1cbf07364980933fd2b5b7c3fbe57567d191b921717de33dcef";

/// A console key and a certificate for its public key, signed by no authority.
fn test_console_signer() -> PackageSigner {
	const EXPONENT: u32 = 0x10001;

	let p = BigUint::parse_bytes(TEST_CONSOLE_P.as_bytes(), 16).unwrap();
	let q = BigUint::parse_bytes(TEST_CONSOLE_Q.as_bytes(), 16).unwrap();
	let key = RsaPrivateKey::from_p_q(p.clone(), q.clone(), BigUint::from(EXPONENT)).unwrap();

	let mut certificate = [0u8; CONSOLE_CERTIFICATE_SIZE];
	certificate[..2].copy_from_slice(&(CONSOLE_CERTIFICATE_SIZE as u16).to_be_bytes());
	certificate[0x24..0x28].copy_from_slice(&EXPONENT.to_be_bytes());
	let modulus = (p * q).to_bytes_be();
	// The modulus is stored as big-endian words, least significant first.
	for (target, word) in
		certificate[0x28..0xA8].as_chunks_mut::<8>().0.iter_mut().zip(modulus.as_chunks::<8>().0.iter().rev())
	{
		target.copy_from_slice(word);
	}

	PackageSigner::Console(Box::new(ConsoleSigningKey::new(ConsoleCertificate::parse(&certificate), key).unwrap()))
}

fn required() -> RequiredMetadata {
	RequiredMetadata {
		content_type: ContentType::SavedGame,
		title_id: TitleId(0x4D53_07E6),
		display_name: "New package".to_owned(),
	}
}

/// New packages laid out from nothing, in the format of their signer unless one is set.
#[test]
fn builds_new_packages() {
	let cases = [
		(StfsFormatChoice::Auto, devkit_pirs(), XContentSignatureType::Pirs, StfsFormat::ReadOnly),
		(StfsFormatChoice::Auto, test_console_signer(), XContentSignatureType::Console, StfsFormat::ReadWrite),
		(
			StfsFormatChoice::Explicit(StfsFormat::ReadWrite),
			devkit_pirs(),
			XContentSignatureType::Pirs,
			StfsFormat::ReadWrite,
		),
	];
	for (choice, signer, signature_type, format) in cases {
		let mut package = Package::new(&required()).unwrap();
		package.set_format(choice);
		package.header_mut().set_publisher_name("acceleration").unwrap();
		package.header_mut().set_thumbnail(&[0x89, b'P', b'N', b'G']).unwrap();
		let mut expected = BTreeMap::new();
		{
			let mut filesystem = package.filesystem_mut();
			filesystem.create_dir("save").unwrap();
			for (index, len) in [0usize, 0x10, 0x1000, 0xAB * 0x1000 + 1].into_iter().enumerate() {
				let path = format!("save/file{index}.bin");
				filesystem.write_file(&path, SharedBytes::from(pattern(index as u8, len))).unwrap();
				expected.insert(path, pattern(index as u8, len));
			}
		}
		let source = MemorySource::growable(Vec::new());

		let committed: CommittedPackage = package.commit(&source, &signer).unwrap();

		let output = source.into_inner();
		assert_eq!(committed.signature_type, signature_type);
		assert!(!committed.relaid_out);
		assert_eq!(format_of(&output), format);
		assert_valid(&output, signature_type, [0]);
		assert_eq!(all_files(&output), expected, "{format:?}");
		let header = XContentPackage::parse(&output).unwrap().header;
		assert_eq!(header.metadata.title_id, TitleId(0x4D53_07E6));
		assert_eq!(&*header.metadata.display_name[Locale::English as usize], "New package");
		assert_eq!(header.metadata.publisher_name, "acceleration");
		assert_eq!(header.metadata.thumbnail_image, [0x89, b'P', b'N', b'G']);
		assert_eq!(header.metadata.content_size, (output.len() - header.data_start_offset()) as u64);
	}
}

fn format_of(data: &[u8]) -> StfsFormat {
	StfsFileSystem::open(&SliceSource(data)).unwrap().format()
}

/// Opens `input`, applies `edit`, and commits it in place signed by `signer`, in the format
/// the signer selects.
fn convert(
	input: &[u8],
	signer: &PackageSigner,
	edit: impl FnOnce(&mut Package<Stfs, ReadWrite>),
) -> (Vec<u8>, CommittedPackage) {
	let source = Recorder::new(input.to_vec());
	let mut package = Package::open_stfs(&source).unwrap().into_writable();
	edit(&mut package);

	let committed = package.commit(&source, signer).unwrap();

	let output = source.bytes();
	assert_eq!(committed.header.as_bytes(), &output[..committed.header.as_bytes().len()]);
	// The package's state is the volume as written: committing again writes no block.
	source.take_writes();
	package.commit(&source, signer).unwrap();
	assert!(source.take_writes().iter().all(|write| write.end <= METADATA_START));
	(output, committed)
}

/// A console package signed as PIRS is laid out read-only: the volume equals the read-only
/// package generated with the same blocks.
#[test]
fn signing_a_console_package_as_pirs_makes_it_read_only() {
	for spec in [console_spec(), three_level_spec(Format::ReadWrite)] {
		let input = generate(&spec);

		let (output, committed) = convert(&input, &devkit_pirs(), |_| {});

		assert!(committed.relaid_out);
		assert_eq!(format_of(&output), StfsFormat::ReadOnly);
		assert_valid_devkit_pirs(&output, 0..spec.allocated);
		assert_matches(&output, &Spec { format: Format::ReadOnly, second_copies: Vec::new(), ..spec });
	}
}

/// A LIVE package signed by a console is laid out read-write, which the console can then
/// change.
#[test]
fn signing_a_live_package_as_con_makes_it_read_write() {
	for spec in [two_level_spec(Format::ReadOnly), three_level_spec(Format::ReadOnly)] {
		let input = generate(&spec);
		let song = pattern(0x77, spec.contents("song.bin").len() + 0x2000);

		let (output, committed) = convert(&input, &test_console_signer(), |package| {
			replace(package, "media/song.bin", &song);
		});

		assert!(committed.relaid_out);
		assert_eq!(format_of(&output), StfsFormat::ReadWrite);
		assert_valid(&output, XContentSignatureType::Console, [0, 5, 20]);
		let mut expected = all_files(&input);
		expected.insert("media/song.bin".to_owned(), song);
		assert_eq!(all_files(&output), expected);
	}
}

/// The parser's fixtures, signed the other way: CON packages as PIRS and LIVE packages as CON.
#[test]
fn converts_fixture_packages_between_formats() {
	for name in ["con_a.bin", "con_b.bin", "live_large.bin", "live_small_a.bin", "live_small_b.bin"] {
		let input = fixture(name);
		let (signer, signature_type, format) = match format_of(&input) {
			StfsFormat::ReadWrite => (devkit_pirs(), XContentSignatureType::Pirs, StfsFormat::ReadOnly),
			StfsFormat::ReadOnly => (test_console_signer(), XContentSignatureType::Console, StfsFormat::ReadWrite),
		};

		let (output, committed) = convert(&input, &signer, |_| {});

		assert!(committed.relaid_out, "{name}");
		assert_eq!(format_of(&output), format, "{name}");
		assert_valid(&output, signature_type, [0]);
		assert_eq!(all_files(&output), all_files(&input), "{name}");
	}
}

/// Compacting renumbers the allocated blocks in order and drops the free ones, including those
/// the same commit frees, leaving the shortest read-only package.
#[test]
fn compacting_drops_free_blocks() {
	let spec = two_level_spec(Format::ReadOnly);
	let input = generate(&spec);
	let freed = spec.entries[0].blocks.len();
	let source = Recorder::new(input.clone());
	let mut package = Package::open_stfs(&source).unwrap().into_writable();
	package.filesystem_mut().remove("default.xex").unwrap();
	package.set_compact(true);

	let committed = package.commit(&source, &devkit_pirs()).unwrap();

	let output = source.bytes();
	let allocated = spec.allocated - freed;
	assert!(committed.relaid_out);
	assert!(!package.layout().compact);
	assert_valid_devkit_pirs(&output, 0..allocated);
	let descriptor = package.filesystem().descriptor().clone();
	assert_eq!((descriptor.allocated_block_count, descriptor.unallocated_block_count), (allocated as u32, 0));
	assert_eq!(output.len(), generate(&Spec { allocated, ..spec.clone() }).len());
	assert_eq!(*source.lengths.lock().unwrap(), [output.len() as u64]);
	let mut expected = all_files(&input);
	expected.remove("default.xex");
	assert_eq!(all_files(&output), expected);
}

/// A relayout checks the file table blocks it patches before it writes anything.
#[test]
fn relayout_refuses_a_corrupt_file_table() {
	let spec = console_spec();
	let mut input = generate(&spec);
	input[block_offset(&spec, 0) + 0x80] ^= 1;
	let source = Recorder::new(input);
	let mut package = Package::open_stfs(&source).unwrap().into_writable();

	let error = package.commit(&source, &devkit_pirs()).unwrap_err();

	assert!(
		matches!(
			error,
			XContentError::InvalidStfs(StfsError::HashMismatch(HashMismatch {
				hashed: HashedBlock::Data { block: 0 },
				..
			}))
		),
		"{error:?}"
	);
	assert!(source.take_writes().is_empty());
}

/// A commit that a relayout follows checks every table before it writes, including tables the
/// staged changes do not touch.
#[test]
fn relayout_checks_precede_the_commit() {
	let spec = console_spec();
	let mut input = generate(&spec);
	let level0_table =
		|table: usize| FIRST_TABLE_ADDRESS + table_position(spec.format, 0, table * HASHES_PER_TABLE) * BLOCK_SIZE;
	input[level0_table(2) + 0x17] ^= 1;
	let source = Recorder::new(input);
	let mut package = Package::open_stfs(&source).unwrap().into_writable();
	replace(&mut package, "readme.txt", &pattern(4, 0x200));

	let error = package.commit(&source, &devkit_pirs()).unwrap_err();

	assert!(
		matches!(
			error,
			XContentError::InvalidStfs(StfsError::HashMismatch(HashMismatch {
				hashed: HashedBlock::Table { level: HashTableLevel::First, index: 2 },
				..
			}))
		),
		"{error:?}"
	);
	assert!(source.take_writes().is_empty());
}

/// A console writes into the free blocks of a read-write volume, which therefore cannot be
/// compacted.
#[test]
fn compacting_a_read_write_volume_is_refused() {
	let source = Recorder::new(generate(&console_spec()));
	let mut package = Package::open_stfs(&source).unwrap().into_writable();
	package.set_compact(true);

	let error = package.commit(&source, &test_console_signer()).unwrap_err();

	assert!(matches!(error, XContentError::CompactReadWrite), "{error:?}");
	assert!(source.take_writes().is_empty());
}

#[test]
fn header_fields_are_bounded() {
	let mut header = HeaderImage::new(&required(), FileSystemKind::Stfs).unwrap();

	assert!(matches!(header.set_title_name(&"x".repeat(64)), Err(XContentError::FieldTooLong { limit: 63, .. })));
	assert!(matches!(header.set_thumbnail(&[0; 0x3D01]), Err(XContentError::FieldTooLong { limit: 0x3D00, .. })));
	assert!(header.set_title_name(&"x".repeat(63)).is_ok());
}

/// An SVOD package: the data file holds a GDF image of one file, and the header file its
/// volume descriptor.
fn svod_package() -> (Vec<u8>, Vec<u8>) {
	const DATA_BLOCK_OFFSET: u32 = 0x84;
	let sector = |data_block: u32| (DATA_BLOCK_OFFSET + data_block - 1) * 2;

	let mut data = vec![0u8; 3 * BLOCK_SIZE];
	data[..20].copy_from_slice(b"MICROSOFT*XBOX*MEDIA");
	data[0x14..0x18].copy_from_slice(&sector(1).to_le_bytes());
	data[0x18..0x1C].copy_from_slice(&0x800u32.to_le_bytes());
	data[0x7EC..0x800].copy_from_slice(b"MICROSOFT*XBOX*MEDIA");
	let mut root = vec![0xFFu8; 0x800];
	root[..4].fill(0);
	root[4..8].copy_from_slice(&sector(2).to_le_bytes());
	root[8..12].copy_from_slice(&5u32.to_le_bytes());
	root[12] = 0x20;
	root[13] = 9;
	root[14..23].copy_from_slice(b"hello.txt");
	root[23] = 0xFF;
	data[BLOCK_SIZE..BLOCK_SIZE + 0x800].copy_from_slice(&root);
	data[2 * BLOCK_SIZE..2 * BLOCK_SIZE + 5].copy_from_slice(b"hello");

	let mut group = vec![0u8; BLOCK_SIZE];
	for (index, block) in data.chunks(BLOCK_SIZE).enumerate() {
		group[index * 20..index * 20 + 20].copy_from_slice(&sha1(block));
	}
	let mut top = vec![0u8; BLOCK_SIZE];
	top[..20].copy_from_slice(&sha1(&group));
	let root_hash = sha1(&top);
	let file = [top, group, data].concat();

	let mut header = HeaderImage::new(&required(), FileSystemKind::Svod).unwrap().as_bytes().to_vec();
	header[..4].copy_from_slice(b"LIVE");
	let descriptor = 0x379;
	header[descriptor] = 0x24;
	header[descriptor + 4..descriptor + 0x18].copy_from_slice(&root_hash);
	header[descriptor + 0x18] = 0x40;
	header[descriptor + 0x19..descriptor + 0x1C].copy_from_slice(&2u32.to_be_bytes()[1..]);
	header[descriptor + 0x1C..descriptor + 0x1F].copy_from_slice(&DATA_BLOCK_OFFSET.to_le_bytes()[..3]);
	header[0x39D..0x3A1].copy_from_slice(&1u32.to_be_bytes());
	header[0x3A1..0x3A9].copy_from_slice(&(file.len() as u64).to_be_bytes());

	(header, file)
}

#[test]
fn edits_and_signs_an_svod_package() {
	let (header, data) = svod_package();
	let header_file = MemorySource::growable(header);
	let data_file = SingleDataFile(MemorySource::growable(data));
	let mut package = Package::open_svod(&header_file, &data_file).unwrap().into_writable();
	assert_eq!(read_svod(&package, &data_file, "hello.txt"), b"hello");

	package.header_mut().set_title_name("SVOD title").unwrap();
	{
		let mut filesystem = package.filesystem_mut();
		filesystem.write_file("hello.txt", SharedBytes::from(b"hello, world".to_vec())).unwrap();
		filesystem.create_dir("media").unwrap();
		filesystem.write_file("media/big.bin", SharedBytes::from(pattern(12, 0x5432))).unwrap();
	}
	package.commit(&header_file, &data_file, &devkit_pirs()).unwrap();

	let header = header_file.to_vec();
	let parsed = XContentPackage::parse(&header).unwrap();
	assert_eq!(parsed.verify_signature(&header).unwrap(), XContentVerification::Strong(ConsoleKind::Devkit));
	assert_eq!(parsed.header.metadata.title_name, "SVOD title");
	let reopened = Package::open_svod(&header_file, &data_file).unwrap();
	assert_eq!(read_svod(&reopened, &data_file, "hello.txt"), b"hello, world");
	assert_eq!(read_svod(&reopened, &data_file, "media/big.bin"), pattern(12, 0x5432));
}

fn read_svod<A: xenon_io::Access>(
	package: &Package<Svod, A>,
	data_file: &SingleDataFile<MemorySource>,
	path: &str,
) -> Vec<u8> {
	let mut contents = Vec::new();
	package.filesystem().read_file(data_file, path, &mut contents).unwrap();
	contents
}
