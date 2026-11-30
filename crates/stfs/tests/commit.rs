//! Commits staged changes to the fixture packages and checks the result with the package
//! reader, which follows the hash tree independently of the writer.

use std::collections::BTreeMap;
use std::io;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::PoisonError;

use stfs::HashedBlock;
use stfs::ReadWrite;
use stfs::SliceSource;
use stfs::StfsCommitted;
use stfs::StfsError;
use stfs::StfsFileSystem;
use stfs::StfsFormat;
use stfs::StfsPackage;
use stfs::StfsVolumeDescriptor;
use xenon_io::ReadAt;
use xenon_io::SharedBytes;
use xenon_io::WriteAt;

const FIXTURES: [&str; 4] = ["live_120k_a.stfs", "live_120k_b.stfs", "live_256k.stfs", "live_532k.stfs"];
const VOLUME_DESCRIPTOR: usize = 0x379;
const BLOCK_SIZE: usize = 0x1000;

fn fixture(name: &str) -> Vec<u8> {
	let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("the test runner sets CARGO_MANIFEST_DIR");
	std::fs::read(PathBuf::from(manifest_dir).join("tests/fixtures").join(name)).unwrap()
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

	/// Stores the descriptor a commit returned in the header, as the XContent layer does.
	fn store_descriptor(&self, committed: &StfsCommitted) {
		let mut bytes = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
		bytes[VOLUME_DESCRIPTOR..VOLUME_DESCRIPTOR + StfsVolumeDescriptor::SIZE]
			.copy_from_slice(&committed.descriptor.to_bytes());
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

/// Commits `volume` to `source`, stores the new descriptor in the header and checks the whole
/// hash tree with the package reader.
fn commit(volume: &mut StfsFileSystem<ReadWrite>, source: &Recorder) -> StfsCommitted {
	let committed = volume.commit(source).unwrap();
	source.store_descriptor(&committed);
	let bytes = source.bytes();
	StfsPackage::open(&SliceSource(bytes.as_slice()))
		.unwrap()
		.verify_hash_tree(&SliceSource(bytes.as_slice()))
		.unwrap();

	committed
}

/// Every file of the package, read with the package reader.
fn contents(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
	let source = SliceSource(bytes);
	let package = StfsPackage::open(&source).unwrap();
	package
		.file_table
		.walk_files()
		.into_iter()
		.map(|file| {
			let mut data = Vec::new();
			package.extract_file(&source, &mut data, &file.entry).unwrap();
			(file.path, data)
		})
		.collect()
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
	(0..len).map(|i| (i.wrapping_mul(0x9E37) >> 5) as u8 ^ seed).collect()
}

fn largest(files: &BTreeMap<String, Vec<u8>>) -> String {
	files.iter().max_by_key(|(_, data)| data.len()).unwrap().0.clone()
}

#[test]
fn commit_without_changes_writes_nothing() {
	for name in FIXTURES {
		let input = fixture(name);
		let source = Recorder::new(input.clone());
		let mut volume = StfsFileSystem::open(&source).unwrap().into_writable();
		assert!(!volume.has_changes());

		let committed = volume.commit(&source).unwrap();

		assert_eq!(source.take_writes(), Vec::<Range<usize>>::new(), "{name}");
		assert_eq!(committed.descriptor.to_bytes()[..], input[VOLUME_DESCRIPTOR..VOLUME_DESCRIPTOR + 0x24], "{name}");
	}
}

/// A replacement of the same length rewrites the file's blocks and the single hash table, and
/// nothing else.
#[test]
fn same_length_replacement_writes_only_its_blocks_and_table() {
	let input = fixture("live_532k.stfs");
	let before = contents(&input);
	let path = largest(&before);
	let replacement = pattern(0x5C, before[&path].len());
	let source = Recorder::new(input.clone());
	let mut volume = StfsFileSystem::open(&source).unwrap().into_writable();

	volume.write_file(&path, SharedBytes::from(replacement.clone())).unwrap();
	commit(&mut volume, &source);

	let package = StfsPackage::open(&SliceSource(input.as_slice())).unwrap();
	let entry = &package.file_table.walk_files().into_iter().find(|file| file.path == path).unwrap().entry;
	let first = package.hash_table_meta.block_to_addr(entry.starting_block_num, package.format).unwrap();
	let data = first..first + entry.block_count * BLOCK_SIZE;
	let table = package.hash_table_meta.first_table_address..package.hash_table_meta.first_table_address + BLOCK_SIZE;
	let writes = source.take_writes();
	assert!(!writes.is_empty());
	for write in writes {
		let inside = |allowed: &Range<usize>| allowed.start <= write.start && write.end <= allowed.end;
		assert!(inside(&data) || inside(&table), "unexpected write {write:#x?}");
	}

	let mut expected = before;
	expected.insert(path, replacement);
	assert_eq!(contents(&source.bytes()), expected);
	assert_eq!(source.bytes().len(), input.len());
}

/// Growing, shrinking, creating, moving and removing files, in one commit and then another.
#[test]
fn structural_changes_round_trip() {
	for name in FIXTURES {
		let input = fixture(name);
		let mut expected = contents(&input);
		let source = Recorder::new(input);
		let mut volume = StfsFileSystem::open(&source).unwrap().into_writable();

		let grown = largest(&expected);
		let longer = pattern(1, expected[&grown].len() * 3 + 100);
		volume.write_file(&grown, SharedBytes::from(longer.clone())).unwrap();
		expected.insert(grown.clone(), longer);

		volume.create_dir("new").unwrap();
		volume.create_dir("new/dir").unwrap();
		let created = pattern(2, 5 * BLOCK_SIZE - 7);
		volume.write_file("new/dir/file.bin", SharedBytes::from(created.clone())).unwrap();
		expected.insert("new/dir/file.bin".to_owned(), created);
		volume.write_file("new/empty", SharedBytes::from(Vec::new())).unwrap();
		expected.insert("new/empty".to_owned(), Vec::new());

		let moved = expected.keys().find(|path| **path != grown && !path.starts_with("new/")).unwrap().clone();
		let moved_name = moved.rsplit('/').next().unwrap();
		let destination = format!("new/dir/{moved_name}");
		volume.rename(&moved, &destination).unwrap();
		let data = expected.remove(&moved).unwrap();
		expected.insert(destination.clone(), data);

		commit(&mut volume, &source);
		assert_eq!(contents(&source.bytes()), expected, "{name}");

		// A second commit on the committed state: shrink the grown file and remove the moved one.
		let shorter = pattern(3, 0x1234);
		volume.write_file(&grown, SharedBytes::from(shorter.clone())).unwrap();
		expected.insert(grown.clone(), shorter);
		volume.remove(&destination).unwrap();
		expected.remove(&destination);
		let total_before = volume.descriptor().allocated_block_count;

		let committed = commit(&mut volume, &source);

		assert_eq!(contents(&source.bytes()), expected, "{name}");
		assert_eq!(committed.descriptor.allocated_block_count, total_before, "{name}: shrinking appends nothing");
		assert!(committed.descriptor.unallocated_block_count > 0, "{name}: freed blocks are counted");
		let reopened = StfsFileSystem::open(&source).unwrap();
		let mut files = reopened.files();
		files.sort();
		assert_eq!(files, expected.keys().cloned().collect::<Vec<_>>(), "{name}");
	}
}

/// A move rewrites the entry's record only: the data blocks and the chain stay.
#[test]
fn moves_keep_data_blocks() {
	let input = fixture("live_532k.stfs");
	let before = StfsPackage::open(&SliceSource(input.as_slice())).unwrap();
	let source = Recorder::new(input.clone());
	let mut volume = StfsFileSystem::open(&source).unwrap().into_writable();

	volume.rename("pack.pak", "de-de/moved.pak").unwrap();
	commit(&mut volume, &source);

	let bytes = source.bytes();
	let after = StfsPackage::open(&SliceSource(bytes.as_slice())).unwrap();
	let old = before.file_table.entries.iter().find(|entry| entry.name == "pack.pak").unwrap();
	let new = after.file_table.entries.iter().find(|entry| entry.name == "moved.pak").unwrap();
	assert_eq!(
		(new.index, new.starting_block_num, new.block_count),
		(old.index, old.starting_block_num, old.block_count)
	);
	assert_eq!(contents(&bytes)["de-de/moved.pak"], contents(&input)["pack.pak"]);
	// The record, the file table block's hash entry, and nothing in the data blocks.
	let file_table = before.hash_table_meta.block_to_addr(stfs::BlockNumber(0), before.format).unwrap();
	for write in source.take_writes() {
		let in_table = write.start >= before.hash_table_meta.first_table_address
			&& write.end <= before.hash_table_meta.first_table_address + BLOCK_SIZE;
		let in_record = write.start >= file_table && write.end <= file_table + BLOCK_SIZE;
		assert!(in_table || in_record, "unexpected write {write:#x?}");
	}
}

/// Blocks freed by a removal are reused before the volume grows.
#[test]
fn freed_blocks_are_reused() {
	let input = fixture("live_532k.stfs");
	let source = Recorder::new(input.clone());
	let mut volume = StfsFileSystem::open(&source).unwrap().into_writable();
	let total = volume.descriptor().allocated_block_count;

	volume.remove("pack.pak").unwrap();
	commit(&mut volume, &source);
	let freed = volume.descriptor().unallocated_block_count;
	assert_eq!(freed, 369_777usize.div_ceil(BLOCK_SIZE) as u32);

	volume.write_file("replacement.pak", SharedBytes::from(pattern(4, 50 * BLOCK_SIZE))).unwrap();
	commit(&mut volume, &source);

	assert_eq!(volume.descriptor().allocated_block_count, total);
	assert_eq!(volume.descriptor().unallocated_block_count, freed - 50);
	assert_eq!(source.bytes().len(), input.len());
	assert_eq!(contents(&source.bytes())["replacement.pak"], pattern(4, 50 * BLOCK_SIZE));
}

/// A volume of one table that grows past 170 blocks gains a level-1 top table.
#[test]
fn growth_adds_a_table_level() {
	let input = fixture("live_120k_a.stfs");
	let mut expected = contents(&input);
	let source = Recorder::new(input);
	let mut volume = StfsFileSystem::open(&source).unwrap().into_writable();

	let large = pattern(5, 400 * BLOCK_SIZE + 3);
	volume.write_file("large.bin", SharedBytes::from(large.clone())).unwrap();
	expected.insert("large.bin".to_owned(), large);
	commit(&mut volume, &source);

	let bytes = source.bytes();
	let package = StfsPackage::open(&SliceSource(bytes.as_slice())).unwrap();
	assert_eq!(package.hash_table_meta.top_table.level, stfs::HashTableLevel::Second);
	assert_eq!(contents(&bytes), expected);
}

/// A new volume, laid out from nothing behind a fixture's header.
#[test]
fn new_volume_from_nothing() {
	for format in [StfsFormat::ReadOnly, StfsFormat::ReadWrite] {
		let input = fixture("live_120k_a.stfs");
		let first_table_address = 0xB000;
		let source = Recorder::new(input[..first_table_address].to_vec());
		let mut volume = StfsFileSystem::new(format, first_table_address);
		let mut expected = BTreeMap::new();
		volume.create_dir("media").unwrap();
		for (index, len) in [0, 1, BLOCK_SIZE, 171 * BLOCK_SIZE + 9].into_iter().enumerate() {
			let path = format!("media/file{index}.bin");
			let data = pattern(index as u8, len);
			volume.write_file(&path, SharedBytes::from(data.clone())).unwrap();
			expected.insert(path, data);
		}

		let committed = commit(&mut volume, &source);

		assert_eq!(contents(&source.bytes()), expected, "{format:?}");
		assert_eq!(source.bytes().len() as u64, first_table_address as u64 + committed.volume_len, "{format:?}");
	}
}

/// A reserved last file table block holds no records the console reads. It stays reserved
/// while the records fit before it, and becomes records, written whole, when they do not.
#[test]
fn reserved_file_table_block() {
	let input = fixture("live_120k_a.stfs");
	let first_table_address = 0xB000;
	let source = Recorder::new(input[..first_table_address].to_vec());
	let mut volume = StfsFileSystem::new(StfsFormat::ReadOnly, first_table_address);
	for index in 0..65 {
		volume.write_file(&format!("file{index:02}"), SharedBytes::from(vec![index as u8; 3])).unwrap();
	}
	commit(&mut volume, &source);
	assert_eq!(volume.descriptor().file_table_block_count, 2);

	// Mark the second block reserved, with index bounds: file64 is now a stale record.
	let flags = StfsVolumeDescriptor::DIRECTORY_OVERALLOCATED | StfsVolumeDescriptor::DIRECTORY_INDEX_BOUNDS_VALID;
	let mut descriptor = volume.descriptor().clone();
	descriptor.block_separation |= flags;
	source.write_at(VOLUME_DESCRIPTOR as u64, &descriptor.to_bytes()).unwrap();
	let mut volume = StfsFileSystem::open(&source).unwrap().into_writable();
	assert!(!volume.exists("file64"));
	assert_eq!(volume.files().len(), 64);

	// Records that fit before the reserved block keep the reservation.
	volume.remove("file00").unwrap();
	volume.write_file("renamed", SharedBytes::from(vec![1; 3])).unwrap();
	let committed = commit(&mut volume, &source);
	assert_eq!(committed.descriptor.block_separation & flags, StfsVolumeDescriptor::DIRECTORY_OVERALLOCATED);

	// One more record takes the reserved block, whose stale record is cleared.
	volume.write_file("extra", SharedBytes::from(vec![2; 3])).unwrap();
	let committed = commit(&mut volume, &source);
	assert_eq!(committed.descriptor.block_separation & flags, 0);
	let files = contents(&source.bytes());
	assert_eq!(files.len(), 65);
	assert!(files.contains_key("extra") && !files.contains_key("file64"));
}

#[test]
fn corrupt_tables_are_refused() {
	let mut input = fixture("live_532k.stfs");
	let first_table_address = 0xB000;
	input[first_table_address + 0x20] ^= 1;
	let source = Recorder::new(input);
	let mut volume = StfsFileSystem::open(&source).unwrap().into_writable();
	volume.write_file("pack2.xus", SharedBytes::from(pattern(6, 712))).unwrap();

	let error = volume.commit(&source).unwrap_err();

	assert!(matches!(error, StfsError::HashMismatch { hashed: HashedBlock::Table { index: 0, .. }, .. }), "{error:?}");
	assert!(source.take_writes().is_empty());
}

#[test]
fn invalid_changes_are_refused() {
	let source = Recorder::new(fixture("live_532k.stfs"));
	let mut volume = StfsFileSystem::open(&source).unwrap().into_writable();

	assert!(matches!(
		volume.write_file("missing/file", SharedBytes::from(Vec::new())),
		Err(StfsError::NotFound { .. })
	));
	assert!(matches!(volume.create_dir("pack.pak"), Err(StfsError::AlreadyExists { .. })));
	assert!(matches!(volume.write_file("a:b", SharedBytes::from(Vec::new())), Err(StfsError::InvalidName { .. })));
	assert!(matches!(
		volume.write_file(&"x".repeat(41), SharedBytes::from(Vec::new())),
		Err(StfsError::InvalidName { .. })
	));
	assert!(matches!(volume.remove("de-de"), Err(StfsError::DirectoryNotEmpty { .. })));
	assert!(matches!(volume.rename("de-de", "de-de/inner"), Err(StfsError::MoveIntoDescendant { .. })));
	assert!(matches!(volume.write_file("de-de", SharedBytes::from(Vec::new())), Err(StfsError::IsADirectory { .. })));
	assert!(matches!(volume.remove(""), Err(StfsError::RootDirectory { .. })));
	assert!(!volume.has_changes());
}

#[cfg(feature = "vfs")]
mod vfs_writes {
	use std::io::Read;
	use std::io::Write;

	use stfs::stfs_vfs::StfsVfs;
	use vfs::FileSystem;
	use vfs::error::VfsErrorKind;

	use super::*;

	#[test]
	fn writes_through_the_vfs_are_committed() {
		let input = fixture("live_532k.stfs");
		let mut expected = contents(&input);
		let volume = StfsFileSystem::open(&SliceSource(input.as_slice())).unwrap().into_writable();
		let vfs = StfsVfs::new(Recorder::new(input), volume);

		vfs.create_dir("saves").unwrap();
		let mut writer = vfs.create_file("saves/slot1.sav").unwrap();
		writer.write_all(&pattern(7, 9000)).unwrap();
		drop(writer);
		let mut appender = vfs.append_file("pack2.xus").unwrap();
		appender.write_all(b"tail").unwrap();
		appender.flush().unwrap();
		drop(appender);
		vfs.move_file("pack.pak", "saves/pack.pak").unwrap();
		vfs.remove_file("marketplace.png").unwrap();

		let mut read_back = Vec::new();
		vfs.open_file("saves/slot1.sav").unwrap().read_to_end(&mut read_back).unwrap();
		assert_eq!(read_back, pattern(7, 9000));

		expected.insert("saves/slot1.sav".to_owned(), pattern(7, 9000));
		expected.get_mut("pack2.xus").unwrap().extend_from_slice(b"tail");
		let pack = expected.remove("pack.pak").unwrap();
		expected.insert("saves/pack.pak".to_owned(), pack);
		expected.remove("marketplace.png");

		let source = vfs.source();
		commit(&mut vfs.filesystem().write().unwrap(), source);
		assert_eq!(contents(&source.bytes()), expected);
	}

	#[test]
	fn unchanged_append_stages_nothing() {
		let input = fixture("live_532k.stfs");
		let volume = StfsFileSystem::open(&SliceSource(input.as_slice())).unwrap().into_writable();
		let vfs = StfsVfs::new(Recorder::new(input), volume);

		let mut appender = vfs.append_file("pack2.xus").unwrap();
		appender.flush().unwrap();
		drop(appender);

		assert!(!vfs.filesystem().read().unwrap().has_changes());
	}

	#[test]
	fn read_only_vfs_refuses_changes() {
		let input = fixture("live_532k.stfs");
		let source = SliceSource(input);
		let volume = StfsFileSystem::open(&source).unwrap();
		let vfs = StfsVfs::new(source, volume);

		let refused = [
			vfs.create_dir("x").err(),
			vfs.create_file("x").err(),
			vfs.remove_file("pack.pak").err(),
			vfs.move_file("pack.pak", "x").err(),
		];

		for error in refused {
			assert!(matches!(error.as_ref().map(|error| error.kind()), Some(VfsErrorKind::NotSupported)), "{error:?}");
		}
		assert!(vfs.exists("pack.pak").unwrap());
	}
}
