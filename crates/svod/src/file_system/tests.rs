use std::io;
use std::ops::Range;
use std::sync::Mutex;
use std::sync::PoisonError;

use xenon_io::MemorySource;
use xenon_io::WriteMachine;

use super::*;
use crate::gdf::Sector;
use crate::hash::HashedBlock;
use crate::io::SingleDataFile;
use crate::io::SliceDataFiles;
use crate::layout::BLOCK_SIZE;
use crate::layout::DATA_BLOCK_CAPACITY;
use crate::layout::SvodVolume;
use crate::layout::data_block_position;
use crate::layout::data_file_len;
use crate::layout::group_hash_block_position;
use crate::package::tests::build_package;
use crate::package::tests::sector_of_data_block;
use crate::package::tests::synthetic_data;
use crate::package::tests::synthetic_package;

/// Data blocks of the synthetic package, the descriptor block included.
const DATA_BLOCKS: u64 = 0xD0;

/// Zero bytes past the end of a test data file for commits to grow into.
const SPARE: usize = 0x140 * BLOCK_SIZE as usize;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
	Write(Range<u64>),
	Flush,
	SetLen(u64),
}

/// A data file that records the writes and flushes reaching it.
#[derive(Debug)]
struct Recording {
	memory: MemorySource,
	events: Mutex<Vec<Event>>,
}

impl Recording {
	fn new(mut file: Vec<u8>) -> Self {
		file.resize(file.len() + SPARE, 0);

		Self { memory: MemorySource::new(file), events: Mutex::new(Vec::new()) }
	}

	fn events(&self) -> Vec<Event> {
		self.events.lock().unwrap_or_else(PoisonError::into_inner).clone()
	}

	fn writes(&self) -> Vec<Range<u64>> {
		self.events()
			.into_iter()
			.filter_map(|event| match event {
				Event::Write(range) => Some(range),
				Event::Flush | Event::SetLen(_) => None,
			})
			.collect()
	}

	/// The data file `volume` describes, checking nothing was written past it.
	fn data_file(&self, volume: &SvodVolume) -> Vec<u8> {
		let mut bytes = self.memory.to_vec();
		let len = volume.data_file_combined_size as usize;
		assert!(bytes[len..].iter().all(|byte| *byte == 0), "bytes were written past the data file");
		bytes.truncate(len);

		bytes
	}
}

impl xenon_io::ReadAt for Recording {
	fn read_at(&self, context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		xenon_io::ReadAt::read_at(&self.memory, context, range)
	}
}

impl WriteAt for Recording {
	fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
		let event = Event::Write(offset..offset + data.len() as u64);
		self.events.lock().unwrap_or_else(PoisonError::into_inner).push(event);

		WriteAt::write_at(&self.memory, offset, data)
	}

	fn flush(&self) -> io::Result<()> {
		self.events.lock().unwrap_or_else(PoisonError::into_inner).push(Event::Flush);

		WriteAt::flush(&self.memory)
	}

	fn set_len(&self, len: u64) -> io::Result<()> {
		self.events.lock().unwrap_or_else(PoisonError::into_inner).push(Event::SetLen(len));

		WriteAt::set_len(&self.memory, len)
	}
}

/// The synthetic package as a writable file system, its data file, and the contents of
/// `sub/big.xex`.
fn writable() -> (SvodFileSystem<ReadWrite>, SingleDataFile<Recording>, Vec<u8>) {
	let (layout, source, big) = synthetic_package();
	let file_system = SvodFileSystem::open(&source, layout).unwrap().into_writable();
	let data_file = SingleDataFile(Recording::new(source.into_files().remove(0)));

	(file_system, data_file, big)
}

/// Opens the committed data file from scratch, checking every data block against the hash
/// tree.
fn reopen(data_file: &SingleDataFile<Recording>, volume: SvodVolume) -> (SvodPackage, SliceDataFiles<Vec<u8>>) {
	let layout = SvodLayout::new(volume).unwrap();
	assert_eq!(layout.verification(), crate::hash::Verification::Checked);
	let files = SliceDataFiles::new(&layout, vec![data_file.0.data_file(&volume)]).unwrap();

	let mut cache = HashCache::default();
	read_data(&files, &layout, &mut cache, 0, layout.data_len(), |_| Ok(())).unwrap();

	let package = SvodPackage::open(&files, layout).unwrap();

	(package, files)
}

fn extract(package: &SvodPackage, files: &SliceDataFiles<Vec<u8>>, path: &str) -> Vec<u8> {
	let entry = package.entries.iter().find(|entry| entry.path == path).unwrap();
	let mut out = Vec::new();
	package.extract_file(files, &mut out, entry).unwrap();

	out
}

/// Checks that the committed file system lists what a fresh open of the data file does.
fn assert_matches_package(file_system: &SvodFileSystem<ReadWrite>, package: &SvodPackage) {
	let mut listed: Vec<(String, Option<Extent>)> =
		file_system.entries().into_iter().map(|entry| (entry.path, entry.extent)).collect();
	let mut opened: Vec<(String, Option<Extent>)> =
		package.entries.iter().map(|entry| (entry.path.clone(), Some(entry.extent))).collect();
	listed.sort_by(|a, b| a.0.cmp(&b.0));
	opened.sort_by(|a, b| a.0.cmp(&b.0));

	assert_eq!(listed, opened);
	assert_eq!(file_system.volume_descriptor().root_directory, package.volume_descriptor.root_directory);
}

/// Data file bytes of `len` image bytes from data block `data_block` on, which stays in one
/// group.
fn physical(data_block: u64, offset: u64, len: u64) -> Range<u64> {
	let start = data_block_position(data_block) + offset;

	start..start + len
}

fn overlaps(a: &Range<u64>, b: &Range<u64>) -> bool {
	a.start < b.end && b.start < a.end
}

fn patterned(len: usize, seed: u32) -> Vec<u8> {
	(0..len as u32).map(|i| (i.wrapping_mul(31).wrapping_add(seed) % 251) as u8).collect()
}

#[test]
fn same_size_replace_writes_only_changed_bytes() {
	let (mut file_system, data_file, _) = writable();
	let original = file_system.layout().data_block_total();

	file_system.write_file("small.txt", SharedBytes::from(b"jelly".to_vec())).unwrap();
	let volume = file_system.commit(&data_file).unwrap().volume;

	// "hello" becomes "jelly": bytes 0 and 4 of data block 3 change.
	let events = data_file.0.events();
	assert_eq!(events.len(), 4, "{events:#x?}");
	assert_eq!(events[0], Event::Write(physical(3, 0, 5)));

	let group_entry = group_hash_block_position(0) + 3 * 20;
	let Event::Write(group) = &events[1] else { panic!("expected the group hash write, got {events:#x?}") };
	assert!(group.start >= group_entry && group.end <= group_entry + 20, "{group:#x?}");

	let Event::Write(top) = &events[2] else { panic!("expected the top hash write, got {events:#x?}") };
	assert!(top.end <= 20, "{top:#x?}");
	assert_eq!(events[3], Event::Flush);

	assert_eq!(u64::from(volume.data_block_count) + 1, original);
	let small = file_system.entry("small.txt").unwrap();
	assert_eq!(small.extent, Some(Extent { sector: Sector(sector_of_data_block(3)), size: 5 }));

	let (package, files) = reopen(&data_file, volume);
	assert_eq!(extract(&package, &files, "small.txt"), b"jelly");
	assert_matches_package(&file_system, &package);
}

#[test]
fn replacing_a_file_spanning_groups_in_place() {
	let (mut file_system, data_file, big) = writable();

	let mut changed = big.clone();
	changed[0x10] ^= 0xFF;
	changed[big.len() - 1] ^= 0xFF;
	file_system.write_file("sub/big.xex", SharedBytes::from(changed.clone())).unwrap();
	let volume = file_system.commit(&data_file).unwrap().volume;

	// big.xex starts 0x800 into data block 0xCA and ends in data block 0xCC; the middle block
	// is unchanged and stays unwritten.
	let writes = data_file.0.writes();
	assert_eq!(writes[0], physical(0xCA, 0x810, 1));
	let end = (0xCA * BLOCK_SIZE + 0x800 + big.len() as u64) % BLOCK_SIZE;
	assert_eq!(writes[1], physical(0xCC, end - 1, 1));
	assert_eq!(writes.len(), 2 + 2 + 1, "two data writes, two group hash writes, one top write: {writes:#x?}");

	let (package, files) = reopen(&data_file, volume);
	assert_eq!(extract(&package, &files, "sub/big.xex"), changed);
	assert_matches_package(&file_system, &package);
}

#[test]
fn growing_file_is_appended() {
	let (mut file_system, data_file, _) = writable();

	let contents = patterned(0x1801, 7);
	file_system.write_file("SMALL.TXT", SharedBytes::from(contents.clone())).unwrap();
	let volume = file_system.commit(&data_file).unwrap().volume;

	assert_eq!(u64::from(volume.data_block_count) + 1, DATA_BLOCKS + 2);
	assert_eq!(volume.data_file_combined_size, data_file_len(DATA_BLOCKS + 2));

	let small = file_system.entry("small.txt").unwrap();
	assert_eq!(small.path, "small.txt");
	assert_eq!(small.extent, Some(Extent { sector: Sector(sector_of_data_block(DATA_BLOCKS as u32)), size: 0x1801 }));

	// Data blocks are written in order: the root table entry changes in place, then the new
	// blocks are written whole.
	let writes = data_file.0.writes();
	assert!(overlaps(&writes[0], &physical(1, 0, BLOCK_SIZE)), "{writes:#x?}");
	assert_eq!(writes[1], physical(DATA_BLOCKS, 0, 2 * BLOCK_SIZE));

	let (package, files) = reopen(&data_file, volume);
	assert_eq!(extract(&package, &files, "small.txt"), contents);
	assert_matches_package(&file_system, &package);
}

#[test]
fn growth_adds_group_hash_blocks() {
	let (mut file_system, data_file, big) = writable();

	// 0x101 blocks from data block 0xD0 run through the rest of group 1 into group 2.
	let contents = patterned(0x100 * BLOCK_SIZE as usize + 0x10, 3);
	file_system.write_file("sub/big.xex", SharedBytes::from(contents.clone())).unwrap();
	let volume = file_system.commit(&data_file).unwrap().volume;

	let total = DATA_BLOCKS + 0x101;
	assert_eq!(u64::from(volume.data_block_count) + 1, total);
	assert_eq!(volume.data_file_combined_size, data_file_len(total));

	// Group 2's hash block is new and written whole; the root table does not change.
	let writes = data_file.0.writes();
	let group_two = group_hash_block_position(2);
	assert!(writes.contains(&(group_two..group_two + BLOCK_SIZE)), "{writes:#x?}");
	assert!(!writes.iter().any(|write| overlaps(write, &physical(1, 0, BLOCK_SIZE))));

	let (package, files) = reopen(&data_file, volume);
	assert_eq!(extract(&package, &files, "sub/big.xex"), contents);
	assert_ne!(contents, big);
	assert_matches_package(&file_system, &package);
}

#[test]
fn new_file_in_new_directory() {
	let (mut file_system, data_file, big) = writable();

	file_system.create_dir("new").unwrap();
	file_system.create_dir("new/nested").unwrap();
	file_system.write_file("new/file.bin", SharedBytes::from(patterned(0x900, 1))).unwrap();
	file_system.write_file("new/nested/empty.bin", SharedBytes::from(Vec::new())).unwrap();
	assert_eq!(file_system.file_len("new/file.bin").unwrap(), 0x900);

	let mut staged = Vec::new();
	file_system.read_file(&data_file, "new/file.bin", &mut staged).unwrap();
	assert_eq!(staged, patterned(0x900, 1));

	let volume = file_system.commit(&data_file).unwrap().volume;

	let (package, files) = reopen(&data_file, volume);
	assert_eq!(extract(&package, &files, "new/file.bin"), patterned(0x900, 1));
	assert_eq!(extract(&package, &files, "new/nested/empty.bin"), b"");
	assert_eq!(extract(&package, &files, "sub/big.xex"), big);
	assert_matches_package(&file_system, &package);

	insta::assert_debug_snapshot!(file_system.entries());
}

#[test]
fn remove_files_and_empty_directories() {
	let (mut file_system, data_file, _) = writable();

	assert!(matches!(file_system.remove("sub"), Err(SvodError::DirectoryNotEmpty { path }) if path == "sub"));
	assert!(matches!(file_system.remove(""), Err(SvodError::RootPath { .. })));
	assert!(matches!(file_system.remove("missing"), Err(SvodError::NotFound { .. })));

	file_system.remove("small.txt").unwrap();
	file_system.remove("Empty").unwrap();
	file_system.remove("sub/big.xex").unwrap();
	let volume = file_system.commit(&data_file).unwrap().volume;

	let (package, _) = reopen(&data_file, volume);
	let paths: Vec<&str> = package.entries.iter().map(|entry| entry.path.as_str()).collect();
	assert_eq!(paths, ["sub"]);
	assert_matches_package(&file_system, &package);
}

#[test]
fn rename_across_directories_keeps_the_extent() {
	let (mut file_system, data_file, big) = writable();
	let extent = file_system.entry("sub/big.xex").unwrap().extent.unwrap();

	assert!(matches!(file_system.rename("sub", "sub/inner"), Err(SvodError::MoveIntoItself { .. })));
	assert!(matches!(file_system.rename("small.txt", "sub"), Err(SvodError::AlreadyExists { .. })));
	assert!(matches!(file_system.rename("small.txt", "CON"), Err(SvodError::InvalidEntryName { .. })));

	file_system.rename("sub/big.xex", "empty/Moved.xex").unwrap();
	file_system.rename("small.txt", "SMALL.txt").unwrap();
	let volume = file_system.commit(&data_file).unwrap().volume;

	let moved = file_system.entry("empty/moved.xex").unwrap();
	assert_eq!(moved.path, "empty/Moved.xex");
	assert_eq!(moved.extent, Some(extent));

	// Only directory tables and hash blocks change; the file's blocks are not written.
	let writes = data_file.0.writes();
	for block in 0xCA..=0xCC {
		let block = physical(block, 0, BLOCK_SIZE);
		assert!(!writes.iter().any(|write| overlaps(write, &block)), "{writes:#x?}");
	}

	let (package, files) = reopen(&data_file, volume);
	assert_eq!(extract(&package, &files, "empty/Moved.xex"), big);
	assert_eq!(extract(&package, &files, "SMALL.txt"), b"hello");
	let entry = package.entries.iter().find(|entry| entry.path == "empty/Moved.xex").unwrap();
	assert_eq!(entry.extent, extent);
	assert_matches_package(&file_system, &package);
}

#[test]
fn later_commits_start_from_the_committed_state() {
	let (mut file_system, data_file, big) = writable();

	file_system.write_file("a.bin", SharedBytes::from(patterned(0x3000, 5))).unwrap();
	file_system.commit(&data_file).unwrap();

	let mut stored = Vec::new();
	file_system.read_file(&data_file, "a.bin", &mut stored).unwrap();
	assert_eq!(stored, patterned(0x3000, 5));

	file_system.rename("a.bin", "sub/a.bin").unwrap();
	file_system.write_file("sub/big.xex", SharedBytes::from(b"short".to_vec())).unwrap();
	let volume = file_system.commit(&data_file).unwrap().volume;

	let (package, files) = reopen(&data_file, volume);
	assert_eq!(extract(&package, &files, "sub/a.bin"), patterned(0x3000, 5));
	assert_eq!(extract(&package, &files, "sub/big.xex"), b"short");
	assert_ne!(big, b"short");
	assert_matches_package(&file_system, &package);
}

#[test]
fn commit_without_changes_touches_nothing() {
	let (mut file_system, data_file, _) = writable();
	let root_hash = file_system.layout().root_hash();

	let mut committer = file_system.committer();
	let effect = committer.step().unwrap();
	let xenon_io::Effect::Done(committed) = effect else { panic!("expected no I/O, got {effect:?}") };
	assert_eq!(committed.volume.root_hash, root_hash);

	let volume = file_system.commit(&data_file).unwrap().volume;
	assert_eq!(volume.root_hash, root_hash);
	assert!(data_file.0.events().is_empty());
}

#[test]
fn driven_commits_apply_without_reopening() {
	let (mut file_system, data_file, _) = writable();

	file_system.write_file("sub/new.bin", SharedBytes::from(patterned(0x1234, 9))).unwrap();
	let committed = xenon_io::drive_write(file_system.committer(), &data_file).unwrap();

	// Driving the machine leaves the file system as it was.
	assert_eq!(file_system.entry("sub/new.bin").unwrap().extent, None);

	let mut copy = file_system.clone();
	copy.create_dir("later").unwrap();
	let error = copy.apply_commit(&committed).unwrap_err();
	assert!(matches!(error, SvodError::StaleCommit { planned_revision: 1, revision: 2, .. }), "{error:?}");

	file_system.apply_commit(&committed).unwrap();
	assert_eq!(file_system.layout().root_hash(), committed.volume.root_hash);
	assert!(file_system.entry("sub/new.bin").unwrap().extent.is_some());
	assert!(matches!(file_system.apply_commit(&committed), Err(SvodError::StaleCommit { .. })));

	let (package, files) = reopen(&data_file, committed.volume);
	assert_eq!(extract(&package, &files, "sub/new.bin"), patterned(0x1234, 9));
	assert_matches_package(&file_system, &package);
}

#[test]
fn corrupt_group_hash_block_is_rejected_before_writing() {
	let (layout, source, big) = synthetic_package();
	let mut file_system = SvodFileSystem::open(&source, layout).unwrap().into_writable();
	let mut file = source.into_files().remove(0);
	file[group_hash_block_position(1) as usize + 7] ^= 1;
	let data_file = SingleDataFile(Recording::new(file));

	let mut changed = big;
	changed[0] ^= 1;
	file_system.write_file("sub/big.xex", SharedBytes::from(changed)).unwrap();
	let error = file_system.commit(&data_file).unwrap_err();

	assert!(matches!(error, SvodError::HashMismatch { block: HashedBlock::Group { group: 1 }, .. }), "{error:?}");
	assert!(data_file.0.events().is_empty());
	assert_eq!(file_system.entry("sub/big.xex").unwrap().extent, None, "the change stays staged");
}

#[test]
fn corrupt_top_hash_block_is_rejected() {
	let (layout, source, _) = synthetic_package();
	let mut file_system = SvodFileSystem::open(&source, layout).unwrap().into_writable();
	let mut file = source.into_files().remove(0);
	file[BLOCK_SIZE as usize - 1] ^= 1;
	let data_file = SingleDataFile(Recording::new(file));

	file_system.create_dir("x").unwrap();
	let error = file_system.commit(&data_file).unwrap_err();

	assert!(matches!(error, SvodError::HashMismatch { block: HashedBlock::Top { .. }, .. }), "{error:?}");
	assert!(data_file.0.events().is_empty());
}

#[test]
fn corrupt_data_block_is_rejected_before_rehashing() {
	let (layout, source, _) = synthetic_package();
	let mut file_system = SvodFileSystem::open(&source, layout).unwrap().into_writable();
	let mut file = source.into_files().remove(0);
	file[physical(3, 0x100, 1).start as usize] ^= 1;
	let data_file = SingleDataFile(Recording::new(file));

	file_system.write_file("small.txt", SharedBytes::from(b"jelly".to_vec())).unwrap();
	let error = file_system.commit(&data_file).unwrap_err();

	assert!(matches!(error, SvodError::HashMismatch { block: HashedBlock::Data { data_block: 3 }, .. }), "{error:?}");
	assert!(data_file.0.events().is_empty());
}

#[test]
fn images_past_the_top_hash_block_are_rejected() {
	let (mut file_system, _, _) = writable();

	let huge = vec![0u8; (DATA_BLOCK_CAPACITY * BLOCK_SIZE) as usize];
	file_system.write_file("huge.bin", SharedBytes::from(huge)).unwrap();

	let error = file_system.committer().step().unwrap_err();
	let SvodError::CapacityExceeded { data_blocks, capacity } = error else { panic!("unexpected error {error:?}") };
	assert_eq!(capacity, DATA_BLOCK_CAPACITY);
	assert_eq!(data_blocks, DATA_BLOCKS + DATA_BLOCK_CAPACITY);
}

#[test]
fn changes_are_checked_when_staged() {
	let (mut file_system, _, _) = writable();

	assert!(matches!(file_system.create_dir("SUB"), Err(SvodError::AlreadyExists { path }) if path == "SUB"));
	assert!(matches!(file_system.create_dir("missing/dir"), Err(SvodError::NotFound { .. })));
	assert!(matches!(file_system.create_dir("small.txt/dir"), Err(SvodError::NotADirectory { .. })));
	assert!(matches!(file_system.create_dir("bad:name"), Err(SvodError::InvalidEntryName { .. })));
	assert!(matches!(file_system.create_dir(&"n".repeat(256)), Err(SvodError::NameTooLong { len: 256, .. })));
	assert!(matches!(file_system.write_file("sub", SharedBytes::from(Vec::new())), Err(SvodError::NotAFile { .. })));
	assert!(matches!(file_system.write_file("/", SharedBytes::from(Vec::new())), Err(SvodError::RootPath { .. })));

	let entries: Vec<String> = file_system.read_dir("/Sub/").unwrap().into_iter().map(|entry| entry.path).collect();
	assert_eq!(entries, ["sub/big.xex"]);
	assert!(matches!(file_system.read_dir("small.txt"), Err(SvodError::NotADirectory { .. })));
}

#[test]
fn shared_extents_are_not_rewritten_in_place() {
	// Point sub/big.xex at the sector of small.txt, so both files hold "hello".
	let (mut data, _) = synthetic_data();
	let big_entry = 0x2000;
	data[big_entry + 4..big_entry + 8].copy_from_slice(&sector_of_data_block(3).to_le_bytes());
	data[big_entry + 8..big_entry + 12].copy_from_slice(&5u32.to_le_bytes());
	let (layout, source) = build_package(&data);
	let mut file_system = SvodFileSystem::open(&source, layout).unwrap().into_writable();
	let data_file = SingleDataFile(Recording::new(source.into_files().remove(0)));

	file_system.write_file("small.txt", SharedBytes::from(b"jelly".to_vec())).unwrap();
	let volume = file_system.commit(&data_file).unwrap().volume;

	let small = file_system.entry("small.txt").unwrap().extent.unwrap();
	assert_eq!(small.sector, Sector(sector_of_data_block(DATA_BLOCKS as u32)));

	let (package, files) = reopen(&data_file, volume);
	assert_eq!(extract(&package, &files, "small.txt"), b"jelly");
	assert_eq!(extract(&package, &files, "sub/big.xex"), b"hello");
}

#[test]
fn corrupt_later_partial_block_fails_before_any_write() {
	let (layout, source, big) = synthetic_package();
	let mut file_system = SvodFileSystem::open(&source, layout).unwrap().into_writable();
	let mut file = source.into_files().remove(0);
	file[physical(0xCC, 0xF00, 1).start as usize] ^= 1;
	let data_file = SingleDataFile(Recording::new(file));

	// big.xex partly covers data blocks 0xCA and 0xCC and fully covers 0xCB; the first two
	// change, the corrupt third is read last.
	let mut changed = big;
	changed[0x10] ^= 0xFF;
	changed[0x900] ^= 0xFF;
	file_system.write_file("sub/big.xex", SharedBytes::from(changed)).unwrap();
	let error = file_system.commit(&data_file).unwrap_err();

	assert!(
		matches!(error, SvodError::HashMismatch { block: HashedBlock::Data { data_block: 0xCC }, .. }),
		"{error:?}"
	);
	assert!(data_file.0.events().is_empty());
}
