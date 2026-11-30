use std::path::PathBuf;

use serde::Serialize;
use stfs::Parent;
use stfs::ReadOnly;
use stfs::SliceSource;
use stfs::StfsFileSystem;
use stfs::XContentHeader;

/// Cargo and Buck2 set CARGO_MANIFEST_DIR when they run a test. Buck2 sets it
/// relative to the project root, where its tests run, so the compile-time
/// value (an absolute path into the build's source tree) does not serve.
fn fixture_path(name: &str) -> PathBuf {
	let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("the test runner sets CARGO_MANIFEST_DIR");
	PathBuf::from(manifest_dir).join("tests/fixtures").join(name)
}

fn fixture_bytes(name: &str) -> Vec<u8> {
	let path = fixture_path(name);
	std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e))
}

struct Fixture {
	data: Vec<u8>,
	volume: StfsFileSystem<ReadOnly>,
}

fn open_fixture(name: &str) -> Fixture {
	let data = fixture_bytes(name);
	let volume = StfsFileSystem::open(&SliceSource(data.as_slice()))
		.unwrap_or_else(|e| panic!("failed to open {}: {}", name, e));
	Fixture { data, volume }
}

#[derive(Serialize)]
struct WalkSnapshotEntry {
	path: String,
	size: u64,
}

#[derive(Serialize)]
struct WalkSnapshot {
	files: Vec<WalkSnapshotEntry>,
}

fn walk_snapshot(fixture: &Fixture) -> WalkSnapshot {
	let mut paths = fixture.volume.files();
	paths.sort();
	let files = paths
		.into_iter()
		.map(|path| {
			let size = fixture.volume.metadata(&path).unwrap().len;
			WalkSnapshotEntry { path, size }
		})
		.collect();
	WalkSnapshot { files }
}

#[derive(Serialize)]
struct RecordSnapshot {
	index: u16,
	name: String,
	directory: bool,
	contiguous: bool,
	valid_blocks: u32,
	allocation_blocks: u32,
	first_block: usize,
	/// The index of the parent directory, or none for the root.
	parent: Option<u16>,
	size: u32,
	created: u32,
	modified: u32,
}

#[derive(Serialize)]
struct RecordsSnapshot {
	records: Vec<RecordSnapshot>,
}

fn records_snapshot(fixture: &Fixture) -> RecordsSnapshot {
	let records = fixture.volume.read_records(&SliceSource(fixture.data.as_slice())).unwrap();
	let records = records
		.into_iter()
		.enumerate()
		.filter_map(|(index, record)| Some((index, record?)))
		.map(|(index, record)| RecordSnapshot {
			index: index as u16,
			name: String::from_utf8_lossy(&record.name).into_owned(),
			directory: record.directory,
			contiguous: record.contiguous,
			valid_blocks: record.valid_blocks,
			allocation_blocks: record.allocation_blocks,
			first_block: record.first_block.0,
			parent: match record.parent {
				Parent::Root => None,
				Parent::Directory(parent) => Some(parent.0),
			},
			size: record.size,
			created: record.created.0,
			modified: record.modified.0,
		})
		.collect();
	RecordsSnapshot { records }
}

macro_rules! fixture_tests {
	($name:ident, $file:literal) => {
		mod $name {
			use super::*;

			#[test]
			fn header() {
				let header = XContentHeader::parse(fixture_bytes($file)).unwrap();
				insta::assert_toml_snapshot!(header);
			}

			#[test]
			fn records() {
				let fixture = open_fixture($file);
				insta::assert_toml_snapshot!(records_snapshot(&fixture));
			}

			#[test]
			fn walk_files() {
				let fixture = open_fixture($file);
				insta::assert_toml_snapshot!(walk_snapshot(&fixture));
			}

			#[test]
			fn read_all() {
				let fixture = open_fixture($file);
				let source = SliceSource(fixture.data.as_slice());
				for path in fixture.volume.files() {
					let contents = fixture
						.volume
						.read_file(&source, &path)
						.unwrap_or_else(|e| panic!("failed to read {}: {}", path, e));
					let size = fixture.volume.metadata(&path).unwrap().len;
					assert_eq!(contents.len() as u64, size, "read size mismatch for {}", path);
				}
			}

			#[test]
			fn scan_finds_no_mismatches() {
				let fixture = open_fixture($file);
				let scan = fixture.volume.scan(&SliceSource(fixture.data.as_slice())).unwrap();
				assert_eq!(scan.warnings(), []);
				assert!(scan.value().data_blocks > 0);
			}
		}
	};
}

fixture_tests!(live_532k, "live_532k.stfs");
fixture_tests!(live_256k, "live_256k.stfs");
fixture_tests!(live_120k_a, "live_120k_a.stfs");
fixture_tests!(live_120k_b, "live_120k_b.stfs");

mod inspection {
	use stfs::BlockNumber;
	use stfs::EntryInfo;
	use stfs::HashMismatch;
	use stfs::HashTableLevel;
	use stfs::HashedBlock;
	use stfs::Sha1Digest;
	use stfs::SliceSource;
	use stfs::StfsError;
	use stfs::StfsFileSystem;
	use stfs::TableId;
	use stfs::hash_block;

	/// A scan reports a mismatched table and keeps checking the data blocks below it through
	/// the table's stored entries, then every mismatched data block, in order.
	#[test]
	fn scan_reports_every_mismatch() {
		let mut data = super::fixture_bytes("live_120k_a.stfs");
		let volume = StfsFileSystem::open(&SliceSource(data.as_slice())).unwrap();
		let top = volume.top_table().unwrap();
		assert_eq!(top, TableId { level: HashTableLevel::First, index: 0 });
		let table = volume.read_table(&SliceSource(data.as_slice()), top, volume.top_table_copy()).unwrap();
		let allocated: Vec<usize> = table
			.entries()
			.take(volume.block_count())
			.enumerate()
			.filter(|(_, entry)| matches!(entry.info, EntryInfo::Data { state, .. } if !state.is_free()))
			.map(|(block, _)| block)
			.collect();
		let [first, second] = [allocated[0], allocated[allocated.len() - 1]];
		assert_ne!(first, second);
		let block_address = |block: usize| volume.data_block_address(BlockNumber(block));
		data[block_address(first) + 7] ^= 1;
		data[block_address(second)] ^= 0x80;
		// The last byte of the table lies past its entries, so only the table's hash changes.
		data[table.address() + 0xFFF] ^= 1;

		let (summary, mismatches) = volume.scan(&SliceSource(data.as_slice())).unwrap().into_parts();

		let hashed: Vec<HashedBlock> = mismatches.iter().map(|mismatch| mismatch.hashed).collect();
		let hashed_table = [HashedBlock::Table { level: HashTableLevel::First, index: 0 }];
		assert_eq!(hashed, [hashed_table[0], HashedBlock::Data { block: first }, HashedBlock::Data { block: second }]);
		assert_eq!(mismatches[1].address, block_address(first));
		assert_eq!(mismatches[1].expected, table.entry(first).unwrap().hash);
		assert_eq!((summary.tables, summary.data_blocks), (1, allocated.len()));
		let error = volume.verify(&SliceSource(data.as_slice())).unwrap_err();
		assert!(matches!(error, StfsError::HashMismatch(HashMismatch { hashed, .. }) if hashed == hashed_table[0]));
	}

	/// A table read as stored records the hash of each allocated block and the chain of each
	/// file.
	#[test]
	fn tables_hold_block_hashes_and_chains() {
		let data = super::fixture_bytes("live_532k.stfs");
		let source = SliceSource(data.as_slice());
		let volume = StfsFileSystem::open(&source).unwrap();
		let top = TableId { level: HashTableLevel::First, index: 0 };
		let table = volume.read_table(&source, top, volume.top_table_copy()).unwrap();
		assert_eq!(table.hash(), volume.descriptor().top_hash_table_hash);

		let blocks = volume.file_blocks(&source, "pack.pak").unwrap();
		for pair in blocks.windows(2) {
			let entry = table.entry(pair[0].0).unwrap();
			assert!(
				matches!(entry.info, EntryInfo::Data { state, next } if !state.is_free() && next == Some(pair[1])),
				"{entry:?}"
			);
			let address = volume.data_block_address(pair[0]);
			assert_eq!(entry.hash, hash_block(&data[address..address + 0x1000]));
		}
	}

	#[test]
	fn hash_block_produces_correct_sha1() {
		// known SHA-1 of "hello world"
		let expected = Sha1Digest([
			0x2a, 0xae, 0x6c, 0x35, 0xc9, 0x4f, 0xcf, 0xb4, 0x15, 0xdb, 0xe9, 0x5f, 0x40, 0x8b, 0x9c, 0xe9, 0x1e, 0xe8,
			0x46, 0xed,
		]);
		assert_eq!(hash_block(b"hello world"), expected);
	}
}

#[cfg(feature = "vfs")]
mod vfs_tests {
	use stfs::SliceSource;
	use stfs::StfsFileSystem;
	use stfs::stfs_vfs::StfsVfs;
	use vfs::FileSystem;

	fn open_vfs_fixture(name: &str) -> impl FileSystem {
		let data = std::fs::read(super::fixture_path(name)).unwrap();
		let source = SliceSource(data);
		let filesystem = StfsFileSystem::open(&source).unwrap();
		StfsVfs::new(source, filesystem)
	}

	#[test]
	fn vfs_read_dir_root() {
		let vfs = open_vfs_fixture("live_532k.stfs");
		let mut entries: Vec<String> = vfs.read_dir("").unwrap().collect();
		entries.sort();
		assert!(!entries.is_empty());
		// Should contain top-level files and directories
		assert!(entries.contains(&"pack.pak".to_string()));
		assert!(entries.contains(&"marketplace.png".to_string()));
	}

	#[test]
	fn vfs_open_and_read_file() {
		use std::io::Read;
		let vfs = open_vfs_fixture("live_532k.stfs");
		let mut file = vfs.open_file("pack2.xus").unwrap();
		let mut buf = Vec::new();
		file.read_to_end(&mut buf).unwrap();
		assert_eq!(buf.len(), 712);
	}

	#[test]
	fn vfs_metadata() {
		let vfs = open_vfs_fixture("live_532k.stfs");
		let meta = vfs.metadata("pack.pak").unwrap();
		assert_eq!(meta.len, 369777);
		assert_eq!(meta.file_type, vfs::VfsFileType::File);
	}

	#[test]
	fn vfs_exists() {
		let vfs = open_vfs_fixture("live_532k.stfs");
		assert!(vfs.exists("pack.pak").unwrap());
		assert!(vfs.exists("de-de").unwrap());
		assert!(vfs.exists("de-de/pack2.xus").unwrap());
		assert!(!vfs.exists("nonexistent").unwrap());
	}

	#[test]
	fn vfs_subdirectory() {
		let vfs = open_vfs_fixture("live_532k.stfs");
		let entries: Vec<String> = vfs.read_dir("de-de").unwrap().collect();
		assert_eq!(entries, vec!["pack2.xus"]);
	}
}
