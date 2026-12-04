//! The tab's operations against synthetic images made with `fatx::format`, through the sources
//! the tab opens.

use std::path::Path;
use std::path::PathBuf;

use fatx::FormatOptions;
use fatx::PartitionKind;
use fatx::Request;
use fatx::SerialNumber;
use fatx::Timestamp;
use fatx::Volume;
use fatx::WriteMode;
use fatx::forensic::Confidence;
use fatx::forensic::recover::RecoveryStrategy;
use fatx::io::MemorySource;
use futures::executor::block_on;
use xenon_disk::ByteCount;
use xenon_disk::DeviceKind;
use xenon_disk::UsbStorageLayout;

use super::*;
use crate::io::LinkedSource;
use crate::io::MemoryFile;
use crate::io::NativeFile;
use crate::tools::fatx::disk::DiskError;
use crate::tools::fatx::disk::Found;
use crate::tools::fatx::source::Backend;
use crate::tools::fatx::source::ReadOnlyReason;

const VOLUME_LENGTH: usize = 0x0100_0000;
const SAVE: &[u8] = b"save data";

fn text_file() -> Vec<u8> {
	b"FATX text spanning several clusters. ".iter().copied().cycle().take(0x9000).collect()
}

/// A volume with `/Content/save.bin` and a three-cluster `/notes.txt`.
fn volume_image() -> Vec<u8> {
	let source = MemorySource::zeroed(VOLUME_LENGTH);
	let mut volume =
		Volume::format(&source, 0..VOLUME_LENGTH as u64, FormatOptions::new(SerialNumber::new(0x1234))).unwrap();
	let now = Timestamp::from_fields(2010, 9, 9, 19, 0, 42).unwrap();
	volume.update(&source, Request::create_directory("/Content", now).unwrap()).unwrap();
	volume.update(&source, Request::write_file("/Content/save.bin", SAVE, WriteMode::Replace, now).unwrap()).unwrap();
	let text = text_file();
	volume.update(&source, Request::write_file("/notes.txt", &text, WriteMode::Replace, now).unwrap()).unwrap();

	source.into_inner()
}

/// A folder under the temporary directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
	fn new(name: &str) -> Self {
		let path = std::env::temp_dir().join(format!("acceleration-fatx-{name}-{}", std::process::id()));
		std::fs::create_dir_all(&path).unwrap();
		Self(path)
	}

	fn file(&self, name: &str, bytes: &[u8]) -> FileHandle {
		let path = self.0.join(name);
		std::fs::write(&path, bytes).unwrap();
		FileHandle::Native(NativeFile::new(path))
	}
}

impl Drop for Scratch {
	fn drop(&mut self) {
		let _ = std::fs::remove_dir_all(&self.0);
	}
}

fn open(origin: Origin) -> Disk {
	block_on(Disk::open(&origin, default_options(), &Progress::new())).unwrap()
}

fn names(disk: &Disk, partition: usize, directory: Option<&EntryRecord>) -> Vec<String> {
	let cluster = directory.and_then(EntryRecord::first_cluster);
	let mut names: Vec<String> = block_on(disk.list(partition, cluster))
		.unwrap()
		.entries
		.iter()
		.map(|record| record.name().to_owned())
		.collect();
	names.sort();

	names
}

fn record(disk: &Disk, partition: usize, directory: Option<&EntryRecord>, name: &str) -> EntryRecord {
	let cluster = directory.and_then(EntryRecord::first_cluster);
	let listed = block_on(disk.list(partition, cluster)).unwrap();

	listed.entries.into_iter().find(|record| record.name() == name).unwrap()
}

fn edit(disk: &mut Disk, partition: usize, edit: Edit) -> Edited {
	block_on(disk.edit(partition, edit, false, &Progress::new())).unwrap()
}

#[test]
fn memory_image_lists_and_extracts_but_refuses_changes() {
	let handle = FileHandle::Memory(MemoryFile::new("partition.bin", volume_image()));
	let mut disk = open(Origin::Image(handle));

	let info = disk.info();
	assert_eq!(info.kind, None);
	assert_eq!(info.read_only, Some(ReadOnlyReason::InMemory));
	assert_eq!(info.partitions.len(), 1);
	assert!(info.partitions[0].summary().is_some());

	assert_eq!(names(&disk, 0, None), ["Content", "notes.txt"]);
	let content = record(&disk, 0, None, "Content");
	assert_eq!(names(&disk, 0, Some(&content)), ["save.bin"]);

	let notes = record(&disk, 0, None, "notes.txt");
	let items = [("Content".to_owned(), content), ("notes.txt".to_owned(), notes)];
	let mut files = block_on(disk.collect(0, &items, &Progress::new())).unwrap();
	files.sort_by(|left, right| left.path.cmp(&right.path));
	let extracted: Vec<(&str, &[u8])> = files.iter().map(|file| (file.path.as_str(), file.bytes.as_slice())).collect();
	assert_eq!(extracted, [("Content/save.bin", SAVE), ("notes.txt", text_file().as_slice())]);

	let refused = block_on(disk.edit(0, Edit::CreateDirectory { path: "New".to_owned() }, false, &Progress::new()));
	assert!(matches!(refused, Err(DiskError::ReadOnly(ReadOnlyReason::InMemory))));
}

#[test]
fn image_file_changes_persist_and_deleted_files_recover() {
	let scratch = Scratch::new("image");
	let image = scratch.file("partition.bin", &volume_image());
	let added = scratch.file("added.bin", b"added from the host");
	let mut disk = open(Origin::Image(image.clone()));
	assert_eq!(disk.info().read_only, None);

	edit(&mut disk, 0, Edit::AddFiles { directory: "Content".to_owned(), files: vec![added] });
	edit(&mut disk, 0, Edit::CreateDirectory { path: "Content/Saves".to_owned() });
	edit(&mut disk, 0, Edit::Rename { from: "Content/save.bin".to_owned(), to: "Content/Saves/moved.bin".to_owned() });
	let content = record(&disk, 0, None, "Content");
	assert_eq!(names(&disk, 0, Some(&content)), ["Saves", "added.bin"]);
	let saves = record(&disk, 0, Some(&content), "Saves");
	assert_eq!(names(&disk, 0, Some(&saves)), ["moved.bin"]);
	let moved = record(&disk, 0, Some(&saves), "moved.bin");
	assert_eq!(block_on(disk.read_file(0, &moved)).unwrap(), SAVE);

	let notes = record(&disk, 0, None, "notes.txt");
	let deleted = edit(
		&mut disk,
		0,
		Edit::Delete { items: vec![("notes.txt".to_owned(), notes), ("Content/Saves".to_owned(), saves)] },
	);
	assert_eq!(deleted.removed, ["notes.txt", "Content/Saves"]);

	let disk = open(Origin::Image(image));
	assert_eq!(names(&disk, 0, None), ["Content"]);
	let content = record(&disk, 0, None, "Content");
	assert_eq!(names(&disk, 0, Some(&content)), ["added.bin"]);
	let added = record(&disk, 0, Some(&content), "added.bin");
	assert_eq!(block_on(disk.read_file(0, &added)).unwrap(), b"added from the host");

	let mut disk = disk;
	let report = block_on(disk.scan(0, &Progress::new())).unwrap();
	let found: &Found = report.found.iter().find(|found| found.path == "notes.txt").unwrap();
	assert_eq!(found.confidence, Confidence::High);
	let items = [(found.path.clone(), found.record.clone())];
	let recovered = block_on(disk.recover(0, &items, RecoveryStrategy::ContiguousFree, &Progress::new())).unwrap();
	assert_eq!(recovered.len(), 1);
	assert_eq!(recovered[0].path, "notes.txt");
	assert_eq!(recovered[0].bytes, text_file());
}

#[test]
fn files_opened_in_other_tools_save_back_into_the_volume() {
	let scratch = Scratch::new("linked");
	let image = scratch.file("partition.bin", &volume_image());
	let disk = open(Origin::Image(image.clone()));
	let content = record(&disk, 0, None, "Content");
	let save = record(&disk, 0, Some(&content), "save.bin");
	let disk = Arc::new(Mutex::new(disk));
	let changes = Arc::new(AtomicU64::new(0));
	let file = VolumeFile::new(
		Arc::downgrade(&disk),
		Arc::clone(&changes),
		"partition.bin".to_owned(),
		(0, "Volume".to_owned()),
		"Content/save.bin".to_owned(),
		save,
		true,
	);

	assert_eq!(block_on(file.read_range(0..4)).unwrap(), &SAVE[..4]);
	let resigned = b"resigned package bytes".to_vec();
	block_on(file.write_back(resigned.clone())).unwrap();
	assert_eq!(file.len(), resigned.len() as u64);
	assert_eq!(block_on(file.read_range(0..file.len())).unwrap(), resigned);
	assert_eq!(changes.load(Ordering::Acquire), 1);

	drop(disk);
	let reopened = open(Origin::Image(image));
	let content = record(&reopened, 0, None, "Content");
	let saved = record(&reopened, 0, Some(&content), "save.bin");
	assert_eq!(block_on(reopened.read_file(0, &saved)).unwrap(), resigned);
	assert_eq!(block_on(file.write_back(b"late".to_vec())).unwrap_err().kind(), std::io::ErrorKind::NotConnected);
}

/// Creates the files of `layout` in `folder`, sparse, and formats its Storage partition.
fn usb_storage(folder: &Path, layout: UsbStorageLayout) {
	for extent in layout.file_extents() {
		let file = std::fs::File::create(folder.join(UsbStorageLayout::file_name(extent.index))).unwrap();
		file.set_len(extent.length.get()).unwrap();
	}

	let backend = block_on(Backend::open(&Origin::UsbStorage(FolderHandle::new(folder.to_owned())))).unwrap();
	let sink = backend.writer().unwrap();
	let storage = layout.partition_map().partition("Storage").unwrap().range();
	let options = FormatOptions::new(SerialNumber::new(7)).with_kind(PartitionKind::Alternate);
	block_on(Volume::format_async(&sink, storage, options)).unwrap();
	block_on(sink.commit()).unwrap();
}

#[test]
fn usb_storage_folder_reads_and_writes_across_its_files() {
	let scratch = Scratch::new("usb");
	let drive = scratch.0.join("Xbox360");
	std::fs::create_dir_all(&drive).unwrap();
	usb_storage(&drive, UsbStorageLayout::new(ByteCount::new(0x4000 * 8)).unwrap());
	let data: Vec<u8> = (0..0x6000u32).map(|index| index as u8).collect();
	let host = scratch.file("game.bin", &data);

	// The drive root opens as its Xbox360 folder.
	let mut disk = open(Origin::UsbStorage(FolderHandle::new(scratch.0.clone())));
	assert_eq!(disk.info().kind, Some(DeviceKind::UsbStorage));
	let storage = disk.info().partitions.iter().position(|partition| partition.name == "Storage").unwrap();
	assert_eq!(default_partition(disk.info()), Some(storage));

	edit(&mut disk, storage, Edit::AddFiles { directory: String::new(), files: vec![host] });

	let disk = open(Origin::UsbStorage(FolderHandle::new(drive)));
	let game = record(&disk, storage, None, "game.bin");
	assert_eq!(block_on(disk.read_file(storage, &game)).unwrap(), data);
}

#[test]
fn retail_disk_image_mounts_its_partitions_and_shows_partition1() {
	let scratch = Scratch::new("retail");
	let path = scratch.0.join("hdd.img");
	let partition1_start = xenon_disk::layout::RETAIL_PARTITION1_START.byte_offset().get();
	// Partition1 is the largest volume of a real disk, larger than SystemPartition.
	let length = partition1_start + 0x4000_0000;
	let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
	file.set_len(length).unwrap();
	let source = fatx::FileSource::new(file);
	let sectors = xenon_disk::SectorCount::from_bytes(ByteCount::new(length)).unwrap();
	let map = xenon_disk::layout::retail_hdd(xenon_disk::DiskSectors::whole(sectors)).unwrap();
	for name in ["SystemPartition", "Partition1"] {
		let range = map.partition(name).unwrap().range();
		let mut volume = Volume::format(&source, range, FormatOptions::new(SerialNumber::new(1))).unwrap();
		let now = Timestamp::from_fields(2010, 9, 9, 19, 0, 42).unwrap();
		volume
			.update(&source, Request::write_file(&format!("/{name}.txt"), SAVE, WriteMode::Replace, now).unwrap())
			.unwrap();
	}
	drop(source);

	let disk = open(Origin::Image(FileHandle::Native(NativeFile::new(path))));
	let info = disk.info();
	assert_eq!(info.kind, Some(DeviceKind::RetailHdd));
	let partition1 = info.partitions.iter().position(|partition| partition.name == "Partition1").unwrap();
	assert_eq!(default_partition(info), Some(partition1));
	let mounted: Vec<&str> = info
		.partitions
		.iter()
		.filter(|partition| partition.summary().is_some())
		.map(|partition| partition.name.as_str())
		.collect();
	assert_eq!(mounted, ["SystemPartition", "Partition1"]);
	assert_eq!(names(&disk, partition1, None), ["Partition1.txt"]);
}

#[test]
fn overlapping_devkit_table_makes_the_device_read_only() {
	use xenon_disk::DevkitEntry;
	use xenon_disk::DevkitSlot;
	use xenon_disk::DevkitTable;
	use xenon_disk::devkit::DEVKIT_TABLE_MINIMUM;
	use xenon_disk::units::Lba;
	use xenon_disk::units::SectorCount;

	let sectors = 0x1_0000u32;
	let mut table = DevkitTable::new(DEVKIT_TABLE_MINIMUM).unwrap();
	table.set(DevkitSlot::Partition1, Some(DevkitEntry { start: Lba::new(0x1000), count: SectorCount::new(0x4000) }));
	table.set(
		DevkitSlot::SystemPartition,
		Some(DevkitEntry { start: Lba::new(0x2000), count: SectorCount::new(0x4000) }),
	);
	let mut image = vec![0; sectors as usize * 512];
	let bytes = table.to_bytes();
	image[..bytes.len()].copy_from_slice(&bytes);

	let scratch = Scratch::new("devkit-overlap");
	let mut disk = open(Origin::Image(scratch.file("devkit.bin", &image)));
	assert!(disk.info().warnings.iter().any(|warning| matches!(warning, xenon_disk::DiskWarning::DevkitTable(_))));
	assert_eq!(disk.info().read_only, Some(ReadOnlyReason::LayoutWarnings));

	let refused = block_on(disk.edit(0, Edit::CreateDirectory { path: "New".to_owned() }, true, &Progress::new()));
	assert!(matches!(refused, Err(DiskError::ReadOnly(ReadOnlyReason::LayoutWarnings))));
}

#[test]
fn metadata_warnings_outside_the_partition_layout_keep_writes_allowed() {
	use xenon_disk::DevkitSlot;
	use xenon_disk::DevkitTableError;
	use xenon_disk::DiskWarning;

	use crate::tools::fatx::disk::makes_layout_unsafe;

	assert!(!makes_layout_unsafe(&DiskWarning::JoshVersion { version: 1, expected: 2 }));
	assert!(!makes_layout_unsafe(&DiskWarning::LogoDigestMismatch { expected: [0; 20], actual: [1; 20] }));
	assert!(makes_layout_unsafe(&DiskWarning::DevkitTable(DevkitTableError::Overlap {
		first: DevkitSlot::Partition1,
		second: DevkitSlot::SystemPartition,
	})));
}
