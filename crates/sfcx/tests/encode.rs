use sfcx::FlashImage;
use sfcx::FormatSelection;
use sfcx::encode::BlockEncoding;
use sfcx::encode::Reuse;
use sfcx::encode::encode_raw;
use sfcx::io::SliceSource;
use sfcx::raw::RAW_SECTOR_SIZE;
use sfcx::raw::SECTOR_DATA_SIZE;
use sfcx::raw::SPARE_SIZE;
use sfcx::raw::sector_ecc;

const BLOCK_SIZE: usize = 0x20000;
const PHYSICAL_BLOCKS: usize = 512;
const LOGICAL_BLOCKS: usize = 480;
const SLOT_SIZE: usize = 0x4000;
const SLOT_SECTORS: usize = SLOT_SIZE / SECTOR_DATA_SIZE;
const SECTORS_PER_BLOCK: usize = BLOCK_SIZE / SECTOR_DATA_SIZE;
/// Kernel reserved blocks, file system blocks in units of four, trailing reserved blocks.
const REGIONS: [u8; 3] = [10, 0x60, 4];
const FILE_SYSTEM_FIRST_BLOCK: usize = LOGICAL_BLOCKS - 4 - 0x60 * 4;
const FAT_FREE: u16 = 0x1ffe;
const FAT_END_OF_CHAIN: u16 = 0x1fff;

/// The console finds the file system of the newest root directory copy in an encoded image, and
/// the blocks the logical image does not change keep the reference's records.
#[test]
fn encoded_image_mounts_the_newest_root_directory() {
	let reference_logical = logical_with_empty_file_system();
	let reference = reference_raw(&reference_logical);

	// A file of two data blocks in the first two slots of the next block, then a root
	// directory copy that holds it in the slot after them.
	let mut logical = reference_logical.clone();
	let block = FILE_SYSTEM_FIRST_BLOCK + 1;
	let contents: Vec<u8> = (0..SLOT_SIZE + 0x100).map(|index| (index % 251) as u8).collect();
	logical[block * BLOCK_SIZE..block * BLOCK_SIZE + contents.len()].copy_from_slice(&contents);
	let mut root = empty_root();
	set_allocation(&mut root, 8, 9);
	set_allocation(&mut root, 9, FAT_END_OF_CHAIN);
	add_entry(&mut root, 0, b"file.bin", 8, contents.len() as u32);
	let root_offset = block * BLOCK_SIZE + 2 * SLOT_SIZE;
	logical[root_offset..root_offset + SLOT_SIZE].copy_from_slice(&root);

	let encoding = encode_raw(&reference, &logical, Reuse::UnchangedBlocks).unwrap();
	assert_eq!(encoding.warnings(), []);
	let encoding = encoding.ignore_warnings();
	assert_eq!(encoding.blocks()[FILE_SYSTEM_FIRST_BLOCK], BlockEncoding::Reused);
	let raw = encoding.raw();
	let reused = FILE_SYSTEM_FIRST_BLOCK * SECTORS_PER_BLOCK * RAW_SECTOR_SIZE;
	assert!(
		raw[reused..reused + BLOCK_SIZE / SECTOR_DATA_SIZE * RAW_SECTOR_SIZE]
			== reference[reused..reused + BLOCK_SIZE / SECTOR_DATA_SIZE * RAW_SECTOR_SIZE]
	);

	let source = SliceSource(raw);
	let image = FlashImage::open(&source, raw.len() as u64, FormatSelection::Auto).unwrap().deny_warnings().unwrap();
	let device = image.read(&source, 0..image.logical_size()).unwrap().deny_warnings().unwrap();
	assert!(device == logical, "the encoded image holds the logical image");
	let filesystem = image.filesystem(&source).unwrap().deny_warnings().unwrap();
	assert_eq!(filesystem.root_range().start, root_offset as u64);
	let entry = filesystem.find("file.bin").expect("the newest root directory copy is mounted");
	assert_eq!(image.read_file(&source, &filesystem, entry).unwrap().deny_warnings().unwrap(), contents);
}

/// Encoding without reuse leaves erased slots after a root directory copy erased, so the
/// console can still append to the block.
#[test]
fn slots_after_the_last_written_slot_stay_erased() {
	let logical = logical_with_empty_file_system();
	let reference = reference_raw(&logical);

	let encoding = encode_raw(&reference, &logical, Reuse::Nothing).unwrap().ignore_warnings();
	assert!(encoding.raw() == reference.as_slice(), "the reference is reproduced from its logical image");
	let first_slot = (FILE_SYSTEM_FIRST_BLOCK * SECTORS_PER_BLOCK + SLOT_SECTORS) * RAW_SECTOR_SIZE;
	let block_end = (FILE_SYSTEM_FIRST_BLOCK + 1) * SECTORS_PER_BLOCK * RAW_SECTOR_SIZE;
	assert!(encoding.raw()[first_slot..block_end].iter().all(|byte| *byte == 0xff));
}

/// Runs against a private raw NAND dump named by `SFCX_RAW_IMAGE`: decoding it and encoding the
/// logical image on it reproduces it. Encoding every block from its data reproduces every
/// sector outside the blocks of mobile files, whose metadata the logical image does not hold.
#[test]
#[ignore = "requires SFCX_RAW_IMAGE"]
fn raw_dump_round_trips() {
	const FIRST_MOBILE_BLOCK_TYPE: u8 = 49;

	let path = std::env::var_os("SFCX_RAW_IMAGE").expect("SFCX_RAW_IMAGE is set");
	let raw = std::fs::read(path).unwrap();
	let source = SliceSource(raw.as_slice());
	let image = FlashImage::open(&source, raw.len() as u64, FormatSelection::Auto).unwrap().deny_warnings().unwrap();
	let logical = image.read(&source, 0..image.logical_size()).unwrap().deny_warnings().unwrap();

	let reused = encode_raw(&raw, &logical, Reuse::UnchangedBlocks).unwrap().deny_warnings().unwrap();
	assert!(reused.raw() == raw.as_slice());

	let encoded = encode_raw(&raw, &logical, Reuse::Nothing).unwrap().deny_warnings().unwrap();
	let block_records = SECTORS_PER_BLOCK * RAW_SECTOR_SIZE;
	let mut mobile_blocks = 0;
	for (block, (expected, actual)) in raw.chunks(block_records).zip(encoded.raw().chunks(block_records)).enumerate() {
		if expected == actual {
			continue;
		}
		let block_type = expected
			.chunks(RAW_SECTOR_SIZE)
			.map(|record| &record[SECTOR_DATA_SIZE..])
			.find(|spare| spare.iter().any(|byte| *byte != 0xff))
			.map(|spare| spare[12] & 0x3f);
		assert!(
			block_type.is_some_and(|block_type| block_type >= FIRST_MOBILE_BLOCK_TYPE),
			"block {block:#x} of type {block_type:?} is not reproduced"
		);
		mobile_blocks += 1;
	}
	assert_ne!(mobile_blocks, 0);

	let source = SliceSource(encoded.raw());
	let image =
		FlashImage::open(&source, encoded.raw().len() as u64, FormatSelection::Auto).unwrap().deny_warnings().unwrap();
	assert!(image.read(&source, 0..image.logical_size()).unwrap().deny_warnings().unwrap() == logical);
}

/// A logical image with a boot region in block 0 and an empty root directory copy in the first
/// slot of the first file system block.
fn logical_with_empty_file_system() -> Vec<u8> {
	let mut logical = vec![0xffu8; LOGICAL_BLOCKS * BLOCK_SIZE];
	logical[..16].copy_from_slice(&header(*b"\xff\x4f", 0x8000, 0x8040));
	for (index, name) in [*b"SB", *b"SC", *b"SD", *b"SE"].into_iter().enumerate() {
		let offset = 0x8000 + index * 0x10;
		logical[offset..offset + 16].copy_from_slice(&header(name, 0, 0x10));
	}
	let root = FILE_SYSTEM_FIRST_BLOCK * BLOCK_SIZE;
	logical[root..root + SLOT_SIZE].copy_from_slice(&empty_root());
	logical
}

fn header(magic: [u8; 2], entry: u32, size: u32) -> [u8; 16] {
	let mut header = [0u8; 16];
	header[..2].copy_from_slice(&magic);
	header[8..12].copy_from_slice(&entry.to_be_bytes());
	header[12..].copy_from_slice(&size.to_be_bytes());
	header
}

/// The raw image of `logical` as the console writes it, without bad blocks: the two 4 KiB units
/// of the boot region that hold data with block type 0, the root directory copy with block type
/// 44, sequence number 1 and the flash regions, every other sector erased.
fn reference_raw(logical: &[u8]) -> Vec<u8> {
	let mut raw = vec![0xffu8; PHYSICAL_BLOCKS * SECTORS_PER_BLOCK * RAW_SECTOR_SIZE];
	for sector in (0..8).chain(0x40..0x48) {
		write_sector(&mut raw, logical, 0, sector, [0; 3], 0, 0);
	}
	for sector in 0..SLOT_SECTORS {
		write_sector(&mut raw, logical, FILE_SYSTEM_FIRST_BLOCK, sector, REGIONS, 44, 1);
	}
	raw
}

/// Writes sector `sector` of logical block `block` in the big-block spare layout.
fn write_sector(
	raw: &mut [u8],
	logical: &[u8],
	block: usize,
	sector: usize,
	regions: [u8; 3],
	block_type: u8,
	sequence: u8,
) {
	let offset = block * BLOCK_SIZE + sector * SECTOR_DATA_SIZE;
	let data: &[u8; SECTOR_DATA_SIZE] = logical[offset..offset + SECTOR_DATA_SIZE].try_into().unwrap();
	let mut spare = [0u8; SPARE_SIZE];
	spare[0] = 0xff;
	spare[1..3].copy_from_slice(&(block as u16).to_le_bytes());
	spare[5] = sequence;
	spare[7..10].copy_from_slice(&regions);
	spare[12] = block_type;
	let ecc = sector_ecc(data, &spare).get();
	spare[12..].copy_from_slice(&(u32::from(block_type) | ecc << 6).to_le_bytes());

	let record = (block * SECTORS_PER_BLOCK + sector) * RAW_SECTOR_SIZE;
	raw[record..record + SECTOR_DATA_SIZE].copy_from_slice(data);
	raw[record + SECTOR_DATA_SIZE..record + RAW_SECTOR_SIZE].copy_from_slice(&spare);
}

/// A root directory copy with every cluster free and no directory records: even pages hold the
/// allocation table, odd pages the directory.
fn empty_root() -> Vec<u8> {
	let mut root = vec![0u8; SLOT_SIZE];
	for cluster in 0..SLOT_SIZE / 0x400 * 0x100 {
		set_allocation(&mut root, cluster, FAT_FREE);
	}
	root
}

fn set_allocation(root: &mut [u8], cluster: usize, value: u16) {
	let offset = cluster / 0x100 * 0x400 + cluster % 0x100 * 2;
	root[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn add_entry(root: &mut [u8], index: usize, name: &[u8], start_cluster: u16, size: u32) {
	let offset = index / 16 * 0x400 + 0x200 + index % 16 * 0x20;
	let record = &mut root[offset..offset + 0x20];
	record[..name.len()].copy_from_slice(name);
	record[22..24].copy_from_slice(&start_cluster.to_be_bytes());
	record[24..28].copy_from_slice(&size.to_be_bytes());
}
