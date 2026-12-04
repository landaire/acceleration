//! Cabinet XCPs built in the test: stored, MSZIP and LZX folders, plain and RC4 encrypted the
//! way xcp_dumper decrypts them.

use std::io;
use std::ops::Range;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use xcp::EntryIndex;
use xcp::PackageKey;
use xcp::Xcp;
use xcp::XcpError;
use xcp::XcpKind;
use xecrypt::symmetric::Rc4;
use xecrypt::symmetric::xe_crypt_hmac_sha;
use xenon_io::ReadAt;
use xenon_io::SliceSource;

const BLOCK: usize = 0x8000;
const STORED: u16 = 0;
const MSZIP: u16 = 1;
const LZX_32K: u16 = 3 | (15 << 8);

/// The reserves of a marketplace cabinet: the header reserve puts the folder table at 0x180, and
/// each folder carries the RC4_SHA header of its data.
const HEADER_RESERVE: u16 = 0x158;
const FOLDER_RESERVE: u8 = 0x1C;

struct FolderSpec {
	compression: u16,
	files: Vec<(&'static str, Vec<u8>)>,
}

/// Bytes with short and long repeats, so compression has something to find.
fn sample(len: usize, seed: u32) -> Vec<u8> {
	let words: [&[u8]; 6] = [b"xbox ", b"live ", b"marketplace ", b"content ", b"\x00\x01\x02", b"\n"];
	let mut state = seed;
	let mut data = Vec::with_capacity(len);
	while data.len() < len {
		state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
		data.extend_from_slice(words[(state >> 16) as usize % words.len()]);
		if state & 0xF == 0 {
			data.push((state >> 8) as u8);
		}
	}
	data.truncate(len);

	data
}

fn folders() -> Vec<FolderSpec> {
	vec![
		FolderSpec {
			compression: MSZIP,
			files: vec![("PACKAGE.000", sample(0x1_2345, 1)), ("dir\\small.bin", sample(17, 2)), ("empty", Vec::new())],
		},
		FolderSpec { compression: STORED, files: vec![("PACKAGE.001", sample(0x9000, 3))] },
		FolderSpec { compression: LZX_32K, files: vec![("PACKAGE.002", sample(0x1_0100, 4))] },
	]
}

fn checksum(bytes: &[u8], seed: u32) -> u32 {
	let (words, tail) = bytes.as_chunks::<4>();
	let mut sum = seed;
	for word in words {
		sum ^= u32::from_le_bytes(*word);
	}

	sum ^ tail.iter().fold(0u32, |value, &byte| (value << 8) | u32::from(byte))
}

/// The data blocks of one folder.
fn encode_folder(spec: &FolderSpec) -> (Vec<u8>, u16) {
	let contents: Vec<u8> = spec.files.iter().flat_map(|(_, data)| data.iter().copied()).collect();
	let mut lzx = lzxc::Encoder::new(lzxc::WindowSize::KB32);
	let mut blocks = Vec::new();
	let mut count = 0;
	for chunk in contents.chunks(BLOCK) {
		let payload = match spec.compression {
			STORED => chunk.to_vec(),
			MSZIP => [b"CK".as_slice(), &miniz_oxide::deflate::compress_to_vec(chunk, 6)].concat(),
			LZX_32K => lzx.encode_chunk(chunk),
			other => panic!("no encoder for compression {other}"),
		};
		let mut header = [0u8; 8];
		header[4..6].copy_from_slice(&(payload.len() as u16).to_le_bytes());
		header[6..8].copy_from_slice(&(chunk.len() as u16).to_le_bytes());
		let sum = checksum(&header[4..], checksum(&payload, 0));
		header[..4].copy_from_slice(&sum.to_le_bytes());
		blocks.extend_from_slice(&header);
		blocks.extend_from_slice(&payload);
		count += 1;
	}

	(blocks, count)
}

/// An RC4_SHA header for `plain`, with the checksum taken over the confounder and the data.
fn region_header(key: &[u8], confounder: [u8; 8], plain: &[u8]) -> [u8; 0x1C] {
	let checksum = xe_crypt_hmac_sha(key, &[confounder.as_slice(), plain].concat());
	let mut header = [0u8; 0x1C];
	header[..0x14].copy_from_slice(&checksum);
	header[0x14..].copy_from_slice(&confounder);

	header
}

fn encrypt(key: &[u8], header: &[u8; 0x1C], data: &mut [u8]) {
	let mut rc4 = Rc4::new(&xe_crypt_hmac_sha(key, &header[..0x14]));
	let mut confounder: [u8; 8] = header[0x14..].try_into().unwrap();
	rc4.apply(&mut confounder);
	rc4.apply(data);
}

/// A cabinet of `folders`, encrypted with `key` when given.
fn build(folders: &[FolderSpec], key: Option<&[u8]>) -> Vec<u8> {
	let reserve = key.is_some();
	let folder_entry = 8 + if reserve { usize::from(FOLDER_RESERVE) } else { 0 };
	let folders_offset = if reserve { 36 + 4 + usize::from(HEADER_RESERVE) } else { 36 };

	let mut file_table = Vec::new();
	let mut file_count = 0u16;
	for (index, folder) in folders.iter().enumerate() {
		let mut offset = 0u32;
		for (name, data) in &folder.files {
			file_table.extend_from_slice(&(data.len() as u32).to_le_bytes());
			file_table.extend_from_slice(&offset.to_le_bytes());
			file_table.extend_from_slice(&(index as u16).to_le_bytes());
			file_table.extend_from_slice(&[0x21, 0x5A, 0x00, 0x60, 0x20, 0x00]);
			file_table.extend_from_slice(name.as_bytes());
			file_table.push(0);
			offset += data.len() as u32;
			file_count += 1;
		}
	}

	let files_offset = folders_offset + folders.len() * folder_entry;
	let mut data_offset = files_offset + file_table.len();
	let mut folder_table = Vec::new();
	let mut data = Vec::new();
	let mut data_ranges = Vec::new();
	for (index, folder) in folders.iter().enumerate() {
		let (blocks, count) = encode_folder(folder);
		folder_table.extend_from_slice(&(data_offset as u32).to_le_bytes());
		folder_table.extend_from_slice(&count.to_le_bytes());
		folder_table.extend_from_slice(&folder.compression.to_le_bytes());
		if let Some(key) = key {
			folder_table.extend_from_slice(&region_header(key, [index as u8 + 0x10; 8], &blocks));
		}
		data_ranges.push(data_offset..data_offset + blocks.len());
		data_offset += blocks.len();
		data.extend_from_slice(&blocks);
	}

	let mut cabinet = Vec::new();
	cabinet.extend_from_slice(b"MSCF");
	cabinet.extend_from_slice(&0u32.to_le_bytes());
	cabinet.extend_from_slice(&(data_offset as u32).to_le_bytes());
	cabinet.extend_from_slice(&0u32.to_le_bytes());
	cabinet.extend_from_slice(&(files_offset as u32).to_le_bytes());
	cabinet.extend_from_slice(&0u32.to_le_bytes());
	cabinet.extend_from_slice(&0x0103u16.to_le_bytes());
	cabinet.extend_from_slice(&(folders.len() as u16).to_le_bytes());
	cabinet.extend_from_slice(&file_count.to_le_bytes());
	cabinet.extend_from_slice(&(if reserve { 4u16 } else { 0 }).to_le_bytes());
	cabinet.extend_from_slice(&0x1234u16.to_le_bytes());
	cabinet.extend_from_slice(&0u16.to_le_bytes());
	if reserve {
		cabinet.extend_from_slice(&HEADER_RESERVE.to_le_bytes());
		cabinet.extend_from_slice(&[FOLDER_RESERVE, 0]);
		cabinet.resize(folders_offset, 0);
	}
	cabinet.extend_from_slice(&folder_table);
	cabinet.extend_from_slice(&file_table);
	cabinet.extend_from_slice(&data);
	assert_eq!(cabinet.len(), data_offset);

	let Some(key) = key else {
		return cabinet;
	};

	let folders_header = region_header(key, [1; 8], &folder_table);
	let files_header = region_header(key, [2; 8], &file_table);
	cabinet[0x28..0x44].copy_from_slice(&folders_header);
	cabinet[0x44..0x60].copy_from_slice(&files_header);
	let header_header = region_header(key, [3; 8], &cabinet[..0x60]);
	cabinet[0x60..0x7C].copy_from_slice(&header_header);

	for (index, range) in data_ranges.into_iter().enumerate() {
		let entry = folders_offset + index * folder_entry;
		let header: [u8; 0x1C] = cabinet[entry + 8..entry + 8 + 0x1C].try_into().unwrap();
		encrypt(key, &header, &mut cabinet[range]);
	}
	encrypt(key, &files_header, &mut cabinet[files_offset..files_offset + file_table.len()]);
	encrypt(key, &folders_header, &mut cabinet[folders_offset..files_offset]);
	encrypt(key, &header_header, &mut cabinet[..0x60]);

	cabinet
}

fn extract(xcp: &Xcp, archive: &[u8], entries: impl IntoIterator<Item = EntryIndex>) -> Vec<Vec<u8>> {
	let mut contents = vec![Vec::new(); xcp.entries().len()];
	xcp.read_entries(&SliceSource(archive), entries, |chunk| {
		let file = &mut contents[chunk.entry.0];
		assert_eq!(chunk.offset, file.len() as u64, "chunks of a file arrive in order");
		file.extend_from_slice(chunk.data);
	})
	.unwrap();

	contents
}

fn expected() -> Vec<(&'static str, Vec<u8>)> {
	folders().into_iter().flat_map(|folder| folder.files).collect()
}

fn assert_extracts(xcp: &Xcp, archive: &[u8]) {
	let paths: Vec<&str> = xcp.entries().iter().map(|entry| entry.path()).collect();
	assert_eq!(paths, ["PACKAGE.000", "dir/small.bin", "empty", "PACKAGE.001", "PACKAGE.002"]);

	let contents = extract(xcp, archive, (0..xcp.entries().len()).map(EntryIndex));
	for ((name, data), extracted) in expected().iter().zip(&contents) {
		assert!(extracted == data, "{name} extracts to its contents");
	}

	let only_small = extract(xcp, archive, [EntryIndex(1)]);
	assert_eq!(only_small[1], expected()[1].1);
	assert!(only_small[0].is_empty() && only_small[3].is_empty());
}

#[test]
fn plain_cabinets_extract_every_compression() {
	let archive = build(&folders(), None);
	let xcp = Xcp::open(&SliceSource(&archive), archive.len() as u64, None).unwrap();

	assert_eq!(xcp.kind(), XcpKind::Cabinet { encrypted: false });
	assert_extracts(&xcp, &archive);
}

#[test]
fn encrypted_cabinets_decrypt_with_the_package_key() {
	let key = PackageKey::from_hex("00112233445566778899AABBCCDDEEFF").unwrap();
	let archive = build(&folders(), Some(key.as_bytes()));
	let xcp = Xcp::open(&SliceSource(&archive), archive.len() as u64, Some(&key)).unwrap();

	assert_eq!(xcp.kind(), XcpKind::Cabinet { encrypted: true });
	assert_extracts(&xcp, &archive);
}

#[test]
fn encrypted_cabinets_need_the_right_key() {
	let key = PackageKey::from_hex("00112233445566778899AABBCCDDEEFF").unwrap();
	let archive = build(&folders(), Some(key.as_bytes()));
	let source = SliceSource(&archive);
	let len = archive.len() as u64;

	assert!(matches!(Xcp::open(&source, len, None), Err(XcpError::KeyRequired)));
	let wrong = PackageKey::from_hex("FFEEDDCCBBAA99887766554433221100").unwrap();
	assert!(matches!(Xcp::open(&source, len, Some(&wrong)), Err(XcpError::WrongKey)));
}

#[test]
fn corrupt_blocks_fail_their_checksum() {
	let mut archive = build(&folders(), None);
	let len = archive.len();
	archive[len - 10] ^= 0xFF;
	let xcp = Xcp::open(&SliceSource(&archive), len as u64, None).unwrap();

	let result = xcp.read_entries(&SliceSource(&archive), [EntryIndex(4)], |_| {});
	assert!(matches!(result, Err(XcpError::Checksum { folder: xcp::FolderIndex(2), .. })), "{result:?}");
}

/// The folder table of an unreserved cabinet starts right after the 36-byte header.
fn folder_entry(index: usize) -> usize {
	36 + index * 8
}

#[test]
fn oversized_lzx_windows_are_refused_when_opening() {
	let mut archive = build(&folders(), None);
	let kind = folder_entry(2) + 6;
	archive[kind..kind + 2].copy_from_slice(&(3u16 | (25 << 8)).to_le_bytes());

	let result = Xcp::open(&SliceSource(&archive), archive.len() as u64, None);
	assert!(matches!(result, Err(XcpError::LzxWindow { folder: xcp::FolderIndex(2), window_bits: 25 })), "{result:?}");
}

#[test]
fn mszip_blocks_that_run_past_their_declared_size_are_refused() {
	let mut archive = build(&folders(), None);
	let entry = folder_entry(0);
	let block = u32::from_le_bytes(archive[entry..entry + 4].try_into().unwrap()) as usize;
	// No checksum, and a declared size far below what the block decodes to.
	archive[block..block + 4].fill(0);
	archive[block + 6..block + 8].copy_from_slice(&100u16.to_le_bytes());
	let xcp = Xcp::open(&SliceSource(&archive), archive.len() as u64, None).unwrap();

	let result = xcp.read_entries(&SliceSource(&archive), [EntryIndex(0)], |_| {});
	assert!(matches!(result, Err(XcpError::MsZip { folder: xcp::FolderIndex(0), block: 0 })), "{result:?}");
}

/// A 4 GiB source holding `data` and zeros after it, recording the largest read.
struct Sparse {
	data: Vec<u8>,
	largest: AtomicU64,
}

impl ReadAt for Sparse {
	fn read_at(&self, _: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		self.largest.fetch_max(range.end - range.start, Ordering::Relaxed);
		let mut bytes = vec![0; (range.end - range.start) as usize];
		let start = (range.start as usize).min(self.data.len());
		let end = (range.end as usize).min(self.data.len());
		bytes[..end - start].copy_from_slice(&self.data[start..end]);
		Ok(bytes)
	}
}

#[test]
fn a_far_away_first_data_block_does_not_widen_the_file_table_read() {
	let mut archive = build(&folders(), None);
	for index in 0..3 {
		let entry = folder_entry(index);
		archive[entry..entry + 4].copy_from_slice(&0xF000_0000u32.to_le_bytes());
	}
	let source = Sparse { data: archive, largest: AtomicU64::new(0) };

	let xcp = Xcp::open(&source, 0x1_0000_0000, None).unwrap();
	assert_eq!(xcp.entries().len(), 5);
	let largest = source.largest.load(Ordering::Relaxed);
	assert!(largest <= 0x1000, "the largest read was {largest:#x} bytes");
}
