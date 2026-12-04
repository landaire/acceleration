//! A real compressed XCP: the Internet Explorer app (title 58480880), a free download from the
//! Xbox Live Marketplace.

use std::io;
use std::ops::Range;

use svod::DataFileIndex;
use xcp::EntryIndex;
use xcp::Xcp;
use xcp::XcpError;
use xenon_io::ReadAt;
use xenon_io::SliceSource;

const SAMPLE: &[u8] = include_bytes!("fixtures/internet-explorer.xcp");

struct DataFiles(Vec<Vec<u8>>);

impl ReadAt<DataFileIndex> for DataFiles {
	fn read_at(&self, file: &DataFileIndex, range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		let data = &self.0[file.0 as usize];
		data.get(range.start as usize..range.end as usize)
			.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "past the data file"))
	}
}

fn open() -> Xcp {
	futures::executor::block_on(Xcp::open_async(&SliceSource(SAMPLE), SAMPLE.len() as u64, None)).unwrap()
}

#[test]
fn lists_the_header_and_data_files() {
	let xcp = open();

	insta::assert_debug_snapshot!((xcp.kind(), xcp.layout(), xcp.entries()));
}

#[test]
fn extracts_an_svod_package_that_opens() {
	let xcp = open();
	let mut files = vec![Vec::new(); xcp.entries().len()];
	xcp.read_entries(&SliceSource(SAMPLE), (0..files.len()).map(EntryIndex), |chunk| {
		files[chunk.entry.0].extend_from_slice(chunk.data);
	})
	.unwrap();
	for (entry, file) in xcp.entries().iter().zip(&files) {
		assert_eq!(file.len() as u64, entry.len(), "{} has its listed length", entry.path());
	}

	let header = files.remove(0);
	let package = xcontent::Package::open_svod(&SliceSource(&header), &DataFiles(files)).unwrap();
	let listing: Vec<(String, u64)> =
		package.filesystem().entries().into_iter().map(|entry| (entry.path, entry.len)).collect();

	insta::assert_debug_snapshot!(listing);
}

#[test]
fn a_cut_download_reports_the_missing_bytes() {
	let cut = &SAMPLE[..SAMPLE.len() / 2];
	let xcp = Xcp::open(&SliceSource(cut), cut.len() as u64, None).unwrap();

	let result = xcp.read_entries(&SliceSource(cut), (0..xcp.entries().len()).map(EntryIndex), |_| {});
	assert!(matches!(result, Err(XcpError::StreamEnded { expected: 0xD1000, .. })), "{result:?}");
}

#[test]
fn a_header_declaring_too_many_data_files_is_refused() {
	const DATA_FILE_COUNT: usize = 0x39D;

	let package = miniz_oxide::inflate::decompress_to_vec_zlib(SAMPLE).unwrap();
	let mut header = package[..0xB000].to_vec();
	header[DATA_FILE_COUNT..DATA_FILE_COUNT + 4].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
	header[DATA_FILE_COUNT + 4..DATA_FILE_COUNT + 12].copy_from_slice(&(0xFFFF_FFFFu64 * 0xA29_0000).to_be_bytes());
	let archive = miniz_oxide::deflate::compress_to_vec_zlib(&header, 6);

	let result = Xcp::open(&SliceSource(&archive), archive.len() as u64, None);
	assert!(matches!(result, Err(XcpError::Volume(_))), "{result:?}");
}
