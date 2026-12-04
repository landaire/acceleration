//! A retail Games on Demand package installed by a console: the Internet Explorer app, title
//! 0x58480880, LIVE-signed by Microsoft. Its header is `ie_god.header` and its data file
//! `ie_god.data0000`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Serialize;
use svod::DataFileIndex;
use svod::SingleDataFile;
use svod::SliceDataFiles;
use svod::SvodFlags;
use svod::SvodLayout;
use svod::god::GROUP_SIZE;
use xcontent::FileSystem;
use xcontent::Package;
use xcontent::PackageSigner;
use xcontent::Svod;
use xcontent::XContentPackage;
use xcontent::XboxFilesystem;
use xcontent::xecrypt::ConsoleKind;
use xcontent::xecrypt::ConsoleSigningKey;
use xcontent::xecrypt::XContentSignatureType;
use xcontent::xecrypt::XContentVerification;
use xcontent::xecrypt::keyvault::KeyVault;
use xenon_io::Access;
use xenon_io::MemorySource;
use xenon_io::ReadAt;
use xenon_types::TitleId;

/// Cargo and Buck2 set CARGO_MANIFEST_DIR when they run a test, Buck2 relative to the project
/// root, where its tests run.
fn manifest_path(path: &str) -> PathBuf {
	let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("the test runner sets CARGO_MANIFEST_DIR");
	PathBuf::from(manifest_dir).join(path)
}

fn read(path: &str) -> Vec<u8> {
	let path = manifest_path(path);
	std::fs::read(&path).unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

fn header() -> Vec<u8> {
	read("tests/fixtures/ie_god.header")
}

fn data() -> Vec<u8> {
	read("tests/fixtures/ie_god.data0000")
}

fn layout(header: &[u8]) -> SvodLayout {
	let XboxFilesystem::Svod(volume) = XContentPackage::parse(header).unwrap().inner_file_system else {
		panic!("the header describes an SVOD volume");
	};

	SvodLayout::new(volume).unwrap()
}

/// Checks every block of the hash tree: the top hash block of each data file against the root
/// hash, each group hash block against its top hash block, and each data block against its
/// group hash block.
fn check_hash_tree(layout: &SvodLayout, files: &[Vec<u8>]) {
	let data = SliceDataFiles::new(layout, files.to_vec()).unwrap();
	let bytes = |run: svod::layout::DataRun| data.read_at(&run.file, run.range).unwrap().as_ref().to_vec();

	let tops: Vec<Vec<u8>> = layout.data_files().map(|file| bytes(layout.top_hash_block_of(file))).collect();
	let digests = svod::check::check_top_blocks(layout, &tops).unwrap();
	for (group, expected) in (0..layout.group_count()).zip(digests) {
		let start = group * GROUP_SIZE;
		let data_run = layout.run(start, GROUP_SIZE.min(layout.data_len() - start)).unwrap();
		svod::check::check_group(group, expected, &bytes(layout.group_hash_block(group)), &bytes(data_run)).unwrap();
	}
}

fn all_files<A: Access>(package: &Package<Svod, A>, data: &SingleDataFile<MemorySource>) -> BTreeMap<String, Vec<u8>> {
	let filesystem = package.filesystem();
	filesystem
		.entries()
		.into_iter()
		.filter(|entry| !entry.is_directory())
		.map(|entry| {
			let mut contents = Vec::new();
			filesystem.read_file(data, &entry.path, &mut contents).unwrap();
			(entry.path, contents)
		})
		.collect()
}

/// The volume fields as the header stores them and the layout they select.
#[derive(Serialize)]
struct Volume<'a> {
	descriptor: &'a xcontent::SvodVolumeDescriptor,
	data_file_count: u32,
	data_file_combined_size: u64,
	layout: SvodLayout,
	group_count: u64,
	data_file_len: u64,
	descriptor_offset: u64,
	first_image_block_offset: u64,
}

#[test]
fn volume_descriptor_and_layout() {
	let header = header();
	let parsed = XContentPackage::parse(&header).unwrap();
	let metadata = &parsed.header.metadata;
	let FileSystem::Svod(descriptor) = &metadata.volume_descriptor else {
		panic!("the header describes an SVOD volume");
	};
	let layout = layout(&header);

	assert_eq!(layout.flags(), SvodFlags::DESCRIPTOR_THEN_IMAGE);
	assert_eq!(layout.data_file_len(DataFileIndex(0)), data().len() as u64);
	assert!(layout.supports_commits());
	let image_start = layout.data_block_offset() * svod::layout::BLOCK_SIZE;
	let volume = Volume {
		descriptor,
		data_file_count: metadata.data_file_count,
		data_file_combined_size: metadata.data_file_combined_size,
		layout,
		group_count: layout.group_count(),
		data_file_len: layout.data_file_len(DataFileIndex(0)),
		descriptor_offset: layout.descriptor_offset().unwrap(),
		first_image_block_offset: layout.data_offset(image_start).unwrap(),
	};
	insta::assert_json_snapshot!(volume);
}

#[test]
fn file_listing() {
	let header = header();
	let data = SingleDataFile(MemorySource::new(data()));
	let package = Package::open_svod(&MemorySource::new(header), &data).unwrap();

	insta::assert_json_snapshot!(package.filesystem().entries());
}

#[test]
fn hash_tree_is_intact() {
	let header = header();
	check_hash_tree(&layout(&header), &[data()]);
}

#[test]
fn header_carries_a_retail_live_signature() {
	let header = header();
	let parsed = XContentPackage::parse(&header).unwrap();

	assert_eq!(parsed.header.signature_type, XContentSignatureType::Live);
	assert_eq!(parsed.verify_signature(&header).unwrap(), XContentVerification::Strong(ConsoleKind::Retail));
}

#[test]
fn default_xex_parses() {
	let data = SingleDataFile(MemorySource::new(data()));
	let package = Package::open_svod(&MemorySource::new(header()), &data).unwrap();
	let mut xex = Vec::new();
	package.filesystem().read_file(&data, "default.xex", &mut xex).unwrap();

	let xex = xex2::Xex2::parse(&xex).unwrap();
	let execution = xex.header.execution_info().expect("default.xex has execution info");
	assert_eq!(execution.title_id, TitleId(0x5848_0880));
}

/// A title name edited and committed, signed as CON with the console key of a keyvault, as a
/// resigner does: the hash tree still holds and the files read as before.
#[test]
fn title_name_commit_resigns_as_con() {
	let original_data = data();
	let header_file = MemorySource::growable(header());
	let data_file = SingleDataFile(MemorySource::growable(original_data.clone()));
	let mut package = Package::open_svod(&header_file, &data_file).unwrap().into_writable();
	let files = all_files(&package, &data_file);

	let keyvault = KeyVault::parse(read("../xecrypt/tests/fixtures/kv_le_fluffie.bin")).unwrap();
	let signer = PackageSigner::Console(Box::new(ConsoleSigningKey::from_keyvault(&keyvault).unwrap()));
	package.header_mut().set_title_name("Internet Explorer (resigned)").unwrap();
	package.commit(&header_file, &data_file, &signer).unwrap();

	let header = header_file.to_vec();
	let parsed = XContentPackage::parse(&header).unwrap();
	assert_eq!(parsed.header.signature_type, XContentSignatureType::Console);
	let verification = parsed.verify_signature(&header).unwrap();
	assert!(verification.is_verified(), "{verification:?}");
	assert_eq!(parsed.header.metadata.title_name, "Internet Explorer (resigned)");
	let committed_data = data_file.0.to_vec();
	assert_eq!(committed_data, original_data);
	check_hash_tree(&layout(&header), &[committed_data]);
	let reopened = Package::open_svod(&header_file, &data_file).unwrap();
	assert_eq!(all_files(&reopened, &data_file), files);
}
