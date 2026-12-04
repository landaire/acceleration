//! A Games on Demand package written from a GDF image reads back as that image.

use gdf::test_image::Item;
use gdf::test_image::TestImage;
use svod::SliceDataFiles;
use svod::SvodFlags;
use svod::SvodLayout;
use svod::god::GodWriter;
use svod::god::GroupHashBlock;
use xcontent::ContentType;
use xcontent::DiscInfo;
use xcontent::FileSystem;
use xcontent::FileSystemKind;
use xcontent::HeaderImage;
use xcontent::Package;
use xcontent::PackageSigner;
use xcontent::RequiredMetadata;
use xcontent::XContentPackage;
use xcontent::XboxFilesystem;
use xcontent::xecrypt::ConsoleKind;
use xcontent::xecrypt::StrongSigningKey;
use xcontent::xecrypt::XContentVerification;
use xenon_io::MemorySource;
use xenon_io::SliceSource;
use xenon_types::MediaId;
use xenon_types::TitleId;

fn image() -> Vec<u8> {
	let mut image = TestImage::new();
	let media = image.directory(&[("intro.bik", Item::File(0x4_0123))]);
	image.root(&[("default.xex", Item::File(0x6000)), ("media", Item::Directory(media))]);

	image.finish()
}

/// The data files of a package of `image`, and its header signed with the devkit LIVE key.
fn god_package(image: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
	let mut writer = GodWriter::new(image.len() as u64).unwrap();
	let mut files: Vec<Vec<u8>> = (0..writer.data_file_count())
		.map(|file| vec![0; writer.data_file_len(svod::DataFileIndex(file)) as usize])
		.collect();
	let mut apply = |file: svod::DataFileIndex, offset: u64, bytes: &[u8]| {
		let offset = offset as usize;
		files[file.0 as usize][offset..offset + bytes.len()].copy_from_slice(bytes);
	};
	while let Some(range) = writer.next_group() {
		let data = &image[range.start as usize..range.end as usize];
		let hash_block = GroupHashBlock::of(data);
		for write in writer.push_group(data, &hash_block).unwrap() {
			apply(write.file, write.offset, &write.bytes);
		}
	}
	let finished = writer.finish().unwrap();
	for write in &finished.top_blocks {
		apply(write.file, write.offset, &write.bytes);
	}

	let required = RequiredMetadata {
		content_type: ContentType::GameOnDemand,
		title_id: TitleId(0x4D53_07E6),
		display_name: "Synthetic Game".to_owned(),
	};
	let mut header = HeaderImage::new(&required, FileSystemKind::Svod).unwrap();
	header.set_media_id(MediaId(0x1234_5678));
	header.set_title_name("Synthetic Game").unwrap();
	header.set_disc(DiscInfo { platform: 2, executable_type: 0, disc_number: 1, disc_count: 2 });
	header.set_svod_volume(&finished.volume);
	header.sign(&PackageSigner::Live(StrongSigningKey::builtin(ConsoleKind::Devkit))).unwrap();

	(header.as_bytes().to_vec(), files)
}

#[test]
fn games_on_demand_package_reads_back_as_the_image() {
	let image = image();
	let (header, files) = god_package(&image);

	let parsed = XContentPackage::parse(&header).unwrap();
	assert_eq!(parsed.verify_signature(&header).unwrap(), XContentVerification::Strong(ConsoleKind::Devkit));
	let metadata = &parsed.header.metadata;
	assert_eq!(metadata.content_type, ContentType::GameOnDemand);
	assert_eq!(metadata.title_id, TitleId(0x4D53_07E6));
	assert_eq!(metadata.media_id, MediaId(0x1234_5678));
	assert_eq!((metadata.disc_number, metadata.disc_in_set), (1, 2));
	assert_eq!(metadata.display_name[0].to_string(), "Synthetic Game");
	assert_eq!(metadata.data_file_count, 1);
	assert_eq!(metadata.data_file_combined_size, files[0].len() as u64);
	let FileSystem::Svod(descriptor) = &metadata.volume_descriptor else {
		panic!("the header describes an SVOD volume");
	};
	assert_eq!((descriptor.size, descriptor.flags, descriptor.data_block_offset), (0x24, 0, 0));
	assert_eq!(descriptor.data_block_count as usize, image.len().div_ceil(0x1000));
	let XboxFilesystem::Svod(volume) = parsed.inner_file_system else {
		panic!("the header describes an SVOD volume");
	};
	assert_eq!(volume.flags, SvodFlags::IMAGE);
	assert_eq!(volume.root_hash, svod::Sha1Digest::of(&files[0][..0x1000]));

	assert_reads_image(header, files, &image);
}

/// Opens the package of `header` and `files` and checks that its files read as those of `image`.
fn assert_reads_image(header: Vec<u8>, files: Vec<Vec<u8>>, image: &[u8]) {
	let XboxFilesystem::Svod(volume) = XContentPackage::parse(&header).unwrap().inner_file_system else {
		panic!("the header describes an SVOD volume");
	};
	let layout = SvodLayout::new(volume).unwrap();
	let data = SliceDataFiles::new(&layout, files).unwrap();
	let package = Package::open_svod(&MemorySource::new(header), &data).unwrap();
	let source = SliceSource(image);
	let volume = gdf::GdfVolume::open(&source, image.len() as u64).unwrap();
	for path in ["default.xex", "media/intro.bik"] {
		let entry = volume.find(&source, path).unwrap();
		let range = volume.image_range(entry.extent).unwrap();
		let mut contents = Vec::new();
		package.filesystem().read_file(&data, path, &mut contents).unwrap();
		assert_eq!(contents, image[range.start as usize..range.end as usize], "{path}");
	}
}

/// iso2god writes the header fields from a template, the data file count as a little-endian word
/// at 0x3A0 and the combined size in 0x100-byte units at 0x3A4, which read as the big-endian
/// fields at 0x39D and 0x3A1. A trimmed image's last data file runs on past the block count, to
/// the end of the image file.
#[test]
fn iso2god_packages_of_trimmed_images_open() {
	let image = image();
	let (header, mut files) = god_package(&image);
	let XboxFilesystem::Svod(volume) = XContentPackage::parse(&header).unwrap().inner_file_system else {
		panic!("the header describes an SVOD volume");
	};
	// Blocks of the untrimmed image after the used ones, and half a block at its end.
	files[0].extend_from_slice(&vec![0; 3 * 0x1000 + 0x800]);
	let size = files[0].len() as u64;

	let mut header = header;
	header[..4].copy_from_slice(b"LIVE");
	header[0x37D..0x391].copy_from_slice(&volume.root_hash.0);
	header[0x391] = 0;
	header[0x392..0x395].copy_from_slice(&volume.data_block_count.to_be_bytes()[1..]);
	header[0x395..0x397].copy_from_slice(&0u16.to_be_bytes());
	header[0x39D..0x3A9].fill(0);
	header[0x3A0..0x3A4].copy_from_slice(&1u32.to_le_bytes());
	header[0x3A4..0x3A8].copy_from_slice(&((size / 0x100) as u32).to_be_bytes());

	let parsed = XContentPackage::parse(&header).unwrap();
	assert_eq!(parsed.header.metadata.data_file_count, 1);
	assert_eq!(parsed.header.metadata.data_file_combined_size, size / 0x100 * 0x100);
	assert_reads_image(header, files, &image);
}
