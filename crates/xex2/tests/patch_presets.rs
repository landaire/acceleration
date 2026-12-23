//! Each restriction removal and format change of `xex2 patch` on a synthetic
//! module: the output parses with the field changed, and its headers and
//! image verify as the console checks them.

use xenon_types::Sha1Hash;
use xenon_types::Version;
use xenon_types::VirtualAddress;
use xex2::Xex2;
use xex2::builder::BoundingPath;
use xex2::builder::EncryptionTarget;
use xex2::builder::Xex2Builder;
use xex2::header::CompressionType;
use xex2::header::EncryptionType;
use xex2::imports::ImportLibrary;
use xex2::opt::AllowedMediaTypes;
use xex2::opt::ImageFlags;
use xex2::rebuild::Rebuilder;
use xex2::writer::RemoveLimits;
use xex2::writer::TargetCompression;
use xex2::writer::TargetEncryption;
use xex2::writer::TargetMachine;

const MEDIA_ID: [u8; 16] = [0xAB; 16];
const RESTRICTED_FLAGS: ImageFlags =
	ImageFlags::FEATURE_CHECK.union(ImageFlags::OWNERSHIP_CHECK).union(ImageFlags::REVOCATION_SALT);

fn image() -> Vec<u8> {
	let mut pe: Vec<u8> = (0..0x2_0000u32).map(|i| (i % 251) as u8).collect();
	pe[..0x200].fill(0);
	pe[..2].copy_from_slice(b"MZ");
	pe
}

/// A compressed, encrypted module with every restriction the presets remove.
fn restricted() -> Vec<u8> {
	let library_version = Version { major: 2, minor: 0, build: 17559, revision: 0 };
	let imports = vec![ImportLibrary {
		name: "xboxkrnl.exe".to_owned(),
		digest: Sha1Hash::ZERO,
		import_id: 0,
		version: library_version,
		version_min: library_version,
		records: Vec::new(),
	}];
	let built = Xex2Builder::new(image())
		.image_flags(RESTRICTED_FLAGS)
		.bounding_path(BoundingPath::new(r"\Device\Harddisk0\Partition1\default.xex").unwrap())
		.imports(imports)
		.entry_point(VirtualAddress(0x8200_1000))
		.compress()
		.encrypt(EncryptionTarget::Devkit)
		.build()
		.unwrap();

	rebuild(&built, |rebuilder| {
		rebuilder.set_game_regions(0xFF).set_allowed_media(AllowedMediaTypes::DVD_X2).set_media_id(MEDIA_ID)
	})
}

fn rebuild(source: &[u8], configure: impl FnOnce(Rebuilder<'_>) -> Rebuilder<'_>) -> Vec<u8> {
	let mut out = Vec::new();
	configure(Xex2::parse(source).unwrap().rebuild(source)).write_to(&mut out).unwrap();
	out
}

/// Parses `data` and checks it as the console would load it.
fn verified(data: &[u8]) -> Xex2 {
	let xex = Xex2::parse(data).unwrap();
	assert_eq!(xex2::hashes::verify_headers(data, &xex).unwrap(), TargetMachine::Devkit);
	assert_eq!(xex.extract_basefile(data).unwrap(), image());
	xex
}

fn removing(limits: RemoveLimits) -> Xex2 {
	let source = restricted();
	let patched = rebuild(&source, |rebuilder| rebuilder.remove_limits(limits));
	verified(&patched)
}

#[test]
fn the_restricted_module_verifies() {
	let xex = verified(&restricted());

	let info = &xex.security_info.image_info;
	assert!(info.image_flags.contains(RESTRICTED_FLAGS));
	assert_eq!(info.game_regions, 0xFF);
	assert_eq!(info.allowed_media_types, AllowedMediaTypes::DVD_X2);
	assert_eq!(info.media_id, MEDIA_ID);
}

#[test]
fn all_region() {
	let xex = removing(RemoveLimits { region: true, ..Default::default() });
	assert_eq!(xex.security_info.image_info.game_regions, u32::MAX);
}

#[test]
fn all_media() {
	let xex = removing(RemoveLimits { media: true, ..Default::default() });
	assert_eq!(xex.security_info.image_info.allowed_media_types.bits(), u32::MAX);
}

#[test]
fn zero_media_id() {
	let xex = removing(RemoveLimits { zero_media_id: true, ..Default::default() });
	assert_eq!(xex.security_info.image_info.media_id, [0; 16]);
}

#[test]
fn keyvault_restrictions() {
	let xex = removing(RemoveLimits { keyvault_privileges: true, signed_keyvault_only: true, ..Default::default() });
	let flags = xex.security_info.image_info.image_flags;
	assert!(!flags.intersects(ImageFlags::FEATURE_CHECK | ImageFlags::OWNERSHIP_CHECK));
	assert!(flags.contains(ImageFlags::REVOCATION_SALT));
}

#[test]
fn revocation_check() {
	let xex = removing(RemoveLimits { revocation_check: true, ..Default::default() });
	let flags = xex.security_info.image_info.image_flags;
	assert!(!flags.contains(ImageFlags::REVOCATION_SALT));
	assert!(flags.contains(ImageFlags::FEATURE_CHECK | ImageFlags::OWNERSHIP_CHECK));
}

#[test]
fn minimum_library_versions() {
	let xex = removing(RemoveLimits { library_versions: true, ..Default::default() });
	let table = xex.header.import_table().unwrap();
	assert_eq!(u32::from(table.libraries[0].version_min), 0);
	assert_eq!(
		xex2::hashes::compute_import_table_hash(&xex.header),
		Some(xex.security_info.image_info.import_table_hash)
	);
}

#[test]
fn module_version() {
	let version = Version { major: 1, minor: 2, build: 3, revision: 4 };
	let source = restricted();
	let base_version = Version { revision: 5, ..version };
	let patched = rebuild(&source, |rebuilder| rebuilder.set_version(version).set_base_version(base_version));

	let info = verified(&patched).header.execution_info().unwrap();
	assert_eq!((info.version, info.base_version), (version, base_version));
}

#[test]
fn bounding_path() {
	let xex = removing(RemoveLimits { bounding_path: true, ..Default::default() });
	assert_eq!(xex.header.bounding_path(), None);
}

#[test]
fn every_limit_at_once() {
	let xex = removing(RemoveLimits::all());
	let info = &xex.security_info.image_info;
	assert!(!info.image_flags.intersects(RESTRICTED_FLAGS));
	assert_eq!(info.game_regions, u32::MAX);
	assert_eq!(info.media_id, [0; 16]);
}

#[test]
fn remove_encryption_and_compression() {
	let source = restricted();
	let patched = rebuild(&source, |rebuilder| {
		rebuilder.target_encryption(TargetEncryption::Decrypted).target_compression(TargetCompression::Uncompressed)
	});

	let format = verified(&patched).header.file_format_info().unwrap();
	assert_eq!(format.encryption_type, EncryptionType::None);
	assert_eq!(format.compression_type, CompressionType::None);
	assert_eq!(&patched[Xex2::parse(&patched).unwrap().header.data_offset as usize..], image().as_slice());
}

#[test]
fn encrypt_and_compress() {
	let source = restricted();
	let plain = rebuild(&source, |rebuilder| {
		rebuilder.target_encryption(TargetEncryption::Decrypted).target_compression(TargetCompression::Uncompressed)
	});
	let patched = rebuild(&plain, |rebuilder| {
		rebuilder.target_encryption(TargetEncryption::Encrypted).target_compression(TargetCompression::Normal)
	});

	let format = verified(&patched).header.file_format_info().unwrap();
	assert_eq!(format.encryption_type, EncryptionType::Normal);
	assert_eq!(format.compression_type, CompressionType::Normal);
}

#[test]
fn make_retail_rewraps_the_file_key() {
	let source = restricted();
	let patched = rebuild(&source, |rebuilder| rebuilder.target_machine(TargetMachine::Retail));

	let before = Xex2::parse(&source).unwrap();
	let after = Xex2::parse(&patched).unwrap();
	assert_ne!(after.security_info.image_info.file_key, before.security_info.image_info.file_key);
	assert_eq!(after.extract_basefile_unchecked(&patched, TargetMachine::Retail).unwrap(), image());
}

/// Tools sign a file for retail consoles with the development key, so the
/// signature does not name the master key of its file key.
#[test]
fn retail_file_with_development_signature_can_be_rebuilt_again() {
	let retail = rebuild(&restricted(), |rebuilder| rebuilder.target_machine(TargetMachine::Retail));
	assert_eq!(Xex2::parse(&retail).unwrap().file_key_machine(&retail).unwrap(), Some(TargetMachine::Retail));

	let decrypted = rebuild(&retail, |rebuilder| rebuilder.target_encryption(TargetEncryption::Decrypted));
	assert!(verified(&decrypted).extract_basefile(&decrypted).unwrap() == image());

	let decompressed = rebuild(&retail, |rebuilder| rebuilder.target_compression(TargetCompression::Uncompressed));
	assert!(verified(&decompressed).extract_basefile(&decompressed).unwrap() == image());

	let devkit = rebuild(&retail, |rebuilder| rebuilder.target_machine(TargetMachine::Devkit));
	let xex = verified(&devkit);
	assert_eq!(xex.file_key_machine(&devkit).unwrap(), Some(TargetMachine::Devkit));
	assert!(xex.extract_basefile(&devkit).unwrap() == image());
}
