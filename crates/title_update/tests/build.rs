//! Updates built from synthetic executables, opened with the package and header
//! readers and applied to the original executables again. The header fields and
//! the file layout expected are those of published title updates.

use stfs::header::InstallerMeta;
use stfs::header::XContentHeader;
use title_update::Executable;
use title_update::ExecutableName;
use title_update::ModuleUpdate;
use title_update::Role;
use title_update::TitleUpdate;
use title_update::TitleUpdateError;
use title_update::TitleUpdateOptions;
use title_update::UpdateNumber;
use xcontent::InstallerType;
use xcontent::Package;
use xcontent::XContentPackage;
use xcontent::xecrypt::ConsoleKind;
use xcontent::xecrypt::StrongSigningKey;
use xcontent::xecrypt::XContentSignatureType;
use xenon_io::SliceSource;
use xenon_types::MediaId;
use xenon_types::TitleId;
use xenon_types::Version;
use xex2::Xex2;
use xex2::builder::EncryptionTarget;
use xex2::builder::Xex2Builder;
use xex2::delta::FILE_HEADER_LIMIT;
use xex2::delta::apply_delta_patch_for;
use xex2::opt::ModuleFlags;
use xex2::writer::TargetCompression;
use xex2::writer::TargetEncryption;
use xex2::writer::TargetMachine;

const TITLE_ID: TitleId = TitleId(0x4D53_07E6);
const MEDIA_ID: MediaId = MediaId(0x1234_5678);
const BASE: Version = version(0, 2);

const fn version(build: u16, revision: u16) -> Version {
	Version { major: 0, minor: 0, build, revision }
}

fn image(seed: u8) -> Vec<u8> {
	let mut image: Vec<u8> = (0..0x2_0000usize).map(|i| (i * 7 + i / 251) as u8).collect();
	image[..0x200].fill(0);
	image[..2].copy_from_slice(b"MZ");
	image[0x9000..0x9400].fill(seed);
	image
}

fn builder(image: Vec<u8>, version: Version) -> Xex2Builder {
	Xex2Builder::new(image).title_id(TITLE_ID).media_id(MEDIA_ID).version(version).base_version(BASE)
}

/// A retail-keyed, compressed executable.
fn original() -> Vec<u8> {
	builder(image(0x11), BASE).encrypt(EncryptionTarget::Retail).compress().build().unwrap()
}

/// `xex` stored unencrypted and uncompressed.
fn plain(xex: &[u8]) -> Vec<u8> {
	let mut out = Vec::new();
	Xex2::parse(xex)
		.unwrap()
		.rebuild(xex)
		.target_encryption(TargetEncryption::Decrypted)
		.target_compression(TargetCompression::Uncompressed)
		.write_to(&mut out)
		.unwrap();
	out
}

/// An unencrypted, uncompressed development build of `version`.
fn updated(version: Version) -> Vec<u8> {
	plain(&builder(image(0x22), version).encrypt(EncryptionTarget::Devkit).compress().build().unwrap())
}

/// `xex` as disc `number` of `count`, signed again.
fn on_disc(xex: &[u8], number: u8, count: u8) -> Vec<u8> {
	const DISC: usize = 0x12;

	let mut out = xex.to_vec();
	let parsed = Xex2::parse(xex).unwrap();
	let info = parsed.header.optional_header_source_range(xex, xex2::header::OptionalHeaderKey::ExecutionInfo).unwrap();
	let at = info.as_range().start + DISC;
	out[at..at + 2].copy_from_slice(&[number, count]);
	// Setting the version hashes and signs the headers.
	let version = parsed.header.execution_info().unwrap().version;
	let mut signed = Vec::new();
	Xex2::parse(&out).unwrap().rebuild(&out).set_version(version).write_to(&mut signed).unwrap();
	signed
}

fn module<'a>(original: &'a [u8], updated: Option<&'a [u8]>) -> ModuleUpdate<'a> {
	ModuleUpdate { name: ExecutableName::default(), original, updated }
}

fn options(number: u16) -> TitleUpdateOptions {
	TitleUpdateOptions {
		number: UpdateNumber::new(number).unwrap(),
		console: TargetMachine::Retail,
		title_name: Some("Example".to_owned()),
		title_image: None,
		time_stamp: None,
	}
}

fn build(modules: &[ModuleUpdate<'_>], options: &TitleUpdateOptions) -> Result<TitleUpdate, TitleUpdateError> {
	title_update::build(modules, options, &StrongSigningKey::builtin(ConsoleKind::Devkit))
}

/// Applies the patch at `path` in the package to `original` as `console` does,
/// and returns the version and image of the module it produces.
fn install(original: &[u8], update: &TitleUpdate, path: &str, console: TargetMachine) -> (Version, Vec<u8>) {
	let source = SliceSource(update.package.as_slice());
	let package = Package::open_stfs(&source).unwrap();
	package.verify(&source).unwrap();
	let patch = package.filesystem().read_file(&source, path).unwrap();
	let module = apply_delta_patch_for(original, &patch, FILE_HEADER_LIMIT, console).unwrap();
	let info = module.xex().unwrap().header.execution_info().unwrap();
	assert_eq!(info.base_version, BASE);

	(info.version, module.image)
}

fn files(update: &TitleUpdate) -> Vec<String> {
	let mut files = Package::open_stfs(&SliceSource(update.package.as_slice())).unwrap().filesystem().files();
	files.sort();
	files
}

#[test]
fn a_plain_build_updates_an_encrypted_original_on_either_console() {
	let original = original();
	let updated = updated(BASE);
	for console in [TargetMachine::Retail, TargetMachine::Devkit] {
		let options = TitleUpdateOptions { console, ..options(1) };

		let update = build(&[module(&original, Some(&updated))], &options).unwrap();

		assert_eq!(files(&update), ["default.xexp"]);
		let installed = install(&original, &update, "default.xexp", console);
		assert!(installed == (version(1, 2), image(0x22)), "{console:?}");
	}
}

/// Halo 3 Title Update 3 for base version 0.0.0.2 is version 0.0.3.2 and named
/// `tu00000002_00000000`.
#[test]
fn versions_and_names_follow_published_updates() {
	let update = build(&[module(&original(), Some(&updated(BASE)))], &options(3)).unwrap();

	assert_eq!(update.version, version(3, 2));
	assert_eq!(update.path(), "Content/0000000000000000/4D5307E6/000B0000/tu00000002_00000000");
	let package = XContentPackage::parse(&update.package).unwrap();
	package.verify_signature(&update.package).unwrap();
	assert_eq!(package.header.signature_type, XContentSignatureType::Live);
	assert_eq!(package.storage_path(), update.path());
	let metadata = &package.header.metadata;
	assert!(matches!(metadata.installer_type, Some(InstallerType::TitleUpdate)));
	assert_eq!(metadata.content_type as u32, 0xB0000);
	assert_eq!(metadata.metadata_version, 0);
	assert_eq!((metadata.title_id, metadata.media_id), (TITLE_ID, MEDIA_ID));
	assert_eq!((metadata.version, metadata.base_version), (BASE, BASE));
	assert_eq!(&*metadata.display_name[0], "Example Title Update #3");
	assert_eq!(metadata.title_name, "Example");

	// The stfs reader names the first word a base version; XAM reads it as the
	// system version the update needs, with zero for any.
	let Some(InstallerMeta::FullInstaller(installer)) = XContentHeader::parse(&update.package).unwrap().installer_meta
	else {
		panic!("the header has no installer metadata");
	};
	let fields = |version: stfs::Version| [version.major, version.minor, version.build, version.revision];
	assert_eq!(fields(installer.installer_base_version), [0, 0, 0, 0]);
	assert_eq!(fields(installer.installer_version), [0, 0, 3, 2]);
}

#[test]
fn every_disc_gets_a_patch_in_its_own_folder() {
	let first = on_disc(&original(), 1, 2);
	let second = on_disc(&original(), 2, 2);
	let updated = on_disc(&updated(BASE), 1, 2);

	let error = build(&[module(&first, Some(&updated))], &options(1)).unwrap_err();
	assert!(matches!(error, TitleUpdateError::MissingDisc { number: 2, count: 2 }), "{error}");

	let update = build(&[module(&first, Some(&updated)), module(&second, None)], &options(1)).unwrap();

	assert_eq!(files(&update), ["disc001/default.xexp", "disc002/default.xexp"]);
	let console = TargetMachine::Retail;
	assert!(install(&first, &update, "disc001/default.xexp", console) == (version(1, 2), image(0x22)));
	assert!(install(&second, &update, "disc002/default.xexp", console) == (version(1, 2), image(0x11)));
}

/// The hypervisor leaves the base version of a patched title that differs from
/// its version, so the patch must carry the original's.
#[test]
fn an_updated_file_of_a_later_release_keeps_the_base_version_of_the_original() {
	let original = original();
	let later = builder(image(0x22), version(0, 42)).base_version(version(0, 42)).build().unwrap();

	let update = build(&[module(&original, Some(&later))], &options(1)).unwrap();

	assert!(install(&original, &update, "default.xexp", TargetMachine::Retail) == (version(1, 2), image(0x22)));
}

#[test]
fn files_of_different_discs_are_rejected() {
	let first = on_disc(&original(), 1, 2);
	let second = on_disc(&original(), 2, 2);
	let updated = updated(BASE);

	for (other, disc) in [(on_disc(&updated, 2, 2), Some(2)), (updated.clone(), None)] {
		let error = build(&[module(&first, Some(&other)), module(&second, None)], &options(1)).unwrap_err();
		let TitleUpdateError::DiscMismatch { original: Some(original), updated } = error else {
			panic!("{error}");
		};
		assert_eq!((original.number, updated.map(|disc| disc.number)), (1, disc));
	}

	for number in [0, 3] {
		let error = Executable::parse(Role::Original, &on_disc(&original(), number, 2)).unwrap_err();
		assert!(matches!(error, TitleUpdateError::DiscNumber { count: 2, .. }), "{error}");
	}
}

#[test]
fn an_update_for_fewer_regions_is_noticed() {
	let regions = |regions: u32| {
		let xex = original();
		let mut out = Vec::new();
		Xex2::parse(&xex).unwrap().rebuild(&xex).set_game_regions(regions).write_to(&mut out).unwrap();
		Executable::parse(Role::Original, &out).unwrap()
	};
	let (all, america) = (regions(u32::MAX), regions(0xFF));

	assert!(all.runs_in_regions_of(&america));
	assert!(!america.runs_in_regions_of(&all));
}

#[test]
fn a_second_executable_gets_a_patch_beside_the_first() {
	let original = original();
	let updated = updated(BASE);
	let multiplayer = ModuleUpdate { name: ExecutableName::new("default_mp.xex").unwrap(), ..module(&original, None) };

	let update = build(&[module(&original, Some(&updated)), multiplayer], &options(1)).unwrap();
	assert_eq!(files(&update), ["default.xexp", "default_mp.xexp"]);

	let twice = [module(&original, Some(&updated)), module(&original, None)];
	assert!(matches!(build(&twice, &options(1)), Err(TitleUpdateError::DuplicatePatch { .. })));
}

#[test]
fn suggested_numbers_are_newer_than_both_files() {
	let suggested = |original: Version, updated: Version| {
		let original = Executable::parse(Role::Original, &builder(image(1), original).build().unwrap()).unwrap();
		let updated = Executable::parse(Role::Updated, &builder(image(2), updated).build().unwrap()).unwrap();
		let number = UpdateNumber::suggested(&original, Some(&updated)).unwrap();
		(number.get(), number.version(&original).unwrap())
	};

	assert_eq!(suggested(BASE, BASE), (1, version(1, 2)));
	assert_eq!(suggested(BASE, version(0, 3)), (1, version(1, 2)));
	assert_eq!(suggested(BASE, version(3, 2)), (3, version(3, 2)));
	assert_eq!(suggested(BASE, version(3, 3)), (4, version(4, 2)));
	// An original with an earlier update merged into it.
	assert_eq!(suggested(version(3, 2), version(3, 2)), (4, version(4, 2)));
}

#[test]
fn numbers_end_with_the_build_field() {
	let original = |version: Version, base: Version| {
		let xex = builder(image(1), version).base_version(base).build().unwrap();
		Executable::parse(Role::Original, &xex).unwrap()
	};

	let near_end = original(version(65_533, 2), version(65_533, 2));
	let highest = UpdateNumber::highest(&near_end).unwrap();
	assert_eq!((highest.get(), highest.version(&near_end).unwrap()), (2, version(65_535, 2)));
	assert!(matches!(UpdateNumber::new(3).unwrap().version(&near_end), Err(TitleUpdateError::NumberTooHigh { .. })));

	let last = original(version(65_535, 2), version(65_533, 2));
	assert!(matches!(UpdateNumber::suggested(&last, None), Err(TitleUpdateError::NoUpdateNumber { .. })));

	let highest = |build| Version { major: 15, minor: 15, build, revision: 255 };
	let last = original(highest(65_535), highest(65_534));
	assert!(matches!(UpdateNumber::suggested(&last, None), Err(TitleUpdateError::NoUpdateNumber { .. })));
}

#[test]
fn mistaken_inputs_are_rejected() {
	let original = original();
	let updated = updated(BASE);
	let error = |original: &[u8], updated: &[u8]| build(&[module(original, Some(updated))], &options(1)).unwrap_err();

	// The same program in another format.
	assert!(matches!(error(&original, &plain(&original)), TitleUpdateError::SameProgram));

	// The files swapped.
	let newer = builder(image(0x22), version(1, 2)).compress().build().unwrap();
	assert!(matches!(error(&newer, &original), TitleUpdateError::UpdatedIsOlder { .. }));

	let other_title = builder(image(0x22), BASE).title_id(TitleId(1)).build().unwrap();
	assert!(matches!(error(&original, &other_title), TitleUpdateError::TitleMismatch { updated: TitleId(1), .. }));

	let patch = build(&[module(&original, Some(&updated))], &options(1)).unwrap().patches.remove(0).bytes;
	assert!(matches!(error(&original, &patch), TitleUpdateError::PatchFile { role: Role::Updated }));

	let library = builder(image(0x22), BASE).module_flags(ModuleFlags::TITLE | ModuleFlags::DLL).build().unwrap();
	assert!(matches!(error(&library, &updated), TitleUpdateError::NotTitleExecutable { role: Role::Original }));

	let later = builder(image(0x22), version(5, 2)).build().unwrap();
	assert!(matches!(error(&original, &later), TitleUpdateError::NumberBelowUpdated { .. }));

	let mut unsigned = updated.clone();
	unsigned[Xex2::parse(&updated).unwrap().header.security_offset as usize + 8] ^= 1;
	assert!(matches!(error(&original, &unsigned), TitleUpdateError::Executable { role: Role::Updated, .. }));

	// An original that already has update 3 needs a higher number.
	let merged = builder(image(0x11), version(3, 2)).compress().build().unwrap();
	let next = builder(image(0x22), version(3, 2)).build().unwrap();
	assert!(matches!(error(&merged, &next), TitleUpdateError::NumberTooLow { .. }));

	assert!(matches!(build(&[], &options(1)), Err(TitleUpdateError::NoModules)));
	assert!(matches!(build(&[module(&original, None)], &options(1)), Err(TitleUpdateError::NothingUpdated)));
}
