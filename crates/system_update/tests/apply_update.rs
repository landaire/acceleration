use std::fs::File;

use memmap2::Mmap;
use system_update::FlashFile;
use system_update::FlashFiles;
use system_update::SystemUpdateError;
use system_update::UpdatePackage;

fn map(path: &std::path::Path) -> Mmap {
	let file = File::open(path).unwrap();
	// SAFETY: the test only reads the mapping.
	unsafe { Mmap::map(&file) }.unwrap()
}

fn env_path(name: &str) -> std::path::PathBuf {
	std::path::PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is set")))
}

/// The files of the directory `SYSTEM_UPDATE_BASE`, mapped by name.
fn base_files() -> Vec<(String, Mmap)> {
	std::fs::read_dir(env_path("SYSTEM_UPDATE_BASE"))
		.unwrap()
		.map(|entry| entry.unwrap())
		.filter(|entry| entry.file_type().unwrap().is_file())
		.map(|entry| (entry.file_name().to_string_lossy().into_owned(), map(&entry.path())))
		.collect()
}

fn supplied(base: &[(String, Mmap)]) -> FlashFiles<'_> {
	let mut files = FlashFiles::new();
	for (name, map) in base {
		files.insert(name.as_str(), FlashFile::Supplied(map));
	}
	files
}

/// Installs a console system update over its base flash files:
/// `SYSTEM_UPDATE_PACKAGE` names the package, `SYSTEM_UPDATE_BASE` a directory
/// of base flash files, and `SYSTEM_UPDATE_XAM_BASEFILE` the expected image
/// of the updated `xam.xex`.
#[test]
#[ignore = "requires SYSTEM_UPDATE_PACKAGE, SYSTEM_UPDATE_BASE and SYSTEM_UPDATE_XAM_BASEFILE"]
fn installs_a_system_update_over_base_files() {
	let package = map(&env_path("SYSTEM_UPDATE_PACKAGE"));
	let expected_xam = std::fs::read(env_path("SYSTEM_UPDATE_XAM_BASEFILE")).unwrap();

	let base = base_files();
	let mut files = supplied(&base);
	files.apply_update(&UpdatePackage::parse(&package).unwrap()).unwrap();

	let xam = files.module("xam.xex").unwrap();
	assert!(xam.image() == expected_xam.as_slice());
	assert!(xam.resource("shrdres").unwrap().is_some());
}

/// A full XEX an update installs is the console's file of the module, byte
/// for byte: `SYSTEM_UPDATE_DASH_XEX` is the genuine updated `dash.xex` (the
/// 2.0.6717.0 and 2.0.9199.0 updates ship `dash.xex` whole, not as a delta
/// patch against 2.0.1888.0).
#[test]
#[ignore = "requires SYSTEM_UPDATE_PACKAGE, SYSTEM_UPDATE_BASE and SYSTEM_UPDATE_DASH_XEX"]
fn an_update_installs_the_genuine_full_xex() {
	let package = map(&env_path("SYSTEM_UPDATE_PACKAGE"));
	let expected = std::fs::read(env_path("SYSTEM_UPDATE_DASH_XEX")).unwrap();

	let base = base_files();
	let mut files = supplied(&base);
	files.apply_update(&UpdatePackage::parse(&package).unwrap()).unwrap();

	let Some(FlashFile::Update(dash)) = files.get("dash.xex") else {
		panic!("the update does not install dash.xex whole");
	};
	assert!(dash.as_slice() == expected.as_slice());
}

/// The CON fixture of the xcontent tests, a package any console can sign.
#[test]
fn a_console_signed_package_is_not_a_system_update() {
	let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("the test runner sets CARGO_MANIFEST_DIR");
	let path = std::path::PathBuf::from(manifest_dir).join("../xcontent/tests/fixtures/con_a.bin");
	let package = std::fs::read(path).unwrap();

	let Err(error) = UpdatePackage::parse(&package) else {
		panic!("a console signed package parses as a system update");
	};

	assert!(matches!(error.current_context(), SystemUpdateError::ConsoleSigned));
}
