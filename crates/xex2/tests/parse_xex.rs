use xex2::Xex2;
use xex2::header::CompressionType;

/// Load a XEX fixture from the local `xex_files/` corpus. Returns `None`
/// when the file is absent; that directory is gitignored (it holds real
/// console executables that can't be committed), so CI and fresh clones
/// don't have it. Tests use `load_or_skip!` to skip cleanly in that case.
///
/// Cargo and Buck2 set CARGO_MANIFEST_DIR when they run a test. Buck2 sets it
/// relative to the project root, where its tests run, so the compile-time
/// value (an absolute path into the build's source tree) does not serve.
fn load_xex(name: &str) -> Option<(Vec<u8>, Xex2)> {
	let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("the test runner sets CARGO_MANIFEST_DIR");
	let path = std::path::Path::new(&manifest_dir).join("../../xex_files").join(name);
	let data = match std::fs::read(&path) {
		Ok(data) => data,
		Err(_) => return None,
	};
	let xex = Xex2::parse(&data).unwrap_or_else(|e| panic!("failed to parse {}: {}", name, e));
	Some((data, xex))
}

/// Unwrap a fixture load, or return early from the test when the corpus is
/// missing; mirrors the Python suite's "skip when the fixture isn't
/// present" behaviour so a fresh clone and CI still run green.
macro_rules! load_or_skip {
	($name:expr) => {
		match load_xex($name) {
			Some(pair) => pair,
			None => {
				eprintln!("skipping: fixture {:?} not present (xex_files/ is gitignored)", $name);
				return;
			}
		}
	};
}

#[test]
fn parse_devkit_basic() {
	let (_data, xex) = load_or_skip!("afplayer.xex");
	assert_eq!(xex.header.module_flags.bits(), 0x09);
	assert_eq!(xex.security_info.image_info.load_address, xex2::header::VirtualAddress(0x9ef30000));
	assert!(xex.header.entry_point().is_some());

	let fmt = xex.header.file_format_info().unwrap();
	assert_eq!(fmt.encryption_type, xex2::header::EncryptionType::None);
	assert_eq!(fmt.compression_type, CompressionType::Basic);
}

#[test]
fn parse_encrypted_basic() {
	let (_data, xex) = load_or_skip!("AntiPiracyUI.xex");
	let fmt = xex.header.file_format_info().unwrap();
	assert_eq!(fmt.encryption_type, xex2::header::EncryptionType::Normal);
	assert_eq!(fmt.compression_type, CompressionType::Basic);
}

#[test]
fn extract_devkit_basic_produces_pe() {
	let (data, xex) = load_or_skip!("afplayer.xex");
	let basefile = xex.extract_basefile(&data).unwrap();
	assert_eq!(&basefile[0..2], b"MZ");
	assert_eq!(basefile.len(), xex.security_info.image_size as usize);
}

#[test]
fn extract_encrypted_basic_produces_pe() {
	let (data, xex) = load_or_skip!("AntiPiracyUI.xex");
	let basefile = xex.extract_basefile(&data).unwrap();
	assert_eq!(&basefile[0..2], b"MZ");
}

#[test]
fn extract_multiple_encrypted_basic() {
	for name in &["Portal 2.xex", "xlaunch.xex", "HvxDump.xex"] {
		let (data, xex) = load_or_skip!(name);
		let fmt = xex.header.file_format_info().unwrap();
		if fmt.compression_type == CompressionType::Basic {
			let basefile = xex.extract_basefile(&data).unwrap();
			assert_eq!(&basefile[0..2], b"MZ", "failed for {}", name);
		}
	}
}

#[test]
fn execution_info_parsed() {
	let (_data, xex) = load_or_skip!("afplayer.xex");
	let exec = xex.header.execution_info();
	assert!(exec.is_some());
}

#[test]
fn ratings_are_ordered_by_age() {
	use xex2::opt::CeroRating;
	use xex2::opt::EsrbRating;
	use xex2::opt::PegiRating;
	use xex2::opt::Rating;
	use xex2::opt::UskRating;

	// Within a rating board, higher = older
	assert!(EsrbRating::EC < EsrbRating::E);
	assert!(EsrbRating::E < EsrbRating::E10);
	assert!(EsrbRating::E10 < EsrbRating::T);
	assert!(EsrbRating::T < EsrbRating::M);
	assert!(PegiRating::Three < PegiRating::Eighteen);
	assert!(CeroRating::A < CeroRating::Z);
	assert!(UskRating::Zero < UskRating::Eighteen);

	// Rating<T> ordering: Rated < Unknown < Unrated
	let rated_low = Rating::Rated(EsrbRating::EC);
	let rated_high = Rating::Rated(EsrbRating::M);
	let unknown: Rating<EsrbRating> = Rating::Unknown(0x99);
	let unrated: Rating<EsrbRating> = Rating::Unrated;

	assert!(rated_low < rated_high);
	assert!(rated_high < unknown);
	assert!(unknown < unrated);

	// Cross-check with actual game data
	let (_pd, portal) = load_or_skip!("Portal 2.xex");
	let (_dd, deus_ex) = load_or_skip!("Deus Ex.xex");
	let p_ratings = portal.header.game_ratings().unwrap();
	let d_ratings = deus_ex.header.game_ratings().unwrap();
	// Portal 2 (E10+) is rated lower than Deus Ex HR (M)
	assert!(p_ratings.esrb < d_ratings.esrb);
	// Portal 2 PEGI 12+ < Deus Ex HR PEGI 18+
	assert!(p_ratings.pegi < d_ratings.pegi);
}

#[test]
fn security_info_file_key_not_all_zeros_for_encrypted() {
	let (_data, xex) = load_or_skip!("AntiPiracyUI.xex");
	assert_ne!(xex.security_info.image_info.file_key, xex2::header::AesKey([0u8; 16]));
}

#[test]
fn extract_unencrypted_normal_produces_pe() {
	let (data, xex) = load_or_skip!("xshell twi.xex");
	let fmt = xex.header.file_format_info().unwrap();
	assert_eq!(fmt.encryption_type, xex2::header::EncryptionType::None);
	assert_eq!(fmt.compression_type, CompressionType::Normal);
	let basefile = xex.extract_basefile(&data).unwrap();
	assert_eq!(&basefile[0..2], b"MZ");
}

#[test]
fn extract_encrypted_normal_produces_pe() {
	let (data, xex) = load_or_skip!("ArchEngine.xex");
	let fmt = xex.header.file_format_info().unwrap();
	assert_eq!(fmt.encryption_type, xex2::header::EncryptionType::Normal);
	assert_eq!(fmt.compression_type, CompressionType::Normal);
	let basefile = xex.extract_basefile(&data).unwrap();
	assert_eq!(&basefile[0..2], b"MZ");
}

#[test]
fn extract_large_window_normal() {
	let (data, xex) = load_or_skip!("xshell - Copy.xex");
	let fmt = xex.header.file_format_info().unwrap();
	assert_eq!(fmt.compression_type, CompressionType::Normal);
	assert_eq!(fmt.window_size, Some(0x100000));
	let basefile = xex.extract_basefile(&data).unwrap();
	assert_eq!(&basefile[0..2], b"MZ");
}

#[test]
fn extract_multiple_normal_compression() {
	for name in &["xbdm.xex", "mfgbootlauncher.xex", "BBNeo!_0424.xex"] {
		let (data, xex) = load_or_skip!(name);
		let fmt = xex.header.file_format_info().unwrap();
		if fmt.compression_type == CompressionType::Normal {
			let basefile = xex.extract_basefile(&data).unwrap();
			assert_eq!(&basefile[0..2], b"MZ", "failed for {}", name);
		}
	}
}

#[test]
fn patch_resign_verifies_with_devkit_key() {
	let (data, xex) = load_or_skip!("haloreach-powerhouse.xex");
	let limits = xex2::writer::RemoveLimits { region: true, media: true, ..Default::default() };

	let patched_data = xex.modify(&data, &limits).unwrap();

	let sec_off = u32::from_be_bytes(patched_data[0x10..0x14].try_into().unwrap()) as usize;
	let info_size_off = sec_off + 0x108;
	let info_size = u32::from_be_bytes(patched_data[info_size_off..info_size_off + 4].try_into().unwrap()) as usize;
	let image_info_len = info_size - 0x100;
	let image_info = &patched_data[info_size_off..info_size_off + image_info_len];

	let digest = xecrypt::symmetric::xe_crypt_rot_sum_sha(image_info, &[]);
	let sig: &[u8; 256] = patched_data[sec_off + 0x08..sec_off + 0x108].try_into().unwrap();
	assert!(xecrypt::xex_sig::verify_devkit(sig, &digest).expect("devkit XEX key should be available"));

	// game_regions at image_info + 0x70 (inside signed region)
	assert_eq!(u32::from_be_bytes(patched_data[sec_off + 0x178..sec_off + 0x17C].try_into().unwrap()), 0xFFFFFFFF);
	// allowed_media_types at security_info + 0x17C (outside signed region)
	assert_eq!(u32::from_be_bytes(patched_data[sec_off + 0x17C..sec_off + 0x180].try_into().unwrap()), 0xFFFFFFFF);
}

#[test]
fn rebuild_fast_path_matches_modify() {
	let limits = xex2::writer::RemoveLimits { region: true, media: true, zero_media_id: true, ..Default::default() };

	let (data, xex) = load_or_skip!("haloreach-powerhouse.xex");
	let via_modify = xex.modify(&data, &limits).unwrap();

	let (data2, xex2) = load_or_skip!("haloreach-powerhouse.xex");
	let mut via_stream = Vec::new();
	xex2.rebuild(&data2).remove_limits(limits).write_to(&mut via_stream).unwrap();

	assert_eq!(via_modify, via_stream);
}

#[test]
fn page_descriptor_chain_matches_fixtures() {
	let mut failures = Vec::new();
	for name in &[
		"afplayer.xex",
		"AntiPiracyUI.xex",
		"Portal 2.xex",
		"Deus Ex.xex",
		"haloreach-powerhouse.xex",
		"xshell twi.xex",
		"ArchEngine.xex",
		"xbdm.xex",
	] {
		let (data, xex) = load_or_skip!(name);
		let basefile = xex.extract_basefile(&data).unwrap();
		match xex2::page_descriptors::verify_chain(&basefile, &xex.header, &xex.security_info, &data) {
			Ok(()) => eprintln!("{}: OK", name),
			Err(e) => {
				eprintln!("{}: {:?}", name, e);
				failures.push(*name);
			}
		}
	}
	assert!(failures.is_empty(), "chain mismatch: {:?}", failures);
}

#[test]
fn header_hash_formula_matches_fixtures() {
	for name in &[
		"afplayer.xex",
		"AntiPiracyUI.xex",
		"Portal 2.xex",
		"Deus Ex.xex",
		"haloreach-powerhouse.xex",
		"xshell twi.xex",
		"ArchEngine.xex",
		"xbdm.xex",
	] {
		let (data, xex) = load_or_skip!(name);
		let computed = xex2::hashes::compute_header_hash(&data, &xex.header, &xex.security_info).unwrap();
		assert_eq!(computed, xex.security_info.image_info.header_hash, "header_hash mismatch for {}", name);
	}
}

#[test]
fn import_table_hash_formula_matches_fixtures() {
	for name in &[
		"afplayer.xex",
		"AntiPiracyUI.xex",
		"Portal 2.xex",
		"Deus Ex.xex",
		"haloreach-powerhouse.xex",
		"xshell twi.xex",
		"ArchEngine.xex",
		"xbdm.xex",
	] {
		let (_data, xex) = load_or_skip!(name);
		let Some(computed) = xex2::hashes::compute_import_table_hash(&xex.header) else {
			continue;
		};
		assert_eq!(
			computed, xex.security_info.image_info.import_table_hash,
			"import_table_hash mismatch for {}: computed {:?} vs stored {:?}",
			name, computed, xex.security_info.image_info.import_table_hash
		);
	}
}

#[test]
fn image_flag_limits_re_sign() {
	let (data, xex) = load_or_skip!("haloreach-powerhouse.xex");
	// Combine with `region` to guarantee image_info changes and thus a re-sign,
	// regardless of whether this XEX has the keyvault bits originally set.
	let limits = xex2::writer::RemoveLimits {
		region: true,
		keyvault_privileges: true,
		signed_keyvault_only: true,
		..Default::default()
	};

	let patched = xex.modify(&data, &limits).unwrap();

	let sec_off = u32::from_be_bytes(patched[0x10..0x14].try_into().unwrap()) as usize;
	let flags_off = sec_off + 0x10C;
	let new_flags = u32::from_be_bytes(patched[flags_off..flags_off + 4].try_into().unwrap());
	let new_flags = xex2::opt::ImageFlags::from_bits_retain(new_flags);
	assert!(!new_flags.contains(xex2::opt::ImageFlags::FEATURE_CHECK));
	assert!(!new_flags.contains(xex2::opt::ImageFlags::OWNERSHIP_CHECK));

	verify_devkit_signature(&patched);
}

/// A XEX with a bounding path, an entry point after it in the directory, and the directory
/// entries as (key, value) pairs.
fn bounded_xex() -> (Vec<u8>, Vec<(u32, u32)>) {
	use xex2::builder::BoundingPath;
	use xex2::builder::Xex2Builder;
	use xex2::opt::ModuleFlags;

	let mut pe = vec![0u8; 64 * 1024];
	pe[0..2].copy_from_slice(b"MZ");
	let data = Xex2Builder::new(pe)
		.module_flags(ModuleFlags::TITLE)
		.bounding_path(BoundingPath::new(r"\Device\Flash\dash.xex").unwrap())
		.entry_point(xenon_types::VirtualAddress(0x8200_1000))
		.build()
		.unwrap();
	let entries = directory(&data);

	(data, entries)
}

fn directory(data: &[u8]) -> Vec<(u32, u32)> {
	let count = u32::from_be_bytes(data[0x14..0x18].try_into().unwrap()) as usize;
	(0..count)
		.map(|index| {
			let offset = 0x18 + index * 8;
			let word = |at: usize| u32::from_be_bytes(data[at..at + 4].try_into().unwrap());
			(word(offset), word(offset + 4))
		})
		.collect()
}

#[test]
fn removing_bounding_path_drops_its_directory_entry() {
	let (data, entries) = bounded_xex();
	let xex = Xex2::parse(&data).unwrap();
	assert!(xex.header.bounding_path().is_some());
	let key = xex2::header::OptionalHeaderKey::BoundingPath as u32;
	let removed = entries.iter().position(|entry| entry.0 == key).unwrap();
	assert!(entries[removed + 1..].iter().any(|entry| entry.0 == xex2::header::OptionalHeaderKey::EntryPoint as u32));

	let limits = xex2::writer::RemoveLimits { bounding_path: true, ..Default::default() };
	let patched = xex.modify(&data, &limits).unwrap();

	let parsed = Xex2::parse(&patched).unwrap();
	assert!(parsed.header.bounding_path().is_none());
	assert_eq!(parsed.header.entry_point(), Some(0x8200_1000));
	assert_eq!(patched[0x04..0x08], data[0x04..0x08]);

	let mut expected = entries.clone();
	expected.remove(removed);
	assert_eq!(directory(&patched), expected);
	let vacated = 0x18 + expected.len() * 8;
	assert_eq!(patched[vacated..vacated + 8], [0; 8]);

	// The removed header's data stays where it was.
	let blob = entries[removed].1 as usize;
	assert_eq!(patched[blob..blob + 32], data[blob..blob + 32]);
	assert_eq!(patched.len(), data.len());

	verify_devkit_signature(&patched);
	verify_header_hash(&patched);
}

#[test]
fn removing_device_id_drops_its_directory_entry() {
	let (mut data, entries) = bounded_xex();

	// Turn the bounding path entry into a device ID entry: the key stays in directory order and
	// the path blob holds at least the 20 bytes of a device ID.
	let bounding_key = xex2::header::OptionalHeaderKey::BoundingPath as u32;
	let device_key = xex2::header::OptionalHeaderKey::DeviceId as u32;
	let index = entries.iter().position(|entry| entry.0 == bounding_key).unwrap();
	let offset = 0x18 + index * 8;
	data[offset..offset + 4].copy_from_slice(&device_key.to_be_bytes());
	let xex = Xex2::parse(&data).unwrap();
	assert!(xex.header.device_id().is_some());

	let limits = xex2::writer::RemoveLimits { device_id: true, ..Default::default() };
	let patched = xex.modify(&data, &limits).unwrap();

	let parsed = Xex2::parse(&patched).unwrap();
	assert!(parsed.header.device_id().is_none());
	assert_eq!(parsed.header.entry_point(), Some(0x8200_1000));
	assert_eq!(patched[0x04..0x08], data[0x04..0x08]);
	assert_eq!(parsed.header.optional_header_count as usize, entries.len() - 1);

	verify_devkit_signature(&patched);
	verify_header_hash(&patched);
}

#[test]
fn removing_and_setting_the_bounding_path_is_rejected() {
	let (data, _) = bounded_xex();
	let path = xex2::builder::BoundingPath::new(r"\Device\Harddisk0\Partition1\default.xex").unwrap();

	let result = Xex2::parse(&data)
		.unwrap()
		.rebuild(&data)
		.remove_limits(xex2::writer::RemoveLimits { bounding_path: true, ..Default::default() })
		.set_bounding_path(path)
		.write_to(&mut Vec::new());

	assert!(result.is_err());
}

fn verify_devkit_signature(patched: &[u8]) {
	let sec_off = u32::from_be_bytes(patched[0x10..0x14].try_into().unwrap()) as usize;
	let info_size_off = sec_off + 0x108;
	let info_size = u32::from_be_bytes(patched[info_size_off..info_size_off + 4].try_into().unwrap()) as usize;
	let image_info_len = info_size - 0x100;
	let image_info = &patched[info_size_off..info_size_off + image_info_len];
	let digest = xecrypt::symmetric::xe_crypt_rot_sum_sha(image_info, &[]);
	let sig: &[u8; 256] = patched[sec_off + 0x08..sec_off + 0x108].try_into().unwrap();
	assert!(xecrypt::xex_sig::verify_devkit(sig, &digest).expect("devkit XEX key should be available"));
}

fn verify_header_hash(patched: &[u8]) {
	use xex2::Xex2;
	let xex = Xex2::parse(patched).unwrap();
	let computed = xex2::hashes::compute_header_hash(patched, &xex.header, &xex.security_info).unwrap();
	assert_eq!(computed, xex.security_info.image_info.header_hash, "header_hash mismatch after patching");
}

#[test]
fn console_id_zeroes_serial_list_and_reverifies() {
	// Find any fixture with a ConsoleSerialList to exercise this path.
	for name in &["haloreach-powerhouse.xex", "afplayer.xex", "Portal 2.xex", "Deus Ex.xex"] {
		let (data, xex) = load_or_skip!(name);
		if xex.header.optional_header_source_range(&data, xex2::header::OptionalHeaderKey::ConsoleSerialList).is_none()
		{
			continue;
		}
		let limits = xex2::writer::RemoveLimits { console_id: true, ..Default::default() };
		let patched = xex.modify(&data, &limits).unwrap();
		verify_devkit_signature(&patched);
		verify_header_hash(&patched);
		return;
	}
	eprintln!("no fixture with ConsoleSerialList -- edit path not exercised");
}

#[test]
fn dates_limit_sets_max_filetime_and_reverifies() {
	let (data, xex) = load_or_skip!("haloreach-powerhouse.xex");
	let Some(span) = xex.header.optional_header_source_range(&data, xex2::header::OptionalHeaderKey::DateRange) else {
		eprintln!("skipping: no DateRange in fixture");
		return;
	};
	let off = span.offset.as_usize();

	let limits = xex2::writer::RemoveLimits { dates: true, ..Default::default() };
	let patched = xex.modify(&data, &limits).unwrap();

	assert_eq!(&patched[off..off + 8], &[0u8; 8], "not_before should be 0");
	assert_eq!(&patched[off + 8..off + 16], &u64::MAX.to_be_bytes(), "not_after should be max");
	assert!(span.len >= 16);

	verify_devkit_signature(&patched);
	verify_header_hash(&patched);
}

#[test]
fn library_versions_zeroes_version_min_and_reverifies() {
	let (data, xex) = load_or_skip!("haloreach-powerhouse.xex");
	let limits = xex2::writer::RemoveLimits { library_versions: true, ..Default::default() };
	let patched = xex.modify(&data, &limits).unwrap();

	// Re-parse and confirm every library's version_min is 0.
	let patched_xex = xex2::Xex2::parse(&patched).unwrap();
	let table = patched_xex.header.import_table().expect("import table");
	for lib in &table.libraries {
		assert_eq!(u32::from(lib.version_min), 0, "library {} version_min not zeroed", lib.name);
	}

	verify_devkit_signature(&patched);
	verify_header_hash(&patched);

	// Also: new import_table_hash must match.
	let new_table_hash = xex2::hashes::compute_import_table_hash(&patched_xex.header).unwrap();
	assert_eq!(new_table_hash, patched_xex.security_info.image_info.import_table_hash);
}

#[test]
fn rebuild_field_setters_apply_specific_values() {
	let (data, xex) = load_or_skip!("haloreach-powerhouse.xex");

	let mut sink = Vec::new();
	xex.rebuild(&data)
		.set_media_id([0xAB; 16])
		.set_game_regions(0x0000_0001)
		.set_allowed_media(xex2::opt::AllowedMediaTypes::HARD_DISK | xex2::opt::AllowedMediaTypes::DVD_X2)
		.write_to(&mut sink)
		.unwrap();

	let patched_xex = xex2::Xex2::parse(&sink).unwrap();
	assert_eq!(patched_xex.security_info.image_info.media_id, [0xAB; 16]);
	assert_eq!(patched_xex.security_info.image_info.game_regions, 0x0000_0001);
	assert_eq!(
		patched_xex.security_info.image_info.allowed_media_types,
		xex2::opt::AllowedMediaTypes::HARD_DISK | xex2::opt::AllowedMediaTypes::DVD_X2,
	);
	verify_devkit_signature(&sink);
}

#[test]
fn rebuild_set_date_range_recomputes_header_hash() {
	let (data, xex) = load_or_skip!("haloreach-powerhouse.xex");
	if xex.header.optional_header_source_range(&data, xex2::header::OptionalHeaderKey::DateRange).is_none() {
		eprintln!("skipping: no DateRange");
		return;
	}
	let mut sink = Vec::new();
	xex.rebuild(&data)
		.set_date_range(xex2::writer::DateRangeEdit { not_before: 100, not_after: 200 })
		.write_to(&mut sink)
		.unwrap();
	let patched_xex = xex2::Xex2::parse(&sink).unwrap();
	let dr = patched_xex.header.date_range().unwrap();
	assert_eq!(dr.not_before, Some(100));
	assert_eq!(dr.not_after, Some(200));
	verify_devkit_signature(&sink);
	verify_header_hash(&sink);
}

#[test]
fn decrypt_encrypted_xex_roundtrip() {
	// Start from an encrypted fixture, decrypt, re-parse, verify PE extraction
	// yields the same basefile.
	let (data, xex) = load_or_skip!("AntiPiracyUI.xex");
	let original_basefile = xex.extract_basefile(&data).unwrap();

	let mut sink = Vec::new();
	xex.rebuild(&data).target_encryption(xex2::writer::TargetEncryption::Decrypted).write_to(&mut sink).unwrap();

	let decrypted_xex = xex2::Xex2::parse(&sink).unwrap();
	let fmt = decrypted_xex.header.file_format_info().unwrap();
	assert_eq!(fmt.encryption_type, xex2::header::EncryptionType::None);

	let decrypted_basefile = decrypted_xex.extract_basefile(&sink).unwrap();
	assert_eq!(original_basefile, decrypted_basefile);

	verify_devkit_signature(&sink);
	verify_header_hash(&sink);
}

#[test]
fn encrypt_decrypted_xex_roundtrip() {
	// First decrypt a known XEX, then re-encrypt, then verify basefile matches.
	let (data, xex) = load_or_skip!("AntiPiracyUI.xex");
	let original_basefile = xex.extract_basefile(&data).unwrap();

	let mut decrypted = Vec::new();
	xex.rebuild(&data).target_encryption(xex2::writer::TargetEncryption::Decrypted).write_to(&mut decrypted).unwrap();

	let mid_xex = xex2::Xex2::parse(&decrypted).unwrap();
	let mut re_encrypted = Vec::new();
	mid_xex
		.rebuild(&decrypted)
		.target_encryption(xex2::writer::TargetEncryption::Encrypted)
		.write_to(&mut re_encrypted)
		.unwrap();

	let final_xex = xex2::Xex2::parse(&re_encrypted).unwrap();
	let fmt = final_xex.header.file_format_info().unwrap();
	assert_eq!(fmt.encryption_type, xex2::header::EncryptionType::Normal);

	let final_basefile = final_xex.extract_basefile(&re_encrypted).unwrap();
	assert_eq!(original_basefile, final_basefile);

	verify_devkit_signature(&re_encrypted);
	verify_header_hash(&re_encrypted);
}

#[test]
fn machine_switch_rewraps_file_key() {
	// Portal 2 is retail-signed/encrypted; switching to devkit should re-wrap
	// the file_key under the devkit master key.
	let (data, xex) = load_or_skip!("Portal 2.xex");
	let original_basefile = xex.extract_basefile(&data).unwrap();
	let original_file_key = xex.security_info.image_info.file_key;

	let mut sink = Vec::new();
	xex.rebuild(&data).target_machine(xex2::writer::TargetMachine::Devkit).write_to(&mut sink).unwrap();

	let switched_xex = xex2::Xex2::parse(&sink).unwrap();
	assert_ne!(
		original_file_key, switched_xex.security_info.image_info.file_key,
		"file_key should change after re-wrapping"
	);

	let switched_basefile = switched_xex.extract_basefile(&sink).unwrap();
	assert_eq!(original_basefile, switched_basefile);
	verify_devkit_signature(&sink);
}

#[test]
fn setting_target_matching_current_state_is_noop() {
	// AntiPiracyUI is already encrypted; setting target_encryption=Encrypted
	// should be a no-op (no re-encryption, output equals input modulo unrelated edits).
	let (data, xex) = load_or_skip!("AntiPiracyUI.xex");

	let mut sink = Vec::new();
	xex.rebuild(&data).target_encryption(xex2::writer::TargetEncryption::Encrypted).write_to(&mut sink).unwrap();

	// Source bytes should be untouched by a no-op transform.
	assert_eq!(data, sink, "no-op target should produce identical output");
}

#[test]
fn replace_pe_rejects_basic_compression() {
	// Basic-compressed sources aren't handled by the full rebuild path yet.
	let (data, xex) = load_or_skip!("afplayer.xex");
	let mut sink = Vec::new();
	let mut pe = vec![0u8; 1024];
	pe[0] = b'M';
	pe[1] = b'Z';
	let result = xex.rebuild(&data).replace_pe(pe).write_to(&mut sink);
	assert!(result.is_err(), "replace_pe on Basic-compressed XEX isn't supported yet");
}

#[test]
fn replace_pe_on_normal_compressed_source() {
	// xshell twi.xex is Normal-compressed. With the full-rebuild path we can
	// decompress under the hood, swap the PE, and recompress transparently.
	let (data, xex) = load_or_skip!("xshell twi.xex");
	let image_size = xex.security_info.image_size as usize;

	// Craft a replacement PE that matches the original image_size (page
	// descriptors cover the decompressed bytes).
	let mut pe = vec![0u8; image_size];
	pe[0] = b'M';
	pe[1] = b'Z';
	for (i, b) in pe.iter_mut().enumerate().skip(2) {
		*b = ((i * 17) & 0xFF) as u8;
	}

	let mut sink = Vec::new();
	xex.rebuild(&data).replace_pe(pe.clone()).write_to(&mut sink).unwrap();

	let rebuilt = Xex2::parse(&sink).unwrap();
	let extracted = rebuilt.extract_basefile(&sink).unwrap();
	assert_eq!(extracted, pe, "replace_pe on Normal-compressed source must round-trip the replacement");
}

#[test]
fn resized_pe_replacement_decrypts_an_uncompressed_source() {
	use xex2::builder::EncryptionTarget;
	use xex2::builder::Xex2Builder;
	use xex2::header::EncryptionType;
	use xex2::writer::TargetCompression;
	use xex2::writer::TargetEncryption;

	let mut original = vec![0u8; 64 * 1024];
	original[0..2].copy_from_slice(b"MZ");
	let compressed = Xex2Builder::new(original.clone())
		.entry_point(xenon_types::VirtualAddress(0x82001000))
		.load_address(xenon_types::VirtualAddress(0x82000000))
		.compress()
		.encrypt(EncryptionTarget::Devkit)
		.build()
		.unwrap();
	let mut source = Vec::new();
	Xex2::parse(&compressed)
		.unwrap()
		.rebuild(&compressed)
		.target_compression(TargetCompression::Uncompressed)
		.write_to(&mut source)
		.unwrap();
	let mut replacement = original;
	replacement.resize(128 * 1024, 0x5a);

	let mut rebuilt = Vec::new();
	Xex2::parse(&source)
		.unwrap()
		.rebuild(&source)
		.target_encryption(TargetEncryption::Decrypted)
		.replace_pe(replacement.clone())
		.write_to(&mut rebuilt)
		.unwrap();

	let parsed = Xex2::parse(&rebuilt).unwrap();
	assert_eq!(parsed.header.file_format_info().unwrap().encryption_type, EncryptionType::None);
	assert_eq!(parsed.security_info.image_size as usize, replacement.len());
	assert_eq!(parsed.extract_basefile(&rebuilt).unwrap(), replacement);
}

#[test]
fn builder_produces_parseable_xex() {
	use xex2::builder::Xex2Builder;

	// Fabricate a minimal 64KB PE (MZ header + zeros).
	let mut pe = vec![0u8; 64 * 1024];
	pe[0] = b'M';
	pe[1] = b'Z';

	let bytes = Xex2Builder::new(pe.clone())
		.title_id(xenon_types::TitleId(0x4D530914))
		.media_id(xenon_types::MediaId(0xDEADBEEF))
		.version(xenon_types::Version::from(0x2000_0000))
		.entry_point(xenon_types::VirtualAddress(0x82001000))
		.load_address(xenon_types::VirtualAddress(0x82000000))
		.build()
		.unwrap();

	// Must parse back.
	let parsed = xex2::Xex2::parse(&bytes).unwrap();
	assert_eq!(parsed.header.module_flags, xex2::opt::ModuleFlags::TITLE);
	assert_eq!(parsed.security_info.image_info.load_address, xenon_types::VirtualAddress(0x82000000));
	assert_eq!(parsed.security_info.image_size as usize, pe.len());

	let exec = parsed.header.execution_info().unwrap();
	assert_eq!(exec.title_id, xenon_types::TitleId(0x4D530914));
	assert_eq!(exec.media_id, xenon_types::MediaId(0xDEADBEEF));
	assert_eq!(parsed.header.entry_point(), Some(0x82001000));

	// Basefile extraction should return the original PE.
	let extracted = parsed.extract_basefile(&bytes).unwrap();
	assert_eq!(&extracted[0..2], b"MZ");
	assert_eq!(extracted.len(), pe.len());

	// Signature + header_hash must verify.
	verify_devkit_signature(&bytes);
	verify_header_hash(&bytes);
}

#[test]
fn composed_header_edits_remain_verifiable() {
	use xenon_types::Sha1Hash;
	use xenon_types::Version;
	use xex2::builder::BoundingPath;
	use xex2::builder::Xex2Builder;
	use xex2::imports::ImportLibrary;
	use xex2::opt::AllowedMediaTypes;
	use xex2::opt::ModuleFlags;
	use xex2::opt::ResourceEntry;
	use xex2::opt::ResourceName;
	use xex2::writer::RemoveLimits;

	let mut pe = vec![0u8; 64 * 1024];
	pe[0..2].copy_from_slice(b"MZ");
	let imports = vec![ImportLibrary {
		name: "xboxkrnl.exe".to_owned(),
		digest: Sha1Hash::ZERO,
		import_id: 0,
		version: Version { major: 2, minor: 0, build: 6717, revision: 0 },
		version_min: Version { major: 2, minor: 0, build: 6717, revision: 0 },
		records: Vec::new(),
	}];
	let source = Xex2Builder::new(pe.clone())
		.module_flags(ModuleFlags::TITLE)
		.bounding_path(BoundingPath::new(r"\Device\Flash\dash.xex").unwrap())
		.imports(imports)
		.resources(vec![ResourceEntry {
			name: ResourceName::new("existing").unwrap(),
			address: xenon_types::VirtualAddress(0x8200_1000),
			size: 16,
		}])
		.build()
		.unwrap();

	let mut flash_only = Vec::new();
	Xex2::parse(&source)
		.unwrap()
		.rebuild(&source)
		.set_allowed_media(AllowedMediaTypes::SYSTEM_FLASH)
		.write_to(&mut flash_only)
		.unwrap();
	Xex2::parse(&flash_only).unwrap().extract_basefile(&flash_only).unwrap();

	let relocated_path = BoundingPath::new(r"\Device\Harddisk0\Partition1\DEVKIT\dash-6717\default.xex").unwrap();
	let mut patched = Vec::new();
	Xex2::parse(&flash_only)
		.unwrap()
		.rebuild(&flash_only)
		.remove_limits(RemoveLimits { bounding_path: false, ..RemoveLimits::all() })
		.set_bounding_path(relocated_path.clone())
		.add_resource(ResourceEntry {
			name: ResourceName::new("shrdres").unwrap(),
			address: xenon_types::VirtualAddress(0x8200_2000),
			size: 32,
		})
		.write_to(&mut patched)
		.unwrap();
	let parsed = Xex2::parse(&patched).unwrap();
	assert_eq!(parsed.extract_basefile(&patched).unwrap(), pe);
	assert_eq!(parsed.header.module_flags, ModuleFlags::TITLE);
	assert_eq!(parsed.security_info.image_info.allowed_media_types.bits(), u32::MAX);
	assert_eq!(parsed.header.import_table().unwrap().libraries[0].version_min, Version::from(0));
	assert_eq!(parsed.header.resource_info().unwrap().resources.len(), 2);
	let xex2::header::OptionalHeaderValue::Data(path_data) =
		parsed.header.get_optional_header(xex2::header::OptionalHeaderKey::BoundingPath).unwrap()
	else {
		panic!("bounding path must be an indirect optional header");
	};
	let terminator = path_data[4..].iter().position(|byte| *byte == 0).unwrap() + 4;
	assert_eq!(&path_data[4..terminator], relocated_path.as_str().as_bytes());
}

#[test]
fn adds_first_resource_header() {
	use xex2::builder::Xex2Builder;
	use xex2::opt::ResourceEntry;
	use xex2::opt::ResourceName;

	let mut pe = vec![0u8; 64 * 1024];
	pe[0..2].copy_from_slice(b"MZ");
	let source = Xex2Builder::new(pe.clone()).build().unwrap();
	let original = Xex2::parse(&source).unwrap();
	assert!(original.header.resource_info().is_none());
	let original_count = original.header.optional_header_count;
	let resource = ResourceEntry {
		name: ResourceName::new("shrdres").unwrap(),
		address: xenon_types::VirtualAddress(0x8200_1000),
		size: 32,
	};

	let mut patched = Vec::new();
	original.rebuild(&source).add_resource(resource).write_to(&mut patched).unwrap();

	let parsed = Xex2::parse(&patched).unwrap();
	assert_eq!(parsed.header.optional_header_count, original_count + 1);
	assert_eq!(parsed.header.resource_info().unwrap().resources, vec![resource]);
	let keys: Vec<u32> = (0..parsed.header.optional_header_count as usize)
		.map(|index| u32::from_be_bytes(patched[0x18 + index * 8..0x1c + index * 8].try_into().unwrap()))
		.collect();
	assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
	assert_eq!(parsed.extract_basefile(&patched).unwrap(), pe);
	verify_devkit_signature(&patched);
	verify_header_hash(&patched);
}

#[test]
fn composes_new_resource_header_with_bounding_path_replacement() {
	use xex2::builder::BoundingPath;
	use xex2::builder::Xex2Builder;
	use xex2::opt::ModuleFlags;
	use xex2::opt::ResourceEntry;
	use xex2::opt::ResourceName;

	let mut pe = vec![0u8; 64 * 1024];
	pe[0..2].copy_from_slice(b"MZ");
	let source = Xex2Builder::new(pe.clone())
		.module_flags(ModuleFlags::TITLE)
		.bounding_path(BoundingPath::new(r"\Device\Flash\dash.xex").unwrap())
		.build()
		.unwrap();
	let path = BoundingPath::new(r"\Device\Harddisk0\Partition1\DEVKIT\dash-6717\default.xex").unwrap();
	let resource = ResourceEntry {
		name: ResourceName::new("shrdres").unwrap(),
		address: xenon_types::VirtualAddress(0x8200_1000),
		size: 32,
	};

	let mut patched = Vec::new();
	Xex2::parse(&source)
		.unwrap()
		.rebuild(&source)
		.set_bounding_path(path.clone())
		.add_resource(resource)
		.write_to(&mut patched)
		.unwrap();

	let parsed = Xex2::parse(&patched).unwrap();
	assert_eq!(parsed.header.bounding_path().as_deref(), Some(path.as_str()));
	assert_eq!(parsed.header.module_flags, ModuleFlags::TITLE);
	assert_eq!(parsed.header.resource_info().unwrap().resources, vec![resource]);
	assert_eq!(parsed.extract_basefile(&patched).unwrap(), pe);
	verify_devkit_signature(&patched);
	verify_header_hash(&patched);
}

#[test]
fn validates_added_resource_against_replacement_load_address() {
	use xex2::builder::Xex2Builder;
	use xex2::opt::ResourceEntry;
	use xex2::opt::ResourceName;

	let mut pe = vec![0u8; 64 * 1024];
	pe[0..2].copy_from_slice(b"MZ");
	let source = Xex2Builder::new(pe).build().unwrap();
	let load_address = xenon_types::VirtualAddress(0x8300_0000);
	let resource = ResourceEntry {
		name: ResourceName::new("shrdres").unwrap(),
		address: xenon_types::VirtualAddress(0x8300_1000),
		size: 32,
	};

	let mut patched = Vec::new();
	Xex2::parse(&source)
		.unwrap()
		.rebuild(&source)
		.set_load_address(load_address)
		.add_resource(resource)
		.write_to(&mut patched)
		.unwrap();

	let parsed = Xex2::parse(&patched).unwrap();
	assert_eq!(parsed.security_info.image_info.load_address, load_address);
	assert_eq!(parsed.header.resource_info().unwrap().resources, vec![resource]);
	verify_devkit_signature(&patched);
	verify_header_hash(&patched);
}

#[test]
fn composes_cleared_optional_header_with_first_resource() {
	use xex2::builder::Xex2Builder;
	use xex2::header::OptionalHeaderKey;
	use xex2::opt::ResourceEntry;
	use xex2::opt::ResourceName;

	let mut pe = vec![0u8; 64 * 1024];
	pe[0..2].copy_from_slice(b"MZ");
	let source = Xex2Builder::new(pe).build().unwrap();
	let resource = ResourceEntry {
		name: ResourceName::new("shrdres").unwrap(),
		address: xenon_types::VirtualAddress(0x8200_1000),
		size: 32,
	};

	let mut patched = Vec::new();
	Xex2::parse(&source)
		.unwrap()
		.rebuild(&source)
		.clear_optional_header(OptionalHeaderKey::ExecutionInfo)
		.add_resource(resource)
		.write_to(&mut patched)
		.unwrap();

	let parsed = Xex2::parse(&patched).unwrap();
	let execution_info =
		parsed.header.optional_header_source_range(&patched, OptionalHeaderKey::ExecutionInfo).unwrap();
	assert!(patched[execution_info.as_range()].iter().all(|byte| *byte == 0));
	assert_eq!(parsed.header.resource_info().unwrap().resources, vec![resource]);
	verify_devkit_signature(&patched);
	verify_header_hash(&patched);
}

#[test]
fn rejects_unaligned_replacement_image() {
	use xex2::builder::Xex2Builder;
	use xex2::error::Xex2Error;

	let mut pe = vec![0u8; 64 * 1024];
	pe[0..2].copy_from_slice(b"MZ");
	let source = Xex2Builder::new(pe).compress().build().unwrap();
	let replacement = vec![0u8; 64 * 1024 + 1];
	let mut sink = Vec::new();

	let error = Xex2::parse(&source).unwrap().rebuild(&source).replace_pe(replacement).write_to(&mut sink).unwrap_err();
	assert!(matches!(
		error.current_context(),
		Xex2Error::ImageSizeAlignment { image_size: 0x1_0001, page_size: 0x1_0000 }
	));
}

#[test]
fn malformed_header_hash_range_returns_an_error() {
	use xex2::builder::Xex2Builder;
	use xex2::error::Xex2Error;

	let mut pe = vec![0u8; 64 * 1024];
	pe[0..2].copy_from_slice(b"MZ");
	let mut source = Xex2Builder::new(pe).build().unwrap();
	let security_offset = Xex2::parse(&source).unwrap().header.security_offset;
	let malformed_data_offset = security_offset + 0x100;
	source[8..12].copy_from_slice(&malformed_data_offset.to_be_bytes());
	let malformed = Xex2::parse(&source).unwrap();
	let mut sink = Vec::new();

	let error = malformed.rebuild(&source).write_to(&mut sink).unwrap_err();

	assert!(matches!(error.current_context(), Xex2Error::SecurityInfoOutOfBounds { .. }));
}

#[test]
fn builder_produces_encrypted_compressed_xex() {
	use xex2::builder::Xex2Builder;

	// 128 KB PE so we get multiple LZX chunks.
	let mut pe = vec![0u8; 128 * 1024];
	pe[0] = b'M';
	pe[1] = b'Z';
	for (i, b) in pe.iter_mut().enumerate().skip(64) {
		*b = (i & 0xFF) as u8;
	}

	let bytes = Xex2Builder::new(pe.clone())
		.title_id(xenon_types::TitleId(0x4D530914))
		.entry_point(xenon_types::VirtualAddress(0x82001000))
		.load_address(xenon_types::VirtualAddress(0x82000000))
		.encrypt(xex2::builder::EncryptionTarget::Devkit)
		.compress()
		.build()
		.unwrap();

	let parsed = xex2::Xex2::parse(&bytes).unwrap();
	let fmt = parsed.header.file_format_info().unwrap();
	assert_eq!(fmt.compression_type, CompressionType::Normal);
	assert_eq!(fmt.encryption_type, xex2::header::EncryptionType::Normal);
	assert_eq!(fmt.window_size, Some(0x10000));
	assert_eq!(parsed.security_info.image_size as usize, pe.len());

	let extracted = parsed.extract_basefile(&bytes).unwrap();
	assert_eq!(extracted, pe, "encrypted compressed builder output must round-trip the PE");
	verify_devkit_signature(&bytes);
}

#[test]
fn basic_compression_transform_not_implemented() {
	// afplayer.xex is Basic-compressed. Basic <-> anything isn't wired up yet;
	// confirm we still bail cleanly rather than produce garbage.
	let (data, xex) = load_or_skip!("afplayer.xex");
	let mut sink = Vec::new();
	let result =
		xex.rebuild(&data).target_compression(xex2::writer::TargetCompression::Uncompressed).write_to(&mut sink);
	assert!(result.is_err(), "basic -> uncompressed transform shouldn't be supported yet");
}

#[test]
fn rebuild_decompresses_normal_xex() {
	// xshell twi.xex is Normal-compressed, unencrypted. Rebuild it as
	// uncompressed and verify the extracted PE matches direct extraction.
	let (data, xex) = load_or_skip!("xshell twi.xex");
	assert_eq!(xex.header.file_format_info().unwrap().compression_type, CompressionType::Normal);

	let original_pe = xex.extract_basefile(&data).unwrap();

	let mut sink = Vec::new();
	Xex2::parse(&data)
		.unwrap()
		.rebuild(&data)
		.target_compression(xex2::writer::TargetCompression::Uncompressed)
		.write_to(&mut sink)
		.unwrap();

	let rebuilt = Xex2::parse(&sink).unwrap();
	let fmt = rebuilt.header.file_format_info().unwrap();
	assert_eq!(fmt.compression_type, CompressionType::None);
	let rebuilt_pe = rebuilt.extract_basefile(&sink).unwrap();
	assert_eq!(rebuilt_pe, original_pe, "uncompressed rebuild must round-trip the PE");
}

#[test]
fn rebuild_compresses_uncompressed_xex() {
	// Start from a Normal XEX -> decompress -> compress. The compressed
	// rebuild must round-trip back to the same PE bytes.
	let (data, xex) = load_or_skip!("xshell twi.xex");
	let original_pe = xex.extract_basefile(&data).unwrap();

	// Step 1: decompress the source.
	let mut decompressed = Vec::new();
	Xex2::parse(&data)
		.unwrap()
		.rebuild(&data)
		.target_compression(xex2::writer::TargetCompression::Uncompressed)
		.write_to(&mut decompressed)
		.unwrap();

	// Step 2: recompress the now-uncompressed output.
	let uncompressed = Xex2::parse(&decompressed).unwrap();
	let mut recompressed = Vec::new();
	Xex2::parse(&decompressed)
		.unwrap()
		.rebuild(&decompressed)
		.target_compression(xex2::writer::TargetCompression::Normal)
		.write_to(&mut recompressed)
		.unwrap();
	let _ = uncompressed;

	let rebuilt = Xex2::parse(&recompressed).unwrap();
	let fmt = rebuilt.header.file_format_info().unwrap();
	assert_eq!(fmt.compression_type, CompressionType::Normal);
	let rebuilt_pe = rebuilt.extract_basefile(&recompressed).unwrap();
	assert_eq!(rebuilt_pe, original_pe, "compressed rebuild must round-trip the PE");
}

/// Applies a console delta patch: `XEX_DELTA_BASE` names the base XEX,
/// `XEX_DELTA_PATCH` the XEXP, and `XEX_DELTA_BASEFILE` the expected image of
/// the patched module. `apply_delta_patch` itself checks the patched headers'
/// signature and the image's page descriptors.
#[test]
#[ignore = "requires XEX_DELTA_BASE, XEX_DELTA_PATCH and XEX_DELTA_BASEFILE"]
fn delta_patch_rebuilds_patched_image() {
	let read = |name: &str| std::fs::read(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is set"))).unwrap();
	let base = read("XEX_DELTA_BASE");
	let patch = read("XEX_DELTA_PATCH");
	let expected = read("XEX_DELTA_BASEFILE");

	let patched = xex2::delta::apply_delta_patch(&base, &patch, xex2::delta::FILE_HEADER_LIMIT).unwrap();

	assert!(patched.image == expected);
	assert_eq!(patched.xex().unwrap().security_info.image_size as usize, expected.len());
}

#[test]
fn typed_appended_pages_and_replaced_resource_survive_delta_patch() {
	use xex2::builder::EncryptionTarget;
	use xex2::builder::Xex2Builder;
	use xex2::opt::ImageFlags;
	use xex2::opt::ResourceEntry;
	use xex2::opt::ResourceName;
	use xex2::page_descriptors::DescriptorSlot;
	use xex2::page_descriptors::PageTypeRange;
	use xex2::page_descriptors::SectionType;

	const BASE: u32 = 0x9200_0000;
	let mut pe = vec![0u8; 0x1_0000];
	pe[0..2].copy_from_slice(b"MZ");
	let resource = |name: &str, address: u32, size: u32| ResourceEntry {
		name: ResourceName::new(name).unwrap(),
		address: xenon_types::VirtualAddress(address),
		size,
	};
	let source = Xex2Builder::new(pe.clone())
		.load_address(xenon_types::VirtualAddress(BASE))
		.entry_point(xenon_types::VirtualAddress(BASE + 0x1000))
		.image_flags(ImageFlags::SMALL_PAGES)
		.resources(vec![resource("first", BASE + 0x1000, 0x100), resource("dashmain", BASE + 0x2000, 0x100)])
		.encrypt(EncryptionTarget::Devkit)
		.compress()
		.build()
		.unwrap();
	let original = Xex2::parse(&source).unwrap();
	let original_slots = xex2::page_descriptors::descriptor_slots(
		&source,
		original.header.security_offset,
		original.security_info.page_descriptor_count,
	)
	.unwrap();

	let mut replacement = pe;
	replacement.resize(0x3_8000, 0x5a);
	let page_type = |address: u32, length: u32, section_type| PageTypeRange {
		address: xenon_types::VirtualAddress(address),
		length,
		section_type,
	};
	let moved = resource("dashmain", BASE + 0x2_0000, 0x1_0000);
	let mut patched = Vec::new();
	Xex2::parse(&source)
		.unwrap()
		.rebuild(&source)
		.replace_pe(replacement.clone())
		.page_type(page_type(BASE + 0x1_0000, 0x3000, SectionType::Code))
		.page_type(page_type(BASE + 0x1_3000, 0x1_0000, SectionType::Data))
		.replace_resource(moved)
		.write_to(&mut patched)
		.unwrap();

	let parsed = Xex2::parse(&patched).unwrap();
	assert_eq!(parsed.extract_basefile(&patched).unwrap(), replacement);
	verify_devkit_signature(&patched);
	verify_header_hash(&patched);
	let slots = xex2::page_descriptors::descriptor_slots(
		&patched,
		parsed.header.security_offset,
		parsed.security_info.page_descriptor_count,
	)
	.unwrap();
	let last = original_slots.last().unwrap().section_type;
	let mut expected = original_slots;
	expected.extend([
		DescriptorSlot { page_count: 3, section_type: SectionType::Code },
		DescriptorSlot { page_count: 13, section_type: SectionType::Data },
		DescriptorSlot { page_count: 3, section_type: SectionType::Data },
		DescriptorSlot { page_count: 13, section_type: last },
		DescriptorSlot { page_count: 8, section_type: last },
	]);
	assert_eq!(slots, expected);
	assert_eq!(parsed.header.resource_info().unwrap().resources, vec![resource("first", BASE + 0x1000, 0x100), moved]);

	let delta = xex2::delta::create_delta_patch(&source, &patched).unwrap();
	let applied = xex2::delta::apply_delta_patch(&source, &delta, xex2::delta::FILE_HEADER_LIMIT).unwrap();
	assert_eq!(applied.headers, patched[..parsed.header.data_offset as usize]);
	assert_eq!(applied.image, replacement);
}

#[test]
fn page_types_and_replaced_resources_are_validated() {
	use xex2::builder::Xex2Builder;
	use xex2::error::Xex2Error;
	use xex2::opt::ImageFlags;
	use xex2::opt::ResourceEntry;
	use xex2::opt::ResourceName;
	use xex2::page_descriptors::PageTypeRange;
	use xex2::page_descriptors::SectionType;

	const BASE: u32 = 0x9200_0000;
	let mut pe = vec![0u8; 0x1_0000];
	pe[0..2].copy_from_slice(b"MZ");
	let resource = |name: &str, address: u32, size: u32| ResourceEntry {
		name: ResourceName::new(name).unwrap(),
		address: xenon_types::VirtualAddress(address),
		size,
	};
	let source = Xex2Builder::new(pe.clone())
		.load_address(xenon_types::VirtualAddress(BASE))
		.image_flags(ImageFlags::SMALL_PAGES)
		.resources(vec![resource("dashmain", BASE + 0x2000, 0x100)])
		.build()
		.unwrap();
	let range = PageTypeRange {
		address: xenon_types::VirtualAddress(BASE + 0x1_0000),
		length: 0x1000,
		section_type: SectionType::Code,
	};
	let rebuild = || Xex2::parse(&source).unwrap().rebuild(&source);
	let mut sink = Vec::new();

	let error = rebuild().page_type(range).write_to(&mut sink).unwrap_err();
	assert!(matches!(error.current_context(), Xex2Error::PageTypesNeedImage), "{error}");

	let error = rebuild().replace_resource(resource("missing", BASE, 0x10)).write_to(&mut sink).unwrap_err();
	assert!(matches!(error.current_context(), Xex2Error::ReplacedResourceMissing { .. }), "{error}");

	let error = rebuild()
		.replace_resource(resource("dashmain", BASE, 0x10))
		.add_resource(resource("dashmain", BASE, 0x10))
		.write_to(&mut sink)
		.unwrap_err();
	assert!(matches!(error.current_context(), Xex2Error::ResourceAddedAndReplaced { .. }), "{error}");

	let error =
		rebuild().replace_resource(resource("dashmain", BASE + 0xF000, 0x2000)).write_to(&mut sink).unwrap_err();
	assert!(matches!(error.current_context(), Xex2Error::ResourceOutsideImage { .. }), "{error}");

	sink.clear();
	rebuild().replace_resource(resource("dashmain", BASE + 0x4000, 0x20)).write_to(&mut sink).unwrap();
	let parsed = Xex2::parse(&sink).unwrap();
	assert_eq!(parsed.header.resource_info().unwrap().resources, vec![resource("dashmain", BASE + 0x4000, 0x20)]);
	assert_eq!(parsed.header.optional_header_count, Xex2::parse(&source).unwrap().header.optional_header_count);
	verify_header_hash(&sink);
}

#[test]
fn page_types_match_replacement_load_address() {
	use xex2::builder::Xex2Builder;
	use xex2::error::Xex2Error;
	use xex2::opt::ImageFlags;
	use xex2::page_descriptors::DescriptorSlot;
	use xex2::page_descriptors::PageTypeRange;
	use xex2::page_descriptors::SectionType;

	const OLD_BASE: u32 = 0x9200_0000;
	const NEW_BASE: u32 = 0x9300_0000;
	let mut pe = vec![0u8; 0x1_0000];
	pe[0..2].copy_from_slice(b"MZ");
	let source = Xex2Builder::new(pe.clone())
		.load_address(xenon_types::VirtualAddress(OLD_BASE))
		.image_flags(ImageFlags::SMALL_PAGES)
		.encrypt(xex2::builder::EncryptionTarget::Devkit)
		.compress()
		.build()
		.unwrap();
	let mut replacement = pe;
	replacement.resize(0x1_2000, 0x5a);
	let range = |base: u32| PageTypeRange {
		address: xenon_types::VirtualAddress(base + 0x1_0000),
		length: 0x1000,
		section_type: SectionType::Code,
	};
	let rebuild = |base: u32, sink: &mut Vec<u8>| {
		Xex2::parse(&source)
			.unwrap()
			.rebuild(&source)
			.set_load_address(xenon_types::VirtualAddress(NEW_BASE))
			.replace_pe(replacement.clone())
			.page_type(range(base))
			.write_to(sink)
	};

	let error = rebuild(OLD_BASE, &mut Vec::new()).unwrap_err();
	assert!(
		matches!(
			error.current_context(),
			Xex2Error::PageTypeRangeOutsideAppended { appended_start, .. } if *appended_start == u64::from(NEW_BASE) + 0x1_0000
		),
		"{error}"
	);

	let mut patched = Vec::new();
	rebuild(NEW_BASE, &mut patched).unwrap();
	let parsed = Xex2::parse(&patched).unwrap();
	assert_eq!(parsed.security_info.image_info.load_address, xenon_types::VirtualAddress(NEW_BASE));
	assert_eq!(parsed.extract_basefile(&patched).unwrap(), replacement);
	verify_header_hash(&patched);
	let slots = xex2::page_descriptors::descriptor_slots(
		&patched,
		parsed.header.security_offset,
		parsed.security_info.page_descriptor_count,
	)
	.unwrap();
	assert_eq!(&slots[slots.len() - 2..][..1], [DescriptorSlot { page_count: 1, section_type: SectionType::Code }]);
}

/// A Basic XEX whose `xam.xex` imports ordinals 5 (address word and thunk) and 6.
fn basic_xex_with_imports() -> (Vec<u8>, Vec<u8>) {
	use xex2::builder::Xex2Builder;
	use xex2::imports::ImportLibrary;

	let base = 0x8200_0000u32;
	let mut pe = vec![0u8; 64 * 1024];
	pe[0..2].copy_from_slice(b"MZ");
	pe[0x100..0x104].copy_from_slice(&0x0000_0005u32.to_be_bytes());
	pe[0x104..0x108].copy_from_slice(&0x0000_0006u32.to_be_bytes());
	pe[0x110..0x114].copy_from_slice(&0x0100_0005u32.to_be_bytes());
	let library = ImportLibrary {
		name: "xam.xex".into(),
		digest: xenon_types::Sha1Hash([0; 20]),
		import_id: 0xFCA1_5C76,
		version: xenon_types::Version::from(0x2044_9700),
		version_min: xenon_types::Version::from(0x2044_9700),
		records: vec![base + 0x100, base + 0x104, base + 0x110],
	};
	let data = Xex2Builder::new(pe.clone())
		.load_address(xenon_types::VirtualAddress(base))
		.imports(vec![library])
		.build()
		.unwrap();
	(data, pe)
}

#[test]
fn basic_source_takes_a_replacement_image() {
	let (data, mut pe) = basic_xex_with_imports();
	let xex = Xex2::parse(&data).unwrap();
	assert_eq!(xex.header.file_format_info().unwrap().compression_type, xex2::header::CompressionType::Basic);
	pe[0x2000..0x2004].copy_from_slice(b"\x60\0\0\0");

	let mut out = Vec::new();
	xex.rebuild(&data).replace_pe(pe.clone()).write_to(&mut out).unwrap();

	let rebuilt = Xex2::parse(&out).unwrap();
	assert_eq!(rebuilt.header.file_format_info().unwrap().compression_type, xex2::header::CompressionType::Basic);
	assert_eq!(rebuilt.extract_basefile(&out).unwrap(), pe);
}

#[test]
fn dropped_import_leaves_the_table_and_its_hash() {
	let (data, pe) = basic_xex_with_imports();
	let xex = Xex2::parse(&data).unwrap();

	let mut out = Vec::new();
	xex.rebuild(&data)
		.drop_import(xex2::imports::ImportOrdinal { library: "xam.xex".into(), ordinal: 5 })
		.write_to(&mut out)
		.unwrap();

	let rebuilt = Xex2::parse(&out).unwrap();
	let table = rebuilt.header.import_table().unwrap();
	assert_eq!(table.libraries[0].records, vec![0x8200_0104]);
	assert_eq!(
		xex2::hashes::compute_import_table_hash(&rebuilt.header),
		Some(rebuilt.security_info.image_info.import_table_hash)
	);
	// extract_basefile verifies the signature and the header hash.
	assert_eq!(rebuilt.extract_basefile(&out).unwrap(), pe);
}

#[test]
fn dropping_an_absent_import_fails() {
	let (data, _) = basic_xex_with_imports();
	let result = Xex2::parse(&data)
		.unwrap()
		.rebuild(&data)
		.drop_import(xex2::imports::ImportOrdinal { library: "xam.xex".into(), ordinal: 7 })
		.write_to(&mut Vec::new());
	assert!(result.is_err());
}
