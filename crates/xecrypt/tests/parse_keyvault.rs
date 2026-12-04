use std::path::PathBuf;

use xecrypt::ConsoleCertificate;
use xecrypt::ConsoleSignature;
use xecrypt::ConsoleSigningKey;
use xecrypt::console::CONSOLE_CERTIFICATE_SIZE;
use xecrypt::keyvault::KeyVault;
use xecrypt::keyvault::KeyVaultField;
use xecrypt::keyvault::KeyVaultLayout;

const DIGEST: [u8; 20] = [
	0x3a, 0x1f, 0x00, 0x7c, 0x52, 0x9e, 0xd4, 0x61, 0x08, 0xbb, 0x47, 0x2d, 0xe5, 0x90, 0x13, 0xcf, 0x6a, 0x84, 0x21,
	0xf7,
];

/// Cargo and Buck2 set CARGO_MANIFEST_DIR when they run a test. Buck2 sets it
/// relative to the project root, where its tests run, so the compile-time
/// value (an absolute path into the build's source tree) does not serve.
fn fixture_path(name: &str) -> PathBuf {
	let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("the test runner sets CARGO_MANIFEST_DIR");
	PathBuf::from(manifest_dir).join("tests/fixtures").join(name)
}

fn load_kv(name: &str) -> KeyVault {
	let path = fixture_path(name);
	let data = std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
	KeyVault::parse(&data).unwrap_or_else(|e| panic!("failed to parse {}: {}", name, e))
}

macro_rules! kv_tests {
	($name:ident, $file:literal, $layout:expr) => {
		mod $name {
			use super::*;

			#[test]
			fn parses() {
				let kv = load_kv($file);
				assert!(!kv.keys.console_serial_number.is_empty());
				assert_eq!(kv.layout, $layout);
			}

			#[test]
			fn snapshot() {
				let kv = load_kv($file);
				insta::assert_toml_snapshot!(kv);
			}

			#[test]
			fn certificate_bytes_round_trip() {
				let data = std::fs::read(fixture_path($file)).unwrap();
				let range = $layout.field_range(KeyVaultField::ConsoleCertificate).unwrap();
				assert_eq!(range.len(), CONSOLE_CERTIFICATE_SIZE);
				let certificate = load_kv($file).console_certificate;

				let bytes = certificate.to_bytes();
				assert_eq!(bytes.as_slice(), &data[range]);
				assert_eq!(ConsoleCertificate::parse(&bytes), certificate);

				let signature = ConsoleSignature { certificate, signature: [0x5a; 0x80] };
				assert_eq!(ConsoleSignature::parse(&signature.to_bytes()), signature);
			}

			#[test]
			fn console_key_signs() {
				let key =
					ConsoleSigningKey::from_keyvault(&load_kv($file)).expect("the console key matches its certificate");
				let signature = key.sign(&DIGEST).expect("the console key signs");

				assert_eq!(signature.verify(&DIGEST).signature, Ok(()));
			}
		}
	};
}

kv_tests!(kv_01, "kv_01.bin", KeyVaultLayout::Full);
kv_tests!(kv_02, "kv_02.bin", KeyVaultLayout::Full);
kv_tests!(kv_03, "kv_03.bin", KeyVaultLayout::TruncatedTail);
kv_tests!(kv_04, "kv_04.bin", KeyVaultLayout::TruncatedTail);
kv_tests!(kv_05, "kv_05.bin", KeyVaultLayout::TruncatedTail);
kv_tests!(kv_06, "kv_06.bin", KeyVaultLayout::TruncatedTail);
kv_tests!(kv_07, "kv_07.bin", KeyVaultLayout::TruncatedTail);
kv_tests!(kv_08, "kv_08.bin", KeyVaultLayout::TruncatedTail);
kv_tests!(kv_09, "kv_09.bin", KeyVaultLayout::TruncatedTail);
kv_tests!(kv_le_fluffie, "kv_le_fluffie.bin", KeyVaultLayout::WithoutDigest);

mod layouts {
	use xecrypt::keyvault::KeyVault;
	use xecrypt::keyvault::KeyVaultError;
	use xecrypt::keyvault::to_full_image;

	#[test]
	fn layouts_expand_to_the_same_image() {
		let full = std::fs::read(super::fixture_path("kv_02.bin")).unwrap();
		let truncated = std::fs::read(super::fixture_path("kv_03.bin")).unwrap();
		let without_digest: Vec<u8> = full[0x10..].to_vec();

		let from_without_digest = to_full_image(&without_digest).unwrap();
		assert_eq!(from_without_digest[..0x10], [0u8; 0x10]);
		assert_eq!(from_without_digest[0x10..], full[0x10..]);

		let from_truncated = to_full_image(&truncated).unwrap();
		assert_eq!(from_truncated[..0x3ff0], full[..0x3ff0]);
		assert_eq!(from_truncated[0x3ff0..], [0u8; 0x10]);

		assert_eq!(
			KeyVault::parse(&without_digest).unwrap().keys.console_private_key,
			KeyVault::parse(&full).unwrap().keys.console_private_key
		);
	}

	#[test]
	fn data_without_structure_is_rejected() {
		let result = KeyVault::parse([0x5a; 0x4000]);
		assert!(matches!(result, Err(KeyVaultError::UnrecognizedLayout)), "{result:?}");
	}
}

mod crypt {
	use xecrypt::keyvault::CpuKey;
	use xecrypt::keyvault::KeyVault;
	use xecrypt::keyvault::KeyVaultLayout;
	use xecrypt::keyvault::decrypt;
	use xecrypt::keyvault::encrypt;
	use xecrypt::keyvault::to_full_image;

	#[test]
	fn encrypted_keyvault_decrypts_to_a_parseable_one() {
		let cpu_key: CpuKey = "C0FFEE00112233445566778899AABBCC".parse().unwrap();
		let dumped = std::fs::read(super::fixture_path("kv_le_fluffie.bin")).unwrap();
		let encrypted = encrypt(&to_full_image(&dumped).unwrap(), &cpu_key);
		assert!(KeyVault::parse(encrypted.as_slice()).is_err());

		let decrypted = decrypt(encrypted.as_slice(), &cpu_key).unwrap();
		assert_eq!(decrypted[0x10..], dumped[..]);

		let kv = KeyVault::parse(decrypted.as_slice()).unwrap();
		assert_eq!(kv.layout, KeyVaultLayout::Full);
		assert_eq!(kv.header.hmac_sha_hash.as_ref(), Some(encrypted[..0x10].try_into().unwrap()));
	}
}

mod zerocopy {
	use xecrypt::keyvault::KeyVault;
	use xecrypt::keyvault::KeyVaultRef;

	#[test]
	fn ref_matches_owned() {
		let data = std::fs::read(super::fixture_path("kv_02.bin")).unwrap();
		let kv_ref = KeyVaultRef::parse(&data).unwrap();
		let kv_owned = KeyVault::parse(&data).unwrap();

		assert_eq!(kv_ref.console_serial(), kv_owned.console_serial());
		assert_eq!(kv_ref.dvd_key(), kv_owned.dvd_key());
		assert_eq!(kv_ref.game_region(), kv_owned.game_region());
		assert_eq!(*kv_ref.console_id(), *kv_owned.console_id());
		assert_eq!(kv_ref.console_certificate.console_part_number, kv_owned.console_certificate.console_part_number);
		assert_eq!(kv_ref.console_type(), *kv_owned.console_type());
		assert_eq!(kv_ref.is_devkit(), kv_owned.is_devkit());
		assert_eq!(kv_ref.is_retail(), kv_owned.is_retail());
		assert_eq!(kv_ref.revision(), kv_owned.revision());
		assert_eq!(kv_ref.keys.console_private_key, kv_owned.keys.console_private_key.as_slice());
		assert_eq!(kv_ref.keys.xeika_private_key, kv_owned.keys.xeika_private_key.as_slice());
		assert_eq!(kv_ref.keys.cardea_private_key, kv_owned.keys.cardea_private_key.as_slice());
		assert_eq!(kv_ref.config.manufacturing_mode, kv_owned.config.manufacturing_mode);
		assert_eq!(kv_ref.config.restricted_privileges, kv_owned.config.restricted_privileges);
	}

	#[test]
	fn ref_works_with_truncated() {
		let data = std::fs::read(super::fixture_path("kv_03.bin")).unwrap();
		let kv_ref = KeyVaultRef::parse(&data).unwrap();
		assert!(!kv_ref.console_serial().is_empty());
		assert_eq!(kv_ref.console_serial(), "804287655006");
	}
}
