//! Private keys that sign XContent headers: the RSA-2048 strong keys of LIVE and PIRS packages
//! and the RSA-1024 console key of CON packages.

use rsa::BigUint;
use rsa::RsaPrivateKey;
use rsa::traits::PublicKeyParts;
use sha1::Digest;
use sha1::Sha1;

use crate::ConsoleKind;
use crate::RSA_2048_SIGNATURE_SIZE;
use crate::RsaKeyKind;
use crate::SHA1_DIGEST_SIZE;
use crate::XContentSignatureType;
use crate::console::ConsoleCertificate;
use crate::console::ConsoleSignature;
use crate::error::Error;
use crate::keyvault::KeyVault;
use crate::pkcs1v15_sha1_scheme;

/// Size of an `XECRYPT_RSAPRV_1024` blob, the form of the keyvault's console private key.
pub const XECRYPT_RSAPRV_1024_SIZE: usize = 0x1d0;
/// Size of an `XECRYPT_RSAPRV_2048` blob.
pub const XECRYPT_RSAPRV_2048_SIZE: usize = 0x390;

const STRONG_KEY_BITS: usize = 2048;
const CONSOLE_SIGNATURE_LENGTH: usize = 0x80;

/// The XContent signature types made with an RSA-2048 strong key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrongSignatureKind {
	Live,
	Pirs,
}

impl StrongSignatureKind {
	/// The strong kind of `signature_type`, or `None` for a console signature.
	pub fn from_signature_type(signature_type: XContentSignatureType) -> Option<Self> {
		match signature_type {
			XContentSignatureType::Console => None,
			XContentSignatureType::Live => Some(Self::Live),
			XContentSignatureType::Pirs => Some(Self::Pirs),
		}
	}
}

impl From<StrongSignatureKind> for XContentSignatureType {
	fn from(value: StrongSignatureKind) -> Self {
		match value {
			StrongSignatureKind::Live => Self::Live,
			StrongSignatureKind::Pirs => Self::Pirs,
		}
	}
}

impl From<StrongSignatureKind> for RsaKeyKind {
	fn from(value: StrongSignatureKind) -> Self {
		match value {
			StrongSignatureKind::Live => Self::Live,
			StrongSignatureKind::Pirs => Self::Pirs,
		}
	}
}

/// An RSA-2048 key that signs LIVE and PIRS headers.
#[derive(Debug, Clone)]
pub struct StrongSigningKey {
	key: StrongKey,
}

#[derive(Debug, Clone)]
enum StrongKey {
	/// The LIVE and PIRS keys of a console kind; only the devkit ones are known.
	Builtin(ConsoleKind),
	/// One key for both signature kinds.
	Custom(Box<RsaPrivateKey>),
}

impl StrongSigningKey {
	pub fn builtin(console_kind: ConsoleKind) -> Self {
		Self { key: StrongKey::Builtin(console_kind) }
	}

	/// A key of the caller's that signs both LIVE and PIRS headers. It must be 2048 bits.
	pub fn custom(key: RsaPrivateKey) -> Result<Self, Error> {
		let bits = key.n().bits();
		if bits != STRONG_KEY_BITS {
			return Err(Error::StrongKeySize { bits });
		}

		Ok(Self { key: StrongKey::Custom(Box::new(key)) })
	}

	/// Parses an `XECRYPT_RSAPRV_2048` blob into a custom key.
	pub fn from_xecrypt(bytes: &[u8; XECRYPT_RSAPRV_2048_SIZE]) -> Result<Self, Error> {
		Self::custom(parse_xecrypt_private_key(bytes)?)
	}

	/// Signs a header digest as XeCrypt stores signatures: PKCS #1 v1.5 with a SHA-1
	/// DigestInfo, least significant byte first. A custom key ignores `kind`.
	pub fn sign(
		&self,
		kind: StrongSignatureKind,
		digest: &[u8; SHA1_DIGEST_SIZE],
	) -> Result<[u8; RSA_2048_SIGNATURE_SIZE], Error> {
		match &self.key {
			StrongKey::Builtin(console_kind) => {
				let key = RsaKeyKind::from(kind).private_key(*console_kind)?;
				sign_stored(&key, digest)
			}
			StrongKey::Custom(key) => sign_stored(key, digest),
		}
	}
}

/// Signing a certificate needs the private key of its authority, so only devkit recovery-generated
/// certificates (console type bit 31, key 0x3a) can be signed.
impl ConsoleCertificate {
	/// Signs the certificate with the key its console type selects, as recovery does.
	pub fn sign(&mut self) -> Result<(), Error> {
		let (kind, console_kind) = self.console_type.certificate_key().rsa_key();
		let key = kind.private_key(console_kind)?;

		let digest: [u8; SHA1_DIGEST_SIZE] = Sha1::digest(self.signed_bytes()).into();
		self.signature = sign_stored(&key, &digest)?;

		Ok(())
	}
}

/// A console's RSA-1024 private key with the certificate for its public key; signs CON headers.
#[derive(Debug, Clone)]
pub struct ConsoleSigningKey {
	certificate: ConsoleCertificate,
	key: RsaPrivateKey,
}

impl ConsoleSigningKey {
	/// Pairs `key` with `certificate`, whose public key must be the public half of `key`.
	pub fn new(certificate: ConsoleCertificate, key: RsaPrivateKey) -> Result<Self, Error> {
		let public_key = certificate.public_key()?;
		if public_key.n() != key.n() || public_key.e() != key.e() {
			return Err(Error::ConsoleKeyMismatch);
		}

		Ok(Self { certificate, key })
	}

	/// The console private key and certificate of a keyvault.
	pub fn from_keyvault(keyvault: &KeyVault) -> Result<Self, Error> {
		let private_key = keyvault.keys.console_private_key.as_slice();
		let blob: &[u8; XECRYPT_RSAPRV_1024_SIZE] = private_key
			.try_into()
			.map_err(|_| Error::PrivateKeyLength { expected: XECRYPT_RSAPRV_1024_SIZE, length: private_key.len() })?;
		let key = parse_xecrypt_private_key(blob)?;

		Self::new(keyvault.console_certificate.clone(), key)
	}

	pub fn certificate(&self) -> &ConsoleCertificate {
		&self.certificate
	}

	/// Signs a header digest as `XeKeysConsolePrivateKeySign` does: PKCS #1 v1.5 with a SHA-1
	/// DigestInfo, least significant byte first, alongside the certificate.
	pub fn sign(&self, digest: &[u8; SHA1_DIGEST_SIZE]) -> Result<ConsoleSignature, Error> {
		let signature = sign_stored::<CONSOLE_SIGNATURE_LENGTH>(&self.key, digest)?;

		Ok(ConsoleSignature { certificate: self.certificate.clone(), signature })
	}
}

/// Parses an `XECRYPT_RSAPRV_*` blob: a header of the modulus size in 64-bit words, the public
/// exponent and a reserved word, then the modulus, P, Q, DP, DQ and CR. The key is rebuilt from
/// P, Q and the exponent.
fn parse_xecrypt_private_key<const SIZE: usize>(bytes: &[u8; SIZE]) -> Result<RsaPrivateKey, Error> {
	const HEADER_SIZE: usize = 0x10;

	// The modulus takes two halves and each of the five CRT numbers one half: 28 bytes per word.
	let modulus_words = (SIZE - HEADER_SIZE) / 28;
	let half_size = modulus_words * 4;

	let word_count = u32::from_be_bytes(bytes[0x0..0x4].try_into().expect("the range is 4 bytes"));
	let expected = u32::try_from(modulus_words).expect("the blob sizes have small word counts");
	if word_count != expected {
		return Err(Error::PrivateKeyWordCount { expected, found: word_count });
	}
	let exponent = u32::from_be_bytes(bytes[0x4..0x8].try_into().expect("the range is 4 bytes"));

	let modulus_end = HEADER_SIZE + modulus_words * 8;
	let modulus = qword_number(&bytes[HEADER_SIZE..modulus_end]);
	let p = qword_number(&bytes[modulus_end..modulus_end + half_size]);
	let q = qword_number(&bytes[modulus_end + half_size..modulus_end + 2 * half_size]);

	if &p * &q != modulus {
		return Err(Error::PrivateKeyModulusMismatch);
	}

	Ok(RsaPrivateKey::from_p_q(p, q, BigUint::from(exponent))?)
}

/// A number stored as XeCrypt stores them: 64-bit big-endian words, least significant first.
pub(crate) fn qword_number(bytes: &[u8]) -> BigUint {
	let big_endian: Vec<u8> = bytes.as_chunks::<8>().0.iter().rev().flatten().copied().collect();

	BigUint::from_bytes_be(&big_endian)
}

/// Signs `digest` and stores the signature least significant byte first, zero-padded to `N`.
fn sign_stored<const N: usize>(key: &RsaPrivateKey, digest: &[u8; SHA1_DIGEST_SIZE]) -> Result<[u8; N], Error> {
	let signature = key.sign(pkcs1v15_sha1_scheme(), digest)?;

	let mut stored = [0u8; N];
	for (target, source) in stored.iter_mut().zip(signature.iter().rev()) {
		*target = *source;
	}

	Ok(stored)
}

#[cfg(test)]
mod tests {
	use std::path::PathBuf;

	use rsa::traits::PrivateKeyParts;

	use super::*;
	use crate::raw_signature_to_standard;
	use crate::verify_xcontent_strong_signature;

	const TEST_CONSOLE_P: &str = "e0804d89009418ce858118335b2ce0190a1c57e6d1ab62cbaf71e9b25c04f22d888c12df8cde6c2f07ec64ab4ef154fcbc971ca31069f7aad6c4fd230021df85";
	const TEST_CONSOLE_Q: &str = "c6b6e7a2b97d46707e61b5a2bcc34bcb9ba6907564137b21c910930b5bcf6c8ce7a3c433c050f1cbf07364980933fd2b5b7c3fbe57567d191b921717de33dcef";
	const TEST_CONSOLE_EXPONENT: u32 = 0x10001;

	const DIGEST: [u8; SHA1_DIGEST_SIZE] = [
		0xb6, 0x74, 0x4c, 0x85, 0x9a, 0xb7, 0x68, 0xcc, 0xea, 0x41, 0x65, 0x13, 0x2e, 0x0c, 0x9c, 0x7a, 0x3c, 0xa5,
		0xdf, 0x2b,
	];

	fn test_console_key() -> RsaPrivateKey {
		let p = BigUint::parse_bytes(TEST_CONSOLE_P.as_bytes(), 16).expect("the constant is hex");
		let q = BigUint::parse_bytes(TEST_CONSOLE_Q.as_bytes(), 16).expect("the constant is hex");

		RsaPrivateKey::from_p_q(p, q, BigUint::from(TEST_CONSOLE_EXPONENT)).expect("the test primes form a key")
	}

	fn load_keyvault(name: &str) -> KeyVault {
		let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("the test runner sets CARGO_MANIFEST_DIR");
		let path = PathBuf::from(manifest_dir).join("tests/fixtures").join(name);
		let data = std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));

		KeyVault::parse(&data).expect("the fixture is a keyvault")
	}

	/// `number` as `words` 64-bit big-endian words, least significant first.
	fn qwords(number: &BigUint, words: usize) -> Vec<u8> {
		let big_endian = number.to_bytes_be();
		let mut padded = vec![0u8; words * 8 - big_endian.len()];
		padded.extend_from_slice(&big_endian);

		padded.as_chunks::<8>().0.iter().rev().flatten().copied().collect()
	}

	fn xecrypt_blob<const SIZE: usize>(key: &RsaPrivateKey) -> [u8; SIZE] {
		let modulus_words = (SIZE - 0x10) / 28;
		let half_words = modulus_words / 2;
		let primes = key.primes();
		let exponent = key.e().to_bytes_be();
		let mut exponent_word = [0u8; 4];
		exponent_word[4 - exponent.len()..].copy_from_slice(&exponent);

		let mut blob = Vec::with_capacity(SIZE);
		blob.extend_from_slice(&u32::try_from(modulus_words).unwrap().to_be_bytes());
		blob.extend_from_slice(&exponent_word);
		blob.extend_from_slice(&[0u8; 8]);
		blob.extend(qwords(key.n(), modulus_words));
		blob.extend(qwords(&primes[0], half_words));
		blob.extend(qwords(&primes[1], half_words));
		blob.extend(qwords(key.dp().expect("the key is precomputed"), half_words));
		blob.extend(qwords(key.dq().expect("the key is precomputed"), half_words));
		blob.extend(qwords(&key.crt_coefficient().expect("the primes are coprime"), half_words));

		blob.try_into().expect("the blob fills the layout")
	}

	/// A fixture certificate whose public key is the test console key's.
	fn test_console_certificate() -> ConsoleCertificate {
		let mut certificate = load_keyvault("kv_01.bin").console_certificate;
		let key = test_console_key();
		certificate.public_exponent = TEST_CONSOLE_EXPONENT;
		certificate.public_modulus = qwords(key.n(), 16).try_into().expect("the modulus is 16 words");

		certificate
	}

	fn verify_strong(key: &RsaPrivateKey, signature: &[u8; RSA_2048_SIGNATURE_SIZE]) -> rsa::Result<()> {
		key.to_public_key().verify(pkcs1v15_sha1_scheme(), &DIGEST, &raw_signature_to_standard(signature))
	}

	#[test]
	fn devkit_strong_signatures_verify() {
		let key = StrongSigningKey::builtin(ConsoleKind::Devkit);
		for kind in [StrongSignatureKind::Live, StrongSignatureKind::Pirs] {
			let signature = key.sign(kind, &DIGEST).expect("the devkit keys sign");
			let verified = verify_xcontent_strong_signature(kind.into(), &signature, &DIGEST)
				.expect("the devkit signature verifies");
			assert_eq!(verified, ConsoleKind::Devkit, "{kind:?}");
		}
	}

	#[test]
	fn retail_strong_key_has_no_private_key() {
		let key = StrongSigningKey::builtin(ConsoleKind::Retail);
		let result = key.sign(StrongSignatureKind::Live, &DIGEST);
		assert!(matches!(result, Err(Error::NoPrivateKey(RsaKeyKind::Live, ConsoleKind::Retail))), "{result:?}");
	}

	#[test]
	fn custom_strong_key_from_xecrypt_signs() {
		let known = RsaKeyKind::Live.private_key(ConsoleKind::Devkit).expect("the devkit LIVE key exists");
		let blob = xecrypt_blob::<XECRYPT_RSAPRV_2048_SIZE>(&known);
		let parsed = parse_xecrypt_private_key(&blob).expect("the blob parses");
		assert_eq!(parsed.n(), known.n());
		assert_eq!(parsed.e(), known.e());
		assert_eq!(parsed.d(), known.d());

		let key = StrongSigningKey::from_xecrypt(&blob).expect("the blob is a 2048-bit key");
		let signature = key.sign(StrongSignatureKind::Pirs, &DIGEST).expect("the custom key signs");
		verify_strong(&known, &signature).expect("the custom signature verifies with the public key");
	}

	#[test]
	fn xecrypt_blob_with_wrong_word_count_is_rejected() {
		let known = RsaKeyKind::Live.private_key(ConsoleKind::Devkit).expect("the devkit LIVE key exists");
		let mut blob = xecrypt_blob::<XECRYPT_RSAPRV_2048_SIZE>(&known);
		blob[3] = 0x10;

		let result = StrongSigningKey::from_xecrypt(&blob);
		assert!(matches!(result, Err(Error::PrivateKeyWordCount { expected: 0x20, found: 0x10 })), "{result:?}");
	}

	#[test]
	fn xecrypt_blob_with_foreign_modulus_is_rejected() {
		let known = RsaKeyKind::Live.private_key(ConsoleKind::Devkit).expect("the devkit LIVE key exists");
		let mut blob = xecrypt_blob::<XECRYPT_RSAPRV_2048_SIZE>(&known);
		blob[0x10] ^= 1;

		let result = StrongSigningKey::from_xecrypt(&blob);
		assert!(matches!(result, Err(Error::PrivateKeyModulusMismatch)), "{result:?}");
	}

	#[test]
	fn custom_strong_key_must_be_2048_bits() {
		let result = StrongSigningKey::custom(test_console_key());
		assert!(matches!(result, Err(Error::StrongKeySize { bits: 1024 })), "{result:?}");
	}

	#[test]
	fn console_signature_verifies() {
		let key = ConsoleSigningKey::new(test_console_certificate(), test_console_key()).expect("the key matches");
		let signature = key.sign(&DIGEST).expect("the console key signs");

		assert_eq!(signature.certificate, *key.certificate());
		assert_eq!(signature.verify(&DIGEST).signature, Ok(()));
	}

	#[test]
	fn console_key_from_xecrypt_blob_matches_certificate() {
		let blob = xecrypt_blob::<XECRYPT_RSAPRV_1024_SIZE>(&test_console_key());
		let key = parse_xecrypt_private_key(&blob).expect("the blob parses");

		ConsoleSigningKey::new(test_console_certificate(), key).expect("the parsed key matches its certificate");
	}

	#[test]
	fn console_key_must_match_certificate() {
		let certificate = load_keyvault("kv_01.bin").console_certificate;
		let result = ConsoleSigningKey::new(certificate, test_console_key());
		assert!(matches!(result, Err(Error::ConsoleKeyMismatch)), "{result:?}");
	}
}
