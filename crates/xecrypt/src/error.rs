use thiserror::Error;

use crate::ConsoleKind;
use crate::RsaKeyKind;

#[derive(Debug, Error)]
pub enum Error {
	#[error("No private key exists for key kind {0:?} and console kind {1:?}")]
	NoPrivateKey(RsaKeyKind, ConsoleKind),
	#[error("No public key is known for key kind {0:?} and console kind {1:?}")]
	NoPublicKey(RsaKeyKind, ConsoleKind),
	#[error("RSA operation failed")]
	RsaError(#[from] rsa::Error),
	#[error("a {length}-byte digest is not a SHA-1 digest")]
	DigestLength { length: usize },
	#[error("a strong signing key must be 2048 bits, not {bits}")]
	StrongKeySize { bits: usize },
	#[error("an XeCrypt private key of {length} bytes is not the expected {expected}")]
	PrivateKeyLength { expected: usize, length: usize },
	#[error("the XeCrypt private key has a {found}-word modulus, not {expected} words")]
	PrivateKeyWordCount { expected: u32, found: u32 },
	#[error("the XeCrypt private key's modulus is not the product of its primes")]
	PrivateKeyModulusMismatch,
	#[error("the console private key is not the key of the console certificate")]
	ConsoleKeyMismatch,
	#[error("the console certificate's key is unusable")]
	ConsoleCertificateKey(#[from] ConsoleSignatureError),
}

/// A console signature that does not verify against its certificate's key.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleSignatureError {
	#[error("the certificate's public key with exponent {exponent:#x} is not a usable RSA key")]
	InvalidPublicKey { exponent: u32 },
	#[error("the signature does not match the signed bytes")]
	Mismatch,
}
