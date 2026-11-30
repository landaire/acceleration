use xecrypt::ConsoleSigningKey;
use xecrypt::StrongSignatureKind;
use xecrypt::StrongSigningKey;
use xecrypt::XCONTENT_KEY_MATERIAL_SIZE;
use xecrypt::XContentSignatureType;

use crate::error::XContentError;
use crate::header::strong_key_material;

/// The kind of package a commit writes and the key that signs it.
#[derive(Debug, Clone)]
pub enum PackageSigner {
	/// A CON package, signed by a console's private key from its key vault, with its
	/// certificate.
	Console(Box<ConsoleSigningKey>),
	/// A LIVE package, signed with a LIVE key.
	Live(StrongSigningKey),
	/// A PIRS package, signed with a PIRS key.
	Pirs(StrongSigningKey),
}

impl PackageSigner {
	pub fn signature_type(&self) -> XContentSignatureType {
		match self {
			Self::Console(_) => XContentSignatureType::Console,
			Self::Live(_) => XContentSignatureType::Live,
			Self::Pirs(_) => XContentSignatureType::Pirs,
		}
	}

	pub(crate) fn magic(&self) -> &'static [u8; 4] {
		match self {
			Self::Console(_) => b"CON ",
			Self::Live(_) => b"LIVE",
			Self::Pirs(_) => b"PIRS",
		}
	}

	/// The key material for a header whose signed bytes hash to `digest`.
	pub(crate) fn sign(&self, digest: &[u8; 20]) -> Result<[u8; XCONTENT_KEY_MATERIAL_SIZE], XContentError> {
		let material = match self {
			Self::Console(key) => key.sign(digest)?.to_bytes(),
			Self::Live(key) => strong_key_material(&key.sign(StrongSignatureKind::Live, digest)?),
			Self::Pirs(key) => strong_key_material(&key.sign(StrongSignatureKind::Pirs, digest)?),
		};

		Ok(material)
	}
}
