//! Which key a commit signs a package with.

use stfs::StfsFormat;
use xcontent::PackageSigner;
use xcontent::StfsFormatChoice;
use xcontent::xecrypt::ConsoleKind;
use xcontent::xecrypt::StrongSigningKey;
use xcontent::xecrypt::XContentSignatureType;
use xcontent::xecrypt::signing::XECRYPT_RSAPRV_2048_SIZE;

use crate::keys::KeyVaultChoice;

/// The kind of package a commit writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum SignatureChoice {
	#[default]
	Con,
	Live,
	Pirs,
}

impl SignatureChoice {
	pub const ALL: [Self; 3] = [Self::Con, Self::Live, Self::Pirs];

	pub fn label(self) -> &'static str {
		match self {
			Self::Con => "CON",
			Self::Live => "LIVE",
			Self::Pirs => "PIRS",
		}
	}

	pub fn of(signature_type: XContentSignatureType) -> Self {
		match signature_type {
			XContentSignatureType::Console => Self::Con,
			XContentSignatureType::Live => Self::Live,
			XContentSignatureType::Pirs => Self::Pirs,
		}
	}
}

/// The RSA-2048 key that signs LIVE and PIRS packages.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub enum StrongKeyChoice {
	/// The devkit LIVE and PIRS keys; retail private keys are not known.
	#[default]
	Devkit,
	/// An `XECRYPT_RSAPRV_2048` key file.
	Custom { name: String, bytes: Vec<u8> },
}

impl StrongKeyChoice {
	pub fn label(&self) -> String {
		match self {
			Self::Devkit => "Devkit".to_owned(),
			Self::Custom { name, .. } => name.clone(),
		}
	}

	pub fn key(&self) -> Result<StrongSigningKey, SignerError> {
		match self {
			Self::Devkit => Ok(StrongSigningKey::builtin(ConsoleKind::Devkit)),
			Self::Custom { bytes, .. } => {
				let blob: &[u8; XECRYPT_RSAPRV_2048_SIZE] =
					bytes.as_slice().try_into().map_err(|_| SignerError::StrongKeyLength { len: bytes.len() })?;
				Ok(StrongSigningKey::from_xecrypt(blob)?)
			}
		}
	}
}

/// The STFS volume format the next commit gives the package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum FormatChoice {
	/// Read-write for CON, read-only for LIVE and PIRS.
	#[default]
	Auto,
	ReadOnly,
	ReadWrite,
}

impl FormatChoice {
	pub const ALL: [Self; 3] = [Self::Auto, Self::ReadOnly, Self::ReadWrite];

	pub fn label(self) -> &'static str {
		match self {
			Self::Auto => "Follow signature",
			Self::ReadOnly => "Read-only",
			Self::ReadWrite => "Read-write",
		}
	}

	pub fn choice(self) -> StfsFormatChoice {
		match self {
			Self::Auto => StfsFormatChoice::Auto,
			Self::ReadOnly => StfsFormatChoice::Explicit(StfsFormat::ReadOnly),
			Self::ReadWrite => StfsFormatChoice::Explicit(StfsFormat::ReadWrite),
		}
	}
}

#[derive(Debug, thiserror::Error)]
pub enum SignerError {
	#[error(transparent)]
	KeyVault(#[from] crate::keys::SignerError),
	#[error("the key file holds {len:#X} bytes, not an XECRYPT_RSAPRV_2048 key ({XECRYPT_RSAPRV_2048_SIZE:#X} bytes)")]
	StrongKeyLength { len: usize },
	#[error("the key file is not a usable RSA-2048 key: {0}")]
	StrongKey(#[from] xcontent::xecrypt::Error),
}

/// The signer for `choice`: the console key of `keyvault` for CON, `strong` for LIVE and PIRS.
pub fn signer(
	choice: SignatureChoice,
	keyvault: &KeyVaultChoice,
	strong: &StrongKeyChoice,
) -> Result<PackageSigner, SignerError> {
	let signer = match choice {
		SignatureChoice::Con => PackageSigner::Console(Box::new(keyvault.console_signer()?)),
		SignatureChoice::Live => PackageSigner::Live(strong.key()?),
		SignatureChoice::Pirs => PackageSigner::Pirs(strong.key()?),
	};

	Ok(signer)
}
