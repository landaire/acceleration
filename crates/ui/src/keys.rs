//! The keyvault that console-signed (CON) packages are signed with.

use xecrypt::ConsoleSigningKey;
use xecrypt::keyvault::KeyVault;
use xecrypt::keyvault::KeyVaultError;

/// The keyvault shipped with Le Fluffie, used when the user has not chosen their own.
pub const BUNDLED_KEYVAULT: &[u8] = include_bytes!("../assets/kv.bin");

/// Which keyvault signs CON packages.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub enum KeyVaultChoice {
	#[default]
	Bundled,
	Custom {
		name: String,
		bytes: Vec<u8>,
	},
}

impl KeyVaultChoice {
	pub fn bytes(&self) -> &[u8] {
		match self {
			Self::Bundled => BUNDLED_KEYVAULT,
			Self::Custom { bytes, .. } => bytes,
		}
	}

	pub fn label(&self) -> String {
		match self {
			Self::Bundled => "Bundled".to_owned(),
			Self::Custom { name, .. } => name.clone(),
		}
	}

	pub fn keyvault(&self) -> Result<KeyVault, KeyVaultError> {
		KeyVault::parse(self.bytes())
	}

	pub fn console_signer(&self) -> Result<ConsoleSigningKey, SignerError> {
		let keyvault = self.keyvault()?;

		Ok(ConsoleSigningKey::from_keyvault(&keyvault)?)
	}
}

#[derive(Debug, thiserror::Error)]
pub enum SignerError {
	#[error("the keyvault cannot be read: {0}")]
	KeyVault(#[from] KeyVaultError),
	#[error("the keyvault has no usable console key: {0}")]
	Key(#[from] xecrypt::Error),
}
