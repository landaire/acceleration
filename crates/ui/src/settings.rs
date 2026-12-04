//! Preferences kept between sessions, in the platform's app storage or the browser's local storage.

use crate::keys::KeyVaultChoice;
use crate::theme::ThemeChoice;
use crate::tools::devkit::DevkitSettings;
use crate::tools::flash::FlashSettings;
use crate::tools::shadowboot::ShadowbootSettings;
use crate::tools::xcontent::XContentSettings;
use crate::tools::xex::XexSettings;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Settings {
	pub theme: ThemeChoice,
	pub keyvault: KeyVaultChoice,
	pub xcontent: XContentSettings,
	pub xex: XexSettings,
	pub devkit: DevkitSettings,
	pub shadowboot: ShadowbootSettings,
	pub flash: FlashSettings,
}
