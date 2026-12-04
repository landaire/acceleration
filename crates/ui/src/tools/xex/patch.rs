//! The patch options, modeled on X360GameHack's and `xex2ool patch`'s, the named presets the user
//! saves, and their application to a XEX.

use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;
use xex2::Xex2;
use xex2::builder::BoundingPath;
use xex2::error::Report;
use xex2::writer::RemoveLimits;
use xex2::writer::TargetCompression;
use xex2::writer::TargetEncryption;
use xex2::writer::TargetMachine;

use crate::theme;
use crate::tools::Command;

/// The console type whose master key wraps the file key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Machine {
	Retail,
	Devkit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Encryption {
	Encrypt,
	Decrypt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Compression {
	Compress,
	Decompress,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum BoundingPathEdit {
	#[default]
	Keep,
	Remove,
	Set(String),
}

/// What a patch changes. The default changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PatchOptions {
	pub region: bool,
	pub media: bool,
	pub machine: Option<Machine>,
	pub library_versions: bool,
	pub revocation_check: bool,
	pub keyvault_privileges: bool,
	pub signed_keyvault_only: bool,
	pub encryption: Option<Encryption>,
	pub compression: Option<Compression>,
	pub bounding_path: BoundingPathEdit,
	pub zero_media_id: bool,
	pub device_id: bool,
	pub console_id: bool,
	pub dates: bool,
}

impl PatchOptions {
	pub fn is_empty(&self) -> bool {
		*self == Self::default()
	}

	fn limits(&self) -> RemoveLimits {
		RemoveLimits {
			media: self.media,
			region: self.region,
			bounding_path: self.bounding_path == BoundingPathEdit::Remove,
			device_id: self.device_id,
			console_id: self.console_id,
			dates: self.dates,
			keyvault_privileges: self.keyvault_privileges,
			signed_keyvault_only: self.signed_keyvault_only,
			library_versions: self.library_versions,
			zero_media_id: self.zero_media_id,
			revocation_check: self.revocation_check,
		}
	}

	/// Turns on every restriction removal, leaving the format options as they are.
	fn remove_all_limits(&mut self) {
		for action in Action::LIMITS {
			action.set(self, true);
		}
	}
}

/// A set of options saved under a name.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Preset {
	pub name: String,
	pub options: PatchOptions,
}

/// One patch option: a checkbox in the options and a command in the palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
	AllRegion,
	AllMedia,
	ZeroMediaId,
	RemoveBoundingPath,
	RemoveDeviceId,
	RemoveConsoleId,
	RemoveDates,
	LibraryVersions,
	RevocationCheck,
	KeyvaultPrivileges,
	SignedKeyvaultOnly,
	MakeRetail,
	MakeDevkit,
	RemoveEncryption,
	Encrypt,
	RemoveCompression,
	Compress,
}

impl Action {
	pub const LIMITS: [Self; 11] = [
		Self::AllRegion,
		Self::AllMedia,
		Self::ZeroMediaId,
		Self::RemoveBoundingPath,
		Self::RemoveDeviceId,
		Self::RemoveConsoleId,
		Self::RemoveDates,
		Self::LibraryVersions,
		Self::RevocationCheck,
		Self::KeyvaultPrivileges,
		Self::SignedKeyvaultOnly,
	];

	pub const FORMAT: [Self; 6] = [
		Self::MakeRetail,
		Self::MakeDevkit,
		Self::RemoveEncryption,
		Self::Encrypt,
		Self::RemoveCompression,
		Self::Compress,
	];

	pub fn all() -> impl Iterator<Item = Self> {
		Self::LIMITS.into_iter().chain(Self::FORMAT)
	}

	pub fn label(self) -> &'static str {
		match self {
			Self::AllRegion => "All region",
			Self::AllMedia => "All media",
			Self::ZeroMediaId => "Zero media ID",
			Self::RemoveBoundingPath => "Remove bounding path",
			Self::RemoveDeviceId => "Remove bounding device ID",
			Self::RemoveConsoleId => "Remove console ID restriction",
			Self::RemoveDates => "Remove date restriction",
			Self::LibraryVersions => "Remove minimum library versions",
			Self::RevocationCheck => "Remove revocation check",
			Self::KeyvaultPrivileges => "Remove keyvault privileges",
			Self::SignedKeyvaultOnly => "Remove signed keyvault only",
			Self::MakeRetail => "Make retail",
			Self::MakeDevkit => "Make devkit",
			Self::RemoveEncryption => "Remove encryption",
			Self::Encrypt => "Encrypt",
			Self::RemoveCompression => "Remove compression",
			Self::Compress => "Compress",
		}
	}

	/// The field the option changes.
	fn hint(self) -> &'static str {
		match self {
			Self::AllRegion => "GameRegions = 0xFFFFFFFF",
			Self::AllMedia => "AllowedMediaTypes = 0xFFFFFFFF",
			Self::ZeroMediaId => "ImageInfo media ID = 0",
			Self::RemoveBoundingPath => "Drops optional header 0x80FF",
			Self::RemoveDeviceId => "Drops optional header 0x8105",
			Self::RemoveConsoleId => "Zeroes optional header 0x42FF",
			Self::RemoveDates => "DateRange = 0 to max",
			Self::LibraryVersions => "Zeroes each import library's minimum version",
			Self::RevocationCheck => "Clears image flag 0x80000000",
			Self::KeyvaultPrivileges => "Clears image flag 0x04000000",
			Self::SignedKeyvaultOnly => "Clears image flag 0x08000000",
			Self::MakeRetail => "Wraps the file key with the retail master key",
			Self::MakeDevkit => "Wraps the file key with the devkit master key",
			Self::RemoveEncryption => "Decrypts the image data",
			Self::Encrypt => "Encrypts the image data",
			Self::RemoveCompression => "Stores the image uncompressed",
			Self::Compress => "LZX compresses the image",
		}
	}

	pub fn command(self) -> Command {
		let id = match self {
			Self::AllRegion => "xex.region",
			Self::AllMedia => "xex.media",
			Self::ZeroMediaId => "xex.zero-media-id",
			Self::RemoveBoundingPath => "xex.bounding-path",
			Self::RemoveDeviceId => "xex.device-id",
			Self::RemoveConsoleId => "xex.console-id",
			Self::RemoveDates => "xex.dates",
			Self::LibraryVersions => "xex.library-versions",
			Self::RevocationCheck => "xex.revocation",
			Self::KeyvaultPrivileges => "xex.keyvault-privileges",
			Self::SignedKeyvaultOnly => "xex.signed-keyvault",
			Self::MakeRetail => "xex.retail",
			Self::MakeDevkit => "xex.devkit",
			Self::RemoveEncryption => "xex.decrypt",
			Self::Encrypt => "xex.encrypt",
			Self::RemoveCompression => "xex.decompress",
			Self::Compress => "xex.compress",
		};

		Command { id, title: self.label() }
	}

	pub fn from_command(id: &str) -> Option<Self> {
		Self::all().find(|action| action.command().id == id)
	}

	/// Options that make only this change.
	pub fn options(self) -> PatchOptions {
		let mut options = PatchOptions::default();
		self.set(&mut options, true);
		options
	}

	pub fn is_set(self, options: &PatchOptions) -> bool {
		match self {
			Self::AllRegion => options.region,
			Self::AllMedia => options.media,
			Self::ZeroMediaId => options.zero_media_id,
			Self::RemoveBoundingPath => options.bounding_path == BoundingPathEdit::Remove,
			Self::RemoveDeviceId => options.device_id,
			Self::RemoveConsoleId => options.console_id,
			Self::RemoveDates => options.dates,
			Self::LibraryVersions => options.library_versions,
			Self::RevocationCheck => options.revocation_check,
			Self::KeyvaultPrivileges => options.keyvault_privileges,
			Self::SignedKeyvaultOnly => options.signed_keyvault_only,
			Self::MakeRetail => options.machine == Some(Machine::Retail),
			Self::MakeDevkit => options.machine == Some(Machine::Devkit),
			Self::RemoveEncryption => options.encryption == Some(Encryption::Decrypt),
			Self::Encrypt => options.encryption == Some(Encryption::Encrypt),
			Self::RemoveCompression => options.compression == Some(Compression::Decompress),
			Self::Compress => options.compression == Some(Compression::Compress),
		}
	}

	/// Turns the option on or off. Turning on one of a pair of opposites turns the other off.
	pub fn set(self, options: &mut PatchOptions, on: bool) {
		fn choose<T: PartialEq>(slot: &mut Option<T>, value: T, on: bool) {
			if on {
				*slot = Some(value);
			} else if slot.as_ref() == Some(&value) {
				*slot = None;
			}
		}

		match self {
			Self::AllRegion => options.region = on,
			Self::AllMedia => options.media = on,
			Self::ZeroMediaId => options.zero_media_id = on,
			Self::RemoveBoundingPath => {
				if on {
					options.bounding_path = BoundingPathEdit::Remove;
				} else if options.bounding_path == BoundingPathEdit::Remove {
					options.bounding_path = BoundingPathEdit::Keep;
				}
			}
			Self::RemoveDeviceId => options.device_id = on,
			Self::RemoveConsoleId => options.console_id = on,
			Self::RemoveDates => options.dates = on,
			Self::LibraryVersions => options.library_versions = on,
			Self::RevocationCheck => options.revocation_check = on,
			Self::KeyvaultPrivileges => options.keyvault_privileges = on,
			Self::SignedKeyvaultOnly => options.signed_keyvault_only = on,
			Self::MakeRetail => choose(&mut options.machine, Machine::Retail, on),
			Self::MakeDevkit => choose(&mut options.machine, Machine::Devkit, on),
			Self::RemoveEncryption => choose(&mut options.encryption, Encryption::Decrypt, on),
			Self::Encrypt => choose(&mut options.encryption, Encryption::Encrypt, on),
			Self::RemoveCompression => choose(&mut options.compression, Compression::Decompress, on),
			Self::Compress => choose(&mut options.compression, Compression::Compress, on),
		}
	}
}

/// How [`apply`] ended.
pub enum Patched {
	Changed(Vec<u8>),
	Unchanged,
}

/// Rebuilds the XEX `data` with `options`, re-signed with the devkit key.
pub fn apply(data: &[u8], options: &PatchOptions) -> Result<Patched, Report> {
	let xex = Xex2::parse(data)?;
	let mut rebuilder = xex.rebuild(data).remove_limits(options.limits());
	if let Some(machine) = options.machine {
		rebuilder = rebuilder.target_machine(match machine {
			Machine::Retail => TargetMachine::Retail,
			Machine::Devkit => TargetMachine::Devkit,
		});
	}
	if let Some(encryption) = options.encryption {
		rebuilder = rebuilder.target_encryption(match encryption {
			Encryption::Encrypt => TargetEncryption::Encrypted,
			Encryption::Decrypt => TargetEncryption::Decrypted,
		});
	}
	if let Some(compression) = options.compression {
		rebuilder = rebuilder.target_compression(match compression {
			Compression::Compress => TargetCompression::Normal,
			Compression::Decompress => TargetCompression::Uncompressed,
		});
	}
	if let BoundingPathEdit::Set(path) = &options.bounding_path {
		rebuilder = rebuilder.set_bounding_path(BoundingPath::new(path.clone())?);
	}

	let mut out = Vec::with_capacity(data.len());
	rebuilder.write_to(&mut out)?;
	if out == data {
		return Ok(Patched::Unchanged);
	}

	Ok(Patched::Changed(out))
}

/// Applies the verified image patch `image_patch` (`XEX2PAT`) to the basefile of the XEX `data`
/// and rebuilds it around the patched image, re-signed with the devkit key.
pub fn apply_image_patch(data: &[u8], image_patch: &[u8]) -> Result<Vec<u8>, Report> {
	let image_patch = xex2::image_patch::ImagePatch::parse(image_patch)?;
	let xex = Xex2::parse(data)?;
	let mut image = xex.extract_basefile(data)?;
	image_patch.apply(&mut image, xex.security_info.image_info.load_address)?;

	let mut out = Vec::with_capacity(data.len());
	xex.rebuild(data).replace_pe(image).write_to(&mut out)?;

	Ok(out)
}

/// The options editor with the saved presets, shared by the open file and batch views.
/// `preset_name` holds the name typed for a new preset.
pub fn options_ui(ui: &mut Ui, options: &mut PatchOptions, presets: &mut Vec<Preset>, preset_name: &mut String) {
	let colors = theme::colors(ui);

	ui.horizontal_wrapped(|ui| {
		let current = presets.iter().position(|preset| preset.options == *options);
		let selected_text = current.map_or("Custom", |index| presets[index].name.as_str()).to_owned();
		egui::ComboBox::from_id_salt("xex-preset").selected_text(selected_text).width(180.0).show_ui(ui, |ui| {
			if presets.is_empty() {
				ui.label(RichText::new("No saved presets").color(colors.dim));
			}
			for preset in presets.iter() {
				if ui
					.selectable_label(current.is_some_and(|index| presets[index].name == preset.name), &preset.name)
					.clicked()
				{
					*options = preset.options.clone();
				}
			}
		});
		let delete = egui::Button::new(icons::TRASH);
		if ui.add_enabled(current.is_some(), delete).on_hover_text("Delete preset").clicked()
			&& let Some(index) = current
		{
			presets.remove(index);
		}

		ui.separator();
		ui.add(egui::TextEdit::singleline(preset_name).hint_text("Preset name").desired_width(140.0));
		let name = preset_name.trim();
		if ui.add_enabled(!name.is_empty(), egui::Button::new(format!("{}  Save", icons::FLOPPY_DISK))).clicked() {
			let preset = Preset { name: name.to_owned(), options: options.clone() };
			match presets.iter_mut().find(|existing| existing.name == preset.name) {
				Some(existing) => *existing = preset,
				None => presets.push(preset),
			}
			preset_name.clear();
		}
		ui.separator();
		if ui.button("All limits").on_hover_text("Turns on every restriction removal").clicked() {
			options.remove_all_limits();
		}
		if ui.add_enabled(!options.is_empty(), egui::Button::new("Clear")).clicked() {
			*options = PatchOptions::default();
		}
	});
	ui.add_space(8.0);

	ui.columns(2, |columns| {
		let ui = &mut columns[0];
		ui.label(RichText::new("Restrictions").strong().color(colors.strong));
		for action in Action::LIMITS {
			checkbox(ui, options, action);
		}
		bounding_path_ui(ui, options);

		let ui = &mut columns[1];
		ui.label(RichText::new("Format").strong().color(colors.strong));
		for action in Action::FORMAT {
			checkbox(ui, options, action);
		}
	});
}

fn checkbox(ui: &mut Ui, options: &mut PatchOptions, action: Action) {
	let mut on = action.is_set(options);
	if ui.checkbox(&mut on, action.label()).on_hover_text(action.hint()).changed() {
		action.set(options, on);
	}
}

fn bounding_path_ui(ui: &mut Ui, options: &mut PatchOptions) {
	let colors = theme::colors(ui);
	let mut set = matches!(options.bounding_path, BoundingPathEdit::Set(_));
	ui.horizontal(|ui| {
		if ui.checkbox(&mut set, "Set bounding path").on_hover_text("Replaces optional header 0x80FF").changed() {
			options.bounding_path = if set { BoundingPathEdit::Set(String::new()) } else { BoundingPathEdit::Keep };
		}
	});

	let BoundingPathEdit::Set(path) = &mut options.bounding_path else {
		return;
	};
	ui.add(
		egui::TextEdit::singleline(path)
			.hint_text(r"\Device\Harddisk0\Partition1\default.xex")
			.font(egui::TextStyle::Monospace)
			.desired_width(f32::INFINITY),
	);
	if let Err(error) = BoundingPath::new(path.clone()) {
		ui.label(RichText::new(error.current_context().to_string()).color(colors.error).small());
	}
}
