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
use crate::widgets::common::card;
use crate::widgets::common::overflow_menu;
use crate::widgets::copy::menu_item;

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

/// How the bounding path changes, as its combo box offers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathMode {
	Keep,
	Remove,
	Set,
}

/// The options editor with the saved presets, shared by the open file and batch views.
/// `naming` holds the name typed for a new preset while its dialog is open.
pub fn options_ui(ui: &mut Ui, options: &mut PatchOptions, presets: &mut Vec<Preset>, naming: &mut Option<String>) {
	let colors = theme::colors(ui);
	let id = ui.scope_id();

	ui.horizontal(|ui| {
		ui.label(RichText::new("Preset").color(colors.dim));
		let current = presets.iter().position(|preset| preset.options == *options);
		let selected_text = current.map_or("Custom", |index| presets[index].name.as_str()).to_owned();
		egui::ComboBox::from_id_salt(id.with("preset")).selected_text(selected_text).width(180.0).show_ui(ui, |ui| {
			if presets.is_empty() {
				ui.label(RichText::new("No saved presets").color(colors.dim));
			}
			for (index, preset) in presets.iter().enumerate() {
				if ui.selectable_label(current == Some(index), &preset.name).clicked() {
					*options = preset.options.clone();
				}
			}
		});
		overflow_menu(ui, |ui| {
			if menu_item(ui, icons::FLOPPY_DISK, "Save as preset") {
				*naming = Some(String::new());
			}
			if let Some(index) = current
				&& menu_item(ui, icons::TRASH, &format!("Delete {}", presets[index].name))
			{
				presets.remove(index);
			}
			ui.separator();
			if menu_item(ui, icons::CHECKS, "All restrictions") {
				options.remove_all_limits();
			}
			if menu_item(ui, icons::ERASER, "Clear") {
				*options = PatchOptions::default();
			}
		});
	});
	ui.add_space(12.0);

	if let Some(name) = naming {
		match preset_dialog(ui, id, name) {
			Some(true) => {
				let preset = Preset { name: name.trim().to_owned(), options: options.clone() };
				match presets.iter_mut().find(|existing| existing.name == preset.name) {
					Some(existing) => *existing = preset,
					None => presets.push(preset),
				}
				*naming = None;
			}
			Some(false) => *naming = None,
			None => {}
		}
	}

	card(ui, Some("Restrictions"), |ui| {
		let limits: Vec<Action> =
			Action::LIMITS.into_iter().filter(|action| *action != Action::RemoveBoundingPath).collect();
		let columns = if ui.available_width() >= 520.0 { 2 } else { 1 };
		ui.columns(columns, |columns| {
			let per_column = limits.len().div_ceil(columns.len());
			for (index, action) in limits.iter().enumerate() {
				checkbox(&mut columns[index / per_column], options, *action);
			}
		});
		ui.add_space(6.0);
		bounding_path_ui(ui, id, options);
	});

	card(ui, Some("Format"), |ui| {
		egui::Grid::new(id.with("format")).num_columns(2).spacing([18.0, 6.0]).min_col_width(96.0).show(ui, |ui| {
			ui.label(RichText::new("Machine").color(colors.dim));
			choice(
				ui,
				id.with("machine"),
				&mut options.machine,
				&[(Machine::Retail, "Retail"), (Machine::Devkit, "Devkit")],
			)
			.on_hover_text("The master key that wraps the file key");
			ui.end_row();

			ui.label(RichText::new("Encryption").color(colors.dim));
			choice(
				ui,
				id.with("encryption"),
				&mut options.encryption,
				&[(Encryption::Encrypt, "Encrypted"), (Encryption::Decrypt, "Decrypted")],
			);
			ui.end_row();

			ui.label(RichText::new("Compression").color(colors.dim));
			choice(
				ui,
				id.with("compression"),
				&mut options.compression,
				&[(Compression::Compress, "Compressed"), (Compression::Decompress, "Uncompressed")],
			);
			ui.end_row();
		});
	});
}

/// Asks for a preset name: `Some(true)` to save under it, `Some(false)` to cancel.
fn preset_dialog(ui: &Ui, id: egui::Id, name: &mut String) -> Option<bool> {
	let mut answer = None;
	let response = egui::Modal::new(id.with("preset dialog")).show(ui.ctx(), |ui| {
		ui.set_width(320.0);
		let colors = theme::colors(ui);
		ui.label(RichText::new("Save preset").strong().color(colors.strong));
		ui.add_space(8.0);
		let field = ui.add(egui::TextEdit::singleline(name).hint_text("Name").desired_width(f32::INFINITY));
		if !field.has_focus() && name.is_empty() {
			field.request_focus();
		}
		let ready = !name.trim().is_empty();
		let entered = field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
		ui.add_space(10.0);
		ui.horizontal(|ui| {
			if ui.add_enabled(ready, egui::Button::new(format!("{}  Save", icons::FLOPPY_DISK))).clicked()
				|| (entered && ready)
			{
				answer = Some(true);
			}
			if ui.button("Cancel").clicked() {
				answer = Some(false);
			}
		});
	});
	if answer.is_none() && response.should_close() {
		answer = Some(false);
	}

	answer
}

/// A combo box of `choices` with "Keep" for no change.
fn choice<T: Copy + PartialEq>(
	ui: &mut Ui,
	id: egui::Id,
	value: &mut Option<T>,
	choices: &[(T, &str)],
) -> egui::Response {
	let selected = choices.iter().find(|(choice, _)| Some(*choice) == *value).map_or("Keep", |(_, label)| *label);
	egui::ComboBox::from_id_salt(id)
		.selected_text(selected)
		.width(150.0)
		.show_ui(ui, |ui| {
			ui.selectable_value(value, None, "Keep");
			for (choice, label) in choices {
				ui.selectable_value(value, Some(*choice), *label);
			}
		})
		.response
}

fn checkbox(ui: &mut Ui, options: &mut PatchOptions, action: Action) {
	let mut on = action.is_set(options);
	if ui.checkbox(&mut on, action.label()).on_hover_text(action.hint()).changed() {
		action.set(options, on);
	}
}

fn bounding_path_ui(ui: &mut Ui, id: egui::Id, options: &mut PatchOptions) {
	let colors = theme::colors(ui);
	let current = match options.bounding_path {
		BoundingPathEdit::Keep => PathMode::Keep,
		BoundingPathEdit::Remove => PathMode::Remove,
		BoundingPathEdit::Set(_) => PathMode::Set,
	};
	let mut mode = current;
	egui::Grid::new(id.with("bounding path grid")).num_columns(2).spacing([18.0, 6.0]).min_col_width(96.0).show(
		ui,
		|ui| {
			ui.label(RichText::new("Bounding path").color(colors.dim));
			let label = match mode {
				PathMode::Keep => "Keep",
				PathMode::Remove => "Remove",
				PathMode::Set => "Set",
			};
			egui::ComboBox::from_id_salt(id.with("bounding path")).selected_text(label).width(150.0).show_ui(
				ui,
				|ui| {
					ui.selectable_value(&mut mode, PathMode::Keep, "Keep");
					ui.selectable_value(&mut mode, PathMode::Remove, "Remove")
						.on_hover_text("Drops optional header 0x80FF");
					ui.selectable_value(&mut mode, PathMode::Set, "Set")
						.on_hover_text("Replaces optional header 0x80FF");
				},
			);
			ui.end_row();
		},
	);
	if mode != current {
		options.bounding_path = match mode {
			PathMode::Keep => BoundingPathEdit::Keep,
			PathMode::Remove => BoundingPathEdit::Remove,
			PathMode::Set => BoundingPathEdit::Set(String::new()),
		};
	}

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
