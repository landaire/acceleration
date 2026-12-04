//! The Keyvault tool: shows a console keyvault, decrypts and encrypts it with the CPU key, and
//! makes it the keyvault packages are signed with.

use std::io;
use std::ops::Range;
use std::sync::Arc;

use egui::Align;
use egui::Layout;
use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;
use serde::Deserialize;
use serde::Serialize;
use xecrypt::CertificateStatus;
use xecrypt::ConsoleSigningKey;
use xecrypt::console::ConsoleKind;
use xecrypt::console::ConsoleRevision;
use xecrypt::console::ConsoleType;
use xecrypt::keyvault;
use xecrypt::keyvault::CpuKey;
use xecrypt::keyvault::KEYVAULT_SIZE_FULL;
use xecrypt::keyvault::KeyVault;
use xecrypt::keyvault::KeyVaultError;
use xecrypt::keyvault::KeyVaultField;
use xecrypt::keyvault::KeyVaultLayout;
use xecrypt::keyvault::OddAuthType;
use xecrypt::keyvault::PrivilegeRestrictionFlags;
use xecrypt::keyvault::RestrictedPrivileges;
use xecrypt::signing::XECRYPT_RSAPRV_1024_SIZE;
use xecrypt::signing::XECRYPT_RSAPRV_2048_SIZE;

use crate::io::FileHandle;
use crate::io::SaveOutcome;
use crate::keys::KeyVaultChoice;
use crate::notify::Notifier;
use crate::tasks::OffloadError;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::tasks::offload;
use crate::theme;
use crate::tools::Command;
use crate::tools::Tool;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::widgets::common::empty_state;
use crate::widgets::common::error_banner;
use crate::widgets::common::hex_string;
use crate::widgets::common::icon_button;
use crate::widgets::common::overflow_menu;
use crate::widgets::common::page;
use crate::widgets::common::progress_view;
use crate::widgets::common::quiet_button;
use crate::widgets::common::toolbar;
use crate::widgets::copy::bytes_menu_items;
use crate::widgets::copy::menu_item;
use crate::widgets::filter::mark_color;
use crate::widgets::filter::marked_with;
use crate::widgets::hex::HexPanel;
use crate::widgets::hex::Highlight;
use crate::widgets::props::InfoGrid;
use crate::widgets::props::InfoView;

const OPEN: Command = Command { id: "keyvault.open", title: "Open keyvault" };
const SAVE_DECRYPTED: Command = Command { id: "keyvault.save_decrypted", title: "Save decrypted keyvault" };
const SAVE_ENCRYPTED: Command = Command { id: "keyvault.save_encrypted", title: "Save encrypted keyvault" };
const USE_FOR_SIGNING: Command = Command { id: "keyvault.use_for_signing", title: "Use keyvault for package signing" };
const TOGGLE_KEYS: Command = Command { id: "keyvault.toggle_keys", title: "Show or hide keyvault keys" };

pub const LAUNCH_COMMANDS: &[Command] = &[OPEN];

/// The console certificate's fields, relative to the certificate.
mod certificate {
	use std::ops::Range;

	pub const SIZE: Range<usize> = 0x00..0x02;
	pub const CONSOLE_ID: Range<usize> = 0x02..0x07;
	pub const PART_NUMBER: Range<usize> = 0x07..0x12;
	pub const PRIVILEGES: Range<usize> = 0x16..0x18;
	pub const CONSOLE_TYPE: Range<usize> = 0x18..0x1C;
	pub const MANUFACTURING_DATE: Range<usize> = 0x1C..0x24;
	pub const PUBLIC_EXPONENT: Range<usize> = 0x24..0x28;
	pub const PUBLIC_MODULUS: Range<usize> = 0x28..0xA8;
	pub const SIGNATURE: Range<usize> = 0xA8..0x1A8;
}

/// Work that needs the egui context, which commands and `open` do not have.
enum Pending {
	Pick,
	Load(FileHandle),
	SaveDecrypted,
}

enum State {
	Empty,
	Failed { name: String, message: String },
	Encrypted(Encrypted),
	Open(Box<Document>),
}

/// A keyvault that does not parse decrypted: it waits for the CPU key.
struct Encrypted {
	name: String,
	bytes: Vec<u8>,
	cpu_key: String,
	error: Option<String>,
	decrypting: TaskSlot<Result<Result<Decrypted, String>, OffloadError>>,
	source: Option<FileHandle>,
}

/// What reading a file found, worked out off the UI thread.
#[derive(Serialize, Deserialize)]
enum Analysis {
	Decrypted { bytes: Vec<u8>, checks: Checks },
	Encrypted { bytes: Vec<u8> },
	Failed(String),
}

/// The checks of a decrypted keyvault that take RSA work.
#[derive(Serialize, Deserialize)]
struct Checks {
	/// Why the console key cannot sign, when it cannot.
	signer: Result<(), String>,
	certificate_ok: bool,
	certificate: String,
}

impl Checks {
	fn of(keyvault: &KeyVault) -> Self {
		let signer = ConsoleSigningKey::from_keyvault(keyvault).map(drop).map_err(|error| error.to_string());
		let (certificate_ok, certificate) = certificate_status_label(keyvault.console_certificate.verify());

		Self { signer, certificate_ok, certificate }
	}
}

#[derive(Serialize, Deserialize)]
struct CryptInput {
	bytes: Vec<u8>,
	cpu_key: [u8; 0x10],
}

#[derive(Serialize, Deserialize)]
struct Decrypted {
	bytes: Vec<u8>,
	checks: Checks,
	cpu_key: [u8; 0x10],
}

struct Document {
	name: String,
	/// The decrypted keyvault: the file as opened, or the full image decrypted from it.
	bytes: Arc<[u8]>,
	keyvault: KeyVault,
	/// The CPU key the file was decrypted with.
	cpu_key: Option<CpuKey>,
	checks: Checks,
	/// Where saves of the form the file was opened in go back to: a file inside another tool's
	/// document (a flash image, a console) that can be replaced in place.
	source: Option<FileHandle>,
	hex: HexPanel,
	show_keys: bool,
	selected: Option<Range<usize>>,
	/// The theme (dark) and focused range the hex highlights were built for.
	painted: Option<(bool, Option<Range<usize>>)>,
}

/// The CPU key dialog of "Save encrypted".
struct EncryptDialog {
	cpu_key: String,
}

/// Rows the pointer is on or clicked this frame.
#[derive(Default)]
struct Focus {
	hovered: Option<Range<usize>>,
	clicked: Option<Range<usize>>,
}

pub struct KeyVaultTool {
	state: State,
	pending: Option<Pending>,
	encrypt_dialog: Option<EncryptDialog>,
	picking: TaskSlot<Option<FileHandle>>,
	/// The file being read and analyzed.
	loading_name: String,
	loading_file: Option<FileHandle>,
	reading: TaskSlot<io::Result<Vec<u8>>>,
	analyzing: TaskSlot<Result<Analysis, OffloadError>>,
	encrypting: TaskSlot<Result<Result<Vec<u8>, String>, OffloadError>>,
	saving: TaskSlot<io::Result<SaveOutcome>>,
}

impl KeyVaultTool {
	pub fn new() -> Self {
		Self {
			state: State::Empty,
			pending: None,
			encrypt_dialog: None,
			picking: TaskSlot::new(),
			loading_name: String::new(),
			loading_file: None,
			reading: TaskSlot::new(),
			analyzing: TaskSlot::new(),
			encrypting: TaskSlot::new(),
			saving: TaskSlot::new(),
		}
	}

	fn poll(&mut self, ctx: &egui::Context, notify: &mut Notifier) {
		match self.pending.take() {
			Some(Pending::Pick) => self.picking.set(crate::io::pick_file(ctx, &[])),
			Some(Pending::Load(file)) => self.start_loading(ctx, file),
			Some(Pending::SaveDecrypted) => self.save_decrypted(ctx),
			None => {}
		}

		if let Some(Some(file)) = self.picking.poll() {
			self.start_loading(ctx, file);
		}

		match self.reading.poll() {
			Some(Ok(bytes)) => self.analyzing.set(offload(ctx, bytes, analyze)),
			Some(Err(error)) => self.fail(format!("Cannot read {}: {error}", self.loading_name)),
			None => {}
		}

		match self.analyzing.poll() {
			Some(Ok(Analysis::Decrypted { bytes, checks })) => {
				let name = std::mem::take(&mut self.loading_name);
				let source = self.take_writable_source();
				self.state = State::Open(Box::new(Document::new(name, bytes, checks, None, source)));
			}
			Some(Ok(Analysis::Encrypted { bytes })) => {
				let name = std::mem::take(&mut self.loading_name);
				let source = self.take_writable_source();
				self.state = State::Encrypted(Encrypted {
					name,
					bytes,
					cpu_key: String::new(),
					error: None,
					decrypting: TaskSlot::new(),
					source,
				});
			}
			Some(Ok(Analysis::Failed(error))) => self.fail(format!("{}: {error}", self.loading_name)),
			Some(Err(error)) => self.fail(format!("Cannot check {}: {error}", self.loading_name)),
			None => {}
		}

		match self.encrypting.poll() {
			Some(Ok(Ok(encrypted))) => {
				if let State::Open(document) = &self.state {
					let name = format!("{}_enc.bin", file_stem(&document.name));
					let target = document.in_place(true).cloned();
					self.save(ctx, target, name, encrypted);
				}
			}
			Some(Ok(Err(error))) => notify.error(format!("Cannot encrypt the keyvault: {error}")),
			Some(Err(error)) => notify.error(format!("Cannot encrypt the keyvault: {error}")),
			None => {}
		}

		match self.saving.poll() {
			Some(Ok(SaveOutcome::Saved(place))) => notify.success(format!("Saved {place}")),
			Some(Ok(SaveOutcome::Cancelled)) | None => {}
			Some(Err(error)) => notify.error(format!("Cannot save the keyvault: {error}")),
		}
	}

	fn fail(&mut self, message: String) {
		let name = std::mem::take(&mut self.loading_name);
		self.loading_file = None;
		self.state = State::Failed { name, message };
	}

	/// The file being loaded, when it lives inside another tool's document and can be replaced.
	fn take_writable_source(&mut self) -> Option<FileHandle> {
		self.loading_file.take().filter(|file| matches!(file, FileHandle::Linked(_)) && file.is_writable())
	}

	fn start_loading(&mut self, ctx: &egui::Context, file: FileHandle) {
		self.loading_name = file.name();
		self.loading_file = Some(file.clone());
		self.reading.set(Task::spawn(ctx, async move { file.read_all().await }));
	}

	fn is_loading(&self) -> bool {
		self.reading.is_running() || self.analyzing.is_running()
	}

	fn is_saving(&self) -> bool {
		self.encrypting.is_running() || self.saving.is_running()
	}

	fn save_decrypted(&mut self, ctx: &egui::Context) {
		let State::Open(document) = &self.state else {
			return;
		};

		let name = format!("{}_dec.bin", file_stem(&document.name));
		let target = document.in_place(false).cloned();
		let bytes = document.bytes.to_vec();
		self.save(ctx, target, name, bytes);
	}

	/// Writes `bytes` back over `target`, or asks where to save them as `name`.
	fn save(&mut self, ctx: &egui::Context, target: Option<FileHandle>, name: String, bytes: Vec<u8>) {
		let task = match target {
			Some(file) => Task::spawn(ctx, async move {
				let location = file.location();
				file.overwrite(&bytes).await.map(|()| SaveOutcome::Saved(location))
			}),
			None => crate::io::save_file(ctx, name, bytes),
		};
		self.saving.set(task);
	}

	fn open_encrypt_dialog(&mut self) {
		let State::Open(document) = &self.state else {
			return;
		};

		let cpu_key = document.cpu_key.map(|key| key.to_string()).unwrap_or_default();
		self.encrypt_dialog = Some(EncryptDialog { cpu_key });
	}

	fn use_for_signing(&mut self, cx: &mut ToolContext<'_>) {
		let State::Open(document) = &self.state else {
			return;
		};

		if let Err(error) = &document.checks.signer {
			cx.notify.error(format!("{}: the console key is not usable: {error}", document.name));
			return;
		}
		cx.settings.keyvault = KeyVaultChoice::Custom { name: document.name.clone(), bytes: document.bytes.to_vec() };
		cx.notify.success(format!("Packages are now signed with {}", document.name));
	}

	fn empty_ui(&mut self, ui: &mut Ui) {
		let kind = self.kind();
		let mut open = false;
		empty_state(ui, kind.icon(), kind.name(), kind.summary(), |ui| {
			open = ui.button(format!("{}  Open", icons::FOLDER_OPEN)).clicked();
		});
		if open {
			self.pending = Some(Pending::Pick);
		}
	}

	fn encrypt_dialog_ui(&mut self, ui: &Ui) {
		let (Some(dialog), State::Open(document)) = (&mut self.encrypt_dialog, &self.state) else {
			return;
		};

		let parsed = dialog.cpu_key.parse::<CpuKey>();
		let mut save = false;
		let mut cancel = false;
		let ctx = ui.ctx();
		let response = egui::Modal::new(ui.scope_id().with("keyvault_encrypt")).show(ctx, |ui| {
			ui.set_width(360.0);
			let colors = theme::colors(ui);
			ui.label(RichText::new("Save encrypted").strong().color(colors.strong));
			ui.add_space(8.0);
			ui.label(RichText::new("CPU key").color(colors.dim));
			let field = ui.add(
				egui::TextEdit::singleline(&mut dialog.cpu_key)
					.font(egui::TextStyle::Monospace)
					.hint_text("32 hex digits")
					.desired_width(f32::INFINITY),
			);
			if dialog.cpu_key.is_empty() && !field.has_focus() {
				field.request_focus();
			}
			if let Err(error) = &parsed
				&& !dialog.cpu_key.trim().is_empty()
			{
				ui.label(RichText::new(error.to_string()).color(colors.error));
			}
			let entered = field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));

			ui.add_space(10.0);
			ui.horizontal(|ui| {
				save = ui.add_enabled(parsed.is_ok(), egui::Button::new(format!("{}  Save", icons::LOCK))).clicked()
					|| (entered && parsed.is_ok());
				cancel = ui.button("Cancel").clicked();
			});
		});

		if save && let Ok(cpu_key) = parsed {
			let input = CryptInput { bytes: document.bytes.to_vec(), cpu_key: cpu_key.0 };
			self.encrypting.set(offload(ctx, input, encrypt));
			self.encrypt_dialog = None;
		} else if cancel || response.should_close() {
			self.encrypt_dialog = None;
		}
	}
}

impl Document {
	fn new(name: String, bytes: Vec<u8>, checks: Checks, cpu_key: Option<CpuKey>, source: Option<FileHandle>) -> Self {
		let bytes: Arc<[u8]> = bytes.into();
		let keyvault = KeyVault::parse(&bytes).expect("the worker parsed these bytes");
		let hex = HexPanel::new(("keyvault_hex", &name), Arc::clone(&bytes));

		Self { name, bytes, keyvault, cpu_key, source, checks, hex, show_keys: false, selected: None, painted: None }
	}

	/// Where a save in the encrypted (or decrypted) form goes back to, when the file was opened in
	/// that form from a replaceable source.
	fn in_place(&self, encrypted: bool) -> Option<&FileHandle> {
		self.source.as_ref().filter(|_| self.cpu_key.is_some() == encrypted)
	}

	fn layout(&self) -> KeyVaultLayout {
		self.keyvault.layout
	}

	fn is_signing_keyvault(&self, choice: &KeyVaultChoice) -> bool {
		*choice.bytes() == *self.bytes
	}

	fn ui(&mut self, ui: &mut Ui, signing_keyvault: bool, saving: bool) -> Option<Action> {
		let mut action = None;
		toolbar(ui, |ui| {
			let colors = theme::colors(ui);
			ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
				overflow_menu(ui, |ui| {
					if menu_item(ui, icons::FOLDER_OPEN, "Open") {
						action = Some(Action::Open);
					}
				});
				ui.add_enabled_ui(!saving, |ui| {
					ui.menu_button(format!("{}  Save", icons::FLOPPY_DISK), |ui| {
						if menu_item(ui, icons::LOCK_OPEN, "Decrypted") {
							action = Some(Action::SaveDecrypted);
						}
						if menu_item(ui, icons::LOCK, "Encrypted") {
							action = Some(Action::SaveEncrypted);
						}
					});
				});
				let (icon, hover) =
					if self.show_keys { (icons::EYE, "Hide keys") } else { (icons::EYE_SLASH, "Show keys") };
				if icon_button(ui, icon, hover).clicked() {
					self.show_keys = !self.show_keys;
				}
				if saving {
					ui.spinner();
				}
				if let Some(source) = &self.source {
					let form = if self.cpu_key.is_some() { "encrypted" } else { "decrypted" };
					ui.add(egui::Label::new(RichText::new(source.location()).color(colors.dim)).truncate())
						.on_hover_text(format!("Saving {form} writes back here"));
				}
			});
		});

		let mut focus = Focus::default();
		let hex_width = (ui.available_width() * 0.5).min(620.0);
		egui::Panel::right("keyvault_hex_panel").resizable(true).default_size(hex_width).min_size(320.0).show(
			ui,
			|ui| {
				self.hex_ui(ui, &mut focus);
			},
		);
		egui::CentralPanel::default().show(ui, |ui| {
			egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
				page(ui, |ui| {
					ui.set_max_width(720.0);
					if let Some(chosen) = self.fields_ui(ui, &mut focus, signing_keyvault) {
						action = Some(chosen);
					}
				});
			});
		});

		if let Some(range) = focus.clicked {
			self.hex.select(range.start as u64..range.end as u64);
			self.selected = Some(range);
		}
		self.paint_highlights(ui, focus.hovered.or_else(|| self.selected.clone()));

		action
	}

	fn hex_ui(&mut self, ui: &mut Ui, focus: &mut Focus) {
		let colors = theme::colors(ui);
		let layout = self.layout();
		let label = match &self.selected {
			Some(range) => field_at(layout, range.start).map(|field| (field, range.start)),
			None => None,
		};
		ui.horizontal(|ui| match label {
			Some((field, offset)) => {
				ui.label(RichText::new(format!("{offset:#06X}")).monospace().color(colors.dim));
				ui.label(RichText::new(field_label(field)).color(colors.strong));
			}
			None => {
				ui.label(
					RichText::new(format!("{} bytes, {}", self.bytes.len(), layout_label(layout))).color(colors.dim),
				);
			}
		});

		let response = self.hex.show(ui);
		if let Some(offset) = response.hovered_offset
			&& let Some(field) = field_at(layout, offset.get() as usize)
		{
			focus.hovered = layout.field_range(field);
		}
		if response.interacted_pane.is_some()
			&& let Some(cursor) = response.cursor_offset
		{
			self.selected = field_at(layout, cursor.get() as usize).and_then(|field| layout.field_range(field));
		}
	}

	fn paint_highlights(&mut self, ui: &Ui, focused: Option<Range<usize>>) {
		let dark = ui.visuals().dark_mode;
		if self.painted.as_ref().is_some_and(|(painted_dark, painted)| *painted_dark == dark && *painted == focused) {
			return;
		}

		// Opaque tints: the hex view picks the text color from the tint's luminance, which a
		// translucent tint misleads.
		let base = ui.visuals().extreme_bg_color;
		let accent = theme::colors(ui).accent;
		let tint = |amount: f32| base.lerp_to_gamma(accent, amount);
		let layout = self.layout();
		let mut highlights: Vec<Highlight> = KeyVaultField::ALL
			.iter()
			.filter_map(|field| layout.field_range(*field))
			.enumerate()
			.map(|(index, range)| Highlight {
				range: range.start as u64..range.end as u64,
				color: tint(if index % 2 == 0 { 0.06 } else { 0.12 }),
			})
			.collect();
		if let Some(range) = &focused {
			highlights.push(Highlight { range: range.start as u64..range.end as u64, color: tint(0.30) });
		}

		self.hex.set_highlights(highlights);
		self.painted = Some((dark, focused));
	}

	fn fields_ui(&self, ui: &mut Ui, focus: &mut Focus, signing_keyvault: bool) -> Option<Action> {
		let layout = self.layout();
		let kv = &self.keyvault;
		let config = &kv.config;
		let keys = &kv.keys;
		let cert = &kv.console_certificate;
		let cert_range = layout.field_range(KeyVaultField::ConsoleCertificate);
		let in_cert =
			|field: Range<usize>| cert_range.as_ref().map(|range| range.start + field.start..range.start + field.end);
		let colors = theme::colors(ui);
		let mut action = None;

		InfoView::new("keyvault").show(ui, |view| {
			macro_rules! rows {
				($grid:expr) => {
					Rows {
						grid: $grid,
						focus: &mut *focus,
						bytes: &self.bytes,
						layout,
						show_keys: self.show_keys,
						colors,
					}
				};
			}

			view.section("Console", |grid| {
				let mut rows = rows!(grid);
				rows.field(KeyVaultField::ConsoleSerialNumber, &keys.console_serial_number);
				rows.mono("Console ID", hex_string(&cert.console_id.0), in_cert(certificate::CONSOLE_ID));
				rows.mono("Part number", cert.console_part_number.to_string(), in_cert(certificate::PART_NUMBER));
				rows.text(
					"Manufacturing date",
					cert.manufacturing_date.to_string(),
					in_cert(certificate::MANUFACTURING_DATE),
				);
				rows.text("Console type", console_type_label(cert.console_type), in_cert(certificate::CONSOLE_TYPE));
				if kv.revision() != ConsoleRevision::Unknown {
					rows.text("Revision", format!("{:?}", kv.revision()), in_cert(certificate::PART_NUMBER));
				}
				rows.field(KeyVaultField::GameRegion, &region_label(kv.game_region().0));
				rows.field(KeyVaultField::MoboSerialNumber, &text_or_hex(&keys.mobo_serial_number));
			});

			view.section("Checks", |grid| {
				let mut rows = rows!(grid);
				match &self.checks.signer {
					Ok(()) => rows.status("Console key", true, "Usable"),
					Err(error) => rows.status("Console key", false, error),
				}
				rows.status("Certificate", self.checks.certificate_ok, &self.checks.certificate);
				match self.cpu_key {
					Some(cpu_key) => {
						rows.status("Digest", true, "Matches the CPU key");
						rows.mono("CPU key", cpu_key.to_string(), None);
					}
					None if kv.header.hmac_sha_hash.is_some() => {
						rows.text("Digest", "Not checked without the CPU key".to_owned(), None)
					}
					None => rows.text("Digest", "Not in the file".to_owned(), None),
				}
				let usable = self.checks.signer.is_ok();
				let chosen = rows.grid.row("Package signing", |ui| {
					if signing_keyvault {
						ui.label(RichText::new("In use").color(colors.ok));
						false
					} else if usable {
						quiet_button(ui, icons::SEAL_CHECK, "Use for package signing").clicked()
					} else {
						ui.label(RichText::new("Not available").color(colors.dim));
						false
					}
				});
				if chosen == Some(true) {
					action = Some(Action::UseForSigning);
				}
			});

			view.section("Configuration", |grid| {
				let mut rows = rows!(grid);
				rows.field(KeyVaultField::ManufacturingMode, &format!("{:02X}", config.manufacturing_mode));
				rows.field(KeyVaultField::AlternateKeyVault, &format!("{:02X}", config.alternate_key_vault));
				rows.field(
					KeyVaultField::RestrictedPrivilegesFlags,
					&privilege_flags_label(config.restricted_privileges_flags),
				);
				rows.field(
					KeyVaultField::RestrictedPrivileges,
					&restricted_privileges_label(config.restricted_privileges),
				);
				rows.field(KeyVaultField::OddFeatures, &format!("{:04X}", config.odd_features.bits()));
				rows.field(KeyVaultField::OddAuthType, &odd_auth_type_label(config.odd_authtype));
				rows.field(KeyVaultField::RestrictedHvextLoader, &format!("{:08X}", config.restricted_hvext_loader));
				rows.field(KeyVaultField::PolicyFlashSize, &format!("{:08X}", config.policy_flash_size));
				rows.field(KeyVaultField::PolicyBuiltinUsbmuSize, &format!("{:08X}", config.policy_builtin_usbmu_size));
				rows.text("Layout", layout_label(layout).to_owned(), None);
				match &kv.header.hmac_sha_hash {
					Some(digest) => rows.field(KeyVaultField::HmacDigest, &hex_string(digest)),
					None => rows.text(field_label(KeyVaultField::HmacDigest), "None".to_owned(), None),
				}
				rows.field(KeyVaultField::Confounder, &hex_string(&kv.header.confounder));
			});

			view.section("Certificate", |grid| {
				let mut rows = rows!(grid);
				rows.mono("Size", format!("{:04X}", cert.cert_size), in_cert(certificate::SIZE));
				rows.mono("Privileges", format!("{:04X}", cert.privileges.bits()), in_cert(certificate::PRIVILEGES));
				rows.mono(
					"Public exponent",
					format!("{:08X}", cert.public_exponent),
					in_cert(certificate::PUBLIC_EXPONENT),
				);
				rows.long_hex("Public modulus", &cert.public_modulus, in_cert(certificate::PUBLIC_MODULUS));
				rows.long_hex("Signature", &cert.signature, in_cert(certificate::SIGNATURE));
			});

			view.section("Keys", |grid| {
				let mut rows = rows!(grid);
				rows.key(KeyVaultField::DvdKey, &keys.dvd_key);
				rows.key(KeyVaultField::ConsoleObfuscationKey, &keys.console_obfuscation_key);
				rows.key(KeyVaultField::KeyObfuscationKey, &keys.key_obfuscation_key);
				rows.key(KeyVaultField::RoamableObfuscationKey, &keys.roamable_obfuscation_key);
				rows.key(KeyVaultField::PrimaryActivationKey, &keys.primary_activation_key);
				rows.key(KeyVaultField::SecondaryActivationKey, &keys.secondary_activation_key);
				rows.key(KeyVaultField::GlobalDevice2desKey1, &keys.global_device_2des_key1);
				rows.key(KeyVaultField::GlobalDevice2desKey2, &keys.global_device_2des_key2);
				rows.key(KeyVaultField::WirelessControllerMs2desKey1, &keys.wireless_controller_ms_2des_key1);
				rows.key(KeyVaultField::WirelessControllerMs2desKey2, &keys.wireless_controller_ms_2des_key2);
				rows.key(KeyVaultField::WiredWebcamMs2desKey, &keys.wired_webcam_ms_2des_key);
				rows.key(KeyVaultField::WiredControllerMs2desKey, &keys.wired_controller_ms_2des_key);
				rows.key(KeyVaultField::MemoryUnitMs2desKey, &keys.memory_unit_ms_2des_key);
				rows.key(KeyVaultField::OtherXsm3DeviceMs2desKey, &keys.other_xsm3_device_ms_2des_key);
				rows.key(KeyVaultField::WirelessController2desKey1, &keys.wireless_controller_2des_key1);
				rows.key(KeyVaultField::WirelessController2desKey2, &keys.wireless_controller_2des_key2);
				rows.key(KeyVaultField::WiredWebcam2desKey, &keys.wired_webcam_2des_key);
				rows.key(KeyVaultField::WiredController2desKey, &keys.wired_controller_2des_key);
				rows.key(KeyVaultField::MemoryUnit2desKey, &keys.memory_unit_2des_key);
				rows.key(KeyVaultField::OtherXsm3Device2desKey, &keys.other_xsm3_device_2des_key);
				rows.blob(
					KeyVaultField::ConsolePrivateKey,
					&format!("RSA-1024, {:#X} bytes", XECRYPT_RSAPRV_1024_SIZE),
				);
				rows.blob(KeyVaultField::XeikaPrivateKey, &format!("RSA-2048, {:#X} bytes", XECRYPT_RSAPRV_2048_SIZE));
				rows.blob(KeyVaultField::CardeaPrivateKey, &format!("RSA-1024, {:#X} bytes", XECRYPT_RSAPRV_1024_SIZE));
				rows.blob(KeyVaultField::XeikaCertificate, &format!("{:#X} bytes", kv.xeika_certificate.len()));
				rows.blob(KeyVaultField::CardeaCertificate, &format!("{:#X} bytes", kv.cardea_certificate.len()));
			});
		});

		action
	}
}

/// What the document toolbar or its fields asked for.
enum Action {
	Open,
	SaveDecrypted,
	SaveEncrypted,
	UseForSigning,
}

/// Property rows tied to byte ranges: hovering one highlights its bytes, clicking selects them.
struct Rows<'g, 'u, 'f> {
	grid: &'g mut InfoGrid<'u>,
	focus: &'f mut Focus,
	/// The file the ranges index.
	bytes: &'f [u8],
	layout: KeyVaultLayout,
	show_keys: bool,
	colors: &'static theme::Colors,
}

/// How a row's value is drawn.
#[derive(Clone, Copy)]
struct Style {
	monospace: bool,
	color: Option<egui::Color32>,
	/// Drawn before the value, not copied with it.
	icon: Option<&'static str>,
}

impl Style {
	const TEXT: Self = Self { monospace: false, color: None, icon: None };
	const MONO: Self = Self { monospace: true, color: None, icon: None };
}

impl Rows<'_, '_, '_> {
	fn field(&mut self, field: KeyVaultField, value: &str) {
		let range = self.layout.field_range(field);
		self.add(field_label(field), value.to_owned(), Style::MONO, true, range);
	}

	/// A key; its menu copies the bytes even while keys are hidden.
	fn key(&mut self, field: KeyVaultField, key: &[u8]) {
		let range = self.layout.field_range(field);
		if self.show_keys {
			self.add(field_label(field), hex_string(key), Style::MONO, false, range);
		} else {
			let hidden = Style { color: Some(self.colors.dim), ..Style::TEXT };
			self.add(field_label(field), "Hidden".to_owned(), hidden, false, range);
		}
	}

	fn blob(&mut self, field: KeyVaultField, description: &str) {
		let range = self.layout.field_range(field);
		self.add(field_label(field), description.to_owned(), Style::TEXT, false, range);
	}

	fn text(&mut self, label: &str, value: String, range: Option<Range<usize>>) {
		self.add(label, value, Style::TEXT, true, range);
	}

	fn mono(&mut self, label: &str, value: String, range: Option<Range<usize>>) {
		self.add(label, value, Style::MONO, true, range);
	}

	/// A pass or fail check, colored by its outcome.
	fn status(&mut self, label: &str, ok: bool, text: &str) {
		let (icon, color) =
			if ok { (icons::CHECK_CIRCLE, self.colors.ok) } else { (icons::X_CIRCLE, self.colors.error) };
		let style = Style { monospace: false, color: Some(color), icon: Some(icon) };
		self.add(label, text.to_owned(), style, true, None);
	}

	/// A value too long for the grid: its first bytes; the menu copies all of them.
	fn long_hex(&mut self, label: &str, bytes: &[u8], range: Option<Range<usize>>) {
		const SHOWN: usize = 16;

		self.add(label, format!("{}...", hex_string(&bytes[..SHOWN])), Style::MONO, false, range);
	}

	/// `copyable` offers "Copy" of the shown value; the field's bytes, when it has a range, get the
	/// byte copy formats and "Select in hex".
	fn add(&mut self, label: &str, value: String, style: Style, copyable: bool, range: Option<Range<usize>>) {
		let focus = &mut *self.focus;
		let bytes = self.bytes;
		let shown = match style.icon {
			Some(icon) => format!("{icon}  {value}"),
			None => value.clone(),
		};
		self.grid.value_row(label, &shown, |ui, marks| {
			let text_style = if style.monospace { egui::TextStyle::Monospace } else { egui::TextStyle::Body };
			let color = style.color.unwrap_or_else(|| ui.visuals().text_color());
			let format = egui::TextFormat::simple(text_style.resolve(ui.style()), color);
			let text = marked_with(&shown, marks, format, mark_color(ui));
			let mut response = ui.add(egui::Label::new(text).sense(egui::Sense::click()));
			if range.is_some() {
				response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
			}
			if response.hovered() {
				focus.hovered = range.clone();
			}
			if response.clicked() {
				focus.clicked = range.clone();
			}
			response.context_menu(|ui| {
				if copyable {
					if menu_item(ui, icons::COPY, "Copy") {
						ui.ctx().copy_text(value.clone());
					}
					if menu_item(ui, icons::COPY_SIMPLE, "Copy with label") {
						ui.ctx().copy_text(format!("{label}: {value}"));
					}
				}
				let Some(range) = &range else {
					return;
				};
				if copyable {
					ui.separator();
				}
				bytes_menu_items(ui, &bytes[range.clone()]);
				ui.separator();
				if menu_item(ui, icons::CROSSHAIR, "Select in hex") {
					focus.clicked = Some(range.clone());
				}
			});
		});
	}
}

impl Tool for KeyVaultTool {
	fn kind(&self) -> ToolKind {
		ToolKind::KeyVault
	}

	fn title(&self) -> String {
		match &self.state {
			State::Empty => self.kind().name().to_owned(),
			State::Failed { name, .. } => name.clone(),
			State::Encrypted(encrypted) => encrypted.name.clone(),
			State::Open(document) => document.name.clone(),
		}
	}

	fn ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		self.poll(ui.ctx(), cx.notify);

		if self.is_loading() {
			let title = if self.reading.is_running() { "Reading keyvault" } else { "Checking keyvault" };
			progress_view(ui, title, None);
			return;
		}

		let saving = self.is_saving();
		match &mut self.state {
			State::Empty => self.empty_ui(ui),
			State::Failed { message, .. } => {
				let dismissed = page(ui, |ui| error_banner(ui, message));
				if dismissed {
					self.state = State::Empty;
				} else {
					self.empty_ui(ui);
				}
			}
			State::Encrypted(encrypted) => match encrypted.decrypting.poll() {
				Some(Ok(Ok(Decrypted { bytes, checks, cpu_key }))) => {
					let name = encrypted.name.clone();
					let source = encrypted.source.take();
					self.state =
						State::Open(Box::new(Document::new(name, bytes, checks, Some(CpuKey(cpu_key)), source)));
				}
				result => {
					match result {
						Some(Ok(Err(error))) => encrypted.error = Some(error),
						Some(Err(error)) => encrypted.error = Some(format!("Cannot decrypt: {error}")),
						Some(Ok(Ok(_))) | None => {}
					}
					if let Some(cpu_key) = encrypted_ui(ui, encrypted) {
						encrypted.error = None;
						let input = CryptInput { bytes: encrypted.bytes.clone(), cpu_key: cpu_key.0 };
						encrypted.decrypting.set(offload(ui.ctx(), input, decrypt));
					}
				}
			},
			State::Open(document) => {
				let signing_keyvault = document.is_signing_keyvault(&cx.settings.keyvault);
				match document.ui(ui, signing_keyvault, saving) {
					Some(Action::Open) => self.pending = Some(Pending::Pick),
					Some(Action::SaveDecrypted) => self.pending = Some(Pending::SaveDecrypted),
					Some(Action::SaveEncrypted) => self.open_encrypt_dialog(),
					Some(Action::UseForSigning) => self.use_for_signing(cx),
					None => {}
				}
			}
		}

		self.encrypt_dialog_ui(ui);
		if self.pending.is_some() {
			ui.ctx().request_repaint();
		}
	}

	fn has_document(&self) -> bool {
		!matches!(self.state, State::Empty)
	}

	fn open(&mut self, file: FileHandle, _cx: &mut ToolContext<'_>) {
		self.pending = Some(Pending::Load(file));
	}

	fn commands(&self) -> Vec<Command> {
		match &self.state {
			State::Open(_) => vec![SAVE_DECRYPTED, SAVE_ENCRYPTED, USE_FOR_SIGNING, TOGGLE_KEYS],
			_ => Vec::new(),
		}
	}

	fn run_command(&mut self, id: &str, cx: &mut ToolContext<'_>) {
		match id {
			id if id == OPEN.id => self.pending = Some(Pending::Pick),
			id if id == SAVE_DECRYPTED.id && !self.is_saving() => self.pending = Some(Pending::SaveDecrypted),
			id if id == SAVE_ENCRYPTED.id && !self.is_saving() => self.open_encrypt_dialog(),
			id if id == USE_FOR_SIGNING.id => self.use_for_signing(cx),
			id if id == TOGGLE_KEYS.id => {
				if let State::Open(document) = &mut self.state {
					document.show_keys = !document.show_keys;
				}
			}
			_ => {}
		}
	}
}

/// The CPU key entry of an encrypted keyvault; the key once the user asks to decrypt with it.
fn encrypted_ui(ui: &mut Ui, encrypted: &mut Encrypted) -> Option<CpuKey> {
	let busy = encrypted.decrypting.is_running();
	let mut decrypt = false;
	empty_state(ui, icons::LOCK, &encrypted.name, "Encrypted keyvault. Decrypt it with the console's CPU key.", |ui| {
		let field = ui.add_enabled(
			!busy,
			egui::TextEdit::singleline(&mut encrypted.cpu_key)
				.font(egui::TextStyle::Monospace)
				.hint_text("CPU key")
				.desired_width(300.0),
		);
		decrypt |= field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
		decrypt |= ui.add_enabled(!busy, egui::Button::new(format!("{}  Decrypt", icons::LOCK_OPEN))).clicked();
		if busy {
			ui.spinner();
		}
	});
	if let Some(error) = &encrypted.error {
		let colors = theme::colors(ui);
		ui.vertical_centered(|ui| ui.label(RichText::new(error).color(colors.error)));
	}
	if !decrypt || busy {
		return None;
	}

	match encrypted.cpu_key.parse::<CpuKey>() {
		Ok(cpu_key) => Some(cpu_key),
		Err(error) => {
			encrypted.error = Some(error.to_string());
			None
		}
	}
}

/// Runs in a worker: parses the file and makes the RSA checks of a decrypted keyvault.
fn analyze(bytes: Vec<u8>) -> Analysis {
	match KeyVault::parse(&bytes) {
		Ok(keyvault) => {
			let checks = Checks::of(&keyvault);
			Analysis::Decrypted { bytes, checks }
		}
		Err(KeyVaultError::UnrecognizedLayout) if bytes.len() == KEYVAULT_SIZE_FULL => Analysis::Encrypted { bytes },
		Err(error) => Analysis::Failed(error.to_string()),
	}
}

/// Runs in a worker: decrypts with the CPU key and checks the result.
fn decrypt(input: CryptInput) -> Result<Decrypted, String> {
	let decrypted = keyvault::decrypt(&input.bytes, &CpuKey(input.cpu_key)).map_err(|error| error.to_string())?;
	let keyvault = KeyVault::parse(decrypted.as_slice()).map_err(|error| format!("Decrypted, but {error}"))?;
	let checks = Checks::of(&keyvault);

	Ok(Decrypted { bytes: decrypted.to_vec(), checks, cpu_key: input.cpu_key })
}

/// Runs in a worker: the keyvault in the full layout, encrypted with the CPU key.
fn encrypt(input: CryptInput) -> Result<Vec<u8>, String> {
	let image = keyvault::to_full_image(&input.bytes).map_err(|error| error.to_string())?;

	Ok(keyvault::encrypt(&image, &CpuKey(input.cpu_key)).to_vec())
}

/// The field whose bytes include `offset`.
fn field_at(layout: KeyVaultLayout, offset: usize) -> Option<KeyVaultField> {
	KeyVaultField::ALL.into_iter().find(|field| layout.field_range(*field).is_some_and(|range| range.contains(&offset)))
}

fn field_label(field: KeyVaultField) -> &'static str {
	match field {
		KeyVaultField::HmacDigest => "HMAC digest",
		KeyVaultField::Confounder => "Confounder",
		KeyVaultField::ManufacturingMode => "Manufacturing mode",
		KeyVaultField::AlternateKeyVault => "Alternate keyvault",
		KeyVaultField::RestrictedPrivilegesFlags => "Privilege flags",
		KeyVaultField::OddFeatures => "ODD features",
		KeyVaultField::OddAuthType => "ODD auth type",
		KeyVaultField::RestrictedHvextLoader => "Restricted HVEX loader",
		KeyVaultField::PolicyFlashSize => "Policy flash size",
		KeyVaultField::PolicyBuiltinUsbmuSize => "Policy built-in MU size",
		KeyVaultField::RestrictedPrivileges => "Restricted privileges",
		KeyVaultField::ConsoleSerialNumber => "Serial",
		KeyVaultField::MoboSerialNumber => "Motherboard serial",
		KeyVaultField::GameRegion => "Region",
		KeyVaultField::ConsoleObfuscationKey => "Console obfuscation key",
		KeyVaultField::KeyObfuscationKey => "Key obfuscation key",
		KeyVaultField::RoamableObfuscationKey => "Roamable obfuscation key",
		KeyVaultField::DvdKey => "DVD key",
		KeyVaultField::PrimaryActivationKey => "Primary activation key",
		KeyVaultField::SecondaryActivationKey => "Secondary activation key",
		KeyVaultField::GlobalDevice2desKey1 => "Global device 2DES key 1",
		KeyVaultField::GlobalDevice2desKey2 => "Global device 2DES key 2",
		KeyVaultField::WirelessControllerMs2desKey1 => "Wireless controller MS 2DES key 1",
		KeyVaultField::WirelessControllerMs2desKey2 => "Wireless controller MS 2DES key 2",
		KeyVaultField::WiredWebcamMs2desKey => "Wired webcam MS 2DES key",
		KeyVaultField::WiredControllerMs2desKey => "Wired controller MS 2DES key",
		KeyVaultField::MemoryUnitMs2desKey => "Memory unit MS 2DES key",
		KeyVaultField::OtherXsm3DeviceMs2desKey => "Other XSM3 device MS 2DES key",
		KeyVaultField::WirelessController2desKey1 => "Wireless controller 2DES key 1",
		KeyVaultField::WirelessController2desKey2 => "Wireless controller 2DES key 2",
		KeyVaultField::WiredWebcam2desKey => "Wired webcam 2DES key",
		KeyVaultField::WiredController2desKey => "Wired controller 2DES key",
		KeyVaultField::MemoryUnit2desKey => "Memory unit 2DES key",
		KeyVaultField::OtherXsm3Device2desKey => "Other XSM3 device 2DES key",
		KeyVaultField::ConsolePrivateKey => "Console private key",
		KeyVaultField::XeikaPrivateKey => "Xeika private key",
		KeyVaultField::CardeaPrivateKey => "Cardea private key",
		KeyVaultField::ConsoleCertificate => "Console certificate",
		KeyVaultField::XeikaCertificate => "Xeika certificate",
		KeyVaultField::CardeaCertificate => "Cardea certificate",
	}
}

fn layout_label(layout: KeyVaultLayout) -> &'static str {
	match layout {
		KeyVaultLayout::Full => "Full (0x4000)",
		KeyVaultLayout::TruncatedTail => "Truncated tail (0x3FF0)",
		KeyVaultLayout::WithoutDigest => "No digest (0x3FF0)",
	}
}

fn console_type_label(console_type: ConsoleType) -> String {
	let kind = match console_type.kind() {
		ConsoleKind::Retail => "Retail",
		ConsoleKind::Devkit => "Devkit",
		ConsoleKind::Unknown => "Unknown",
	};
	let mut label = format!("{kind} ({:08X})", console_type.0);
	if console_type.is_testkit() {
		label.push_str(", testkit");
	}
	if console_type.is_recovery_generated() {
		label.push_str(", recovery generated");
	}

	label
}

/// The region with the name of its area (high byte).
fn region_label(region: u16) -> String {
	let area = match region {
		0x7FFF => "All regions",
		value => match value >> 8 {
			0x00 => "NTSC-U",
			0x01 => "NTSC-J",
			0x02 => "PAL",
			_ => "Unknown",
		},
	};

	format!("{region:04X}  {area}")
}

fn privilege_flags_label(flags: PrivilegeRestrictionFlags) -> String {
	let names: Vec<&str> = flags.iter_names().map(|(name, _)| flag_name(name)).collect();

	with_names(format!("{:02X}", flags.bits()), &names)
}

fn restricted_privileges_label(privileges: RestrictedPrivileges) -> String {
	let names: Vec<&str> = privileges.iter_names().map(|(name, _)| flag_name(name)).collect();

	with_names(format!("{:016X}", privileges.bits()), &names)
}

fn odd_auth_type_label(auth_type: OddAuthType) -> String {
	let names: &[&str] = if auth_type.contains(OddAuthType::ODD_AUTH_EXT_CONTROL) { &["Ext control"] } else { &[] };

	with_names(format!("{:04X}", auth_type.bits()), names)
}

fn flag_name(name: &str) -> &'static str {
	match name {
		"CLEAR_ALL" => "Clear all",
		"MASK_WITH_STORED" => "Mask with stored",
		"DEVKIT" => "Devkit",
		"ALLOW_SYSTEM_UPDATE" => "System update",
		_ => "Unnamed",
	}
}

fn with_names(hex: String, names: &[&str]) -> String {
	if names.is_empty() { hex } else { format!("{hex}  {}", names.join(", ")) }
}

fn certificate_status_label(status: CertificateStatus) -> (bool, String) {
	match status {
		CertificateStatus::Verified { key } => (true, format!("Verified with key {key}")),
		CertificateStatus::KeyUnavailable { key } => (false, format!("Key {key} is not available")),
		CertificateStatus::Invalid { key } => (false, format!("Invalid for key {key}")),
	}
}

/// Printable ASCII as text, anything else as hex.
fn text_or_hex(bytes: &[u8]) -> String {
	let end = bytes.iter().rposition(|byte| *byte != 0).map_or(0, |index| index + 1);
	let text = &bytes[..end];
	if !text.is_empty() && text.iter().all(|byte| byte.is_ascii_graphic() || *byte == b' ') {
		String::from_utf8_lossy(text).into_owned()
	} else {
		hex_string(bytes)
	}
}

fn file_stem(name: &str) -> &str {
	name.rsplit_once('.').map_or(name, |(stem, _)| stem)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn bundled_keyvault_signs_packages() {
		let signer = KeyVaultChoice::Bundled.console_signer().expect("the bundled keyvault has a usable console key");
		let signature = signer.sign(&[0x11; 20]).expect("the console key signs");

		assert_eq!(signature.verify(&[0x11; 20]).signature, Ok(()));
	}
}
