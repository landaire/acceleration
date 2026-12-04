use egui::Ui;
use egui_phosphor::regular as icons;

use crate::io::FileHandle;
use crate::keys::KeyVaultChoice;
use crate::notify::Notifier;
use crate::settings::Settings;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::theme;
use crate::theme::ThemeChoice;
use crate::widgets::common::card;
use crate::widgets::common::page;
use crate::widgets::props::PropertyGrid;

/// What the settings tab shows about the signing keyvault, computed once per keyvault: building
/// the console key is RSA work.
struct KeyVaultSummary {
	fingerprint: u64,
	details: Result<KeyVaultDetails, String>,
}

struct KeyVaultDetails {
	console_id: String,
	serial: String,
	signer: Result<(), String>,
}

impl KeyVaultSummary {
	fn fingerprint(choice: &KeyVaultChoice) -> u64 {
		use std::hash::Hash;
		use std::hash::Hasher;

		let mut hasher = std::collections::hash_map::DefaultHasher::new();
		choice.bytes().hash(&mut hasher);
		hasher.finish()
	}

	fn of(choice: &KeyVaultChoice) -> Self {
		let details = choice.keyvault().map_err(|error| error.to_string()).map(|keyvault| KeyVaultDetails {
			console_id: crate::widgets::common::hex_string(&keyvault.console_id().0),
			serial: keyvault.console_serial().to_owned(),
			signer: choice.console_signer().map(|_| ()).map_err(|error| error.to_string()),
		});

		Self { fingerprint: Self::fingerprint(choice), details }
	}
}

/// The settings tab.
pub struct SettingsView {
	picking: TaskSlot<Option<FileHandle>>,
	loading: TaskSlot<(String, std::io::Result<Vec<u8>>)>,
	summary: Option<KeyVaultSummary>,
}

impl SettingsView {
	pub fn new() -> Self {
		Self { picking: TaskSlot::new(), loading: TaskSlot::new(), summary: None }
	}

	pub fn ui(&mut self, ui: &mut Ui, settings: &mut Settings, notify: &mut Notifier) {
		self.poll(ui.ctx(), settings, notify);

		egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
			page(ui, |ui| {
				ui.set_max_width(640.0);
				card(ui, Some("Appearance"), |ui| {
					PropertyGrid::show(ui, "appearance", |grid| {
						grid.row("Theme", |ui| {
							egui::ComboBox::from_id_salt("settings_theme")
								.selected_text(settings.theme.label())
								.show_ui(ui, |ui| {
									for choice in ThemeChoice::ALL {
										if ui.selectable_label(settings.theme == choice, choice.label()).clicked() {
											settings.theme = choice;
											theme::apply(ui.ctx(), choice);
										}
									}
								});
						});
					});
				});
				ui.add_space(8.0);
				card(ui, Some("Package signing"), |ui| self.keyvault(ui, settings));
			});
		});
	}

	fn keyvault(&mut self, ui: &mut Ui, settings: &mut Settings) {
		let fingerprint = KeyVaultSummary::fingerprint(&settings.keyvault);
		if self.summary.as_ref().is_none_or(|summary| summary.fingerprint != fingerprint) {
			self.summary = Some(KeyVaultSummary::of(&settings.keyvault));
		}
		let Some(summary) = &self.summary else {
			return;
		};

		let busy = self.picking.is_running() || self.loading.is_running();
		let mut pick = false;
		PropertyGrid::show(ui, "keyvault", |grid| {
			grid.row("Keyvault", |ui| {
				ui.horizontal(|ui| {
					egui::ComboBox::from_id_salt("settings_keyvault")
						.selected_text(settings.keyvault.label())
						.width(220.0)
						.show_ui(ui, |ui| {
							let bundled = matches!(settings.keyvault, KeyVaultChoice::Bundled);
							if ui.selectable_label(bundled, KeyVaultChoice::Bundled.label()).clicked() {
								settings.keyvault = KeyVaultChoice::Bundled;
							}
							if let KeyVaultChoice::Custom { name, .. } = &settings.keyvault {
								let _ = ui.selectable_label(true, name);
							}
							ui.separator();
							if ui.button(format!("{}  Choose file...", icons::FOLDER_OPEN)).clicked() {
								pick = true;
							}
						});
					if busy {
						ui.spinner();
					}
				});
			});
			match &summary.details {
				Ok(details) => {
					grid.mono("Console ID", details.console_id.clone());
					grid.mono("Serial", details.serial.clone());
					grid.status(
						"Console key",
						details.signer.is_ok(),
						match &details.signer {
							Ok(()) => "Usable".to_owned(),
							Err(error) => error.clone(),
						},
					);
				}
				Err(error) => grid.status("Status", false, error.clone()),
			}
		});

		if pick && !busy {
			self.picking.set(crate::io::pick_file(ui.ctx(), &[]));
		}
	}

	fn poll(&mut self, ctx: &egui::Context, settings: &mut Settings, notify: &mut Notifier) {
		if let Some(Some(file)) = self.picking.poll() {
			self.loading.set(Task::spawn(ctx, async move { (file.name(), file.read_all().await) }));
		}

		let Some((name, result)) = self.loading.poll() else {
			return;
		};
		let bytes = match result {
			Ok(bytes) => bytes,
			Err(error) => {
				notify.error(format!("Cannot read {name}: {error}"));
				return;
			}
		};
		let choice = KeyVaultChoice::Custom { name: name.clone(), bytes };
		if let Err(error) = choice.console_signer() {
			notify.error(format!("{name}: {error}"));
			return;
		}
		settings.keyvault = choice;
		notify.success(format!("Packages are now signed with {name}"));
	}
}
