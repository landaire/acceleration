//! The page of a tab that is not connected: address entry, saved consoles and discovery.

use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;

use super::DevkitSettings;
use super::SavedConsole;
use crate::theme;
use crate::widgets::common::card;
use crate::widgets::common::page;

#[cfg(not(target_arch = "wasm32"))]
type ScanResult = Result<Vec<openxbdm_client::discovery::DiscoveredConsole>, String>;

pub struct ConnectForm {
	address: String,
	save_name: String,
	prefilled: bool,
	focus_address: bool,
	#[cfg(not(target_arch = "wasm32"))]
	scan: crate::tasks::TaskSlot<ScanResult>,
	#[cfg(not(target_arch = "wasm32"))]
	found: Option<ScanResult>,
}

impl ConnectForm {
	pub fn new() -> Self {
		Self {
			address: String::new(),
			save_name: String::new(),
			prefilled: false,
			focus_address: false,
			#[cfg(not(target_arch = "wasm32"))]
			scan: crate::tasks::TaskSlot::new(),
			#[cfg(not(target_arch = "wasm32"))]
			found: None,
		}
	}

	/// Moves keyboard focus to the address field on the next frame.
	pub fn focus(&mut self) {
		self.focus_address = true;
	}

	/// Shows the page; returns the address to connect to.
	pub fn show(&mut self, ui: &mut Ui, settings: &mut DevkitSettings, error: &mut Option<String>) -> Option<String> {
		if !self.prefilled {
			self.prefilled = true;
			if let Some(last) = &settings.last_console {
				self.address.clone_from(last);
			}
		}

		#[cfg(not(target_arch = "wasm32"))]
		if let Some(result) = self.scan.poll() {
			self.found = Some(result);
		}

		let mut connect = None;
		egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
			page(ui, |ui| {
				ui.set_max_width(720.0);
				let colors = theme::colors(ui);
				card(ui, None, |ui| {
					egui::Grid::new("devkit_connect").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
						ui.label(RichText::new("Console").color(colors.dim));
						self.address_row(ui, settings, &mut connect);
						ui.end_row();
					});
					if let Some(message) = error.as_deref() {
						ui.add_space(6.0);
						ui.add(
							egui::Label::new(
								RichText::new(format!("{}  {message}", icons::WARNING_CIRCLE)).color(colors.error),
							)
							.wrap(),
						);
					}
				});

				if !settings.consoles.is_empty() {
					ui.add_space(10.0);
					card(ui, Some("Saved consoles"), |ui| saved(ui, settings, &mut connect));
				}

				#[cfg(not(target_arch = "wasm32"))]
				{
					ui.add_space(10.0);
					card(ui, Some("Discovery"), |ui| self.discovery(ui, settings, &mut connect));
				}
			});
		});

		connect
	}

	fn address_row(&mut self, ui: &mut Ui, settings: &mut DevkitSettings, connect: &mut Option<String>) {
		ui.horizontal(|ui| {
			let response = ui.add(
				egui::TextEdit::singleline(&mut self.address).hint_text("Name or IP address").desired_width(240.0),
			);
			if std::mem::take(&mut self.focus_address) {
				response.request_focus();
			}
			let submitted = response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
			let address = self.address.trim();
			let clicked = ui
				.add_enabled(!address.is_empty(), egui::Button::new(format!("{}  Connect", icons::PLUGS_CONNECTED)))
				.clicked();
			if (submitted || clicked) && !address.is_empty() {
				*connect = Some(address.to_owned());
			}

			ui.add_space(16.0);
			ui.add(egui::TextEdit::singleline(&mut self.save_name).hint_text("Save as").desired_width(140.0));
			let name = self.save_name.trim();
			if ui.add_enabled(!address.is_empty() && !name.is_empty(), egui::Button::new("Save")).clicked() {
				save_console(settings, name, address);
				self.save_name.clear();
			}
		});
	}

	#[cfg(not(target_arch = "wasm32"))]
	fn discovery(&mut self, ui: &mut Ui, settings: &mut DevkitSettings, connect: &mut Option<String>) {
		use openxbdm_client::discovery::DiscoveryConfig;

		let colors = theme::colors(ui);
		ui.horizontal(|ui| {
			let scanning = self.scan.is_running();
			if ui.add_enabled(!scanning, egui::Button::new(format!("{}  Scan", icons::BROADCAST))).clicked() {
				self.scan.set(crate::tasks::Task::blocking(ui.ctx(), || {
					let runtime = super::transport::runtime().map_err(|error| error.to_string())?;
					runtime
						.block_on(openxbdm_client::discovery::discover_all(DiscoveryConfig::broadcast()))
						.map_err(|report| report.current_context().to_string())
				}));
			}
			if scanning {
				ui.spinner();
			}
		});

		let Some(found) = &self.found else {
			return;
		};
		ui.add_space(6.0);
		match found {
			Err(error) => {
				ui.label(RichText::new(error).color(colors.error));
			}
			Ok(consoles) if consoles.is_empty() => {
				ui.label(RichText::new("No consoles answered").color(colors.dim));
			}
			Ok(consoles) => {
				egui::Grid::new("devkit_found").num_columns(3).spacing([16.0, 6.0]).show(ui, |ui| {
					for console in consoles {
						let address = console.addr.ip().to_string();
						ui.label(RichText::new(&console.name).color(colors.strong));
						ui.label(RichText::new(&address).monospace().color(colors.dim));
						ui.horizontal(|ui| {
							if ui.button("Connect").clicked() {
								*connect = Some(address.clone());
							}
							let saved = settings.consoles.iter().any(|saved| saved.address == address);
							if ui.add_enabled(!saved, egui::Button::new("Save")).clicked() {
								save_console(settings, &console.name, &address);
							}
						});
						ui.end_row();
					}
				});
			}
		}
	}
}

/// Saves a console, replacing a saved console of the same name.
pub fn save_console(settings: &mut DevkitSettings, name: &str, address: &str) {
	let console = SavedConsole { name: name.to_owned(), address: address.to_owned() };
	match settings.consoles.iter_mut().find(|saved| saved.name == name) {
		Some(saved) => *saved = console,
		None => settings.consoles.push(console),
	}
}

fn saved(ui: &mut Ui, settings: &mut DevkitSettings, connect: &mut Option<String>) {
	let colors = theme::colors(ui);
	let mut remove = None;
	egui::Grid::new("devkit_saved").num_columns(3).spacing([16.0, 6.0]).show(ui, |ui| {
		for (index, console) in settings.consoles.iter().enumerate() {
			ui.label(RichText::new(&console.name).color(colors.strong));
			ui.label(RichText::new(&console.address).monospace().color(colors.dim));
			ui.horizontal(|ui| {
				if ui.button("Connect").clicked() {
					*connect = Some(console.address.clone());
				}
				if ui.add(egui::Button::new(icons::TRASH).frame(false)).on_hover_text("Remove").clicked() {
					remove = Some(index);
				}
			});
			ui.end_row();
		}
	});
	if let Some(index) = remove {
		settings.consoles.remove(index);
	}
}
