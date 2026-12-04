//! The page of a tab that is not connected: address entry, saved consoles and discovery.

use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;

use super::DevkitSettings;
use super::SavedConsole;
use crate::theme;
use crate::widgets::common::card;
use crate::widgets::common::icon_button;
use crate::widgets::common::page;
#[cfg(not(target_arch = "wasm32"))]
use crate::widgets::common::quiet_button;
use crate::widgets::copy::menu_item;

#[cfg(not(target_arch = "wasm32"))]
type ScanResult = Result<Vec<openxbdm_client::discovery::DiscoveredConsole>, String>;

const ROW_HEIGHT: f32 = 30.0;
/// Where the address column of a console row starts.
const ADDRESS_OFFSET: f32 = 200.0;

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
				ui.set_max_width(640.0);
				let colors = theme::colors(ui);
				ui.add_space(8.0);
				self.address_row(ui, settings, &mut connect);
				if let Some(message) = error.as_deref() {
					ui.add_space(4.0);
					ui.add(egui::Label::new(RichText::new(message).color(colors.error)).wrap());
				}
				ui.add_space(20.0);

				if !settings.consoles.is_empty() {
					card(ui, Some("Saved"), |ui| saved(ui, settings, &mut connect));
				}

				#[cfg(not(target_arch = "wasm32"))]
				self.discovery(ui, settings, &mut connect);
			});
		});

		connect
	}

	fn address_row(&mut self, ui: &mut Ui, settings: &mut DevkitSettings, connect: &mut Option<String>) {
		ui.horizontal(|ui| {
			let response = ui.add(
				egui::TextEdit::singleline(&mut self.address)
					.hint_text("Console name or IP address")
					.desired_width(280.0),
			);
			if std::mem::take(&mut self.focus_address) {
				response.request_focus();
			}
			let submitted = response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
			let address = self.address.trim().to_owned();
			let clicked = ui
				.add_enabled(!address.is_empty(), egui::Button::new(format!("{}  Connect", icons::PLUGS_CONNECTED)))
				.clicked();
			if (submitted || clicked) && !address.is_empty() {
				*connect = Some(address.clone());
			}

			ui.add_enabled_ui(!address.is_empty(), |ui| {
				let button =
					egui::Button::new(RichText::new(icons::BOOKMARK_SIMPLE).size(16.0)).frame_when_inactive(false);
				let (response, _) = egui::containers::menu::MenuButton::from_button(button).ui(ui, |ui| {
					ui.horizontal(|ui| {
						let name = ui.add(
							egui::TextEdit::singleline(&mut self.save_name).hint_text("Name").desired_width(160.0),
						);
						name.request_focus();
						let entered = name.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
						let trimmed = self.save_name.trim().to_owned();
						let clicked = ui.add_enabled(!trimmed.is_empty(), egui::Button::new("Save")).clicked();
						if (entered || clicked) && !trimmed.is_empty() {
							save_console(settings, &trimmed, &address);
							self.save_name.clear();
							ui.close();
						}
					});
				});
				response.on_hover_text("Save console");
			});
		});
	}

	#[cfg(not(target_arch = "wasm32"))]
	fn discovery(&mut self, ui: &mut Ui, settings: &mut DevkitSettings, connect: &mut Option<String>) {
		use openxbdm_client::discovery::DiscoveryConfig;

		let colors = theme::colors(ui);
		card(ui, Some("On this network"), |ui| {
			let scanning = self.scan.is_running();
			ui.horizontal(|ui| {
				ui.add_enabled_ui(!scanning, |ui| {
					if quiet_button(ui, icons::BROADCAST, "Scan").clicked() {
						self.scan.set(crate::tasks::Task::blocking(ui.ctx(), || {
							let runtime = super::transport::runtime().map_err(|error| error.to_string())?;
							runtime
								.block_on(openxbdm_client::discovery::discover_all(DiscoveryConfig::broadcast()))
								.map_err(|report| report.current_context().to_string())
						}));
					}
				});
				if scanning {
					ui.spinner();
				}
			});

			let Some(found) = &self.found else {
				return;
			};
			match found {
				Err(error) => {
					ui.label(RichText::new(error).color(colors.error));
				}
				Ok(consoles) if consoles.is_empty() => {
					ui.label(RichText::new("No consoles answered").color(colors.dim));
				}
				Ok(consoles) => {
					for console in consoles {
						let address = console.addr.ip().to_string();
						let saved = settings.consoles.iter().any(|saved| saved.address == address);
						let mut save = false;
						let response = console_row(ui, &console.name, &address, |ui| {
							if !saved && icon_button(ui, icons::BOOKMARK_SIMPLE, "Save console").clicked() {
								save = true;
							}
						});
						if response.clicked() {
							*connect = Some(address.clone());
						}
						response.context_menu(|ui| {
							if menu_item(ui, icons::PLUGS_CONNECTED, "Connect") {
								*connect = Some(address.clone());
							}
							if !saved && menu_item(ui, icons::BOOKMARK_SIMPLE, "Save") {
								save = true;
							}
							if menu_item(ui, icons::COPY, "Copy address") {
								ui.ctx().copy_text(address.clone());
							}
						});
						if save {
							save_console(settings, &console.name, &address);
						}
					}
				}
			}
		});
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
	let mut remove = None;
	for (index, console) in settings.consoles.iter().enumerate() {
		let response = console_row(ui, &console.name, &console.address, |ui| {
			if icon_button(ui, icons::TRASH, "Remove").clicked() {
				remove = Some(index);
			}
		});
		if response.clicked() {
			*connect = Some(console.address.clone());
		}
		response.context_menu(|ui| {
			if menu_item(ui, icons::PLUGS_CONNECTED, "Connect") {
				*connect = Some(console.address.clone());
			}
			if menu_item(ui, icons::COPY, "Copy address") {
				ui.ctx().copy_text(console.address.clone());
			}
			ui.separator();
			if menu_item(ui, icons::TRASH, "Remove") {
				remove = Some(index);
			}
		});
	}
	if let Some(index) = remove {
		settings.consoles.remove(index);
	}
}

/// A console's name and address; clicking it connects. `hover_actions` shows at the right while
/// the pointer is over the row.
fn console_row(ui: &mut Ui, name: &str, address: &str, hover_actions: impl FnOnce(&mut Ui)) -> egui::Response {
	let colors = theme::colors(ui);
	let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), ROW_HEIGHT), egui::Sense::click());
	let hovered = ui.rect_contains_pointer(rect);
	if hovered {
		ui.painter().rect_filled(rect, 4.0, ui.visuals().widgets.hovered.weak_bg_fill);
	}

	let text_y = rect.center().y;
	let painter = ui.painter_at(rect);
	painter.text(
		egui::pos2(rect.left() + 8.0, text_y),
		egui::Align2::LEFT_CENTER,
		name,
		egui::TextStyle::Body.resolve(ui.style()),
		colors.strong,
	);
	painter.text(
		egui::pos2(rect.left() + ADDRESS_OFFSET, text_y),
		egui::Align2::LEFT_CENTER,
		address,
		egui::TextStyle::Monospace.resolve(ui.style()),
		colors.dim,
	);

	if hovered {
		let actions = rect.shrink2(egui::vec2(6.0, 0.0));
		let mut child = ui.new_child(
			egui::UiBuilder::new().max_rect(actions).layout(egui::Layout::right_to_left(egui::Align::Center)),
		);
		hover_actions(&mut child);
	}

	response.on_hover_cursor(egui::CursorIcon::PointingHand)
}
