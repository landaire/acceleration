//! The views of a connected tab: console details, screenshot, process, memory and log.

use std::collections::VecDeque;
use std::ops::Range;

use egui::RichText;
use egui::Ui;
use egui_extras::Column;
use egui_extras::TableBuilder;
use egui_phosphor::regular as icons;
use openxbdm_client::commands::ConsoleMem;
use openxbdm_client::commands::ConsoleType;
use openxbdm_client::commands::ExecutionState;
use openxbdm_client::commands::VirtualRegion;

use super::protocol::DecodedScreenshot;
use super::protocol::Notification;
use super::protocol::SystemInfo;
use super::protocol::protection_label;
use super::session::ConsoleInfo;
use super::session::LogEvent;
use super::session::LogHandle;
use super::session::MemoryRead;
use super::session::ProcessInfo;
use crate::theme;
use crate::widgets::common::format_size;
use crate::widgets::common::tool_button;
use crate::widgets::common::toolbar;
use crate::widgets::copy::ImageAction;
use crate::widgets::copy::menu_item;
use crate::widgets::copy::value_menu;
use crate::widgets::hex::HexPanel;
use crate::widgets::hex::Highlight;
use crate::widgets::props::PropertyGrid;

const ROW_HEIGHT: f32 = 22.0;
/// The largest memory read shown at once.
pub const MEMORY_VIEW_LIMIT: u32 = 16 * 1024 * 1024;
/// Notification lines kept in the log; older lines are dropped.
const LOG_LIMIT: usize = 20_000;

/// What a view asks the tab to do.
pub enum ViewAction {
	Screenshot,
	SaveFile { name: String, bytes: Vec<u8> },
	RefreshProcess,
	RefreshRegions,
	ReadMemory { address: u32, length: u32 },
	StartLog,
}

pub fn info_panel(ui: &mut Ui, info: &ConsoleInfo) {
	let colors = theme::colors(ui);
	let system = info.system.as_ref();
	let field = |pick: fn(&SystemInfo) -> &Option<String>| system.and_then(|system| pick(system).as_deref());

	PropertyGrid::show(ui, "devkit_info", |grid| {
		grid.text("Name", &info.name);
		grid.mono("Address", &info.address);
		grid.optional("Type", info.console_type.map(console_type_label));
		grid.optional("Platform", field(|system| &system.platform));
		grid.optional("Kernel", field(|system| &system.kernel));
		grid.optional("Base kernel", field(|system| &system.base_kernel));
		grid.optional("XDK", field(|system| &system.xdk));
		grid.optional("XBDM", info.xbdm_version.as_deref());
		grid.optional("Memory", info.memory.map(memory_label));
		grid.optional("HDD", field(|system| &system.hdd));
		grid.optional("Title IP", info.title_address.map(|address| address.to_string()));
		grid.heading("Running");
		grid.optional("Title", info.running_title.as_deref());
	});

	ui.add_space(10.0);
	ui.label(RichText::new("Drives").strong().color(colors.strong));
	ui.add_space(4.0);
	egui::Grid::new("devkit_drives").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
		for drive in &info.drives {
			let name = format!("{}:", drive.name);
			let response = ui.add(egui::Label::new(RichText::new(&name).monospace()).sense(egui::Sense::click()));
			value_menu(&response, None, &name);
			match drive.space.filter(|space| space.total_bytes > 0) {
				Some(space) => {
					let used = space.total_bytes.saturating_sub(space.total_free_bytes);
					let fraction = used as f32 / space.total_bytes as f32;
					let text = format!("{} free", format_size(space.free_to_caller_bytes));
					ui.add(egui::ProgressBar::new(fraction).text(RichText::new(text).size(11.0)).desired_height(16.0))
						.on_hover_text(format!("{} used of {}", format_size(used), format_size(space.total_bytes)));
				}
				None => {
					ui.label(RichText::new("No size").color(colors.dim));
				}
			}
			ui.end_row();
		}
	});
}

fn console_type_label(console_type: ConsoleType) -> &'static str {
	match console_type {
		ConsoleType::DevKit => "Development kit",
		ConsoleType::TestKit => "Test kit",
	}
}

fn memory_label(memory: ConsoleMem) -> &'static str {
	match memory {
		ConsoleMem::Standard => "512 MiB",
		ConsoleMem::ExtraMemoryUnused => "1 GiB (extra unused)",
		ConsoleMem::ExtraMemoryInUse => "1 GiB",
	}
}

pub fn execution_label(state: ExecutionState) -> &'static str {
	match state {
		ExecutionState::Stopped => "Stopped",
		ExecutionState::Started => "Running",
		ExecutionState::Rebooting => "Rebooting",
		ExecutionState::Pending => "Pending",
		ExecutionState::RebootTitle => "Rebooting to title",
		ExecutionState::PendingTitle => "Title pending",
	}
}

/// Copy items for a table row: the whole row, tab-separated, then single fields.
fn row_menu(response: &egui::Response, cells: &[String], fields: &[(&str, &str)]) {
	response.context_menu(|ui| {
		if menu_item(ui, icons::COPY, "Copy") {
			ui.ctx().copy_text(cells.join("\t"));
		}
		for (label, value) in fields {
			if menu_item(ui, icons::COPY_SIMPLE, label) {
				ui.ctx().copy_text((*value).to_owned());
			}
		}
	});
}

/// A captured screenshot shown in the tab.
pub struct ScreenshotView {
	texture: egui::TextureHandle,
	image: egui::ColorImage,
	png: Vec<u8>,
}

impl ScreenshotView {
	pub fn new(ctx: &egui::Context, shot: DecodedScreenshot) -> Self {
		let size = [shot.width as usize, shot.height as usize];
		let image = egui::ColorImage::from_rgba_unmultiplied(size, &shot.rgba);
		let texture = ctx.load_texture("devkit_screenshot", image.clone(), egui::TextureOptions::LINEAR);

		Self { texture, image, png: shot.png }
	}
}

pub fn screenshot_view(
	ui: &mut Ui,
	view: Option<&ScreenshotView>,
	console: &str,
	busy: bool,
	actions: &mut Vec<ViewAction>,
) {
	toolbar(ui, |ui| {
		if ui.add_enabled(!busy, egui::Button::new(format!("{}  Capture", icons::CAMERA))).clicked() {
			actions.push(ViewAction::Screenshot);
		}
		if busy {
			ui.spinner();
		}
		if let Some(view) = view {
			if tool_button(ui, icons::DOWNLOAD_SIMPLE, "Save as PNG").clicked() {
				actions.push(ViewAction::SaveFile { name: format!("{console}.png"), bytes: view.png.clone() });
			}
			if tool_button(ui, icons::COPY, "Copy image").clicked() {
				ui.ctx().copy_image(view.image.clone());
			}
			let [width, height] = view.texture.size();
			ui.label(RichText::new(format!("{width} x {height}")).color(theme::colors(ui).dim));
		}
	});

	let Some(view) = view else {
		return;
	};
	egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| {
		let natural = view.texture.size_vec2();
		let scale = (ui.available_width() / natural.x).min(ui.available_height() / natural.y).min(1.0);
		let source = egui::ImageSource::Texture((view.texture.id(), natural).into());
		let chosen = crate::widgets::copy::image(ui, source, Some(&view.image), natural * scale, &[ImageAction::Save]);
		if chosen == Some(ImageAction::Save) {
			actions.push(ViewAction::SaveFile { name: format!("{console}.png"), bytes: view.png.clone() });
		}
	});
}

pub fn process_view(ui: &mut Ui, process: Option<&ProcessInfo>, busy: bool, actions: &mut Vec<ViewAction>) {
	let colors = theme::colors(ui);
	toolbar(ui, |ui| {
		if ui.add_enabled(!busy, egui::Button::new(format!("{}  Refresh", icons::ARROW_CLOCKWISE))).clicked() {
			actions.push(ViewAction::RefreshProcess);
		}
		if busy {
			ui.spinner();
		}
		if let Some(process) = process {
			if let Some(pid) = process.pid {
				ui.label(RichText::new(format!("PID {pid:#x}")).monospace().color(colors.dim));
			}
			if let Some(executable) = &process.executable {
				ui.label(RichText::new(executable).monospace().color(colors.dim));
			}
		}
	});

	let Some(process) = process else {
		return;
	};
	let half = ((ui.available_height() - 40.0) / 2.0).max(120.0);

	ui.label(RichText::new(format!("Modules ({})", process.modules.len())).strong().color(colors.strong));
	ui.push_id("devkit_modules", |ui| {
		TableBuilder::new(ui)
			.striped(true)
			.resizable(true)
			.sense(egui::Sense::click())
			.max_scroll_height(half)
			.auto_shrink([false, true])
			.column(Column::remainder().at_least(160.0).clip(true))
			.column(Column::initial(96.0))
			.column(Column::initial(96.0))
			.column(Column::initial(96.0))
			.column(Column::initial(96.0))
			.column(Column::initial(80.0))
			.header(ROW_HEIGHT, |mut header| {
				for title in ["Name", "Base", "Size", "Timestamp", "Checksum", "Flags"] {
					header.col(|ui| {
						ui.strong(title);
					});
				}
			})
			.body(|body| {
				body.rows(ROW_HEIGHT, process.modules.len(), |mut row| {
					let module = &process.modules[row.index()];
					let flags: Vec<&str> = [(module.is_xbe, "xbe"), (module.is_dll, "dll"), (module.is_tls, "tls")]
						.into_iter()
						.filter_map(|(set, name)| set.then_some(name))
						.collect();
					let flags = flags.join(" ");
					let hex = [module.base, module.size, module.timestamp, module.checksum]
						.map(|value| format!("{value:08X}"));
					row.col(|ui| {
						ui.label(&module.name);
					});
					for value in &hex {
						row.col(|ui| {
							ui.label(RichText::new(value).monospace());
						});
					}
					row.col(|ui| {
						ui.label(RichText::new(&flags).color(colors.dim));
					});

					let mut cells = vec![module.name.clone()];
					cells.extend(hex.iter().cloned());
					cells.push(flags);
					row_menu(&row.response(), &cells, &[("Copy name", &module.name), ("Copy base", &hex[0])]);
				});
			});
	});

	ui.add_space(8.0);
	ui.label(RichText::new(format!("Threads ({})", process.threads.len())).strong().color(colors.strong));
	ui.push_id("devkit_threads", |ui| {
		TableBuilder::new(ui)
			.striped(true)
			.resizable(true)
			.sense(egui::Sense::click())
			.auto_shrink([false, false])
			.column(Column::initial(96.0))
			.column(Column::initial(96.0))
			.column(Column::initial(70.0))
			.column(Column::initial(70.0))
			.column(Column::initial(96.0))
			.column(Column::initial(96.0))
			.column(Column::initial(96.0))
			.column(Column::remainder().at_least(50.0))
			.header(ROW_HEIGHT, |mut header| {
				for title in ["ID", "Start", "Priority", "Suspend", "Stack base", "Stack limit", "TLS", "CPU"] {
					header.col(|ui| {
						ui.strong(title);
					});
				}
			})
			.body(|body| {
				body.rows(ROW_HEIGHT, process.threads.len(), |mut row| {
					let thread = &process.threads[row.index()];
					let cells = [
						format!("{:08X}", thread.thread.as_u32()),
						format!("{:08X}", thread.start),
						thread.priority.to_string(),
						thread.suspend.to_string(),
						format!("{:08X}", thread.base),
						format!("{:08X}", thread.limit),
						format!("{:08X}", thread.tls_base),
						thread.processor.to_string(),
					];
					for cell in &cells {
						row.col(|ui| {
							ui.label(RichText::new(cell).monospace());
						});
					}
					row_menu(&row.response(), &cells, &[("Copy ID", &cells[0]), ("Copy start", &cells[1])]);
				});
			});
	});
}

/// The memory view: the console's virtual regions and a read-only hex view of a read.
pub struct MemoryView {
	pub regions: Option<Vec<VirtualRegion>>,
	address: String,
	length: String,
	read: Option<(MemoryRead, HexPanel)>,
}

impl MemoryView {
	pub fn new() -> Self {
		Self { regions: None, address: String::new(), length: "1000".to_owned(), read: None }
	}

	pub fn set_read(&mut self, read: MemoryRead) {
		let mut hex = HexPanel::new("devkit_memory", read.data.clone());
		hex.set_highlights(
			unmapped_runs(&read.unmapped)
				.into_iter()
				.map(|range| Highlight { range, color: egui::Color32::from_rgba_unmultiplied(200, 80, 80, 40) })
				.collect(),
		);
		self.read = Some((read, hex));
	}

	pub fn show(&mut self, ui: &mut Ui, busy: bool, actions: &mut Vec<ViewAction>) {
		let colors = theme::colors(ui);
		let mut read_request = None;

		egui::Panel::left("devkit_regions").resizable(true).default_size(300.0).show(ui, |ui| {
			ui.horizontal(|ui| {
				ui.label(RichText::new("Regions").strong().color(colors.strong));
				if ui.add(egui::Button::new(icons::ARROW_CLOCKWISE).frame(false)).on_hover_text("Refresh").clicked() {
					actions.push(ViewAction::RefreshRegions);
				}
			});
			let Some(regions) = &self.regions else {
				return;
			};
			TableBuilder::new(ui)
				.id_salt("devkit_region_table")
				.striped(true)
				.sense(egui::Sense::click())
				.auto_shrink([false, false])
				.column(Column::initial(90.0))
				.column(Column::initial(90.0))
				.column(Column::remainder().at_least(60.0))
				.header(ROW_HEIGHT, |mut header| {
					for title in ["Base", "Size", "Protect"] {
						header.col(|ui| {
							ui.strong(title);
						});
					}
				})
				.body(|body| {
					body.rows(ROW_HEIGHT, regions.len(), |mut row| {
						let region = regions[row.index()];
						row.col(|ui| {
							ui.label(RichText::new(format!("{:08X}", region.base)).monospace());
						});
						row.col(|ui| {
							ui.label(RichText::new(format!("{:X}", region.size)).monospace());
						});
						row.col(|ui| {
							ui.label(protection_label(region.protect))
								.on_hover_text(format!("{:#010x}", region.protect));
						});
						let response = row.response();
						if response.clicked() {
							read_request = Some((region.base, region.size.min(MEMORY_VIEW_LIMIT)));
						}
						let cells = [
							format!("{:08X}", region.base),
							format!("{:X}", region.size),
							protection_label(region.protect),
						];
						row_menu(&response, &cells, &[("Copy base", &cells[0])]);
					});
				});
		});

		toolbar(ui, |ui| {
			ui.label("Address");
			ui.add(
				egui::TextEdit::singleline(&mut self.address)
					.font(egui::TextStyle::Monospace)
					.desired_width(90.0)
					.hint_text("82000000"),
			);
			ui.label("Length");
			ui.add(egui::TextEdit::singleline(&mut self.length).font(egui::TextStyle::Monospace).desired_width(70.0));
			let parsed = parse_hex_u32(&self.address)
				.zip(parse_hex_u32(&self.length).filter(|length| (1..=MEMORY_VIEW_LIMIT).contains(length)));
			if ui
				.add_enabled(parsed.is_some() && !busy, egui::Button::new(format!("{}  Read", icons::MAGNIFYING_GLASS)))
				.clicked()
				&& let Some(parsed) = parsed
			{
				read_request = Some(parsed);
			}
			if busy {
				ui.spinner();
			}
			if let Some((read, _)) = &self.read {
				let end = u64::from(read.address) + read.data.len() as u64;
				ui.label(RichText::new(format!("{:08X}-{end:08X}", read.address)).monospace().color(colors.dim));
			}
		});

		if let Some((address, length)) = read_request {
			self.address = format!("{address:08X}");
			self.length = format!("{length:X}");
			actions.push(ViewAction::ReadMemory { address, length });
		}

		if let Some((_, hex)) = &mut self.read {
			hex.show(ui);
		}
	}
}

/// Contiguous runs of unreadable offsets, for highlighting.
fn unmapped_runs(offsets: &[u32]) -> Vec<Range<u64>> {
	let mut runs: Vec<Range<u64>> = Vec::new();
	for &offset in offsets {
		let offset = u64::from(offset);
		match runs.last_mut() {
			Some(run) if run.end == offset => run.end = offset + 1,
			_ => runs.push(offset..offset + 1),
		}
	}

	runs
}

fn parse_hex_u32(text: &str) -> Option<u32> {
	let text = text.trim();
	let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);

	u32::from_str_radix(digits, 16).ok()
}

/// The notification channel's lines, like xbWatson.
pub struct LogView {
	handle: Option<LogHandle>,
	lines: VecDeque<Notification>,
	/// Sequence number of `lines[0]`.
	first: u64,
	/// Sequence numbers of the debug strings in `lines`, for the debug output filter.
	debug: VecDeque<u64>,
	state: Option<ExecutionState>,
	error: Option<String>,
	debug_only: bool,
}

impl LogView {
	pub fn new() -> Self {
		Self {
			handle: None,
			lines: VecDeque::new(),
			first: 0,
			debug: VecDeque::new(),
			state: None,
			error: None,
			debug_only: true,
		}
	}

	pub fn start(&mut self, handle: LogHandle) {
		self.handle = Some(handle);
		self.error = None;
	}

	pub fn stop(&mut self) {
		self.handle = None;
	}

	/// Takes the lines that arrived since the last frame.
	pub fn poll(&mut self) {
		let Some(mut handle) = self.handle.take() else {
			return;
		};

		while let Some(event) = handle.try_next() {
			match event {
				LogEvent::Started(state) => self.state = Some(state),
				LogEvent::Line(line) => self.push(Notification::parse(&line)),
				LogEvent::Closed(reason) => {
					self.error = reason;
					return;
				}
			}
		}
		self.handle = Some(handle);
	}

	fn push(&mut self, notification: Notification) {
		if let Notification::Execution(state) = notification {
			self.state = Some(state);
		}
		if self.lines.len() == LOG_LIMIT {
			self.lines.pop_front();
			if self.debug.front() == Some(&self.first) {
				self.debug.pop_front();
			}
			self.first += 1;
		}

		let sequence = self.first + self.lines.len() as u64;
		if matches!(notification, Notification::DebugString(_)) {
			self.debug.push_back(sequence);
		}
		self.lines.push_back(notification);
	}

	pub fn show(&mut self, ui: &mut Ui, console: &str, actions: &mut Vec<ViewAction>) {
		let colors = theme::colors(ui);
		toolbar(ui, |ui| {
			if self.handle.is_some() {
				if tool_button(ui, icons::STOP, "Stop").clicked() {
					self.stop();
				}
			} else if tool_button(ui, icons::PLAY, "Start").clicked() {
				actions.push(ViewAction::StartLog);
			}
			ui.checkbox(&mut self.debug_only, "Debug output only");
			if tool_button(ui, icons::BROOM, "Clear").clicked() {
				self.lines.clear();
				self.debug.clear();
			}
			if ui
				.add_enabled(!self.lines.is_empty(), egui::Button::new(format!("{}  Save", icons::FLOPPY_DISK)))
				.clicked()
			{
				actions.push(ViewAction::SaveFile { name: format!("{console}.log"), bytes: self.text().into_bytes() });
			}
			if let Some(state) = self.state {
				ui.label(RichText::new(execution_label(state)).color(colors.dim));
			}
			if let Some(error) = &self.error {
				ui.label(RichText::new(error).color(colors.error));
			}
		});

		let count = if self.debug_only { self.debug.len() } else { self.lines.len() };
		egui::ScrollArea::both().auto_shrink(false).stick_to_bottom(true).show_rows(
			ui,
			ROW_HEIGHT - 4.0,
			count,
			|ui, range| {
				for row in range {
					let index = if self.debug_only { (self.debug[row] - self.first) as usize } else { row };
					let line = &self.lines[index];
					let text = match line {
						Notification::DebugString(text) => RichText::new(text.trim_end()).monospace(),
						Notification::Execution(state) => {
							RichText::new(format!("execution {}", state.name())).monospace().color(colors.accent)
						}
						Notification::Other(text) => RichText::new(text).monospace().color(colors.dim),
					};
					let response = ui.add(egui::Label::new(text).sense(egui::Sense::click()));
					response.context_menu(|ui| {
						if menu_item(ui, icons::COPY, "Copy") {
							ui.ctx().copy_text(line_text(line));
						}
						if menu_item(ui, icons::COPY_SIMPLE, "Copy all") {
							ui.ctx().copy_text(self.text());
						}
					});
				}
			},
		);
	}

	fn text(&self) -> String {
		let mut text = String::new();
		for line in &self.lines {
			text.push_str(&line_text(line));
			text.push('\n');
		}

		text
	}
}

fn line_text(line: &Notification) -> String {
	match line {
		Notification::DebugString(line) => line.trim_end().to_owned(),
		Notification::Execution(state) => format!("execution {}", state.name()),
		Notification::Other(line) => line.clone(),
	}
}
