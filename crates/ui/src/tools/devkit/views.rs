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
use crate::widgets::common::empty_state;
use crate::widgets::common::format_size;
use crate::widgets::common::icon_button;
use crate::widgets::common::progress_view;
use crate::widgets::common::tool_button;
use crate::widgets::common::toolbar;
use crate::widgets::copy::ImageAction;
use crate::widgets::copy::menu_item;
use crate::widgets::hex::HexPanel;
use crate::widgets::hex::Highlight;
use crate::widgets::props::InfoView;

const ROW_HEIGHT: f32 = 22.0;
/// The largest memory read shown at once.
pub const MEMORY_VIEW_LIMIT: u32 = 16 * 1024 * 1024;
/// Width of the region list beside the memory view.
const REGIONS_WIDTH: f32 = 300.0;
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

	InfoView::new("devkit_info").show(ui, |view| {
		view.section("Console", |grid| {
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
			grid.optional("Running", info.running_title.as_deref());
		});
		view.section("Drives", |grid| {
			for drive in &info.drives {
				grid.row(&format!("{}:", drive.name), |ui| match drive.space.filter(|space| space.total_bytes > 0) {
					Some(space) => {
						let used = space.total_bytes.saturating_sub(space.total_free_bytes);
						let fraction = used as f32 / space.total_bytes as f32;
						let text = format!("{} free", format_size(space.free_to_caller_bytes));
						ui.add(
							egui::ProgressBar::new(fraction).text(RichText::new(text).size(11.0)).desired_height(16.0),
						)
						.on_hover_text(format!(
							"{} used of {}",
							format_size(used),
							format_size(space.total_bytes)
						));
					}
					None => {
						ui.label(RichText::new("No size").color(colors.dim));
					}
				});
			}
		});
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

/// A small dim title over a table, indented to the table's text.
fn section_label(ui: &mut Ui, text: &str) {
	ui.horizontal(|ui| {
		ui.add_space(6.0);
		ui.label(RichText::new(text).small().strong().color(theme::colors(ui).dim));
	});
}

/// The screenshot view's part of the view bar: capture and the size of the last capture.
pub fn screenshot_bar(ui: &mut Ui, view: Option<&ScreenshotView>, busy: bool, actions: &mut Vec<ViewAction>) {
	if ui.add_enabled(!busy, egui::Button::new(format!("{}  Capture", icons::CAMERA))).clicked() {
		actions.push(ViewAction::Screenshot);
	}
	if busy {
		ui.spinner();
	} else if let Some(view) = view {
		let [width, height] = view.texture.size();
		ui.label(RichText::new(format!("{width} x {height}")).color(theme::colors(ui).dim));
	}
}

pub fn screenshot_view(ui: &mut Ui, view: Option<&ScreenshotView>, console: &str, actions: &mut Vec<ViewAction>) {
	let Some(view) = view else {
		empty_state(ui, icons::CAMERA, "No screenshot", &format!("Capture the screen of {console}"), |_| {});
		return;
	};

	egui::Frame::new().inner_margin(egui::Margin::same(12)).show(ui, |ui| {
		let natural = view.texture.size_vec2();
		let available = ui.available_size();
		let scale = (available.x / natural.x).min(available.y / natural.y).min(1.0);
		let source = egui::ImageSource::Texture((view.texture.id(), natural).into());
		ui.vertical_centered(|ui| {
			let chosen =
				crate::widgets::copy::image(ui, source, Some(&view.image), natural * scale, &[ImageAction::Save]);
			if chosen == Some(ImageAction::Save) {
				actions.push(ViewAction::SaveFile { name: format!("{console}.png"), bytes: view.png.clone() });
			}
		});
	});
}

/// The process view's part of the view bar: refresh, then the process ID and executable.
pub fn process_bar(ui: &mut Ui, process: Option<&ProcessInfo>, busy: bool, actions: &mut Vec<ViewAction>) {
	let colors = theme::colors(ui);
	if busy {
		ui.spinner();
	} else if icon_button(ui, icons::ARROW_CLOCKWISE, "Refresh").clicked() {
		actions.push(ViewAction::RefreshProcess);
	}
	let Some(process) = process else {
		return;
	};
	if let Some(pid) = process.pid {
		ui.label(RichText::new(format!("PID {pid:#x}")).monospace().color(colors.dim));
	}
	if let Some(executable) = &process.executable {
		let name = executable.rsplit('\\').next().unwrap_or(executable);
		ui.label(RichText::new(name).monospace().color(colors.dim)).on_hover_text(executable);
	}
}

pub fn process_view(ui: &mut Ui, process: Option<&ProcessInfo>, busy: bool) {
	let colors = theme::colors(ui);
	let Some(process) = process else {
		if busy {
			progress_view(ui, "Reading process", None);
		} else {
			empty_state(ui, icons::CPU, "No process", "The console did not report one", |_| {});
		}
		return;
	};
	let half = ((ui.available_height() - 40.0) / 2.0).max(120.0);

	ui.add_space(6.0);
	section_label(ui, &format!("Modules  {}", process.modules.len()));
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
	section_label(ui, &format!("Threads  {}", process.threads.len()));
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

		egui::Panel::left("devkit_regions").resizable(true).default_size(REGIONS_WIDTH).show(ui, |ui| {
			ui.horizontal(|ui| {
				ui.label(RichText::new("Regions").small().strong().color(colors.dim));
				if icon_button(ui, icons::ARROW_CLOCKWISE, "Refresh").clicked() {
					actions.push(ViewAction::RefreshRegions);
				}
			});
			if let Some(regions) = &self.regions {
				regions_table(ui, regions, &mut read_request);
			}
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

/// The console's virtual regions; clicking one asks to read it into `read_request`.
fn regions_table(ui: &mut Ui, regions: &[VirtualRegion], read_request: &mut Option<(u32, u32)>) {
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
				let cells =
					[format!("{:08X}", region.base), format!("{:X}", region.size), protection_label(region.protect)];
				row.col(|ui| {
					ui.label(RichText::new(&cells[0]).monospace());
				});
				row.col(|ui| {
					ui.label(RichText::new(&cells[1]).monospace());
				});
				row.col(|ui| {
					ui.label(&cells[2]).on_hover_text(format!("{:#010x}", region.protect));
				});
				let response = row.response();
				if response.clicked() {
					*read_request = Some((region.base, region.size.min(MEMORY_VIEW_LIMIT)));
				}
				row_menu(&response, &cells, &[("Copy base", &cells[0])]);
			});
		});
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

	/// The log's part of the view bar: start or stop, the filter, and the console's state.
	pub fn bar(&mut self, ui: &mut Ui, console: &str, actions: &mut Vec<ViewAction>) {
		let colors = theme::colors(ui);
		if self.handle.is_some() {
			if tool_button(ui, icons::STOP, "Stop").clicked() {
				self.stop();
			}
		} else if tool_button(ui, icons::PLAY, "Start").clicked() {
			actions.push(ViewAction::StartLog);
		}
		ui.checkbox(&mut self.debug_only, "Debug output only");
		ui.add_enabled_ui(!self.lines.is_empty(), |ui| {
			if icon_button(ui, icons::FLOPPY_DISK, "Save").clicked() {
				actions.push(ViewAction::SaveFile { name: format!("{console}.log"), bytes: self.text().into_bytes() });
			}
			if icon_button(ui, icons::BROOM, "Clear").clicked() {
				self.lines.clear();
				self.debug.clear();
			}
		});
		if let Some(error) = &self.error {
			ui.label(RichText::new(error).color(colors.error));
		} else if let Some(state) = self.state {
			ui.label(RichText::new(execution_label(state)).color(colors.dim));
		}
	}

	pub fn show(&mut self, ui: &mut Ui) {
		let colors = theme::colors(ui);
		let count = if self.debug_only { self.debug.len() } else { self.lines.len() };
		if count == 0 && self.handle.is_none() {
			empty_state(ui, icons::TERMINAL_WINDOW, "Not listening", "Start shows the console's debug output", |_| {});
			return;
		}
		let frame = egui::Frame::new().inner_margin(egui::Margin { left: 10, right: 0, top: 4, bottom: 0 });
		frame.show(ui, |ui| {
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
		});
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
