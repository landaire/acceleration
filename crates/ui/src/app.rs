use std::collections::HashMap;

use egui::Align;
use egui::Key;
use egui::KeyboardShortcut;
use egui::Layout;
use egui::Modifiers;
use egui::Pos2;
use egui::Rect;
use egui::RichText;
use egui::Ui;
use egui::WidgetText;
use egui_dock::DockArea;
use egui_dock::DockState;
use egui_dock::NodePath;
use egui_dock::TabViewer;
use egui_phosphor::regular as icons;

use crate::detect::FileKind;
use crate::io::FileHandle;
use crate::notify::Notifier;
use crate::settings::Settings;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::theme;
use crate::theme::ThemeChoice;
use crate::tools::AppRequest;
use crate::tools::Dropped;
use crate::tools::Tool;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::tools::ToolStart;
use crate::views::settings::SettingsView;
use crate::views::start;
use crate::widgets::common::quiet_button;

const STORAGE_KEY: &str = "acceleration";

/// What a tab shows.
enum TabContent {
	Start,
	Settings(SettingsView),
	Tool(Box<dyn Tool>),
}

pub struct Tab {
	id: u64,
	content: TabContent,
}

/// The kind of a tab, which is what the layout keeps between sessions. Open files are not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum TabSpec {
	Start,
	Settings,
	Tool(ToolKind),
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct Persisted {
	settings: Settings,
	layout: Option<DockState<TabSpec>>,
}

/// Requests from the tab strip and the start page.
enum ShellRequest {
	NewTab {
		spec: TabSpec,
		leaf: Option<NodePath>,
	},
	/// Starts a tool as its [`ToolKind::start`] says: an empty tab, or a tab once a file is picked.
	StartTool {
		kind: ToolKind,
		leaf: Option<NodePath>,
	},
	PickFile,
	/// A tab with unsaved changes was asked to close.
	ConfirmClose(u64),
}

/// Files being identified before they open, and where they were dropped.
struct Opening {
	target: Option<u64>,
	pointer: Option<Pos2>,
	task: Task<Vec<Dropped>>,
}

/// An action chosen in the command palette.
#[derive(Clone)]
enum PaletteAction {
	NewTab(ToolKind),
	Launch(ToolKind, &'static str),
	TabCommand(&'static str),
	OpenFile,
	OpenSettings,
	Theme(ThemeChoice),
	Start,
}

pub struct App {
	dock: DockState<Tab>,
	settings: Settings,
	notify: Notifier,
	next_tab_id: u64,
	requests: Vec<AppRequest>,
	shell_requests: Vec<ShellRequest>,
	openings: Vec<Opening>,
	picking: TaskSlot<Option<FileHandle>>,
	/// The file chooser of a tool started from a "New" entry, and where its tab goes.
	starting: TaskSlot<Option<FileHandle>>,
	start_target: Option<(ToolKind, Option<NodePath>)>,
	palette: egui_palette::State,
	tab_rects: HashMap<u64, Rect>,
	/// Tab buttons in the tab strips, so a drop on an inactive tab reaches that tab.
	tab_headers: HashMap<u64, Rect>,
	drop_pointer: Option<Pos2>,
	/// A tab with unsaved changes waiting for the user to confirm closing it.
	confirm_close: Option<u64>,
	/// Set while the user is asked whether to quit with unsaved changes.
	confirm_exit: bool,
	/// Set once the user chose to quit without saving.
	exit_confirmed: bool,
}

impl App {
	pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
		theme::install(&cc.egui_ctx);

		let persisted: Persisted =
			cc.storage.and_then(|storage| eframe::get_value(storage, STORAGE_KEY)).unwrap_or_default();
		theme::apply(&cc.egui_ctx, persisted.settings.theme);

		let mut app = Self {
			dock: DockState::new(Vec::new()),
			settings: persisted.settings,
			notify: Notifier::new(),
			next_tab_id: 0,
			requests: Vec::new(),
			shell_requests: Vec::new(),
			openings: Vec::new(),
			picking: TaskSlot::new(),
			starting: TaskSlot::new(),
			start_target: None,
			palette: egui_palette::State::default(),
			tab_rects: HashMap::new(),
			tab_headers: HashMap::new(),
			drop_pointer: None,
			confirm_close: None,
			confirm_exit: false,
			exit_confirmed: false,
		};

		// A layout saved where the Devkit tool runs may be restored where it cannot.
		let layout = persisted
			.layout
			.map(|mut layout| {
				layout.retain_tabs(|spec| !matches!(spec, TabSpec::Tool(kind) if !kind.is_available()));
				layout
			})
			.filter(|layout| layout.iter_all_tabs().next().is_some());
		app.dock = match layout {
			Some(layout) => {
				let mut next_id = 0;
				let mut dock = layout.map_tabs(|spec| {
					next_id += 1;
					Tab { id: next_id, content: content_for(*spec) }
				});
				// Document tabs are dropped when the layout is saved, which can leave a leaf's
				// active index past its last tab; such a leaf draws nothing until clicked.
				for (_, leaf) in dock.iter_leaves_mut() {
					if leaf.active.0 >= leaf.tabs.len() {
						leaf.active = egui_dock::TabIndex(leaf.tabs.len().saturating_sub(1));
					}
				}
				app.next_tab_id = next_id;
				dock
			}
			None => DockState::new(vec![app.make_tab(TabSpec::Start)]),
		};

		app
	}

	fn make_tab(&mut self, spec: TabSpec) -> Tab {
		self.make_tab_with(content_for(spec))
	}

	fn make_tab_with(&mut self, content: TabContent) -> Tab {
		self.next_tab_id += 1;

		Tab { id: self.next_tab_id, content }
	}

	/// Adds `tab` next to the focused one and focuses it, so its commands are in the palette
	/// right away, including after a drop that opened it.
	fn push_tab(&mut self, tab: Tab) {
		let id = tab.id;
		self.dock.push_to_focused_leaf(tab);
		if let Some(path) = self.dock.find_tab_from(|tab| tab.id == id) {
			let _ = self.dock.set_active_tab(path);
			self.dock.set_focused_node_and_surface(NodePath { surface: path.surface, node: path.node });
		}
	}

	fn open_tool(&mut self, tool: Box<dyn Tool>) {
		let tab = self.make_tab_with(TabContent::Tool(tool));
		self.push_tab(tab);
	}

	/// Focuses the settings tab, opening it when it is closed.
	fn show_settings(&mut self) {
		let existing = self.dock.find_tab_from(|tab| matches!(tab.content, TabContent::Settings(_)));
		match existing {
			Some(path) => {
				let _ = self.dock.set_active_tab(path);
				self.dock.set_focused_node_and_surface(NodePath { surface: path.surface, node: path.node });
			}
			None => {
				let tab = self.make_tab(TabSpec::Settings);
				self.push_tab(tab);
			}
		}
	}

	fn tool_context<'a>(
		settings: &'a mut Settings,
		notify: &'a mut Notifier,
		requests: &'a mut Vec<AppRequest>,
	) -> ToolContext<'a> {
		ToolContext { settings, notify, requests }
	}

	/// Identifies `files` in the background, then hands them to the tab under the pointer or to
	/// new tabs.
	fn begin_opening(
		&mut self,
		ctx: &egui::Context,
		files: Vec<FileHandle>,
		target: Option<u64>,
		pointer: Option<Pos2>,
	) {
		if files.is_empty() {
			return;
		}

		let task = Task::spawn(ctx, async move {
			let mut dropped = Vec::with_capacity(files.len());
			for file in files {
				#[cfg(not(target_arch = "wasm32"))]
				if let FileHandle::Native(native) = &file
					&& native.path().is_dir()
				{
					dropped.push(Dropped::Folder(crate::io::FolderHandle::new(native.path().to_path_buf())));
					continue;
				}
				let kind = FileKind::detect(&file).await;
				dropped.push(Dropped::File { file, kind });
			}
			dropped
		});
		self.openings.push(Opening { target, pointer, task });
	}

	fn finish_openings(&mut self) {
		let mut finished = Vec::new();
		self.openings.retain_mut(|opening| match opening.task.take() {
			Some(dropped) => {
				finished.push((opening.target, opening.pointer, dropped));
				false
			}
			None => true,
		});

		for (target, pointer, dropped) in finished {
			let rest = self.offer_to_tab(target, pointer, dropped);
			self.open_in_new_tabs(rest);
		}
	}

	fn offer_to_tab(&mut self, target: Option<u64>, pointer: Option<Pos2>, dropped: Vec<Dropped>) -> Vec<Dropped> {
		let Some(target) = target else {
			return dropped;
		};
		let Self { dock, settings, notify, requests, .. } = self;
		let Some((_, tab)) = dock.iter_all_tabs_mut().find(|(_, tab)| tab.id == target) else {
			return dropped;
		};
		let TabContent::Tool(tool) = &mut tab.content else {
			return dropped;
		};
		let mut cx = Self::tool_context(settings, notify, requests);

		tool.drop_files(dropped, pointer, &mut cx)
	}

	fn open_in_new_tabs(&mut self, dropped: Vec<Dropped>) {
		for item in dropped {
			match item {
				Dropped::File { file, kind } => {
					let Some(tool_kind) = kind.tool() else {
						self.notify.warning(format!("{} is not a file this app opens", file.name()));
						continue;
					};
					let mut tool = tool_kind.create();
					let mut cx = Self::tool_context(&mut self.settings, &mut self.notify, &mut self.requests);
					tool.open(file, &mut cx);
					self.open_tool(tool);
				}
				Dropped::Folder(folder) => {
					let mut tool = ToolKind::Fatx.create();
					let mut cx = Self::tool_context(&mut self.settings, &mut self.notify, &mut self.requests);
					let rest = tool.drop_files(vec![Dropped::Folder(folder)], None, &mut cx);
					if !rest.is_empty() {
						self.notify.warning("The folder is not a USB storage folder");
						continue;
					}
					self.open_tool(tool);
				}
			}
		}
	}

	fn handle_requests(&mut self, ctx: &egui::Context) {
		for request in std::mem::take(&mut self.requests) {
			match request {
				AppRequest::OpenFile(file) => self.begin_opening(ctx, vec![file], None, None),
				AppRequest::OpenFileIn(kind, file) => self.open_file_in(kind, file),
				AppRequest::OpenTool(tool) => self.open_tool(tool),
			}
		}

		for request in std::mem::take(&mut self.shell_requests) {
			match request {
				ShellRequest::NewTab { spec: TabSpec::Settings, .. } => self.show_settings(),
				ShellRequest::NewTab { spec, leaf } => self.new_tab(spec, leaf),
				ShellRequest::StartTool { kind, leaf } => match kind.start() {
					ToolStart::EmptyTab => self.new_tab(TabSpec::Tool(kind), leaf),
					ToolStart::PickFile(filters) => {
						self.starting.set(crate::io::pick_file(ctx, filters));
						self.start_target = Some((kind, leaf));
					}
				},
				ShellRequest::PickFile => self.picking.set(crate::io::pick_file(ctx, &[])),
				ShellRequest::ConfirmClose(id) => self.confirm_close = Some(id),
			}
		}

		if let Some(picked) = self.picking.poll() {
			self.begin_opening(ctx, picked.into_iter().collect(), None, None);
		}
		if let Some(picked) = self.starting.poll()
			&& let Some((kind, leaf)) = self.start_target.take()
			&& let Some(file) = picked
		{
			self.focus_leaf(leaf);
			self.open_file_in(kind, file);
		}
	}

	/// Opens `file` in a new tab of `kind`, without detecting what it is.
	fn open_file_in(&mut self, kind: ToolKind, file: FileHandle) {
		let mut tool = kind.create();
		let mut cx = Self::tool_context(&mut self.settings, &mut self.notify, &mut self.requests);
		tool.open(file, &mut cx);
		self.open_tool(tool);
	}

	/// Adds a tab of `spec` to `leaf`, or next to the focused tab.
	fn new_tab(&mut self, spec: TabSpec, leaf: Option<NodePath>) {
		self.focus_leaf(leaf);
		let tab = self.make_tab(spec);
		self.push_tab(tab);
	}

	/// Focuses `leaf` while it still exists; a file chooser can outlive the leaf it was opened for.
	fn focus_leaf(&mut self, leaf: Option<NodePath>) {
		if let Some(leaf) = leaf
			&& self.dock.leaf(leaf).is_ok()
		{
			self.dock.set_focused_node_and_surface(leaf);
		}
	}

	/// Asks before closing a tab whose changes are not saved.
	fn confirm_close_dialog(&mut self, ctx: &egui::Context) {
		let Some(id) = self.confirm_close else {
			return;
		};
		let Some(path) = self.dock.find_tab_from(|tab| tab.id == id) else {
			self.confirm_close = None;
			return;
		};
		let title = match &self.dock[path.surface][path.node].tabs().and_then(|tabs| tabs.get(path.tab.0)) {
			Some(Tab { content: TabContent::Tool(tool), .. }) => tool.title(),
			_ => String::new(),
		};

		let mut close = false;
		let mut cancel = false;
		let response = egui::Modal::new(egui::Id::unique("confirm close")).show(ctx, |ui| {
			ui.set_width(360.0);
			ui.label(RichText::new(format!("Close {title}?")).strong());
			ui.add_space(4.0);
			ui.label("Its changes are not saved and will be lost.");
			ui.add_space(10.0);
			ui.horizontal(|ui| {
				if ui.button(format!("{}  Close without saving", icons::TRASH)).clicked() {
					close = true;
				}
				if ui.button("Cancel").clicked() {
					cancel = true;
				}
			});
		});
		if response.should_close() {
			cancel = true;
		}

		if close {
			let _ = self.dock.remove_tab(path);
		}
		if close || cancel {
			self.confirm_close = None;
		}
	}

	fn unsaved_tab_count(&self) -> usize {
		self.dock
			.iter_all_tabs()
			.filter(|(_, tab)| matches!(&tab.content, TabContent::Tool(tool) if tool.has_unsaved_changes()))
			.count()
	}

	/// Holds a window close while tabs have unsaved changes and asks first. The browser has
	/// no such request; the page asks through its unload prompt instead.
	fn guard_exit(&mut self, ctx: &egui::Context) {
		#[cfg(target_arch = "wasm32")]
		crate::io::guard_unload(self.unsaved_tab_count() > 0);

		if ctx.input(|input| input.viewport().close_requested()) && !self.exit_confirmed && self.unsaved_tab_count() > 0
		{
			ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
			self.confirm_exit = true;
		}
		if !self.confirm_exit {
			return;
		}

		let unsaved = self.unsaved_tab_count();
		let mut quit = false;
		let mut cancel = false;
		let response = egui::Modal::new(egui::Id::unique("confirm exit")).show(ctx, |ui| {
			ui.set_width(360.0);
			ui.label(RichText::new("Quit Acceleration?").strong());
			ui.add_space(4.0);
			let tabs = if unsaved == 1 { "1 tab has".to_owned() } else { format!("{unsaved} tabs have") };
			ui.label(format!("{tabs} changes that are not saved and will be lost."));
			ui.add_space(10.0);
			ui.horizontal(|ui| {
				if ui.button(format!("{}  Quit without saving", icons::SIGN_OUT)).clicked() {
					quit = true;
				}
				if ui.button("Cancel").clicked() {
					cancel = true;
				}
			});
		});
		if response.should_close() {
			cancel = true;
		}

		if quit {
			self.exit_confirmed = true;
			ctx.send_viewport_cmd(egui::ViewportCommand::Close);
		}
		if quit || cancel {
			self.confirm_exit = false;
		}
	}

	/// Tracks hovered files and opens dropped ones.
	fn handle_drops(&mut self, ctx: &egui::Context) {
		let (hovering, dropped, pointer) = ctx.input(|input| {
			(!input.raw.hovered_files.is_empty(), input.raw.dropped_files.clone(), input.pointer.latest_pos())
		});
		// The browser reports no pointer movement during a file drag, only drag events.
		#[cfg(target_arch = "wasm32")]
		let pointer = crate::io::drag_pointer(ctx).or(pointer);
		if hovering {
			if let Some(pointer) = pointer {
				self.drop_pointer = Some(pointer);
			}
			self.paint_drop_overlay(ctx);
		}
		if dropped.is_empty() {
			return;
		}

		let pointer = self.drop_pointer.take().or(pointer);
		let header = pointer
			.and_then(|pointer| self.tab_headers.iter().find(|(_, rect)| rect.contains(pointer)).map(|(id, _)| *id));
		if let Some(id) = header
			&& let Some(path) = self.dock.find_tab_from(|tab| tab.id == id)
		{
			let _ = self.dock.set_active_tab(path);
		}
		let target = header
			.or_else(|| {
				pointer.and_then(|pointer| {
					self.tab_rects.iter().find(|(_, rect)| rect.contains(pointer)).map(|(id, _)| *id)
				})
			})
			.or_else(|| self.dock.find_active_focused().map(|(_, tab)| tab.id));
		let files: Vec<FileHandle> = dropped.iter().filter_map(FileHandle::from_dropped).collect();
		self.begin_opening(ctx, files, target, pointer);
	}

	fn paint_drop_overlay(&self, ctx: &egui::Context) {
		let screen = ctx.content_rect();
		let rect = self
			.drop_pointer
			.and_then(|pointer| {
				let header = self.tab_headers.values().find(|rect| rect.contains(pointer));
				header.or_else(|| self.tab_rects.values().find(|rect| rect.contains(pointer))).copied()
			})
			.unwrap_or(screen);
		let painter = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("drop overlay")));
		let dark = ctx.global_style().visuals.dark_mode;
		let (fill, stroke, text) = if dark {
			(egui::Color32::from_black_alpha(150), egui::Color32::from_gray(200), egui::Color32::from_gray(230))
		} else {
			(egui::Color32::from_white_alpha(170), egui::Color32::from_gray(60), egui::Color32::from_gray(20))
		};
		painter.rect_filled(rect, 0.0, fill);
		painter.rect_stroke(rect.shrink(6.0), 6.0, egui::Stroke::new(1.5, stroke), egui::StrokeKind::Inside);
		painter.text(
			rect.center(),
			egui::Align2::CENTER_CENTER,
			format!("{}  Drop to open", icons::DOWNLOAD_SIMPLE),
			egui::FontId::proportional(18.0),
			text,
		);
	}

	/// Underlines the active tab of each tab strip with the accent, as `view_bar` does for the
	/// views of a tool; egui_dock has no style for it. Strips without focus get a fainter line.
	fn underline_active_tabs(&self, ui: &Ui) {
		const UNDERLINE: f32 = 2.0;

		let accent = theme::colors(ui).accent;
		let focused = self.dock.focused_leaf();
		for (path, leaf) in self.dock.iter_leaves() {
			if path.surface != egui_dock::SurfaceIndex::main() || leaf.tab_bar_hidden {
				continue;
			}
			let Some(header) = leaf.tabs.get(leaf.active.0).and_then(|tab| self.tab_headers.get(&tab.id)) else {
				continue;
			};

			let bar = Rect::from_x_y_ranges(leaf.rect.x_range(), leaf.rect.top()..=leaf.viewport.top());
			let underline = Rect::from_min_max(
				egui::pos2(header.left() + 4.0, header.bottom() - UNDERLINE),
				egui::pos2(header.right() - 4.0, header.bottom()),
			);
			let color =
				if focused.is_none_or(|focused| focused == path) { accent } else { accent.gamma_multiply(0.45) };
			ui.painter().with_clip_rect(bar).rect_filled(underline, 1.0, color);
		}
	}

	fn top_bar(&mut self, ui: &mut Ui) {
		egui::Panel::top("top bar").exact_size(38.0).show(ui, |ui| {
			ui.horizontal_centered(|ui| {
				ui.add_space(4.0);
				ui.label(RichText::new("Acceleration").strong());
				ui.add_space(10.0);

				if quiet_button(ui, icons::FOLDER_OPEN, "Open").clicked() {
					self.shell_requests.push(ShellRequest::PickFile);
				}
				let new_button = egui::Button::new(format!("{}  New", icons::PLUS)).frame_when_inactive(false);
				egui::containers::menu::MenuButton::from_button(new_button).ui(ui, |ui| {
					for kind in ToolKind::available() {
						if ui.button(format!("{}  {}", kind.icon(), kind.name())).clicked() {
							self.shell_requests.push(ShellRequest::StartTool { kind, leaf: None });
						}
					}
					ui.separator();
					if ui.button(format!("{}  Start", icons::HOUSE)).clicked() {
						self.shell_requests.push(ShellRequest::NewTab { spec: TabSpec::Start, leaf: None });
					}
				});

				ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
					ui.add_space(4.0);
					let settings =
						egui::Button::new(RichText::new(icons::GEAR_SIX).size(16.0)).frame_when_inactive(false);
					if ui.add(settings).on_hover_text("Settings").clicked() {
						self.shell_requests.push(ShellRequest::NewTab { spec: TabSpec::Settings, leaf: None });
					}
					let dim = theme::colors(ui).dim;
					let shortcut = ui.ctx().format_shortcut(&palette_shortcut());
					let palette = egui::Button::new(
						RichText::new(format!("{}  Commands   {shortcut}", icons::MAGNIFYING_GLASS)).color(dim),
					)
					.frame_when_inactive(false);
					if ui.add(palette).clicked() {
						self.palette.open();
					}
				});
			});
		});
	}

	fn palette_entries(&mut self) -> Vec<egui_palette::Entry<'static, PaletteAction>> {
		let mut entries = Vec::new();

		if let Some((_, tab)) = self.dock.find_active_focused()
			&& let TabContent::Tool(tool) = &tab.content
		{
			let name = tool.kind().name();
			for command in tool.commands() {
				entries.push(
					egui_palette::Entry::new(command.title, PaletteAction::TabCommand(command.id))
						.with_subtitle(name)
						.with_icon_glyph(tool.kind().icon()),
				);
			}
		}

		entries
			.push(egui_palette::Entry::new("Open file", PaletteAction::OpenFile).with_icon_glyph(icons::FOLDER_OPEN));
		for kind in ToolKind::available() {
			for command in kind.launch_commands() {
				entries.push(
					egui_palette::Entry::new(command.title, PaletteAction::Launch(kind, command.id))
						.with_icon_glyph(kind.icon()),
				);
			}
		}
		for kind in ToolKind::available() {
			entries.push(
				egui_palette::Entry::new(format!("New {} tab", kind.name()), PaletteAction::NewTab(kind))
					.with_icon_glyph(kind.icon()),
			);
		}
		entries.push(egui_palette::Entry::new("Start page", PaletteAction::Start).with_icon_glyph(icons::HOUSE));
		entries
			.push(egui_palette::Entry::new("Settings", PaletteAction::OpenSettings).with_icon_glyph(icons::GEAR_SIX));
		for choice in ThemeChoice::ALL {
			entries.push(
				egui_palette::Entry::new(format!("Theme: {}", choice.label()), PaletteAction::Theme(choice))
					.with_icon_glyph(icons::PALETTE),
			);
		}

		entries
	}

	fn command_palette(&mut self, ctx: &egui::Context) {
		if ctx.input_mut(|input| input.consume_shortcut(&palette_shortcut())) {
			if self.palette.open {
				self.palette.close();
			} else {
				self.palette.open();
			}
		}
		if !self.palette.open {
			return;
		}

		let entries = self.palette_entries();
		// The palette reports Escape and backdrop clicks; closing it is up to the app.
		let data = match egui_palette::show(ctx, &mut self.palette, &entries, "Type a command") {
			Some(egui_palette::Outcome::Picked { data, .. }) => data,
			Some(egui_palette::Outcome::Dismissed(_)) => {
				self.palette.close();
				return;
			}
			Some(egui_palette::Outcome::SubAction { .. }) | None => return,
		};
		self.palette.close();

		match data {
			PaletteAction::NewTab(kind) => self.shell_requests.push(ShellRequest::StartTool { kind, leaf: None }),
			PaletteAction::Launch(kind, id) => {
				let mut tool = kind.create();
				let mut cx = Self::tool_context(&mut self.settings, &mut self.notify, &mut self.requests);
				tool.run_command(id, &mut cx);
				self.open_tool(tool);
			}
			PaletteAction::TabCommand(id) => {
				let Self { dock, settings, notify, requests, .. } = self;
				if let Some((_, tab)) = dock.find_active_focused()
					&& let TabContent::Tool(tool) = &mut tab.content
				{
					let mut cx = Self::tool_context(settings, notify, requests);
					tool.run_command(id, &mut cx);
				}
			}
			PaletteAction::OpenFile => self.shell_requests.push(ShellRequest::PickFile),
			PaletteAction::OpenSettings => {
				self.shell_requests.push(ShellRequest::NewTab { spec: TabSpec::Settings, leaf: None })
			}
			PaletteAction::Theme(choice) => {
				self.settings.theme = choice;
				theme::apply(ctx, choice);
			}
			PaletteAction::Start => self.shell_requests.push(ShellRequest::NewTab { spec: TabSpec::Start, leaf: None }),
		}
	}
}

impl eframe::App for App {
	fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
		let ctx = ui.ctx().clone();

		self.top_bar(ui);

		self.tab_rects.clear();
		self.tab_headers.clear();
		let has_tabs = self.dock.iter_all_tabs().next().is_some();
		if has_tabs {
			let style = theme::dock_style(&ctx.global_style());
			let mut viewer = Viewer {
				settings: &mut self.settings,
				notify: &mut self.notify,
				requests: &mut self.requests,
				shell_requests: &mut self.shell_requests,
				tab_rects: &mut self.tab_rects,
				tab_headers: &mut self.tab_headers,
			};
			DockArea::new(&mut self.dock)
				.id(egui::Id::unique("dock"))
				.style(style)
				.show_add_buttons(true)
				.show_add_popup(true)
				.show_leaf_collapse_buttons(false)
				.show_leaf_close_all_buttons(false)
				.show_inside(ui, &mut viewer);
			self.underline_active_tabs(ui);
		} else {
			egui::CentralPanel::default().show(ui, |ui| {
				start::show(ui, &mut |spec| match spec {
					start::StartAction::New(kind) => {
						self.shell_requests.push(ShellRequest::StartTool { kind, leaf: None })
					}
					start::StartAction::Open => self.shell_requests.push(ShellRequest::PickFile),
				})
			});
		}

		self.confirm_close_dialog(&ctx);
		self.guard_exit(&ctx);
		self.handle_drops(&ctx);
		self.command_palette(&ctx);
		self.handle_requests(&ctx);
		self.finish_openings();
		self.notify.show(&ctx);
	}

	fn save(&mut self, storage: &mut dyn eframe::Storage) {
		// Open documents are not kept, so a tab showing one would come back empty; only empty
		// tool tabs, the start page and settings are restored.
		let layout = self.dock.filter_map_tabs(|tab| match &tab.content {
			TabContent::Start => Some(TabSpec::Start),
			TabContent::Settings(_) => Some(TabSpec::Settings),
			TabContent::Tool(tool) if tool.has_document() => None,
			TabContent::Tool(tool) => Some(TabSpec::Tool(tool.kind())),
		});
		let persisted = Persisted { settings: self.settings.clone(), layout: Some(layout) };
		eframe::set_value(storage, STORAGE_KEY, &persisted);
	}
}

fn content_for(spec: TabSpec) -> TabContent {
	match spec {
		TabSpec::Start => TabContent::Start,
		TabSpec::Settings => TabContent::Settings(SettingsView::new()),
		TabSpec::Tool(kind) => TabContent::Tool(kind.create()),
	}
}

fn palette_shortcut() -> KeyboardShortcut {
	KeyboardShortcut::new(Modifiers::COMMAND | Modifiers::SHIFT, Key::P)
}

struct Viewer<'a> {
	settings: &'a mut Settings,
	notify: &'a mut Notifier,
	requests: &'a mut Vec<AppRequest>,
	shell_requests: &'a mut Vec<ShellRequest>,
	tab_rects: &'a mut HashMap<u64, Rect>,
	tab_headers: &'a mut HashMap<u64, Rect>,
}

impl TabViewer for Viewer<'_> {
	type Tab = Tab;

	fn id(&mut self, tab: &mut Tab) -> egui::Id {
		egui::Id::unique(("tab", tab.id))
	}

	fn title(&mut self, tab: &mut Tab) -> WidgetText {
		let (icon, title) = match &tab.content {
			TabContent::Start => (icons::HOUSE, "Start".to_owned()),
			TabContent::Settings(_) => (icons::GEAR_SIX, "Settings".to_owned()),
			TabContent::Tool(tool) => (tool.kind().icon(), tool.title()),
		};

		format!("{icon}  {title}").into()
	}

	fn ui(&mut self, ui: &mut Ui, tab: &mut Tab) {
		self.tab_rects.insert(tab.id, ui.max_rect());
		match &mut tab.content {
			TabContent::Start => {
				let shell_requests = &mut *self.shell_requests;
				start::show(ui, &mut |action| match action {
					start::StartAction::New(kind) => shell_requests.push(ShellRequest::StartTool { kind, leaf: None }),
					start::StartAction::Open => shell_requests.push(ShellRequest::PickFile),
				});
			}
			TabContent::Settings(view) => view.ui(ui, self.settings, self.notify),
			TabContent::Tool(tool) => {
				let mut cx = ToolContext { settings: self.settings, notify: self.notify, requests: self.requests };
				tool.ui(ui, &mut cx);
			}
		}
	}

	fn on_tab_button(&mut self, tab: &mut Tab, response: &egui::Response) {
		self.tab_headers.insert(tab.id, response.rect);
	}

	fn context_menu(&mut self, ui: &mut Ui, tab: &mut Tab, path: NodePath) {
		let TabContent::Tool(tool) = &tab.content else {
			return;
		};
		if ui.button(format!("{}  New {} tab", icons::COPY, tool.kind().name())).clicked() {
			self.shell_requests.push(ShellRequest::StartTool { kind: tool.kind(), leaf: Some(path) });
		}
	}

	fn add_popup(&mut self, ui: &mut Ui, path: NodePath) {
		ui.set_min_width(220.0);
		for kind in ToolKind::available() {
			let text = format!("{}  {}", kind.icon(), kind.name());
			if ui.button(text).on_hover_text(kind.summary()).clicked() {
				self.shell_requests.push(ShellRequest::StartTool { kind, leaf: Some(path) });
				ui.close();
			}
		}
		ui.separator();
		if ui.button(format!("{}  Start", icons::HOUSE)).clicked() {
			self.shell_requests.push(ShellRequest::NewTab { spec: TabSpec::Start, leaf: Some(path) });
			ui.close();
		}
	}

	fn on_close(&mut self, tab: &mut Tab) -> egui_dock::widgets::tab_viewer::OnCloseResponse {
		let TabContent::Tool(tool) = &tab.content else {
			return egui_dock::widgets::tab_viewer::OnCloseResponse::Close;
		};
		if !tool.has_unsaved_changes() {
			return egui_dock::widgets::tab_viewer::OnCloseResponse::Close;
		}

		self.shell_requests.push(ShellRequest::ConfirmClose(tab.id));
		egui_dock::widgets::tab_viewer::OnCloseResponse::Focus
	}

	fn scroll_bars(&self, _tab: &Tab) -> [bool; 2] {
		[false, false]
	}
}
