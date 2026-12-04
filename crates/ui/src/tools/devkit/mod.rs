//! Development and test kits over XBDM: console details, file system, reboot and launch,
//! screenshots, process and memory views and the notification log.

mod cache;
mod connect;
mod disks;
mod protocol;
mod remote;
mod session;
mod transport;
mod views;

pub use self::transport::sockets_available;

use std::sync::Arc;

use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;
use openxbdm_client::commands::DeviceName;
use openxbdm_client::disk::DeviceSize;

use self::connect::ConnectForm;
use self::disks::DiskAction;
use self::disks::DisksView;
use self::protocol::DecodedScreenshot;
use self::protocol::ScreenshotError;
use self::protocol::console_path;
use self::protocol::decode_screenshot;
use self::remote::ConsoleFile;
use self::remote::DiskSource;
use self::session::ConsoleInfo;
use self::session::Event;
use self::session::Job;
use self::session::Launch;
use self::session::LogHandle;
use self::session::ProcessInfo;
use self::session::RebootKind;
use self::session::Request;
use self::session::SessionHandle;
use self::session::UploadItem;
use self::transport::Endpoint;
use self::views::LogView;
use self::views::MemoryView;
use self::views::ScreenshotView;
use self::views::ViewAction;
use crate::io::FileHandle;
use crate::io::LinkedFile;
use crate::io::SaveOutcome;
use crate::tasks::OffloadError;
use crate::tasks::Progress;
use crate::tasks::TaskSlot;
use crate::theme;
use crate::tools::Command;
use crate::tools::Dropped;
use crate::tools::Tool;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::widgets::common::overflow_menu;
use crate::widgets::common::quiet_button;
use crate::widgets::common::view_bar;
use crate::widgets::copy::menu_item;
use crate::widgets::explorer::DirCache;
use crate::widgets::explorer::DirState;
use crate::widgets::explorer::Explorer;
use crate::widgets::explorer::ExplorerAction;
use crate::widgets::explorer::ExplorerConfig;
use crate::widgets::explorer::ExplorerEntry;
use crate::widgets::explorer::ExplorerMenuItem;
use crate::widgets::explorer::join_path;
use crate::widgets::explorer::parent_of;

const CONNECT: &str = "devkit.connect";
const REBOOT: &str = "devkit.reboot";
const COLD_REBOOT: &str = "devkit.cold_reboot";
const SCREENSHOT: &str = "devkit.screenshot";
const LAUNCH: &str = "devkit.launch";
const DISCONNECT: &str = "devkit.disconnect";
const PROBE_DISKS: &str = "devkit.probe_disks";

const MENU_LAUNCH: &str = "devkit.menu.launch";
const MENU_LAUNCH_WITH: &str = "devkit.menu.launch_with";
const MENU_LAUNCH_TITLE: &str = "devkit.menu.launch_title";
const MENU_OPEN_XEX: &str = "devkit.menu.open_xex";
const MENU_OPEN_PACKAGE: &str = "devkit.menu.open_package";
const MENU_COPY_CONSOLE_PATH: &str = "devkit.menu.copy_console_path";

const EXPLORER_MENU: &[ExplorerMenuItem] = &[
	ExplorerMenuItem { id: MENU_LAUNCH, icon: icons::ROCKET_LAUNCH, label: "Launch", applies: is_xex_entry },
	ExplorerMenuItem {
		id: MENU_LAUNCH_WITH,
		icon: icons::TERMINAL_WINDOW,
		label: "Launch with arguments...",
		applies: is_xex_entry,
	},
	ExplorerMenuItem {
		id: MENU_LAUNCH_TITLE,
		icon: icons::ROCKET_LAUNCH,
		label: "Launch title",
		applies: is_title_folder,
	},
	ExplorerMenuItem { id: MENU_OPEN_XEX, icon: icons::GEAR_SIX, label: "Open in Executable", applies: is_xex_entry },
	ExplorerMenuItem {
		id: MENU_OPEN_PACKAGE,
		icon: icons::PACKAGE,
		label: "Open in Package",
		applies: is_package_entry,
	},
	ExplorerMenuItem {
		id: MENU_COPY_CONSOLE_PATH,
		icon: icons::COPY,
		label: "Copy console path",
		applies: is_any_entry,
	},
];

/// Marks a folder entry whose listing holds a `default.xex`, for "Launch title".
const TITLE_FOLDER: &str = "title";

pub const LAUNCH_COMMANDS: &[Command] = &[Command { id: CONNECT, title: "Connect to console" }];

/// Seconds to wait before reconnecting to a rebooting console, between attempts, and in all.
const REBOOT_FIRST_RETRY: f64 = 4.0;
const REBOOT_RETRY_INTERVAL: f64 = 3.0;
const REBOOT_GIVE_UP: f64 = 120.0;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct DevkitSettings {
	pub consoles: Vec<SavedConsole>,
	/// Address of the console last connected to.
	pub last_console: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SavedConsole {
	pub name: String,
	pub address: String,
}

enum Connection {
	Idle,
	Connecting {
		endpoint: Endpoint,
		session: SessionHandle,
		/// Set while reconnecting to a rebooting console: when to stop trying.
		retry_until: Option<f64>,
	},
	Connected {
		endpoint: Endpoint,
		session: SessionHandle,
		info: Arc<ConsoleInfo>,
	},
	/// A console rebooted; reconnect once it is back.
	Waiting {
		endpoint: Endpoint,
		name: String,
		retry_at: f64,
		until: f64,
	},
}

/// An action on the console from the view bar.
enum ConsoleAction {
	Launch,
	Reboot(RebootKind),
	RestartTitle(String),
	Refresh,
	Disconnect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
	Files,
	Disks,
	Screenshot,
	Process,
	Memory,
	Log,
}

impl View {
	const ALL: [Self; 6] = [Self::Files, Self::Disks, Self::Screenshot, Self::Process, Self::Memory, Self::Log];

	fn label(self) -> &'static str {
		match self {
			Self::Files => "Files",
			Self::Disks => "Disks",
			Self::Screenshot => "Screenshot",
			Self::Process => "Process",
			Self::Memory => "Memory",
			Self::Log => "Log",
		}
	}
}

struct ActiveJob {
	id: u64,
	label: String,
	progress: Progress,
}

struct LaunchForm {
	path: String,
	command_line: String,
	cold: bool,
	/// Set once the first empty field has keyboard focus.
	focused: bool,
}

impl LaunchForm {
	fn new(path: String) -> Self {
		Self { path, command_line: String::new(), cold: false, focused: false }
	}
}

pub struct DevkitTool {
	form: ConnectForm,
	connection: Connection,
	error: Option<String>,
	pending_connect: bool,
	view: View,
	explorer: Explorer,
	cache: DirCache,
	selected: Option<String>,
	jobs: Vec<ActiveJob>,
	next_job: u64,
	importing: TaskSlot<Vec<FileHandle>>,
	import_dir: String,
	saving: TaskSlot<std::io::Result<SaveOutcome>>,
	screenshot: Option<ScreenshotView>,
	screenshot_pending: bool,
	decoding: TaskSlot<Result<Result<DecodedScreenshot, ScreenshotError>, OffloadError>>,
	process: Option<ProcessInfo>,
	process_pending: bool,
	memory: MemoryView,
	memory_pending: bool,
	/// The views ask once per connection; Refresh asks again.
	process_requested: bool,
	regions_requested: bool,
	log: LogView,
	launch: Option<LaunchForm>,
	confirm_delete: Option<Vec<String>>,
	disks: DisksView,
}

impl DevkitTool {
	pub fn new() -> Self {
		Self {
			form: ConnectForm::new(),
			connection: Connection::Idle,
			error: None,
			pending_connect: false,
			view: View::Files,
			explorer: Explorer::new("devkit_explorer"),
			cache: DirCache::new(),
			selected: None,
			jobs: Vec::new(),
			next_job: 0,
			importing: TaskSlot::new(),
			import_dir: String::new(),
			saving: TaskSlot::new(),
			screenshot: None,
			screenshot_pending: false,
			decoding: TaskSlot::new(),
			process: None,
			process_pending: false,
			memory: MemoryView::new(),
			memory_pending: false,
			process_requested: false,
			regions_requested: false,
			log: LogView::new(),
			launch: None,
			confirm_delete: None,
			disks: DisksView::new(),
		}
	}

	fn session(&self) -> Option<&SessionHandle> {
		match &self.connection {
			Connection::Connected { session, .. } => Some(session),
			_ => None,
		}
	}

	fn send(&self, request: Request) {
		if let Some(session) = self.session() {
			session.send(request);
		}
	}

	fn console_name(&self) -> String {
		match &self.connection {
			Connection::Connected { info, .. } => info.name.clone(),
			Connection::Waiting { name, .. } => name.clone(),
			Connection::Connecting { endpoint, .. } => endpoint.address.clone(),
			Connection::Idle => "console".to_owned(),
		}
	}

	fn connect(&mut self, ctx: &egui::Context, address: String) {
		let endpoint = Endpoint { address };
		let session = SessionHandle::start(ctx, endpoint.clone());
		self.connection = Connection::Connecting { endpoint, session, retry_until: None };
		self.error = None;
	}

	fn disconnect(&mut self) {
		self.connection = Connection::Idle;
		self.jobs.clear();
		self.log.stop();
	}

	fn start_job(&mut self, label: impl Into<String>) -> Job {
		let id = self.next_job;
		self.next_job += 1;
		let progress = Progress::new();
		self.jobs.push(ActiveJob { id, label: label.into(), progress: progress.clone() });

		Job { id, progress }
	}

	fn upload(&mut self, dir: String, items: Vec<UploadItem>) {
		if items.is_empty() {
			return;
		}

		let job = self.start_job(format!("Uploading to {}", console_path(&dir)));
		self.send(Request::Upload { dir, items, job });
	}

	fn request_screenshot(&mut self) {
		if self.session().is_none() || self.screenshot_pending {
			return;
		}

		self.screenshot_pending = true;
		self.view = View::Screenshot;
		self.send(Request::Screenshot);
	}

	fn reboot(&mut self, kind: RebootKind) {
		self.send(Request::Reboot(kind));
	}

	fn open_launch(&mut self) {
		let path = self.selected.as_deref().filter(|path| is_xex(path)).map(console_path).unwrap_or_default();
		self.launch = Some(LaunchForm::new(path));
	}

	fn poll(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let mut events = Vec::new();
		if let Connection::Connecting { session, .. } | Connection::Connected { session, .. } = &mut self.connection {
			while let Some(event) = session.try_next() {
				events.push(event);
			}
		}
		for event in events {
			self.apply(event, ctx, cx);
		}

		if let Some(files) = self.importing.poll() {
			let dir = std::mem::take(&mut self.import_dir);
			self.upload(dir, files.into_iter().map(UploadItem::File).collect());
		}

		if let Some(result) = self.saving.poll() {
			match result {
				Ok(SaveOutcome::Saved(place)) => cx.notify.success(format!("Saved {place}")),
				Ok(SaveOutcome::Cancelled) => {}
				Err(error) => cx.notify.error(format!("Save failed: {error}")),
			}
		}

		if let Connection::Waiting { endpoint, retry_at, until, .. } = &self.connection {
			let now = ctx.input(|input| input.time);
			if now >= *retry_at {
				let endpoint = endpoint.clone();
				let until = *until;
				let session = SessionHandle::start(ctx, endpoint.clone());
				self.connection = Connection::Connecting { endpoint, session, retry_until: Some(until) };
			} else {
				ctx.request_repaint_after(std::time::Duration::from_secs_f64(retry_at - now));
			}
		}

		if let Some(result) = self.decoding.poll() {
			self.screenshot_pending = false;
			match result {
				Ok(Ok(shot)) => self.screenshot = Some(ScreenshotView::new(ctx, shot)),
				Ok(Err(error)) => cx.notify.error(format!("Screenshot: {error}")),
				Err(error) => cx.notify.error(format!("Screenshot: {error}")),
			}
		}

		self.log.poll();
		self.disks.poll(ctx, cx.notify);
	}

	fn apply(&mut self, event: Event, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let now = ctx.input(|input| input.time);
		match event {
			Event::Connected(info) => {
				let Connection::Connecting { endpoint, session, .. } =
					std::mem::replace(&mut self.connection, Connection::Idle)
				else {
					return;
				};
				cx.settings.devkit.last_console = Some(endpoint.address.clone());
				self.connection = Connection::Connected { endpoint, session, info: Arc::new(info) };
				self.cache.clear();
				self.explorer.reset();
				self.selected = None;
				self.process = None;
				self.process_requested = false;
				self.memory.regions = None;
				self.regions_requested = false;
				self.error = None;
				self.disks.reset();
			}
			Event::Info(new_info) => {
				if let Connection::Connected { info, .. } = &mut self.connection {
					*info = Arc::new(new_info);
				}
			}
			Event::Listing { dir, result } => {
				let state = match result {
					Ok(entries) => DirState::Ready(entries),
					Err(error) => DirState::Failed(error.to_string()),
				};
				self.cache.set(dir.clone(), state);
				self.mark_titles(&dir);
			}
			Event::Changed { dirs } => {
				for dir in dirs {
					// The old listing stays on screen until the new one arrives.
					if self.cache.get(&dir).is_some() {
						if dir.is_empty() {
							self.send(Request::RefreshInfo);
						}
						self.send(Request::List { dir });
					}
				}
			}
			Event::Downloaded { files, archive_name } => {
				if files.is_empty() {
					cx.notify.info("Nothing to save");
				} else if let [file] = files.as_slice()
					&& !file.path.contains('/')
				{
					let Some(file) = files.into_iter().next() else {
						return;
					};
					self.saving.set(crate::io::save_file(ctx, file.path, file.bytes));
				} else {
					self.saving.set(crate::io::save_files(ctx, archive_name, files));
				}
			}
			Event::Opened(opened) => {
				let Connection::Connected { endpoint, info, .. } = &self.connection else {
					return;
				};
				let source = ConsoleFile::start(
					endpoint.clone(),
					info.name.clone(),
					console_path(&opened.path),
					opened.size,
					opened.loaded,
				);
				let file = FileHandle::Linked(LinkedFile::new(Arc::new(source)));
				match opened.target {
					Some(kind) => cx.open_file_in(kind, file),
					None => cx.open_file(file),
				}
			}
			Event::Titles { dir, folders } => self.mark_title_folders(&dir, &folders),
			Event::DiskProbed { name, result } => self.disks.probed_one(name, result),
			Event::ProbeDone => self.disks.probe_done(),
			Event::JobDone { id } => self.jobs.retain(|job| job.id != id),
			Event::Screenshot(frame) => self.decoding.set(crate::tasks::offload(ctx, frame, decode_screenshot)),
			Event::Process(process) => {
				self.process = Some(process);
				self.process_pending = false;
			}
			Event::MemoryRegions(regions) => self.memory.regions = Some(regions),
			Event::Memory(read) => {
				self.memory.set_read(read);
				self.memory_pending = false;
			}
			Event::Failed(error) => {
				self.screenshot_pending = false;
				self.process_pending = false;
				self.memory_pending = false;
				cx.notify.error(error);
			}
			Event::Rebooting => {
				let Connection::Connected { endpoint, info, .. } =
					std::mem::replace(&mut self.connection, Connection::Idle)
				else {
					return;
				};
				cx.notify.info(format!("{} is rebooting", info.name));
				self.jobs.clear();
				self.log.stop();
				self.connection = Connection::Waiting {
					endpoint,
					name: info.name.clone(),
					retry_at: now + REBOOT_FIRST_RETRY,
					until: now + REBOOT_GIVE_UP,
				};
			}
			Event::Closed(reason) => match std::mem::replace(&mut self.connection, Connection::Idle) {
				Connection::Connecting { endpoint, retry_until: Some(until), .. } if now < until => {
					let name = endpoint.address.clone();
					self.connection =
						Connection::Waiting { endpoint, name, retry_at: now + REBOOT_RETRY_INTERVAL, until };
				}
				Connection::Connected { info, .. } => {
					self.jobs.clear();
					self.log.stop();
					self.error = Some(match reason {
						Some(reason) => format!("Lost connection to {}: {reason}", info.name),
						None => format!("Disconnected from {}", info.name),
					});
				}
				_ => {
					self.error = reason.map(sentence_case);
				}
			},
		}
	}

	fn explorer_action(&mut self, action: ExplorerAction, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		match action {
			ExplorerAction::Load(dir) => {
				self.cache.set(dir.clone(), DirState::Loading);
				self.send(Request::List { dir });
			}
			ExplorerAction::Open(path) => self.open_console_file(path, None),
			ExplorerAction::Extract(paths) => {
				let label = match paths.as_slice() {
					[single] => format!("Downloading {}", console_path(single)),
					_ => format!("Downloading {} items", paths.len()),
				};
				let job = self.start_job(label);
				self.send(Request::Download { paths, job });
			}
			ExplorerAction::Delete(paths) => {
				let paths: Vec<String> = paths.into_iter().filter(|path| path.contains('/')).collect();
				if paths.is_empty() {
					cx.notify.warning("Drives cannot be deleted");
				} else {
					self.confirm_delete = Some(paths);
				}
			}
			ExplorerAction::Rename { path, name } => {
				if !path.contains('/') {
					cx.notify.warning("Drives cannot be renamed");
					return;
				}
				let to = join_path(parent_of(&path), &name);
				self.send(Request::Rename { from: path, to });
			}
			ExplorerAction::CreateDir { parent, name } => {
				if parent.is_empty() {
					cx.notify.warning("Choose a drive for the new folder");
					return;
				}
				self.send(Request::CreateDir { path: join_path(&parent, &name) });
			}
			ExplorerAction::Import { dir } => {
				if dir.is_empty() {
					cx.notify.warning("Choose a drive or folder to upload to");
					return;
				}
				self.import_dir = dir;
				self.importing.set(crate::io::pick_files(ctx, &[]));
			}
			ExplorerAction::Selected(path) => self.selected = path,
			ExplorerAction::Custom { id, path } => self.menu_action(id, path, ctx),
		}
	}

	fn open_console_file(&mut self, path: String, target: Option<ToolKind>) {
		let job = self.start_job(format!("Opening {}", console_path(&path)));
		self.send(Request::Open { path, target, job });
	}

	fn menu_action(&mut self, id: &str, path: String, ctx: &egui::Context) {
		match id {
			MENU_LAUNCH => {
				self.send(Request::Launch(Launch { path: console_path(&path), command_line: None, cold: false }))
			}
			MENU_LAUNCH_WITH => {
				self.launch = Some(LaunchForm::new(console_path(&path)));
			}
			MENU_LAUNCH_TITLE => {
				let xex = join_path(&path, "default.xex");
				self.send(Request::Launch(Launch { path: console_path(&xex), command_line: None, cold: false }));
			}
			MENU_OPEN_XEX => self.open_console_file(path, Some(ToolKind::Xex)),
			MENU_OPEN_PACKAGE => self.open_console_file(path, Some(ToolKind::XContent)),
			MENU_COPY_CONSOLE_PATH => ctx.copy_text(console_path(&path)),
			_ => {}
		}
	}

	/// Marks `folders` of the listing of `dir` as holding a `default.xex`, and the rest as not.
	fn mark_title_folders(&mut self, dir: &str, folders: &[String]) {
		let Some(DirState::Ready(entries)) = self.cache.get(dir) else {
			return;
		};
		let mut entries = entries.clone();
		let mut changed = false;
		for entry in entries.iter_mut().filter(|entry| entry.is_dir) {
			let marked = folders.contains(&entry.path).then(|| TITLE_FOLDER.to_owned());
			if entry.detail != marked {
				entry.detail = marked;
				changed = true;
			}
		}
		if changed {
			self.cache.set(dir.to_owned(), DirState::Ready(entries));
		}
	}

	/// Updates the mark of `dir` in its parent's listing from its own listing, which shows a
	/// `default.xex` arriving or leaving before the parent is listed again.
	fn mark_titles(&mut self, dir: &str) {
		let Some(DirState::Ready(entries)) = self.cache.get(dir) else {
			return;
		};
		let holds_title = entries.iter().any(|entry| !entry.is_dir && entry.name.eq_ignore_ascii_case("default.xex"));
		let parent = parent_of(dir);
		let Some(DirState::Ready(siblings)) = self.cache.get(parent) else {
			return;
		};
		let mut folders: Vec<String> = siblings
			.iter()
			.filter(|entry| entry.path != dir && entry.detail.as_deref() == Some(TITLE_FOLDER))
			.map(|entry| entry.path.clone())
			.collect();
		if holds_title {
			folders.push(dir.to_owned());
		}
		self.mark_title_folders(parent, &folders);
	}

	fn disk_action(&mut self, action: DiskAction, cx: &mut ToolContext<'_>) {
		match action {
			DiskAction::Probe => self.probe_disks(),
			DiskAction::Open { device, size } => self.open_disk(device, size, cx),
		}
	}

	fn probe_disks(&mut self) {
		if self.session().is_none() {
			return;
		}
		self.disks.start_probe();
		self.send(Request::ProbeDisks);
	}

	/// Opens a block device read-only in a FATX tab, on a connection of its own.
	fn open_disk(&mut self, device: &str, size: DeviceSize, cx: &mut ToolContext<'_>) {
		let Connection::Connected { endpoint, info, .. } = &self.connection else {
			return;
		};
		let device = match DeviceName::new(device) {
			Ok(device) => device,
			Err(error) => return cx.notify.error(format!("{device}: {error}")),
		};
		let source = DiskSource::start(endpoint.clone(), info.name.clone(), device, size);
		cx.open_file_in(ToolKind::Fatx, FileHandle::Linked(LinkedFile::new(Arc::new(source))));
	}

	fn view_action(&mut self, action: ViewAction, ctx: &egui::Context) {
		match action {
			ViewAction::Screenshot => self.request_screenshot(),
			ViewAction::SaveFile { name, bytes } => self.saving.set(crate::io::save_file(ctx, name, bytes)),
			ViewAction::RefreshProcess => {
				self.process_pending = true;
				self.process_requested = true;
				self.send(Request::Process);
			}
			ViewAction::RefreshRegions => self.send(Request::MemoryRegions),
			ViewAction::ReadMemory { address, length } => {
				self.memory_pending = true;
				let job = self.start_job(format!("Reading {address:08X}"));
				self.send(Request::ReadMemory { address, length, job });
			}
			ViewAction::StartLog => {
				if let Connection::Connected { endpoint, .. } = &self.connection {
					self.log.start(LogHandle::start(ctx, endpoint.clone()));
				}
			}
		}
	}

	fn connected_ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let ctx = ui.ctx().clone();
		let colors = theme::colors(ui);
		let Connection::Connected { info, .. } = &self.connection else {
			return;
		};
		let info = Arc::clone(info);

		let mut console_actions = Vec::new();
		let mut view_actions = Vec::new();
		let mut disk_actions = Vec::new();
		let shown = self.view;
		let views = View::ALL.map(|view| (view, view.label()));
		view_bar(ui, &mut self.view, &views, |ui| {
			match shown {
				View::Files | View::Memory => {}
				View::Disks => self.disks.bar(ui, &mut disk_actions),
				View::Screenshot => {
					views::screenshot_bar(ui, self.screenshot.as_ref(), self.screenshot_pending, &mut view_actions)
				}
				View::Process => views::process_bar(ui, self.process.as_ref(), self.process_pending, &mut view_actions),
				View::Log => self.log.bar(ui, &info.name, &mut view_actions),
			}

			ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
				overflow_menu(ui, |ui| {
					if menu_item(ui, icons::ARROW_CLOCKWISE, "Refresh") {
						console_actions.push(ConsoleAction::Refresh);
					}
					ui.separator();
					if menu_item(ui, icons::PLUGS, "Disconnect") {
						console_actions.push(ConsoleAction::Disconnect);
					}
				});
				let power = egui::Button::new(RichText::new(icons::POWER).size(16.0)).frame_when_inactive(false);
				let (power, _) = egui::containers::menu::MenuButton::from_button(power).ui(ui, |ui| {
					if menu_item(ui, icons::ARROW_CLOCKWISE, "Reboot") {
						console_actions.push(ConsoleAction::Reboot(RebootKind::Warm));
					}
					if menu_item(ui, icons::SNOWFLAKE, "Cold reboot") {
						console_actions.push(ConsoleAction::Reboot(RebootKind::Cold));
					}
					if let Some(title) = &info.running_title
						&& menu_item(ui, icons::ARROW_COUNTER_CLOCKWISE, "Restart title")
					{
						console_actions.push(ConsoleAction::RestartTitle(title.clone()));
					}
				});
				power.on_hover_text("Reboot");
				if quiet_button(ui, icons::ROCKET_LAUNCH, "Launch").clicked() {
					console_actions.push(ConsoleAction::Launch);
				}
			});
		});
		for action in console_actions {
			match action {
				ConsoleAction::Launch => self.open_launch(),
				ConsoleAction::Reboot(kind) => self.reboot(kind),
				ConsoleAction::RestartTitle(path) => {
					self.send(Request::Launch(Launch { path, command_line: None, cold: false }))
				}
				ConsoleAction::Refresh => {
					self.send(Request::RefreshInfo);
					self.cache.clear();
				}
				ConsoleAction::Disconnect => {
					self.disconnect();
					return;
				}
			}
		}

		egui::Panel::left("devkit_side").resizable(true).default_size(290.0).show(ui, |ui| {
			egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
				ui.add_space(8.0);
				views::info_panel(ui, &info);
			});
		});

		if !self.jobs.is_empty() {
			egui::Panel::bottom("devkit_jobs").show(ui, |ui| {
				ui.add_space(4.0);
				for job in &self.jobs {
					ui.horizontal(|ui| {
						ui.spinner();
						ui.label(RichText::new(&job.label).color(colors.strong));
						let status = job.progress.status();
						if !status.is_empty() {
							ui.label(RichText::new(status).monospace().color(colors.dim));
						}
						if let Some(fraction) = job.progress.fraction() {
							ui.add(egui::ProgressBar::new(fraction).desired_width(220.0).show_percentage());
						}
					});
				}
				ui.add_space(4.0);
			});
		}

		egui::CentralPanel::no_frame().show(ui, |ui| match self.view {
			View::Files => {
				let config = ExplorerConfig {
					can_import: true,
					can_delete: true,
					can_rename: true,
					can_create_dir: true,
					can_extract: true,
					show_modified: true,
					detail_column: None,
					menu: EXPLORER_MENU,
				};
				let actions = self.explorer.show(ui, &self.cache, &config);
				for action in actions {
					self.explorer_action(action, &ctx, cx);
				}
			}
			View::Disks => {
				if !self.disks.probed {
					self.probe_disks();
				}
				let Connection::Connected { endpoint, .. } = &self.connection else {
					return;
				};
				self.disks.show(ui, endpoint, &info.name, &mut disk_actions);
			}
			View::Screenshot => views::screenshot_view(ui, self.screenshot.as_ref(), &info.name, &mut view_actions),
			View::Process => {
				if !self.process_requested {
					view_actions.push(ViewAction::RefreshProcess);
				}
				views::process_view(ui, self.process.as_ref(), self.process_pending);
			}
			View::Memory => {
				if !self.regions_requested {
					self.regions_requested = true;
					self.send(Request::MemoryRegions);
				}
				self.memory.show(ui, self.memory_pending, &mut view_actions);
			}
			View::Log => self.log.show(ui),
		});
		for action in disk_actions {
			self.disk_action(action, cx);
		}
		for action in view_actions {
			self.view_action(action, &ctx);
		}

		self.launch_modal(ui);
		self.delete_modal(ui);
	}

	fn launch_modal(&mut self, ui: &mut Ui) {
		let Some(form) = &mut self.launch else {
			return;
		};

		let mut launch = None;
		let mut close = false;
		let modal = egui::Modal::new(ui.scope_id().with("devkit_launch")).show(ui.ctx(), |ui| {
			ui.set_width(460.0);
			ui.label(RichText::new("Launch title").strong());
			ui.add_space(6.0);
			egui::Grid::new("devkit_launch_form").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
				ui.label("XEX");
				let path = ui.add(
					egui::TextEdit::singleline(&mut form.path)
						.font(egui::TextStyle::Monospace)
						.hint_text("HDD:\\Games\\default.xex")
						.desired_width(340.0),
				);
				if path.lost_focus()
					&& ui.input(|input| input.key_pressed(egui::Key::Enter))
					&& !form.path.trim().is_empty()
				{
					launch = Some(());
				}
				ui.end_row();
				ui.label("Command line");
				let arguments = ui.add(egui::TextEdit::singleline(&mut form.command_line).desired_width(340.0));
				if !std::mem::replace(&mut form.focused, true) {
					if form.path.is_empty() { path.request_focus() } else { arguments.request_focus() }
				}
				if arguments.lost_focus()
					&& ui.input(|input| input.key_pressed(egui::Key::Enter))
					&& !form.path.trim().is_empty()
				{
					launch = Some(());
				}
				ui.end_row();
				ui.label("");
				ui.checkbox(&mut form.cold, "Cold");
				ui.end_row();
			});
			ui.add_space(8.0);
			ui.horizontal(|ui| {
				if ui
					.add_enabled(
						!form.path.trim().is_empty(),
						egui::Button::new(format!("{}  Launch", icons::ROCKET_LAUNCH)),
					)
					.clicked()
				{
					launch = Some(());
				}
				if ui.button("Cancel").clicked() {
					close = true;
				}
			});
		});
		if modal.should_close() {
			close = true;
		}

		if launch.is_some() {
			let command_line = form.command_line.trim();
			let request = Launch {
				path: form.path.trim().to_owned(),
				command_line: (!command_line.is_empty()).then(|| command_line.to_owned()),
				cold: form.cold,
			};
			self.launch = None;
			self.send(Request::Launch(request));
		} else if close {
			self.launch = None;
		}
	}

	fn delete_modal(&mut self, ui: &mut Ui) {
		let Some(paths) = &self.confirm_delete else {
			return;
		};

		let colors = theme::colors(ui);
		let mut confirmed = false;
		let mut close = false;
		let modal = egui::Modal::new(ui.scope_id().with("devkit_delete")).show(ui.ctx(), |ui| {
			ui.set_width(420.0);
			let title = match paths.as_slice() {
				[single] => format!("Delete {}?", console_path(single)),
				_ => format!("Delete {} items?", paths.len()),
			};
			ui.label(RichText::new(title).strong());
			ui.label(RichText::new("Folders are deleted with everything in them.").color(colors.dim));
			ui.add_space(8.0);
			ui.horizontal(|ui| {
				if ui.button(RichText::new(format!("{}  Delete", icons::TRASH)).color(colors.error)).clicked() {
					confirmed = true;
				}
				if ui.button("Cancel").clicked() {
					close = true;
				}
			});
		});
		if modal.should_close() {
			close = true;
		}

		if confirmed {
			let Some(paths) = self.confirm_delete.take() else {
				return;
			};
			let targets: Vec<(String, bool)> = paths
				.into_iter()
				.map(|path| {
					let is_dir = self.cache.entry(&path).is_some_and(|entry| entry.is_dir);
					(path, is_dir)
				})
				.collect();
			let label = match targets.as_slice() {
				[(single, _)] => format!("Deleting {}", console_path(single)),
				_ => format!("Deleting {} items", targets.len()),
			};
			let job = self.start_job(label);
			self.send(Request::Delete { targets, job });
		} else if close {
			self.confirm_delete = None;
		}
	}

	fn waiting_ui(ui: &mut Ui, title: &str) -> bool {
		let colors = theme::colors(ui);
		let mut cancel = false;
		ui.vertical_centered(|ui| {
			ui.add_space((ui.available_height() * 0.3).max(24.0));
			ui.spinner();
			ui.add_space(8.0);
			ui.label(RichText::new(title).color(colors.strong));
			ui.add_space(8.0);
			cancel = ui.button("Cancel").clicked();
		});

		cancel
	}
}

/// `text` with its first letter capitalized; relay and socket errors arrive in lower case.
fn sentence_case(text: String) -> String {
	let mut chars = text.chars();
	match chars.next() {
		Some(first) if first.is_lowercase() => first.to_uppercase().chain(chars).collect(),
		_ => text,
	}
}

fn is_xex(path: &str) -> bool {
	path.rsplit_once('.').is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("xex"))
}

fn is_any_entry(_entry: &ExplorerEntry) -> bool {
	true
}

fn is_xex_entry(entry: &ExplorerEntry) -> bool {
	!entry.is_dir && is_xex(&entry.name)
}

fn is_title_folder(entry: &ExplorerEntry) -> bool {
	entry.is_dir && entry.detail.as_deref() == Some(TITLE_FOLDER)
}

/// A package by where it lives: content packages have no extension and sit under `Content`.
fn is_package_entry(entry: &ExplorerEntry) -> bool {
	if entry.is_dir || is_xex(&entry.name) {
		return false;
	}

	let under_content = entry.path.split('/').any(|part| part.eq_ignore_ascii_case("Content"));

	under_content || !entry.name.contains('.')
}

impl Tool for DevkitTool {
	fn kind(&self) -> ToolKind {
		ToolKind::Devkit
	}

	fn title(&self) -> String {
		match &self.connection {
			Connection::Idle => self.kind().name().to_owned(),
			_ => self.console_name(),
		}
	}

	fn ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let ctx = ui.ctx().clone();
		self.poll(&ctx, cx);

		if std::mem::take(&mut self.pending_connect) && matches!(self.connection, Connection::Idle) {
			match cx.settings.devkit.last_console.clone() {
				Some(address) => self.connect(&ctx, address),
				None => self.form.focus(),
			}
		}

		match &self.connection {
			Connection::Idle => {
				if let Some(address) = self.form.show(ui, &mut cx.settings.devkit, &mut self.error) {
					self.connect(&ctx, address);
				}
			}
			Connection::Connecting { endpoint, retry_until, .. } => {
				let title = match retry_until {
					Some(_) => format!("Waiting for {}", endpoint.address),
					None => format!("Connecting to {}", endpoint.address),
				};
				if Self::waiting_ui(ui, &title) {
					self.disconnect();
				}
			}
			Connection::Waiting { name, .. } => {
				if Self::waiting_ui(ui, &format!("Waiting for {name}")) {
					self.disconnect();
				}
			}
			Connection::Connected { .. } => self.connected_ui(ui, cx),
		}
	}

	fn has_document(&self) -> bool {
		!matches!(self.connection, Connection::Idle)
	}

	fn open(&mut self, _file: FileHandle, _cx: &mut ToolContext<'_>) {}

	fn drop_files(
		&mut self,
		dropped: Vec<Dropped>,
		pointer: Option<egui::Pos2>,
		cx: &mut ToolContext<'_>,
	) -> Vec<Dropped> {
		if self.session().is_none() || self.view != View::Files {
			return dropped;
		}

		let Some(dir) = self.explorer.drop_target(&self.cache, pointer) else {
			return dropped;
		};
		if dir.is_empty() {
			cx.notify.warning("Drop onto a drive or folder");
			return Vec::new();
		}

		let items = dropped
			.into_iter()
			.map(|item| match item {
				Dropped::File { file, .. } => UploadItem::File(file),
				Dropped::Folder(folder) => UploadItem::Folder(folder),
			})
			.collect();
		self.upload(dir, items);

		Vec::new()
	}

	fn commands(&self) -> Vec<Command> {
		if self.session().is_none() {
			return LAUNCH_COMMANDS.to_vec();
		}

		vec![
			Command { id: REBOOT, title: "Reboot" },
			Command { id: COLD_REBOOT, title: "Cold reboot" },
			Command { id: SCREENSHOT, title: "Screenshot" },
			Command { id: LAUNCH, title: "Launch title" },
			Command { id: DISCONNECT, title: "Disconnect" },
			Command { id: PROBE_DISKS, title: "Probe disks" },
		]
	}

	fn run_command(&mut self, id: &str, _cx: &mut ToolContext<'_>) {
		match id {
			CONNECT => self.pending_connect = true,
			REBOOT => self.reboot(RebootKind::Warm),
			COLD_REBOOT => self.reboot(RebootKind::Cold),
			SCREENSHOT => self.request_screenshot(),
			LAUNCH => {
				if self.session().is_some() {
					self.open_launch();
				}
			}
			DISCONNECT => self.disconnect(),
			PROBE_DISKS => {
				self.view = View::Disks;
				self.probe_disks();
			}
			_ => {}
		}
	}
}
