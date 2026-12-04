//! The FATX tool: hard disk, memory unit and partition images, USB storage folders,
//! `xlaunch.fdf`, and raw block devices on the desktop.

#[cfg(not(target_arch = "wasm32"))]
mod device;
mod disk;
mod linked;
mod source;
#[cfg(test)]
mod tests;
mod view;

use std::collections::HashMap;
use std::collections::HashSet;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use egui::Align;
use egui::Layout;
use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;
use fatx::EntryRecord;
use fatx::FileAttributes;
use fatx::forensic::Confidence;
use fatx::forensic::recover::RecoveryStrategy;
use futures::lock::Mutex;
use xenon_disk::DetectOptions;
use xenon_disk::MemoryDumpSize;
use xenon_disk::UsbStorageLayout;
use xenon_disk::usb_storage::MAXIMUM_FILE_COUNT;

use crate::detect::FileKind;
use crate::io::FileHandle;
use crate::io::FolderHandle;
use crate::io::LinkedFile;
use crate::io::OutputFile;
use crate::io::SaveOutcome;
use crate::tasks::MaybeSend;
use crate::tasks::Progress;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::theme;
use crate::tools::Command;
use crate::tools::Dropped;
use crate::tools::Tool;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::tools::fatx::disk::Check;
use crate::tools::fatx::disk::DeviceInfo;
use crate::tools::fatx::disk::Disk;
use crate::tools::fatx::disk::Edit;
use crate::tools::fatx::disk::Edited;
use crate::tools::fatx::disk::Listed;
use crate::tools::fatx::disk::ScanReport;
use crate::tools::fatx::disk::describe_error;
use crate::tools::fatx::linked::VolumeFile;
use crate::tools::fatx::source::Origin;
use crate::tools::fatx::view::DeviceAction;
use crate::widgets::common::empty_state;
use crate::widgets::common::error_banner;
use crate::widgets::common::overflow_menu;
use crate::widgets::common::progress_view;
use crate::widgets::common::tool_button;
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

const OPEN_USB: &str = "fatx.open-usb";
const OPEN_IMAGE: &str = "fatx.open-image";
const EXTRACT: &str = "fatx.extract";
const ADD_FILES: &str = "fatx.add-files";
const SCAN: &str = "fatx.scan";
const CHECK: &str = "fatx.check";
const ADD_FOLDER: &str = "fatx.add-folder";

pub const LAUNCH_COMMANDS: &[Command] =
	&[Command { id: OPEN_USB, title: "Open USB drive" }, Command { id: OPEN_IMAGE, title: "Open disk image" }];

const TAB_COMMANDS: &[Command] = &[
	Command { id: EXTRACT, title: "Extract" },
	Command { id: ADD_FILES, title: "Add files" },
	Command { id: ADD_FOLDER, title: "Add folder" },
	Command { id: CHECK, title: "Check volume" },
	Command { id: SCAN, title: "Scan for deleted files" },
];

type Shared = Arc<Mutex<Disk>>;

pub struct FatxTool {
	document: Document,
	/// Work that needs the egui context, queued where there is none.
	queued: Vec<Queued>,
	opening: TaskSlot<Result<Disk, String>>,
	opening_origin: Option<Origin>,
	pick_image: TaskSlot<Option<FileHandle>>,
	pick_usb: TaskSlot<io::Result<Option<FolderHandle>>>,
	#[cfg(not(target_arch = "wasm32"))]
	device_path: String,
	#[cfg(not(target_arch = "wasm32"))]
	device_writable: bool,
}

enum Document {
	Empty,
	/// A USB storage data file was opened where the folder holding it cannot be reached.
	NeedFolder {
		file: String,
	},
	Failed {
		name: String,
		message: String,
	},
	Open(Box<Session>),
}

enum Queued {
	PickImage,
	PickUsb,
	Open(Origin, DetectOptions),
	Session(SessionRequest),
}

enum SessionRequest {
	Extract,
	PickFiles,
	Scan,
	Check,
	AddFolder,
	Recover,
	Edit { partition: usize, edit: Edit },
}

impl FatxTool {
	pub fn new() -> Self {
		Self {
			document: Document::Empty,
			queued: Vec::new(),
			opening: TaskSlot::new(),
			opening_origin: None,
			pick_image: TaskSlot::new(),
			pick_usb: TaskSlot::new(),
			#[cfg(not(target_arch = "wasm32"))]
			device_path: String::new(),
			#[cfg(not(target_arch = "wasm32"))]
			device_writable: false,
		}
	}

	fn poll(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if let Some(Some(file)) = self.pick_image.poll() {
			self.open_file(file);
		}
		match self.pick_usb.poll() {
			Some(Ok(Some(folder))) => self.queued.push(Queued::Open(Origin::UsbStorage(folder), default_options())),
			Some(Err(error)) => cx.notify.error(error),
			Some(Ok(None)) | None => {}
		}
		if let Some(result) = self.opening.poll() {
			let origin = self.opening_origin.take();
			self.document = match (result, origin) {
				(Ok(disk), Some(origin)) => Document::Open(Box::new(Session::new(origin, disk))),
				(Err(message), origin) => {
					let name = origin.map_or_else(String::new, |origin| origin.name());
					Document::Failed { message: format!("Cannot open {name}: {message}"), name }
				}
				(Ok(_), None) => unreachable!("an opening keeps its origin"),
			};
		}
		if let Document::Open(session) = &mut self.document {
			session.poll(ctx, cx);
		}
	}

	fn run_queued(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		for queued in std::mem::take(&mut self.queued) {
			match queued {
				Queued::PickImage => self.pick_image.set(crate::io::pick_file(ctx, &[])),
				Queued::PickUsb => self.pick_usb.set(crate::io::pick_folder(ctx, crate::io::FolderAccess::ReadWrite)),
				Queued::Open(origin, options) => self.begin_open(ctx, origin, options),
				Queued::Session(request) => {
					if let Document::Open(session) = &mut self.document {
						session.handle(ctx, cx, request);
					}
				}
			}
		}
	}

	fn begin_open(&mut self, ctx: &egui::Context, origin: Origin, options: DetectOptions) {
		let opened = origin.clone();
		self.opening.set(Task::spawn_with_progress(ctx, Progress::new(), move |progress| async move {
			Disk::open(&opened, options, &progress).await.map_err(|error| describe_error(&error))
		}));
		self.opening_origin = Some(origin);
		self.document = Document::Empty;
	}

	/// Opens an image, or the folder of a USB storage data file.
	fn open_file(&mut self, file: FileHandle) {
		if !is_data_file(&file.name()) {
			self.queued.push(Queued::Open(Origin::Image(file), default_options()));
			return;
		}

		#[cfg(not(target_arch = "wasm32"))]
		if let FileHandle::Native(native) = &file
			&& let Some(folder) = native.path().parent()
		{
			self.queued
				.push(Queued::Open(Origin::UsbStorage(FolderHandle::new(folder.to_path_buf())), default_options()));
			return;
		}

		self.document = Document::NeedFolder { file: file.name() };
	}

	fn empty_ui(&mut self, ui: &mut Ui) {
		let kind = ToolKind::Fatx;
		let mut queued = None;
		empty_state(ui, kind.icon(), kind.name(), kind.summary(), |ui| {
			if tool_button(ui, icons::HARD_DRIVE, "Open image").clicked() {
				queued = Some(Queued::PickImage);
			}
			if tool_button(ui, icons::USB, "Open USB drive").clicked() {
				queued = Some(Queued::PickUsb);
			}
		});

		#[cfg(not(target_arch = "wasm32"))]
		{
			ui.add_space(10.0);
			let width = ui.available_width();
			ui.allocate_ui_with_layout(
				egui::vec2(width, 28.0),
				Layout::left_to_right(Align::Center).with_main_align(Align::Center),
				|ui| {
					let hint = if cfg!(windows) { r"\\.\PhysicalDrive2" } else { "/dev/sdb" };
					let response = ui.add(
						egui::TextEdit::singleline(&mut self.device_path)
							.hint_text(hint)
							.desired_width(220.0)
							.font(egui::TextStyle::Monospace),
					);
					ui.checkbox(&mut self.device_writable, "Writable");
					let submitted = response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
					let path = self.device_path.trim();
					if (ui
						.add_enabled(!path.is_empty(), egui::Button::new(format!("{}  Open device", icons::PLUG)))
						.clicked()
						|| submitted)
						&& !path.is_empty()
					{
						let origin =
							Origin::Device { path: std::path::PathBuf::from(path), writable: self.device_writable };
						queued = Some(Queued::Open(origin, default_options()));
					}
				},
			);
		}

		if let Some(queued) = queued {
			self.queued.push(queued);
		}
	}
}

impl Default for FatxTool {
	fn default() -> Self {
		Self::new()
	}
}

impl Tool for FatxTool {
	fn kind(&self) -> ToolKind {
		ToolKind::Fatx
	}

	fn title(&self) -> String {
		match &self.document {
			Document::Open(session) => session.info.name.clone(),
			Document::Failed { name, .. } => name.clone(),
			_ => match &self.opening_origin {
				Some(origin) => origin.name(),
				None => self.kind().name().to_owned(),
			},
		}
	}

	fn ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let ctx = ui.ctx().clone();
		self.poll(&ctx, cx);
		self.run_queued(&ctx, cx);

		if self.opening.is_running() {
			let title =
				self.opening_origin.as_ref().map_or_else(String::new, |origin| format!("Opening {}", origin.name()));
			progress_view(ui, &title, self.opening.progress());
			return;
		}

		match &mut self.document {
			Document::Empty => self.empty_ui(ui),
			Document::NeedFolder { file } => {
				let hint = format!("{file} is read with the other Data files of the drive");
				let mut pick = false;
				empty_state(ui, icons::FOLDER_OPEN, "Select the Xbox360 folder", &hint, |ui| {
					pick = tool_button(ui, icons::FOLDER_OPEN, "Select folder").clicked();
				});
				if pick {
					self.queued.push(Queued::PickUsb);
				}
			}
			Document::Failed { message, .. } => {
				let dismissed = egui::Frame::new()
					.inner_margin(crate::widgets::common::PAGE_MARGIN)
					.show(ui, |ui| error_banner(ui, message))
					.inner;
				if dismissed {
					self.document = Document::Empty;
				}
				self.empty_ui(ui);
			}
			Document::Open(session) => {
				if let Some(request) = session.ui(ui, cx) {
					match request {
						SessionAction::Close => self.document = Document::Empty,
						SessionAction::Reopen(options) => {
							let origin = session.origin.clone();
							self.queued.push(Queued::Open(origin, options));
						}
					}
				}
			}
		}
	}

	fn has_document(&self) -> bool {
		matches!(self.document, Document::Open(_))
	}

	fn open(&mut self, file: FileHandle, _cx: &mut ToolContext<'_>) {
		self.open_file(file);
	}

	fn drop_files(
		&mut self,
		dropped: Vec<Dropped>,
		pointer: Option<egui::Pos2>,
		_cx: &mut ToolContext<'_>,
	) -> Vec<Dropped> {
		if let Document::Open(session) = &mut self.document {
			let (requests, rest) = session.take_drop(dropped, pointer);
			self.queued.extend(requests.into_iter().map(Queued::Session));
			return rest;
		}

		let mut rest = Vec::with_capacity(dropped.len());
		let mut taken = false;
		for item in dropped {
			match item {
				Dropped::Folder(folder) if !taken => {
					self.queued.push(Queued::Open(Origin::UsbStorage(folder), default_options()));
					taken = true;
				}
				// A disk image that only a full detection recognizes, such as a small devkit
				// disk, is unidentified; dropped on this tab, it is meant for it.
				Dropped::File { file, kind: FileKind::Fatx | FileKind::Unknown } if !taken => {
					self.open_file(file);
					taken = true;
				}
				other => rest.push(other),
			}
		}

		rest
	}

	fn commands(&self) -> Vec<Command> {
		match &self.document {
			Document::Open(_) => TAB_COMMANDS.to_vec(),
			_ => LAUNCH_COMMANDS.to_vec(),
		}
	}

	fn run_command(&mut self, id: &str, _cx: &mut ToolContext<'_>) {
		let queued = match id {
			OPEN_USB => Queued::PickUsb,
			OPEN_IMAGE => Queued::PickImage,
			EXTRACT => Queued::Session(SessionRequest::Extract),
			ADD_FILES => Queued::Session(SessionRequest::PickFiles),
			SCAN => Queued::Session(SessionRequest::Scan),
			CHECK => Queued::Session(SessionRequest::Check),
			ADD_FOLDER => Queued::Session(SessionRequest::AddFolder),
			_ => return,
		};
		self.queued.push(queued);
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
	Files,
	Deleted,
	Device,
}

/// What a session asks of its tab.
enum SessionAction {
	Close,
	Reopen(DetectOptions),
}

const OPEN_IN_PACKAGE: &str = "fatx.open-in-package";
const OPEN_IN_EXECUTABLE: &str = "fatx.open-in-executable";

/// Items the explorer adds to a file's context menu. Packages carry no extension on a drive, so
/// any extensionless file large enough for a package header is offered to the Package tool.
const EXPLORER_MENU: &[ExplorerMenuItem] = &[
	ExplorerMenuItem { id: OPEN_IN_PACKAGE, icon: icons::PACKAGE, label: "Open in Package", applies: may_be_package },
	ExplorerMenuItem {
		id: OPEN_IN_EXECUTABLE,
		icon: icons::GEAR,
		label: "Open in Executable",
		applies: may_be_executable,
	},
];

/// The size of the smallest package header.
const PACKAGE_HEADER_SIZE: u64 = 0x971A;

fn may_be_package(entry: &ExplorerEntry) -> bool {
	!entry.is_dir && !entry.name.contains('.') && entry.size.is_some_and(|size| size >= PACKAGE_HEADER_SIZE)
}

fn may_be_executable(entry: &ExplorerEntry) -> bool {
	!entry.is_dir && entry.name.rsplit_once('.').is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("xex"))
}

/// An open device.
struct Session {
	/// Tells the widgets of this session from those of other tabs.
	id: u64,
	origin: Origin,
	disk: Shared,
	info: DeviceInfo,
	view: View,
	partition: Option<usize>,
	browser: Option<Browser>,
	scan: Option<ScanView>,
	operation: TaskSlot<Outcome>,
	operation_title: String,
	loads: Vec<Load>,
	picks: Vec<Pick>,
	saving: TaskSlot<io::Result<SaveOutcome>>,
	confirm_delete: Option<Vec<String>>,
	/// Write to a volume despite failed integrity checks.
	force: bool,
	/// Changes made from other tools through files opened from this tab.
	changes: Arc<AtomicU64>,
	seen_changes: u64,
	refreshing: TaskSlot<DeviceInfo>,
}

/// The file listing of one partition.
struct Browser {
	partition: usize,
	explorer: Explorer,
	cache: DirCache,
	records: HashMap<String, EntryRecord>,
	/// Folders asked for before the listing holding them arrived.
	deferred: Vec<String>,
}

impl Browser {
	fn new(session: u64, partition: usize) -> Self {
		Self {
			partition,
			explorer: Explorer::new(("fatx explorer", session, partition)),
			cache: DirCache::new(),
			records: HashMap::new(),
			deferred: Vec::new(),
		}
	}

	/// Forgets every listing after a change; the explorer asks for the folders it shows again.
	fn reset_listings(&mut self, removed: &[String]) {
		self.records.retain(|path, _| {
			!removed
				.iter()
				.any(|gone| path == gone || path.strip_prefix(gone.as_str()).is_some_and(|rest| rest.starts_with('/')))
		});
		self.cache.clear();
		self.deferred.clear();
	}

	fn items(&self, paths: &[String]) -> Vec<(String, EntryRecord)> {
		paths.iter().filter_map(|path| self.records.get(path).map(|record| (path.clone(), record.clone()))).collect()
	}

	/// The folder new files go in: the selected folder, the folder of the selected file, or
	/// the root.
	fn target_directory(&self) -> String {
		match self.explorer.selection().as_slice() {
			[path] => match self.records.get(path) {
				Some(record) if record.is_directory() => path.clone(),
				_ => parent_of(path).to_owned(),
			},
			_ => String::new(),
		}
	}
}

struct ScanView {
	report: ScanReport,
	selected: HashSet<usize>,
	read_in_use: bool,
}

struct Load {
	partition: usize,
	directory: String,
	task: Task<Result<Listed, String>>,
}

enum Pick {
	Files { partition: usize, directory: String, task: Task<Vec<FileHandle>> },
	Folder { partition: usize, directory: String, task: Task<io::Result<Option<FolderHandle>>> },
}

/// The result of a background operation.
enum Outcome {
	Extracted { name: String, result: Result<Vec<OutputFile>, String> },
	Edited { info: DeviceInfo, result: Result<Edited, String> },
	Opened { path: String, partition: usize, record: EntryRecord, result: Result<bool, String> },
	Checked { info: DeviceInfo, partition: usize, result: Result<(), String> },
	Scanned { info: DeviceInfo, result: Result<ScanReport, String> },
	Recovered { name: String, result: Result<Vec<OutputFile>, String> },
}

impl Session {
	fn new(origin: Origin, disk: Disk) -> Self {
		static NEXT_ID: AtomicU64 = AtomicU64::new(0);

		let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
		let info = disk.info().clone();
		let partition = default_partition(&info);
		Self {
			id,
			origin,
			disk: Arc::new(Mutex::new(disk)),
			view: if partition.is_some() { View::Files } else { View::Device },
			browser: partition.map(|partition| Browser::new(id, partition)),
			partition,
			info,
			scan: None,
			operation: TaskSlot::new(),
			operation_title: String::new(),
			loads: Vec::new(),
			picks: Vec::new(),
			saving: TaskSlot::new(),
			confirm_delete: None,
			force: false,
			changes: Arc::new(AtomicU64::new(0)),
			seen_changes: 0,
			refreshing: TaskSlot::new(),
		}
	}

	fn partition_name(&self, partition: usize) -> String {
		self.info.partitions.get(partition).map_or_else(String::new, |partition| partition.name.clone())
	}

	fn writable(&self) -> bool {
		self.info.read_only.is_none()
	}

	fn select_partition(&mut self, partition: usize) {
		self.partition = Some(partition);
		if self.browser.as_ref().is_none_or(|browser| browser.partition != partition) {
			self.browser = Some(Browser::new(self.id, partition));
		}
		self.force = false;
	}

	/// Starts an operation, one at a time.
	fn start<F, M>(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>, title: String, make: M)
	where
		F: Future<Output = Outcome> + MaybeSend + 'static,
		M: FnOnce(Shared, Progress) -> F,
	{
		if self.operation.is_running() {
			cx.notify.warning(format!("Wait for {} to finish", self.operation_title));
			return;
		}

		let disk = Arc::clone(&self.disk);
		self.operation.set(Task::spawn_with_progress(ctx, Progress::new(), move |progress| make(disk, progress)));
		self.operation_title = title;
	}

	fn handle(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>, request: SessionRequest) {
		match request {
			SessionRequest::Extract => {
				let Some(browser) = &self.browser else {
					cx.notify.warning("Select a partition to extract from");
					return;
				};
				let selection = browser.explorer.selection();
				self.extract(ctx, cx, selection);
			}
			SessionRequest::PickFiles => {
				let Some(browser) = &self.browser else {
					cx.notify.warning("Select a partition to add files to");
					return;
				};
				let directory = browser.target_directory();
				self.pick_files(ctx, cx, directory);
			}
			SessionRequest::Scan => {
				let Some(partition) = self.partition else {
					cx.notify.warning("Select a partition to scan");
					return;
				};
				self.view = View::Deleted;
				self.scan(ctx, cx, partition);
			}
			SessionRequest::Check => {
				let Some(partition) = self.browser.as_ref().map(|browser| browser.partition) else {
					cx.notify.warning("Select a partition to check");
					return;
				};
				self.check(ctx, cx, partition);
			}
			SessionRequest::AddFolder => {
				let Some(browser) = &self.browser else {
					cx.notify.warning("Select a partition to add a folder to");
					return;
				};
				if let Some(reason) = self.info.read_only {
					cx.notify.error(format!("Cannot add files: {reason}"));
					return;
				}
				self.picks.push(Pick::Folder {
					partition: browser.partition,
					directory: browser.target_directory(),
					task: crate::io::pick_folder(ctx, crate::io::FolderAccess::Read),
				});
			}
			SessionRequest::Recover => self.recover(ctx, cx),
			SessionRequest::Edit { partition, edit } => self.edit(ctx, cx, partition, edit),
		}
	}

	/// Takes files and folders dropped on a folder of the listing.
	fn take_drop(&mut self, dropped: Vec<Dropped>, pointer: Option<egui::Pos2>) -> (Vec<SessionRequest>, Vec<Dropped>) {
		let target = match (&self.browser, self.view) {
			(Some(browser), View::Files) => {
				browser.explorer.drop_target(&browser.cache, pointer).map(|directory| (browser.partition, directory))
			}
			_ => None,
		};
		let Some((partition, directory)) = target else {
			return (Vec::new(), dropped);
		};
		// A read-only source takes no files; they open in their own tools instead.
		if self.info.read_only.is_some() {
			return (Vec::new(), dropped);
		}

		let mut files = Vec::new();
		let mut folders = Vec::new();
		for item in dropped {
			match item {
				Dropped::File { file, .. } => files.push(file),
				Dropped::Folder(folder) => folders.push(folder),
			}
		}

		let mut requests = Vec::new();
		if !files.is_empty() {
			requests
				.push(SessionRequest::Edit { partition, edit: Edit::AddFiles { directory: directory.clone(), files } });
		}
		if !folders.is_empty() {
			requests.push(SessionRequest::Edit { partition, edit: Edit::AddFolders { directory, folders } });
		}

		(requests, Vec::new())
	}

	fn edit(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>, partition: usize, edit: Edit) {
		if let Some(reason) = self.info.read_only {
			cx.notify.error(format!("Cannot change {}: {reason}", self.info.name));
			return;
		}

		let title = match &edit {
			Edit::CreateDirectory { path } => format!("Creating {path}"),
			Edit::Rename { from, .. } => format!("Renaming {from}"),
			Edit::Delete { .. } => "Deleting".to_owned(),
			Edit::WriteFile { path, .. } => format!("Writing {path}"),
			Edit::AddFiles { .. } | Edit::AddFolders { .. } => "Adding files".to_owned(),
		};
		let force = self.force;
		self.start(ctx, cx, title, move |disk, progress| async move {
			let mut disk = disk.lock().await;
			let result = disk.edit(partition, edit, force, &progress).await.map_err(|error| describe_error(&error));
			Outcome::Edited { info: disk.info().clone(), result }
		});
	}

	fn extract(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>, paths: Vec<String>) {
		let Some(browser) = &self.browser else {
			return;
		};
		let partition = browser.partition;
		let items = if paths.is_empty() {
			match browser.cache.get("") {
				Some(DirState::Ready(entries)) => {
					browser.items(&entries.iter().map(|entry| entry.path.clone()).collect::<Vec<_>>())
				}
				_ => Vec::new(),
			}
		} else {
			browser.items(&paths)
		};
		if items.is_empty() {
			cx.notify.info("Nothing to extract");
			return;
		}

		let name = match items.as_slice() {
			[(_, record)] => record.name().to_owned(),
			_ => self.partition_name(partition),
		};
		self.start(ctx, cx, format!("Extracting {name}"), move |disk, progress| async move {
			let disk = disk.lock().await;
			let result = disk.collect(partition, &items, &progress).await.map_err(|error| describe_error(&error));
			Outcome::Extracted { name, result }
		});
	}

	fn open_entry(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>, path: String) {
		let Some(browser) = &self.browser else {
			return;
		};
		let Some(record) = browser.records.get(&path).cloned() else {
			return;
		};
		let partition = browser.partition;
		let name = record.name().to_owned();
		self.start(ctx, cx, format!("Opening {name}"), move |disk, _| async move {
			let disk = disk.lock().await;
			let result = disk.is_openable(partition, &record).await.map_err(|error| describe_error(&error));
			Outcome::Opened { path, partition, record, result }
		});
	}

	/// Opens the file at `path` in `tool`, linked so that saving it there writes it back.
	fn open_path_in(&self, cx: &mut ToolContext<'_>, path: String, tool: ToolKind) {
		let Some(browser) = &self.browser else {
			return;
		};
		let Some(record) = browser.records.get(&path).cloned() else {
			return;
		};
		self.open_linked(cx, path, browser.partition, record, Some(tool));
	}

	/// Opens a file of the volume in `tool`, or in the tool that handles it; saving it there writes
	/// it back.
	fn open_linked(
		&self,
		cx: &mut ToolContext<'_>,
		path: String,
		partition: usize,
		record: EntryRecord,
		tool: Option<ToolKind>,
	) {
		let file = VolumeFile::new(
			Arc::downgrade(&self.disk),
			Arc::clone(&self.changes),
			self.info.name.clone(),
			(partition, self.partition_name(partition)),
			path,
			record,
			self.writable(),
		);
		let handle = FileHandle::Linked(LinkedFile::new(Arc::new(file)));
		match tool {
			Some(tool) => cx.open_file_in(tool, handle),
			None => cx.open_file(handle),
		}
	}

	fn pick_files(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>, directory: String) {
		let Some(partition) = self.browser.as_ref().map(|browser| browser.partition) else {
			return;
		};
		if let Some(reason) = self.info.read_only {
			cx.notify.error(format!("Cannot add files: {reason}"));
			return;
		}

		self.picks.push(Pick::Files { partition, directory, task: crate::io::pick_files(ctx, &[]) });
	}

	fn check(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>, partition: usize) {
		let name = self.partition_name(partition);
		self.start(ctx, cx, format!("Checking {name}"), move |disk, progress| async move {
			let mut disk = disk.lock().await;
			let result = disk.check(partition, &progress).await.map(|_| ()).map_err(|error| describe_error(&error));
			Outcome::Checked { info: disk.info().clone(), partition, result }
		});
	}

	fn scan(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>, partition: usize) {
		let name = self.partition_name(partition);
		self.start(ctx, cx, format!("Scanning {name}"), move |disk, progress| async move {
			let mut disk = disk.lock().await;
			let result = disk.scan(partition, &progress).await.map_err(|error| describe_error(&error));
			Outcome::Scanned { info: disk.info().clone(), result }
		});
	}

	fn recover(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let Some(scan) = &self.scan else {
			return;
		};
		let partition = scan.report.partition;
		let mut indices: Vec<usize> = scan.selected.iter().copied().collect();
		indices.sort_unstable();
		let items: Vec<(String, EntryRecord)> = indices
			.iter()
			.map(|index| &scan.report.found[*index])
			.map(|found| (found.path.clone(), found.record.clone()))
			.collect();
		let strategy = if scan.read_in_use { RecoveryStrategy::Contiguous } else { RecoveryStrategy::ContiguousFree };
		let name = format!("{} recovered", self.partition_name(partition));
		self.start(ctx, cx, format!("Recovering {} files", items.len()), move |disk, progress| async move {
			let disk = disk.lock().await;
			let result =
				disk.recover(partition, &items, strategy, &progress).await.map_err(|error| describe_error(&error));
			Outcome::Recovered { name, result }
		});
	}

	fn load(&mut self, ctx: &egui::Context, directory: String) {
		let Some(browser) = &mut self.browser else {
			return;
		};

		let cluster = if directory.is_empty() {
			None
		} else {
			let Some(record) = browser.records.get(&directory) else {
				browser.deferred.push(directory);
				return;
			};
			let Some(cluster) = record.first_cluster() else {
				browser.cache.set(directory, DirState::Failed("the folder has no first cluster".to_owned()));
				return;
			};
			Some(cluster)
		};

		browser.cache.set(directory.clone(), DirState::Loading);
		let partition = browser.partition;
		let disk = Arc::clone(&self.disk);
		let task = Task::spawn(ctx, async move {
			let disk = disk.lock().await;
			disk.list(partition, cluster).await.map_err(|error| describe_error(&error))
		});
		self.loads.push(Load { partition, directory, task });
	}

	fn poll(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let mut finished = Vec::new();
		self.loads.retain_mut(|load| match load.task.take() {
			Some(result) => {
				finished.push((load.partition, std::mem::take(&mut load.directory), result));
				false
			}
			None => true,
		});
		for (partition, directory, result) in finished {
			self.listed(ctx, cx, partition, directory, result);
		}

		let mut picked = Vec::new();
		self.picks.retain_mut(|pick| match pick {
			Pick::Files { partition, directory, task } => match task.take() {
				Some(files) => {
					if !files.is_empty() {
						picked.push((*partition, Edit::AddFiles { directory: std::mem::take(directory), files }));
					}
					false
				}
				None => true,
			},
			Pick::Folder { partition, directory, task } => match task.take() {
				Some(Ok(Some(folder))) => {
					picked.push((
						*partition,
						Edit::AddFolders { directory: std::mem::take(directory), folders: vec![folder] },
					));
					false
				}
				Some(Ok(None)) => false,
				Some(Err(error)) => {
					cx.notify.error(error);
					false
				}
				None => true,
			},
		});
		for (partition, edit) in picked {
			self.edit(ctx, cx, partition, edit);
		}

		match self.saving.poll() {
			Some(Ok(SaveOutcome::Saved(place))) => cx.notify.success(format!("Saved to {place}")),
			Some(Err(error)) => cx.notify.error(error),
			Some(Ok(SaveOutcome::Cancelled)) | None => {}
		}

		if let Some(outcome) = self.operation.poll() {
			self.finished(ctx, cx, outcome);
		}

		// A file opened from this tab was saved from another tool.
		let changes = self.changes.load(Ordering::Acquire);
		if changes != self.seen_changes && !self.refreshing.is_running() {
			self.seen_changes = changes;
			if let Some(browser) = &mut self.browser {
				browser.reset_listings(&[]);
			}
			let disk = Arc::clone(&self.disk);
			self.refreshing.set(Task::spawn(ctx, async move { disk.lock().await.info().clone() }));
		}
		if let Some(info) = self.refreshing.poll() {
			self.info = info;
		}
	}

	fn listed(
		&mut self,
		ctx: &egui::Context,
		cx: &mut ToolContext<'_>,
		partition: usize,
		directory: String,
		result: Result<Listed, String>,
	) {
		let Some(browser) = self.browser.as_mut().filter(|browser| browser.partition == partition) else {
			return;
		};

		let listed = match result {
			Ok(listed) => listed,
			Err(message) => {
				browser.cache.set(directory, DirState::Failed(message));
				return;
			}
		};
		if listed.skipped > 0 {
			cx.notify.warning(format!("/{directory}: {} records skipped as the console skips them", listed.skipped));
		}

		browser.records.retain(|path, _| parent_of(path) != directory);
		let mut entries = Vec::with_capacity(listed.entries.len());
		for record in listed.entries {
			let entry = explorer_entry(&directory, &record);
			browser.records.insert(entry.path.clone(), record);
			entries.push(entry);
		}
		browser.cache.set(directory, DirState::Ready(entries));

		let mut retry = Vec::new();
		for deferred in std::mem::take(&mut browser.deferred) {
			if browser.records.contains_key(&deferred) {
				retry.push(deferred);
			} else if !matches!(browser.cache.get(parent_of(&deferred)), Some(DirState::Ready(_))) {
				browser.deferred.push(deferred);
			}
		}
		for directory in retry {
			self.load(ctx, directory);
		}
	}

	fn finished(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>, outcome: Outcome) {
		match outcome {
			Outcome::Extracted { name, result } | Outcome::Recovered { name, result } => match result {
				Ok(files) if files.is_empty() => cx.notify.info("No files to save"),
				Ok(files) => self.saving.set(crate::io::save_files(ctx, name, files)),
				Err(message) => cx.notify.error(message),
			},
			Outcome::Edited { info, result } => {
				self.info = info;
				let removed = match result {
					Ok(edited) => {
						cx.notify.success(edited.message);
						edited.removed
					}
					Err(message) => {
						cx.notify.error(message);
						Vec::new()
					}
				};
				if let Some(browser) = &mut self.browser {
					browser.reset_listings(&removed);
				}
			}
			Outcome::Opened { path, partition, record, result } => match result {
				Ok(true) => self.open_linked(cx, path, partition, record, None),
				Ok(false) => cx.notify.info(format!("No tool opens {}", record.name())),
				Err(message) => cx.notify.error(message),
			},
			Outcome::Checked { info, partition, result } => {
				self.info = info;
				let name = self.partition_name(partition);
				match (
					result,
					self.info
						.partitions
						.get(partition)
						.and_then(|partition| partition.summary())
						.map(|summary| &summary.check),
				) {
					(Err(message), _) => cx.notify.error(message),
					(Ok(()), Some(Check::Warnings(warnings))) => {
						cx.notify.warning(format!("{name}: {} failed integrity checks", warnings.len()))
					}
					(Ok(()), _) => cx.notify.success(format!("{name}: no failed integrity checks")),
				}
			}
			Outcome::Scanned { info, result } => {
				self.info = info;
				match result {
					Ok(report) => {
						let selected = report
							.found
							.iter()
							.enumerate()
							.filter(|(_, found)| found.confidence == Confidence::High)
							.map(|(index, _)| index)
							.collect();
						self.scan = Some(ScanView { report, selected, read_in_use: false });
					}
					Err(message) => cx.notify.error(message),
				}
			}
		}
	}

	fn ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) -> Option<SessionAction> {
		let ctx = ui.ctx().clone();
		let colors = theme::colors(ui);
		let mut action = None;

		let mut view = self.view;
		let request = view_bar(
			ui,
			&mut view,
			&[(View::Files, "Files"), (View::Deleted, "Deleted files"), (View::Device, "Device")],
			|ui| ui.with_layout(Layout::right_to_left(Align::Center), |ui| self.bar_ui(ui, &mut action)).inner,
		);
		self.view = view;
		if let Some(request) = request {
			self.handle(&ctx, cx, request);
		}

		if self.operation.is_running() {
			egui::Panel::bottom("fatx operation").show(ui, |ui| {
				ui.horizontal(|ui| {
					ui.spinner();
					ui.label(RichText::new(&self.operation_title).color(colors.strong));
					if let Some(progress) = self.operation.progress() {
						let status = progress.status();
						if !status.is_empty() {
							ui.add(egui::Label::new(RichText::new(status).color(colors.dim)).truncate());
						}
						if let Some(fraction) = progress.fraction() {
							ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
								ui.add(egui::ProgressBar::new(fraction).desired_width(220.0).show_percentage());
							});
						}
					}
				});
			});
		}

		if self.view != View::Device {
			let mut chosen = None;
			egui::Panel::left("fatx partitions").resizable(true).default_size(210.0).show(ui, |ui| {
				ui.add_space(6.0);
				chosen = view::partition_list(ui, &self.info.partitions, self.partition);
			});
			if let Some(partition) = chosen {
				self.select_partition(partition);
			}
		}

		egui::CentralPanel::default().show(ui, |ui| match self.view {
			View::Files => self.files_ui(ui, &ctx, cx),
			View::Deleted => self.deleted_ui(ui, &ctx, cx),
			View::Device => {
				if let Some(device_action) = view::device_page(ui, &self.info) {
					match device_action {
						DeviceAction::Browse(partition) => {
							self.select_partition(partition);
							self.view = View::Files;
						}
						DeviceAction::Check(partition) => self.check(&ctx, cx, partition),
						DeviceAction::MemoryDump(memory_dump) => {
							action = Some(SessionAction::Reopen(DetectOptions { memory_dump }))
						}
					}
				}
			}
		});

		self.confirm_delete_ui(&ctx, cx);

		action
	}

	/// The right side of the view bar, laid out right to left: the view's primary action, the
	/// overflow menu and the view's status.
	fn bar_ui(&mut self, ui: &mut Ui, action: &mut Option<SessionAction>) -> Option<SessionRequest> {
		let colors = theme::colors(ui);
		let busy = self.operation.is_running();
		let writable = self.writable();
		let browsed = self.browser.as_ref().map(|browser| browser.partition);
		let check = browsed
			.and_then(|partition| self.info.partitions.get(partition))
			.and_then(|partition| partition.summary())
			.map(|summary| summary.check.clone());
		let scanned = self
			.partition
			.is_some_and(|partition| self.scan.as_ref().is_some_and(|scan| scan.report.partition == partition));
		let mut request = None;

		if self.view == View::Deleted
			&& let Some(scan) = self.scan.as_ref().filter(|_| scanned)
		{
			let recover = ui.add_enabled(
				!busy && !scan.selected.is_empty(),
				egui::Button::new(format!("{}  Recover {}", icons::DOWNLOAD_SIMPLE, scan.selected.len())),
			);
			if recover.clicked() {
				request = Some(SessionRequest::Recover);
			}
		}

		overflow_menu(ui, |ui| {
			match self.view {
				View::Files if browsed.is_some() => {
					let check_volume = egui::Button::new(format!("{}  Check volume", icons::SHIELD_CHECK));
					if ui.add_enabled(!busy, check_volume).clicked() {
						request = Some(SessionRequest::Check);
					}
					if writable {
						let add = egui::Button::new(format!("{}  Add folder", icons::FOLDER_PLUS));
						if ui.add_enabled(!busy, add).clicked() {
							request = Some(SessionRequest::AddFolder);
						}
						if matches!(check, Some(Check::Warnings(_))) {
							ui.checkbox(&mut self.force, "Write despite warnings");
						}
					}
					ui.separator();
				}
				View::Deleted if scanned => {
					let rescan = egui::Button::new(format!("{}  Scan again", icons::ARROW_CLOCKWISE));
					if ui.add_enabled(!busy, rescan).clicked() {
						request = Some(SessionRequest::Scan);
					}
					if let Some(scan) = &mut self.scan {
						ui.checkbox(&mut scan.read_in_use, "Read clusters in use").on_hover_text(
							"Also read the clusters the FAT has given to other files since the deletion",
						);
					}
					ui.separator();
				}
				_ => {}
			}
			if menu_item(ui, icons::X, "Close") {
				*action = Some(SessionAction::Close);
			}
		});

		if let Some(reason) = self.info.read_only {
			ui.label(RichText::new(icons::LOCK_SIMPLE).color(colors.dim)).on_hover_text(format!("Read-only: {reason}"));
		}

		match self.view {
			View::Files => {
				// An unchecked volume is the usual state; the bar shows only a result.
				if let Some(check) = check.as_ref().filter(|check| !matches!(check, Check::Unchecked)) {
					view::check_label(ui, check);
				}
			}
			View::Deleted => {
				if let Some(scan) = self.scan.as_ref().filter(|_| scanned) {
					let report = &scan.report;
					let files = if report.found.len() == 1 {
						"1 file".to_owned()
					} else {
						format!("{} files", report.found.len())
					};
					let summary = format!(
						"{files}, {} free clusters scanned, {} signatures carved",
						report.scanned_clusters, report.carved
					);
					ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
						ui.add(egui::Label::new(RichText::new(&summary).color(colors.dim)).truncate())
							.on_hover_text(&summary);
					});
				}
			}
			View::Device => {}
		}

		request
	}

	fn files_ui(&mut self, ui: &mut Ui, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let writable = self.writable();
		let Some(partition) = self.browser.as_ref().map(|browser| browser.partition) else {
			empty_state(ui, icons::HARD_DRIVES, "No volume", "No partition of the device holds a FATX volume", |_| {});
			return;
		};

		let config = ExplorerConfig {
			can_import: writable,
			can_delete: writable,
			can_rename: writable,
			can_create_dir: writable,
			can_extract: true,
			show_modified: true,
			detail_column: Some("Attributes"),
			menu: EXPLORER_MENU,
		};
		let Some(browser) = &mut self.browser else {
			return;
		};
		let actions = browser.explorer.show(ui, &browser.cache, &config);

		for action in actions {
			match action {
				ExplorerAction::Load(directory) => self.load(ctx, directory),
				ExplorerAction::Open(path) => self.open_entry(ctx, cx, path),
				ExplorerAction::Custom { id: OPEN_IN_PACKAGE, path } => self.open_path_in(cx, path, ToolKind::XContent),
				ExplorerAction::Custom { id: OPEN_IN_EXECUTABLE, path } => self.open_path_in(cx, path, ToolKind::Xex),
				ExplorerAction::Extract(paths) => self.extract(ctx, cx, paths),
				ExplorerAction::Delete(paths) => self.confirm_delete = Some(paths),
				ExplorerAction::Rename { path, name } => {
					let to = join_path(parent_of(&path), &name);
					self.edit(ctx, cx, partition, Edit::Rename { from: path, to });
				}
				ExplorerAction::CreateDir { parent, name } => {
					self.edit(ctx, cx, partition, Edit::CreateDirectory { path: join_path(&parent, &name) })
				}
				ExplorerAction::Import { dir } => self.pick_files(ctx, cx, dir),
				ExplorerAction::Selected(_) | ExplorerAction::Custom { .. } => {}
			}
		}
	}

	fn deleted_ui(&mut self, ui: &mut Ui, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let busy = self.operation.is_running();
		let Some(partition) = self.partition else {
			empty_state(ui, icons::DETECTIVE, "No volume", "No partition of the device holds a FATX volume", |_| {});
			return;
		};
		let name = self.partition_name(partition);

		let Some(scan) = self.scan.as_mut().filter(|scan| scan.report.partition == partition) else {
			let mut start = false;
			empty_state(
				ui,
				icons::DETECTIVE,
				&format!("Deleted files on {name}"),
				"Deleted records, orphaned records and free cluster contents",
				|ui| {
					start = ui
						.add_enabled(!busy, egui::Button::new(format!("{}  Scan", icons::MAGNIFYING_GLASS)))
						.clicked();
				},
			);
			if start {
				self.scan(ctx, cx, partition);
			}
			return;
		};

		if let Some(index) = view::found_table(ui, &scan.report, &mut scan.selected)
			&& !busy
		{
			scan.selected = std::iter::once(index).collect();
			self.recover(ctx, cx);
		}
	}

	fn confirm_delete_ui(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let Some(paths) = &self.confirm_delete else {
			return;
		};
		let Some(partition) = self.browser.as_ref().map(|browser| browser.partition) else {
			self.confirm_delete = None;
			return;
		};

		let mut decision = None;
		let has_folder = self.browser.as_ref().is_some_and(|browser| {
			paths.iter().any(|path| browser.records.get(path).is_some_and(EntryRecord::is_directory))
		});
		let title = match (paths.as_slice(), has_folder) {
			([path], false) => format!("Delete {path}?"),
			([path], true) => format!("Delete {path} and everything in it?"),
			(_, false) => format!("Delete {} items?", paths.len()),
			(_, true) => format!("Delete {} items and everything in their folders?", paths.len()),
		};
		egui::Modal::new(egui::Id::unique(("fatx delete", self.id))).show(ctx, |ui| {
			let colors = theme::colors(ui);
			ui.label(RichText::new(title).strong().color(colors.strong));
			ui.add_space(8.0);
			ui.horizontal(|ui| {
				if ui.button(RichText::new(format!("{}  Delete", icons::TRASH)).color(colors.error)).clicked() {
					decision = Some(true);
				}
				if ui.button("Cancel").clicked() || ui.input(|input| input.key_pressed(egui::Key::Escape)) {
					decision = Some(false);
				}
			});
		});

		let Some(delete) = decision else {
			return;
		};
		let Some(paths) = self.confirm_delete.take() else {
			return;
		};
		if delete {
			let items = self.browser.as_ref().map(|browser| browser.items(&paths)).unwrap_or_default();
			self.edit(ctx, cx, partition, Edit::Delete { items });
		}
	}
}

/// `text` with its first letter in upper case, for library descriptions shown as values.
fn capitalized(text: &str) -> String {
	let mut chars = text.chars();
	match chars.next() {
		Some(first) => first.to_uppercase().chain(chars).collect(),
		None => String::new(),
	}
}

fn default_options() -> DetectOptions {
	DetectOptions { memory_dump: MemoryDumpSize::Standard }
}

/// The partition shown first: the largest volume, such as Partition1 of a hard disk.
fn default_partition(info: &DeviceInfo) -> Option<usize> {
	info.partitions
		.iter()
		.enumerate()
		.filter_map(|(index, partition)| partition.summary().map(|summary| (index, summary.held_bytes())))
		.max_by_key(|(_, held)| *held)
		.map(|(index, _)| index)
}

/// `Data0000`, `Data0001`, ... of a USB storage folder.
fn is_data_file(name: &str) -> bool {
	(0..MAXIMUM_FILE_COUNT).any(|index| UsbStorageLayout::file_name(index).eq_ignore_ascii_case(name))
}

fn explorer_entry(directory: &str, record: &EntryRecord) -> ExplorerEntry {
	ExplorerEntry {
		path: join_path(directory, record.name()),
		name: record.name().to_owned(),
		is_dir: record.is_directory(),
		size: (!record.is_directory()).then_some(u64::from(record.size())),
		modified: timestamp(record.modified()),
		detail: Some(attributes(record.attributes())),
	}
}

/// A FATX timestamp as an instant, reading the console's local time as UTC so that it shows
/// as stored.
fn timestamp(timestamp: fatx::Timestamp) -> Option<jiff::Timestamp> {
	jiff::Timestamp::from_second(timestamp.unix_seconds()?).ok()
}

fn format_timestamp(value: fatx::Timestamp) -> Option<String> {
	timestamp(value).map(|instant| instant.strftime("%Y-%m-%d %H:%M").to_string())
}

/// Attribute flags in a fixed order: read-only, hidden, system, directory, archive.
fn attributes(attributes: FileAttributes) -> String {
	[
		(FileAttributes::READ_ONLY, 'R'),
		(FileAttributes::HIDDEN, 'H'),
		(FileAttributes::SYSTEM, 'S'),
		(FileAttributes::DIRECTORY, 'D'),
		(FileAttributes::ARCHIVE, 'A'),
	]
	.iter()
	.map(|(flag, letter)| if attributes.contains(*flag) { *letter } else { '-' })
	.collect()
}
