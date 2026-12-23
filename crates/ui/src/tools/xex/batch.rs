//! Many executables at once: picked, dropped, or found under a folder. The list shows each one's
//! headline fields, a row opens in the detail pane, and one patch applies to the selected or all
//! listed executables with a result per file.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io;

use egui::Align;
use egui::Layout;
use egui::RichText;
use egui::Ui;
use egui_extras::Column;
use egui_extras::TableBuilder;
use egui_phosphor::regular as icons;
use xex2::Xex2;
use xex2::opt::ModuleFlags;

use super::Document;
use super::Loaded;
use super::View;
use super::XexSettings;
use super::patch;
use super::update;
use super::update::UpdateError;
use super::work;
use super::worker_failed;
use crate::io::FileHandle;
use crate::io::FolderHandle;
use crate::io::OutputFile;
use crate::io::SaveOutcome;
use crate::notify::Notifier;
use crate::tasks::Progress;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::tasks::offloaded;
use crate::theme;
use crate::tools::Command;
use crate::widgets::common::empty_state;
use crate::widgets::common::overflow_menu;
use crate::widgets::common::page;
use crate::widgets::common::quiet_button;
use crate::widgets::common::tool_button;
use crate::widgets::common::view_bar;
use crate::widgets::copy::menu_item;
use crate::widgets::filter::FilterQuery;
use crate::widgets::filter::marked;

const PATCH: Command = Command { id: "xex.batch.patch", title: "Patch the selected or listed executables" };
const ADD_FILES: Command = Command { id: "xex.batch.add-files", title: "Add executables" };
const ADD_FOLDER: Command = Command { id: "xex.batch.add-folder", title: "Add folder of executables" };
const CLEAR: Command = Command { id: "xex.batch.clear", title: "Clear the executable list" };

/// The most header bytes read for a list row; real headers are a few KiB.
const MAX_HEADER: u64 = 1 << 20;

/// Summaries read per task, so rows fill in while a large folder is read.
const SUMMARY_CHUNK: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Status {
	Pending,
	/// Patched and written over the file.
	Written,
	/// Patched, held until the user saves it.
	Held,
	Saved,
	Skipped(String),
	Failed(String),
}

/// What the list shows of an executable, read from its headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
	pub load_address: u32,
	pub flags: String,
	pub title_id: Option<String>,
	pub version: Option<String>,
}

struct Item {
	id: u64,
	file: FileHandle,
	/// The path under the folder it was found in, or the file name.
	path: String,
	/// The name of the folder it was found under, unique among the list's folders; `None` for a
	/// file added on its own.
	root: Option<String>,
	summary: Option<Result<Summary, String>>,
	status: Status,
}

impl Item {
	/// Where a copy of the patched file goes under an output folder: below its source folder, so
	/// files from different folders keep apart.
	fn output_path(&self) -> String {
		match &self.root {
			Some(root) => format!("{root}/{}", self.path),
			None => self.path.clone(),
		}
	}
}

/// What a run applies to each executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
	Options,
	TitleUpdate,
	ImagePatch,
}

impl Source {
	const ALL: [Self; 3] = [Self::Options, Self::TitleUpdate, Self::ImagePatch];

	fn label(self) -> &'static str {
		match self {
			Self::Options => "Patch options",
			Self::TitleUpdate => "Title update",
			Self::ImagePatch => "Image patch",
		}
	}
}

/// A run's patch, read once for every executable.
enum Prepared {
	Options(patch::PatchOptions),
	TitleUpdate(FileHandle),
	ImagePatch(Vec<u8>),
}

/// How patching one executable ended.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
	Changed(Vec<u8>),
	Skipped(String),
	Failed(String),
}

struct RunResult {
	statuses: Vec<(u64, Status)>,
	/// The patched files that wait to be saved, by item.
	held: Vec<(u64, OutputFile)>,
	/// The executables written in place, whose summaries are now stale.
	written: Vec<u64>,
}

/// A folder scan: the folder name and its files with their paths.
type FolderScan = (String, io::Result<Vec<(FileHandle, String)>>);

/// Picked or dropped inputs waiting for a frame that can start their tasks.
pub enum Input {
	Files(Vec<FileHandle>),
	Folder(FolderHandle),
	PickFiles,
	PickFolder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchView {
	Files,
	Patch,
}

enum Detail {
	Loading,
	Failed(String),
	Ready(Box<Document>),
}

pub struct Batch {
	uid: u64,
	next_item: u64,
	items: Vec<Item>,
	queued: Vec<Input>,
	view: BatchView,
	filter: String,
	selected: BTreeSet<u64>,
	/// The row a shift-click selects from.
	anchor: Option<u64>,
	/// The executable the detail pane shows.
	focus: Option<u64>,
	detail: Option<Detail>,
	loading_detail: TaskSlot<(u64, Result<Loaded, String>)>,
	source: Source,
	/// The title update or image patch the run applies.
	source_file: Option<FileHandle>,
	picking_source: TaskSlot<Option<FileHandle>>,
	/// Copies patched files under a chosen folder instead of writing them in place.
	to_folder: bool,
	picking_files: TaskSlot<Vec<FileHandle>>,
	picking_folder: TaskSlot<io::Result<Option<FolderHandle>>>,
	scanning: TaskSlot<FolderScan>,
	summarizing: TaskSlot<Vec<(u64, Result<Summary, String>)>>,
	running: TaskSlot<RunResult>,
	saving: TaskSlot<io::Result<SaveOutcome>>,
	/// Patched files waiting to be saved, by item; exactly the items whose status is held.
	held: BTreeMap<u64, OutputFile>,
	preset_naming: Option<String>,
	/// The folder the list came from, for the tab title.
	folder_name: Option<String>,
	/// Files the user asked to open in their own tab, taken by the tool after the frame.
	pub opened: Vec<FileHandle>,
}

impl Batch {
	pub fn new(uid: u64) -> Self {
		Self {
			uid,
			next_item: 0,
			items: Vec::new(),
			queued: Vec::new(),
			view: BatchView::Files,
			filter: String::new(),
			selected: BTreeSet::new(),
			anchor: None,
			focus: None,
			detail: None,
			loading_detail: TaskSlot::new(),
			source: Source::Options,
			source_file: None,
			picking_source: TaskSlot::new(),
			to_folder: false,
			picking_files: TaskSlot::new(),
			picking_folder: TaskSlot::new(),
			scanning: TaskSlot::new(),
			summarizing: TaskSlot::new(),
			running: TaskSlot::new(),
			saving: TaskSlot::new(),
			held: BTreeMap::new(),
			preset_naming: None,
			folder_name: None,
			opened: Vec::new(),
		}
	}

	pub fn title(&self) -> String {
		self.folder_name.clone().unwrap_or_else(|| "Executables".to_owned())
	}

	pub fn queue(&mut self, input: Input) {
		self.queued.push(input);
	}

	pub fn commands(&self) -> Vec<Command> {
		let mut commands = vec![ADD_FILES, ADD_FOLDER];
		if !self.items.is_empty() {
			commands.extend([PATCH, CLEAR]);
		}
		commands
	}

	pub fn run_command(&mut self, id: &str) {
		match id {
			id if id == ADD_FILES.id => self.queue(Input::PickFiles),
			id if id == ADD_FOLDER.id => self.queue(Input::PickFolder),
			id if id == CLEAR.id && !self.busy() => self.clear(),
			id if id == PATCH.id => self.view = BatchView::Patch,
			_ => {}
		}
	}

	fn add_files(&mut self, files: Vec<FileHandle>) {
		for file in files {
			let path = file.name();
			self.add(file, path, None);
		}
	}

	/// Adds the files a folder scan found under the folder `name`.
	fn add_scanned(&mut self, name: String, found: Vec<(FileHandle, String)>) {
		if self.items.is_empty() {
			self.folder_name = Some(name.clone());
		}
		let root = self.unique_root(&name);
		for (file, path) in found {
			self.add(file, path, Some(root.clone()));
		}
	}

	/// `name`, numbered when a folder of that name is already listed.
	fn unique_root(&self, name: &str) -> String {
		let taken = |candidate: &str| self.items.iter().any(|item| item.root.as_deref() == Some(candidate));
		let mut root = name.to_owned();
		let mut number = 2;
		while taken(&root) {
			root = format!("{name} ({number})");
			number += 1;
		}

		root
	}

	fn add(&mut self, file: FileHandle, path: String, root: Option<String>) {
		let location = file.location();
		if self.items.iter().any(|item| item.file.location() == location && item.path == path) {
			return;
		}
		let id = self.next_item;
		self.next_item += 1;
		self.items.push(Item { id, file, path, root, summary: None, status: Status::Pending });
	}

	fn clear(&mut self) {
		self.items.clear();
		self.held.clear();
		self.selected.clear();
		self.anchor = None;
		self.focus = None;
		self.detail = None;
		self.loading_detail = TaskSlot::new();
	}

	fn remove(&mut self, ids: &BTreeSet<u64>) {
		self.items.retain(|item| !ids.contains(&item.id));
		self.selected.retain(|id| !ids.contains(id));
		self.held.retain(|id, _| !ids.contains(id));
		if self.focus.is_some_and(|focus| ids.contains(&focus)) {
			self.focus = None;
			self.detail = None;
			self.loading_detail = TaskSlot::new();
		}
	}

	fn busy(&self) -> bool {
		self.running.is_running() || self.scanning.is_running() || self.saving.is_running()
	}

	fn item(&self, id: u64) -> Option<&Item> {
		self.items.iter().find(|item| item.id == id)
	}

	/// The rows the filter keeps, as indices into the items.
	fn visible(&self, query: &FilterQuery) -> Vec<usize> {
		self.items
			.iter()
			.enumerate()
			.filter(|(_, item)| {
				!query.is_active()
					|| query.keeps(&item.path)
					|| item_summary(item)
						.and_then(|summary| summary.title_id.as_deref())
						.is_some_and(|id| query.keeps(id))
			})
			.map(|(index, _)| index)
			.collect()
	}

	/// The executables a run patches: the selected rows the filter lists, else every listed row.
	/// The flag says whether they are a selection.
	fn targets(&self, visible: &[usize]) -> (Vec<u64>, bool) {
		let listed = visible.iter().map(|index| self.items[*index].id);
		let selected: Vec<u64> = listed.clone().filter(|id| self.selected.contains(id)).collect();
		if selected.is_empty() { (listed.collect(), false) } else { (selected, true) }
	}

	fn poll(&mut self, ctx: &egui::Context, notify: &mut Notifier) {
		for input in std::mem::take(&mut self.queued) {
			match input {
				Input::Files(files) => self.add_files(files),
				Input::Folder(folder) => self.scan(ctx, folder),
				Input::PickFiles => self.picking_files.set(crate::io::pick_files(ctx, XEX_FILTER)),
				Input::PickFolder => {
					self.picking_folder.set(crate::io::pick_folder(ctx, crate::io::FolderAccess::ReadWrite))
				}
			}
		}

		if let Some(files) = self.picking_files.poll() {
			self.add_files(files);
		}
		match self.picking_folder.poll() {
			Some(Ok(Some(folder))) => self.scan(ctx, folder),
			Some(Err(error)) => notify.error(format!("Cannot open the folder: {error}")),
			Some(Ok(None)) | None => {}
		}
		if let Some((name, result)) = self.scanning.poll() {
			match result {
				Ok(found) if found.is_empty() => notify.warning(format!("No .xex files under {name}")),
				Ok(found) => self.add_scanned(name, found),
				Err(error) => notify.error(format!("Cannot read {name}: {error}")),
			}
		}
		if let Some(Some(file)) = self.picking_source.poll() {
			self.source_file = Some(file);
		}

		if let Some(summaries) = self.summarizing.poll() {
			for (id, summary) in summaries {
				if let Some(item) = self.items.iter_mut().find(|item| item.id == id) {
					item.summary = Some(summary);
				}
			}
		}
		self.summarize_missing(ctx);

		if let Some((id, result)) = self.loading_detail.poll()
			&& self.focus == Some(id)
		{
			self.detail = Some(match result {
				Ok(loaded) => {
					let mut document = Document::new(loaded);
					document.view = View::Info;
					Detail::Ready(Box::new(document))
				}
				Err(message) => Detail::Failed(message),
			});
		}

		if let Some(result) = self.running.poll() {
			self.finish_run(ctx, result, notify);
		}

		match self.saving.poll() {
			Some(Ok(SaveOutcome::Saved(place))) => {
				self.mark_saved();
				notify.success(format!("Saved to {place}"));
			}
			Some(Ok(SaveOutcome::Cancelled)) | None => {}
			Some(Err(error)) => notify.error(format!("Cannot save the patched files: {error}")),
		}
	}

	fn scan(&mut self, ctx: &egui::Context, folder: FolderHandle) {
		self.scanning.set(Task::spawn(ctx, async move { (folder.name(), scan(folder).await) }));
	}

	/// Reads the headers of the next rows that have no summary yet.
	fn summarize_missing(&mut self, ctx: &egui::Context) {
		if self.summarizing.is_running() {
			return;
		}
		let jobs: Vec<(u64, FileHandle)> = self
			.items
			.iter()
			.filter(|item| item.summary.is_none())
			.take(SUMMARY_CHUNK)
			.map(|item| (item.id, item.file.clone()))
			.collect();
		if jobs.is_empty() {
			return;
		}

		self.summarizing.set(Task::spawn(ctx, async move {
			let mut summaries = Vec::with_capacity(jobs.len());
			for (id, file) in jobs {
				summaries.push((id, read_summary(&file).await));
			}
			summaries
		}));
	}

	fn focus_on(&mut self, ctx: &egui::Context, id: u64) {
		if self.focus == Some(id) {
			return;
		}
		let Some(item) = self.item(id) else {
			return;
		};

		let file = item.file.clone();
		self.focus = Some(id);
		self.detail = Some(Detail::Loading);
		self.loading_detail.set(Task::spawn(ctx, async move {
			let result = async {
				let bytes = file.read_all().await.map_err(|error| format!("Cannot read {}: {error}", file.name()))?;
				let analyzed = offloaded(bytes, work::analyze).await.map_err(worker_failed)?;
				Loaded::new(file, analyzed)
			}
			.await;
			(id, result)
		}));
	}

	/// Takes a run's statuses and held outputs, replacing the earlier held outputs of the items it
	/// ran on and keeping those of the others.
	fn apply_run(&mut self, statuses: Vec<(u64, Status)>, held: Vec<(u64, OutputFile)>, written: &[u64]) {
		for (id, status) in statuses {
			if let Some(item) = self.items.iter_mut().find(|item| item.id == id) {
				item.status = status;
				if written.contains(&id) {
					item.summary = None;
				}
			}
		}
		self.held.extend(held.into_iter().filter(|(id, _)| self.items.iter().any(|item| item.id == *id)));
	}

	/// Marks the held outputs saved once the save went through.
	fn mark_saved(&mut self) {
		for item in &mut self.items {
			if self.held.contains_key(&item.id) {
				item.status = Status::Saved;
			}
		}
		self.held.clear();
	}

	/// Resets the items a run patches and drops their earlier held outputs. Returns the jobs: each
	/// item, its file and the path its output is saved under.
	fn begin_run(&mut self, targets: &[u64]) -> Vec<(u64, FileHandle, String)> {
		let mut jobs = Vec::with_capacity(targets.len());
		for item in &mut self.items {
			if targets.contains(&item.id) {
				item.status = Status::Pending;
				self.held.remove(&item.id);
				jobs.push((item.id, item.file.clone(), item.output_path()));
			}
		}

		jobs
	}

	/// An output path two of `targets` would be saved under, when their outputs go to a folder:
	/// all with "Copy to a folder", else those that cannot be written in place.
	fn colliding_output(&self, targets: &[u64], to_folder: bool) -> Option<String> {
		let mut paths = BTreeSet::new();
		self.items
			.iter()
			.filter(|item| targets.contains(&item.id) && (to_folder || !item.file.is_writable()))
			.map(Item::output_path)
			.find(|path| !paths.insert(path.clone()))
	}

	fn finish_run(&mut self, ctx: &egui::Context, result: RunResult, notify: &mut Notifier) {
		let RunResult { statuses, held, written } = result;
		let count = statuses.len();
		let failed = statuses.iter().filter(|(_, status)| matches!(status, Status::Failed(_))).count();
		let skipped = statuses.iter().filter(|(_, status)| matches!(status, Status::Skipped(_))).count();
		self.apply_run(statuses, held, &written);
		if self.focus.is_some_and(|focus| written.contains(&focus))
			&& let Some(focus) = self.focus.take()
		{
			self.focus_on(ctx, focus);
		}

		if self.to_folder && !self.held.is_empty() {
			self.save_held(ctx);
		}

		let changed = count - failed - skipped;
		let mut summary = format!("Patched {changed} of {count}");
		if skipped > 0 {
			summary.push_str(&format!(", {skipped} skipped"));
		}
		if failed > 0 {
			summary.push_str(&format!(", {failed} failed"));
			notify.warning(summary);
		} else {
			notify.success(summary);
		}
	}

	fn save_held(&mut self, ctx: &egui::Context) {
		let files =
			self.held.values().map(|file| OutputFile { path: file.path.clone(), bytes: file.bytes.clone() }).collect();
		let name = self.folder_name.as_deref().map_or("patched".to_owned(), |name| format!("{name}-patched"));
		self.saving.set(crate::io::save_files(ctx, name, files));
	}

	fn start_run(&mut self, ctx: &egui::Context, settings: &XexSettings, targets: Vec<u64>, notify: &mut Notifier) {
		let source = match (self.source, &self.source_file) {
			(Source::Options, _) if settings.options.is_empty() => {
				notify.warning("No patch options are chosen");
				return;
			}
			(Source::Options, _) => Source::Options,
			(_, None) => {
				notify.warning(format!("Choose the {} to apply", self.source.label().to_lowercase()));
				return;
			}
			(source, Some(_)) => source,
		};
		if let Some(path) = self.colliding_output(&targets, self.to_folder) {
			notify.error(format!("Two executables would be saved as {path}; remove one or patch them separately"));
			return;
		}
		let options = settings.options.clone();
		let source_file = self.source_file.clone();
		let jobs = self.begin_run(&targets);

		let to_folder = self.to_folder;
		let progress = Progress::new();
		progress.set_total(jobs.len() as u64);
		self.running.set(Task::spawn_with_progress(ctx, progress, move |progress| async move {
			let prepared = match (source, source_file) {
				(Source::Options, _) => Ok(Prepared::Options(options)),
				(Source::TitleUpdate, Some(file)) => Ok(Prepared::TitleUpdate(file)),
				(Source::ImagePatch, Some(file)) => file
					.read_all()
					.await
					.map(Prepared::ImagePatch)
					.map_err(|error| format!("Cannot read {}: {error}", file.name())),
				(_, None) => Err("No patch file is chosen".to_owned()),
			};

			let mut result =
				RunResult { statuses: Vec::with_capacity(jobs.len()), held: Vec::new(), written: Vec::new() };
			for (id, file, path) in jobs {
				progress.set_status(path.clone());
				let outcome = match &prepared {
					Ok(prepared) => patch_one(&file, prepared).await,
					Err(error) => Outcome::Failed(error.clone()),
				};
				let status = match outcome {
					Outcome::Changed(bytes) if !to_folder && file.is_writable() => match file.overwrite(&bytes).await {
						Ok(()) => {
							result.written.push(id);
							Status::Written
						}
						Err(error) => Status::Failed(format!("Cannot write: {error}")),
					},
					Outcome::Changed(bytes) => {
						result.held.push((id, OutputFile { path, bytes }));
						Status::Held
					}
					Outcome::Skipped(reason) => Status::Skipped(reason),
					Outcome::Failed(error) => Status::Failed(error),
				};
				result.statuses.push((id, status));
				progress.advance(1);
			}

			result
		}));
	}

	pub fn ui(&mut self, ui: &mut Ui, settings: &mut XexSettings, notify: &mut Notifier) {
		let ctx = ui.ctx().clone();
		self.poll(&ctx, notify);
		let colors = theme::colors(ui);
		let busy = self.busy();
		let query = FilterQuery::new(&self.filter);
		let visible = self.visible(&query);
		let (targets, selection) = self.targets(&visible);
		let mut run = false;
		let mut save = false;
		let mut clear = false;

		let views = [(BatchView::Files, "Files"), (BatchView::Patch, "Patch")];
		let mut view = self.view;
		view_bar(ui, &mut view, &views, |ui| {
			ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
				ui.add_enabled_ui(!busy, |ui| {
					overflow_menu(ui, |ui| {
						if menu_item(ui, icons::FILE_PLUS, "Add files") {
							self.queued.push(Input::PickFiles);
						}
						if menu_item(ui, icons::FOLDER_PLUS, "Add folder") {
							self.queued.push(Input::PickFolder);
						}
						ui.separator();
						if ui
							.add_enabled(
								!self.items.is_empty(),
								egui::Button::new(format!("{}  Clear list", icons::BROOM)),
							)
							.clicked()
						{
							clear = true;
						}
					});
				});

				let label = if selection {
					format!("Patch {} selected", targets.len())
				} else {
					format!("Patch {}", targets.len())
				};
				let held = !self.held.is_empty();
				let patch = ui.add_enabled_ui(!busy && !targets.is_empty(), |ui| {
					if held { quiet_button(ui, icons::WRENCH, &label) } else { tool_button(ui, icons::WRENCH, &label) }
				});
				let hover = match (self.source, self.to_folder) {
					(Source::Options, false) => "Applies the patch options and writes each file in place",
					(Source::Options, true) => "Applies the patch options and copies the results under a folder",
					(_, false) => "Applies the chosen patch and writes each file in place",
					(_, true) => "Applies the chosen patch and copies the results under a folder",
				};
				run = patch.inner.on_hover_text(hover).clicked();
				if held {
					let label = format!("Save {}", self.held.len());
					save = ui
						.add_enabled_ui(!busy, |ui| tool_button(ui, icons::FLOPPY_DISK, &label))
						.inner
						.on_hover_text("Saves the patched files under a folder")
						.clicked();
				}

				if let Some(progress) = self.running.progress() {
					ui.add_space(8.0);
					if let Some(fraction) = progress.fraction() {
						ui.add(egui::ProgressBar::new(fraction).desired_width(120.0).show_percentage());
					}
					ui.spinner();
					ui.add(egui::Label::new(RichText::new(progress.status()).color(colors.dim)).truncate());
				} else if self.scanning.is_running() || self.summarizing.is_running() {
					ui.add_space(8.0);
					let status = if self.scanning.is_running() { "Scanning" } else { "Reading headers" };
					ui.label(RichText::new(status).color(colors.dim));
					ui.spinner();
				}
			});
		});
		self.view = view;
		if clear {
			self.clear();
			ui.ctx().request_repaint();
			return;
		}

		if run {
			self.start_run(&ctx, settings, targets.clone(), notify);
		}
		if save {
			self.save_held(&ctx);
		}

		match self.view {
			BatchView::Files => self.files_view(ui, &query, &visible),
			BatchView::Patch => self.patch_view(ui, settings, busy, targets.len(), selection),
		}
	}

	fn files_view(&mut self, ui: &mut Ui, query: &FilterQuery, visible: &[usize]) {
		if self.items.is_empty() {
			let mut queued = None;
			empty_state(ui, icons::FILES, "No executables", "Add files or a folder, or drop them here", |ui| {
				if ui.button(format!("{}  Add folder", icons::FOLDER_PLUS)).clicked() {
					queued = Some(Input::PickFolder);
				}
				if quiet_button(ui, icons::FILE_PLUS, "Add files").clicked() {
					queued = Some(Input::PickFiles);
				}
			});
			self.queued.extend(queued);
			return;
		}

		// The detail pane keeps room for its labels and values.
		let widest = (ui.available_width() - 380.0).max(360.0);
		let width = (ui.available_width() * 0.58).clamp(360.0, 900.0).min(widest);
		egui::Panel::left(("xex-batch-list", self.uid))
			.resizable(true)
			.default_size(width)
			.size_range(360.0..=widest)
			.show(ui, |ui| {
				egui::Frame::new().inner_margin(crate::widgets::common::PAGE_MARGIN).show(ui, |ui| {
					self.list(ui, query, visible);
				});
			});
		egui::CentralPanel::no_frame().show(ui, |ui| self.detail_view(ui));
	}

	fn list(&mut self, ui: &mut Ui, query: &FilterQuery, visible: &[usize]) {
		let colors = theme::colors(ui);
		ui.horizontal(|ui| {
			ui.add(
				egui::TextEdit::singleline(&mut self.filter)
					.hint_text(format!("{}  Filter", icons::MAGNIFYING_GLASS))
					.desired_width(240.0),
			);
			let count = if query.is_active() {
				format!("{} of {}", visible.len(), self.items.len())
			} else {
				format!("{}", self.items.len())
			};
			ui.label(RichText::new(count).color(colors.dim));
		});
		ui.add_space(6.0);

		let row_height = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
		let modifiers = ui.input(|input| input.modifiers);
		let mut clicked = None;
		let mut opened = None;
		let mut remove = None;
		let mut select_all = false;
		let mut clear_selection = false;

		TableBuilder::new(ui)
			.id_salt("xex-batch-table")
			.striped(true)
			.auto_shrink(false)
			.sense(egui::Sense::click())
			.column(Column::remainder().at_least(160.0).clip(true))
			.column(Column::initial(92.0).at_least(80.0).clip(true))
			.column(Column::initial(120.0).at_least(60.0).clip(true))
			.column(Column::initial(76.0).at_least(60.0).clip(true))
			.column(Column::initial(92.0).at_least(60.0).clip(true))
			.column(Column::initial(170.0).at_least(80.0).clip(true))
			.header(row_height, |mut header| {
				for title in ["File", "Load address", "Flags", "Title ID", "Version", "Result"] {
					header.col(|ui| {
						ui.label(RichText::new(title).strong());
					});
				}
			})
			.body(|body| {
				body.rows(row_height, visible.len(), |mut row| {
					let item = &self.items[visible[row.index()]];
					row.set_selected(self.selected.contains(&item.id) || self.focus == Some(item.id));
					row.col(|ui| {
						let label = match query.ranges(&item.path) {
							Some(ranges) if query.is_active() => egui::Label::new(marked(ui, &item.path, &ranges)),
							_ => egui::Label::new(item.path.as_str()),
						};
						ui.add(label.truncate()).on_hover_text(item.file.location());
					});
					match &item.summary {
						Some(Ok(summary)) => {
							row.col(|ui| {
								ui.label(RichText::new(format!("0x{:08X}", summary.load_address)).monospace());
							});
							row.col(|ui| {
								ui.add(egui::Label::new(summary.flags.as_str()).truncate());
							});
							row.col(|ui| {
								ui.label(RichText::new(summary.title_id.as_deref().unwrap_or("-")).monospace());
							});
							row.col(|ui| {
								ui.label(summary.version.as_deref().unwrap_or("-"));
							});
						}
						Some(Err(error)) => {
							row.col(|ui| {
								ui.add(egui::Label::new(RichText::new(error.as_str()).color(colors.error)).truncate());
							});
							for _ in 0..3 {
								row.col(|_| {});
							}
						}
						None => {
							for _ in 0..4 {
								row.col(|ui| {
									ui.label(RichText::new("...").color(colors.dim));
								});
							}
						}
					}
					let (icon, text, color) = status_text(&item.status, colors);
					row.col(|ui| {
						let label = egui::Label::new(RichText::new(format!("{icon}  {text}")).color(color));
						ui.add(label.truncate()).on_hover_text(&text);
					});

					let response = row.response();
					if response.clicked() {
						clicked = Some(item.id);
					}
					if response.double_clicked() {
						opened = Some(item.file.clone());
					}
					response.context_menu(|ui| {
						if menu_item(ui, icons::ARROW_SQUARE_OUT, "Open in new tab") {
							opened = Some(item.file.clone());
						}
						ui.separator();
						if menu_item(ui, icons::COPY, "Copy path") {
							ui.ctx().copy_text(item.file.location());
						}
						if menu_item(ui, icons::COPY_SIMPLE, "Copy result") {
							ui.ctx().copy_text(text.clone());
						}
						ui.separator();
						if menu_item(ui, icons::CHECKS, "Select all") {
							select_all = true;
						}
						if !self.selected.is_empty() && menu_item(ui, icons::SELECTION_SLASH, "Clear selection") {
							clear_selection = true;
						}
						if menu_item(ui, icons::X, "Remove") {
							remove = Some(item.id);
						}
					});
				});
			});

		if let Some(id) = clicked {
			self.click(ui.ctx(), id, modifiers, visible);
		}
		if select_all {
			self.selected = visible.iter().map(|index| self.items[*index].id).collect();
		}
		if clear_selection {
			self.selected.clear();
		}
		if let Some(file) = opened {
			self.opened.push(file);
		}
		if let Some(id) = remove
			&& !self.running.is_running()
		{
			// Removing a selected row removes the whole selection, as the menu acts on it.
			let ids = if self.selected.contains(&id) { self.selected.clone() } else { BTreeSet::from([id]) };
			self.remove(&ids);
		}
	}

	/// Selects as a file list does: a click selects one row, Ctrl toggles, Shift extends.
	fn click(&mut self, ctx: &egui::Context, id: u64, modifiers: egui::Modifiers, visible: &[usize]) {
		if modifiers.shift
			&& let Some(anchor) = self.anchor
		{
			let position = |target: u64| visible.iter().position(|index| self.items[*index].id == target);
			if let (Some(from), Some(to)) = (position(anchor), position(id)) {
				let (from, to) = (from.min(to), from.max(to));
				self.selected = visible[from..=to].iter().map(|index| self.items[*index].id).collect();
			}
		} else if modifiers.command {
			if !self.selected.remove(&id) {
				self.selected.insert(id);
			}
			self.anchor = Some(id);
		} else {
			self.selected = BTreeSet::from([id]);
			self.anchor = Some(id);
		}
		self.focus_on(ctx, id);
	}

	fn detail_view(&mut self, ui: &mut Ui) {
		let colors = theme::colors(ui);
		let mut open = false;
		match &mut self.detail {
			None => {
				ui.centered_and_justified(|ui| {
					ui.label(RichText::new("Select an executable").color(colors.dim));
				});
			}
			Some(Detail::Loading) => {
				ui.centered_and_justified(|ui| {
					ui.spinner();
				});
			}
			Some(Detail::Failed(message)) => {
				page(ui, |ui| {
					ui.label(RichText::new(message.as_str()).color(colors.error));
				});
			}
			Some(Detail::Ready(document)) => {
				let views: &[(View, &str)] = if document.info.is_patch {
					&[(View::Info, "Info"), (View::Headers, "Optional headers")]
				} else {
					&[(View::Info, "Info"), (View::Headers, "Optional headers"), (View::Imports, "Imports")]
				};
				view_bar(ui, &mut document.view, views, |ui| {
					ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
						open = quiet_button(ui, icons::ARROW_SQUARE_OUT, "Open in tab")
							.on_hover_text("With the hex view and every action")
							.clicked();
					});
				});
				match document.view {
					View::Info | View::Patch => super::info_view(ui, document),
					View::Headers => super::headers_view(ui, document),
					View::Imports => super::imports_view(ui, self.uid, document),
				}
				if open {
					self.opened.push(document.file.clone());
				}
			}
		}
	}

	fn patch_view(&mut self, ui: &mut Ui, settings: &mut XexSettings, busy: bool, targets: usize, selection: bool) {
		let colors = theme::colors(ui);
		egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
			page(ui, |ui| {
				ui.set_max_width(760.0);
				ui.add_enabled_ui(!busy, |ui| {
					egui::Grid::new(("xex-batch-patch", self.uid))
						.num_columns(2)
						.spacing([18.0, 8.0])
						.min_col_width(96.0)
						.show(ui, |ui| {
							ui.label(RichText::new("Apply").color(colors.dim));
							let previous = self.source;
							egui::ComboBox::from_id_salt(("xex-batch-source", self.uid))
								.selected_text(self.source.label())
								.width(180.0)
								.show_ui(ui, |ui| {
									for source in Source::ALL {
										ui.selectable_value(&mut self.source, source, source.label());
									}
								});
							if self.source != previous {
								self.source_file = None;
							}
							ui.end_row();

							if self.source != Source::Options {
								ui.label(RichText::new("File").color(colors.dim));
								ui.horizontal(|ui| {
									match &self.source_file {
										Some(file) => ui.label(RichText::new(file.name()).monospace()),
										None => ui.label(RichText::new("None").color(colors.dim)),
									};
									if quiet_button(ui, icons::FOLDER_OPEN, "Choose").clicked() {
										self.picking_source.set(crate::io::pick_file(ui.ctx(), &[]));
									}
								});
								ui.end_row();
							}

							ui.label(RichText::new("Output").color(colors.dim));
							ui.checkbox(&mut self.to_folder, "Copy to a folder").on_hover_text(
								"Saves the patched files under a folder you choose, keeping their paths; unchecked, each file is overwritten",
							);
							ui.end_row();

							ui.label(RichText::new("Targets").color(colors.dim));
							ui.horizontal(|ui| {
								if selection {
									ui.label(format!("{targets} selected"));
									if quiet_button(ui, icons::LIST, "Use all listed").clicked() {
										self.selected.clear();
									}
								} else {
									ui.label(format!("All {targets} listed"));
								}
							});
							ui.end_row();
						});

					if self.source == Source::Options {
						ui.add_space(14.0);
						let XexSettings { options, presets } = settings;
						patch::options_ui(ui, options, presets, &mut self.preset_naming);
					}
				});
			});
		});
	}
}

fn item_summary(item: &Item) -> Option<&Summary> {
	item.summary.as_ref().and_then(|summary| summary.as_ref().ok())
}

fn status_text(status: &Status, colors: &theme::Colors) -> (&'static str, String, egui::Color32) {
	match status {
		Status::Pending => ("", String::new(), colors.dim),
		Status::Written => (icons::CHECK_CIRCLE, "Written".to_owned(), colors.ok),
		Status::Held => (icons::CLOCK, "Patched, not saved".to_owned(), colors.warn),
		Status::Saved => (icons::CHECK_CIRCLE, "Saved".to_owned(), colors.ok),
		Status::Skipped(reason) => (icons::MINUS_CIRCLE, format!("Skipped: {reason}"), colors.dim),
		Status::Failed(error) => (icons::X_CIRCLE, error.clone(), colors.error),
	}
}

const XEX_FILTER: &[crate::io::FileFilter] = &[crate::io::FileFilter { name: "Executables", extensions: &["xex"] }];

/// The headline fields of a XEX, from its header bytes.
fn summarize(head: &[u8]) -> Result<Summary, String> {
	let xex = Xex2::parse(head).map_err(|error| error.current_context().to_string())?;
	let flags = xex.header.module_flags;
	let names: Vec<&str> = flags.iter_names().map(|(name, _)| name).collect();
	let exec = xex.header.execution_info();

	Ok(Summary {
		load_address: xex.security_info.image_info.load_address.0,
		flags: if names.is_empty() { format!("0x{:08X}", flags.bits()) } else { names.join(" ") },
		title_id: exec.as_ref().map(|exec| exec.title_id.to_string()),
		version: exec.as_ref().map(|exec| exec.version.to_string()),
	})
}

/// Reads only the headers of `file` and summarizes them.
async fn read_summary(file: &FileHandle) -> Result<Summary, String> {
	let read_error = |error: io::Error| format!("Cannot read: {error}");

	let start = file.read_range(0..0x18).await.map_err(read_error)?;
	if start.len() < 0x18 || &start[..4] != b"XEX2" {
		return Err("Not a XEX".to_owned());
	}
	let header_size = u64::from(u32::from_be_bytes(start[8..12].try_into().expect("four bytes")));
	let length = file.len().map_err(read_error)?;
	let head = file.read_range(0..header_size.min(length).min(MAX_HEADER)).await.map_err(read_error)?;

	summarize(&head)
}

fn is_xexp(data: &[u8]) -> bool {
	data.get(4..8).is_some_and(|flags| {
		ModuleFlags::from_bits_retain(u32::from_be_bytes(flags.try_into().expect("four bytes")))
			.contains(ModuleFlags::PATCH)
	})
}

/// Patches one executable with the run's patch.
async fn patch_one(file: &FileHandle, prepared: &Prepared) -> Outcome {
	let data = match file.read_all().await {
		Ok(data) => data,
		Err(error) => return Outcome::Failed(format!("Cannot read: {error}")),
	};

	outcome(data, &file.name(), prepared).await
}

/// Patches the executable `data` named `name` with the run's patch.
async fn outcome(data: Vec<u8>, name: &str, prepared: &Prepared) -> Outcome {
	if data.get(..4) != Some(b"XEX2".as_slice()) {
		return Outcome::Skipped("not a XEX".to_owned());
	}
	if is_xexp(&data) {
		return Outcome::Skipped("an XEXP is patched through its base XEX".to_owned());
	}

	match prepared {
		Prepared::Options(options) => {
			match offloaded(work::PatchJob { data, options: options.clone() }, work::patch_only).await {
				Ok(Ok(Some(bytes))) => Outcome::Changed(bytes),
				Ok(Ok(None)) => Outcome::Skipped("the options change nothing".to_owned()),
				Ok(Err(error)) => Outcome::Failed(error),
				Err(error) => Outcome::Failed(worker_failed(error)),
			}
		}
		Prepared::TitleUpdate(update) => {
			let patch = match update::read_patch(update, &data, name).await {
				Ok(patch) => patch,
				Err(error @ (UpdateError::NoPatch { .. } | UpdateError::Ambiguous { .. })) => {
					return Outcome::Skipped(error.to_string());
				}
				Err(error) => return Outcome::Failed(error.to_string()),
			};
			match offloaded(work::MergeJob { base: data, patch }, work::merge).await {
				Ok(Ok(bytes)) => Outcome::Changed(bytes),
				Ok(Err(error)) => Outcome::Failed(error),
				Err(error) => Outcome::Failed(worker_failed(error)),
			}
		}
		Prepared::ImagePatch(image_patch) => {
			let job = work::ImagePatchJob { data, image_patch: image_patch.clone() };
			match offloaded(job, work::image_patch_only).await {
				Ok(Ok(bytes)) => Outcome::Changed(bytes),
				Ok(Err(error)) => Outcome::Failed(error),
				Err(error) => Outcome::Failed(worker_failed(error)),
			}
		}
	}
}

/// Every `.xex` under `root`, with its path below it.
async fn scan(root: FolderHandle) -> io::Result<Vec<(FileHandle, String)>> {
	let mut found = Vec::new();
	let mut pending = vec![(root, String::new())];
	while let Some((folder, prefix)) = pending.pop() {
		for entry in folder.entries().await? {
			let path = format!("{prefix}{}", entry.name);
			if entry.is_dir {
				pending.push((folder.folder(&entry.name).await?, format!("{path}/")));
			} else if entry.name.to_ascii_lowercase().ends_with(".xex") {
				found.push((folder.file(&entry.name).await?, path));
			}
		}
	}
	found.sort_by(|left, right| left.1.cmp(&right.1));

	Ok(found)
}

#[cfg(test)]
mod tests {
	use futures::executor::block_on;
	use xenon_types::TitleId;
	use xenon_types::VirtualAddress;
	use xex2::builder::Xex2Builder;
	use xex2::opt::ImageFlags;

	use super::*;
	use crate::io::MemoryFile;

	/// A devkit XEX around a PE whose one section is code.
	fn sample_xex() -> Vec<u8> {
		const LFANEW: usize = 0x40;
		const OPTIONAL_HEADER_SIZE: usize = 0xE0;
		const SECTIONS: usize = LFANEW + 24 + OPTIONAL_HEADER_SIZE;
		const EXECUTE: u32 = 0x2000_0000;

		let mut pe = vec![0u8; 0x2000];
		pe[0x3C..0x40].copy_from_slice(&(LFANEW as u32).to_le_bytes());
		pe[LFANEW..LFANEW + 4].copy_from_slice(b"PE\0\0");
		pe[LFANEW + 6..LFANEW + 8].copy_from_slice(&1u16.to_le_bytes());
		pe[LFANEW + 20..LFANEW + 22].copy_from_slice(&(OPTIONAL_HEADER_SIZE as u16).to_le_bytes());
		pe[SECTIONS + 8..SECTIONS + 12].copy_from_slice(&0x1000u32.to_le_bytes());
		pe[SECTIONS + 12..SECTIONS + 16].copy_from_slice(&0x1000u32.to_le_bytes());
		pe[SECTIONS + 36..SECTIONS + 40].copy_from_slice(&EXECUTE.to_le_bytes());

		Xex2Builder::new(pe)
			.load_address(VirtualAddress(0x91F0_0000))
			.title_id(TitleId(0x4D53_0914))
			.image_flags(ImageFlags::SMALL_PAGES | ImageFlags::REVOCATION_SALT)
			.build()
			.expect("the sample builds")
	}

	#[test]
	fn list_rows_are_read_from_the_headers_alone() {
		let xex = sample_xex();
		let header_size = u32::from_be_bytes(xex[8..12].try_into().unwrap()) as usize;

		let summary = summarize(&xex[..header_size]).expect("the headers parse");

		assert_eq!(summary.load_address, 0x91F0_0000);
		assert_eq!(summary.title_id, Some(TitleId(0x4D53_0914).to_string()));
		assert!(summary.flags.contains("TITLE"), "flags: {}", summary.flags);
	}

	#[test]
	fn options_patch_once_then_skip_as_unchanged() {
		let prepared = Prepared::Options(patch::Action::RevocationCheck.options());

		let first = block_on(outcome(sample_xex(), "default.xex", &prepared));
		let Outcome::Changed(patched) = first else {
			panic!("clearing a set revocation flag changes the XEX, got {first:?}");
		};
		let again = block_on(outcome(patched, "default.xex", &prepared));

		assert_eq!(again, Outcome::Skipped("the options change nothing".to_owned()));
	}

	#[test]
	fn xexps_and_other_files_are_skipped_with_a_reason() {
		let prepared = Prepared::Options(patch::Action::AllRegion.options());
		let mut xexp = sample_xex();
		xexp[4..8].copy_from_slice(&ModuleFlags::PATCH.bits().to_be_bytes());

		let not_xex = block_on(outcome(b"MZ\0\0".to_vec(), "game.exe", &prepared));
		let delta = block_on(outcome(xexp, "default.xexp", &prepared));

		assert_eq!(not_xex, Outcome::Skipped("not a XEX".to_owned()));
		assert_eq!(delta, Outcome::Skipped("an XEXP is patched through its base XEX".to_owned()));
	}

	#[test]
	fn a_run_targets_the_selection_or_else_every_listed_row() {
		let mut batch = Batch::new(0);
		for path in ["disc1/default.xex", "disc2/default.xex", "tools/xshell.xex"] {
			batch.add(FileHandle::Memory(MemoryFile::new(path, Vec::new())), path.to_owned(), None);
		}
		let ids: Vec<u64> = batch.items.iter().map(|item| item.id).collect();

		let listed = batch.visible(&FilterQuery::new("default"));
		assert_eq!(batch.targets(&listed), (vec![ids[0], ids[1]], false));

		batch.selected.insert(ids[1]);
		batch.selected.insert(ids[2]);
		assert_eq!(batch.targets(&listed), (vec![ids[1]], true));
	}

	fn memory(name: &str) -> FileHandle {
		FileHandle::Memory(MemoryFile::new(name, Vec::new()))
	}

	fn held(path: &str) -> OutputFile {
		OutputFile { path: path.to_owned(), bytes: vec![1] }
	}

	#[test]
	fn copies_keep_their_source_folder_apart() {
		let mut batch = Batch::new(0);
		batch.add_scanned("disc".to_owned(), vec![(memory("a/disc/default.xex"), "default.xex".to_owned())]);
		batch.add_scanned("disc".to_owned(), vec![(memory("b/disc/default.xex"), "default.xex".to_owned())]);
		batch.add_scanned("game".to_owned(), vec![(memory("c/game/sub/default.xex"), "sub/default.xex".to_owned())]);
		let ids: Vec<u64> = batch.items.iter().map(|item| item.id).collect();

		let paths: Vec<String> = batch.begin_run(&ids).into_iter().map(|(_, _, path)| path).collect();
		assert_eq!(paths, ["disc/default.xex", "disc (2)/default.xex", "game/sub/default.xex"]);
		assert_eq!(batch.colliding_output(&ids, true), None);
	}

	#[test]
	fn copies_that_would_overwrite_each_other_are_refused() {
		let mut batch = Batch::new(0);
		batch.add(memory("a/default.xex"), "default.xex".to_owned(), None);
		batch.add(memory("b/default.xex"), "default.xex".to_owned(), None);
		batch.add(memory("c/xshell.xex"), "xshell.xex".to_owned(), None);
		let ids: Vec<u64> = batch.items.iter().map(|item| item.id).collect();

		assert_eq!(batch.colliding_output(&ids, true), Some("default.xex".to_owned()));
		assert_eq!(batch.colliding_output(&[ids[0], ids[2]], true), None);
	}

	#[test]
	fn rerunning_some_rows_keeps_the_other_held_outputs() {
		let mut batch = Batch::new(0);
		batch.add(memory("a.xex"), "a.xex".to_owned(), None);
		batch.add(memory("b.xex"), "b.xex".to_owned(), None);
		let (a, b) = (batch.items[0].id, batch.items[1].id);
		batch.begin_run(&[a, b]);
		batch.apply_run(vec![(a, Status::Held), (b, Status::Held)], vec![(a, held("a.xex")), (b, held("b.xex"))], &[]);

		// The save was cancelled; only `a` runs again and now changes nothing.
		batch.begin_run(&[a]);
		assert_eq!(batch.held.keys().copied().collect::<Vec<_>>(), [b]);
		batch.apply_run(vec![(a, Status::Skipped("no change".to_owned()))], Vec::new(), &[]);

		batch.mark_saved();
		assert_eq!(batch.items[0].status, Status::Skipped("no change".to_owned()));
		assert_eq!(batch.items[1].status, Status::Saved);
		assert!(batch.held.is_empty());
	}
}
