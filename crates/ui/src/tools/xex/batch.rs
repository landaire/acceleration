//! Patching many XEX files at once: picked, dropped, or found under a folder.

use std::io;

use egui::RichText;
use egui::Ui;
use egui_extras::Column;
use egui_extras::TableBuilder;
use egui_phosphor::regular as icons;

use super::XexSettings;
use super::patch;
use super::work;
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
use crate::widgets::common::tool_button;
use crate::widgets::copy::menu_item;

#[derive(Debug, Clone)]
enum Status {
	Pending,
	Patched,
	/// Patched, held until the user saves it: the file cannot be written in place.
	Held,
	Saved,
	Unchanged,
	Failed(String),
}

struct Item {
	file: FileHandle,
	/// The path under the folder it was found in, or the file name.
	path: String,
	status: Status,
}

struct RunResult {
	statuses: Vec<(usize, Status)>,
	held: Vec<OutputFile>,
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

pub struct Batch {
	items: Vec<Item>,
	queued: Vec<Input>,
	picking_files: TaskSlot<Vec<FileHandle>>,
	picking_folder: TaskSlot<io::Result<Option<FolderHandle>>>,
	scanning: TaskSlot<FolderScan>,
	running: TaskSlot<RunResult>,
	saving: TaskSlot<io::Result<SaveOutcome>>,
	held: Vec<OutputFile>,
	preset_name: String,
	/// Files the user asked to open in their own tab, taken by the tool after the frame.
	pub opened: Vec<FileHandle>,
}

impl Batch {
	pub fn new() -> Self {
		Self {
			items: Vec::new(),
			queued: Vec::new(),
			picking_files: TaskSlot::new(),
			picking_folder: TaskSlot::new(),
			scanning: TaskSlot::new(),
			running: TaskSlot::new(),
			saving: TaskSlot::new(),
			held: Vec::new(),
			preset_name: String::new(),
			opened: Vec::new(),
		}
	}

	pub fn queue(&mut self, input: Input) {
		self.queued.push(input);
	}

	fn add_files(&mut self, files: Vec<FileHandle>) {
		for file in files {
			let path = file.name();
			self.add(file, path);
		}
	}

	fn add(&mut self, file: FileHandle, path: String) {
		let location = file.location();
		if self.items.iter().any(|item| item.file.location() == location && item.path == path) {
			return;
		}
		self.items.push(Item { file, path, status: Status::Pending });
	}

	fn busy(&self) -> bool {
		self.running.is_running() || self.scanning.is_running() || self.saving.is_running()
	}

	fn poll(&mut self, ctx: &egui::Context, notify: &mut Notifier) {
		for input in std::mem::take(&mut self.queued) {
			match input {
				Input::Files(files) => self.add_files(files),
				Input::Folder(folder) => {
					self.scanning.set(Task::spawn(ctx, async move { (folder.name(), scan(folder).await) }))
				}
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
			Some(Ok(Some(folder))) => {
				self.scanning.set(Task::spawn(ctx, async move { (folder.name(), scan(folder).await) }))
			}
			Some(Err(error)) => notify.error(format!("Cannot open the folder: {error}")),
			Some(Ok(None)) | None => {}
		}
		if let Some((name, result)) = self.scanning.poll() {
			match result {
				Ok(found) if found.is_empty() => notify.warning(format!("No .xex files under {name}")),
				Ok(found) => {
					for (file, path) in found {
						self.add(file, path);
					}
				}
				Err(error) => notify.error(format!("Cannot read {name}: {error}")),
			}
		}

		if let Some(result) = self.running.poll() {
			for (index, status) in result.statuses {
				if let Some(item) = self.items.get_mut(index) {
					item.status = status;
				}
			}
			self.held = result.held;
			let failed = self.items.iter().filter(|item| matches!(item.status, Status::Failed(_))).count();
			if failed > 0 {
				notify.warning(format!("{failed} of {} files failed", self.items.len()));
			} else {
				notify.success(format!("Patched {} files", self.items.len()));
			}
		}

		match self.saving.poll() {
			Some(Ok(SaveOutcome::Saved(place))) => {
				for item in &mut self.items {
					if matches!(item.status, Status::Held) {
						item.status = Status::Saved;
					}
				}
				self.held.clear();
				notify.success(format!("Saved to {place}"));
			}
			Some(Ok(SaveOutcome::Cancelled)) | None => {}
			Some(Err(error)) => notify.error(format!("Cannot save the patched files: {error}")),
		}
	}

	pub fn ui(&mut self, ui: &mut Ui, settings: &mut XexSettings, notify: &mut Notifier, uid: u64) {
		self.poll(ui.ctx(), notify);
		let colors = theme::colors(ui);
		let busy = self.busy();

		crate::widgets::common::toolbar(ui, |ui| {
			ui.add_enabled_ui(!busy, |ui| {
				if tool_button(ui, icons::FILE_PLUS, "Add files").clicked() {
					self.queue(Input::PickFiles);
				}
				if tool_button(ui, icons::FOLDER_PLUS, "Add folder")
					.on_hover_text("Adds every .xex under the folder")
					.clicked()
				{
					self.queue(Input::PickFolder);
				}
				if ui
					.add_enabled(!self.items.is_empty(), egui::Button::new(format!("{}  Clear list", icons::BROOM)))
					.clicked()
				{
					self.items.clear();
					self.held.clear();
				}
			});

			ui.separator();
			let runnable = !busy && !self.items.is_empty() && !settings.options.is_empty();
			let label = format!("{}  Patch {} files", icons::PLAY, self.items.len());
			if ui.add_enabled(runnable, egui::Button::new(label)).clicked() {
				self.run(ui.ctx(), &settings.options);
			}
			if !self.held.is_empty()
				&& ui
					.add_enabled(
						!busy,
						egui::Button::new(format!("{}  Save {} patched", icons::FLOPPY_DISK, self.held.len())),
					)
					.on_hover_text("These files cannot be written in place")
					.clicked()
			{
				let files = self
					.held
					.iter()
					.map(|file| OutputFile { path: file.path.clone(), bytes: file.bytes.clone() })
					.collect();
				self.saving.set(crate::io::save_files(ui.ctx(), "patched".to_owned(), files));
			}

			if let Some(progress) = self.running.progress() {
				ui.separator();
				ui.spinner();
				if let Some(fraction) = progress.fraction() {
					ui.add(egui::ProgressBar::new(fraction).desired_width(160.0).show_percentage());
				}
				ui.label(RichText::new(progress.status()).color(colors.dim));
			} else if self.scanning.is_running() {
				ui.separator();
				ui.spinner();
				ui.label(RichText::new("Scanning").color(colors.dim));
			}
		});

		egui::Panel::left(("xex-batch-options", uid)).resizable(true).default_size(380.0).min_size(300.0).show(
			ui,
			|ui| {
				egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
					crate::widgets::common::page(ui, |ui| {
						ui.add_enabled_ui(!busy, |ui| {
							let XexSettings { options, presets } = settings;
							patch::options_ui(ui, options, presets, &mut self.preset_name);
						});
					});
				});
			},
		);

		egui::CentralPanel::no_frame()
			.frame(egui::Frame::new().inner_margin(crate::widgets::common::PAGE_MARGIN))
			.show(ui, |ui| {
				if self.items.is_empty() {
					crate::widgets::common::empty_state(
						ui,
						icons::FILES,
						"Patch XEX files",
						"Add files or a folder, or drop them here",
						|ui| {
							if ui.button(format!("{}  Add files", icons::FILE_PLUS)).clicked() {
								self.queue(Input::PickFiles);
							}
							if ui.button(format!("{}  Add folder", icons::FOLDER_PLUS)).clicked() {
								self.queue(Input::PickFolder);
							}
						},
					);
					return;
				}
				self.table(ui);
			});
	}

	fn table(&mut self, ui: &mut Ui) {
		let colors = theme::colors(ui);
		let row_height = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
		let mut remove = None;

		TableBuilder::new(ui)
			.striped(true)
			.auto_shrink(false)
			.sense(egui::Sense::click())
			.column(Column::initial(280.0).at_least(120.0).clip(true))
			.column(Column::remainder().at_least(140.0).clip(true))
			.column(Column::exact(28.0))
			.header(row_height, |mut header| {
				header.col(|ui| {
					ui.label(RichText::new("File").strong());
				});
				header.col(|ui| {
					ui.label(RichText::new("Result").strong());
				});
				header.col(|_| {});
			})
			.body(|body| {
				body.rows(row_height, self.items.len(), |mut row| {
					let index = row.index();
					let item = &self.items[index];
					row.col(|ui| {
						ui.label(&item.path).on_hover_text(item.file.location());
					});
					let (icon, text, color) = match &item.status {
						Status::Pending => (icons::CIRCLE_DASHED, "Pending".to_owned(), colors.dim),
						Status::Patched => (icons::CHECK_CIRCLE, "Patched".to_owned(), colors.ok),
						Status::Held => (icons::CLOCK, "Patched, not saved".to_owned(), colors.warn),
						Status::Saved => (icons::CHECK_CIRCLE, "Saved".to_owned(), colors.ok),
						Status::Unchanged => (icons::MINUS_CIRCLE, "Unchanged".to_owned(), colors.dim),
						Status::Failed(error) => (icons::X_CIRCLE, error.clone(), colors.error),
					};
					row.col(|ui| {
						ui.label(RichText::new(format!("{icon}  {text}")).color(color)).on_hover_text(&text);
					});
					row.col(|ui| {
						if crate::widgets::common::icon_button(ui, icons::X, "Remove").clicked() {
							remove = Some(index);
						}
					});
					row.response().context_menu(|ui| {
						if menu_item(ui, icons::ARROW_SQUARE_OUT, "Open in Executable") {
							self.opened.push(item.file.clone());
						}
						if menu_item(ui, icons::COPY, "Copy path") {
							ui.ctx().copy_text(item.file.location());
						}
						if menu_item(ui, icons::COPY_SIMPLE, "Copy result") {
							ui.ctx().copy_text(text.clone());
						}
						ui.separator();
						if menu_item(ui, icons::X, "Remove") {
							remove = Some(index);
						}
					});
				});
			});

		if let Some(index) = remove
			&& !self.running.is_running()
		{
			self.items.remove(index);
		}
	}

	fn run(&mut self, ctx: &egui::Context, options: &patch::PatchOptions) {
		let jobs: Vec<(usize, FileHandle, String)> =
			self.items.iter().enumerate().map(|(index, item)| (index, item.file.clone(), item.path.clone())).collect();
		for item in &mut self.items {
			item.status = Status::Pending;
		}
		self.held.clear();

		let options = options.clone();
		let progress = Progress::new();
		progress.set_total(jobs.len() as u64);
		self.running.set(Task::spawn_with_progress(ctx, progress, move |progress| async move {
			let mut statuses = Vec::with_capacity(jobs.len());
			let mut held = Vec::new();
			for (index, file, path) in jobs {
				progress.set_status(path.clone());
				let status = match patch_file(&file, &options).await {
					Ok(None) => Status::Unchanged,
					Ok(Some(bytes)) if file.is_writable() => match file.overwrite(&bytes).await {
						Ok(()) => Status::Patched,
						Err(error) => Status::Failed(format!("Cannot write: {error}")),
					},
					Ok(Some(bytes)) => {
						held.push(OutputFile { path, bytes });
						Status::Held
					}
					Err(error) => Status::Failed(error),
				};
				statuses.push((index, status));
				progress.advance(1);
			}

			RunResult { statuses, held }
		}));
	}
}

const XEX_FILTER: &[crate::io::FileFilter] = &[crate::io::FileFilter { name: "Executables", extensions: &["xex"] }];

/// The patched file, or `None` when the options change nothing in it.
async fn patch_file(file: &FileHandle, options: &patch::PatchOptions) -> Result<Option<Vec<u8>>, String> {
	let data = file.read_all().await.map_err(|error| format!("Cannot read: {error}"))?;
	let job = work::PatchJob { data, options: options.clone() };

	offloaded(job, work::patch_only).await.map_err(|error| format!("The worker failed: {error}"))?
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
