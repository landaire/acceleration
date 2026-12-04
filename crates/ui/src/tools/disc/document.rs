//! An open disc image: its info, its files and the Games on Demand conversion.

use std::collections::HashMap;
use std::collections::VecDeque;
use std::io;

use egui::Align;
use egui::Layout;
use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;
use gdf::DirectoryEntry;
use gdf::DiscLayout;

use crate::io::FileHandle;
use crate::io::FolderAccess;
use crate::io::FolderHandle;
use crate::io::OutputFile;
use crate::io::SaveOutcome;
use crate::tasks::Progress;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::theme;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::tools::disc::extract;
use crate::tools::disc::extract::Cancel;
use crate::tools::disc::extract::Copied;
use crate::tools::disc::extract::ExtractError;
use crate::tools::disc::extract::Item;
use crate::tools::disc::god;
use crate::tools::disc::god::GodError;
use crate::tools::disc::god::GodOptions;
use crate::tools::disc::god::GodOutcome;
use crate::tools::disc::god::GodPaths;
use crate::tools::disc::image::DiscImage;
use crate::tools::disc::image::display_name;
use crate::tools::disc::image::used_len;
use crate::tools::disc::linked::disc_file;
use crate::tools::disc::title::Executable;
use crate::tools::disc::title::SpaTitle;
use crate::tools::disc::title::TitleInfo;
use crate::widgets::common::card;
use crate::widgets::common::format_size;
use crate::widgets::common::page;
use crate::widgets::common::tool_button;
use crate::widgets::copy::ImageAction;
use crate::widgets::explorer::DirCache;
use crate::widgets::explorer::DirState;
use crate::widgets::explorer::Explorer;
use crate::widgets::explorer::ExplorerAction;
use crate::widgets::explorer::ExplorerConfig;
use crate::widgets::explorer::ExplorerEntry;
use crate::widgets::explorer::ExplorerMenuItem;
use crate::widgets::explorer::join_path;
use crate::widgets::props::PropertyGrid;

const OPEN_IN_EXECUTABLE: ExplorerMenuItem =
	ExplorerMenuItem { id: "disc.open_xex", icon: icons::GEAR_SIX, label: "Open in Executable", applies: is_xex };
const COPY_SECTOR: ExplorerMenuItem =
	ExplorerMenuItem { id: "disc.copy_sector", icon: icons::HASH, label: "Copy start sector", applies: |_| true };
const FILE_MENU: &[ExplorerMenuItem] = &[OPEN_IN_EXECUTABLE, COPY_SECTOR];

/// Seconds of progress samples that rates are measured over.
const SPEED_WINDOW: f64 = 4.0;

/// Label of the zip export job, whose cancellation leaves an incomplete archive.
const ZIP_JOB: &str = "Writing zip";

fn is_xex(entry: &ExplorerEntry) -> bool {
	!entry.is_dir && entry.name.to_ascii_lowercase().ends_with(".xex")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
	Info,
	Files,
	Convert,
}

/// Files and folders of the volume and the space they use, from a walk of every table.
#[derive(Debug, Clone)]
struct Usage {
	files: usize,
	folders: usize,
	used: u64,
}

/// What a copy takes: the whole volume or chosen entries, each named by its name.
#[derive(Clone)]
enum Selection {
	All,
	Entries(Vec<DirectoryEntry>),
}

/// Why a folder is being picked.
enum FolderPurpose {
	Extract(Selection),
	GodOutput,
}

/// Why a file to write is being picked.
enum FilePurpose {
	Extract(Item),
	Zip,
}

enum JobOutput {
	Copied(Result<Copied, ExtractError>),
	/// Files read into memory for a browser without folder access, to save as a download.
	Collected(Result<Vec<OutputFile>, ExtractError>),
	Converted(Result<GodOutcome, GodError>),
}

/// A long copy or conversion, with its progress samples for the rate and time left.
struct Job {
	label: &'static str,
	task: Task<JobOutput>,
	cancel: Cancel,
	samples: VecDeque<(f64, u64)>,
}

impl Job {
	fn sample(&mut self, ctx: &egui::Context) {
		let now = ctx.input(|input| input.time);
		let (done, _) = self.task.progress().counts();
		if self.samples.back().is_some_and(|(_, last)| done < *last) {
			// A new phase restarted the count.
			self.samples.clear();
		}
		self.samples.push_back((now, done));
		while self.samples.front().is_some_and(|(time, _)| now - time > SPEED_WINDOW) {
			self.samples.pop_front();
		}
		ctx.request_repaint_after(std::time::Duration::from_millis(250));
	}

	/// Bytes per second over the sample window.
	fn speed(&self) -> Option<f64> {
		let (first_time, first_done) = self.samples.front()?;
		let (last_time, last_done) = self.samples.back()?;
		let elapsed = last_time - first_time;
		(elapsed > 0.5).then(|| last_done.saturating_sub(*first_done) as f64 / elapsed)
	}
}

impl Drop for Job {
	/// Closing the tab stops the job; what it wrote stays.
	fn drop(&mut self) {
		self.cancel.cancel();
	}
}

/// The Games on Demand conversion form.
struct ConvertForm {
	folder: Option<FolderHandle>,
	display_name: String,
	trim: bool,
	verify: bool,
	outcome: Option<GodOutcome>,
}

/// A directory listing load: the directory path and its entries.
type DirectoryLoad = Task<(String, Result<Vec<DirectoryEntry>, String>)>;

pub struct Document {
	pub name: String,
	image: DiscImage,
	title: Result<Option<TitleInfo>, String>,
	spa: TaskSlot<Result<SpaTitle, String>>,
	texture: Option<Result<(egui::TextureHandle, egui::ColorImage), String>>,
	usage: Option<Result<Usage, String>>,
	usage_task: TaskSlot<Result<Usage, String>>,
	pub section: Section,
	explorer: Explorer,
	cache: DirCache,
	/// Every listed entry by path.
	entries: HashMap<String, DirectoryEntry>,
	/// Path of the executable the title was read from.
	executable_path: Option<String>,
	loads: Vec<DirectoryLoad>,
	job: Option<Job>,
	saving: TaskSlot<io::Result<SaveOutcome>>,
	picking_folder: TaskSlot<io::Result<Option<FolderHandle>>>,
	folder_purpose: Option<FolderPurpose>,
	picking_file: TaskSlot<io::Result<Option<FileHandle>>>,
	file_purpose: Option<FilePurpose>,
	convert: ConvertForm,
}

impl Document {
	/// The document of `image`. `executable` is the root entry the title was read from, and `xex`
	/// its bytes when it is a `default.xex` whose title resources are still to be read.
	pub fn new(
		ctx: &egui::Context,
		image: DiscImage,
		title: Result<Option<TitleInfo>, String>,
		executable: Option<DirectoryEntry>,
		xex: Option<Vec<u8>>,
	) -> Self {
		let name = image.file.name();
		let package_name = match &title {
			Ok(Some(TitleInfo { name: Some(title_name), .. })) => title_name.clone(),
			_ => file_stem(&name).to_owned(),
		};
		let mut spa = TaskSlot::new();
		if let Some(xex) = xex {
			spa.set(Task::spawn(ctx, async move {
				crate::tasks::offloaded(xex, crate::tools::disc::title::spa_title)
					.await
					.map_err(|error| error.to_string())
			}));
		}
		let mut usage_task = TaskSlot::new();
		let walk_image = image.clone();
		usage_task.set(Task::spawn(ctx, async move {
			let entries = walk_image.walk().await.map_err(|error| error.to_string())?;
			let folders = entries.iter().filter(|(_, entry)| entry.is_directory()).count();
			Ok(Usage { files: entries.len() - folders, folders, used: used_len(&walk_image.volume, &entries) })
		}));
		let executable_path = executable.as_ref().map(|entry| display_name(&entry.name));
		let entries = executable.into_iter().map(|entry| (display_name(&entry.name), entry)).collect();

		Self {
			name,
			image,
			title,
			spa,
			texture: None,
			usage: None,
			usage_task,
			section: Section::Info,
			explorer: Explorer::new("disc_files"),
			cache: DirCache::new(),
			entries,
			executable_path,
			loads: Vec::new(),
			job: None,
			saving: TaskSlot::new(),
			picking_folder: TaskSlot::new(),
			folder_purpose: None,
			picking_file: TaskSlot::new(),
			file_purpose: None,
			convert: ConvertForm { folder: None, display_name: package_name, trim: true, verify: true, outcome: None },
		}
	}

	pub fn is_busy(&self) -> bool {
		self.job.is_some()
			|| self.picking_folder.is_running()
			|| self.picking_file.is_running()
			|| self.saving.is_running()
	}

	fn title(&self) -> Option<&TitleInfo> {
		self.title.as_ref().ok().and_then(Option::as_ref)
	}

	fn poll(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if let Some(result) = self.spa.poll() {
			match (result, &mut self.title) {
				(Ok(spa), Ok(Some(title))) => {
					// The name field follows the title name unless the user changed it.
					if let Some(name) = &spa.name
						&& self.convert.display_name == file_stem(&self.name)
					{
						self.convert.display_name = name.clone();
					}
					title.name = spa.name.or(title.name.take());
					title.image = spa.image;
				}
				(Err(error), _) => {
					cx.notify.warning(format!("Cannot read the title resources of default.xex: {error}"))
				}
				_ => {}
			}
		}
		if let Some(usage) = self.usage_task.poll() {
			self.usage = Some(usage);
		}

		let mut finished = Vec::new();
		self.loads.retain_mut(|task| match task.take() {
			Some(result) => {
				finished.push(result);
				false
			}
			None => true,
		});
		for (dir, result) in finished {
			let state = match result {
				Ok(entries) => DirState::Ready(entries.into_iter().map(|entry| self.listed(&dir, entry)).collect()),
				Err(error) => DirState::Failed(error),
			};
			self.cache.set(dir, state);
		}

		if let Some(result) = self.picking_folder.poll() {
			let purpose = self.folder_purpose.take();
			match (result, purpose) {
				(Ok(Some(folder)), Some(FolderPurpose::Extract(selection))) => {
					self.start_extract_to_folder(ctx, selection, folder)
				}
				(Ok(Some(folder)), Some(FolderPurpose::GodOutput)) => self.convert.folder = Some(folder),
				(Err(error), Some(FolderPurpose::Extract(selection))) if error.kind() == io::ErrorKind::Unsupported => {
					self.start_collect(ctx, selection);
				}
				(Err(error), _) => cx.notify.error(format!("Cannot open the folder: {error}")),
				(Ok(None), _) | (Ok(Some(_)), None) => {}
			}
		}

		if let Some(result) = self.picking_file.poll() {
			let purpose = self.file_purpose.take();
			match (result, purpose) {
				(Ok(Some(file)), Some(FilePurpose::Extract(item))) => self.start_extract_to_file(ctx, item, file),
				(Ok(Some(file)), Some(FilePurpose::Zip)) => self.start_zip(ctx, file),
				(Err(error), Some(FilePurpose::Extract(item))) if error.kind() == io::ErrorKind::Unsupported => {
					self.start_collect(ctx, Selection::Entries(vec![item.entry]));
				}
				(Err(error), Some(FilePurpose::Zip)) if error.kind() == io::ErrorKind::Unsupported => {
					self.start_collect(ctx, Selection::All)
				}
				(Err(error), _) => cx.notify.error(format!("Cannot create the file: {error}")),
				(Ok(None), _) | (Ok(Some(_)), None) => {}
			}
		}

		if let Some(result) = self.saving.poll() {
			match result {
				Ok(SaveOutcome::Saved(place)) => cx.notify.success(format!("Saved to {place}")),
				Ok(SaveOutcome::Cancelled) => {}
				Err(error) => cx.notify.error(format!("Cannot save: {error}")),
			}
		}

		let output = self.job.as_mut().and_then(|job| job.task.take());
		if let Some(output) = output {
			let label = self.job.take().map_or("", |job| job.label);
			self.finish_job(ctx, label, output, cx);
		} else if let Some(job) = &mut self.job {
			job.sample(ctx);
		}
	}

	fn finish_job(&mut self, ctx: &egui::Context, label: &str, output: JobOutput, cx: &mut ToolContext<'_>) {
		match output {
			JobOutput::Copied(Ok(copied)) => {
				let files = if copied.files == 1 { "1 file".to_owned() } else { format!("{} files", copied.files) };
				cx.notify.success(format!("Wrote {files} ({}) to {}", format_size(copied.bytes), copied.location));
			}
			JobOutput::Collected(Ok(mut files)) => {
				let task = match files.len() {
					1 => {
						let file = files.remove(0);
						crate::io::save_file(
							ctx,
							file.path.rsplit('/').next().unwrap_or(&file.path).to_owned(),
							file.bytes,
						)
					}
					_ => crate::io::save_files(ctx, file_stem(&self.name).to_owned(), files),
				};
				self.saving.set(task);
			}
			JobOutput::Converted(Ok(outcome)) => {
				let checked = if outcome.verified { ", checked" } else { "" };
				cx.notify.success(format!("Wrote {} ({}{checked})", outcome.paths.header, format_size(outcome.bytes)));
				self.convert.outcome = Some(outcome);
			}
			JobOutput::Copied(Err(ExtractError::Cancelled)) if label == ZIP_JOB => {
				cx.notify.info("Zip export cancelled; the archive written so far is incomplete");
			}
			JobOutput::Copied(Err(ExtractError::Cancelled)) => {
				cx.notify.info("Extraction cancelled; files finished before it stay, the one in progress is cut short");
			}
			JobOutput::Collected(Err(ExtractError::Cancelled)) => cx.notify.info("Cancelled; nothing was saved"),
			JobOutput::Converted(Err(GodError::Cancelled)) => {
				cx.notify.info("Conversion cancelled; the data files written so far stay, without a header");
			}
			JobOutput::Copied(Err(error)) | JobOutput::Collected(Err(error)) => {
				cx.notify.error(format!("Extraction failed: {error}"))
			}
			JobOutput::Converted(Err(error)) => cx.notify.error(format!("Conversion failed: {error}")),
		}
	}

	/// The explorer entry of `entry`, listed in `dir`, recorded for later actions.
	fn listed(&mut self, dir: &str, entry: DirectoryEntry) -> ExplorerEntry {
		let name = display_name(&entry.name);
		let path = join_path(dir, &name);
		let listed = ExplorerEntry {
			path: path.clone(),
			name,
			is_dir: entry.is_directory(),
			size: (!entry.is_directory()).then_some(u64::from(entry.extent.size)),
			modified: None,
			detail: Some(format!("{:#X}", entry.extent.sector.0)),
		};
		self.entries.insert(path, entry);

		listed
	}

	/// Runs `work` as the tab's job, with its progress and a flag the Cancel button sets.
	fn start_job<F>(&mut self, ctx: &egui::Context, label: &'static str, work: impl FnOnce(Progress, Cancel) -> F)
	where
		F: Future<Output = JobOutput> + crate::tasks::MaybeSend + 'static,
	{
		let cancel = Cancel::default();
		let flag = cancel.clone();
		let task = Task::spawn_with_progress(ctx, Progress::new(), |progress| work(progress, flag));
		self.job = Some(Job { label, task, cancel, samples: VecDeque::new() });
		ctx.request_repaint();
	}

	fn roots(&self, selection: &Selection) -> Option<Vec<DirectoryEntry>> {
		match selection {
			Selection::All => None,
			Selection::Entries(entries) => Some(entries.clone()),
		}
	}

	fn start_extract_to_folder(&mut self, ctx: &egui::Context, selection: Selection, folder: FolderHandle) {
		let image = self.image.clone();
		let roots = self.roots(&selection);
		self.start_job(ctx, "Extracting", move |progress, cancel| async move {
			let result = async {
				progress.set_status("Listing");
				let items = extract::collect(&image, resolve(&image, roots).await?).await?;
				extract::to_folder(&image, &folder, &items, &progress, &cancel).await
			};
			JobOutput::Copied(result.await)
		});
	}

	fn start_extract_to_file(&mut self, ctx: &egui::Context, item: Item, target: FileHandle) {
		let image = self.image.clone();
		self.start_job(ctx, "Extracting", move |progress, cancel| async move {
			JobOutput::Copied(extract::to_file(&image, &item, &target, &progress, &cancel).await)
		});
	}

	fn start_collect(&mut self, ctx: &egui::Context, selection: Selection) {
		let image = self.image.clone();
		let roots = self.roots(&selection);
		self.start_job(ctx, "Reading", move |progress, cancel| async move {
			let result = async {
				let items = extract::collect(&image, resolve(&image, roots).await?).await?;
				extract::to_memory(&image, &items, &progress, &cancel).await
			};
			JobOutput::Collected(result.await)
		});
	}

	fn start_zip(&mut self, ctx: &egui::Context, target: FileHandle) {
		let image = self.image.clone();
		self.start_job(ctx, ZIP_JOB, move |progress, cancel| async move {
			let result = async {
				progress.set_status("Listing");
				let items = extract::collect(&image, resolve(&image, None).await?).await?;
				extract::to_zip(&image, &items, &target, &progress, &cancel).await
			};
			JobOutput::Copied(result.await)
		});
	}

	pub fn extract_all(&mut self, ctx: &egui::Context) {
		if self.is_busy() {
			return;
		}
		self.folder_purpose = Some(FolderPurpose::Extract(Selection::All));
		self.picking_folder.set(crate::io::pick_folder(ctx, FolderAccess::ReadWrite));
	}

	pub fn export_zip(&mut self, ctx: &egui::Context) {
		if self.is_busy() {
			return;
		}
		let stem = file_stem(&self.name);
		self.file_purpose = Some(FilePurpose::Zip);
		self.picking_file.set(crate::io::create_file(ctx, format!("{stem}.zip")));
	}

	fn extract(&mut self, ctx: &egui::Context, paths: Vec<String>) {
		if self.is_busy() {
			return;
		}
		let entries: Vec<DirectoryEntry> = paths.iter().filter_map(|path| self.entries.get(path).cloned()).collect();
		match entries.as_slice() {
			[] => {}
			[entry] if !entry.is_directory() => {
				let name = display_name(&entry.name);
				self.file_purpose = Some(FilePurpose::Extract(Item { path: name.clone(), entry: entry.clone() }));
				self.picking_file.set(crate::io::create_file(ctx, name));
			}
			_ => {
				self.folder_purpose = Some(FolderPurpose::Extract(Selection::Entries(entries)));
				self.picking_folder.set(crate::io::pick_folder(ctx, FolderAccess::ReadWrite));
			}
		}
	}

	fn convert(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if self.is_busy() {
			return;
		}
		let (Some(title), Some(folder)) = (self.title().cloned(), self.convert.folder.clone()) else {
			return;
		};
		let signer = match cx.settings.keyvault.console_signer() {
			Ok(key) => xcontent::PackageSigner::Console(Box::new(key)),
			Err(error) => {
				cx.notify.error(format!("Cannot sign the package: {error}"));
				return;
			}
		};
		let options = GodOptions {
			folder,
			display_name: self.convert.display_name.trim().to_owned(),
			trim: self.convert.trim,
			verify: self.convert.verify,
		};
		let image = self.image.clone();
		self.convert.outcome = None;
		self.start_job(ctx, "Converting", move |progress, cancel| async move {
			JobOutput::Converted(god::convert(image, title, options, signer, progress, cancel).await)
		});
	}

	/// Opens the file at `path` in a tab, read where it lies in the image.
	fn open_entry(&self, path: &str, kind: Option<ToolKind>, cx: &mut ToolContext<'_>) {
		let Some(entry) = self.entries.get(path).filter(|entry| !entry.is_directory()) else {
			return;
		};
		let Ok(range) = self.image.volume.image_range(entry.extent) else {
			cx.notify.error(format!("{path} lies outside the image"));
			return;
		};
		let file = disc_file(self.image.file.clone(), path.to_owned(), range);
		match kind {
			Some(kind) => cx.open_file_in(kind, file),
			None => cx.open_file(file),
		}
	}

	pub fn ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		self.poll(ui.ctx(), cx);

		self.toolbar(ui);
		self.job_bar(ui);
		match self.section {
			Section::Info => {
				egui::ScrollArea::vertical().id_salt("disc_info_scroll").auto_shrink(false).show(ui, |ui| {
					page(ui, |ui| self.info(ui, cx));
				});
			}
			Section::Files => self.files(ui, cx),
			Section::Convert => {
				egui::ScrollArea::vertical().id_salt("disc_convert_scroll").auto_shrink(false).show(ui, |ui| {
					page(ui, |ui| self.convert_section(ui, cx));
				});
			}
		}
	}

	fn toolbar(&mut self, ui: &mut Ui) {
		let busy = self.is_busy();
		crate::widgets::common::toolbar(ui, |ui| {
			for (section, label) in
				[(Section::Info, "Info"), (Section::Files, "Files"), (Section::Convert, "Games on Demand")]
			{
				ui.selectable_value(&mut self.section, section, label);
			}
			ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
				if ui.add_enabled(!busy, egui::Button::new(format!("{}  Export as zip", icons::FILE_ZIP))).clicked() {
					self.export_zip(ui.ctx());
				}
				if ui
					.add_enabled(!busy, egui::Button::new(format!("{}  Extract all", icons::DOWNLOAD_SIMPLE)))
					.clicked()
				{
					self.extract_all(ui.ctx());
				}
				if self.picking_folder.is_running() || self.picking_file.is_running() || self.saving.is_running() {
					ui.spinner();
				}
			});
		});
	}

	fn job_bar(&mut self, ui: &mut Ui) {
		let Some(job) = &mut self.job else {
			return;
		};
		let colors = theme::colors(ui);
		let progress = job.task.progress().clone();
		let (done, total) = progress.counts();
		let status = progress.status();
		let speed = job.speed();
		let mut cancel = false;
		egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 6)).show(ui, |ui| {
			ui.horizontal(|ui| {
				ui.spinner();
				ui.label(RichText::new(job.label).strong().color(colors.strong));
				ui.add(egui::Label::new(RichText::new(&status).color(colors.dim)).truncate());
				ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
					if ui.button("Cancel").clicked() {
						cancel = true;
					}
					if let Some(total) = total.filter(|total| *total > 0) {
						if let Some(speed) = speed {
							let remaining = total.saturating_sub(done) as f64 / speed.max(1.0);
							ui.label(RichText::new(format_eta(remaining)).monospace().color(colors.dim))
								.on_hover_text("Time left");
							ui.label(
								RichText::new(format!("{}/s", format_size(speed as u64))).monospace().color(colors.dim),
							);
						}
						let text = format!("{} of {}", format_size(done), format_size(total));
						let fraction = (done as f64 / total as f64).clamp(0.0, 1.0) as f32;
						ui.add(
							egui::ProgressBar::new(fraction).desired_width(260.0).text(RichText::new(text).size(11.0)),
						);
					}
				});
			});
		});
		ui.separator();
		if cancel {
			job.cancel.cancel();
		}
	}

	fn info(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let wide = ui.available_width() >= 900.0;
		if wide {
			ui.columns(2, |columns| {
				self.title_card(&mut columns[0], cx);
				self.disc_card(&mut columns[1]);
			});
		} else {
			self.title_card(ui, cx);
			ui.add_space(10.0);
			self.disc_card(ui);
		}
	}

	fn title_card(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let colors = theme::colors(ui);
		let title = match &self.title {
			Ok(Some(title)) => title.clone(),
			Ok(None) => {
				card(ui, Some("Title"), |ui| {
					ui.label(RichText::new("No default.xex or default.xbe in the root folder").color(colors.dim));
				});
				return;
			}
			Err(error) => {
				let error = error.clone();
				card(ui, Some("Title"), |ui| {
					ui.add(egui::Label::new(RichText::new(error).color(colors.error)).wrap());
				});
				return;
			}
		};

		let mut open_executable = false;
		let mut save_image = false;
		card(ui, Some("Title"), |ui| {
			ui.horizontal_top(|ui| {
				if let Some(image) = &title.image {
					match self.texture(ui.ctx(), &title, image) {
						Some(Ok((texture, pixels))) => {
							let source = egui::ImageSource::Texture((texture.id(), egui::vec2(64.0, 64.0)).into());
							if crate::widgets::copy::image(
								ui,
								source,
								Some(pixels),
								egui::vec2(64.0, 64.0),
								&[ImageAction::Save],
							) == Some(ImageAction::Save)
							{
								save_image = true;
							}
						}
						Some(Err(error)) => {
							ui.label(RichText::new(icons::IMAGE_BROKEN).size(40.0).color(colors.dim))
								.on_hover_text(error.clone());
						}
						None => {}
					}
					ui.add_space(8.0);
				}
				ui.vertical(|ui| {
					PropertyGrid::show(ui, "disc_title", |grid| {
						match &title.name {
							Some(name) => grid.text("Name", name.clone()),
							None if self.spa.is_running() => {
								grid.row("Name", |ui| {
									ui.spinner();
								});
							}
							None => grid.optional("Name", None::<String>),
						}
						grid.mono("Title ID", format!("{:08X}", title.title_id.0));
						if let Some(media_id) = title.media_id {
							grid.mono("Media ID", format!("{:08X}", media_id.0));
						}
						grid.text("Version", title.version.to_string());
						if let Some(base_version) = title.base_version {
							grid.text("Base version", base_version.to_string());
						}
						grid.text("Disc", format!("{} of {}", title.disc_number, title.disc_count));
						grid.row("Executable", |ui| {
							ui.label(RichText::new(title.executable.file_name()).monospace());
							if title.executable == Executable::Xex
								&& ui
									.small_button(format!("{}  Open", icons::ARROW_SQUARE_OUT))
									.on_hover_text("Open in Executable")
									.clicked()
							{
								open_executable = true;
							}
						});
					});
				});
			});
		});

		if open_executable && let Some(path) = self.executable_path.clone() {
			self.open_entry(&path, Some(ToolKind::Xex), cx);
		}
		if save_image && let Some(image) = &title.image {
			let task = crate::io::save_file(ui.ctx(), format!("{:08X}.png", title.title_id.0), image.clone());
			self.saving.set(task);
		}
	}

	fn texture(
		&mut self,
		ctx: &egui::Context,
		title: &TitleInfo,
		png: &[u8],
	) -> Option<&Result<(egui::TextureHandle, egui::ColorImage), String>> {
		if self.texture.is_none() {
			let decoded = image::load_from_memory(png).map_err(|error| error.to_string()).map(|decoded| {
				let rgba = decoded.to_rgba8();
				let size = [rgba.width() as usize, rgba.height() as usize];
				let pixels = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
				let texture = ctx.load_texture(
					format!("disc_title_{:08X}", title.title_id.0),
					pixels.clone(),
					egui::TextureOptions::LINEAR,
				);
				(texture, pixels)
			});
			self.texture = Some(decoded);
		}

		self.texture.as_ref()
	}

	fn disc_card(&self, ui: &mut Ui) {
		let volume = &self.image.volume;
		card(ui, Some("Disc"), |ui| {
			PropertyGrid::show(ui, "disc_volume", |grid| {
				grid.text("Layout", layout_name(volume.layout()));
				grid.mono("Partition offset", format!("{:#X}", volume.layout().partition_offset()));
				grid.text(
					"Partition size",
					format!("{} ({} sectors)", format_size(self.image.partition_len()), volume.sector_count()),
				);
				grid.text("Image size", format_size(self.image.len));
				grid.optional("Created", creation_time(volume.creation_time()));
				grid.mono(
					"Root table",
					format!(
						"sector {:#X}, {:#X} bytes",
						volume.root_directory().sector.0,
						volume.root_directory().size
					),
				);
				match &self.usage {
					Some(Ok(usage)) => {
						let share = usage.used as f64 / self.image.partition_len().max(1) as f64 * 100.0;
						grid.text("Used", format!("{} ({share:.0}%)", format_size(usage.used)));
						grid.text("Contents", format!("{} files in {} folders", usage.files, usage.folders));
					}
					Some(Err(error)) => grid.status("Contents", false, error.clone()),
					None => {
						grid.row("Used", |ui| {
							ui.spinner();
						});
					}
				}
			});
		});
	}

	fn files(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let config = ExplorerConfig {
			can_extract: !self.is_busy(),
			detail_column: Some("Sector"),
			menu: FILE_MENU,
			..ExplorerConfig::default()
		};
		let actions = egui::Frame::new()
			.inner_margin(egui::Margin::symmetric(10, 4))
			.show(ui, |ui| self.explorer.show(ui, &self.cache, &config))
			.inner;
		for action in actions {
			match action {
				ExplorerAction::Load(dir) => self.load(ui.ctx(), dir),
				ExplorerAction::Open(path) => {
					let kind = self
						.entries
						.get(&path)
						.is_some_and(|entry| display_name(&entry.name).to_ascii_lowercase().ends_with(".xex"))
						.then_some(ToolKind::Xex);
					self.open_entry(&path, kind, cx);
				}
				ExplorerAction::Extract(paths) => self.extract(ui.ctx(), paths),
				ExplorerAction::Custom { id, path } if id == OPEN_IN_EXECUTABLE.id => {
					self.open_entry(&path, Some(ToolKind::Xex), cx)
				}
				ExplorerAction::Custom { id, path } if id == COPY_SECTOR.id => {
					if let Some(entry) = self.entries.get(&path) {
						ui.ctx().copy_text(format!("{:#X}", entry.extent.sector.0));
					}
				}
				_ => {}
			}
		}
	}

	fn load(&mut self, ctx: &egui::Context, dir: String) {
		let extent = if dir.is_empty() {
			self.image.volume.root_directory()
		} else {
			match self.entries.get(&dir) {
				Some(entry) if entry.is_directory() => entry.extent,
				_ => return,
			}
		};
		self.cache.set(dir.clone(), DirState::Loading);
		let image = self.image.clone();
		self.loads.push(Task::spawn(ctx, async move {
			let result = image.read_dir(extent).await.map_err(|error| error.to_string());
			(dir, result)
		}));
	}

	fn convert_section(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let colors = theme::colors(ui);
		let Some(title) = self.title().cloned() else {
			card(ui, Some("Games on Demand"), |ui| {
				ui.label(RichText::new("Converting needs the title's default.xex or default.xbe").color(colors.dim));
			});
			return;
		};
		let paths = GodPaths::of(&title);
		let stored = match (&self.usage, self.convert.trim) {
			(_, false) => Some(self.image.partition_len()),
			(Some(Ok(usage)), true) => Some(usage.used.min(self.image.partition_len())),
			_ => None,
		};
		let mut choose_folder = false;
		let mut start = false;
		let busy = self.is_busy();

		card(ui, Some("Games on Demand"), |ui| {
			PropertyGrid::show(ui, "disc_god", |grid| {
				grid.row("Output folder", |ui| {
					match &self.convert.folder {
						Some(folder) => ui.label(RichText::new(folder_location(folder)).monospace()),
						None => ui.label(RichText::new("None").color(colors.dim)),
					};
					if ui.add_enabled(!busy, egui::Button::new(format!("{}  Choose", icons::FOLDER_OPEN))).clicked() {
						choose_folder = true;
					}
				});
				grid.row("Name", |ui| {
					ui.add_enabled(
						!busy,
						egui::TextEdit::singleline(&mut self.convert.display_name).desired_width(320.0).char_limit(127),
					);
				});
				grid.row("Trim", |ui| {
					ui.add_enabled(
						!busy,
						egui::Checkbox::new(&mut self.convert.trim, "Leave out the unused end of the partition"),
					);
				});
				grid.row("Check", |ui| {
					ui.add_enabled(
						!busy,
						egui::Checkbox::new(&mut self.convert.verify, "Read back the package and check its hashes"),
					);
				});
				grid.text("Signature", format!("CON, keyvault {}", cx.settings.keyvault.label()));
				grid.mono("Header", paths.header.clone());
				match stored {
					Some(stored) => {
						let blocks = stored.div_ceil(svod::layout::BLOCK_SIZE);
						let files = blocks.div_ceil(svod::layout::DATA_BLOCK_CAPACITY);
						let data_files =
							if files == 1 { "1 data file".to_owned() } else { format!("{files} data files") };
						grid.text("Data", format!("{data_files}, {} of image", format_size(stored)));
					}
					None => {
						grid.row("Data", |ui| {
							ui.spinner();
						});
					}
				}
			});
			ui.add_space(8.0);
			ui.horizontal(|ui| {
				let ready = self.convert.folder.is_some() && !self.convert.display_name.trim().is_empty() && !busy;
				let button = ui.add_enabled(ready, egui::Button::new(format!("{}  Convert", icons::DISC)));
				if self.convert.folder.is_none() {
					button.on_disabled_hover_text("Choose an output folder");
				} else if button.clicked() {
					start = true;
				}
			});
		});

		if let Some(outcome) = self.convert.outcome.clone() {
			ui.add_space(10.0);
			let mut open_header = false;
			card(ui, Some("Last conversion"), |ui| {
				PropertyGrid::show(ui, "disc_god_outcome", |grid| {
					grid.mono("Header", outcome.paths.header.clone());
					let data_files = if outcome.data_files == 1 {
						"1 data file".to_owned()
					} else {
						format!("{} data files", outcome.data_files)
					};
					grid.text("Data", format!("{data_files}, {}", format_size(outcome.bytes)));
					grid.text("Image stored", format_size(outcome.image_len));
					grid.mono("Root hash", outcome.root_hash.to_string());
					if outcome.verified {
						grid.status("Check", true, "Header signature and hash tree match");
					} else {
						grid.optional("Check", None::<String>);
					}
				});
				ui.add_space(6.0);
				if tool_button(ui, icons::PACKAGE, "Open header in Package").clicked() {
					open_header = true;
				}
			});
			if open_header {
				cx.open_file_in(ToolKind::XContent, outcome.header.clone());
			}
		}

		if choose_folder {
			self.folder_purpose = Some(FolderPurpose::GodOutput);
			self.picking_folder.set(crate::io::pick_folder(ui.ctx(), FolderAccess::ReadWrite));
		}
		if start {
			self.convert(ui.ctx(), cx);
		}
	}
}

/// Root entries for `roots`, or the whole root folder for `None`.
async fn resolve(image: &DiscImage, roots: Option<Vec<DirectoryEntry>>) -> Result<Vec<DirectoryEntry>, ExtractError> {
	match roots {
		Some(roots) => Ok(roots),
		None => Ok(image.read_dir(image.volume.root_directory()).await?),
	}
}

fn file_stem(name: &str) -> &str {
	name.rsplit_once('.').map_or(name, |(stem, _)| stem)
}

fn layout_name(layout: DiscLayout) -> &'static str {
	match layout {
		DiscLayout::GamePartition => "Game partition only",
		DiscLayout::Xgd1 => "XGD1 (Xbox)",
		DiscLayout::Xgd2 => "XGD2 (Xbox 360)",
		DiscLayout::Xgd3 => "XGD3 (Xbox 360)",
	}
}

fn creation_time(time: gdf::FileTime) -> Option<String> {
	const INTERVALS_PER_SECOND: u64 = 10_000_000;
	const SECONDS_FROM_1601_TO_1970: i64 = 11_644_473_600;

	if time.0 == 0 {
		return None;
	}
	let seconds = (time.0 / INTERVALS_PER_SECOND) as i64 - SECONDS_FROM_1601_TO_1970;
	let timestamp = jiff::Timestamp::from_second(seconds).ok()?;

	Some(timestamp.strftime("%Y-%m-%d %H:%M UTC").to_string())
}

/// Where a folder is, for display: its path on the desktop, its name in the browser.
fn folder_location(folder: &FolderHandle) -> String {
	#[cfg(not(target_arch = "wasm32"))]
	return folder.path().display().to_string();

	#[cfg(target_arch = "wasm32")]
	return folder.name();
}

/// `seconds` as `h:mm:ss`, or `m:ss` under an hour.
fn format_eta(seconds: f64) -> String {
	let total = seconds.round() as u64;
	let (hours, minutes, seconds) = (total / 3600, total / 60 % 60, total % 60);
	if hours > 0 { format!("{hours}:{minutes:02}:{seconds:02}") } else { format!("{minutes}:{seconds:02}") }
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn creation_times_read_as_utc() {
		assert_eq!(creation_time(gdf::FileTime(0x01C8_0000_0000_0000)).as_deref(), Some("2007-09-26 05:42 UTC"));
		assert_eq!(creation_time(gdf::FileTime(0)), None);
	}

	#[test]
	fn time_left_reads_as_minutes_or_hours() {
		assert_eq!(format_eta(75.4), "1:15");
		assert_eq!(format_eta(3725.0), "1:02:05");
	}
}
