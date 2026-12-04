//! An open package: the header, the file system and the volume views, the staged changes, and
//! the commit that rehashes, signs and saves them. Checking the package and committing it run
//! as offloaded jobs; the tab keeps the opened package for browsing and staging.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use egui::Align;
use egui::Layout;
use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;
use stfs::StfsFormat;
use xcontent::Package;
use xcontent::RequiredMetadata;
use xenon_io::SharedBytes;

use crate::io::FileFilter;
use crate::io::FileHandle;
use crate::io::FolderHandle;
use crate::io::MemoryFile;
use crate::io::OutputFile;
use crate::io::SaveOutcome;
use crate::tasks::OffloadError;
use crate::tasks::Progress;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::tasks::offload;
use crate::theme;
use crate::tools::Dropped;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::tools::xcontent::XContentSettings;
use crate::tools::xcontent::drive::Pacer;
use crate::tools::xcontent::header::HeaderAction;
use crate::tools::xcontent::header::HeaderChecks;
use crate::tools::xcontent::header::HeaderEditor;
use crate::tools::xcontent::header::HeaderForm;
use crate::tools::xcontent::header::HeaderInfo;
use crate::tools::xcontent::header::ImageKind;
use crate::tools::xcontent::header::prepare_image;
use crate::tools::xcontent::inspect::StfsInspector;
use crate::tools::xcontent::inspect::SvodInspector;
use crate::tools::xcontent::jobs;
use crate::tools::xcontent::jobs::AnalysisReport;
use crate::tools::xcontent::jobs::CommitJob;
use crate::tools::xcontent::jobs::CommitReport;
use crate::tools::xcontent::jobs::FileOp;
use crate::tools::xcontent::jobs::HeaderEdit;
use crate::tools::xcontent::jobs::JobError;
use crate::tools::xcontent::jobs::SignerSpec;
use crate::tools::xcontent::linked;
use crate::tools::xcontent::linked::Inbox;
use crate::tools::xcontent::signing::FormatChoice;
use crate::tools::xcontent::signing::SignatureChoice;
use crate::tools::xcontent::signing::StrongKeyChoice;
use crate::tools::xcontent::volume::FsError;
use crate::tools::xcontent::volume::Reader;
use crate::tools::xcontent::volume::Save;
use crate::tools::xcontent::volume::StfsMap;
use crate::tools::xcontent::volume::StfsVolume;
use crate::tools::xcontent::volume::SvodMap;
use crate::tools::xcontent::volume::Volume;
use crate::tools::xcontent::volume::relative_to;
use crate::tools::xcontent::volume::stamp_new;
use crate::widgets::common::card;
use crate::widgets::common::format_size;
use crate::widgets::common::overflow_menu;
use crate::widgets::common::page;
use crate::widgets::common::progress_view;
use crate::widgets::common::quiet_button;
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
use crate::widgets::props::InfoView;

const IMAGE_FILTERS: &[FileFilter] = &[FileFilter { name: "Images", extensions: &["png", "jpg", "jpeg"] }];

const OPEN_IN_EXECUTABLE: ExplorerMenuItem = ExplorerMenuItem {
	id: "xcontent.open_in_executable",
	icon: icons::GEAR_SIX,
	label: "Open in Executable",
	applies: is_xex,
};
const REPLACE: ExplorerMenuItem =
	ExplorerMenuItem { id: "xcontent.replace", icon: icons::SWAP, label: "Replace", applies: is_file };
const FILE_MENU: &[ExplorerMenuItem] = &[OPEN_IN_EXECUTABLE, REPLACE];

fn is_file(entry: &ExplorerEntry) -> bool {
	!entry.is_dir
}

fn is_xex(entry: &ExplorerEntry) -> bool {
	!entry.is_dir && entry.name.to_ascii_lowercase().ends_with(".xex")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
	Header,
	Files,
	Advanced,
}

type JobTask<T> = Task<Result<Result<T, JobError>, OffloadError>>;

/// A commit on its way: gathering its input, then rehashing and signing in a job.
enum CommitStage {
	Preparing(Task<io::Result<CommitJob>>),
	Committing(JobTask<CommitReport>),
}

enum Inspector {
	Stfs(StfsInspector),
	Svod(SvodInspector),
}

/// A file or folder to add to the package, relative to the folder it goes in.
struct ImportItem {
	path: String,
	/// `None` for a folder.
	contents: Option<Vec<u8>>,
}

/// Why files are read out of the package.
enum Extraction {
	/// Save them; a single file is saved under its name, more as a folder or archive.
	Save { single: bool },
	/// Open the file at `path` in a tab, saving back here: in the tool `kind`, or the tool
	/// that handles it.
	Open { path: String, kind: Option<ToolKind> },
}

struct Extracted {
	purpose: Extraction,
	files: Vec<OutputFile>,
}

/// What a save was for, to report its outcome.
enum SaveKind {
	Extract,
	Image,
	/// The committed package; kept to save again when the save does not complete.
	Package(Save),
}

pub struct Document {
	pub file: Option<FileHandle>,
	pub name: String,
	volume: Volume,
	commit: Option<CommitStage>,
	/// The committed header; `None` for a new package.
	info: Option<HeaderInfo>,
	analyzing: Option<JobTask<AnalysisReport>>,
	/// Why the analysis job failed.
	analysis_error: Option<String>,
	stfs_map: Option<StfsMap>,
	svod_map: Option<SvodMap>,
	header: HeaderEditor,
	cache: DirCache,
	explorer: Explorer,
	/// Staged file changes, replayed by the commit.
	ops: Vec<FileOp>,
	/// Staged file changes, for the commit report.
	log: Vec<String>,
	/// What the last commit changed.
	report: Option<Vec<String>>,
	pub section: Section,
	pub signature: SignatureChoice,
	inspector: Option<Inspector>,
	/// The committed package when its save was cancelled or failed.
	unsaved: Option<Save>,
	/// The console ID the keyvault signs as, or why it cannot sign, for the keyvault named.
	console_signer: Option<(String, Result<String, String>)>,

	picking_image: TaskSlot<Option<FileHandle>>,
	image_target: ImageKind,
	reading_image: TaskSlot<(ImageKind, io::Result<Vec<u8>>)>,
	picking_files: TaskSlot<Vec<FileHandle>>,
	picking_folder: TaskSlot<io::Result<Option<FolderHandle>>>,
	picking_replacement: TaskSlot<Option<FileHandle>>,
	import_dir: String,
	replace_target: Option<String>,
	importing: TaskSlot<(String, io::Result<Vec<ImportItem>>)>,
	extracting: TaskSlot<Result<Extracted, FsError>>,
	saves: Vec<(SaveKind, Task<io::Result<SaveOutcome>>)>,
	picking_key: TaskSlot<Option<FileHandle>>,
	reading_key: TaskSlot<(String, io::Result<Vec<u8>>)>,
	/// Files dropped on a folder, added on the next frame.
	dropped: Option<(String, Vec<FileHandle>, Vec<FolderHandle>)>,
	/// The analysis job starts on the next frame, which has the egui context.
	analyze_next: bool,
	/// Files of this package saved from other tabs, staged when no commit is under way.
	inbox: Arc<Inbox>,
	/// An image dropped on an image slot, read on the next frame.
	dropped_image: Option<(ImageKind, FileHandle)>,
}

impl Document {
	fn new(
		file: Option<FileHandle>,
		name: String,
		volume: Volume,
		form: HeaderForm,
		signature: SignatureChoice,
	) -> Self {
		let info = file.as_ref().and_then(|_| HeaderInfo::new(volume.header()).ok());
		let svod_map = volume.svod_map();
		let analyze_next = volume.analyze_job().is_some();
		let mut document = Self {
			file,
			name,
			volume,
			commit: None,
			info,
			analyzing: None,
			analysis_error: None,
			stfs_map: None,
			svod_map,
			header: HeaderEditor::new(form),
			cache: DirCache::new(),
			explorer: Explorer::new("xcontent_files"),
			ops: Vec::new(),
			log: Vec::new(),
			report: None,
			section: Section::Header,
			signature,
			inspector: None,
			unsaved: None,
			console_signer: None,
			picking_image: TaskSlot::new(),
			image_target: ImageKind::Package,
			reading_image: TaskSlot::new(),
			picking_files: TaskSlot::new(),
			picking_folder: TaskSlot::new(),
			picking_replacement: TaskSlot::new(),
			import_dir: String::new(),
			replace_target: None,
			importing: TaskSlot::new(),
			extracting: TaskSlot::new(),
			saves: Vec::new(),
			picking_key: TaskSlot::new(),
			reading_key: TaskSlot::new(),
			dropped: None,
			analyze_next,
			inbox: Arc::default(),
			dropped_image: None,
		};
		document.refresh_files();

		document
	}

	/// An opened package.
	pub fn opened(file: FileHandle, volume: Volume) -> Result<Self, xcontent::XContentError> {
		let header = volume.header().header()?;
		let form = HeaderForm::from_header(&header);
		let signature = SignatureChoice::of(header.signature_type);

		Ok(Self::new(Some(file.clone()), file.name(), volume, form, signature))
	}

	/// A new STFS package with `required` set, not yet saved.
	pub fn new_package(
		required: &RequiredMetadata,
		signature: SignatureChoice,
	) -> Result<Self, xcontent::XContentError> {
		let mut package = Package::new(required)?;
		stamp_new(&mut package);
		let volume = Volume::Stfs(StfsVolume {
			bytes: Arc::from(Vec::new()),
			package,
			format: FormatChoice::Auto,
			compact: false,
		});

		Ok(Self::new(None, "New package".to_owned(), volume, HeaderForm::new_package(required), signature))
	}

	/// A commit is under way, or its result is still being written. Committing again or staging
	/// more changes then could race with that write.
	pub fn is_busy(&self) -> bool {
		self.commit.is_some() || self.saving_package()
	}

	fn saving_package(&self) -> bool {
		self.saves.iter().any(|(kind, _)| matches!(kind, SaveKind::Package(_)))
	}

	/// The volume, when no commit or package save is under way.
	fn volume(&self) -> Option<&Volume> {
		(!self.is_busy()).then_some(&self.volume)
	}

	fn volume_mut(&mut self) -> Option<&mut Volume> {
		(!self.is_busy()).then_some(&mut self.volume)
	}

	fn pending_changes(&self) -> usize {
		self.header.form.changes(&self.header.base).len() + self.log.len()
	}

	/// Staged edits, edits on their way in (imports, images, files saved from other tabs), or a
	/// commit that has not been written anywhere yet.
	pub(crate) fn has_unsaved_changes(&self) -> bool {
		let staging = self.dropped.is_some()
			|| self.importing.is_running()
			|| self.dropped_image.is_some()
			|| self.reading_image.is_running();

		!self.ops.is_empty()
			|| !self.header.form.changes(&self.header.base).is_empty()
			|| !self.inbox.is_empty()
			|| staging
			|| self.unsaved.is_some()
			|| self.saving_package()
	}

	fn start_analysis(&mut self, ctx: &egui::Context) {
		self.analysis_error = None;
		if let Some(job) = self.volume.analyze_job() {
			self.analyzing = Some(offload(ctx, job, jobs::analyze));
		}
	}

	fn finish_analysis(
		&mut self,
		result: Result<Result<AnalysisReport, JobError>, OffloadError>,
		cx: &mut ToolContext<'_>,
	) {
		let report = match result {
			Ok(Ok(report)) => report,
			Ok(Err(error)) => return self.analysis_failed(error.to_string(), cx),
			Err(error) => return self.analysis_failed(error.to_string(), cx),
		};

		if let Some(info) = &mut self.info {
			info.checks = Some(Ok(HeaderChecks {
				signature: report.signature,
				content_id_valid: report.content_id_valid,
				header_hash: report.header_hash,
			}));
		}
		if let (Some(stfs), Volume::Stfs(volume)) = (report.stfs, &self.volume) {
			self.stfs_map = Some(StfsMap::new(stfs, &volume.package.filesystem()));
		}
		self.refresh_files();
	}

	fn analysis_failed(&mut self, error: String, cx: &mut ToolContext<'_>) {
		cx.notify.error(format!("Cannot check {}: {error}", self.name));
		if let Some(info) = &mut self.info {
			info.checks = Some(Err(error.clone()));
		}
		self.analysis_error = Some(error);
	}

	/// Lists the file system again after a change.
	fn refresh_files(&mut self) {
		let Some(volume) = self.volume() else {
			return;
		};

		let entries = volume.entries(self.stfs_map.as_ref());
		let mut dirs: HashMap<String, Vec<ExplorerEntry>> = HashMap::new();
		dirs.insert(String::new(), Vec::new());
		for entry in entries {
			if entry.is_dir {
				dirs.entry(entry.path.clone()).or_default();
			}
			dirs.entry(entry.parent().to_owned()).or_default().push(entry);
		}
		self.cache.clear();
		for (dir, entries) in dirs {
			self.cache.set(dir, DirState::Ready(entries));
		}
	}

	pub fn ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		self.poll(ui.ctx(), cx);

		match &self.commit {
			Some(CommitStage::Preparing(_)) => return progress_view(ui, "Reading the data file", None),
			Some(CommitStage::Committing(_)) => return progress_view(ui, "Rehashing and signing", None),
			None => {}
		}

		ui.add_enabled_ui(!self.saving_package(), |ui| {
			self.bar(ui, cx);
			match self.section {
				Section::Header => {
					egui::ScrollArea::vertical().id_salt("xcontent_header_scroll").auto_shrink(false).show(ui, |ui| {
						page(ui, |ui| self.header_section(ui, cx));
					});
				}
				Section::Files => self.files_section(ui, cx),
				Section::Advanced => self.advanced_section(ui),
			}
		});
	}

	/// The view tabs, the file actions of the file view, and the commit controls.
	fn bar(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		const SECTIONS: &[(Section, &str)] =
			&[(Section::Header, "Header"), (Section::Files, "Files"), (Section::Advanced, "Advanced")];

		let colors = theme::colors(ui);
		let files = self.section == Section::Files;
		let mut section = self.section;
		view_bar(ui, &mut section, SECTIONS, |ui| {
			if files {
				self.file_actions(ui);
			}
			if self.extracting.is_running() || self.importing.is_running() || !self.saves.is_empty() {
				ui.spinner();
			}

			ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
				let label = if self.file.is_none() { "Save" } else { "Rehash and resign" };
				if tool_button(ui, icons::SEAL_CHECK, label).clicked() {
					self.commit(ui.ctx(), cx);
				}
				egui::ComboBox::from_id_salt("xcontent_signature")
					.width(64.0)
					.selected_text(self.signature.label())
					.show_ui(ui, |ui| {
						for choice in SignatureChoice::ALL {
							ui.selectable_value(&mut self.signature, choice, choice.label());
						}
					})
					.response
					.on_hover_text("Sign as");
				self.commit_options(ui, cx);
				if self.unsaved.is_some()
					&& quiet_button(ui, icons::FLOPPY_DISK, "Save")
						.on_hover_text("The last commit was not saved")
						.clicked()
				{
					self.save_again(ui.ctx());
				}
				let pending = self.pending_changes();
				if pending > 0 {
					ui.label(RichText::new(format!("{pending} pending")).color(colors.warn));
				}
			});
		});
		if section != self.section {
			self.section = section;
			ui.ctx().request_repaint();
		}
	}

	/// The rarely changed options of the next commit: the STFS format and the LIVE and PIRS key.
	fn commit_options(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let mut pick_key = false;
		let strong = &mut cx.settings.xcontent.strong_key;
		let volume = self.volume_mut();
		overflow_menu(ui, |ui| {
			if let Some(Volume::Stfs(volume)) = volume {
				ui.menu_button("STFS format", |ui| {
					for format in FormatChoice::ALL {
						ui.radio_value(&mut volume.format, format, format.label());
					}
				});
				ui.checkbox(&mut volume.compact, "Compact").on_hover_text("Drop the free blocks of a read-only volume");
				ui.separator();
			}
			ui.menu_button("LIVE and PIRS key", |ui| pick_key = strong_key_items(ui, strong));
		});

		if pick_key {
			self.picking_key.set(crate::io::pick_file(ui.ctx(), &[]));
		}
	}

	/// The file actions the explorer's own toolbar and context menu do not offer.
	fn file_actions(&mut self, ui: &mut Ui) {
		if quiet_button(ui, icons::FOLDER_SIMPLE_PLUS, "Import folder").clicked() {
			self.add_folder(ui.ctx());
		}
		if quiet_button(ui, icons::DOWNLOAD_SIMPLE, "Extract all").clicked() {
			self.extract_all(ui.ctx());
		}
	}

	fn header_section(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		if let Some(lines) = &self.report {
			let mut dismissed = false;
			card(ui, Some("Last commit"), |ui| {
				for line in lines {
					ui.label(line);
				}
				dismissed = ui.horizontal(|ui| quiet_button(ui, icons::X, "Dismiss").clicked()).inner;
			});
			if dismissed {
				self.report = None;
			}
		}

		let mut actions = Vec::new();
		let wide = ui.available_width() >= 1100.0;
		if wide {
			ui.columns(2, |columns| {
				actions = self.header.edit(&mut columns[0], &mut cx.settings.xcontent);
				self.info(&mut columns[1], cx);
			});
		} else {
			actions = self.header.edit(ui, &mut cx.settings.xcontent);
			ui.add_space(10.0);
			self.info(ui, cx);
		}

		for action in actions {
			match action {
				HeaderAction::ReplaceImage(kind) => {
					self.image_target = kind;
					self.picking_image.set(crate::io::pick_file(ui.ctx(), IMAGE_FILTERS));
				}
				HeaderAction::ExtractImage(kind) => {
					let bytes = self.header.image(kind).to_vec();
					let task = crate::io::save_file(ui.ctx(), kind.file_name().to_owned(), bytes);
					self.track_save(SaveKind::Image, task);
				}
			}
		}
	}

	/// What the next commit signs with, and what the committed header records, in one
	/// filterable view.
	fn info(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let keyvault_label = cx.settings.keyvault.label();
		if self.console_signer.as_ref().is_none_or(|(label, _)| *label != keyvault_label) {
			let status = cx
				.settings
				.keyvault
				.console_signer()
				.map(|key| crate::widgets::common::hex_string(&key.certificate().console_id.0))
				.map_err(|error| error.to_string());
			self.console_signer = Some((keyvault_label.clone(), status));
		}

		let signature = self.signature;
		let console_key = self.console_signer.as_ref().map(|(_, status)| status);
		let format = match self.volume() {
			Some(Volume::Stfs(volume)) => Some(format_summary(volume, signature, self.file.is_some())),
			_ => None,
		};
		let strong = &mut cx.settings.xcontent.strong_key;
		let mut pick_key = false;
		InfoView::new("xcontent-info").show(ui, |view| {
			view.section("Signing", |grid| {
				grid.text("Sign as", signature.label());
				match signature {
					SignatureChoice::Con => {
						grid.text("Keyvault", keyvault_label.clone());
						match console_key {
							Some(Ok(console_id)) => grid.status("Console key", true, format!("Console {console_id}")),
							Some(Err(error)) => grid.status("Console key", false, error.clone()),
							None => {}
						}
					}
					SignatureChoice::Live | SignatureChoice::Pirs => {
						grid.row("Key", |ui| {
							let response = ui.add(egui::Label::new(strong.label()).sense(egui::Sense::click()));
							response.context_menu(|ui| pick_key = strong_key_items(ui, strong));
						});
					}
				}
				match &format {
					Some((text, true)) => grid.text("STFS format", text.clone()),
					Some((text, false)) => {
						grid.status("STFS format", false, format!("{text}: compact needs read-only"))
					}
					None => {}
				}
			});
			if let Some(info) = &self.info {
				HeaderEditor::info_sections(view, info);
			}
		});

		if pick_key {
			self.picking_key.set(crate::io::pick_file(ui.ctx(), &[]));
		}
	}

	fn files_section(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let config = ExplorerConfig {
			can_import: true,
			can_delete: true,
			can_rename: true,
			can_create_dir: true,
			can_extract: true,
			show_modified: matches!(self.volume(), Some(Volume::Stfs(_))),
			detail_column: Some(match self.volume() {
				Some(Volume::Svod(_)) => "Sector",
				_ => "Block",
			}),
			menu: FILE_MENU,
		};
		let actions = egui::Frame::new()
			.inner_margin(egui::Margin::symmetric(10, 4))
			.show(ui, |ui| self.explorer.show(ui, &self.cache, &config))
			.inner;
		for action in actions {
			self.explorer_action(ui.ctx(), action, cx);
		}
	}

	/// The folder new files go in: the selected folder, the folder of the selected file, or
	/// the root.
	fn target_dir(&self, selection: &[String]) -> String {
		let [path] = selection else {
			return String::new();
		};

		match self.volume() {
			Some(volume) if volume.is_dir(path) => path.clone(),
			_ => parent_of(path).to_owned(),
		}
	}

	fn explorer_action(&mut self, ctx: &egui::Context, action: ExplorerAction, cx: &mut ToolContext<'_>) {
		match action {
			ExplorerAction::Load(_) | ExplorerAction::Selected(_) => {}
			ExplorerAction::Custom { id, path } if id == OPEN_IN_EXECUTABLE.id => {
				self.extract(ctx, vec![path.clone()], Extraction::Open { path, kind: Some(ToolKind::Xex) });
			}
			ExplorerAction::Custom { id, path } if id == REPLACE.id => {
				self.replace_target = Some(path);
				self.picking_replacement.set(crate::io::pick_file(ctx, &[]));
			}
			ExplorerAction::Custom { .. } => {}
			ExplorerAction::Open(path) => self.extract(ctx, vec![path.clone()], Extraction::Open { path, kind: None }),
			ExplorerAction::Extract(paths) => {
				let single =
					matches!(paths.as_slice(), [path] if self.volume().is_some_and(|volume| !volume.is_dir(path)));
				self.extract(ctx, paths, Extraction::Save { single });
			}
			ExplorerAction::Delete(paths) => {
				let Some(volume) = self.volume_mut() else {
					return;
				};
				let mut deleted = Vec::new();
				let mut removed = Vec::new();
				for path in paths {
					match volume.remove_all(&path) {
						Ok(paths) => {
							removed.extend(paths.into_iter().map(|path| FileOp::Remove { path }));
							deleted.push(format!("Deleted {path}"));
						}
						Err(error) => cx.notify.error(format!("Cannot delete {path}: {error}")),
					}
				}
				self.ops.extend(removed);
				self.log.extend(deleted);
				self.refresh_files();
			}
			ExplorerAction::Rename { path, name } => {
				let to = join_path(parent_of(&path), &name);
				let Some(volume) = self.volume_mut() else {
					return;
				};
				match volume.rename(&path, &to) {
					Ok(()) => {
						self.ops.push(FileOp::Rename { from: path.clone(), to: to.clone() });
						self.log.push(format!("Renamed {path} to {to}"));
						self.refresh_files();
						self.explorer.reveal(&to);
					}
					Err(error) => cx.notify.error(format!("Cannot rename {path}: {error}")),
				}
			}
			ExplorerAction::CreateDir { parent, name } => {
				let path = join_path(&parent, &name);
				let Some(volume) = self.volume_mut() else {
					return;
				};
				match volume.create_dir(&path) {
					Ok(()) => {
						self.ops.push(FileOp::CreateDir { path: path.clone() });
						self.log.push(format!("Created folder {path}"));
						self.refresh_files();
						self.explorer.reveal(&path);
					}
					Err(error) => cx.notify.error(format!("Cannot create {path}: {error}")),
				}
			}
			ExplorerAction::Import { dir } => {
				self.import_dir = dir;
				self.picking_files.set(crate::io::pick_files(ctx, &[]));
			}
		}
	}

	fn advanced_section(&mut self, ui: &mut Ui) {
		let colors = theme::colors(ui);
		if self.file.is_none() {
			page(ui, |ui| ui.label(RichText::new("Save the package to inspect its volume").color(colors.dim)));
			return;
		}
		if matches!(self.volume, Volume::Stfs(_)) && self.stfs_map.is_none() {
			match &self.analysis_error {
				Some(error) => {
					crate::widgets::common::page(ui, |ui| {
						crate::widgets::common::error_banner(ui, &format!("Cannot check the volume: {error}"))
					});
				}
				None => progress_view(ui, "Checking the hash tree", None),
			}
			return;
		}

		let volume = &self.volume;
		let inspector = self.inspector.get_or_insert_with(|| match volume {
			Volume::Stfs(volume) => Inspector::Stfs(StfsInspector::new(Arc::clone(&volume.bytes))),
			Volume::Svod(volume) => {
				Inspector::Svod(SvodInspector::new(&volume.data, volume.package.filesystem().layout()))
			}
		});
		egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 6)).show(ui, |ui| match (inspector, volume) {
			(Inspector::Stfs(inspector), Volume::Stfs(volume)) => {
				if let Some(map) = &self.stfs_map {
					inspector.show(ui, &*volume.package.filesystem(), map);
				}
			}
			(Inspector::Svod(inspector), Volume::Svod(volume)) => {
				if let Some(map) = &self.svod_map {
					inspector.show(ui, &*volume.package.filesystem(), &volume.data, map);
				}
			}
			_ => {}
		});
	}

	/// Takes an image dropped on an image slot of the header view, or files and folders dropped
	/// on a folder of the file view, and returns what it does not take.
	pub fn drop_files(&mut self, mut dropped: Vec<Dropped>, pointer: Option<egui::Pos2>) -> Vec<Dropped> {
		if self.is_busy() {
			return dropped;
		}
		if self.section == Section::Header {
			let Some(kind) = pointer.and_then(|pointer| self.header.image_at(pointer)) else {
				return dropped;
			};
			let Some(index) = dropped.iter().position(|item| matches!(item, Dropped::File { .. })) else {
				return dropped;
			};
			if let Dropped::File { file, .. } = dropped.remove(index) {
				self.dropped_image = Some((kind, file));
			}
			return dropped;
		}
		if self.section != Section::Files {
			return dropped;
		}
		let Some(dir) = self.explorer.drop_target(&self.cache, pointer) else {
			return dropped;
		};

		let mut files = Vec::new();
		let mut folders = Vec::new();
		for item in dropped {
			match item {
				Dropped::File { file, .. } => files.push(file),
				Dropped::Folder(folder) => folders.push(folder),
			}
		}
		self.dropped = Some((dir, files, folders));

		Vec::new()
	}

	pub fn add_files(&mut self, ctx: &egui::Context) {
		self.section = Section::Files;
		self.import_dir = self.target_dir(&self.explorer.selection());
		self.picking_files.set(crate::io::pick_files(ctx, &[]));
	}

	pub fn add_folder(&mut self, ctx: &egui::Context) {
		self.section = Section::Files;
		self.import_dir = self.target_dir(&self.explorer.selection());
		self.picking_folder.set(crate::io::pick_folder(ctx, crate::io::FolderAccess::Read));
	}

	pub fn apply_id_set(&mut self, settings: &XContentSettings) -> bool {
		let Some(set) = settings.active_id_set.and_then(|index| settings.id_sets.get(index)) else {
			return false;
		};
		self.header.form.apply_id_set(set);
		self.section = Section::Header;

		true
	}

	pub fn null_ids(&mut self) {
		self.header.form.null_ids();
		self.section = Section::Header;
	}

	fn import(&mut self, ctx: &egui::Context, dir: String, files: Vec<FileHandle>, folders: Vec<FolderHandle>) {
		if files.is_empty() && folders.is_empty() {
			return;
		}

		self.importing.set(Task::spawn(ctx, async move {
			let items = read_imports(files, folders).await;
			(dir, items)
		}));
	}

	fn apply_imports(&mut self, dir: &str, items: Vec<ImportItem>, cx: &mut ToolContext<'_>) {
		let Some(volume) = self.volume_mut() else {
			return;
		};

		let mut lines = Vec::new();
		let mut ops = Vec::new();
		let mut last = None;
		for item in items {
			let target = join_path(dir, &item.path);
			let folder = match &item.contents {
				None => target.as_str(),
				Some(_) => parent_of(&target),
			};
			let created = match volume.ensure_dir(folder) {
				Ok(created) => created,
				Err(error) => {
					cx.notify.error(format!("Cannot add {target}: {error}"));
					continue;
				}
			};
			ops.extend(created.into_iter().map(|path| FileOp::CreateDir { path }));
			let Some(contents) = item.contents else {
				last = Some(target);
				continue;
			};

			let replaced = volume.exists(&target);
			let len = contents.len() as u64;
			match volume.write_file(&target, SharedBytes::from(contents.clone())) {
				Ok(()) => {
					lines.push(if replaced {
						format!("Replaced {target}")
					} else {
						format!("Added {target} ({})", format_size(len))
					});
					ops.push(FileOp::Write { path: target.clone(), contents });
					last = Some(target);
				}
				Err(error) => cx.notify.error(format!("Cannot add {target}: {error}")),
			}
		}

		let count = lines.len();
		self.ops.extend(ops);
		self.log.extend(lines);
		self.refresh_files();
		if let Some(last) = last {
			self.explorer.reveal(&last);
		}
		if count > 0 {
			let noun = if count == 1 { "file" } else { "files" };
			cx.notify.info(format!("{count} {noun} staged; Rehash and resign to write them"));
		}
	}

	pub fn extract_all(&mut self, ctx: &egui::Context) {
		let Some(volume) = self.volume() else {
			return;
		};
		let roots: Vec<String> = volume
			.entries(None)
			.into_iter()
			.filter(|entry| entry.parent().is_empty())
			.map(|entry| entry.path)
			.collect();
		self.extract(ctx, roots, Extraction::Save { single: false });
	}

	/// Reads the files at `paths`, and every file below the folders among them, off the UI
	/// thread.
	fn extract(&mut self, ctx: &egui::Context, paths: Vec<String>, purpose: Extraction) {
		let Some(volume) = self.volume() else {
			return;
		};

		let entries = volume.entries(None);
		let mut files: Vec<(String, String)> = Vec::new();
		for selected in &paths {
			let base = parent_of(selected);
			if volume.is_dir(selected) {
				let prefix = format!("{selected}/");
				for entry in entries.iter().filter(|entry| !entry.is_dir && entry.path.starts_with(&prefix)) {
					files.push((entry.path.clone(), relative_to(&entry.path, base)));
				}
			} else {
				files.push((selected.clone(), relative_to(selected, base)));
			}
		}

		let reader: Reader = volume.reader();
		self.extracting.set(Task::spawn_with_progress(ctx, Progress::new(), |progress| async move {
			let mut pacer = Pacer::new();
			let sources: Vec<String> = files.iter().map(|(source, _)| source.clone()).collect();
			let contents = reader.read(&sources, &progress, &mut pacer).await?;
			let files = files.into_iter().zip(contents).map(|((_, path), bytes)| OutputFile { path, bytes }).collect();
			Ok(Extracted { purpose, files })
		}));
	}

	pub fn commit(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if self.is_busy() {
			return;
		}
		if let Some(field) = self.header.form.invalid_field() {
			cx.notify.error(format!("{field} is not valid"));
			return;
		}

		let source = self.volume.commit_source(self.file.as_ref());
		let ops = self.ops.clone();
		let edit = HeaderEdit { form: self.header.form.clone(), base: self.header.base.clone() };
		let signer = SignerSpec {
			signature: self.signature,
			keyvault: cx.settings.keyvault.clone(),
			strong: cx.settings.xcontent.strong_key.clone(),
		};
		self.commit = Some(CommitStage::Preparing(Task::spawn(ctx, source.job(ops, edit, signer))));
	}

	fn finish_commit(&mut self, ctx: &egui::Context, committed: CommitReport, cx: &mut ToolContext<'_>) {
		let content_id = xenon_types::ContentId(committed.content_id);
		let signature = committed.signature;
		let relaid_out = committed.relaid_out;
		let (volume, save) = match self.volume.reopen(committed.output) {
			Ok(reopened) => reopened,
			Err(error) => {
				cx.notify.error(format!("The package was signed, but cannot be opened again: {error}"));
				return;
			}
		};

		let mut report = self.header.form.changes(&self.header.base);
		report.append(&mut self.log);
		match self.info.as_ref().map(|info| (info.header.content_id, SignatureChoice::of(info.header.signature_type))) {
			Some((old_id, old_signature)) => {
				if old_signature != signature {
					report.push(format!("Signature: {} -> {}", old_signature.label(), signature.label()));
				}
				if old_id != content_id {
					report.push(format!("Content ID: {old_id} -> {content_id}"));
				}
				if report.is_empty() {
					report.push(format!("Rehashed and signed as {}", signature.label()));
				}
			}
			None => report.push(format!("Signed as {}, content ID {content_id}", signature.label())),
		}
		if relaid_out {
			report.push("Volume laid out again".to_owned());
		}

		self.volume = volume;
		self.ops.clear();
		self.info = HeaderInfo::new(self.volume.header()).ok();
		if let Some(info) = &self.info {
			self.header.reset(HeaderForm::from_header(&info.header));
		}
		self.stfs_map = None;
		self.svod_map = self.volume.svod_map();
		self.inspector = None;
		self.refresh_files();
		self.start_analysis(ctx);
		self.report = Some(report);

		if self.file.is_none() {
			self.name = content_id.to_string();
		}
		#[cfg(not(target_arch = "wasm32"))]
		if matches!(save, Save::InPlace) {
			cx.notify.success(format!("Rehashed and resigned {} in place", self.name));
		}
		self.save(ctx, save);
	}

	/// Saves a commit: over the package when it can be written, as a copy otherwise.
	fn save(&mut self, ctx: &egui::Context, save: Save) {
		match &save {
			#[cfg(not(target_arch = "wasm32"))]
			Save::InPlace => {}
			Save::Package(bytes) => {
				let task = match self.file.clone().filter(FileHandle::is_writable) {
					Some(file) => {
						let bytes = Arc::clone(bytes);
						Task::spawn(ctx, async move {
							file.overwrite(&bytes).await.map(|()| SaveOutcome::Saved(file.location()))
						})
					}
					None => crate::io::save_file(ctx, self.name.clone(), bytes.to_vec()),
				};
				if self.file.is_none() {
					self.file = Some(FileHandle::Memory(MemoryFile::new(self.name.clone(), Arc::clone(bytes))));
				}
				self.track_save(SaveKind::Package(save), task);
			}
			Save::SvodCopy { header, data } => {
				let data_file = match &self.volume {
					Volume::Svod(volume) => volume.data_file.clone(),
					Volume::Stfs(_) => None,
				};
				let writable =
					self.file.clone().filter(FileHandle::is_writable).zip(data_file.filter(FileHandle::is_writable));
				let task = match writable {
					Some((header_file, data_file)) => {
						let (header, data) = (Arc::clone(header), Arc::clone(data));
						Task::spawn(ctx, overwrite_svod(header_file, header, data_file, data))
					}
					None => {
						let files = vec![
							OutputFile { path: self.name.clone(), bytes: header.to_vec() },
							OutputFile {
								path: format!("{}.data/{}", self.name, svod::DataFileIndex(0).file_name()),
								bytes: data.to_vec(),
							},
						];
						crate::io::save_files(ctx, self.name.clone(), files)
					}
				};
				self.track_save(SaveKind::Package(save), task);
			}
		}
	}

	fn save_again(&mut self, ctx: &egui::Context) {
		let Some(save) = self.unsaved.take() else {
			return;
		};
		let task = match &save {
			Save::Package(bytes) => crate::io::save_file(ctx, self.name.clone(), bytes.to_vec()),
			Save::SvodCopy { header, data } => crate::io::save_files(
				ctx,
				self.name.clone(),
				vec![
					OutputFile { path: self.name.clone(), bytes: header.to_vec() },
					OutputFile {
						path: format!("{}.data/{}", self.name, svod::DataFileIndex(0).file_name()),
						bytes: data.to_vec(),
					},
				],
			),
			#[cfg(not(target_arch = "wasm32"))]
			Save::InPlace => return,
		};
		self.track_save(SaveKind::Package(save), task);
	}

	fn track_save(&mut self, kind: SaveKind, task: Task<io::Result<SaveOutcome>>) {
		self.saves.push((kind, task));
	}

	fn poll(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if std::mem::take(&mut self.analyze_next) {
			self.start_analysis(ctx);
		}
		if let Some(result) = self.analyzing.as_mut().and_then(Task::take) {
			self.analyzing = None;
			self.finish_analysis(result, cx);
		}

		match &mut self.commit {
			Some(CommitStage::Preparing(task)) => match task.take() {
				Some(Ok(job)) => self.commit = Some(CommitStage::Committing(offload(ctx, job, jobs::commit))),
				Some(Err(error)) => {
					self.commit = None;
					cx.notify.error(format!("Cannot read the data file: {error}"));
				}
				None => {}
			},
			Some(CommitStage::Committing(task)) => match task.take() {
				Some(Ok(Ok(report))) => {
					self.commit = None;
					self.finish_commit(ctx, report, cx);
				}
				Some(Ok(Err(error))) => {
					self.commit = None;
					cx.notify.error(format!("Rehash and resign failed: {error}"));
				}
				Some(Err(error)) => {
					self.commit = None;
					cx.notify.error(format!("Rehash and resign failed: {error}"));
				}
				None => {}
			},
			None => {}
		}

		let picked = self.picking_image.poll().flatten().map(|file| (self.image_target, file));
		if let Some((kind, file)) = picked.or_else(|| self.dropped_image.take()) {
			self.reading_image.set(Task::spawn(ctx, async move { (kind, file.read_all().await) }));
		}
		if let Some((kind, result)) = self.reading_image.poll() {
			match result
				.map_err(|error| error.to_string())
				.and_then(|bytes| prepare_image(&bytes).map_err(|error| error.to_string()))
			{
				Ok(bytes) => self.header.set_image(kind, bytes),
				Err(error) => cx.notify.error(format!("Cannot use the image: {error}")),
			}
		}

		if let Some((dir, files, folders)) = self.dropped.take() {
			self.import(ctx, dir, files, folders);
		}
		if !self.is_busy() {
			for replacement in self.inbox.take() {
				let dir = parent_of(&replacement.path).to_owned();
				let path = relative_to(&replacement.path, &dir);
				self.apply_imports(&dir, vec![ImportItem { path, contents: Some(replacement.contents) }], cx);
			}
		}
		if let Some(files) = self.picking_files.poll() {
			let dir = self.import_dir.clone();
			self.import(ctx, dir, files, Vec::new());
		}
		match self.picking_folder.poll() {
			Some(Ok(Some(folder))) => {
				let dir = self.import_dir.clone();
				self.import(ctx, dir, Vec::new(), vec![folder]);
			}
			Some(Err(error)) => cx.notify.error(format!("Cannot open the folder: {error}")),
			_ => {}
		}
		if let Some(Some(file)) = self.picking_replacement.poll()
			&& let Some(target) = self.replace_target.take()
		{
			let dir = parent_of(&target).to_owned();
			let name = target.rsplit('/').next().unwrap_or(&target).to_owned();
			self.importing.set(Task::spawn(ctx, async move {
				let items =
					file.read_all().await.map(|contents| vec![ImportItem { path: name, contents: Some(contents) }]);
				(dir, items)
			}));
		}
		// Read files wait while busy: staging them now would race with the commit or its save.
		if !self.is_busy()
			&& let Some((dir, result)) = self.importing.poll()
		{
			match result {
				Ok(items) => self.apply_imports(&dir, items, cx),
				Err(error) => cx.notify.error(format!("Cannot read the files to add: {error}")),
			}
		}

		if let Some(result) = self.extracting.poll() {
			match result {
				Ok(Extracted { purpose: Extraction::Open { path, kind }, files }) => {
					for file in files {
						let handle = FileHandle::Linked(linked::package_file(
							&self.inbox,
							ctx,
							self.name.clone(),
							path.clone(),
							file.bytes,
						));
						match kind {
							Some(kind) => cx.open_file_in(kind, handle),
							None => cx.open_file(handle),
						}
					}
				}
				Ok(Extracted { purpose: Extraction::Save { single: true }, mut files }) if files.len() == 1 => {
					let file = files.remove(0);
					let task = crate::io::save_file(ctx, file.path, file.bytes);
					self.track_save(SaveKind::Extract, task);
				}
				Ok(Extracted { files, .. }) => {
					let archive = self.name.rsplit_once('.').map_or(self.name.as_str(), |(stem, _)| stem).to_owned();
					let task = crate::io::save_files(ctx, archive, files);
					self.track_save(SaveKind::Extract, task);
				}
				Err(error) => cx.notify.error(format!("Cannot read from the package: {error}")),
			}
		}

		let mut index = 0;
		while index < self.saves.len() {
			let Some(outcome) = self.saves[index].1.take() else {
				index += 1;
				continue;
			};
			let (kind, _) = self.saves.remove(index);
			match (kind, outcome) {
				(SaveKind::Package(_), Ok(SaveOutcome::Saved(place))) => {
					cx.notify.success(format!("Rehashed and resigned; saved to {place}"));
				}
				(SaveKind::Package(save), Ok(SaveOutcome::Cancelled)) => {
					self.unsaved = Some(save);
					cx.notify.warning("The package was rehashed and resigned but not saved");
				}
				(SaveKind::Package(save), Err(error)) => {
					self.unsaved = Some(save);
					cx.notify.error(format!("Cannot save the package: {error}"));
				}
				(SaveKind::Extract | SaveKind::Image, Ok(SaveOutcome::Saved(place))) => {
					cx.notify.success(format!("Saved to {place}"))
				}
				(SaveKind::Extract | SaveKind::Image, Ok(SaveOutcome::Cancelled)) => {}
				(SaveKind::Extract | SaveKind::Image, Err(error)) => cx.notify.error(format!("Cannot save: {error}")),
			}
		}

		if let Some(Some(file)) = self.picking_key.poll() {
			self.reading_key.set(Task::spawn(ctx, async move { (file.name(), file.read_all().await) }));
		}
		if let Some((name, result)) = self.reading_key.poll() {
			match result {
				Ok(bytes) => {
					let choice = StrongKeyChoice::Custom { name: name.clone(), bytes };
					match choice.key() {
						Ok(_) => {
							cx.settings.xcontent.strong_key = choice;
							cx.notify.success(format!("LIVE and PIRS packages are now signed with {name}"));
						}
						Err(error) => cx.notify.error(format!("{name}: {error}")),
					}
				}
				Err(error) => cx.notify.error(format!("Cannot read {name}: {error}")),
			}
		}
	}
}

/// The menu items that choose the key LIVE and PIRS packages are signed with. Returns whether
/// the user asked to pick a key file.
fn strong_key_items(ui: &mut Ui, strong: &mut StrongKeyChoice) -> bool {
	let mut pick = false;
	if menu_item(ui, icons::KEY, "Choose key file...") {
		pick = true;
		ui.close();
	}
	let custom = matches!(strong, StrongKeyChoice::Custom { .. });
	if ui.add_enabled_ui(custom, |ui| menu_item(ui, icons::ARROW_COUNTER_CLOCKWISE, "Use devkit key")).inner {
		*strong = StrongKeyChoice::Devkit;
		ui.close();
	}

	pick
}

/// The STFS format the next commit writes, with the current one when the package is `saved` in
/// another, and whether the commit can write it: only a read-only volume can be compacted.
fn format_summary(volume: &StfsVolume, signature: SignatureChoice, saved: bool) -> (String, bool) {
	let target = match volume.format {
		FormatChoice::Auto if signature == SignatureChoice::Con => StfsFormat::ReadWrite,
		FormatChoice::Auto | FormatChoice::ReadOnly => StfsFormat::ReadOnly,
		FormatChoice::ReadWrite => StfsFormat::ReadWrite,
	};
	let label = |format: StfsFormat| match format {
		StfsFormat::ReadOnly => "read-only",
		StfsFormat::ReadWrite => "read-write",
	};

	let mut text = match target {
		StfsFormat::ReadOnly => "Read-only".to_owned(),
		StfsFormat::ReadWrite => "Read-write".to_owned(),
	};
	if volume.compact {
		text.push_str(", compact");
	}
	let current = volume.package.filesystem().format();
	if saved && current != target {
		text.push_str(&format!(" (now {})", label(current)));
	}
	let valid = !(volume.compact && target == StfsFormat::ReadWrite);

	(text, valid)
}

/// Reads dropped or picked files, and folders with everything below them.
async fn read_imports(files: Vec<FileHandle>, folders: Vec<FolderHandle>) -> io::Result<Vec<ImportItem>> {
	let mut items = Vec::new();
	for file in files {
		items.push(ImportItem { path: file.name(), contents: Some(file.read_all().await?) });
	}

	for folder in folders {
		let root = folder.name();
		items.push(ImportItem { path: root.clone(), contents: None });
		let mut pending = vec![(folder, root)];
		while let Some((folder, prefix)) = pending.pop() {
			for entry in folder.entries().await? {
				let path = join_path(&prefix, &entry.name);
				if entry.is_dir {
					items.push(ImportItem { path: path.clone(), contents: None });
					pending.push((folder.folder(&entry.name).await?, path));
				} else {
					let file = folder.file(&entry.name).await?;
					items.push(ImportItem { path, contents: Some(file.read_all().await?) });
				}
			}
		}
	}

	Ok(items)
}

/// Writes a committed SVOD package over its header file and data file, the data file first.
/// The files are read first; when a write fails, what was already written goes back to how it
/// was, so the header never pairs with a data file it does not describe.
async fn overwrite_svod(
	header_file: FileHandle,
	header: Arc<[u8]>,
	data_file: FileHandle,
	data: Arc<[u8]>,
) -> io::Result<SaveOutcome> {
	let old_data = data_file.read_all().await?;
	let old_header = header_file.read_all().await?;

	if let Err(error) = data_file.overwrite(&data).await {
		return Err(restore_after(error, &[(&data_file, &old_data[..])]).await);
	}
	if let Err(error) = header_file.overwrite(&header).await {
		return Err(restore_after(error, &[(&header_file, &old_header[..]), (&data_file, &old_data[..])]).await);
	}

	Ok(SaveOutcome::Saved(header_file.location()))
}

/// Writes `originals` back after a save failed with `error`. The error returned also names the
/// files that could not be restored.
async fn restore_after(error: io::Error, originals: &[(&FileHandle, &[u8])]) -> io::Error {
	let mut failures = Vec::new();
	for (file, bytes) in originals {
		if let Err(restore) = file.overwrite(bytes).await {
			failures.push(format!("{}: {restore}", file.location()));
		}
	}
	if failures.is_empty() {
		return error;
	}

	io::Error::new(error.kind(), format!("{error}; cannot restore {}", failures.join(", ")))
}

#[cfg(test)]
mod tests {
	use futures::executor::block_on;
	use xcontent::ContentType;
	use xenon_types::TitleId;

	use super::*;

	fn new_document() -> Document {
		let required = RequiredMetadata {
			content_type: ContentType::SavedGame,
			title_id: TitleId(0xFFFE07D1),
			display_name: "Save".to_owned(),
		};
		Document::new_package(&required, SignatureChoice::Con).unwrap()
	}

	#[test]
	fn operations_without_log_lines_are_unsaved() {
		let mut document = new_document();
		assert!(!document.has_unsaved_changes());

		// Importing an empty folder stages a directory without a report line.
		document.ops.push(FileOp::CreateDir { path: "empty".to_owned() });

		assert!(document.has_unsaved_changes());
	}

	#[test]
	fn files_saved_from_other_tabs_are_unsaved_before_they_are_staged() {
		let document = new_document();
		let ctx = egui::Context::default();
		let file = linked::package_file(&document.inbox, &ctx, "pkg".to_owned(), "default.xex".to_owned(), vec![1]);

		block_on(file.write_back(vec![2])).unwrap();

		assert!(document.has_unsaved_changes());
	}

	#[test]
	fn a_package_save_in_flight_blocks_commits_and_staging() {
		let mut document = new_document();
		let ctx = egui::Context::default();
		document.track_save(SaveKind::Extract, Task::spawn(&ctx, async { Ok(SaveOutcome::Cancelled) }));
		assert!(!document.is_busy(), "extracting does not race with a commit");

		document.track_save(
			SaveKind::Package(Save::Package(Arc::from(Vec::new()))),
			Task::spawn(&ctx, async { Ok(SaveOutcome::Cancelled) }),
		);

		assert!(document.is_busy());
		assert!(document.volume_mut().is_none());
		assert!(document.has_unsaved_changes());
	}

	#[test]
	fn a_linked_svod_package_is_saved_over_both_files() {
		let inbox = Arc::new(linked::Inbox::default());
		let ctx = egui::Context::default();
		let header_file =
			FileHandle::Linked(linked::package_file(&inbox, &ctx, "HDD".to_owned(), "header".to_owned(), vec![0]));
		let data_file = FileHandle::Linked(linked::package_file(
			&inbox,
			&ctx,
			"HDD".to_owned(),
			"header.data/Data0000".to_owned(),
			vec![0],
		));

		let outcome =
			block_on(overwrite_svod(header_file, Arc::from(&b"header"[..]), data_file, Arc::from(&b"data"[..])))
				.unwrap();

		assert_eq!(outcome, SaveOutcome::Saved("HDD/header".to_owned()));
		let written: Vec<(String, Vec<u8>)> =
			inbox.take().into_iter().map(|replacement| (replacement.path, replacement.contents)).collect();
		assert_eq!(
			written,
			[("header.data/Data0000".to_owned(), b"data".to_vec()), ("header".to_owned(), b"header".to_vec())]
		);
	}

	/// A file on a device that refuses its first `failing` writes.
	struct FlakyFile {
		name: &'static str,
		contents: std::sync::Mutex<Vec<u8>>,
		failing: std::sync::atomic::AtomicUsize,
	}

	impl FlakyFile {
		fn handle(name: &'static str, contents: &[u8], failing: usize) -> (Arc<Self>, FileHandle) {
			let file = Arc::new(Self {
				name,
				contents: std::sync::Mutex::new(contents.to_vec()),
				failing: std::sync::atomic::AtomicUsize::new(failing),
			});
			let handle =
				FileHandle::Linked(crate::io::LinkedFile::new(Arc::clone(&file) as Arc<dyn crate::io::LinkedSource>));
			(file, handle)
		}

		fn contents(&self) -> Vec<u8> {
			self.contents.lock().unwrap().clone()
		}
	}

	impl crate::io::LinkedSource for FlakyFile {
		fn name(&self) -> String {
			self.name.to_owned()
		}

		fn location(&self) -> String {
			format!("HDD/{}", self.name)
		}

		fn len(&self) -> u64 {
			self.contents.lock().unwrap().len() as u64
		}

		fn read_range(&self, range: std::ops::Range<u64>) -> crate::io::LinkedRead<'_> {
			let bytes = self.contents.lock().unwrap()[range.start as usize..range.end as usize].to_vec();
			Box::pin(async move { Ok(bytes) })
		}

		fn is_writable(&self) -> bool {
			true
		}

		fn write_back(&self, bytes: Vec<u8>) -> crate::io::LinkedWrite<'_> {
			let refused = self
				.failing
				.fetch_update(std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst, |left| {
					left.checked_sub(1)
				})
				.is_ok();
			let result = if refused {
				Err(io::Error::other("console disconnected"))
			} else {
				*self.contents.lock().unwrap() = bytes;
				Ok(())
			};
			Box::pin(async move { result })
		}
	}

	#[test]
	fn a_failed_header_write_restores_the_data_file() {
		let (header, header_file) = FlakyFile::handle("header", b"old header", 1);
		let (data, data_file) = FlakyFile::handle("Data0000", b"old data", 0);

		let error = block_on(overwrite_svod(
			header_file,
			Arc::from(&b"new header"[..]),
			data_file,
			Arc::from(&b"new data"[..]),
		))
		.unwrap_err();

		assert_eq!(error.to_string(), "console disconnected");
		assert_eq!(data.contents(), b"old data");
		assert_eq!(header.contents(), b"old header");
	}

	#[test]
	fn a_failed_restore_is_reported_with_the_write_error() {
		let (_, header_file) = FlakyFile::handle("header", b"old header", 2);
		let (data, data_file) = FlakyFile::handle("Data0000", b"old data", 0);

		let error = block_on(overwrite_svod(
			header_file,
			Arc::from(&b"new header"[..]),
			data_file,
			Arc::from(&b"new data"[..]),
		))
		.unwrap_err();

		assert_eq!(error.to_string(), "console disconnected; cannot restore HDD/header: console disconnected");
		assert_eq!(data.contents(), b"old data");
	}
}
