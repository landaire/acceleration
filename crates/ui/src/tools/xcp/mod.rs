//! The XCP tool: Xbox Live Marketplace downloads. Lists the files of an XCP, extracts them,
//! and opens the package inside in the Package tool. An encrypted XCP asks for its package key.

mod extract;
#[cfg(not(target_arch = "wasm32"))]
pub mod scratch;

use std::collections::BTreeSet;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use egui::RichText;
use egui_phosphor::regular as icons;
use xcp::Compression;
use xcp::EntryIndex;
use xcp::EntrySource;
use xcp::Layout;
use xcp::PackageKey;
use xcp::Xcp;
use xcp::XcpError;
use xcp::XcpKind;

use crate::io::FileFilter;
use crate::io::FileHandle;
use crate::io::FolderAccess;
use crate::io::FolderHandle;
use crate::io::MemoryFile;
use crate::io::OutputFile;
use crate::io::SaveOutcome;
use crate::tasks::Progress;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::theme;
use crate::tools::Command;
use crate::tools::Tool;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::tools::xcontent::XContentTool;
use crate::tools::xcp::extract::Cancel;
use crate::tools::xcp::extract::ExtractError;
use crate::tools::xcp::extract::Extracted;
use crate::tools::xcp::extract::Target;
use crate::widgets::common::empty_state;
use crate::widgets::common::error_banner;
use crate::widgets::common::format_size;
use crate::widgets::common::overflow_menu;
use crate::widgets::common::page;
use crate::widgets::common::progress_view;
use crate::widgets::common::quiet_button;
use crate::widgets::common::tool_button;
use crate::widgets::common::toolbar;
use crate::widgets::copy::menu_item;
use crate::widgets::explorer::DirCache;
use crate::widgets::explorer::Explorer;
use crate::widgets::explorer::ExplorerAction;
use crate::widgets::explorer::ExplorerConfig;
use crate::widgets::explorer::ExplorerEntry;
use crate::widgets::explorer::parent_of;

const OPEN: Command = Command { id: "xcp.open", title: "Open XCP" };
const EXTRACT_ALL: Command = Command { id: "xcp.extract_all", title: "Extract all" };
const OPEN_PACKAGE: Command = Command { id: "xcp.open_package", title: "Open package" };

pub const LAUNCH_COMMANDS: &[Command] = &[];

pub const FILTERS: &[FileFilter] = &[FileFilter { name: "XCP downloads", extensions: &["xcp", "cab"] }];

#[derive(Debug, thiserror::Error)]
enum OpenError {
	#[error("cannot read the file: {0}")]
	Read(#[from] io::Error),
	#[error(transparent)]
	Xcp(#[from] XcpError),
}

async fn open(file: &FileHandle, key: Option<&PackageKey>) -> Result<Xcp, OpenError> {
	let len = file.len()?;
	let reader = file.reader()?;

	Ok(Xcp::open_async(&reader, len, key).await?)
}

/// An encrypted XCP waiting for its package key.
struct Locked {
	file: FileHandle,
	key: String,
	error: Option<String>,
}

enum View {
	Empty,
	Loading(String),
	Failed { name: String, error: String },
	Locked(Locked),
	Document(Box<Document>),
}

type OpenResult = (FileHandle, Option<PackageKey>, Result<Xcp, OpenError>);

pub struct XcpTool {
	view: View,
	opening: TaskSlot<OpenResult>,
	picking: TaskSlot<Option<FileHandle>>,
	/// Commands from the palette, run on the next frame, which has the egui context.
	queued: Vec<String>,
	/// A file handed to the tab, opened on the next frame.
	pending_open: Option<FileHandle>,
}

impl XcpTool {
	pub fn new() -> Self {
		Self {
			view: View::Empty,
			opening: TaskSlot::new(),
			picking: TaskSlot::new(),
			queued: Vec::new(),
			pending_open: None,
		}
	}

	fn start_open(&mut self, ctx: &egui::Context, file: FileHandle, key: Option<PackageKey>) {
		if !matches!(self.view, View::Locked(_)) {
			self.view = View::Loading(file.name());
		}
		self.opening.set(Task::spawn(ctx, async move {
			let result = open(&file, key.as_ref()).await;
			(file, key, result)
		}));
	}

	fn poll(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if let Some(file) = self.pending_open.take() {
			self.start_open(ctx, file, None);
		}

		if let Some(picked) = self.picking.poll() {
			match (picked, &self.view) {
				(Some(file), View::Document(_)) => cx.open_file_in(ToolKind::Xcp, file),
				(Some(file), _) => self.start_open(ctx, file, None),
				(None, _) => {}
			}
		}

		if let Some((file, key, result)) = self.opening.poll() {
			let name = file.name();
			self.view = match result {
				Ok(xcp) => View::Document(Box::new(Document::new(file, xcp))),
				Err(OpenError::Xcp(XcpError::KeyRequired)) => {
					View::Locked(Locked { file, key: String::new(), error: None })
				}
				Err(OpenError::Xcp(XcpError::WrongKey)) => {
					let typed = match &self.view {
						View::Locked(locked) => locked.key.clone(),
						_ => String::new(),
					};
					let error = match key {
						Some(_) => "This key does not decrypt the package".to_owned(),
						None => "The package is encrypted".to_owned(),
					};
					View::Locked(Locked { file, key: typed, error: Some(error) })
				}
				Err(error) => {
					cx.notify.error(format!("Cannot open {name}: {error}"));
					View::Failed { name, error: error.to_string() }
				}
			};
		}

		for id in std::mem::take(&mut self.queued) {
			self.run_queued(ctx, &id, cx);
		}
	}

	fn run_queued(&mut self, ctx: &egui::Context, id: &str, cx: &mut ToolContext<'_>) {
		if id == OPEN.id {
			self.picking.set(crate::io::pick_file(ctx, FILTERS));
			return;
		}

		let View::Document(document) = &mut self.view else {
			return;
		};
		match id {
			_ if id == EXTRACT_ALL.id => document.extract(ctx, document.all_entries()),
			_ if id == OPEN_PACKAGE.id => document.open_package(ctx, cx),
			_ => {}
		}
	}

	fn locked_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
		let View::Locked(locked) = &mut self.view else {
			return;
		};

		let mut submit = false;
		let mut dismiss = false;
		if let Some(error) = &locked.error {
			page(ui, |ui| dismiss = error_banner(ui, error));
		}
		let name = locked.file.name();
		let busy = self.opening.is_running();
		empty_state(ui, icons::LOCK, &name, "Encrypted package", |ui| {
			let field = egui::TextEdit::singleline(&mut locked.key)
				.font(egui::TextStyle::Monospace)
				.hint_text("Package key (hex)")
				.desired_width(320.0);
			let response = ui.add_enabled(!busy, field);
			if response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)) {
				submit = true;
			}
			let label = if busy { "Decrypting" } else { "Decrypt" };
			if ui.add_enabled(!busy && !locked.key.trim().is_empty(), egui::Button::new(label)).clicked() {
				submit = true;
			}
			if busy {
				ui.spinner();
			}
		});

		if dismiss {
			locked.error = None;
		}
		if submit && !busy {
			match PackageKey::from_hex(&locked.key) {
				Ok(key) => {
					locked.error = None;
					let file = locked.file.clone();
					self.start_open(ctx, file, Some(key));
				}
				Err(error) => locked.error = Some(format!("Not a package key: {error}")),
			}
		}
	}
}

impl Tool for XcpTool {
	fn kind(&self) -> ToolKind {
		ToolKind::Xcp
	}

	fn title(&self) -> String {
		match &self.view {
			View::Document(document) => document.file.name(),
			View::Locked(locked) => locked.file.name(),
			View::Loading(name) | View::Failed { name, .. } => name.clone(),
			View::Empty => self.kind().name().to_owned(),
		}
	}

	fn ui(&mut self, ui: &mut egui::Ui, cx: &mut ToolContext<'_>) {
		let ctx = ui.ctx().clone();
		self.poll(&ctx, cx);

		let kind = self.kind();
		let mut pick = false;
		let mut reset = false;
		match &mut self.view {
			View::Empty => {
				empty_state(ui, kind.icon(), kind.name(), kind.summary(), |ui| {
					pick = ui.button(format!("{}  Open", icons::FOLDER_OPEN)).clicked();
				});
			}
			View::Loading(name) => progress_view(ui, &format!("Opening {name}"), None),
			View::Failed { name, error } => {
				page(ui, |ui| reset = error_banner(ui, &format!("{name}: {error}")));
				empty_state(ui, kind.icon(), kind.name(), kind.summary(), |ui| {
					pick = ui.button(format!("{}  Open", icons::FOLDER_OPEN)).clicked();
				});
			}
			View::Locked(_) => self.locked_ui(ui, &ctx),
			View::Document(document) => document.ui(ui, cx),
		}

		if reset {
			self.view = View::Empty;
		}
		if pick {
			self.picking.set(crate::io::pick_file(&ctx, FILTERS));
		}
	}

	fn has_document(&self) -> bool {
		!matches!(self.view, View::Empty | View::Failed { .. })
	}

	fn open(&mut self, file: FileHandle, cx: &mut ToolContext<'_>) {
		let _ = cx;
		self.view = View::Loading(file.name());
		self.pending_open = Some(file);
	}

	fn commands(&self) -> Vec<Command> {
		let mut commands = vec![OPEN];
		if let View::Document(_) = self.view {
			commands.extend([EXTRACT_ALL, OPEN_PACKAGE]);
		}

		commands
	}

	fn run_command(&mut self, id: &str, cx: &mut ToolContext<'_>) {
		let _ = cx;
		self.queued.push(id.to_owned());
	}
}

/// What a finished job produced.
enum JobOutput {
	/// Files written under a folder.
	Written { files: usize, bytes: u64, location: String },
	/// Files read into memory, to be saved through the browser.
	Collected(Vec<OutputFile>),
	/// The package inside, ready for a Package tab.
	Package(PackageFiles),
	/// One file read into memory, to be opened in its tool.
	Opened(FileHandle),
}

enum PackageFiles {
	Svod { header: FileHandle, data: Vec<FileHandle> },
	Stfs(FileHandle),
}

struct Job {
	label: &'static str,
	task: Task<Result<JobOutput, ExtractError>>,
	cancel: Cancel,
}

struct Document {
	file: FileHandle,
	xcp: Arc<Xcp>,
	explorer: Explorer,
	cache: DirCache,
	/// File paths in the listing, by entry.
	paths: HashMap<String, EntryIndex>,
	job: Option<Job>,
	picking_folder: TaskSlot<io::Result<Option<FolderHandle>>>,
	/// The entries to write to the folder being picked.
	extracting: Vec<EntryIndex>,
	saving: TaskSlot<io::Result<SaveOutcome>>,
}

impl Document {
	fn new(file: FileHandle, xcp: Xcp) -> Self {
		let (cache, paths) = listing(&xcp);
		// A compressed package's files sit three folders deep; show the header file.
		let mut explorer = Explorer::new("xcp explorer");
		if let Some(first) = xcp.entries().first().filter(|entry| entry.path().contains('/')) {
			explorer.reveal(first.path());
		}

		Self {
			file,
			xcp: Arc::new(xcp),
			explorer,
			cache,
			paths,
			job: None,
			picking_folder: TaskSlot::new(),
			extracting: Vec::new(),
			saving: TaskSlot::new(),
		}
	}

	fn is_busy(&self) -> bool {
		self.job.is_some() || self.picking_folder.is_running() || self.saving.is_running()
	}

	fn all_entries(&self) -> Vec<EntryIndex> {
		(0..self.xcp.entries().len()).map(EntryIndex).collect()
	}

	/// The entries at `paths` and under the folders among them.
	fn entries_at(&self, paths: &[String]) -> Vec<EntryIndex> {
		let mut chosen = BTreeSet::new();
		for path in paths {
			match self.paths.get(path) {
				Some(&index) => {
					chosen.insert(index);
				}
				None => {
					let prefix = format!("{path}/");
					chosen.extend(
						self.paths.iter().filter(|(file, _)| file.starts_with(&prefix)).map(|(_, &index)| index),
					);
				}
			}
		}

		chosen.into_iter().collect()
	}

	fn start_job<F>(&mut self, ctx: &egui::Context, label: &'static str, work: impl FnOnce(Progress, Cancel) -> F)
	where
		F: Future<Output = Result<JobOutput, ExtractError>> + crate::tasks::MaybeSend + 'static,
	{
		let cancel = Cancel::default();
		let flag = cancel.clone();
		let task = Task::spawn_with_progress(ctx, Progress::new(), |progress| work(progress, flag));
		self.job = Some(Job { label, task, cancel });
	}

	fn extract(&mut self, ctx: &egui::Context, entries: Vec<EntryIndex>) {
		if self.is_busy() || entries.is_empty() {
			return;
		}
		self.extracting = entries;
		self.picking_folder.set(crate::io::pick_folder(ctx, FolderAccess::ReadWrite));
	}

	fn extract_to_folder(&mut self, ctx: &egui::Context, folder: FolderHandle) {
		let (xcp, file) = (Arc::clone(&self.xcp), self.file.clone());
		let entries = std::mem::take(&mut self.extracting);
		self.start_job(ctx, "Extracting", move |progress, cancel| async move {
			let target = Target::Folder(&folder);
			let Extracted::Files(files) = extract::extract(&xcp, &file, &entries, target, &progress, &cancel).await?
			else {
				unreachable!("a folder target produces files");
			};
			let bytes = entries.iter().filter_map(|&index| xcp.entry(index)).map(|entry| entry.len()).sum();

			Ok(JobOutput::Written { files: files.len(), bytes, location: folder.name() })
		});
	}

	/// Reads the chosen files into memory, for a browser without folder access.
	fn collect(&mut self, ctx: &egui::Context) {
		let (xcp, file) = (Arc::clone(&self.xcp), self.file.clone());
		let entries = std::mem::take(&mut self.extracting);
		self.start_job(ctx, "Reading", move |progress, cancel| async move {
			let Extracted::Bytes(contents) =
				extract::extract(&xcp, &file, &entries, Target::Memory, &progress, &cancel).await?
			else {
				unreachable!("a memory target produces bytes");
			};
			let files = entries
				.iter()
				.zip(contents)
				.filter_map(|(&index, bytes)| Some(OutputFile { path: xcp.entry(index)?.path().to_owned(), bytes }))
				.collect();

			Ok(JobOutput::Collected(files))
		});
	}

	fn open_entry(&mut self, ctx: &egui::Context, index: EntryIndex) {
		if self.is_busy() {
			return;
		}
		let (xcp, file) = (Arc::clone(&self.xcp), self.file.clone());
		self.start_job(ctx, "Reading", move |progress, cancel| async move {
			let Extracted::Bytes(mut contents) =
				extract::extract(&xcp, &file, &[index], Target::Memory, &progress, &cancel).await?
			else {
				unreachable!("a memory target produces bytes");
			};
			let path = xcp.entry(index).map_or("", |entry| entry.path());
			let name = path.rsplit('/').next().unwrap_or(path);

			Ok(JobOutput::Opened(FileHandle::Memory(MemoryFile::new(name, contents.remove(0)))))
		});
	}

	fn open_package(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if self.is_busy() {
			return;
		}
		if self.xcp.entries().is_empty() {
			cx.notify.warning("The XCP holds no files");
			return;
		}

		let (xcp, file) = (Arc::clone(&self.xcp), self.file.clone());
		let entries = self.all_entries();
		let stem = package_name(&self.file.name());
		self.start_job(ctx, "Unpacking", move |progress, cancel| async move {
			let files = match xcp.layout() {
				Layout::Separate => {
					let mut files = unpack_separate(&xcp, &file, &entries, &stem, &progress, &cancel).await?;
					let header = files.remove(0);
					PackageFiles::Svod { header, data: files }
				}
				Layout::Concatenated => {
					let Extracted::Bytes(parts) =
						extract::extract(&xcp, &file, &entries, Target::Memory, &progress, &cancel).await?
					else {
						unreachable!("a memory target produces bytes");
					};
					let mut package = parts.concat();
					xcp::restore_magic(&mut package);
					PackageFiles::Stfs(FileHandle::Memory(MemoryFile::new(stem, package)))
				}
			};

			Ok(JobOutput::Package(files))
		});
	}

	fn poll(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if let Some(result) = self.picking_folder.poll() {
			match result {
				Ok(Some(folder)) => self.extract_to_folder(ctx, folder),
				Ok(None) => self.extracting.clear(),
				Err(error) if error.kind() == io::ErrorKind::Unsupported => self.collect(ctx),
				Err(error) => {
					self.extracting.clear();
					cx.notify.error(format!("Cannot open the folder: {error}"));
				}
			}
		}

		if let Some(result) = self.saving.poll() {
			match result {
				Ok(SaveOutcome::Saved(place)) => cx.notify.success(format!("Saved to {place}")),
				Ok(SaveOutcome::Cancelled) => {}
				Err(error) => cx.notify.error(format!("Cannot save: {error}")),
			}
		}

		let Some(output) = self.job.as_mut().and_then(|job| job.task.take()) else {
			return;
		};
		let label = self.job.take().map_or("", |job| job.label);
		match output {
			Ok(JobOutput::Written { files, bytes, location }) => {
				let files = if files == 1 { "1 file".to_owned() } else { format!("{files} files") };
				cx.notify.success(format!("Wrote {files} ({}) to {location}", format_size(bytes)));
			}
			Ok(JobOutput::Collected(mut files)) => {
				let task = match files.len() {
					1 => {
						let file = files.remove(0);
						let name = file.path.rsplit('/').next().unwrap_or(&file.path).to_owned();
						crate::io::save_file(ctx, name, file.bytes)
					}
					_ => crate::io::save_files(ctx, package_name(&self.file.name()), files),
				};
				self.saving.set(task);
			}
			Ok(JobOutput::Package(PackageFiles::Svod { header, data })) => {
				cx.open_tool(Box::new(XContentTool::with_svod(header, data)));
			}
			Ok(JobOutput::Package(PackageFiles::Stfs(file))) => cx.open_file_in(ToolKind::XContent, file),
			Ok(JobOutput::Opened(file)) => cx.open_file(file),
			Err(ExtractError::Cancelled) => cx.notify.info(format!("{label} cancelled")),
			Err(error) => cx.notify.error(format!("{label} failed: {error}")),
		}
	}

	fn ui(&mut self, ui: &mut egui::Ui, cx: &mut ToolContext<'_>) {
		let ctx = ui.ctx().clone();
		self.poll(&ctx, cx);

		let busy = self.is_busy();
		let mut extract_all = false;
		let mut open_package = false;
		toolbar(ui, |ui| {
			let colors = theme::colors(ui);
			let files = match self.xcp.entries().len() {
				1 => "1 file".to_owned(),
				count => format!("{count} files"),
			};
			let summary = format!("{}, {files}, {}", kind_label(self.xcp.kind()), format_size(self.xcp.total_len()));
			ui.label(RichText::new(summary).color(colors.dim));
			ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
				ui.add_enabled_ui(!busy, |ui| {
					open_package = tool_button(ui, icons::PACKAGE, "Open package").clicked();
					overflow_menu(ui, |ui| {
						extract_all = menu_item(ui, icons::DOWNLOAD_SIMPLE, "Extract all");
					});
				});
			});
		});

		if let Some(job) = &self.job {
			let mut cancel = false;
			toolbar(ui, |ui| {
				ui.spinner();
				let progress = job.task.progress();
				let status = progress.status();
				ui.label(if status.is_empty() { job.label.to_owned() } else { format!("{}  {status}", job.label) });
				if let Some(fraction) = progress.fraction() {
					ui.add(egui::ProgressBar::new(fraction).desired_width(200.0).show_percentage());
				}
				cancel = quiet_button(ui, icons::X, "Cancel").clicked();
			});
			if cancel {
				job.cancel.cancel();
			}
			ctx.request_repaint_after(std::time::Duration::from_millis(100));
		}

		let config = ExplorerConfig {
			can_extract: true,
			detail_column: matches!(self.xcp.kind(), XcpKind::Cabinet { .. }).then_some("Compression"),
			..ExplorerConfig::default()
		};
		let actions = egui::Frame::new()
			.inner_margin(egui::Margin::symmetric(10, 4))
			.show(ui, |ui| self.explorer.show(ui, &self.cache, &config))
			.inner;
		for action in actions {
			match action {
				ExplorerAction::Extract(paths) => {
					let entries = self.entries_at(&paths);
					self.extract(&ctx, entries);
				}
				ExplorerAction::Open(path) => match self.paths.get(&path) {
					// A header file or data file opens only with the others.
					Some(_) if self.xcp.layout() == Layout::Separate => self.open_package(&ctx, cx),
					Some(&index) => self.open_entry(&ctx, index),
					None => {}
				},
				_ => {}
			}
		}

		if extract_all {
			self.extract(&ctx, self.all_entries());
		}
		if open_package {
			self.open_package(&ctx, cx);
		}
	}
}

/// Writes the files of a compressed package where the Package tab can read them: to a
/// temporary folder on the desktop, which reads the data files as needed, or into memory in the
/// browser. Returns the header file, then the data files.
async fn unpack_separate(
	xcp: &Xcp,
	file: &FileHandle,
	entries: &[EntryIndex],
	stem: &str,
	progress: &Progress,
	cancel: &Cancel,
) -> Result<Vec<FileHandle>, ExtractError> {
	#[cfg(not(target_arch = "wasm32"))]
	{
		let dir = scratch::package_dir(stem).map_err(|source| ExtractError::Write { path: stem.to_owned(), source })?;
		let folder = FolderHandle::new(dir);
		let Extracted::Files(files) =
			extract::extract(xcp, file, entries, Target::Folder(&folder), progress, cancel).await?
		else {
			unreachable!("a folder target produces files");
		};
		Ok(files)
	}

	#[cfg(target_arch = "wasm32")]
	{
		let _ = stem;
		let Extracted::Bytes(contents) = extract::extract(xcp, file, entries, Target::Memory, progress, cancel).await?
		else {
			unreachable!("a memory target produces bytes");
		};
		let files = entries
			.iter()
			.zip(contents)
			.map(|(&index, bytes)| {
				let path = xcp.entry(index).map_or("", |entry| entry.path());
				FileHandle::Memory(MemoryFile::new(path.rsplit('/').next().unwrap_or(path), bytes))
			})
			.collect();
		Ok(files)
	}
}

/// The name of the package an XCP holds: the download's name without `.xcp`, which is the
/// content ID, upper case.
fn package_name(file_name: &str) -> String {
	let stem = match file_name.rsplit_once('.') {
		Some((stem, extension)) if extension.eq_ignore_ascii_case("xcp") => stem,
		_ => file_name,
	};

	stem.to_ascii_uppercase()
}

fn kind_label(kind: XcpKind) -> &'static str {
	match kind {
		XcpKind::Cabinet { encrypted: true } => "Encrypted cabinet",
		XcpKind::Cabinet { encrypted: false } => "Cabinet",
		XcpKind::Compressed => "Compressed SVOD package",
	}
}

fn compression_label(compression: Compression) -> String {
	match compression {
		Compression::Stored => "Stored".to_owned(),
		Compression::MsZip => "MSZIP".to_owned(),
		Compression::Lzx { window_bits } => format!("LZX:{window_bits}"),
		Compression::Unsupported { kind } => format!("Type {kind:#06X}"),
	}
}

/// The explorer listing of `xcp`: its files, the folders their paths name, and each file's
/// entry by path.
fn listing(xcp: &Xcp) -> (DirCache, HashMap<String, EntryIndex>) {
	let mut entries = Vec::with_capacity(xcp.entries().len());
	let mut folders = BTreeSet::new();
	let mut paths = HashMap::with_capacity(xcp.entries().len());
	for (index, entry) in xcp.entries().iter().enumerate() {
		let path = entry.path().trim_start_matches('/').to_owned();
		let mut dir = parent_of(&path);
		while !dir.is_empty() && folders.insert(dir.to_owned()) {
			dir = parent_of(dir);
		}

		let detail = match entry.source() {
			EntrySource::Cabinet { folder, .. } => {
				xcp.folders().get(usize::from(folder.0)).map(|folder| compression_label(folder.compression()))
			}
			EntrySource::Stream { .. } => None,
		};
		entries.push(ExplorerEntry {
			name: path.rsplit('/').next().unwrap_or(&path).to_owned(),
			is_dir: false,
			size: Some(entry.len()),
			modified: None,
			detail,
			path: path.clone(),
		});
		paths.insert(path, EntryIndex(index));
	}

	let folders = folders.into_iter().map(|path| ExplorerEntry {
		name: path.rsplit('/').next().unwrap_or(&path).to_owned(),
		is_dir: true,
		size: None,
		modified: None,
		detail: None,
		path,
	});

	(DirCache::from_entries(entries.into_iter().chain(folders)), paths)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn xcp_package_names_drop_the_extension() {
		assert_eq!(
			package_name("00009f3fc80df9b31db10be8bd153f60004e86ed.xcp"),
			"00009F3FC80DF9B31DB10BE8BD153F60004E86ED"
		);
		assert_eq!(package_name("download.cab"), "DOWNLOAD.CAB");
	}
}
