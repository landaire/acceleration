//! The Executable tool: XEX and XEXP info with a hex view of the headers, the X360GameHack patch
//! options, title updates, basefile extraction, and batch patching.

mod batch;
mod info;
mod patch;
mod update;
mod work;

use std::io;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use egui::Align;
use egui::Layout;
use egui::RichText;
use egui::Ui;
use egui::WidgetText;
use egui_extras::Column;
use egui_extras::TableBuilder;
use egui_phosphor::regular as icons;
use xex2::opt::ModuleFlags;
use xex2::writer::TargetMachine;

use self::batch::Batch;
use self::info::HeaderValue;
use self::info::Info;
use self::info::Value;
use self::patch::Action;
use self::patch::Machine;
use self::patch::PatchOptions;
use self::patch::Preset;
use crate::detect::FileKind;
use crate::io::FileHandle;
use crate::io::SaveOutcome;
use crate::tasks::OffloadError;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::tasks::offloaded;
use crate::theme;
use crate::tools::Command;
use crate::tools::Dropped;
use crate::tools::Tool;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::widgets::common::empty_state;
use crate::widgets::common::error_banner;
use crate::widgets::common::overflow_menu;
use crate::widgets::common::page;
use crate::widgets::common::progress_view;
use crate::widgets::common::quiet_button;
use crate::widgets::common::tool_button;
use crate::widgets::common::view_bar;
use crate::widgets::copy::bytes_menu_items;
use crate::widgets::copy::menu_item;
use crate::widgets::filter::mark_color;
use crate::widgets::filter::marked_with;
use crate::widgets::hex::HexPanel;
use crate::widgets::hex::Highlight;
use crate::widgets::props::InfoGrid;
use crate::widgets::props::InfoView;

const BATCH: Command = Command { id: "xex.batch", title: "Patch XEX files" };
const APPLY: Command = Command { id: "xex.apply", title: "Apply patch options" };
const UPDATE: Command = Command { id: "xex.update", title: "Apply title update" };
const BASEFILE: Command = Command { id: "xex.basefile", title: "Extract basefile" };
const APPLY_TO_BASE: Command = Command { id: "xex.apply-to-base", title: "Apply XEXP to base XEX" };
const IMAGE_PATCH: Command = Command { id: "xex.image-patch", title: "Apply image patch" };
const SAVE: Command = Command { id: "xex.save", title: "Save, overwriting the opened XEX" };
const SAVE_AS: Command = Command { id: "xex.save-as", title: "Save patched XEX as" };
const OPEN_FOLDER: Command = Command { id: "xex.open-folder", title: "Open folder of executables" };

pub const LAUNCH_COMMANDS: &[Command] = &[BATCH, OPEN_FOLDER];

/// The patch options last chosen and the presets the user saved.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct XexSettings {
	pub options: PatchOptions,
	pub presets: Vec<Preset>,
}

/// Distinguishes the hex views and panels of tabs and documents.
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn next_id() -> u64 {
	NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

enum State {
	Empty,
	Loading(String),
	Failed { name: String, message: String },
	Document(Box<Document>),
	Batch(Box<Batch>),
}

/// Work requested where no egui context is at hand, started on the next frame.
enum Pending {
	Open(FileHandle),
	Apply(PatchOptions),
	/// Asks for a title update for a XEX, or a base XEX for an XEXP.
	PickCompanion,
	/// A title update (package or XEXP) to apply to the open XEX.
	Update(FileHandle),
	/// A base XEX to apply the open XEXP to.
	ApplyToBase(FileHandle),
	/// `None` checks the headers; a machine extracts unchecked with its master key.
	Basefile(Option<TargetMachine>),
	/// A XEX dropped on an open document: a patch is applied, anything else opens in a new tab.
	Inspect(FileHandle),
	PickImagePatch,
	/// A verified image patch (`XEX2PAT`) to apply to the open XEX's basefile.
	ImagePatch(FileHandle),
	/// Writes the patched document over the file it was opened from.
	Save,
	/// Saves the patched document as a new file.
	SaveAs,
}

struct Loaded {
	file: FileHandle,
	bytes: Arc<[u8]>,
	info: Info,
}

impl Loaded {
	/// Takes an analyzed file into a document, or says why it does not parse.
	fn new(file: FileHandle, analyzed: work::Analyzed) -> Result<Self, String> {
		let work::Analyzed { bytes, info } = analyzed;

		Ok(Self { file, bytes: bytes.into(), info: info? })
	}
}

fn worker_failed(error: OffloadError) -> String {
	format!("The worker failed: {error}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
	Info,
	Headers,
	Imports,
	Patch,
}

impl View {
	fn label(self) -> &'static str {
		match self {
			Self::Info => "Info",
			Self::Headers => "Optional headers",
			Self::Imports => "Imports",
			Self::Patch => "Patch",
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Selected {
	Field(usize, usize),
	Header(usize),
	Library(usize),
}

struct Document {
	/// The file the document was opened from, which "Save" overwrites.
	file: FileHandle,
	bytes: Arc<[u8]>,
	info: Info,
	hex: HexPanel,
	view: View,
	selected: Option<Selected>,
	/// Patched in memory and not saved yet.
	dirty: bool,
}

impl Document {
	fn new(loaded: Loaded) -> Self {
		let Loaded { file, bytes, info } = loaded;
		let hex = HexPanel::new(("xex-hex", next_id()), Arc::clone(&bytes));

		Self { file, bytes, info, hex, view: View::Info, selected: None, dirty: false }
	}

	fn views(&self) -> &'static [View] {
		if self.info.is_patch {
			&[View::Info, View::Headers]
		} else {
			&[View::Info, View::Headers, View::Imports, View::Patch]
		}
	}

	fn select(&mut self, selected: Selected, span: Option<std::ops::Range<u64>>, color: egui::Color32) {
		self.selected = Some(selected);
		match span {
			Some(range) => {
				self.hex.select(range.clone());
				self.hex.set_highlights(vec![Highlight { range, color }]);
			}
			None => self.hex.set_highlights(Vec::new()),
		}
	}
}

enum JobResult {
	/// The patched file, shown from now on until it is saved or dropped.
	Patched(Loaded),
	Unchanged,
	/// A file to save: an extracted basefile or a base XEX merged with the open XEXP.
	Output {
		name: String,
		bytes: Vec<u8>,
	},
	Failed(String),
}

enum Inspected {
	Patch(FileHandle),
	Executable(FileHandle),
	Failed(String),
}

pub struct XexTool {
	uid: u64,
	state: State,
	pending: Vec<Pending>,
	picking: TaskSlot<Option<FileHandle>>,
	loading: TaskSlot<Result<Loaded, String>>,
	picking_companion: TaskSlot<Option<FileHandle>>,
	picking_image_patch: TaskSlot<Option<FileHandle>>,
	inspecting: TaskSlot<Inspected>,
	job: TaskSlot<JobResult>,
	job_label: &'static str,
	saving: TaskSlot<io::Result<SaveOutcome>>,
	/// Saving the patched document; a success clears its unsaved state.
	saving_document: TaskSlot<io::Result<SaveOutcome>>,
	/// Asking whether to overwrite the opened file.
	confirm_overwrite: bool,
	preset_naming: Option<String>,
}

impl XexTool {
	pub fn new() -> Self {
		Self {
			uid: next_id(),
			state: State::Empty,
			pending: Vec::new(),
			picking: TaskSlot::new(),
			loading: TaskSlot::new(),
			picking_companion: TaskSlot::new(),
			picking_image_patch: TaskSlot::new(),
			inspecting: TaskSlot::new(),
			job: TaskSlot::new(),
			job_label: "",
			saving: TaskSlot::new(),
			saving_document: TaskSlot::new(),
			confirm_overwrite: false,
			preset_naming: None,
		}
	}

	fn document(&self) -> Option<&Document> {
		match &self.state {
			State::Document(document) => Some(document),
			_ => None,
		}
	}

	fn busy(&self) -> bool {
		self.job.is_running()
			|| self.saving.is_running()
			|| self.saving_document.is_running()
			|| self.inspecting.is_running()
	}

	fn enter_batch(&mut self) -> &mut Batch {
		if !matches!(self.state, State::Batch(_)) {
			self.state = State::Batch(Box::new(Batch::new(self.uid)));
		}
		let State::Batch(batch) = &mut self.state else {
			unreachable!("the state was just set to a batch");
		};
		batch
	}

	fn poll(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if let Some(Some(file)) = self.picking.poll() {
			self.pending.push(Pending::Open(file));
		}

		if let Some(result) = self.loading.poll() {
			self.state = match result {
				Ok(loaded) => State::Document(Box::new(Document::new(loaded))),
				Err(message) => {
					let name = match &self.state {
						State::Loading(name) => name.clone(),
						_ => String::new(),
					};
					State::Failed { name, message }
				}
			};
		}

		if let Some(Some(file)) = self.picking_companion.poll() {
			match self.document() {
				Some(document) if document.info.is_patch => self.pending.push(Pending::ApplyToBase(file)),
				Some(_) => self.pending.push(Pending::Update(file)),
				None => {}
			}
		}
		if let Some(Some(file)) = self.picking_image_patch.poll() {
			self.pending.push(Pending::ImagePatch(file));
		}

		match self.inspecting.poll() {
			Some(Inspected::Patch(file)) => match self.document() {
				Some(document) if !document.info.is_patch => self.pending.push(Pending::Update(file)),
				_ => cx.open_file(file),
			},
			Some(Inspected::Executable(file)) => match self.document() {
				Some(document) if document.info.is_patch => self.pending.push(Pending::ApplyToBase(file)),
				_ => cx.open_file(file),
			},
			Some(Inspected::Failed(message)) => cx.notify.error(message),
			None => {}
		}

		match self.job.poll() {
			Some(JobResult::Patched(loaded)) => {
				let view = self.document().map_or(View::Info, |document| document.view);
				let mut document = Document::new(loaded);
				document.view = view;
				document.dirty = true;
				self.state = State::Document(Box::new(document));
			}
			Some(JobResult::Unchanged) => cx.notify.info("The options change nothing in this file"),
			Some(JobResult::Output { name, bytes }) => self.saving.set(crate::io::save_file(ctx, name, bytes)),
			Some(JobResult::Failed(message)) => cx.notify.error(message),
			None => {}
		}

		match self.saving.poll() {
			Some(Ok(SaveOutcome::Saved(place))) => cx.notify.success(format!("Saved to {place}")),
			Some(Ok(SaveOutcome::Cancelled)) | None => {}
			Some(Err(error)) => cx.notify.error(format!("Cannot save: {error}")),
		}
		match self.saving_document.poll() {
			Some(Ok(SaveOutcome::Saved(place))) => {
				if let State::Document(document) = &mut self.state {
					document.dirty = false;
				}
				cx.notify.success(format!("Saved to {place}"));
			}
			Some(Ok(SaveOutcome::Cancelled)) | None => {}
			Some(Err(error)) => cx.notify.error(format!("Cannot save: {error}")),
		}

		for pending in std::mem::take(&mut self.pending) {
			self.start(ctx, pending, cx);
		}
	}

	fn start(&mut self, ctx: &egui::Context, pending: Pending, cx: &mut ToolContext<'_>) {
		if let Pending::Open(file) = pending {
			self.state = State::Loading(file.name());
			self.loading.set(Task::spawn(ctx, async move {
				let bytes = file.read_all().await.map_err(|error| format!("Cannot read {}: {error}", file.name()))?;
				let analyzed = offloaded(bytes, work::analyze).await.map_err(worker_failed)?;
				Loaded::new(file, analyzed)
			}));
			return;
		}

		let Some(document) = self.document() else {
			return;
		};
		if self.busy() {
			cx.notify.warning("Wait for the current operation to finish");
			return;
		}
		let file = document.file.clone();
		let bytes = Arc::clone(&document.bytes);
		let is_patch = document.info.is_patch;

		match pending {
			Pending::Open(_) => unreachable!("opening returns above"),
			Pending::Apply(options) if is_patch || options.is_empty() => {
				let reason =
					if is_patch { "An XEXP is patched through its base XEX" } else { "No patch options are chosen" };
				cx.notify.warning(reason);
			}
			Pending::Apply(options) => {
				self.job_label = "Patching";
				self.job.set(Task::spawn(ctx, apply_job(file, bytes, options)));
			}
			Pending::PickCompanion => self.picking_companion.set(crate::io::pick_file(ctx, &[])),
			Pending::PickImagePatch => self.picking_image_patch.set(crate::io::pick_file(ctx, &[])),
			Pending::ImagePatch(_) if is_patch => cx.notify.warning("An XEXP has no basefile to patch"),
			Pending::ImagePatch(image_patch) => {
				self.job_label = "Applying image patch";
				self.job.set(Task::spawn(ctx, async move {
					let patch_bytes = match image_patch.read_all().await {
						Ok(patch_bytes) => patch_bytes,
						Err(error) => return JobResult::Failed(format!("Cannot read {}: {error}", image_patch.name())),
					};
					let job = work::ImagePatchJob { data: bytes.to_vec(), image_patch: patch_bytes };
					match offloaded(job, work::image_patch).await {
						Ok(result) => patched(file, result),
						Err(error) => JobResult::Failed(worker_failed(error)),
					}
				}));
			}
			Pending::Update(update) if !is_patch => {
				self.job_label = "Applying title update";
				let base_name = file.name();
				self.job.set(Task::spawn(ctx, async move {
					let patch = match update::read_patch(&update, &bytes, &base_name).await {
						Ok(patch) => patch,
						Err(error) => return JobResult::Failed(error.to_string()),
					};
					let merged = match offloaded(work::MergeJob { base: bytes.to_vec(), patch }, work::merge).await {
						Ok(Ok(merged)) => merged,
						Ok(Err(error)) => return JobResult::Failed(format!("Cannot apply {}: {error}", update.name())),
						Err(error) => return JobResult::Failed(worker_failed(error)),
					};
					match offloaded(merged, work::analyze).await {
						Ok(analyzed) => patched(file, work::PatchResult::Changed(analyzed)),
						Err(error) => JobResult::Failed(worker_failed(error)),
					}
				}));
			}
			Pending::ApplyToBase(base) if is_patch => {
				self.job_label = "Applying patch";
				self.job.set(Task::spawn(ctx, async move {
					let base_bytes = match base.read_all().await {
						Ok(base_bytes) => base_bytes,
						Err(error) => return JobResult::Failed(format!("Cannot read {}: {error}", base.name())),
					};
					match offloaded(work::MergeJob { base: base_bytes, patch: bytes.to_vec() }, work::merge).await {
						Ok(Ok(bytes)) => JobResult::Output { name: base.name(), bytes },
						Ok(Err(error)) => JobResult::Failed(format!("Cannot apply to {}: {error}", base.name())),
						Err(error) => JobResult::Failed(worker_failed(error)),
					}
				}));
			}
			Pending::Update(other) | Pending::ApplyToBase(other) => {
				cx.notify.warning(format!("{} does not apply to this file", other.name()))
			}
			Pending::Basefile(_) if is_patch => cx.notify.warning("An XEXP holds delta records, not a basefile"),
			Pending::Basefile(machine) => {
				self.job_label = "Extracting basefile";
				let machine = machine.map(|machine| match machine {
					TargetMachine::Retail => Machine::Retail,
					TargetMachine::Devkit => Machine::Devkit,
				});
				self.job.set(Task::spawn(ctx, async move {
					match offloaded(work::BasefileJob { data: bytes.to_vec(), machine }, work::basefile).await {
						Ok(Ok(basefile)) => {
							JobResult::Output { name: format!("{}.exe", update::stem(&file.name())), bytes: basefile }
						}
						Ok(Err(error)) => JobResult::Failed(format!("Cannot extract the basefile: {error}")),
						Err(error) => JobResult::Failed(worker_failed(error)),
					}
				}));
			}
			Pending::Inspect(dropped) => {
				self.inspecting.set(Task::spawn(ctx, async move {
					match dropped.read_range(0..8).await {
						Ok(head) if head.len() == 8 && &head[..4] == b"XEX2" => {
							let flags =
								ModuleFlags::from_bits_retain(u32::from_be_bytes(head[4..8].try_into().unwrap()));
							if flags.contains(ModuleFlags::PATCH) {
								Inspected::Patch(dropped)
							} else {
								Inspected::Executable(dropped)
							}
						}
						Ok(_) => Inspected::Executable(dropped),
						Err(error) => Inspected::Failed(format!("Cannot read {}: {error}", dropped.name())),
					}
				}));
			}
			Pending::Save if !file.is_writable() => {
				cx.notify.warning(format!("{} cannot be written in place; use Save as", file.name()))
			}
			Pending::Save => {
				self.saving_document.set(Task::spawn(ctx, async move {
					file.overwrite(&bytes).await?;
					Ok(SaveOutcome::Saved(file.location()))
				}));
			}
			Pending::SaveAs => self.saving_document.set(crate::io::save_file(ctx, file.name(), bytes.to_vec())),
		}
	}

	fn document_ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let busy = self.busy();
		let job_label = self.job_label;
		let State::Document(document) = &mut self.state else {
			return;
		};
		let colors = theme::colors(ui);
		let mut requests = Vec::new();
		let views: Vec<(View, &str)> = document.views().iter().map(|view| (*view, view.label())).collect();
		let is_patch = document.info.is_patch;
		let options_ready = !cx.settings.xex.options.is_empty();
		let location = document.file.location();
		let writable = document.file.is_writable();
		let showing_patch = document.view == View::Patch;
		let dirty = document.dirty;
		let mut confirm = false;

		view_bar(ui, &mut document.view, &views, |ui| {
			ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
				ui.add_enabled_ui(!busy, |ui| {
					if !is_patch {
						overflow_menu(ui, |ui| {
							if menu_item(ui, icons::EXPORT, "Extract basefile") {
								requests.push(Pending::Basefile(None));
							}
							if menu_item(ui, icons::EXPORT, "Extract unchecked, retail key") {
								requests.push(Pending::Basefile(Some(TargetMachine::Retail)));
							}
							if menu_item(ui, icons::EXPORT, "Extract unchecked, devkit key") {
								requests.push(Pending::Basefile(Some(TargetMachine::Devkit)));
							}
							ui.separator();
							if menu_item(ui, icons::FILE_ARROW_UP, "Apply image patch") {
								requests.push(Pending::PickImagePatch);
							}
						});
					}
					if dirty {
						let save = ui.add_enabled_ui(writable, |ui| tool_button(ui, icons::FLOPPY_DISK, "Save")).inner;
						if save
							.on_hover_text(format!("Overwrites {location}"))
							.on_disabled_hover_text("This file cannot be written in place; use Save as")
							.clicked()
						{
							confirm = true;
						}
						if quiet_button(ui, icons::COPY, "Save as").on_hover_text("Saves a new file").clicked() {
							requests.push(Pending::SaveAs);
						}
					}
					if is_patch {
						if tool_button(ui, icons::GIT_MERGE, "Apply to XEX")
							.on_hover_text("Pick the base XEX")
							.clicked()
						{
							requests.push(Pending::PickCompanion);
						}
					} else if showing_patch {
						let apply = ui.add_enabled_ui(options_ready, |ui| {
							if dirty {
								quiet_button(ui, icons::WRENCH, "Apply")
							} else {
								tool_button(ui, icons::WRENCH, "Apply")
							}
						});
						if apply
							.inner
							.on_hover_text("Patches the open file in memory; save it afterwards")
							.on_disabled_hover_text("No patch options are chosen")
							.clicked()
						{
							requests.push(Pending::Apply(cx.settings.xex.options.clone()));
						}
					}
					if !is_patch
						&& quiet_button(ui, icons::ARROW_FAT_LINES_UP, "Title update")
							.on_hover_text("TU package or XEXP")
							.clicked()
					{
						requests.push(Pending::PickCompanion);
					}
				});
				if busy {
					ui.label(RichText::new(job_label).color(colors.dim));
					ui.spinner();
				} else {
					if dirty {
						ui.label(RichText::new("Unsaved").color(colors.warn));
					}
					ui.add(egui::Label::new(RichText::new(location.as_str()).color(colors.dim)).truncate());
				}
			});
		});
		if confirm {
			self.confirm_overwrite = true;
		}
		if self.confirm_overwrite {
			match overwrite_modal(ui, &document.file) {
				Some(true) => {
					self.confirm_overwrite = false;
					requests.push(Pending::Save);
				}
				Some(false) => self.confirm_overwrite = false,
				None => {}
			}
		}

		match document.view {
			View::Info => {
				hex_panel(ui, self.uid, document);
				egui::CentralPanel::no_frame().show(ui, |ui| info_view(ui, document));
			}
			View::Headers => {
				hex_panel(ui, self.uid, document);
				egui::CentralPanel::no_frame().show(ui, |ui| headers_view(ui, document));
			}
			View::Imports => imports_view(ui, self.uid, document),
			View::Patch => {
				egui::CentralPanel::no_frame().show(ui, |ui| {
					egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
						page(ui, |ui| {
							ui.set_max_width(760.0);
							ui.add_enabled_ui(!busy, |ui| {
								let settings = &mut cx.settings.xex;
								patch::options_ui(
									ui,
									&mut settings.options,
									&mut settings.presets,
									&mut self.preset_naming,
								);
							});
						});
					});
				});
			}
		}

		self.pending.extend(requests);
	}
}

/// Asks whether to overwrite `file`: `Some(true)` to overwrite, `Some(false)` to cancel.
fn overwrite_modal(ui: &Ui, file: &FileHandle) -> Option<bool> {
	let mut answer = None;
	let response = egui::Modal::new(ui.scope_id().with("xex overwrite")).show(ui.ctx(), |ui| {
		ui.set_width(380.0);
		let colors = theme::colors(ui);
		ui.label(RichText::new(format!("Overwrite {}?", file.name())).strong().color(colors.strong));
		ui.add_space(4.0);
		ui.add(egui::Label::new(RichText::new(file.location()).color(colors.dim)).wrap());
		ui.add_space(12.0);
		ui.horizontal(|ui| {
			if ui.button(format!("{}  Overwrite", icons::FLOPPY_DISK)).clicked() {
				answer = Some(true);
			}
			if ui.button("Cancel").clicked() {
				answer = Some(false);
			}
		});
	});
	if answer.is_none() && response.should_close() {
		answer = Some(false);
	}

	answer
}

/// Patches `bytes` with `options`, keeping the result in memory.
async fn apply_job(file: FileHandle, bytes: Arc<[u8]>, options: PatchOptions) -> JobResult {
	match offloaded(work::PatchJob { data: bytes.to_vec(), options }, work::patch).await {
		Ok(result) => patched(file, result),
		Err(error) => JobResult::Failed(worker_failed(error)),
	}
}

/// The patched document of `file`, held in memory until the user saves it.
fn patched(file: FileHandle, result: work::PatchResult) -> JobResult {
	let analyzed = match result {
		work::PatchResult::Changed(analyzed) => analyzed,
		work::PatchResult::Unchanged => return JobResult::Unchanged,
		work::PatchResult::Failed(error) => return JobResult::Failed(format!("Cannot patch {}: {error}", file.name())),
	};

	match Loaded::new(file, analyzed) {
		Ok(loaded) => JobResult::Patched(loaded),
		Err(message) => JobResult::Failed(format!("The patched file does not parse: {message}")),
	}
}

/// The frame of a panel that holds a table: the page margin, no fill.
fn table_frame() -> egui::Frame {
	egui::Frame::new().inner_margin(crate::widgets::common::PAGE_MARGIN)
}

fn hex_panel(ui: &mut Ui, uid: u64, document: &mut Document) {
	// The info view keeps room for its labels and values.
	let widest = (ui.available_width() - 420.0).max(360.0);
	let default_width = (ui.available_width() * 0.45).clamp(360.0, 640.0).min(widest);
	egui::Panel::right(("xex-hex-panel", uid))
		.resizable(true)
		.default_size(default_width)
		.size_range(360.0..=widest)
		.show(ui, |ui| {
			document.hex.show(ui);
		});
}

fn highlight(ui: &Ui) -> egui::Color32 {
	theme::colors(ui).warn.gamma_multiply(0.45)
}

/// How a value is shown: its text, whether it is monospace, and its color when not the default.
fn value_display(colors: &theme::Colors, value: &Value) -> (String, bool, Option<egui::Color32>) {
	match value {
		Value::Text(text) => (text.clone(), false, None),
		Value::Mono(text) => (text.clone(), true, None),
		Value::Flags { bits, names, unknown } => {
			let mut text = format!("0x{bits:08X}");
			if !names.is_empty() {
				text.push_str("  ");
				text.push_str(&names.join(" | "));
			}
			if *unknown != 0 {
				text.push_str(&format!("  +0x{unknown:08X}"));
			}
			(text, true, None)
		}
		Value::Status { ok: true, text } => (format!("{}  {text}", icons::CHECK_CIRCLE), false, Some(colors.ok)),
		Value::Status { ok: false, text } => (format!("{}  {text}", icons::X_CIRCLE), false, Some(colors.error)),
		Value::Absent => ("None".to_owned(), false, Some(colors.dim)),
	}
}

/// `text` drawn as [`value_display`] says, with the filter's `marks`.
fn value_text(
	ui: &Ui,
	text: &str,
	monospace: bool,
	color: Option<egui::Color32>,
	marks: &[Range<usize>],
) -> WidgetText {
	let style = if monospace { egui::TextStyle::Monospace } else { egui::TextStyle::Body };
	let color = color.unwrap_or_else(|| ui.visuals().text_color());
	let format = egui::TextFormat::simple(style.resolve(ui.style()), color);

	marked_with(text, marks, format, mark_color(ui)).into()
}

/// The bytes `span` covers in `bytes`, when it lies in the file.
fn span_bytes<'a>(bytes: &'a [u8], span: &std::ops::Range<u64>) -> Option<&'a [u8]> {
	bytes.get(span.start as usize..span.end as usize)
}

/// A context menu that copies a value, and the file bytes it occupies when it has a span.
fn field_menu(response: &egui::Response, label: &str, value: &str, bytes: Option<&[u8]>) {
	response.context_menu(|ui| {
		if menu_item(ui, icons::COPY, "Copy") {
			ui.ctx().copy_text(value.to_owned());
		}
		if menu_item(ui, icons::COPY_SIMPLE, "Copy with label") {
			ui.ctx().copy_text(format!("{label}: {value}"));
		}
		if let Some(bytes) = bytes {
			ui.separator();
			bytes_menu_items(ui, bytes);
		}
	});
}

fn info_view(ui: &mut Ui, document: &mut Document) {
	let color = highlight(ui);
	let colors = theme::colors(ui);
	let mut clicked = None;

	egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
		page(ui, |ui| {
			let selected = document.selected;
			let bytes = &document.bytes;
			InfoView::new("xex-info").show(ui, |view| {
				for (section_index, section) in document.info.sections.iter().enumerate() {
					let rows = |grid: &mut InfoGrid<'_>| {
						for (field_index, field) in section.fields.iter().enumerate() {
							let is_selected = selected == Some(Selected::Field(section_index, field_index));
							let field_bytes = field.span.as_ref().and_then(|span| span_bytes(bytes, span));
							let (display, monospace, tint) = value_display(colors, &field.value);
							let response = grid.value_row(&field.label, &display, |ui, marks| {
								let text = value_text(ui, &display, monospace, tint, marks);
								let response = ui.add(egui::Button::selectable(is_selected, text).wrap());
								field_menu(&response, &field.label, &field.value.text(), field_bytes);
								response.clicked()
							});
							if response == Some(true) {
								clicked = Some((section_index, field_index));
							}
						}
					};
					// Long listings stay folded until opened.
					if matches!(section.title.as_str(), "Page descriptors" | "Import libraries" | "Resources") {
						view.collapsed_section(&section.title, rows);
					} else {
						view.section(&section.title, rows);
					}
				}
			});
		});
	});

	if let Some((section, field)) = clicked {
		let span = document.info.sections[section].fields[field].span.clone();
		document.select(Selected::Field(section, field), span, color);
	}
}

fn headers_view(ui: &mut Ui, document: &mut Document) {
	let color = highlight(ui);
	let mut clicked = None;

	egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
		page(ui, |ui| {
			let selected = document.selected;
			let bytes = &document.bytes;
			InfoView::new("xex-headers").show(ui, |view| {
				view.section("Optional headers", |grid| {
					for (index, header) in document.info.headers.iter().enumerate() {
						let key = format!("0x{:08X}", header.key);
						let label = header.name.clone().unwrap_or_else(|| format!("Unknown {key}"));
						let value = match &header.value {
							HeaderValue::Inline(value) => format!("0x{value:08X}"),
							HeaderValue::Data(range) => {
								format!("at 0x{:X}, 0x{:X} bytes", range.start, range.end - range.start)
							}
							HeaderValue::Invalid(offset) => format!("at 0x{offset:X}, past the end of the file"),
						};
						let display = format!("{key}  {value}");
						let header_bytes = span_bytes(bytes, &header.span());
						let is_selected = selected == Some(Selected::Header(index));
						let response = grid.value_row(&label, &display, |ui, marks| {
							let text = value_text(ui, &display, true, None, marks);
							let response = ui.add(egui::Button::selectable(is_selected, text).wrap());
							response.context_menu(|ui| {
								if menu_item(ui, icons::COPY, "Copy key") {
									ui.ctx().copy_text(key.clone());
								}
								if let Some(name) = &header.name
									&& menu_item(ui, icons::COPY_SIMPLE, "Copy name")
								{
									ui.ctx().copy_text(name.clone());
								}
								if menu_item(ui, icons::COPY_SIMPLE, "Copy value") {
									ui.ctx().copy_text(value.clone());
								}
								if let Some(bytes) = header_bytes {
									ui.separator();
									bytes_menu_items(ui, bytes);
								}
							});
							response.clicked()
						});
						if response == Some(true) {
							clicked = Some(index);
						}
					}
				});
			});
		});
	});

	if let Some(index) = clicked {
		let span = document.info.headers[index].span();
		document.select(Selected::Header(index), Some(span), color);
	}
}

fn imports_view(ui: &mut Ui, uid: u64, document: &mut Document) {
	let colors = theme::colors(ui);
	let color = highlight(ui);
	let row_height = ui.text_style_height(&egui::TextStyle::Body) + 6.0;

	if document.info.libraries.is_empty() {
		empty_state(ui, icons::LINK_BREAK, "No imports", "The executable has no import libraries", |_| {});
		return;
	}

	let current = match document.selected {
		Some(Selected::Library(index)) => index,
		_ => 0,
	};
	let mut clicked = None;
	egui::Panel::left(("xex-libraries", uid))
		.resizable(true)
		.default_size(420.0)
		.min_size(260.0)
		.frame(table_frame())
		.show(ui, |ui| {
			TableBuilder::new(ui)
				.id_salt("libraries")
				.striped(true)
				.auto_shrink(false)
				.sense(egui::Sense::click())
				.column(Column::remainder().at_least(120.0).clip(true))
				.column(Column::initial(100.0).clip(true))
				.column(Column::initial(100.0).clip(true))
				.column(Column::initial(60.0))
				.header(row_height, |mut header| {
					for title in ["Library", "Version", "Minimum", "Records"] {
						header.col(|ui| {
							ui.label(RichText::new(title).strong());
						});
					}
				})
				.body(|body| {
					body.rows(row_height, document.info.libraries.len(), |mut row| {
						let index = row.index();
						let library = &document.info.libraries[index];
						row.set_selected(index == current);
						row.col(|ui| {
							ui.label(&library.name);
						});
						row.col(|ui| {
							ui.label(&library.version);
						});
						row.col(|ui| {
							ui.label(&library.version_min);
						});
						row.col(|ui| {
							ui.label(library.records.len().to_string());
						});
						let response = row.response();
						if response.clicked() {
							clicked = Some(index);
						}
						let bytes = library.span.as_ref().and_then(|span| span_bytes(&document.bytes, span));
						response.context_menu(|ui| {
							if menu_item(ui, icons::COPY, "Copy name") {
								ui.ctx().copy_text(library.name.clone());
							}
							if menu_item(ui, icons::COPY_SIMPLE, "Copy row") {
								ui.ctx().copy_text(format!(
									"{}\t{}\t{}\t{}",
									library.name,
									library.version,
									library.version_min,
									library.records.len()
								));
							}
							if let Some(bytes) = bytes {
								ui.separator();
								bytes_menu_items(ui, bytes);
							}
						});
					});
				});
		});

	if let Some(index) = clicked {
		let span = document.info.libraries[index].span.clone();
		document.select(Selected::Library(index), span, color);
	}

	let library_index = match document.selected {
		Some(Selected::Library(index)) => index,
		_ => 0,
	};
	let Some(library) = document.info.libraries.get(library_index) else {
		return;
	};
	egui::CentralPanel::no_frame().frame(table_frame()).show(ui, |ui| {
		TableBuilder::new(ui)
			.id_salt("records")
			.striped(true)
			.auto_shrink(false)
			.sense(egui::Sense::click())
			.column(Column::exact(70.0))
			.column(Column::remainder())
			.header(row_height, |mut header| {
				header.col(|ui| {
					ui.label(RichText::new("#").strong());
				});
				header.col(|ui| {
					ui.label(RichText::new(format!("{} records", library.name)).strong());
				});
			})
			.body(|body| {
				body.rows(row_height, library.records.len(), |mut row| {
					let index = row.index();
					row.col(|ui| {
						ui.label(RichText::new(index.to_string()).color(colors.dim));
					});
					let address = format!("0x{:08X}", library.records[index]);
					row.col(|ui| {
						ui.label(RichText::new(&address).monospace());
					});
					crate::widgets::copy::value_menu(&row.response(), None, &address);
				});
			});
	});
}

impl Tool for XexTool {
	fn kind(&self) -> ToolKind {
		ToolKind::Xex
	}

	fn title(&self) -> String {
		match &self.state {
			State::Document(document) => document.file.name(),
			State::Loading(name) => name.clone(),
			State::Batch(batch) => batch.title(),
			State::Empty | State::Failed { .. } => self.kind().name().to_owned(),
		}
	}

	fn ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let ctx = ui.ctx().clone();
		self.poll(&ctx, cx);

		let kind = self.kind();
		let mut open = false;
		let mut batch = None;
		match &mut self.state {
			State::Empty => empty_state(ui, kind.icon(), kind.name(), kind.summary(), |ui| {
				open = ui.button(format!("{}  Open", icons::FOLDER_OPEN)).clicked();
				if quiet_button(ui, icons::FOLDERS, "Open folder").clicked() {
					batch = Some(batch::Input::PickFolder);
				}
				if quiet_button(ui, icons::FILES, "Patch files").clicked() {
					batch = Some(batch::Input::PickFiles);
				}
			}),
			State::Loading(name) => progress_view(ui, &format!("Opening {name}"), None),
			State::Failed { name, message } => {
				let mut dismissed = false;
				crate::widgets::common::page(ui, |ui| dismissed = error_banner(ui, &format!("{name}: {message}")));
				empty_state(ui, kind.icon(), kind.name(), kind.summary(), |ui| {
					open = ui.button(format!("{}  Open", icons::FOLDER_OPEN)).clicked();
				});
				if dismissed {
					self.state = State::Empty;
				}
			}
			State::Batch(batch) => {
				batch.ui(ui, &mut cx.settings.xex, cx.notify);
				for file in batch.opened.drain(..) {
					cx.open_file_in(ToolKind::Xex, file);
				}
			}
			State::Document(_) => self.document_ui(ui, cx),
		}

		if open {
			self.picking.set(crate::io::pick_file(
				&ctx,
				&[crate::io::FileFilter { name: "Executables", extensions: &["xex", "xexp"] }],
			));
		}
		if let Some(input) = batch {
			self.enter_batch().queue(input);
		}
	}

	fn has_document(&self) -> bool {
		!matches!(self.state, State::Empty | State::Failed { .. })
	}

	fn has_unsaved_changes(&self) -> bool {
		self.document().is_some_and(|document| document.dirty)
	}

	fn open(&mut self, file: FileHandle, _cx: &mut ToolContext<'_>) {
		self.state = State::Loading(file.name());
		self.pending.push(Pending::Open(file));
	}

	fn drop_files(
		&mut self,
		dropped: Vec<Dropped>,
		_pointer: Option<egui::Pos2>,
		_cx: &mut ToolContext<'_>,
	) -> Vec<Dropped> {
		let mut rest = Vec::with_capacity(dropped.len());
		match &mut self.state {
			State::Batch(batch) => {
				let mut files = Vec::new();
				for item in dropped {
					match item {
						Dropped::File { file, kind: FileKind::Xex } => files.push(file),
						Dropped::Folder(folder) => batch.queue(batch::Input::Folder(folder)),
						other => rest.push(other),
					}
				}
				if !files.is_empty() {
					batch.queue(batch::Input::Files(files));
				}
			}
			State::Document(document) => {
				let takes_packages = !document.info.is_patch;
				let mut taken = false;
				for item in dropped {
					match item {
						Dropped::File { file, kind: FileKind::Xex } if !taken => {
							self.pending.push(Pending::Inspect(file));
							taken = true;
						}
						Dropped::File { file, kind: FileKind::XContent } if !taken && takes_packages => {
							self.pending.push(Pending::Update(file));
							taken = true;
						}
						other => rest.push(other),
					}
				}
			}
			State::Loading(_) => return dropped,
			State::Empty | State::Failed { .. } => {
				let mut files = Vec::new();
				let mut folders = Vec::new();
				for item in dropped {
					match item {
						Dropped::File { file, kind: FileKind::Xex } => files.push(file),
						Dropped::Folder(folder) => folders.push(folder),
						other => rest.push(other),
					}
				}
				if files.len() == 1 && folders.is_empty() {
					let file = files.remove(0);
					self.state = State::Loading(file.name());
					self.pending.push(Pending::Open(file));
				} else if !files.is_empty() || !folders.is_empty() {
					let batch = self.enter_batch();
					if !files.is_empty() {
						batch.queue(batch::Input::Files(files));
					}
					for folder in folders {
						batch.queue(batch::Input::Folder(folder));
					}
				}
			}
		}

		rest
	}

	fn commands(&self) -> Vec<Command> {
		match &self.state {
			State::Document(document) if document.info.is_patch => vec![APPLY_TO_BASE],
			State::Document(document) => {
				let mut commands = vec![APPLY, UPDATE, BASEFILE, IMAGE_PATCH];
				if document.dirty {
					commands.extend([SAVE, SAVE_AS]);
				}
				commands.extend(Action::all().map(Action::command));
				commands
			}
			State::Empty | State::Failed { .. } => vec![BATCH, OPEN_FOLDER],
			State::Batch(batch) => batch.commands(),
			State::Loading(_) => Vec::new(),
		}
	}

	fn run_command(&mut self, id: &str, cx: &mut ToolContext<'_>) {
		if id == BATCH.id {
			self.enter_batch().queue(batch::Input::PickFiles);
			return;
		}
		if id == OPEN_FOLDER.id {
			self.enter_batch().queue(batch::Input::PickFolder);
			return;
		}
		if let State::Batch(batch) = &mut self.state {
			batch.run_command(id);
			return;
		}
		if id == SAVE.id {
			self.confirm_overwrite = self.document().is_some_and(|document| document.dirty);
			return;
		}
		if id == SAVE_AS.id {
			self.pending.push(Pending::SaveAs);
			return;
		}
		if id == APPLY.id {
			self.pending.push(Pending::Apply(cx.settings.xex.options.clone()));
			return;
		}
		if id == UPDATE.id || id == APPLY_TO_BASE.id {
			self.pending.push(Pending::PickCompanion);
			return;
		}
		if id == IMAGE_PATCH.id {
			self.pending.push(Pending::PickImagePatch);
			return;
		}
		if id == BASEFILE.id {
			self.pending.push(Pending::Basefile(None));
			return;
		}
		if let Some(action) = Action::from_command(id) {
			self.pending.push(Pending::Apply(action.options()));
		}
	}
}
