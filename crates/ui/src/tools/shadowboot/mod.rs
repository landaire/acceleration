//! The shadowboot builder: a base flash or shadowboot image, the stages, hypervisor and kernel
//! that replace parts of it, and the compiled image.

mod model;

use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use egui::Align;
use egui::Color32;
use egui::Layout;
use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;
use sfcx::BootRegion;
use sfcx::ChainKind;
use sfcx::FormatSelection;
use sfcx::StageRole;
use shadowboot::BootInput;
use shadowboot::ChainLayout;
use shadowboot::Copyright;
use shadowboot::DevkitOperation;
use shadowboot::LayerInputs;
use shadowboot::Warning;

use crate::detect::FileKind;
use crate::io::FileHandle;
use crate::io::MemoryFile;
use crate::io::OutputFile;
use crate::io::SaveOutcome;
use crate::tasks::OffloadError;
use crate::tasks::Progress;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::tasks::offload;
use crate::theme;
use crate::tools::Command;
use crate::tools::Dropped;
use crate::tools::Tool;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::widgets::common::card;
use crate::widgets::common::empty_state;
use crate::widgets::common::error_banner;
use crate::widgets::common::format_size;
use crate::widgets::common::overflow_menu;
use crate::widgets::common::page;
use crate::widgets::common::progress_view;
use crate::widgets::common::quiet_button;
use crate::widgets::common::tool_button;
use crate::widgets::common::toolbar;
use crate::widgets::common::view_bar;
use crate::widgets::copy::bytes_menu_items;
use crate::widgets::copy::menu_item;
use crate::widgets::hex::HexPanel;
use crate::widgets::hex::Highlight;
use crate::widgets::props::PropertyGrid;
use model::Base;
use model::BuildError;
use model::BuildJob;
use model::BuildOutput;
use model::BuildSummary;
use model::CONSOLE_FILE_NAME;
use model::Input;
use model::LoadError;
use model::LoadedInput;

const BUILD: &str = "build";
const OPEN_BASE: &str = "open-base";
const SAVE: &str = "save";
const EXTRACT_PAYLOAD: &str = "extract-payload";
const WRITE_BACK: &str = "write-back";
const USE_AS_BASE: &str = "use-as-base";

pub const LAUNCH_COMMANDS: &[Command] = &[Command { id: BUILD, title: "Build shadowboot image" }];

const FORMATS: [(FormatSelection, &str); 7] = [
	(FormatSelection::Auto, "Auto"),
	(FormatSelection::Logical, "Logical"),
	(FormatSelection::Raw, "Raw"),
	(FormatSelection::RawSmallBlock, "Raw, small block"),
	(FormatSelection::RawBigOnSmallBlock, "Raw, big on small block"),
	(FormatSelection::RawBigBlock, "Raw, big block"),
	(FormatSelection::RawBigBlock256K, "Raw, big block 256K"),
];

/// The compiler options, kept for the next build.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ShadowbootSettings {
	pub rebuild_se: bool,
	pub bind: bool,
	pub ignore_retail_checks: bool,
	pub strict: bool,
	/// Copyright text for the flash header; `None` keeps the base's.
	pub copyright: Option<String>,
}

/// Distinguishes the panels of several shadowboot tabs.
static INSTANCES: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PickTarget {
	Base,
	File(BootInput),
	Image(BootInput),
}

/// Work queued where no egui context is at hand, run on the next frame.
enum Queued {
	Command(&'static str),
	Base(FileHandle),
	/// An input to load, its role taken from the file name.
	Input(FileHandle),
	/// A file dropped on an input's row, which replaces that input.
	InputFor(FileHandle, BootInput),
	/// A flash or shadowboot image dropped on an input's row, which supplies that input.
	InputFromImage(FileHandle, BootInput),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HexSource {
	Base,
	Output,
}

#[derive(Debug, thiserror::Error)]
enum BuildFailure {
	#[error(transparent)]
	Build(BuildError),
	#[error("Build worker failed: {0}")]
	Worker(OffloadError),
}

#[derive(Debug, Clone, Copy)]
enum InputAction {
	Replace,
	FromImage,
	Reset,
	Extract,
}

struct Output {
	bytes: Arc<[u8]>,
	summary: BuildSummary,
	layout: ChainLayout,
	copyright: Option<String>,
	hex: HexPanel,
}

pub struct ShadowbootTool {
	instance: u64,
	format: FormatSelection,
	base: Option<Arc<Base>>,
	base_hex: Option<HexPanel>,
	loading: TaskSlot<Result<Base, LoadError>>,
	load_error: Option<String>,
	inputs: LayerInputs<Input>,
	checks: Vec<(BootInput, Result<(), shadowboot::Error>)>,
	input_tasks: Vec<Task<Result<LoadedInput, LoadError>>>,
	pick: Option<(PickTarget, Task<Option<FileHandle>>)>,
	selected: Option<BootInput>,
	building: TaskSlot<Result<Result<BuildOutput, BuildError>, OffloadError>>,
	/// The copyright text the running build writes.
	building_copyright: Option<String>,
	build_error: Option<BuildFailure>,
	output: Option<Output>,
	hex_source: HexSource,
	/// The theme the hex highlights were tinted for; `None` when they need tinting.
	highlights_dark: Option<bool>,
	saving: TaskSlot<io::Result<SaveOutcome>>,
	queued: Vec<Queued>,
	/// Where each input's row was last drawn, for files dropped on a row.
	input_rows: Vec<(BootInput, egui::Rect)>,
}

impl ShadowbootTool {
	pub fn new() -> Self {
		Self {
			instance: INSTANCES.fetch_add(1, Ordering::Relaxed),
			format: FormatSelection::Auto,
			base: None,
			base_hex: None,
			loading: TaskSlot::new(),
			load_error: None,
			inputs: LayerInputs::new(),
			checks: Vec::new(),
			input_tasks: Vec::new(),
			pick: None,
			selected: None,
			building: TaskSlot::new(),
			building_copyright: None,
			build_error: None,
			output: None,
			hex_source: HexSource::Base,
			highlights_dark: None,
			saving: TaskSlot::new(),
			queued: Vec::new(),
			input_rows: Vec::new(),
		}
	}

	fn start_loading_base(&mut self, ctx: &egui::Context, file: FileHandle, strict: bool) {
		self.load_error = None;
		let format = self.format;
		let task = Task::spawn_with_progress(ctx, Progress::new(), |progress| {
			model::load_base(file, format, strict, progress)
		});
		self.loading.set(task);
	}

	fn start_pick(&mut self, ctx: &egui::Context, target: PickTarget) {
		self.pick = Some((target, crate::io::pick_file(ctx, &[])));
	}

	fn poll(&mut self, ui: &Ui, cx: &mut ToolContext<'_>) {
		let ctx = ui.ctx().clone();
		let strict = cx.settings.shadowboot.strict;

		// Inputs dropped while the base loads wait for it.
		let mut waiting = Vec::new();
		for queued in std::mem::take(&mut self.queued) {
			match queued {
				Queued::Command(id) => self.run(&ctx, id, cx),
				Queued::Base(file) => self.start_loading_base(&ctx, file, strict),
				Queued::Input(file) if self.base.is_none() && self.loading.is_running() => {
					waiting.push(Queued::Input(file));
				}
				Queued::Input(file) => self.start_loading_input(&ctx, file, None),
				Queued::InputFor(file, input) => self.start_loading_input(&ctx, file, Some(input)),
				Queued::InputFromImage(file, input) => {
					let task = model::load_input_from_image(file, input, self.format, strict);
					self.input_tasks.push(Task::spawn(&ctx, task));
				}
			}
		}
		self.queued.extend(waiting);

		if let Some((target, task)) = &mut self.pick {
			let target = *target;
			if let Some(picked) = task.take() {
				self.pick = None;
				if let Some(file) = picked {
					match target {
						PickTarget::Base => self.start_loading_base(&ctx, file, strict),
						PickTarget::File(input) => self.start_loading_input(&ctx, file, Some(input)),
						PickTarget::Image(input) => {
							let task = model::load_input_from_image(file, input, self.format, strict);
							self.input_tasks.push(Task::spawn(&ctx, task));
						}
					}
				}
			}
		}

		if let Some(result) = self.loading.poll() {
			match result {
				Ok(base) => self.set_base(base),
				Err(error) => {
					cx.notify.error(&error);
					self.load_error = Some(error.to_string());
				}
			}
		}

		let mut loaded = Vec::new();
		self.input_tasks.retain_mut(|task| match task.take() {
			Some(result) => {
				loaded.push(result);
				false
			}
			None => true,
		});
		for result in loaded {
			match result {
				Ok(LoadedInput { input, data }) => {
					self.inputs.insert(input, data);
					self.select(input);
				}
				Err(error) => cx.notify.error(error),
			}
			self.refresh_checks();
		}

		if let Some(result) = self.building.poll() {
			let copyright = self.building_copyright.take();
			match result {
				Ok(Ok(output)) => self.set_output(output, copyright),
				Ok(Err(error)) => self.fail_build(BuildFailure::Build(error), cx),
				Err(error) => self.fail_build(BuildFailure::Worker(error), cx),
			}
		}

		if let Some(result) = self.saving.poll() {
			match result {
				Ok(SaveOutcome::Saved(place)) => cx.notify.success(format!("Saved {place}")),
				Ok(SaveOutcome::Cancelled) => {}
				Err(error) => cx.notify.error(format!("Cannot save: {error}")),
			}
		}
	}

	fn fail_build(&mut self, failure: BuildFailure, cx: &mut ToolContext<'_>) {
		cx.notify.error(&failure);
		self.build_error = Some(failure);
	}

	fn start_loading_input(&mut self, ctx: &egui::Context, file: FileHandle, target: Option<BootInput>) {
		let Some(base) = &self.base else {
			return;
		};
		let task = model::load_input_file(file, target, base.stage_names());
		self.input_tasks.push(Task::spawn(ctx, task));
	}

	fn set_base(&mut self, base: Base) {
		self.base_hex = Some(HexPanel::new(("shadowboot base", self.instance), Arc::clone(base.bytes())));
		self.highlights_dark = None;
		self.base = Some(Arc::new(base));
		self.inputs = LayerInputs::new();
		self.checks.clear();
		self.selected = None;
		self.output = None;
		// Work for the previous base would finish into this one.
		self.building = TaskSlot::new();
		self.input_tasks.clear();
		self.build_error = None;
		self.hex_source = HexSource::Base;
	}

	fn set_output(&mut self, output: BuildOutput, copyright: Option<String>) {
		let BuildOutput { image, summary } = output;
		let bytes: Arc<[u8]> = image.into();
		let region = BootRegion::parse(&bytes).expect("the compiler checks that its output parses");
		let layout = ChainLayout::of(&region);
		let hex = HexPanel::new(("shadowboot output", self.instance), Arc::clone(&bytes));
		self.highlights_dark = None;
		self.output = Some(Output { bytes, summary, layout, copyright, hex });
		self.build_error = None;
		self.hex_source = HexSource::Output;
	}

	fn refresh_checks(&mut self) {
		self.checks.clear();
		let Some(base) = &self.base else {
			return;
		};
		let region = base.region();
		let payload = base.payload().ok().map(|base| &base.payload);
		for (input, data) in self.inputs.iter() {
			self.checks.push((input, shadowboot::check_input(&region, payload, input, &data.bytes)));
		}
	}

	fn check(&self, input: BootInput) -> Option<&Result<(), shadowboot::Error>> {
		self.checks.iter().find_map(|(candidate, result)| (*candidate == input).then_some(result))
	}

	fn select(&mut self, input: BootInput) {
		self.selected = Some(input);
		let BootInput::Stage(role) = input else {
			return;
		};
		match self.hex_source {
			HexSource::Base => {
				let range = self.base.as_ref().and_then(|base| base.stage_range(role));
				if let (Some(range), Some(hex)) = (range, &mut self.base_hex) {
					hex.select(range);
				}
			}
			HexSource::Output => {
				if let Some(output) = &mut self.output
					&& let Some(stage) = output.layout.0.iter().find(|stage| stage.role == role)
				{
					let start = stage.offset as u64;
					output.hex.select(start..start + stage.size as u64);
				}
			}
		}
	}

	/// What keeps the current inputs and options from building, as the compiler would report it.
	fn problems(&self, settings: &ShadowbootSettings) -> Vec<String> {
		let mut problems = self.layer_problems(settings);
		if let Some(Err(error)) = settings.copyright.as_deref().map(str::parse::<Copyright>) {
			problems.push(error.to_string());
		}

		problems
	}

	/// The problems of the base, the inputs and the options that act on them, which the inputs
	/// card lists. The copyright text is checked where it is typed.
	fn layer_problems(&self, settings: &ShadowbootSettings) -> Vec<String> {
		let mut problems = Vec::new();
		let Some(base) = &self.base else {
			problems.push("No base image".to_owned());
			return problems;
		};

		let retail = base.kind() == ChainKind::Retail;
		if retail && !settings.ignore_retail_checks {
			problems.push("Retail base: shadowboot needs a devkit chain".to_owned());
		}
		if retail && settings.rebuild_se {
			problems.push(shadowboot::Error::RequiresDevkitChain { operation: DevkitOperation::RebuildSe }.to_string());
		}
		if settings.strict && !base.flash_warnings().is_empty() {
			problems.push(format!("{} integrity checks of the base failed", base.flash_warnings().len()));
		}
		let se = self.inputs.get(BootInput::Stage(StageRole::Se)).is_some();
		let component =
			self.inputs.get(BootInput::Hypervisor).is_some() || self.inputs.get(BootInput::Kernel).is_some();
		if se && component {
			problems.push(shadowboot::Error::SeReplacementConflict.to_string());
		}
		if se && settings.rebuild_se {
			problems.push(shadowboot::Error::SeRebuildConflict.to_string());
		}
		for (input, result) in &self.checks {
			if let Err(error) = result {
				problems.push(format!("{}: {error}", input_label(*input)));
			}
		}

		problems
	}

	fn start_build(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let Some(base) = &self.base else {
			self.start_pick(ctx, PickTarget::Base);
			return;
		};
		if self.building.is_running() {
			return;
		}
		let settings = &cx.settings.shadowboot;
		if let Some(problem) = self.problems(settings).into_iter().next() {
			cx.notify.error(problem);
			return;
		}

		let job = BuildJob {
			region: base.bytes().to_vec(),
			inputs: self.inputs.iter().map(|(input, data)| (input.file_name(), data.bytes.to_vec())).collect(),
			rebuild_se: settings.rebuild_se,
			bind: settings.bind,
			copyright: settings.copyright.clone(),
			ignore_retail_checks: settings.ignore_retail_checks,
			strict: settings.strict,
		};
		self.building_copyright = settings.copyright.clone();
		self.build_error = None;
		self.building.set(offload(ctx, job, model::build));
	}

	fn save_output(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let Some(output) = &self.output else {
			cx.notify.error("Nothing built yet");
			return;
		};
		self.saving.set(crate::io::save_file(ctx, CONSOLE_FILE_NAME.to_owned(), output.bytes.to_vec()));
	}

	/// Replaces the base file with the output where it lives, such as the `xboxromw2d.bin` of a
	/// console's hard disk opened from another tool.
	fn write_back(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let (Some(base), Some(output)) = (&self.base, &self.output) else {
			cx.notify.error("Nothing built yet");
			return;
		};
		let file = base.file().clone();
		let bytes = output.bytes.to_vec();
		self.saving.set(Task::spawn(ctx, async move {
			file.overwrite(&bytes).await?;
			Ok(SaveOutcome::Saved(file.location()))
		}));
	}

	/// Saves the hypervisor and kernel of the base as a layer's `boot` directory.
	fn extract_payload(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let Some(base) = &self.base else {
			return;
		};
		let payload = match base.payload() {
			Ok(base) => &base.payload,
			Err(error) => {
				cx.notify.error(error);
				return;
			}
		};
		let files = [(BootInput::Hypervisor, payload.hypervisor()), (BootInput::Kernel, payload.kernel())]
			.into_iter()
			.map(|(input, bytes)| OutputFile { path: format!("boot/{}", input.file_name()), bytes: bytes.to_vec() })
			.collect();
		let name = base.file().name();
		let stem = name.rsplit_once('.').map_or(name.as_str(), |(stem, _)| stem);
		self.saving.set(crate::io::save_files(ctx, format!("{stem}-layer"), files));
	}

	fn extract_input(&mut self, ctx: &egui::Context, input: BootInput) {
		let bytes = match self.inputs.get(input) {
			Some(data) => data.bytes.to_vec(),
			None => match self.base.as_ref().and_then(|base| base.input_bytes(input)) {
				Some(bytes) => bytes.to_vec(),
				None => return,
			},
		};
		self.saving.set(crate::io::save_file(ctx, input.file_name(), bytes));
	}

	fn use_output_as_base(&mut self, ctx: &egui::Context, strict: bool) {
		let Some(output) = &self.output else {
			return;
		};
		let file = FileHandle::Memory(MemoryFile::new(CONSOLE_FILE_NAME, Arc::clone(&output.bytes)));
		self.start_loading_base(ctx, file, strict);
	}

	fn run(&mut self, ctx: &egui::Context, id: &str, cx: &mut ToolContext<'_>) {
		match id {
			BUILD => self.start_build(ctx, cx),
			OPEN_BASE => self.start_pick(ctx, PickTarget::Base),
			SAVE => self.save_output(ctx, cx),
			EXTRACT_PAYLOAD => self.extract_payload(ctx, cx),
			WRITE_BACK => self.write_back(ctx, cx),
			USE_AS_BASE => self.use_output_as_base(ctx, cx.settings.shadowboot.strict),
			_ => {}
		}
	}

	fn empty(&mut self, ui: &mut Ui) {
		if self.loading.is_running() {
			progress_view(ui, "Opening base image", self.loading.progress());
			return;
		}
		if let Some(message) = &self.load_error {
			let dismissed = page(ui, |ui| error_banner(ui, message));
			if dismissed {
				self.load_error = None;
			}
		}

		let kind = ToolKind::Shadowboot;
		let mut open = false;
		empty_state(ui, kind.icon(), kind.name(), "Open a devkit flash or shadowboot image as the base", |ui| {
			open = tool_button(ui, icons::FOLDER_OPEN, "Open base image").clicked();
			format_combo(ui, self.instance, &mut self.format);
		});
		if open {
			self.start_pick(ui.ctx(), PickTarget::Base);
		}
	}

	fn toolbar(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let ctx = ui.ctx().clone();
		let building = self.building.is_running();
		let loading = self.loading.is_running();
		let problems = self.problems(&cx.settings.shadowboot);
		let has_output = self.output.is_some();
		let has_payload = self.base.as_ref().is_some_and(|base| base.payload().is_ok());
		let writable_base =
			self.base.as_ref().filter(|base| base.file().is_writable()).map(|base| base.file().location());
		let mut command = None;

		toolbar(ui, |ui| {
			let colors = theme::colors(ui);
			if loading {
				ui.spinner();
				ui.label(RichText::new("Opening base").color(colors.dim));
			}
			ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
				overflow_menu(ui, |ui| {
					if menu_entry(ui, true, icons::FOLDER_OPEN, "Open base").clicked() {
						command = Some(OPEN_BASE);
					}
					if menu_entry(ui, has_output && !building, icons::ARROW_FAT_LINES_UP, "Use output as base")
						.clicked()
					{
						command = Some(USE_AS_BASE);
					}
					if let Some(location) = &writable_base
						&& menu_entry(ui, has_output && !building, icons::ARROW_LINE_DOWN, "Write back")
							.on_hover_text(location)
							.clicked()
					{
						command = Some(WRITE_BACK);
					}
					ui.separator();
					if menu_entry(ui, has_payload, icons::EXPORT, "Extract HV and kernel")
						.on_hover_text("boot/hypervisor.bin and boot/xboxkrnl.exe")
						.clicked()
					{
						command = Some(EXTRACT_PAYLOAD);
					}
				});
				let build = ui
					.add_enabled_ui(!building && problems.is_empty(), |ui| tool_button(ui, icons::HAMMER, "Build"))
					.inner;
				let build = match problems.first() {
					Some(problem) => build.on_disabled_hover_text(problem),
					None => build,
				};
				if build.clicked() {
					command = Some(BUILD);
				}
				let save =
					ui.add_enabled_ui(has_output && !building, |ui| quiet_button(ui, icons::FLOPPY_DISK, "Save")).inner;
				if save.on_hover_text(CONSOLE_FILE_NAME).clicked() {
					command = Some(SAVE);
				}
				if building {
					ui.label(RichText::new("Building").color(colors.dim));
					ui.spinner();
				}
			});
		});

		if let Some(id) = command {
			self.run(&ctx, id, cx);
		}
	}

	/// The base's summary, with the format it is read as. Returns whether the format changed.
	fn base_card(&mut self, ui: &mut Ui, settings: &ShadowbootSettings) -> bool {
		let Some(base) = self.base.clone() else {
			return false;
		};
		let colors = theme::colors(ui);
		let region = base.region();
		let header = region.header();
		let mut format_changed = false;
		card(ui, Some("Base"), |ui| {
			PropertyGrid::show(ui, ("shadowboot base grid", self.instance), |grid| {
				grid.text("File", base.file().location());
				grid.row("Format", |ui| {
					ui.horizontal(|ui| {
						format_changed = format_combo(ui, self.instance, &mut self.format);
						ui.label(RichText::new(base.format().to_string()).color(colors.dim));
					});
				});
				let chain: Vec<&str> = region.chain().stages().map(|(role, _)| role.label()).collect();
				grid.text("Chain", format!("{} ({})", region.chain().kind(), chain.join(" ")));
				grid.mono("Build", header.build.get().to_string());
				grid.mono("Entry", format!("{:#x}", region.boot_chain_offset().get()));
				grid.mono(
					"Boot size",
					match header.declared_boot_size() {
						Some(size) => format!("{:#x}", size.get()),
						None => format!("{:#x} (file)", region.bytes().len()),
					},
				);
				if let Err(error) = shadowboot::output_size(&region) {
					grid.status("Output", false, error.to_string());
				}
				if let Some(copyright) = base.copyright() {
					grid.row("Copyright", |ui| ui.add(egui::Label::new(copyright).wrap()));
				}
				if let Some(sb) = base.input_bytes(BootInput::Stage(StageRole::Sb))
					&& let Ok(bound) = shadowboot::sb_is_bound(sb)
				{
					grid.text("SB binding", binding_text(bound, settings.bind));
				}
				if region.chain().kind() == ChainKind::Devkit {
					match base.payload() {
						Ok(payload) => {
							grid.mono("Hypervisor", format!("{:#x}", payload.payload.hypervisor().len()));
							grid.mono("Kernel", format!("{:#x}", payload.payload.kernel().len()));
							if payload.warnings.is_empty() {
								grid.status("SD", true, "Digest and signature verify");
							}
						}
						Err(error) => grid.status("SE", false, error.to_string()),
					}
				}
				let failed = base.flash_warnings().len();
				if failed != 0 {
					grid.status("Integrity", false, format!("{failed} failed checks"));
				}
			});

			if let Ok(payload) = base.payload() {
				for warning in &payload.warnings {
					ui.label(RichText::new(warning).color(colors.warn));
				}
			}
			if region.chain().kind() == ChainKind::Retail {
				let (_, first) = region.chain().stages().next().expect("a chain has stages");
				let warning = Warning::RetailBase { offset: first.offset().get(), name: first.name() };
				let color = if settings.ignore_retail_checks { colors.warn } else { colors.error };
				ui.add_space(4.0);
				ui.label(RichText::new(warning.to_string()).color(color));
			}
			if !base.flash_warnings().is_empty() {
				egui::CollapsingHeader::new("Integrity warnings")
					.id_salt(("shadowboot integrity", self.instance))
					.show(ui, |ui| {
						for warning in base.flash_warnings().iter().take(64) {
							ui.label(RichText::new(warning).color(colors.warn));
						}
					});
			}
		});

		format_changed
	}

	/// The inputs of the base, what replaces them, and the selected one in detail. Each row's
	/// context menu holds its actions, and a file dropped on a row replaces that input.
	fn inputs_card(&mut self, ui: &mut Ui, settings: &ShadowbootSettings) {
		const INPUT: f32 = 84.0;
		const BUILD: f32 = 52.0;
		const SIZE: f32 = 72.0;
		const CHECK: f32 = 16.0;

		let Some(base) = self.base.clone() else {
			return;
		};
		let colors = theme::colors(ui);
		let dragging = ui.ctx().input(|input| !input.raw.hovered_files.is_empty());
		let mut clicked = None;
		let mut action = None;
		let mut rows = Vec::new();
		card(ui, Some("Inputs"), |ui| {
			list_row(ui, egui::Sense::hover(), false, |ui| {
				let source = (ui.available_width() - INPUT - BUILD - SIZE - CHECK - 32.0).max(40.0);
				for (title, width) in [("Input", INPUT), ("Build", BUILD), ("Size", SIZE), ("Source", source)] {
					cell(ui, width, RichText::new(title).small().color(colors.dim));
				}
			});
			for input in base.inputs() {
				let replaced = self.inputs.get(input);
				let bytes = replaced.map(|data| &data.bytes[..]).or_else(|| base.input_bytes(input));
				let build = bytes
					.and_then(|bytes| model::input_header(input, bytes))
					.and_then(Result::ok)
					.map(|header| header.build().get().to_string());
				let size = bytes.map(|bytes| format!("{:#x}", bytes.len()));
				let source = replaced.map_or("Base", |data| data.source.as_str());
				let check = self.check(input);
				let response = list_row(ui, egui::Sense::click(), self.selected == Some(input), |ui| {
					let source_width = (ui.available_width() - INPUT - BUILD - SIZE - CHECK - 32.0).max(40.0);
					cell(ui, INPUT, RichText::new(input_label(input)));
					cell(ui, BUILD, mono_or_dash(build.as_deref(), colors));
					cell(ui, SIZE, mono_or_dash(size.as_deref(), colors));
					let source_text = match replaced {
						Some(_) => RichText::new(source),
						None => RichText::new(source).color(colors.dim),
					};
					cell(ui, source_width, source_text);
					match check {
						Some(Ok(())) => {
							ui.label(RichText::new(icons::CHECK_CIRCLE).color(colors.ok));
						}
						Some(Err(error)) => {
							ui.label(RichText::new(icons::X_CIRCLE).color(colors.error))
								.on_hover_text(error.to_string());
						}
						None => {}
					}
				});
				if dragging && response.contains_pointer() {
					ui.painter().rect_stroke(
						response.rect,
						3.0,
						egui::Stroke::new(1.0, colors.accent),
						egui::StrokeKind::Inside,
					);
				}
				rows.push((input, response.rect.intersect(ui.clip_rect())));
				if response.clicked() {
					clicked = Some(input);
				}
				response.context_menu(|ui| {
					let size = size.as_deref().unwrap_or("-");
					let build = build.as_deref().unwrap_or("-");
					let row = format!("{}\t{build}\t{size}\t{source}", input_label(input));
					if let Some(chosen) = input_menu(ui, input, replaced.is_some(), bytes, &row) {
						action = Some((input, chosen));
					}
				});
			}

			let problems = self.layer_problems(settings);
			if !problems.is_empty() {
				ui.add_space(6.0);
				for problem in problems {
					ui.label(RichText::new(problem).color(colors.error));
				}
			}

			if let Some(input) = self.selected {
				ui.add_space(12.0);
				self.input_details(ui, &base, input, settings);
			}
		});
		self.input_rows = rows;

		if let Some(input) = clicked {
			self.select(input);
		}
		let ctx = ui.ctx().clone();
		match action {
			Some((input, InputAction::Replace)) => self.start_pick(&ctx, PickTarget::File(input)),
			Some((input, InputAction::FromImage)) => self.start_pick(&ctx, PickTarget::Image(input)),
			Some((input, InputAction::Reset)) => {
				self.inputs.remove(input);
				self.refresh_checks();
			}
			Some((input, InputAction::Extract)) => self.extract_input(&ctx, input),
			None => {}
		}
	}

	/// The input under `pointer` in the inputs list as last drawn.
	fn input_at(&self, pointer: egui::Pos2) -> Option<BootInput> {
		self.input_rows.iter().find_map(|(input, rect)| rect.contains(pointer).then_some(*input))
	}

	fn input_details(&self, ui: &mut Ui, base: &Base, input: BootInput, settings: &ShadowbootSettings) {
		let colors = theme::colors(ui);
		let replaced = self.inputs.get(input);
		let bytes = replaced.map(|data| &data.bytes[..]).or_else(|| base.input_bytes(input));
		ui.label(RichText::new(input_label(input)).strong().color(colors.strong));
		PropertyGrid::show(ui, ("shadowboot input grid", self.instance), |grid| {
			let Some(bytes) = bytes else {
				grid.status("Status", false, "The base SE does not decompress");
				return;
			};
			if let BootInput::Stage(role) = input
				&& replaced.is_none()
				&& let Some(stage) = base.stage(role)
			{
				grid.mono("Offset", format!("{:#x}", stage.offset().get()));
			}
			match model::input_header(input, bytes) {
				Some(Ok(header)) => {
					grid.mono("Magic", header.name().to_string());
					grid.mono("Build", format!("{}.{}", header.build().get(), header.qfe()));
					grid.mono("Flags", format!("{:#06x}", header.flags()));
					grid.mono("Entry", format!("{:#x}", header.entry()));
					grid.mono("Size", format!("{:#x}", header.size().get()));
				}
				Some(Err(error)) => grid.status("Header", false, error.to_string()),
				None => {
					grid.mono("Size", format!("{:#x} ({})", bytes.len(), format_size(bytes.len() as u64)));
					let pe = bytes.starts_with(b"MZ");
					grid.status("Image", pe, if pe { "PE" } else { "Not a PE image" });
				}
			}
			if input == BootInput::Stage(StageRole::Sb)
				&& let Ok(bound) = shadowboot::sb_is_bound(bytes)
			{
				grid.text("Binding", binding_text(bound, settings.bind));
			}
			match self.check(input) {
				Some(Ok(())) => grid.status("Status", true, "Ready"),
				Some(Err(error)) => grid.status("Status", false, error.to_string()),
				None => {}
			}
		});
	}

	fn options_card(&self, ui: &mut Ui, settings: &mut ShadowbootSettings) {
		let colors = theme::colors(ui);
		let base_copyright = self.base.as_ref().and_then(|base| base.copyright());
		card(ui, Some("Options"), |ui| {
			ui.checkbox(&mut settings.bind, "Keep SB binding").on_hover_text("--bind");
			ui.checkbox(&mut settings.rebuild_se, "Rebuild SE").on_hover_text("--rebuild-se");
			let advanced = settings.ignore_retail_checks || settings.strict || settings.copyright.is_some();
			egui::CollapsingHeader::new("Advanced")
				.id_salt(("shadowboot advanced", self.instance))
				.default_open(advanced)
				.show(ui, |ui| {
					ui.checkbox(&mut settings.ignore_retail_checks, "Ignore retail checks")
						.on_hover_text("--ignore-retail-checks");
					ui.checkbox(&mut settings.strict, "Strict")
						.on_hover_text("--strict: failed ECC and SD checks are errors");
					let mut custom = settings.copyright.is_some();
					if ui.checkbox(&mut custom, "Custom copyright").changed() {
						settings.copyright = custom.then(|| base_copyright.unwrap_or_default());
					}
					if let Some(text) = &mut settings.copyright {
						ui.add(egui::TextEdit::singleline(text).desired_width(f32::INFINITY));
						if let Err(error) = text.parse::<Copyright>() {
							ui.label(RichText::new(error.to_string()).color(colors.error));
						}
					}
				});
		});
	}

	fn output_card(&mut self, ui: &mut Ui) {
		const STAGE: f32 = 84.0;
		const OFFSET: f32 = 96.0;

		let colors = theme::colors(ui);
		if let Some(error) = &self.build_error {
			let dismissed = error_banner(ui, &error.to_string());
			if let BuildFailure::Build(BuildError::Integrity { warnings }) = error {
				for warning in warnings {
					ui.label(RichText::new(warning).color(colors.warn));
				}
			}
			if dismissed {
				self.build_error = None;
			}
			ui.add_space(10.0);
		}

		let Some(output) = &mut self.output else {
			return;
		};
		let mut selected = None;
		let mut extract = None;
		card(ui, Some("Output"), |ui| {
			PropertyGrid::show(ui, ("shadowboot output grid", self.instance), |grid| {
				grid.mono("Size", format!("{:#x} ({})", output.bytes.len(), format_size(output.bytes.len() as u64)));
				grid.text("Replaced", output.summary.replaced_boot_stages.to_string());
				grid.text("SE", if output.summary.rebuilt_se { "Rebuilt" } else { "Kept" });
				grid.text("SD", if output.summary.updated_sd_signature { "Digest updated and signed" } else { "Kept" });
				grid.text("SB binding", capitalized(&output.summary.binding));
				grid.text("Copyright", output.copyright.as_deref().unwrap_or("Base"));
			});
			for warning in &output.summary.warnings {
				ui.label(RichText::new(warning).color(colors.warn));
			}

			ui.add_space(8.0);
			list_row(ui, egui::Sense::hover(), false, |ui| {
				cell(ui, STAGE, RichText::new("Stage").small().color(colors.dim));
				cell(ui, OFFSET, RichText::new("Offset").small().color(colors.dim));
				cell(ui, ui.available_width(), RichText::new("Size").small().color(colors.dim));
			});
			for stage in &output.layout.0 {
				let range = stage.offset..stage.offset + stage.size;
				let offset = format!("{:#x}", stage.offset);
				let size = format!("{:#x}", stage.size);
				let response = list_row(ui, egui::Sense::click(), false, |ui| {
					cell(ui, STAGE, RichText::new(stage.role.label()));
					cell(ui, OFFSET, RichText::new(offset.as_str()).monospace());
					cell(ui, ui.available_width(), RichText::new(size.as_str()).monospace());
				});
				if response.clicked() {
					selected = Some(range.start as u64..range.end as u64);
				}
				response.context_menu(|ui| {
					if menu_item(ui, icons::EXPORT, "Extract") {
						extract = Some((stage.role, range.clone()));
					}
					ui.separator();
					if menu_item(ui, icons::COPY, "Copy") {
						ui.ctx().copy_text(format!("{}\t{offset}\t{size}", stage.role.label()));
					}
					if menu_item(ui, icons::COPY_SIMPLE, "Copy offset") {
						ui.ctx().copy_text(offset.clone());
					}
					bytes_menu_items(ui, &output.bytes[range.clone()]);
				});
			}
		});
		if let Some(range) = selected {
			output.hex.select(range);
			self.hex_source = HexSource::Output;
		}

		if let Some((role, range)) = extract {
			let name = BootInput::Stage(role).file_name();
			let bytes = output.bytes[range].to_vec();
			self.saving.set(crate::io::save_file(ui.ctx(), name, bytes));
		}
	}

	fn hex_view(&mut self, ui: &mut Ui) {
		let dark = ui.visuals().dark_mode;
		if self.highlights_dark != Some(dark) {
			self.tint_highlights(ui);
			self.highlights_dark = Some(dark);
		}

		let hex = match self.hex_source {
			HexSource::Output => self.output.as_mut().map(|output| &mut output.hex),
			HexSource::Base => self.base_hex.as_mut(),
		};
		if let Some(hex) = hex {
			hex.show(ui);
		}
	}

	/// Tints the stages of the base and the output for the current theme.
	fn tint_highlights(&mut self, ui: &Ui) {
		if let (Some(base), Some(hex)) = (&self.base, &mut self.base_hex) {
			let region = base.region();
			hex.set_highlights(highlights(ui, region.boot_chain_offset().get(), &ChainLayout::of(&region)));
		}
		if let Some(output) = &mut self.output {
			let entry = output.layout.0.first().map_or(sfcx::boot::FLASH_HEADER_SIZE, |stage| stage.offset);
			output.hex.set_highlights(highlights(ui, entry, &output.layout));
		}
	}
}

/// `text` with its first letter in upper case, for the compiler's lower-case report words.
fn capitalized(text: &str) -> String {
	let mut chars = text.chars();
	match chars.next() {
		Some(first) => first.to_uppercase().chain(chars).collect(),
		None => String::new(),
	}
}

/// The short name of an input, as the inputs table lists it.
fn input_label(input: BootInput) -> &'static str {
	match input {
		BootInput::Stage(role) => role.label(),
		BootInput::Hypervisor => "Hypervisor",
		BootInput::Kernel => "Kernel",
	}
}

fn mono_or_dash(text: Option<&str>, colors: &theme::Colors) -> RichText {
	match text {
		Some(text) => RichText::new(text).monospace(),
		None => RichText::new("-").color(colors.dim),
	}
}

/// The read format choice of the base image.
fn format_combo(ui: &mut Ui, instance: u64, format: &mut FormatSelection) -> bool {
	let label = FORMATS.iter().find(|(candidate, _)| candidate == format).map_or("Auto", |(_, label)| *label);
	let mut changed = false;
	egui::ComboBox::from_id_salt(("shadowboot format", instance)).selected_text(label).show_ui(ui, |ui| {
		for (candidate, label) in FORMATS {
			changed |= ui.selectable_value(format, candidate, label).changed();
		}
	});

	changed
}

/// A menu item that can be disabled.
fn menu_entry(ui: &mut Ui, enabled: bool, icon: &str, label: &str) -> egui::Response {
	ui.add_enabled(enabled, egui::Button::new(format!("{icon}  {label}")))
}

/// A full-width list row. With a click sense, hovering tints it and `selected` marks it; `cells`
/// lay out its columns from the left.
fn list_row(ui: &mut Ui, sense: egui::Sense, selected: bool, cells: impl FnOnce(&mut Ui)) -> egui::Response {
	let height = ui.spacing().interact_size.y + 2.0;
	let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), height), sense);
	let visuals = ui.visuals();
	if selected {
		ui.painter().rect_filled(rect, 3.0, visuals.selection.bg_fill.gamma_multiply(0.35));
	} else if sense.senses_click() && response.hovered() {
		ui.painter().rect_filled(rect, 3.0, visuals.widgets.hovered.weak_bg_fill);
	}

	let inner = rect.shrink2(egui::vec2(6.0, 0.0));
	let mut row = ui.new_child(egui::UiBuilder::new().max_rect(inner).layout(Layout::left_to_right(Align::Center)));
	cells(&mut row);

	if sense.senses_click() { response.on_hover_cursor(egui::CursorIcon::PointingHand) } else { response }
}

/// A column of a [`list_row`]: `text` truncated to `width`.
fn cell(ui: &mut Ui, width: f32, text: RichText) {
	let size = egui::vec2(width.max(0.0), ui.available_height());
	ui.allocate_ui_with_layout(size, Layout::left_to_right(Align::Center), |ui| {
		ui.set_width(size.x);
		ui.add(egui::Label::new(text).truncate());
	});
}

/// The actions on an input and the copies of its row, as the row's context menu offers them.
fn input_menu(ui: &mut Ui, input: BootInput, replaced: bool, bytes: Option<&[u8]>, row: &str) -> Option<InputAction> {
	let mut action = None;
	if menu_item(ui, icons::FILE, "Replace") {
		action = Some(InputAction::Replace);
	}
	if menu_item(ui, icons::STACK, "From image") {
		action = Some(InputAction::FromImage);
	}
	if replaced && menu_item(ui, icons::ARROW_COUNTER_CLOCKWISE, "Reset") {
		action = Some(InputAction::Reset);
	}
	if bytes.is_some() && menu_item(ui, icons::EXPORT, "Extract") {
		action = Some(InputAction::Extract);
	}
	ui.separator();
	if menu_item(ui, icons::COPY, "Copy") {
		ui.ctx().copy_text(row.to_owned());
	}
	if let (BootInput::Stage(_) | BootInput::Hypervisor, Some(header)) =
		(input, bytes.and_then(|bytes| bytes.get(..0x10)))
		&& menu_item(ui, icons::COPY_SIMPLE, "Copy header as hex")
	{
		ui.ctx().copy_text(crate::widgets::common::hex_string(header));
	}

	action
}

fn binding_text(bound: bool, keep: bool) -> &'static str {
	match (bound, keep) {
		(false, _) => "Unbound",
		(true, true) => "Bound, kept",
		(true, false) => "Bound, cleared on build",
	}
}

/// Tints the flash header and each stage of `layout`. The tints are opaque, blended into the
/// panel color, so the hex view keeps its text color readable over them.
fn highlights(ui: &Ui, entry: usize, layout: &ChainLayout) -> Vec<Highlight> {
	let colors = theme::colors(ui);
	let palette = [colors.accent, colors.ok, colors.warn, colors.folder, colors.error, colors.dim];
	let background = ui.visuals().panel_fill;
	let tint = |color: Color32| background.lerp_to_gamma(color, 0.22);

	let mut highlights = Vec::with_capacity(layout.0.len() + 1);
	highlights
		.push(Highlight { range: 0..entry.min(sfcx::boot::FLASH_HEADER_SIZE) as u64, color: tint(colors.border) });
	for (index, stage) in layout.0.iter().enumerate() {
		let start = stage.offset as u64;
		highlights
			.push(Highlight { range: start..start + stage.size as u64, color: tint(palette[index % palette.len()]) });
	}

	highlights
}

impl Tool for ShadowbootTool {
	fn kind(&self) -> ToolKind {
		ToolKind::Shadowboot
	}

	fn title(&self) -> String {
		match &self.base {
			Some(base) => base.file().name(),
			None => self.kind().name().to_owned(),
		}
	}

	fn ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		self.poll(ui, cx);

		if self.base.is_none() {
			self.empty(ui);
			return;
		}

		self.toolbar(ui, cx);
		// The hex view keeps at least the room for its sixteen columns and text pane.
		let widest = (ui.available_width() - 640.0).clamp(360.0, 720.0);
		let side = egui::Panel::left(("shadowboot side", self.instance))
			.resizable(true)
			.default_size(470.0_f32.min(widest))
			.size_range(360.0..=widest);
		side.show(ui, |ui| {
			egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
				page(ui, |ui| {
					if self.base_card(ui, &cx.settings.shadowboot)
						&& let Some(base) = &self.base
					{
						let file = base.file().clone();
						self.start_loading_base(ui.ctx(), file, cx.settings.shadowboot.strict);
					}
					self.inputs_card(ui, &cx.settings.shadowboot);
					self.options_card(ui, &mut cx.settings.shadowboot);
					self.output_card(ui);
				});
			});
		});
		egui::CentralPanel::no_frame().show(ui, |ui| {
			let previous = self.hex_source;
			let views: &[(HexSource, &str)] = if self.output.is_some() {
				&[(HexSource::Base, "Base"), (HexSource::Output, "Output")]
			} else {
				&[(HexSource::Base, "Base")]
			};
			view_bar(ui, &mut self.hex_source, views, |_| {});
			if self.hex_source != previous
				&& let Some(input) = self.selected
			{
				self.select(input);
			}
			self.hex_view(ui);
		});
	}

	fn has_document(&self) -> bool {
		self.base.is_some()
			|| self.loading.is_running()
			|| self.queued.iter().any(|queued| matches!(queued, Queued::Base(_)))
	}

	fn open(&mut self, file: FileHandle, _cx: &mut ToolContext<'_>) {
		self.queued.push(Queued::Base(file));
	}

	/// An empty tab takes the first flash or shadowboot image as its base. A tab with a base
	/// takes stage files, `hypervisor.bin` and `xboxkrnl.exe` as inputs.
	fn drop_files(
		&mut self,
		dropped: Vec<Dropped>,
		pointer: Option<egui::Pos2>,
		_cx: &mut ToolContext<'_>,
	) -> Vec<Dropped> {
		let mut rest = Vec::new();
		let mut has_base = self.has_document();
		let target = pointer.filter(|_| self.base.is_some()).and_then(|pointer| self.input_at(pointer));
		for item in dropped {
			match (item, target) {
				(Dropped::File { file, kind: FileKind::Flash | FileKind::Shadowboot }, _) if !has_base => {
					self.queued.push(Queued::Base(file));
					has_base = true;
				}
				(Dropped::File { file, kind: FileKind::Flash | FileKind::Shadowboot }, Some(input)) => {
					self.queued.push(Queued::InputFromImage(file, input));
				}
				(Dropped::File { file, .. }, Some(input)) => self.queued.push(Queued::InputFor(file, input)),
				(Dropped::File { file, kind }, None)
					if self.has_document()
						&& (kind == FileKind::Unknown
							|| BootInput::from_file_name(&file.name().to_ascii_lowercase()).is_some()) =>
				{
					self.queued.push(Queued::Input(file));
				}
				(other, _) => rest.push(other),
			}
		}

		rest
	}

	fn commands(&self) -> Vec<Command> {
		let mut commands =
			vec![Command { id: OPEN_BASE, title: "Open base image" }, Command { id: BUILD, title: "Build" }];
		if self.output.is_some() {
			commands.push(Command { id: SAVE, title: "Save image" });
			commands.push(Command { id: USE_AS_BASE, title: "Use output as base" });
			if self.base.as_ref().is_some_and(|base| base.file().is_writable()) {
				commands.push(Command { id: WRITE_BACK, title: "Write image back to base file" });
			}
		}
		if self.base.as_ref().is_some_and(|base| base.payload().is_ok()) {
			commands.push(Command { id: EXTRACT_PAYLOAD, title: "Extract hypervisor and kernel" });
		}

		commands
	}

	fn run_command(&mut self, id: &str, _cx: &mut ToolContext<'_>) {
		let id = match id {
			BUILD => BUILD,
			OPEN_BASE => OPEN_BASE,
			SAVE => SAVE,
			EXTRACT_PAYLOAD => EXTRACT_PAYLOAD,
			WRITE_BACK => WRITE_BACK,
			USE_AS_BASE => USE_AS_BASE,
			_ => return,
		};
		self.queued.push(Queued::Command(id));
	}
}
