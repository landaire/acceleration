//! The Flash tool: NAND images as xeBuild and J-Runner show them, with the keyvault, SMC, boot
//! loader and ECC operations that do not build an image.

mod filesystem;
mod panels;

use std::io;
use std::sync::Arc;

use egui::Align;
use egui::Layout;
use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;
use sfcx::Layout as ImageLayout;
use sfcx::raw::RawKind;
use sfcx::retail::BlockInfo;
use sfcx::retail::BlockMapPlan;
use sfcx::retail::BlockState;
use sfcx::retail::Decryption;
use sfcx::retail::EccRemoval;
use sfcx::retail::FlashReport;
use sfcx::retail::Loader;
use sfcx::retail::Verification;
use sfcx::retail::default_raw_kind;
use xecrypt::keyvault::CpuKey;
use xecrypt::keyvault::CpuKeyParseError;
use xecrypt::symmetric::BOOT_ROM_CB_KEY;

use crate::io::FileHandle;
use crate::io::OutputFile;
use crate::io::SaveOutcome;
use crate::notify::Notifier;
use crate::settings::Settings;
use crate::tasks::OffloadError;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::theme;
use crate::tools::Command;
use crate::tools::Tool;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::widgets::common::empty_state;
use crate::widgets::common::error_banner;
use crate::widgets::common::hex_string;
use crate::widgets::common::overflow_menu;
use crate::widgets::common::page;
use crate::widgets::common::progress_view;
use crate::widgets::common::quiet_button;
use crate::widgets::common::tool_button;
use crate::widgets::common::view_bar;
use crate::widgets::copy::menu_item;
use crate::widgets::hex::HexPanel;

use filesystem::FilesystemView;

const OPEN: Command = Command { id: "flash.open", title: "Open flash image" };
const SAVE: Command = Command { id: "flash.save", title: "Save flash image" };
const SAVE_AS: Command = Command { id: "flash.save_as", title: "Save flash image as" };
const EXTRACT_KEY_VAULT: Command = Command { id: "flash.extract_keyvault", title: "Extract keyvault" };
const REPLACE_KEY_VAULT: Command = Command { id: "flash.replace_keyvault", title: "Replace keyvault" };
const EXTRACT_SMC: Command = Command { id: "flash.extract_smc", title: "Extract SMC" };
const REPLACE_SMC: Command = Command { id: "flash.replace_smc", title: "Replace SMC" };
const EXTRACT_LOADERS: Command = Command { id: "flash.extract_loaders", title: "Extract boot loaders" };
const REMOVE_ECC: Command = Command { id: "flash.remove_ecc", title: "Remove ECC" };
const ADD_ECC: Command = Command { id: "flash.add_ecc", title: "Add ECC" };
const RECOMPUTE_ECC: Command = Command { id: "flash.recompute_ecc", title: "Recompute ECC" };

pub const LAUNCH_COMMANDS: &[Command] = &[OPEN];

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct FlashSettings {
	/// Whether CPU keys that decrypt a keyvault are kept, by console serial.
	pub remember_cpu_keys: bool,
	pub known_cpu_keys: Vec<KnownCpuKey>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct KnownCpuKey {
	pub serial: String,
	/// 32 hex digits.
	pub cpu_key: String,
}

impl FlashSettings {
	fn remember(&mut self, serial: &str, cpu_key: &CpuKey) {
		let cpu_key = cpu_key.to_string();
		match self.known_cpu_keys.iter_mut().find(|known| known.serial == serial) {
			Some(known) => known.cpu_key = cpu_key,
			None => self.known_cpu_keys.push(KnownCpuKey { serial: serial.to_owned(), cpu_key }),
		}
	}

	/// The remembered keys. An entry edited into something that is not a CPU key is skipped.
	fn keys(&self) -> impl Iterator<Item = CpuKey> + '_ {
		self.known_cpu_keys.iter().filter_map(|known| known.cpu_key.parse().ok())
	}
}

/// A request that needs the egui context, which commands do not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
	Open,
	Save,
	SaveAs,
	ExtractKeyVault { decrypted: bool },
	Replace(Replacement),
	ExtractSmc { decrypted: bool },
	ExtractLoader { index: usize, decrypted: bool },
	ExtractLoaders,
	RemoveEcc,
	AddEcc,
	RecomputeEcc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Replacement {
	KeyVault,
	Smc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Panel {
	Overview,
	Loaders,
	KeyVault,
	Smc,
	Blocks,
	Filesystem,
}

impl Panel {
	const ALL: [Self; 6] = [Self::Overview, Self::Loaders, Self::KeyVault, Self::Smc, Self::Blocks, Self::Filesystem];

	const fn label(self) -> &'static str {
		match self {
			Self::Overview => "Overview",
			Self::Loaders => "Boot loaders",
			Self::KeyVault => "Keyvault",
			Self::Smc => "SMC",
			Self::Blocks => "Blocks",
			Self::Filesystem => "Filesystem",
		}
	}
}

/// An image read and analyzed.
struct Analyzed {
	name: String,
	bytes: Arc<[u8]>,
	report: FlashReport,
	blocks: Vec<BlockInfo>,
}

/// A raw geometry as it crosses to a worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Geometry {
	SmallBlock,
	BigOnSmallBlock,
	BigBlock,
	BigBlock256K,
}

impl Geometry {
	const ALL: [Self; 4] = [Self::SmallBlock, Self::BigOnSmallBlock, Self::BigBlock, Self::BigBlock256K];

	const fn kind(self) -> RawKind {
		match self {
			Self::SmallBlock => RawKind::SmallBlock,
			Self::BigOnSmallBlock => RawKind::BigOnSmallBlock,
			Self::BigBlock => RawKind::BigBlock,
			Self::BigBlock256K => RawKind::BigBlock256K,
		}
	}

	fn of(kind: RawKind) -> Self {
		Self::ALL.into_iter().find(|geometry| geometry.kind() == kind).expect("every raw kind has a geometry")
	}
}

fn check_blocks((bytes, plan): (Vec<u8>, BlockMapPlan)) -> Vec<BlockInfo> {
	plan.block_map(&bytes)
}

fn add_ecc((bytes, geometry): (Vec<u8>, Geometry)) -> Result<Vec<u8>, String> {
	sfcx::retail::add_ecc(&bytes, geometry.kind()).map_err(|error| format!("Cannot add ECC: {error}"))
}

fn recompute_ecc(mut bytes: Vec<u8>) -> Result<Vec<u8>, String> {
	sfcx::retail::recompute_ecc(&mut bytes);
	Ok(bytes)
}

fn remove_ecc((bytes, removal): (Vec<u8>, EccRemoval)) -> Result<Vec<u8>, String> {
	Ok(removal.apply(&bytes))
}

/// What happens with an image once a worker has checked its blocks.
enum Purpose {
	Open { file: FileHandle },
	Edit { format_changed: bool, message: String },
}

/// An analyzed image whose blocks a worker is checking.
struct Checking {
	purpose: Purpose,
	name: String,
	bytes: Arc<[u8]>,
	report: FlashReport,
}

/// An operation whose new image a worker is producing.
struct Transform {
	status: &'static str,
	name: String,
	format_changed: bool,
	message: String,
}

/// What the CPU key field holds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyStatus {
	Empty,
	Invalid(String),
	Verified,
	Wrong,
	/// The key parses, but the image has no keyvault to check it against.
	Unchecked(String),
}

struct Document {
	/// The file the image came from; `None` once an operation changed its format.
	file: Option<FileHandle>,
	name: String,
	bytes: Arc<[u8]>,
	report: FlashReport,
	blocks: Vec<BlockInfo>,
	/// Whether the image differs from the file.
	modified: bool,
	cpu_key_text: String,
	cpu_key: Option<CpuKey>,
	key_status: KeyStatus,
	panel: Panel,
	loader: usize,
	loader_hex: Option<(usize, HexPanel)>,
	key_vault_hex: Option<HexPanel>,
	smc_hex: Option<HexPanel>,
	problems_only: bool,
	filesystem: FilesystemView,
}

impl Document {
	fn new(file: Option<FileHandle>, analyzed: Analyzed, cpu_key: Option<CpuKey>, modified: bool) -> Self {
		let mut document = Self {
			file,
			name: analyzed.name,
			bytes: analyzed.bytes,
			report: analyzed.report,
			blocks: analyzed.blocks,
			modified,
			cpu_key_text: cpu_key.map(|key| key.to_string()).unwrap_or_default(),
			cpu_key,
			key_status: KeyStatus::Empty,
			panel: Panel::Overview,
			loader: 0,
			loader_hex: None,
			key_vault_hex: None,
			smc_hex: None,
			problems_only: false,
			filesystem: FilesystemView::new(),
		};
		document.key_status = document.check_key();
		document
	}

	/// Replaces the image after an operation, keeping the CPU key and the view.
	fn replace(&mut self, analyzed: Analyzed, format_changed: bool) {
		if format_changed {
			self.file = None;
		}
		self.name = analyzed.name;
		self.bytes = analyzed.bytes;
		self.report = analyzed.report;
		self.blocks = analyzed.blocks;
		self.modified = true;
		self.loader = self.loader.min(self.report.loaders().len().saturating_sub(1));
		self.invalidate_views();
		self.filesystem = FilesystemView::new();
		self.key_status = self.check_key();
	}

	fn invalidate_views(&mut self) {
		self.loader_hex = None;
		self.key_vault_hex = None;
		self.smc_hex = None;
	}

	fn check_key(&self) -> KeyStatus {
		let Some(cpu_key) = &self.cpu_key else {
			return KeyStatus::Empty;
		};
		match self.report.verify_cpu_key(cpu_key) {
			Ok(true) => KeyStatus::Verified,
			Ok(false) => KeyStatus::Wrong,
			Err(error) => KeyStatus::Unchecked(error.to_string()),
		}
	}

	fn set_cpu_key(&mut self, cpu_key: Option<CpuKey>) {
		if cpu_key == self.cpu_key {
			return;
		}
		self.cpu_key = cpu_key;
		self.report.set_cpu_key(cpu_key.as_ref());
		self.invalidate_views();
		self.key_status = self.check_key();
	}

	/// Applies the CPU key field once it holds a key or nothing.
	fn apply_key_text(&mut self, settings: &mut FlashSettings) {
		let text = self.cpu_key_text.trim();
		if text.is_empty() {
			self.set_cpu_key(None);
			return;
		}
		match text.parse::<CpuKey>() {
			Ok(cpu_key) => {
				self.set_cpu_key(Some(cpu_key));
				if self.key_status == KeyStatus::Verified && settings.remember_cpu_keys {
					self.remember_key(settings);
				}
			}
			Err(error) => {
				self.set_cpu_key(None);
				self.key_status = match error {
					CpuKeyParseError::Length { digits } if digits < 32 => KeyStatus::Empty,
					error => KeyStatus::Invalid(error.to_string()),
				};
			}
		}
	}

	fn remember_key(&self, settings: &mut FlashSettings) {
		let Some(cpu_key) = &self.cpu_key else {
			return;
		};
		let Ok(Some(slot)) = self.report.key_vault() else {
			return;
		};
		if let Some(Ok(decrypted)) = &slot.decrypted {
			settings.remember(decrypted.details.keyvault.console_serial(), cpu_key);
		}
	}

	/// Tries the remembered CPU keys against the keyvault.
	fn try_known_keys(&mut self, settings: &FlashSettings) {
		if self.cpu_key.is_some() || !settings.remember_cpu_keys {
			return;
		}
		let found = settings.keys().find(|cpu_key| self.report.verify_cpu_key(cpu_key).is_ok_and(|valid| valid));
		if let Some(cpu_key) = found {
			self.cpu_key_text = cpu_key.to_string();
			self.set_cpu_key(Some(cpu_key));
		}
	}

	fn stem(&self) -> &str {
		self.name.rsplit_once('.').map_or(self.name.as_str(), |(stem, _)| stem)
	}

	fn is_raw(&self) -> bool {
		matches!(self.report.image().layout(), ImageLayout::Raw(_))
	}

	fn bad_blocks(&self) -> usize {
		self.blocks.iter().filter(|block| block.state == BlockState::Bad).count()
	}

	fn ecc_errors(&self) -> u32 {
		self.blocks.iter().filter_map(|block| block.ecc_errors).sum()
	}
}

enum State {
	Empty,
	Loading { name: String },
	Failed { message: String },
	Open(Box<Document>),
}

/// The geometry dialog of "Add ECC".
struct AddEccDialog {
	geometry: Geometry,
}

pub struct FlashTool {
	state: State,
	pending: Vec<Action>,
	add_ecc: Option<AddEccDialog>,
	confirm_save: bool,
	/// A file `open` received, loaded on the next frame.
	pending_file: Option<FileHandle>,
	/// A file to open in place of a modified image, waiting for the user to confirm.
	confirm_open: Option<FileHandle>,
	/// Changes whenever the image bytes do, by loading or editing. A save that finishes marks the
	/// image unmodified only when it wrote the current revision.
	revision: u64,
	picking: TaskSlot<Option<FileHandle>>,
	reading: TaskSlot<(FileHandle, io::Result<Vec<u8>>)>,
	checking: Option<Checking>,
	check_task: TaskSlot<Result<Vec<BlockInfo>, OffloadError>>,
	transform: Option<Transform>,
	transform_task: TaskSlot<Result<Result<Vec<u8>, String>, OffloadError>>,
	replace_picking: TaskSlot<Option<FileHandle>>,
	/// What the file being picked replaces.
	replacement: Replacement,
	replace_reading: TaskSlot<(Replacement, String, io::Result<Vec<u8>>)>,
	saving: TaskSlot<io::Result<SaveOutcome>>,
	writing: TaskSlot<(u64, io::Result<String>)>,
}

impl FlashTool {
	pub fn new() -> Self {
		Self {
			state: State::Empty,
			pending: Vec::new(),
			add_ecc: None,
			confirm_save: false,
			pending_file: None,
			confirm_open: None,
			revision: 0,
			picking: TaskSlot::new(),
			reading: TaskSlot::new(),
			checking: None,
			check_task: TaskSlot::new(),
			transform: None,
			transform_task: TaskSlot::new(),
			replace_picking: TaskSlot::new(),
			replacement: Replacement::KeyVault,
			replace_reading: TaskSlot::new(),
			saving: TaskSlot::new(),
			writing: TaskSlot::new(),
		}
	}

	fn document(&self) -> Option<&Document> {
		match &self.state {
			State::Open(document) => Some(document),
			State::Empty | State::Loading { .. } | State::Failed { .. } => None,
		}
	}

	fn document_mut(&mut self) -> Option<&mut Document> {
		match &mut self.state {
			State::Open(document) => Some(document),
			State::Empty | State::Loading { .. } | State::Failed { .. } => None,
		}
	}

	/// What an operation in progress is doing, or `None` when nothing runs.
	fn busy_status(&self) -> Option<&'static str> {
		if self.replace_reading.is_running() {
			return Some("Reading");
		}
		if let Some(transform) = &self.transform {
			return Some(transform.status);
		}
		self.checking.as_ref().map(|_| "Checking blocks")
	}

	/// Opens `file`, first asking when that would drop unsaved changes.
	fn request_open(&mut self, ctx: &egui::Context, file: FileHandle) {
		if self.has_unsaved_changes() {
			self.confirm_open = Some(file);
		} else {
			self.start_loading(ctx, file);
		}
	}

	/// Replaces the image with `file`. Work started on the old image is dropped so that none of
	/// its results reach the new one.
	fn start_loading(&mut self, ctx: &egui::Context, file: FileHandle) {
		self.revision += 1;
		self.pending.clear();
		self.add_ecc = None;
		self.confirm_save = false;
		self.checking = None;
		self.check_task = TaskSlot::new();
		self.transform = None;
		self.transform_task = TaskSlot::new();
		self.replace_picking = TaskSlot::new();
		self.replace_reading = TaskSlot::new();
		self.state = State::Loading { name: file.name() };
		self.reading.set(Task::spawn(ctx, async move {
			let result = file.read_all().await;
			(file, result)
		}));
	}

	fn confirm_open_ui(&mut self, ui: &Ui) {
		if self.confirm_open.is_none() {
			return;
		}
		let name = self.document().map(|document| document.name.clone()).unwrap_or_default();
		let mut open = false;
		let mut cancel = false;
		let response = egui::Modal::new(ui.scope_id().with("confirm open")).show(ui.ctx(), |ui| {
			ui.set_width(360.0);
			ui.label(RichText::new(format!("Close {name}?")).strong());
			ui.add_space(4.0);
			ui.label("Its changes are not saved and will be lost.");
			ui.add_space(10.0);
			ui.horizontal(|ui| {
				if ui.button(format!("{}  Open without saving", icons::TRASH)).clicked() {
					open = true;
				}
				if ui.button("Cancel").clicked() {
					cancel = true;
				}
			});
		});
		if open {
			if let Some(file) = self.confirm_open.take() {
				self.start_loading(ui.ctx(), file);
			}
		} else if cancel || response.should_close() {
			self.confirm_open = None;
		}
	}

	/// Analyzes `bytes` and hands the block check, which reads every sector, to a worker.
	fn check(&mut self, ctx: &egui::Context, purpose: Purpose, name: String, bytes: Arc<[u8]>, notify: &mut Notifier) {
		let cpu_key = self.document().and_then(|document| document.cpu_key);
		match FlashReport::analyze(&bytes, cpu_key.as_ref()) {
			Ok(report) => {
				self.check_task.set(crate::tasks::offload(
					ctx,
					(bytes.to_vec(), report.block_map_plan()),
					check_blocks,
				));
				self.checking = Some(Checking { purpose, name, bytes, report });
			}
			Err(error) => match purpose {
				Purpose::Open { .. } => self.state = State::Failed { message: format!("{name}: {error}") },
				Purpose::Edit { .. } => notify.error(format!("{name}: {error}")),
			},
		}
	}

	/// Runs an operation that produces a new image on a worker.
	fn transform<I>(
		&mut self,
		ctx: &egui::Context,
		input: I,
		work: fn(I) -> Result<Vec<u8>, String>,
		transform: Transform,
	) where
		I: serde::Serialize + serde::de::DeserializeOwned + crate::tasks::MaybeSend + 'static,
	{
		self.transform_task.set(crate::tasks::offload(ctx, input, work));
		self.transform = Some(transform);
	}

	fn poll(&mut self, ctx: &egui::Context, settings: &mut Settings, notify: &mut Notifier) {
		if let Some(file) = self.pending_file.take() {
			self.request_open(ctx, file);
		}
		for action in std::mem::take(&mut self.pending) {
			self.run(ctx, action, notify);
		}

		if let Some(Some(file)) = self.picking.poll() {
			self.request_open(ctx, file);
		}

		if let Some((file, result)) = self.reading.poll() {
			match result {
				Ok(bytes) => {
					let name = file.name();
					self.check(ctx, Purpose::Open { file }, name, bytes.into(), notify);
				}
				Err(error) => self.state = State::Failed { message: format!("Cannot read {}: {error}", file.name()) },
			}
		}

		if let Some(result) = self.transform_task.poll() {
			let transform = self.transform.take().expect("a transform task has its transform");
			match result {
				Ok(Ok(bytes)) => {
					let purpose =
						Purpose::Edit { format_changed: transform.format_changed, message: transform.message };
					self.check(ctx, purpose, transform.name, bytes.into(), notify);
				}
				Ok(Err(message)) => notify.error(message),
				Err(error) => notify.error(format!("{}: {error}", transform.status)),
			}
		}

		if let Some(result) = self.check_task.poll() {
			let checking = self.checking.take().expect("a check task has its image");
			let blocks = match result {
				Ok(blocks) => blocks,
				Err(error) => {
					let message = format!("Cannot check the blocks of {}: {error}", checking.name);
					match checking.purpose {
						Purpose::Open { .. } => self.state = State::Failed { message },
						Purpose::Edit { .. } => notify.error(message),
					}
					return;
				}
			};
			let analyzed = Analyzed { name: checking.name, bytes: checking.bytes, report: checking.report, blocks };
			match checking.purpose {
				Purpose::Open { file } => {
					let mut document = Document::new(Some(file), analyzed, None, false);
					document.try_known_keys(&settings.flash);
					self.state = State::Open(Box::new(document));
				}
				Purpose::Edit { format_changed, message } => {
					// A save still writing holds the previous bytes.
					self.revision += 1;
					if let Some(document) = self.document_mut() {
						document.replace(analyzed, format_changed);
						notify.success(message);
					}
				}
			}
		}

		if let Some(Some(file)) = self.replace_picking.poll() {
			let replacement = self.replacement;
			self.replace_reading.set(Task::spawn(ctx, async move {
				let result = file.read_all().await;
				(replacement, file.name(), result)
			}));
		}

		if let Some((replacement, name, result)) = self.replace_reading.poll() {
			match result {
				Ok(bytes) => self.replace(ctx, replacement, &name, &bytes, notify),
				Err(error) => notify.error(format!("Cannot read {name}: {error}")),
			}
		}

		match self.saving.poll() {
			Some(Ok(SaveOutcome::Saved(place))) => notify.success(format!("Saved {place}")),
			Some(Ok(SaveOutcome::Cancelled)) | None => {}
			Some(Err(error)) => notify.error(format!("Cannot save: {error}")),
		}

		match self.writing.poll() {
			Some((revision, Ok(name))) => {
				if revision == self.revision
					&& let Some(document) = self.document_mut()
				{
					document.modified = false;
				}
				notify.success(format!("Saved {name}"));
			}
			Some((_, Err(error))) => notify.error(format!("Cannot save: {error}")),
			None => {}
		}
	}

	fn run(&mut self, ctx: &egui::Context, action: Action, notify: &mut Notifier) {
		if action == Action::Open {
			self.picking.set(crate::io::pick_file(ctx, &[]));
			return;
		}
		let Some(document) = self.document() else {
			return;
		};

		match action {
			Action::Open => {}
			Action::Save if document.file.as_ref().is_some_and(FileHandle::is_writable) => self.confirm_save = true,
			Action::Save | Action::SaveAs => {
				let name = document.name.clone();
				self.saving.set(crate::io::save_file(ctx, name, document.bytes.to_vec()));
			}
			Action::ExtractKeyVault { decrypted } => match extract_key_vault(document, decrypted) {
				Ok((name, bytes)) => self.saving.set(crate::io::save_file(ctx, name, bytes)),
				Err(message) => notify.error(message),
			},
			Action::ExtractSmc { decrypted } => match document.report.smc() {
				Ok(Some(smc)) => {
					let (suffix, bytes) = if decrypted { ("smc", &smc.plaintext) } else { ("smc_enc", &smc.encrypted) };
					let name = format!("{}_{suffix}.bin", document.stem());
					self.saving.set(crate::io::save_file(ctx, name, bytes.clone()));
				}
				Ok(None) => notify.error("The flash header locates no SMC firmware"),
				Err(error) => notify.error(format!("SMC: {error}")),
			},
			Action::ExtractLoader { index, decrypted } => {
				let Some(loader) = document.report.loaders().get(index) else {
					return;
				};
				match loader_file(loader, decrypted) {
					Some(file) => self.saving.set(crate::io::save_file(ctx, file.path, file.bytes)),
					None => notify.error(format!("{} is not decrypted", loader.id)),
				}
			}
			Action::ExtractLoaders => {
				let mut files = Vec::new();
				for loader in document.report.loaders() {
					files.extend(loader_file(loader, false));
					files.extend(loader_file(loader, true));
				}
				let archive = format!("{}_loaders", document.stem());
				self.saving.set(crate::io::save_files(ctx, archive, files));
			}
			Action::Replace(replacement) => {
				self.replacement = replacement;
				self.replace_picking.set(crate::io::pick_file(ctx, &[]));
			}
			Action::RemoveEcc => {
				let ImageLayout::Raw(layout) = document.report.image().layout() else {
					notify.error("The image has no spare areas");
					return;
				};
				let input = (document.bytes.to_vec(), EccRemoval::new(layout));
				let transform = Transform {
					status: "Removing ECC",
					name: format!("{}_noecc.bin", document.stem()),
					format_changed: true,
					message: "Removed the spare areas".to_owned(),
				};
				self.transform(ctx, input, remove_ecc, transform);
			}
			Action::AddEcc => {
				if document.is_raw() {
					notify.error("The image already has spare areas");
					return;
				}
				let kind = default_raw_kind(document.report.board().board(), document.bytes.len() as u64);
				self.add_ecc = Some(AddEccDialog { geometry: Geometry::of(kind) });
			}
			Action::RecomputeEcc => {
				if !document.is_raw() {
					notify.error("The image has no spare areas");
					return;
				}
				let input = document.bytes.to_vec();
				let transform = Transform {
					status: "Recomputing ECC",
					name: document.name.clone(),
					format_changed: false,
					message: "Recomputed the ECC".to_owned(),
				};
				self.transform(ctx, input, recompute_ecc, transform);
			}
		}
	}

	/// Applies a replacement file read from disk.
	fn replace(
		&mut self,
		ctx: &egui::Context,
		replacement: Replacement,
		source: &str,
		input: &[u8],
		notify: &mut Notifier,
	) {
		let Some(document) = self.document() else {
			return;
		};

		let result = match replacement {
			Replacement::KeyVault => match &document.cpu_key {
				Some(cpu_key) => document.report.replace_key_vault(&document.bytes, input, cpu_key),
				None => {
					notify.error("Enter the CPU key to replace the keyvault");
					return;
				}
			},
			Replacement::Smc => document.report.replace_smc(&document.bytes, input),
		};
		let bytes = match result {
			Ok(bytes) => bytes,
			Err(error) => {
				notify.error(format!("{source}: {error}"));
				return;
			}
		};

		let what = match replacement {
			Replacement::KeyVault => "keyvault",
			Replacement::Smc => "SMC",
		};
		let message = format!("Replaced the {what} with {source}");
		let name = document.name.clone();
		self.check(ctx, Purpose::Edit { format_changed: false, message }, name, bytes.into(), notify);
	}

	fn empty_ui(&mut self, ui: &mut Ui) {
		let kind = self.kind();
		let mut open = false;
		empty_state(ui, kind.icon(), kind.name(), kind.summary(), |ui| {
			open = ui.button(format!("{}  Open", icons::FOLDER_OPEN)).clicked();
		});
		if open {
			self.pending.push(Action::Open);
		}
	}

	fn add_ecc_dialog_ui(&mut self, ui: &Ui) {
		let (Some(dialog), State::Open(document)) = (&mut self.add_ecc, &self.state) else {
			return;
		};

		let mut convert = false;
		let mut cancel = false;
		let response = egui::Modal::new(ui.scope_id().with("flash_add_ecc")).show(ui.ctx(), |ui| {
			ui.set_width(340.0);
			let colors = theme::colors(ui);
			ui.label(RichText::new("Add ECC").strong().color(colors.strong));
			ui.add_space(8.0);
			ui.horizontal(|ui| {
				ui.label(RichText::new("Geometry").color(colors.dim));
				egui::ComboBox::from_id_salt("flash_add_ecc_geometry")
					.selected_text(dialog.geometry.kind().to_string())
					.width(200.0)
					.show_ui(ui, |ui| {
						for geometry in Geometry::ALL {
							ui.selectable_value(&mut dialog.geometry, geometry, geometry.kind().to_string());
						}
					});
			});
			ui.add_space(10.0);
			ui.horizontal(|ui| {
				convert = ui.button(format!("{}  Convert", icons::ARROWS_CLOCKWISE)).clicked();
				cancel = ui.button("Cancel").clicked();
			});
		});

		if convert {
			let geometry = dialog.geometry;
			let transform = Transform {
				status: "Adding ECC",
				name: format!("{}_ecc.bin", document.stem()),
				format_changed: true,
				message: format!("Added {} spare areas", geometry.kind()),
			};
			let input = (document.bytes.to_vec(), geometry);
			self.transform(ui.ctx(), input, add_ecc, transform);
			self.add_ecc = None;
		} else if cancel || response.should_close() {
			self.add_ecc = None;
		}
	}

	fn confirm_save_ui(&mut self, ui: &Ui) {
		if !self.confirm_save {
			return;
		}
		let Some(document) = self.document() else {
			self.confirm_save = false;
			return;
		};
		let Some(file) = document.file.clone() else {
			self.confirm_save = false;
			return;
		};

		let mut overwrite = false;
		let mut cancel = false;
		let response = egui::Modal::new(ui.scope_id().with("flash_confirm_save")).show(ui.ctx(), |ui| {
			ui.set_width(360.0);
			let colors = theme::colors(ui);
			ui.label(RichText::new(format!("Overwrite {}?", file.name())).strong().color(colors.strong));
			ui.add_space(10.0);
			ui.horizontal(|ui| {
				overwrite = ui.button(format!("{}  Overwrite", icons::FLOPPY_DISK)).clicked();
				cancel = ui.button("Cancel").clicked();
			});
		});

		if overwrite {
			let bytes = Arc::clone(&document.bytes);
			let revision = self.revision;
			self.writing.set(Task::spawn(ui.ctx(), async move {
				let result = file.overwrite(&bytes).await.map(|()| file.name());
				(revision, result)
			}));
			self.confirm_save = false;
		} else if cancel || response.should_close() {
			self.confirm_save = false;
		}
	}
}

/// The keyvault file to save: decrypted when asked and the CPU key decrypts it.
fn extract_key_vault(document: &Document, decrypted: bool) -> Result<(String, Vec<u8>), String> {
	let slot = match document.report.key_vault() {
		Ok(Some(slot)) => slot,
		Ok(None) => return Err("The flash header locates no keyvault".to_owned()),
		Err(error) => return Err(format!("Keyvault: {error}")),
	};
	if !decrypted {
		return Ok((format!("{}_kv_enc.bin", document.stem()), slot.encrypted.to_vec()));
	}

	match &slot.decrypted {
		Some(Ok(keyvault)) => Ok((format!("{}_kv.bin", document.stem()), keyvault.bytes.to_vec())),
		Some(Err(error)) => Err(format!("Keyvault: {error}")),
		None => Err("Enter the CPU key to decrypt the keyvault".to_owned()),
	}
}

/// A loader as a file, as J-Runner names them: `CB_A.9188.bin` and `CB_A.9188_dec.bin`.
fn loader_file(loader: &Loader, decrypted: bool) -> Option<OutputFile> {
	let build = loader.stage.build().get();
	if decrypted {
		let plaintext = loader.plaintext()?;
		return Some(OutputFile { path: format!("{}.{build}_dec.bin", loader.id), bytes: plaintext.to_vec() });
	}

	Some(OutputFile { path: format!("{}.{build}.bin", loader.id), bytes: loader.encrypted.clone() })
}

/// The status a loader shows. A loader keyed by a CPU key that fails the keyvault digest is
/// garbage even when nothing in the image can tell.
fn loader_status(loader: &Loader, key_status: &KeyStatus) -> (StatusTone, &'static str) {
	match &loader.decryption {
		Decryption::Decrypted(decrypted) if decrypted.cpu_bound && *key_status == KeyStatus::Wrong => {
			(StatusTone::Error, "Wrong CPU key")
		}
		Decryption::Decrypted(decrypted) => match decrypted.verification {
			Verification::DigestInParent => (StatusTone::Ok, "Verified"),
			Verification::Plausible | Verification::Unverified => (StatusTone::Ok, "Decrypted"),
			Verification::Implausible => (StatusTone::Error, "Wrong key"),
		},
		Decryption::NeedsCpuKey => (StatusTone::Warn, "Needs CPU key"),
		Decryption::NeedsParent => (StatusTone::Warn, "Needs parent"),
		Decryption::Truncated => (StatusTone::Error, "Truncated"),
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusTone {
	Ok,
	Warn,
	Error,
}

impl StatusTone {
	fn color(self, ui: &Ui) -> egui::Color32 {
		let colors = theme::colors(ui);
		match self {
			Self::Ok => colors.ok,
			Self::Warn => colors.warn,
			Self::Error => colors.error,
		}
	}

	const fn icon(self) -> &'static str {
		match self {
			Self::Ok => icons::CHECK_CIRCLE,
			Self::Warn => icons::WARNING_CIRCLE,
			Self::Error => icons::X_CIRCLE,
		}
	}
}

/// The checks xeBuild prints when it reads an image.
fn checks(document: &Document) -> Vec<(StatusTone, String)> {
	let mut checks = Vec::new();

	let ecc = document.ecc_errors();
	if document.is_raw() {
		checks.push(match ecc {
			0 => (StatusTone::Ok, "ECC".to_owned()),
			1 => (StatusTone::Error, "1 ECC error".to_owned()),
			count => (StatusTone::Error, format!("{count} ECC errors")),
		});
		let bad = document.bad_blocks();
		checks.push(match bad {
			0 => (StatusTone::Ok, "No bad blocks".to_owned()),
			1 => (StatusTone::Warn, "1 bad block".to_owned()),
			count => (StatusTone::Warn, format!("{count} bad blocks")),
		});
	}

	checks.push(match &document.key_status {
		KeyStatus::Empty => (StatusTone::Warn, "No CPU key".to_owned()),
		KeyStatus::Invalid(_) => (StatusTone::Error, "Invalid CPU key".to_owned()),
		KeyStatus::Verified => (StatusTone::Ok, "CPU key".to_owned()),
		KeyStatus::Wrong => (StatusTone::Error, "Wrong CPU key".to_owned()),
		KeyStatus::Unchecked(_) => (StatusTone::Warn, "CPU key unchecked".to_owned()),
	});

	for loader in document.report.loaders() {
		let (tone, status) = loader_status(loader, &document.key_status);
		if tone == StatusTone::Ok {
			checks.push((tone, loader.id.to_string()));
		} else {
			checks.push((tone, format!("{}: {status}", loader.id)));
		}
	}

	match document.report.smc() {
		Ok(Some(smc)) if smc.has_zero_trailer() => checks.push((StatusTone::Ok, "SMC".to_owned())),
		Ok(Some(_)) => checks.push((StatusTone::Error, "SMC: no zero trailer".to_owned())),
		Ok(None) => {}
		Err(_) => checks.push((StatusTone::Error, "SMC location".to_owned())),
	}

	let board = document.report.board();
	if board.conflicts() {
		checks.push((StatusTone::Warn, "SMC and CB name different boards".to_owned()));
	}
	if document.report.patch_slots().is_err() {
		checks.push((StatusTone::Error, "Patch slots".to_owned()));
	}

	checks
}

impl Tool for FlashTool {
	fn kind(&self) -> ToolKind {
		ToolKind::Flash
	}

	fn title(&self) -> String {
		match &self.state {
			State::Open(document) if document.modified => format!("{}*", document.name),
			State::Open(document) => document.name.clone(),
			State::Loading { name } => name.clone(),
			State::Empty | State::Failed { .. } => self.kind().name().to_owned(),
		}
	}

	fn ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		self.poll(ui.ctx(), cx.settings, cx.notify);

		let busy = self.busy_status();
		match &mut self.state {
			State::Empty => self.empty_ui(ui),
			State::Loading { name } => {
				let title =
					if self.checking.is_some() { format!("Checking {name}") } else { format!("Reading {name}") };
				progress_view(ui, &title, None);
			}
			State::Failed { message } => {
				let dismissed = page(ui, |ui| error_banner(ui, message));
				if dismissed {
					self.state = State::Empty;
				} else {
					self.empty_ui(ui);
				}
			}
			State::Open(document) => {
				let actions = document_ui(ui, document, busy, cx);
				self.pending.extend(actions);
			}
		}

		self.add_ecc_dialog_ui(ui);
		self.confirm_save_ui(ui);
		self.confirm_open_ui(ui);
		if !self.pending.is_empty() {
			ui.ctx().request_repaint();
		}
	}

	fn has_document(&self) -> bool {
		!matches!(self.state, State::Empty)
	}

	fn has_unsaved_changes(&self) -> bool {
		self.document().is_some_and(|document| document.modified)
	}

	fn open(&mut self, file: FileHandle, _cx: &mut ToolContext<'_>) {
		if !self.has_unsaved_changes() {
			self.state = State::Loading { name: file.name() };
		}
		self.pending_file = Some(file);
	}

	fn commands(&self) -> Vec<Command> {
		match self.document() {
			Some(document) => {
				let mut commands = vec![
					OPEN,
					SAVE,
					SAVE_AS,
					EXTRACT_KEY_VAULT,
					REPLACE_KEY_VAULT,
					EXTRACT_SMC,
					REPLACE_SMC,
					EXTRACT_LOADERS,
				];
				if document.is_raw() {
					commands.extend([REMOVE_ECC, RECOMPUTE_ECC]);
				} else {
					commands.push(ADD_ECC);
				}
				commands
			}
			None => vec![OPEN],
		}
	}

	fn run_command(&mut self, id: &str, _cx: &mut ToolContext<'_>) {
		let decrypted = self.document().is_some_and(|document| document.key_status == KeyStatus::Verified);
		let action = match id {
			id if id == OPEN.id => Action::Open,
			id if id == SAVE.id => Action::Save,
			id if id == SAVE_AS.id => Action::SaveAs,
			id if id == EXTRACT_KEY_VAULT.id => Action::ExtractKeyVault { decrypted },
			id if id == REPLACE_KEY_VAULT.id => Action::Replace(Replacement::KeyVault),
			id if id == EXTRACT_SMC.id => Action::ExtractSmc { decrypted: true },
			id if id == REPLACE_SMC.id => Action::Replace(Replacement::Smc),
			id if id == EXTRACT_LOADERS.id => Action::ExtractLoaders,
			id if id == REMOVE_ECC.id => Action::RemoveEcc,
			id if id == ADD_ECC.id => Action::AddEcc,
			id if id == RECOMPUTE_ECC.id => Action::RecomputeEcc,
			_ => return,
		};
		self.pending.push(action);
	}
}

/// The view bar with the actions, the CPU key bar, the panel and the status line.
fn document_ui(
	ui: &mut Ui,
	document: &mut Document,
	busy: Option<&'static str>,
	cx: &mut ToolContext<'_>,
) -> Vec<Action> {
	let mut actions = Vec::new();
	let mut panel = document.panel;
	let views = Panel::ALL.map(|panel| (panel, panel.label()));
	view_bar(ui, &mut panel, &views, |ui| {
		ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
			bar_actions(ui, document, busy, &mut cx.settings.flash, &mut actions);
		});
	});
	document.panel = panel;
	key_bar(ui, document, &mut cx.settings.flash);

	egui::Panel::bottom(ui.scope_id().with("flash_status")).show(ui, |ui| status_line(ui, document));
	egui::CentralPanel::default().show(ui, |ui| match document.panel {
		Panel::Overview => panels::overview(ui, document),
		Panel::Loaders => actions.extend(panels::loaders(ui, document)),
		Panel::KeyVault => panels::key_vault(ui, document),
		Panel::Smc => panels::smc(ui, document),
		Panel::Blocks => panels::blocks(ui, document),
		Panel::Filesystem => document.filesystem.ui(ui, &document.bytes, &document.name, cx),
	});

	actions
}

/// The right side of the view bar, laid out right to left: the primary save action, the overflow
/// menu, the panel's extract action and the busy status.
fn bar_actions(
	ui: &mut Ui,
	document: &Document,
	busy: Option<&'static str>,
	settings: &mut FlashSettings,
	actions: &mut Vec<Action>,
) {
	let colors = theme::colors(ui);
	let writable = document.file.as_ref().is_some_and(FileHandle::is_writable);
	let idle = busy.is_none();
	let decrypted_key_vault =
		matches!(document.report.key_vault(), Ok(Some(slot)) if matches!(slot.decrypted, Some(Ok(_))));
	let can_replace_key_vault = idle && document.cpu_key.is_some() && document.key_status != KeyStatus::Wrong;

	if writable {
		let save = ui.add_enabled(document.modified, egui::Button::new(format!("{}  Save", icons::FLOPPY_DISK)));
		if save.clicked() {
			actions.push(Action::Save);
		}
	} else if tool_button(ui, icons::DOWNLOAD_SIMPLE, "Save as").clicked() {
		actions.push(Action::SaveAs);
	}

	overflow_menu(ui, |ui| {
		match document.panel {
			Panel::Loaders => {
				if menu_item(ui, icons::DOWNLOAD_SIMPLE, "Extract all loaders") {
					actions.push(Action::ExtractLoaders);
				}
				ui.separator();
			}
			Panel::KeyVault => {
				if menu_item(ui, icons::LOCK, "Extract encrypted") {
					actions.push(Action::ExtractKeyVault { decrypted: false });
				}
				let replace = ui
					.add_enabled(can_replace_key_vault, egui::Button::new(format!("{}  Replace", icons::SWAP)))
					.on_disabled_hover_text("Needs the CPU key");
				if replace.clicked() {
					actions.push(Action::Replace(Replacement::KeyVault));
				}
				ui.separator();
			}
			Panel::Smc => {
				if menu_item(ui, icons::LOCK, "Extract encrypted") {
					actions.push(Action::ExtractSmc { decrypted: false });
				}
				if ui.add_enabled(idle, egui::Button::new(format!("{}  Replace", icons::SWAP))).clicked() {
					actions.push(Action::Replace(Replacement::Smc));
				}
				ui.separator();
			}
			Panel::Overview | Panel::Blocks | Panel::Filesystem => {}
		}

		if menu_item(ui, icons::FOLDER_OPEN, "Open") {
			actions.push(Action::Open);
		}
		if writable && menu_item(ui, icons::DOWNLOAD_SIMPLE, "Save as") {
			actions.push(Action::SaveAs);
		}
		ui.separator();
		ui.add_enabled_ui(idle, |ui| {
			if document.is_raw() {
				if menu_item(ui, icons::SCISSORS, "Remove ECC") {
					actions.push(Action::RemoveEcc);
				}
				if menu_item(ui, icons::ARROWS_CLOCKWISE, "Recompute ECC") {
					actions.push(Action::RecomputeEcc);
				}
			} else if menu_item(ui, icons::PLUS_SQUARE, "Add ECC") {
				actions.push(Action::AddEcc);
			}
		});
		ui.separator();
		if menu_item(ui, icons::COPY, "Copy 1BL key") {
			ui.ctx().copy_text(hex_string(&BOOT_ROM_CB_KEY));
		}
		let mut remember = settings.remember_cpu_keys;
		if ui
			.checkbox(&mut remember, "Remember CPU keys")
			.on_hover_text("Keep verified CPU keys by console serial")
			.changed()
		{
			settings.remember_cpu_keys = remember;
			if remember {
				if document.key_status == KeyStatus::Verified {
					document.remember_key(settings);
				}
			} else {
				settings.known_cpu_keys.clear();
			}
		}
	});

	let extract = match document.panel {
		Panel::KeyVault => {
			Some((decrypted_key_vault, Action::ExtractKeyVault { decrypted: true }, "Needs the CPU key"))
		}
		Panel::Smc => Some((true, Action::ExtractSmc { decrypted: true }, "")),
		Panel::Overview | Panel::Loaders | Panel::Blocks | Panel::Filesystem => None,
	};
	if let Some((enabled, action, disabled_hint)) = extract {
		let response = ui
			.add_enabled_ui(enabled, |ui| quiet_button(ui, icons::LOCK_OPEN, "Extract"))
			.inner
			.on_disabled_hover_text(disabled_hint);
		if response.clicked() {
			actions.push(action);
		}
	}

	if let Some(status) = busy {
		ui.label(RichText::new(status).color(colors.dim));
		ui.spinner();
	}
}

fn key_bar(ui: &mut Ui, document: &mut Document, settings: &mut FlashSettings) {
	let colors = theme::colors(ui);
	egui::Frame::new().inner_margin(egui::Margin { left: 18, right: 10, top: 6, bottom: 6 }).show(ui, |ui| {
		ui.horizontal_wrapped(|ui| {
			ui.label(RichText::new("CPU key").color(colors.dim));
			let field = ui.add(
				egui::TextEdit::singleline(&mut document.cpu_key_text)
					.font(egui::TextStyle::Monospace)
					.hint_text("32 hex digits")
					.char_limit(39)
					.desired_width(290.0),
			);
			if field.changed() {
				document.apply_key_text(settings);
			}

			let (tone, text) = match &document.key_status {
				KeyStatus::Empty => (None, String::new()),
				KeyStatus::Invalid(message) => (Some(StatusTone::Error), message.clone()),
				KeyStatus::Verified => (Some(StatusTone::Ok), "Keyvault digest matches".to_owned()),
				KeyStatus::Wrong => (Some(StatusTone::Error), "Keyvault digest does not match".to_owned()),
				KeyStatus::Unchecked(message) => (Some(StatusTone::Warn), message.clone()),
			};
			if let Some(tone) = tone {
				ui.label(RichText::new(format!("{}  {text}", tone.icon())).color(tone.color(ui)));
			}
		});
	});
	ui.separator();
}

fn status_line(ui: &mut Ui, document: &Document) {
	ui.horizontal_wrapped(|ui| {
		for (tone, text) in checks(document) {
			ui.label(RichText::new(format!("{} {text}", tone.icon())).color(tone.color(ui)).small());
			ui.add_space(6.0);
		}
	});
}
