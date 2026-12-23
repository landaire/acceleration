//! The Title update tool: builds an update package from the original and updated executables of a
//! title. The versions, names and folders of the update come from the original files; the user
//! chooses the files, the update's number and the kind of console.

mod model;

use std::io;
use std::ops::RangeInclusive;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use egui::Align;
use egui::Layout;
use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;
use title_update::Executable;
use title_update::ExecutableName;
use title_update::Role;
use title_update::TitleUpdateError;
use title_update::UpdateNumber;
use xenon_types::TitleId;
use xex2::header::CompressionType;
use xex2::header::EncryptionType;
use xex2::writer::TargetMachine;

use self::model::BuildJob;
use self::model::BuildModule;
use self::model::Built;
use self::model::Console;
use self::model::Loaded;
use crate::detect::FileKind;
use crate::io::FileFilter;
use crate::io::FileHandle;
use crate::io::MemoryFile;
use crate::io::OutputFile;
use crate::io::SaveOutcome;
use crate::tasks::OffloadError;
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
use crate::widgets::common::error_banner;
use crate::widgets::common::format_size;
use crate::widgets::common::icon_button;
use crate::widgets::common::page;
use crate::widgets::common::quiet_button;
use crate::widgets::common::tool_button;
use crate::widgets::common::toolbar;
use crate::widgets::props::PropertyGrid;

const BUILD: Command = Command { id: "title-update.build", title: "Build title update" };
const SAVE: Command = Command { id: "title-update.save", title: "Save title update" };
const CREATE: Command = Command { id: "title-update.create", title: "Create title update" };

pub const LAUNCH_COMMANDS: &[Command] = &[CREATE];

const EXECUTABLES: &[FileFilter] = &[FileFilter { name: "Executables", extensions: &["xex"] }];

/// The characters, as UTF-16 units, that a package holds of its title name.
const TITLE_NAME_LEN: usize = 63;

/// Distinguishes the widgets of tabs and rows.
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn next_id() -> u64 {
	NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

enum SlotState {
	Empty,
	Loading(String),
	Failed { name: String, message: String },
	Loaded(Box<Loaded>),
}

/// A place for the original or the updated file of an executable.
struct Slot {
	role: Role,
	state: SlotState,
	picking: TaskSlot<Option<FileHandle>>,
	loading: TaskSlot<Result<Loaded, String>>,
	/// A file handed to the slot, loaded on the next frame, which has the egui context.
	pending: Option<FileHandle>,
	/// Where the slot was last drawn, for files dropped on it.
	rect: egui::Rect,
}

impl Slot {
	fn new(role: Role) -> Self {
		Self {
			role,
			state: SlotState::Empty,
			picking: TaskSlot::new(),
			loading: TaskSlot::new(),
			pending: None,
			rect: egui::Rect::NOTHING,
		}
	}

	/// Replaces the file, and drops a file dialog or check still running for the last one.
	fn give(&mut self, file: FileHandle) {
		self.picking = TaskSlot::new();
		self.loading = TaskSlot::new();
		self.state = SlotState::Loading(file.name());
		self.pending = Some(file);
	}

	fn clear(&mut self) {
		*self = Self::new(self.role);
	}

	fn loaded(&self) -> Option<&Loaded> {
		match &self.state {
			SlotState::Loaded(loaded) => Some(loaded),
			_ => None,
		}
	}

	fn executable(&self) -> Option<&Executable> {
		self.loaded().map(|loaded| &loaded.executable)
	}

	fn is_empty(&self) -> bool {
		matches!(self.state, SlotState::Empty)
	}

	/// Whether the slot got another file or finished checking it.
	fn poll(&mut self, ctx: &egui::Context) -> bool {
		if let Some(Some(file)) = self.picking.poll() {
			self.give(file);
		}
		if let Some(file) = self.pending.take() {
			self.loading.set(Task::spawn(ctx, model::load(file, self.role)));
			return true;
		}

		let Some(result) = self.loading.poll() else {
			return false;
		};
		let name = match &self.state {
			SlotState::Loading(name) => name.clone(),
			_ => String::new(),
		};
		self.state = match result {
			Ok(loaded) => SlotState::Loaded(Box::new(loaded)),
			Err(message) => SlotState::Failed { name, message },
		};

		true
	}
}

/// An executable of the title.
struct Row {
	id: u64,
	/// The disc the row waits for or holds, in a title of several.
	disc: Option<u8>,
	/// Added by the user for a file such as `default_mp.xex`.
	extra: bool,
	name: String,
	name_edited: bool,
	original: Slot,
	updated: Slot,
}

impl Row {
	fn new() -> Self {
		Self {
			id: next_id(),
			disc: None,
			extra: false,
			name: ExecutableName::default().to_string(),
			name_edited: false,
			original: Slot::new(Role::Original),
			updated: Slot::new(Role::Updated),
		}
	}

	fn is_empty(&self) -> bool {
		self.original.is_empty() && self.updated.is_empty()
	}

	/// What the row is, for its heading and in problems.
	fn label(&self) -> String {
		match self.disc {
			Some(disc) => format!("Disc {disc}, {}", self.name),
			None => self.name.clone(),
		}
	}

	/// What keeps the row from being built.
	fn problem(&self) -> Option<String> {
		for slot in [&self.original, &self.updated] {
			match &slot.state {
				SlotState::Loading(name) => return Some(format!("{name} is still being checked")),
				SlotState::Failed { name, .. } => return Some(format!("{name} cannot be used")),
				SlotState::Empty | SlotState::Loaded(_) => {}
			}
		}
		if let Err(error) = ExecutableName::new(&self.name) {
			return Some(error.to_string());
		}
		let Some(original) = self.original.executable() else {
			return Some(match self.disc {
				Some(disc) => format!(
					"Choose the original file of disc {disc}. The console does not start a disc the update leaves out"
				),
				None => format!("Choose the original {}", self.name),
			});
		};

		self.updated
			.executable()
			.and_then(|updated| title_update::check_pair(original, updated).err())
			.map(|error| format!("{}: {error}", self.label()))
	}
}

struct Output {
	built: Built,
	saved: bool,
}

/// What a finished save wrote.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Saved {
	Package,
	Patches,
}

pub struct TitleUpdateTool {
	id: u64,
	rows: Vec<Row>,
	/// The title that the name, number and console below were chosen for.
	title_id: Option<TitleId>,
	/// `None` follows the original file.
	title_name: Option<String>,
	/// `None` follows the files' versions.
	number: Option<UpdateNumber>,
	/// `None` follows the original file.
	console: Option<Console>,

	building: TaskSlot<Result<Result<Built, String>, OffloadError>>,
	build_error: Option<String>,
	output: Option<Output>,
	saving: Option<(Saved, Task<io::Result<SaveOutcome>>)>,
	/// Commands from the palette, run on the next frame, which has the egui context.
	queued: Vec<&'static str>,
}

impl TitleUpdateTool {
	pub fn new() -> Self {
		Self {
			id: next_id(),
			rows: vec![Row::new()],
			title_id: None,
			title_name: None,
			number: None,
			console: None,
			building: TaskSlot::new(),
			build_error: None,
			output: None,
			saving: None,
			queued: Vec::new(),
		}
	}

	/// The original file that the update's versions and names come from.
	fn first(&self) -> Option<&Loaded> {
		self.rows.iter().find_map(|row| row.original.loaded())
	}

	/// The lowest number whose version is newer than every chosen file's.
	fn lowest_number(&self) -> Option<Result<UpdateNumber, TitleUpdateError>> {
		let original = &self.first()?.executable;
		let updated = self
			.rows
			.iter()
			.filter_map(|row| row.updated.executable())
			.max_by_key(|updated| u32::from(updated.execution_info.version));

		Some(UpdateNumber::suggested(original, updated))
	}

	/// The numbers the chosen files allow.
	fn numbers(&self) -> Option<RangeInclusive<UpdateNumber>> {
		let lowest = self.lowest_number()?.ok()?;

		Some(lowest..=UpdateNumber::highest(&self.first()?.executable)?)
	}

	/// The update's number, kept among those the files allow.
	fn number(&self) -> Option<UpdateNumber> {
		let numbers = self.numbers()?;
		let number = self.number.unwrap_or(*numbers.start());

		Some(number.clamp(*numbers.start(), *numbers.end()))
	}

	fn console(&self) -> Option<Console> {
		self.console.or_else(|| self.first().map(|loaded| loaded.console))
	}

	fn title_name(&self) -> &str {
		match &self.title_name {
			Some(name) => name,
			None => self.first().and_then(|loaded| loaded.title.name.as_deref()).unwrap_or_default(),
		}
	}

	/// What keeps the update from being built, most basic first.
	fn problems(&self) -> Vec<String> {
		let mut problems: Vec<String> = self.rows.iter().filter_map(Row::problem).collect();
		let originals: Vec<&Executable> = self.rows.iter().filter_map(|row| row.original.executable()).collect();
		if !originals.is_empty() {
			let originals = originals.iter().copied();
			let checked = if originals.len() == self.rows.len() {
				title_update::check_original_set(originals)
			} else {
				title_update::check_same_release(originals)
			};
			problems.extend(checked.err().map(|error| error.to_string()));
		}
		let mut paths: Vec<String> = Vec::with_capacity(self.rows.len());
		for row in &self.rows {
			if let Some(original) = row.original.executable()
				&& let Ok(name) = ExecutableName::new(&row.name)
			{
				let path = title_update::patch_path(original, &name);
				if paths.iter().any(|other| other.eq_ignore_ascii_case(&path)) {
					problems.push(TitleUpdateError::DuplicatePatch { path }.to_string());
				} else {
					paths.push(path);
				}
			}
		}
		if !originals.is_empty() && self.rows.iter().all(|row| row.updated.is_empty()) {
			problems.push("Choose the updated file of the executable you changed".to_owned());
		}
		if let Some(Err(error)) = self.lowest_number() {
			problems.push(error.to_string());
		}
		if self.title_name().trim().encode_utf16().count() > TITLE_NAME_LEN {
			problems.push("The name of the game is too long".to_owned());
		}

		problems
	}

	/// Whether the form is held still for work that reads it.
	fn is_busy(&self) -> bool {
		self.building.is_running() || self.saving.is_some()
	}

	/// Drops the finished package, or the one being built, once it no longer matches the form.
	fn changed(&mut self) {
		self.building = TaskSlot::new();
		self.output = None;
		self.build_error = None;
	}

	/// Follows a change of the chosen files: gives each disc of the title a row, in disc order,
	/// and drops the choices made for another title.
	fn follow_files(&mut self) {
		let title_id = self.first().map(|loaded| loaded.executable.execution_info.title_id);
		let nothing_chosen = self.rows.iter().all(Row::is_empty);
		if nothing_chosen || title_id.is_some_and(|title_id| self.title_id != Some(title_id)) {
			self.title_id = title_id;
			self.title_name = None;
			self.number = None;
			self.console = None;
		}

		let count = self.first().and_then(|loaded| loaded.executable.disc()).map_or(0, |disc| disc.count);
		for row in &mut self.rows {
			row.disc = match row.original.executable() {
				Some(original) => original.disc().map(|disc| disc.number),
				None => row.disc.filter(|disc| *disc <= count),
			};
		}
		if nothing_chosen {
			self.rows.truncate(1);
			for row in &mut self.rows {
				row.extra = false;
			}
			return;
		}

		let held: Vec<Option<u8>> = self.rows.iter().filter(|row| !row.is_empty()).map(|row| row.disc).collect();
		// An empty row stays while it waits for its disc.
		self.rows
			.retain(|row| !row.is_empty() || row.extra || row.disc.is_some_and(|disc| !held.contains(&Some(disc))));
		for number in 1..=count {
			if !self.rows.iter().any(|row| row.disc == Some(number)) {
				self.rows.push(Row { disc: Some(number), ..Row::new() });
			}
		}
		self.rows.sort_by_key(|row| (row.disc, row.extra));
	}

	fn poll(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		let mut finished = false;
		for row in &mut self.rows {
			if row.original.poll(ctx) {
				finished = true;
				if row.extra
					&& !row.name_edited
					&& let Some(loaded) = row.original.loaded()
				{
					row.name = ExecutableName::from_copy(&loaded.name).to_string();
				}
			}
			finished |= row.updated.poll(ctx);
		}
		if finished {
			self.changed();
			self.follow_files();
		}

		if let Some(result) = self.building.poll() {
			match result {
				Ok(Ok(built)) => self.output = Some(Output { built, saved: false }),
				Ok(Err(error)) => self.build_error = Some(error),
				Err(error) => self.build_error = Some(error.to_string()),
			}
		}

		if let Some((saved, task)) = &mut self.saving
			&& let Some(result) = task.take()
		{
			match result {
				Ok(SaveOutcome::Saved(place)) => {
					if *saved == Saved::Package
						&& let Some(output) = &mut self.output
					{
						output.saved = true;
					}
					cx.notify.success(format!("Saved to {place}"));
				}
				Ok(SaveOutcome::Cancelled) => {}
				Err(error) => cx.notify.error(format!("Cannot save: {error}")),
			}
			self.saving = None;
		}

		for id in std::mem::take(&mut self.queued) {
			match id {
				id if id == BUILD.id => self.build(ctx, cx),
				id if id == SAVE.id => self.save_package(ctx),
				_ => {}
			}
		}
	}

	fn build(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if self.is_busy() {
			return;
		}
		if let Some(problem) = self.problems().into_iter().next() {
			cx.notify.warning(problem);
			return;
		}
		let (Some(number), Some(console)) = (self.number(), self.console()) else {
			return;
		};

		let modules = self
			.rows
			.iter()
			.filter_map(|row| {
				Some(BuildModule {
					name: row.name.clone(),
					original: row.original.loaded()?.bytes.to_vec(),
					updated: row.updated.loaded().map(|loaded| loaded.bytes.to_vec()),
				})
			})
			.collect();
		let title_name = self.title_name().trim();
		let job = BuildJob {
			modules,
			number: number.get(),
			console,
			title_name: (!title_name.is_empty()).then(|| title_name.to_owned()),
			title_image: self.first().and_then(|loaded| loaded.title.image.clone()),
			time_stamp: crate::tools::xcontent::now().map(|time| time.0),
		};
		self.changed();
		self.building.set(offload(ctx, job, model::build));
	}

	/// Saves the package in its folders, so its name and place cannot be mistaken.
	fn save_package(&mut self, ctx: &egui::Context) {
		if self.saving.is_some() {
			return;
		}
		let Some(output) = &self.output else {
			return;
		};
		let file = OutputFile { path: output.built.path.clone(), bytes: output.built.package.clone() };
		let archive = format!("title-update-{}", output.built.version);
		self.saving = Some((Saved::Package, crate::io::save_files(ctx, archive, vec![file])));
	}

	fn save_patches(&mut self, ctx: &egui::Context) {
		let Some(output) = &self.output else {
			return;
		};
		let files = output
			.built
			.patches
			.iter()
			.map(|patch| OutputFile { path: patch.path.clone(), bytes: patch.bytes.clone() })
			.collect();
		self.saving = Some((Saved::Patches, crate::io::save_files(ctx, "xexp".to_owned(), files)));
	}

	fn toolbar(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let building = self.building.is_running();
		let busy = self.is_busy();
		let problem = self.problems().into_iter().next();
		let has_output = self.output.is_some();
		let ctx = ui.ctx().clone();
		toolbar(ui, |ui| {
			let colors = theme::colors(ui);
			ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
				if has_output {
					let save = ui.add_enabled_ui(!busy, |ui| tool_button(ui, icons::FLOPPY_DISK, "Save update"));
					if save.inner.clicked() {
						self.save_package(&ctx);
					}
				} else {
					let ready = !busy && problem.is_none();
					let build = ui.add_enabled_ui(ready, |ui| tool_button(ui, icons::HAMMER, "Build update")).inner;
					let build = match &problem {
						Some(problem) => build.on_disabled_hover_text(problem),
						None => build,
					};
					if build.clicked() {
						self.build(&ctx, cx);
					}
				}
				if building {
					ui.label(RichText::new("Building and checking").color(colors.dim));
					ui.spinner();
				}
			});
		});
	}

	fn files_card(&mut self, ui: &mut Ui) {
		let colors = theme::colors(ui);
		let several = self.rows.len() > 1;
		let mut changed = false;
		let mut removed = None;
		for (index, row) in self.rows.iter_mut().enumerate() {
			let heading = if several { row.label() } else { "Executable".to_owned() };
			card(ui, Some(&heading), |ui| {
				ui.push_id(row.id, |ui| {
					changed |= slot_ui(
						ui,
						&mut row.original,
						"Original",
						"The file on the console, as the game ships it. The update applies to this exact file only",
					);
					let hint = if several {
						"Your changed version. Leave empty when this one did not change"
					} else {
						"Your changed version. It may be signed, encrypted or compressed differently"
					};
					changed |= slot_ui(ui, &mut row.updated, "Updated", hint);
					let swappable = row.original.loaded().is_some() && row.updated.loaded().is_some();
					ui.horizontal(|ui| {
						ui.label(RichText::new("Name on the console").color(colors.dim));
						let valid = ExecutableName::new(&row.name).is_ok();
						let mut edit = egui::TextEdit::singleline(&mut row.name).char_limit(39).desired_width(160.0);
						if !valid {
							edit = edit.text_color(colors.error);
						}
						if ui.add(edit).changed() {
							row.name_edited = true;
							changed = true;
						}
						if swappable && quiet_button(ui, icons::ARROWS_DOWN_UP, "Swap files").clicked() {
							swap(row);
							changed = true;
						}
						if row.extra && quiet_button(ui, icons::TRASH, "Remove").clicked() {
							removed = Some(index);
						}
					});
					let file = row.original.loaded().map(|loaded| ExecutableName::from_copy(&loaded.name));
					if !row.extra
						&& let Some(file) = file
						&& !file.as_str().eq_ignore_ascii_case(&row.name)
					{
						ui.label(
							RichText::new(format!(
								"Your file is called {file}. Use that name only if the console's file has it too"
							))
							.color(colors.warn),
						);
					}
				});
			});
		}

		if let Some(index) = removed {
			self.rows.remove(index);
			changed = true;
		}
		if self.first().is_some() {
			let add = quiet_button(ui, icons::PLUS, "Add another executable")
				.on_hover_text("For a game that also starts another file, such as default_mp.xex. That file does not start when the update has no patch for it");
			if add.clicked() {
				self.rows.push(Row { extra: true, ..Row::new() });
				changed = true;
			}
			ui.add_space(10.0);
		}
		if changed {
			self.changed();
			self.follow_files();
		}
	}

	fn update_card(&mut self, ui: &mut Ui) {
		let Some(first) = self.first() else {
			return;
		};
		let info = &first.executable.execution_info;
		let title_id = format!("{:08X}", info.title_id.0);
		let base_version = info.base_version.to_string();
		let chosen = self
			.numbers()
			.zip(self.number())
			.map(|(numbers, number)| (numbers, number, number.version(&first.executable)));
		let colors = theme::colors(ui);

		let mut title_name = self.title_name().to_owned();
		let mut console = self.console();
		let mut changed = false;
		card(ui, Some("Update"), |ui| {
			PropertyGrid::show(ui, ("title update options", self.id), |grid| {
				let name = grid.row("Game", |ui| {
					ui.add(egui::TextEdit::singleline(&mut title_name).char_limit(TITLE_NAME_LEN).desired_width(320.0))
				});
				if name.changed() {
					self.title_name = Some(title_name);
					changed = true;
				}
				grid.mono("Title ID", title_id);
				if let Some((numbers, number, version)) = chosen {
					grid.row("Update number", |ui| {
						ui.horizontal(|ui| {
							let mut value = number.get();
							let range = numbers.start().get()..=numbers.end().get();
							if ui.add(egui::DragValue::new(&mut value).range(range).speed(0.05)).changed() {
								self.number = UpdateNumber::new(value);
								changed = true;
							}
							let text = match version {
								Ok(version) => format!("Version {version}, for games of version {base_version}"),
								Err(error) => error.to_string(),
							};
							ui.label(RichText::new(text).color(colors.dim));
						});
					})
				}
				grid.row("Console", |ui| {
					ui.vertical(|ui| {
						let choices = [
							(Console::Retail, "Retail with signature checks off, such as RGH or JTAG"),
							(Console::Devkit, "Development kit"),
						];
						for (choice, label) in choices {
							if ui.radio_value(&mut console, Some(choice), label).changed() {
								self.console = console;
								changed = true;
							}
						}
					});
				});
			});
			ui.label(
				RichText::new("Give each new update of a game a higher number. The console uses the highest it finds")
					.color(colors.dim),
			);
		});
		if changed {
			self.changed();
		}
	}

	/// Likely mistakes that do not keep the update from being built.
	fn warnings(&self) -> Vec<String> {
		let mut warnings = Vec::new();
		for row in &self.rows {
			let Some(original) = row.original.executable() else {
				continue;
			};
			if original.signed_by == TargetMachine::Devkit {
				warnings.push(format!(
					"{}: the original is not the game's own file, because it carries a development signature. The update works only where the console holds this same file",
					row.label()
				));
			}
			if row.updated.executable().is_some_and(|updated| !updated.runs_in_regions_of(original)) {
				warnings.push(format!(
					"{}: the updated file allows fewer regions than the original. The game does not start on consoles of the regions it leaves out",
					row.label()
				));
			}
			if let Some(updated) = row.updated.executable()
				&& updated.execution_info.media_id != original.execution_info.media_id
			{
				warnings.push(format!(
					"{}: the files are of different releases (media IDs {:08X} and {:08X})",
					row.label(),
					original.execution_info.media_id.0,
					updated.execution_info.media_id.0
				));
			}
		}

		warnings
	}

	fn status_card(&mut self, ui: &mut Ui) {
		let colors = theme::colors(ui);
		if let Some(error) = &self.build_error
			&& error_banner(ui, error)
		{
			self.build_error = None;
		}

		let warnings = self.warnings();
		let problems = if self.first().is_some() { self.problems() } else { Vec::new() };
		if problems.is_empty() && warnings.is_empty() {
			return;
		}
		card(ui, Some("Check"), |ui| {
			for (icon, color, lines) in
				[(icons::X_CIRCLE, colors.error, &problems), (icons::WARNING, colors.warn, &warnings)]
			{
				for line in lines {
					ui.add(egui::Label::new(RichText::new(format!("{icon}  {line}")).color(color)).wrap());
				}
			}
		});
	}

	fn output_card(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let Some(output) = &self.output else {
			return;
		};
		let colors = theme::colors(ui);
		let built = &output.built;
		let mut patches = false;
		let mut open = false;
		card(ui, Some("Finished update"), |ui| {
			PropertyGrid::show(ui, ("title update output", self.id), |grid| {
				grid.status("Check", true, "The patches produce the updated executables");
				grid.mono("Version", built.version.to_string());
				grid.mono("Place", built.path.clone());
				grid.text("Size", format_size(built.package.len() as u64));
				for patch in &built.patches {
					grid.text(&patch.path, format_size(patch.bytes.len() as u64));
				}
			});
			ui.add_space(6.0);
			for line in [
				"Save the update, then copy its Content folder to the root of the console's hard disk.",
				"Do not rename the file: the console finds the update by its name, and damages one under a wrong name.",
				"The file takes the place of any other update for this release of the game.",
			] {
				ui.add(egui::Label::new(RichText::new(line).color(colors.dim)).wrap());
			}
			ui.add_space(6.0);
			ui.horizontal(|ui| {
				open = quiet_button(ui, icons::PACKAGE, "Open in Package")
					.on_hover_text("To add data files to the update")
					.clicked();
				patches = quiet_button(ui, icons::EXPORT, "Save XEXP only").clicked();
			});
		});

		if open {
			let file = MemoryFile::new(built.file_name.clone(), built.package.clone());
			cx.open_file_in(ToolKind::XContent, FileHandle::Memory(file));
		}
		if patches {
			self.save_patches(ui.ctx());
		}
	}

	/// The slot under `pointer`, else the first empty one, originals before updated files.
	fn slot_for(&mut self, pointer: Option<egui::Pos2>) -> Option<&mut Slot> {
		let slots = || {
			let count = self.rows.len();
			(0..count).flat_map(|row| [(row, Role::Original), (row, Role::Updated)])
		};
		let slot = |(row, role): (usize, Role)| match role {
			Role::Original => &self.rows[row].original,
			Role::Updated => &self.rows[row].updated,
		};
		let hit = pointer.and_then(|pointer| slots().find(|at| slot(*at).rect.contains(pointer)));
		let (row, role) = hit.or_else(|| slots().find(|at| slot(*at).is_empty()))?;

		Some(match role {
			Role::Original => &mut self.rows[row].original,
			Role::Updated => &mut self.rows[row].updated,
		})
	}
}

/// Exchanges the files of a row and checks each again for its new role.
fn swap(row: &mut Row) {
	let file = |slot: &Slot| {
		slot.loaded().map(|loaded| {
			FileHandle::Memory(MemoryFile::new(loaded.name.clone(), std::sync::Arc::clone(&loaded.bytes)))
		})
	};
	let (Some(original), Some(updated)) = (file(&row.original), file(&row.updated)) else {
		return;
	};
	row.original.give(updated);
	row.updated.give(original);
}

/// A file slot: its button, the file, and what the file is. Returns whether the file was removed.
fn slot_ui(ui: &mut Ui, slot: &mut Slot, label: &str, hint: &str) -> bool {
	const LABEL_WIDTH: f32 = 70.0;

	let colors = theme::colors(ui);
	let mut pick = false;
	let mut clear = false;
	let response = ui.scope(|ui| {
		ui.horizontal(|ui| {
			ui.allocate_ui_with_layout(
				egui::vec2(LABEL_WIDTH, ui.spacing().interact_size.y),
				Layout::left_to_right(Align::Center),
				|ui| {
					ui.set_min_width(LABEL_WIDTH);
					ui.label(RichText::new(label).color(colors.strong));
				},
			);
			match &slot.state {
				SlotState::Empty => pick = tool_button(ui, icons::FOLDER_OPEN, "Choose file").clicked(),
				SlotState::Loading(name) => {
					ui.spinner();
					ui.label(format!("Checking {name}"));
				}
				SlotState::Failed { name, .. } => {
					ui.label(RichText::new(format!("{}  {name}", icons::X_CIRCLE)).color(colors.error));
					pick = quiet_button(ui, icons::FOLDER_OPEN, "Choose another").clicked();
					clear = icon_button(ui, icons::X, "Remove").clicked();
				}
				SlotState::Loaded(loaded) => {
					ui.label(RichText::new(format!("{}  {}", icons::CHECK_CIRCLE, loaded.name)).color(colors.ok));
					ui.label(RichText::new(summary(&loaded.executable)).color(colors.dim));
					pick = quiet_button(ui, icons::FOLDER_OPEN, "Change").clicked();
					clear = icon_button(ui, icons::X, "Remove").clicked();
				}
			}
		});
		ui.horizontal(|ui| {
			ui.add_space(LABEL_WIDTH + ui.spacing().item_spacing.x);
			let text = match &slot.state {
				SlotState::Failed { message, .. } => RichText::new(message).color(colors.error),
				_ => RichText::new(hint).color(colors.dim),
			};
			ui.add(egui::Label::new(text).wrap());
		});
	});
	slot.rect = response.response.rect;
	ui.add_space(6.0);

	if pick {
		slot.picking.set(crate::io::pick_file(ui.ctx(), EXECUTABLES));
	}
	if clear {
		slot.clear();
	}

	clear
}

fn summary(executable: &Executable) -> String {
	let signed = match executable.signed_by {
		TargetMachine::Retail => "retail signature",
		TargetMachine::Devkit => "development signature",
	};
	let encryption = match executable.encryption {
		EncryptionType::None => "not encrypted",
		EncryptionType::Normal => "encrypted",
	};
	let compression = match executable.compression {
		CompressionType::None | CompressionType::Basic => "not compressed",
		CompressionType::Normal | CompressionType::Delta => "compressed",
	};

	format!("{}, {signed}, {encryption}, {compression}", executable.execution_info.version)
}

impl Tool for TitleUpdateTool {
	fn kind(&self) -> ToolKind {
		ToolKind::TitleUpdate
	}

	fn title(&self) -> String {
		match self.title_name().trim() {
			"" => self.kind().name().to_owned(),
			name => format!("{name} update"),
		}
	}

	fn ui(&mut self, ui: &mut Ui, cx: &mut ToolContext<'_>) {
		let ctx = ui.ctx().clone();
		self.poll(&ctx, cx);

		self.toolbar(ui, cx);
		let busy = self.is_busy();
		egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
			page(ui, |ui| {
				ui.set_max_width(860.0);
				ui.add_enabled_ui(!busy, |ui| {
					self.output_card(ui, cx);
					self.files_card(ui);
					self.update_card(ui);
				});
				self.status_card(ui);
			});
		});
	}

	fn has_document(&self) -> bool {
		self.rows.iter().any(|row| !row.is_empty())
	}

	fn has_unsaved_changes(&self) -> bool {
		self.output.as_ref().is_some_and(|output| !output.saved)
	}

	fn open(&mut self, file: FileHandle, _cx: &mut ToolContext<'_>) {
		if let Some(slot) = self.slot_for(None) {
			slot.give(file);
		}
	}

	/// Executables go to the slot they are dropped on, or fill the empty slots.
	fn drop_files(
		&mut self,
		dropped: Vec<Dropped>,
		pointer: Option<egui::Pos2>,
		_cx: &mut ToolContext<'_>,
	) -> Vec<Dropped> {
		let mut rest = Vec::with_capacity(dropped.len());
		if self.is_busy() {
			return dropped;
		}

		let mut pointer = pointer;
		for item in dropped {
			match item {
				Dropped::File { file, kind: FileKind::Xex } => match self.slot_for(pointer.take()) {
					Some(slot) => {
						slot.give(file);
						self.changed();
					}
					None => rest.push(Dropped::File { file, kind: FileKind::Xex }),
				},
				other => rest.push(other),
			}
		}

		rest
	}

	fn commands(&self) -> Vec<Command> {
		let mut commands = vec![BUILD];
		if self.output.is_some() {
			commands.push(SAVE);
		}

		commands
	}

	fn run_command(&mut self, id: &str, _cx: &mut ToolContext<'_>) {
		self.queued.extend([BUILD, SAVE].into_iter().map(|command| command.id).filter(|command| *command == id));
	}
}
