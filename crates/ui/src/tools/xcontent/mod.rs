//! The Package tool: CON, LIVE and PIRS packages over STFS or SVOD volumes. Opens, inspects,
//! edits, rehashes and resigns packages, and creates new ones.

mod create;
mod document;
mod drive;
mod header;
mod inspect;
mod jobs;
mod linked;
mod signing;
mod volume;

use std::sync::Arc;

use egui_phosphor::regular as icons;
use xenon_types::ConsoleId;
use xenon_types::DeviceId;
use xenon_types::ProfileId;

use crate::io::FileHandle;
use crate::tasks::Progress;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::tools::Command;
use crate::tools::Dropped;
use crate::tools::Tool;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::tools::xcontent::create::CreateAction;
use crate::tools::xcontent::create::CreateForm;
use crate::tools::xcontent::document::Document;
use crate::tools::xcontent::volume::DataSource;
use crate::tools::xcontent::volume::LoadError;
use crate::tools::xcontent::volume::Opened;
use crate::widgets::common::empty_state;
use crate::widgets::common::error_banner;
use crate::widgets::common::progress_view;

pub use crate::tools::xcontent::signing::StrongKeyChoice;
pub use crate::tools::xcontent::volume::now;

const CREATE: Command = Command { id: "xcontent.create", title: "Create package" };
const OPEN: Command = Command { id: "xcontent.open", title: "Open package" };
const RESIGN: Command = Command { id: "xcontent.resign", title: "Rehash and resign" };
const EXTRACT_ALL: Command = Command { id: "xcontent.extract_all", title: "Extract all" };
const ADD_FILES: Command = Command { id: "xcontent.add_files", title: "Add files" };
const ADD_FOLDER: Command = Command { id: "xcontent.add_folder", title: "Import folder" };
const APPLY_ID_SET: Command = Command { id: "xcontent.apply_id_set", title: "Apply ID set" };
const NULL_IDS: Command = Command { id: "xcontent.null_ids", title: "Null IDs" };

pub const LAUNCH_COMMANDS: &[Command] = &[CREATE];

/// A named profile, device and console ID triple to bind packages to.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IdSet {
	pub name: String,
	pub profile_id: ProfileId,
	pub device_id: DeviceId,
	pub console_id: ConsoleId,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct XContentSettings {
	pub id_sets: Vec<IdSet>,
	/// The ID set "Apply ID set" applies, by index into `id_sets`.
	pub active_id_set: Option<usize>,
	pub strong_key: StrongKeyChoice,
}

enum View {
	Empty,
	Loading(String),
	Failed {
		name: String,
		error: String,
	},
	/// An SVOD header file whose data files must be chosen.
	NeedsData {
		file: FileHandle,
		header: Arc<[u8]>,
		/// Data files the header declares.
		count: u32,
	},
	Create(CreateForm),
	Document(Box<Document>),
}

type OpenResult = Result<Opened, LoadError>;

pub struct XContentTool {
	view: View,
	opening: TaskSlot<(FileHandle, OpenResult)>,
	picking_package: TaskSlot<Option<FileHandle>>,
	picking_data: TaskSlot<Vec<FileHandle>>,
	/// Commands from the palette, run on the next frame, which has the egui context.
	queued: Vec<String>,
	/// A file handed to the tab, opened on the next frame.
	pending_open: Option<FileHandle>,
	/// Data files dropped on a tab that asks for them, opened on the next frame.
	dropped_data: Vec<FileHandle>,
	/// An SVOD header file handed to the tab with its data files, opened on the next frame.
	pending_svod: Option<(FileHandle, Vec<FileHandle>)>,
}

impl XContentTool {
	pub fn new() -> Self {
		Self {
			view: View::Empty,
			opening: TaskSlot::new(),
			picking_package: TaskSlot::new(),
			picking_data: TaskSlot::new(),
			queued: Vec::new(),
			pending_open: None,
			dropped_data: Vec::new(),
			pending_svod: None,
		}
	}

	/// A tab that opens the SVOD package whose header file is `header`, with its data files in
	/// order from `Data0000`.
	pub fn with_svod(header: FileHandle, data: Vec<FileHandle>) -> Self {
		let mut tool = Self::new();
		tool.view = View::Loading(header.name());
		tool.pending_svod = Some((header, data));

		tool
	}

	fn start_open(&mut self, ctx: &egui::Context, file: FileHandle) {
		self.view = View::Loading(file.name());
		self.opening.set(Task::spawn_with_progress(ctx, Progress::new(), |progress| async move {
			let result = volume::open(&file, &progress).await;
			(file, result)
		}));
	}

	fn start_open_data(&mut self, ctx: &egui::Context, file: FileHandle, header: Arc<[u8]>, data: Vec<FileHandle>) {
		self.view = View::Loading(file.name());
		self.opening.set(Task::spawn_with_progress(ctx, Progress::new(), |progress| async move {
			progress.set_status("Reading the data files");
			let result = open_with_data(header, data).await;
			(file, result)
		}));
	}

	fn start_open_svod(&mut self, ctx: &egui::Context, file: FileHandle, data: Vec<FileHandle>) {
		self.view = View::Loading(file.name());
		self.opening.set(Task::spawn_with_progress(ctx, Progress::new(), |progress| async move {
			progress.set_status("Reading");
			let read = async {
				let header = file.read_all().await.map_err(|source| LoadError::Read { name: file.name(), source })?;
				progress.set_status("Reading the data files");
				open_with_data(header.into(), data).await
			};
			let result = read.await;
			(file, result)
		}));
	}

	fn poll(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if let Some(file) = self.pending_open.take() {
			self.start_open(ctx, file);
		}
		if let Some((file, data)) = self.pending_svod.take() {
			self.start_open_svod(ctx, file, data);
		}
		if let Some(Some(file)) = self.picking_package.poll() {
			// A tab with a package keeps it; the picked one opens in a tab of its own.
			match self.view {
				View::Document(_) => cx.open_file(file),
				_ => self.start_open(ctx, file),
			}
		}

		let picked = match self.picking_data.poll() {
			Some(picked) => picked,
			None => std::mem::take(&mut self.dropped_data),
		};
		if !picked.is_empty()
			&& let View::NeedsData { file, header, count } = &self.view
		{
			let (file, header) = (file.clone(), Arc::clone(header));
			match order_data_files(picked, *count) {
				Ok(data) => self.start_open_data(ctx, file, header, data),
				Err(message) => cx.notify.error(message),
			}
		}

		if let Some((file, result)) = self.opening.poll() {
			let name = file.name();
			self.view = match result {
				Ok(Opened::Ready(volume)) => match Document::opened(file, volume) {
					Ok(document) => View::Document(Box::new(document)),
					Err(error) => View::Failed { name, error: error.to_string() },
				},
				Ok(Opened::NeedsData { header, count }) => View::NeedsData { file, header, count },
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
			self.picking_package.set(crate::io::pick_file(ctx, &[]));
			return;
		}
		if id == CREATE.id {
			self.view = View::Create(CreateForm::new());
			return;
		}

		let View::Document(document) = &mut self.view else {
			return;
		};
		if document.is_busy() {
			return;
		}
		match id {
			_ if id == RESIGN.id => document.commit(ctx, cx),
			_ if id == EXTRACT_ALL.id => document.extract_all(ctx),
			_ if id == ADD_FILES.id => document.add_files(ctx),
			_ if id == ADD_FOLDER.id => document.add_folder(ctx),
			_ if id == APPLY_ID_SET.id => {
				if !document.apply_id_set(&cx.settings.xcontent) {
					cx.notify.warning("Choose an ID set in the header view first");
				}
			}
			_ if id == NULL_IDS.id => document.null_ids(),
			_ => {}
		}
	}
}

/// Opens the SVOD package of `header` with its data files, `Data0000` first.
async fn open_with_data(header: Arc<[u8]>, data: Vec<FileHandle>) -> OpenResult {
	let data_file = data[0].clone();
	let mut sources = Vec::with_capacity(data.len());
	for file in data {
		sources.push(data_source(file).await?);
	}
	let first = sources.remove(0);

	volume::open_svod(header, first, sources, Some(data_file)).map(Opened::Ready)
}

/// The data file the user picked: read as needed on the desktop, whole in the browser.
async fn data_source(file: FileHandle) -> Result<DataSource, LoadError> {
	#[cfg(not(target_arch = "wasm32"))]
	return Ok(DataSource::File(file));

	#[cfg(target_arch = "wasm32")]
	{
		let name = file.name();
		let bytes = file.read_all().await.map_err(|source| LoadError::DataFile { name: name.clone(), source })?;
		Ok(DataSource::Bytes { name, bytes: bytes.into() })
	}
}

/// The picked data files in data file order. The one data file of a package may have any name;
/// the files of a package of more than one are told apart by their names, `Data0000` on.
fn order_data_files(picked: Vec<FileHandle>, count: u32) -> Result<Vec<FileHandle>, String> {
	if count == 1 && picked.len() == 1 {
		return Ok(picked);
	}

	let mut ordered: Vec<Option<FileHandle>> = vec![None; count as usize];
	for file in picked {
		let name = file.name();
		let index = name
			.get(..4)
			.filter(|prefix| prefix.eq_ignore_ascii_case("data"))
			.and_then(|_| name[4..].parse::<usize>().ok())
			.filter(|_| name.len() == 8);
		match index.and_then(|index| ordered.get_mut(index)) {
			Some(slot) => *slot = Some(file),
			None => {
				return Err(format!("{name} is not one of the package's data files, Data0000 to Data{:04}", count - 1));
			}
		}
	}

	ordered
		.into_iter()
		.enumerate()
		.map(|(index, file)| file.ok_or_else(|| format!("Choose all {count} data files; Data{index:04} is missing")))
		.collect()
}

impl Tool for XContentTool {
	fn kind(&self) -> ToolKind {
		ToolKind::XContent
	}

	fn title(&self) -> String {
		match &self.view {
			View::Document(document) => document.name.clone(),
			View::Loading(name) | View::Failed { name, .. } => name.clone(),
			View::NeedsData { file, .. } => file.name(),
			View::Create(_) => "New package".to_owned(),
			View::Empty => self.kind().name().to_owned(),
		}
	}

	fn ui(&mut self, ui: &mut egui::Ui, cx: &mut ToolContext<'_>) {
		self.poll(ui.ctx(), cx);

		let kind = self.kind();
		let mut open = false;
		let mut create = false;
		let mut pick_data = false;
		let mut reset = false;
		match &mut self.view {
			View::Empty => {
				empty_state(ui, kind.icon(), kind.name(), kind.summary(), |ui| {
					open = ui.button(format!("{}  Open", icons::FOLDER_OPEN)).clicked();
					create = ui.button(format!("{}  New package", icons::PLUS)).clicked();
				});
			}
			View::Loading(name) => progress_view(ui, &format!("Opening {name}"), self.opening.progress()),
			View::Failed { name, error } => {
				crate::widgets::common::page(ui, |ui| {
					if error_banner(ui, &format!("{name}: {error}")) {
						reset = true;
					}
				});
				empty_state(ui, kind.icon(), kind.name(), kind.summary(), |ui| {
					open = ui.button(format!("{}  Open", icons::FOLDER_OPEN)).clicked();
				});
			}
			View::NeedsData { file, count, .. } => {
				let name = file.name();
				let hint = match *count {
					1 => format!("SVOD package: choose {name}.data/Data0000"),
					count => format!("SVOD package: choose Data0000 to Data{:04} in {name}.data", count - 1),
				};
				empty_state(ui, icons::DISC, &name, &hint, |ui| {
					let label = if *count == 1 { "Choose data file" } else { "Choose data files" };
					pick_data = ui.button(format!("{}  {label}", icons::FOLDER_OPEN)).clicked();
				});
			}
			View::Create(form) => match form.show(ui) {
				Some(CreateAction::Create { required, signature }) => match Document::new_package(&required, signature)
				{
					Ok(document) => self.view = View::Document(Box::new(document)),
					Err(error) => cx.notify.error(format!("Cannot create the package: {error}")),
				},
				Some(CreateAction::Cancel) => reset = true,
				None => {}
			},
			View::Document(document) => document.ui(ui, cx),
		}

		if reset {
			self.view = View::Empty;
		}
		if open {
			self.picking_package.set(crate::io::pick_file(ui.ctx(), &[]));
		}
		if create {
			self.view = View::Create(CreateForm::new());
		}
		if pick_data {
			self.picking_data.set(crate::io::pick_files(ui.ctx(), &[]));
		}
	}

	fn has_document(&self) -> bool {
		matches!(self.view, View::Document(_) | View::Loading(_) | View::NeedsData { .. })
	}

	fn has_unsaved_changes(&self) -> bool {
		matches!(&self.view, View::Document(document) if document.has_unsaved_changes())
	}

	fn open(&mut self, file: FileHandle, cx: &mut ToolContext<'_>) {
		let _ = cx;
		self.view = View::Loading(file.name());
		self.pending_open = Some(file);
	}

	fn drop_files(
		&mut self,
		dropped: Vec<Dropped>,
		pointer: Option<egui::Pos2>,
		cx: &mut ToolContext<'_>,
	) -> Vec<Dropped> {
		if let View::Document(document) = &mut self.view {
			return document.drop_files(dropped, pointer);
		}
		if let View::NeedsData { .. } = self.view {
			let mut rest = Vec::with_capacity(dropped.len());
			for item in dropped {
				match item {
					Dropped::File { file, .. } => self.dropped_data.push(file),
					other => rest.push(other),
				}
			}
			return rest;
		}
		if self.has_document() {
			return dropped;
		}

		let mut rest = Vec::with_capacity(dropped.len());
		for item in dropped {
			match item {
				Dropped::File { file, kind } if self.pending_open.is_none() && kind.tool() == Some(self.kind()) => {
					self.open(file, cx)
				}
				other => rest.push(other),
			}
		}

		rest
	}

	fn commands(&self) -> Vec<Command> {
		// "Create package" from a tab with a package comes from the launch command, which opens
		// a new tab.
		let mut commands = vec![OPEN];
		match self.view {
			View::Document(_) => commands.extend([RESIGN, EXTRACT_ALL, ADD_FILES, ADD_FOLDER, APPLY_ID_SET, NULL_IDS]),
			_ => commands.push(CREATE),
		}

		commands
	}

	fn run_command(&mut self, id: &str, cx: &mut ToolContext<'_>) {
		let _ = cx;
		self.queued.push(id.to_owned());
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::io::MemoryFile;

	fn files(names: &[&str]) -> Vec<FileHandle> {
		names.iter().map(|name| FileHandle::Memory(MemoryFile::new(*name, Vec::new()))).collect()
	}

	fn names(files: &[FileHandle]) -> Vec<String> {
		files.iter().map(FileHandle::name).collect()
	}

	#[test]
	fn picked_data_files_are_ordered_by_name() {
		assert_eq!(names(&order_data_files(files(&["renamed.bin"]), 1).unwrap()), ["renamed.bin"]);
		assert_eq!(names(&order_data_files(files(&["Data0001", "data0000"]), 2).unwrap()), ["data0000", "Data0001"]);
		assert!(
			order_data_files(files(&["Data0000"]), 2).err().is_some_and(|error| error.contains("Data0001 is missing"))
		);
		assert!(
			order_data_files(files(&["Data0000", "Data0005"]), 2)
				.err()
				.is_some_and(|error| error.contains("Data0005 is not one"))
		);
	}
}
