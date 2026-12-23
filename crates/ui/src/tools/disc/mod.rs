//! The Disc tool: Xbox and Xbox 360 game disc images (GDF ISOs). Shows the title and the volume,
//! browses and extracts the files, exports them as a zip archive, and converts the image to a
//! Games on Demand package.

mod document;
mod extract;
mod god;
mod image;
mod linked;
pub mod title;

use egui_phosphor::regular as icons;
use gdf::DirectoryEntry;

use crate::io::FileFilter;
use crate::io::FileHandle;
use crate::tasks::Progress;
use crate::tasks::Task;
use crate::tasks::TaskSlot;
use crate::tools::Command;
use crate::tools::Tool;
use crate::tools::ToolContext;
use crate::tools::ToolKind;
use crate::tools::disc::document::Document;
use crate::tools::disc::document::Section;
use crate::tools::disc::image::DiscError;
use crate::tools::disc::image::DiscImage;
use crate::tools::disc::title::Executable;
use crate::tools::disc::title::TitleInfo;
use crate::widgets::common::empty_state;
use crate::widgets::common::error_banner;
use crate::widgets::common::progress_view;

const OPEN: Command = Command { id: "disc.open", title: "Open disc image" };
const EXTRACT_ALL: Command = Command { id: "disc.extract_all", title: "Extract all" };
const EXPORT_ZIP: Command = Command { id: "disc.export_zip", title: "Export as zip" };
const CONVERT: Command = Command { id: "disc.convert", title: "Convert to GOD" };
const LAUNCH_CONVERT: Command = Command { id: "disc.launch_convert", title: "Convert ISO to GOD" };
const LAUNCH_EXTRACT: Command = Command { id: "disc.launch_extract", title: "Extract disc image" };

pub const LAUNCH_COMMANDS: &[Command] = &[LAUNCH_CONVERT, LAUNCH_EXTRACT];

pub const DISC_FILTERS: &[FileFilter] = &[FileFilter { name: "Disc images", extensions: &["iso", "xiso"] }];

/// Bytes of an XBE read to find its headers' size.
const XBE_FIRST_PAGE: u64 = 0x1000;

/// Largest XBE header read for its certificate.
const MAX_XBE_HEADERS: u64 = 0x10_0000;

/// Whether `file` of `len` bytes is a disc image: a GDF volume descriptor at sector 32 of the
/// game partition of a known disc layout.
pub async fn is_disc_image(file: &FileHandle, len: u64) -> bool {
	matches!(image::probe(file, len).await, Ok(Some(_)))
}

/// An image read far enough to show.
struct Opened {
	image: DiscImage,
	title: Result<Option<TitleInfo>, String>,
	executable: Option<DirectoryEntry>,
	/// The bytes of `default.xex`, whose title resources are read next.
	xex: Option<Vec<u8>>,
}

enum View {
	Empty,
	Loading(String),
	Failed { name: String, error: String },
	Document(Box<Document>),
}

pub struct DiscTool {
	view: View,
	opening: TaskSlot<(FileHandle, Result<Opened, DiscError>)>,
	picking: TaskSlot<Option<FileHandle>>,
	/// Commands from the palette, run on the next frame, which has the egui context.
	queued: Vec<String>,
	/// A file handed to the tab, opened on the next frame.
	pending_open: Option<FileHandle>,
	/// The launch command to finish once the picked image opens.
	after_open: Option<&'static str>,
}

impl DiscTool {
	pub fn new() -> Self {
		Self {
			view: View::Empty,
			opening: TaskSlot::new(),
			picking: TaskSlot::new(),
			queued: Vec::new(),
			pending_open: None,
			after_open: None,
		}
	}

	fn start_open(&mut self, ctx: &egui::Context, file: FileHandle) {
		self.view = View::Loading(file.name());
		self.opening.set(Task::spawn_with_progress(ctx, Progress::new(), |progress| async move {
			let result = open(file.clone(), &progress).await;
			(file, result)
		}));
	}

	fn poll(&mut self, ctx: &egui::Context, cx: &mut ToolContext<'_>) {
		if let Some(file) = self.pending_open.take() {
			self.start_open(ctx, file);
		}

		if let Some(picked) = self.picking.poll() {
			match (picked, &self.view) {
				(Some(file), View::Document(_)) => cx.open_file_in(ToolKind::Disc, file),
				(Some(file), _) => self.start_open(ctx, file),
				(None, _) => self.after_open = None,
			}
		}

		if let Some((file, result)) = self.opening.poll() {
			let name = file.name();
			self.view = match result {
				Ok(opened) => {
					let mut document = Document::new(ctx, opened.image, opened.title, opened.executable, opened.xex);
					match self.after_open.take() {
						Some(id) if id == LAUNCH_CONVERT.id => document.section = Section::Convert,
						Some(id) if id == LAUNCH_EXTRACT.id => document.extract_all(ctx),
						_ => {}
					}
					View::Document(Box::new(document))
				}
				Err(error) => {
					self.after_open = None;
					cx.notify.error(format!("Cannot open {name}: {error}"));
					View::Failed { name, error: error.to_string() }
				}
			};
		}

		for id in std::mem::take(&mut self.queued) {
			self.run_queued(ctx, &id);
		}
	}

	fn run_queued(&mut self, ctx: &egui::Context, id: &str) {
		match id {
			_ if id == OPEN.id => self.picking.set(crate::io::pick_file(ctx, DISC_FILTERS)),
			_ if id == LAUNCH_CONVERT.id || id == LAUNCH_EXTRACT.id => {
				self.after_open = Some(if id == LAUNCH_CONVERT.id { LAUNCH_CONVERT.id } else { LAUNCH_EXTRACT.id });
				self.picking.set(crate::io::pick_file(ctx, DISC_FILTERS));
			}
			_ => {
				let View::Document(document) = &mut self.view else {
					return;
				};
				match id {
					_ if id == EXTRACT_ALL.id => document.extract_all(ctx),
					_ if id == EXPORT_ZIP.id => document.export_zip(ctx),
					_ if id == CONVERT.id => document.section = Section::Convert,
					_ => {}
				}
			}
		}
	}
}

/// Opens the volume of `file` and reads the title from its executable. A missing or unreadable
/// executable leaves the title out; the volume still opens.
async fn open(file: FileHandle, progress: &Progress) -> Result<Opened, DiscError> {
	progress.set_status("Reading the volume descriptor");
	let image = DiscImage::open(file).await?;

	progress.set_status("Reading the executable");
	let root = image.volume.root_directory();
	let xex = image.lookup(root, Executable::Xex.file_name()).await?.filter(|entry| !entry.is_directory());
	if let Some(entry) = xex {
		let size = u64::from(entry.extent.size);
		let read = async {
			title::check_len(Executable::Xex, size).map_err(|error| error.to_string())?;
			image.read_file(entry.extent, 0..size).await.map_err(|error| error.to_string())
		};
		let (title, bytes) = match read.await {
			Ok(bytes) => (title::xex_title(&bytes).map(Some).map_err(|error| error.to_string()), Some(bytes)),
			Err(error) => (Err(error), None),
		};
		let xex = bytes.filter(|_| title.is_ok());
		return Ok(Opened { image, title, executable: Some(entry), xex });
	}

	let xbe = image.lookup(root, Executable::Xbe.file_name()).await?.filter(|entry| !entry.is_directory());
	let Some(entry) = xbe else {
		return Ok(Opened { image, title: Ok(None), executable: None, xex: None });
	};
	let read = async {
		let first = image.read_file(entry.extent, 0..XBE_FIRST_PAGE).await.map_err(|error| error.to_string())?;
		let headers = title::xbe_headers_len(&first).unwrap_or(XBE_FIRST_PAGE).clamp(XBE_FIRST_PAGE, MAX_XBE_HEADERS);
		let headers = image.read_file(entry.extent, 0..headers).await.map_err(|error| error.to_string())?;
		title::xbe_title(&headers).map(Some).map_err(|error| error.to_string())
	};
	let title = read.await;

	Ok(Opened { image, title, executable: Some(entry), xex: None })
}

impl Tool for DiscTool {
	fn kind(&self) -> ToolKind {
		ToolKind::Disc
	}

	fn title(&self) -> String {
		match &self.view {
			View::Document(document) => document.name.clone(),
			View::Loading(name) | View::Failed { name, .. } => name.clone(),
			View::Empty => self.kind().name().to_owned(),
		}
	}

	fn ui(&mut self, ui: &mut egui::Ui, cx: &mut ToolContext<'_>) {
		self.poll(ui.ctx(), cx);

		let kind = self.kind();
		let mut open = false;
		let mut reset = false;
		match &mut self.view {
			View::Empty => {
				empty_state(ui, kind.icon(), kind.name(), kind.summary(), |ui| {
					open = ui.button(format!("{}  Open", icons::FOLDER_OPEN)).clicked();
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
			View::Document(document) => document.ui(ui, cx),
		}

		if reset {
			self.view = View::Empty;
		}
		if open {
			self.picking.set(crate::io::pick_file(ui.ctx(), DISC_FILTERS));
		}
	}

	fn has_document(&self) -> bool {
		matches!(self.view, View::Document(_) | View::Loading(_)) || self.pending_open.is_some()
	}

	fn open(&mut self, file: FileHandle, cx: &mut ToolContext<'_>) {
		let _ = cx;
		self.view = View::Loading(file.name());
		self.pending_open = Some(file);
	}

	fn commands(&self) -> Vec<Command> {
		let mut commands = vec![OPEN];
		if let View::Document(document) = &self.view
			&& !document.is_busy()
		{
			commands.extend([EXTRACT_ALL, EXPORT_ZIP, CONVERT]);
		}

		commands
	}

	fn run_command(&mut self, id: &str, cx: &mut ToolContext<'_>) {
		let _ = cx;
		self.queued.push(id.to_owned());
	}
}
