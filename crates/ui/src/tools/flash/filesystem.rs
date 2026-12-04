//! The file systems inside a flash image: the flash file system and, on big-block flash, the two
//! FATX partitions of the memory unit. Read only. Mounting and reading run on a worker, which
//! opens the image again from its bytes. Files the app handles open in their tool as read-only
//! linked files.

use std::collections::HashMap;
use std::io;
use std::ops::Range;
use std::sync::Arc;

use egui::RichText;
use egui::Ui;
use fatx::EntryRecord;
use fatx::Volume;
use sfcx::DirectoryEntry;
use sfcx::Filesystem;
use sfcx::FlashImage;
use sfcx::FormatSelection;
use sfcx::MemoryUnit;
use sfcx::MemoryUnitSource;
use sfcx::io::SliceSource;
use sfcx::raw::RawKind;

use crate::detect::FileKind;
use crate::io::FileHandle;
use crate::io::LinkedFile;
use crate::io::LinkedRead;
use crate::io::LinkedSource;
use crate::io::LinkedWrite;
use crate::io::OutputFile;
use crate::io::SaveOutcome;
use crate::tasks::OffloadError;
use crate::tasks::TaskSlot;
use crate::theme;
use crate::tools::ToolContext;
use crate::widgets::common::page;
use crate::widgets::common::progress_view;
use crate::widgets::explorer::DirCache;
use crate::widgets::explorer::Explorer;
use crate::widgets::explorer::ExplorerAction;
use crate::widgets::explorer::ExplorerConfig;
use crate::widgets::explorer::ExplorerEntry;
use crate::widgets::explorer::join_path;

const FLASH_ROOT: &str = "Flash";
const MU_ROOTS: [&str; 2] = ["MU", "MU system"];

type Listed = Result<Result<Listing, String>, OffloadError>;
type Extracted = Result<Result<Vec<(String, Vec<u8>)>, String>, OffloadError>;

/// One listed file or folder, as it crosses from the worker.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ListedFile {
	path: String,
	name: String,
	is_dir: bool,
	size: Option<u64>,
	modified: Option<i64>,
}

/// The listing of every file system the image holds.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Listing {
	files: Vec<ListedFile>,
	/// Why a file system that should be there is not, one line each.
	problems: Vec<String>,
}

/// Where a listed file's bytes are.
enum FileRef {
	Flash(DirectoryEntry),
	MemoryUnit { volume: usize, record: EntryRecord },
}

/// The opened file systems of an image.
struct Mounted {
	image: FlashImage,
	filesystem: Option<Filesystem>,
	unit: Option<MemoryUnit>,
	volumes: Vec<Volume>,
	files: HashMap<String, FileRef>,
	listing: Listing,
}

enum State {
	NotLoaded,
	Ready { cache: DirCache, problems: Vec<String> },
	Failed(String),
}

pub struct FilesystemView {
	state: State,
	explorer: Explorer,
	loading: TaskSlot<Listed>,
	extracting: TaskSlot<Extracted>,
	opening: TaskSlot<Extracted>,
	saving: TaskSlot<io::Result<SaveOutcome>>,
}

impl FilesystemView {
	pub fn new() -> Self {
		Self {
			state: State::NotLoaded,
			explorer: Explorer::new("flash_filesystem"),
			loading: TaskSlot::new(),
			extracting: TaskSlot::new(),
			opening: TaskSlot::new(),
			saving: TaskSlot::new(),
		}
	}

	pub fn ui(&mut self, ui: &mut Ui, bytes: &Arc<[u8]>, name: &str, cx: &mut ToolContext<'_>) {
		self.poll(ui.ctx(), name, cx);

		if matches!(self.state, State::NotLoaded) && !self.loading.is_running() {
			self.loading.set(crate::tasks::offload(ui.ctx(), bytes.to_vec(), list));
		}
		if self.loading.is_running() {
			progress_view(ui, "Reading file systems", None);
			return;
		}

		let colors = theme::colors(ui);
		let (cache, problems) = match &self.state {
			State::NotLoaded => return,
			State::Failed(message) => {
				page(ui, |ui| ui.label(RichText::new(message.as_str()).color(colors.error)));
				return;
			}
			State::Ready { cache, problems } => (cache, problems),
		};

		for problem in problems {
			ui.horizontal(|ui| {
				ui.add_space(10.0);
				ui.label(RichText::new(problem.as_str()).color(colors.warn));
			});
		}

		let config = ExplorerConfig { can_extract: true, show_modified: true, ..ExplorerConfig::default() };
		let actions = self.explorer.show(ui, cache, &config);
		for action in actions {
			match action {
				ExplorerAction::Extract(paths) if !self.extracting.is_running() => {
					self.extracting.set(crate::tasks::offload(ui.ctx(), (bytes.to_vec(), paths), extract));
				}
				ExplorerAction::Open(path) if !self.opening.is_running() => {
					self.opening.set(crate::tasks::offload(ui.ctx(), (bytes.to_vec(), vec![path]), extract));
				}
				_ => {}
			}
		}
		let status = if self.opening.is_running() {
			Some("Opening")
		} else if self.extracting.is_running() {
			Some("Extracting")
		} else {
			None
		};
		if let Some(status) = status {
			ui.horizontal(|ui| {
				ui.add_space(10.0);
				ui.spinner();
				ui.label(RichText::new(status).color(colors.dim));
			});
		}
	}

	fn poll(&mut self, ctx: &egui::Context, name: &str, cx: &mut ToolContext<'_>) {
		if let Some(result) = self.loading.poll() {
			self.state = match result {
				Ok(Ok(listing)) => {
					let entries = listing.files.into_iter().map(|file| ExplorerEntry {
						path: file.path,
						name: file.name,
						is_dir: file.is_dir,
						size: file.size,
						modified: file.modified.and_then(|seconds| jiff::Timestamp::from_second(seconds).ok()),
						detail: None,
					});
					State::Ready { cache: DirCache::from_entries(entries), problems: listing.problems }
				}
				Ok(Err(message)) => State::Failed(message),
				Err(error) => State::Failed(format!("Cannot read the file systems: {error}")),
			};
		}

		if let Some(result) = self.extracting.poll() {
			match result {
				Ok(Ok(mut files)) if files.len() == 1 => {
					let (path, bytes) = files.pop().expect("one file");
					self.saving.set(crate::io::save_file(ctx, file_name(&path).to_owned(), bytes));
				}
				Ok(Ok(files)) => {
					let archive = format!("{}_files", name.rsplit_once('.').map_or(name, |(stem, _)| stem));
					let files = files.into_iter().map(|(path, bytes)| OutputFile { path, bytes }).collect();
					self.saving.set(crate::io::save_files(ctx, archive, files));
				}
				Ok(Err(message)) => cx.notify.error(message),
				Err(error) => cx.notify.error(format!("Cannot extract: {error}")),
			}
		}

		if let Some(result) = self.opening.poll() {
			match result {
				Ok(Ok(files)) => {
					for (path, bytes) in files {
						let file_name = file_name(&path).to_owned();
						let head = &bytes[..bytes.len().min(0x1000)];
						if FileKind::identify(&file_name, bytes.len() as u64, head).tool().is_some() {
							let file = FlashFile { image: name.to_owned(), path, contents: bytes.into() };
							cx.open_file(FileHandle::Linked(LinkedFile::new(Arc::new(file))));
						} else {
							self.saving.set(crate::io::save_file(ctx, file_name, bytes));
						}
					}
				}
				Ok(Err(message)) => cx.notify.error(message),
				Err(error) => cx.notify.error(format!("Cannot open: {error}")),
			}
		}

		match self.saving.poll() {
			Some(Ok(SaveOutcome::Saved(place))) => cx.notify.success(format!("Saved {place}")),
			Some(Ok(SaveOutcome::Cancelled)) | None => {}
			Some(Err(error)) => cx.notify.error(format!("Cannot save: {error}")),
		}
	}
}

fn file_name(path: &str) -> &str {
	path.rsplit('/').next().unwrap_or(path)
}

/// A file of a flash file system or memory unit partition, open in another tab. Flash images
/// open read only, so the file cannot be saved back.
struct FlashFile {
	image: String,
	path: String,
	contents: Arc<[u8]>,
}

impl LinkedSource for FlashFile {
	fn name(&self) -> String {
		file_name(&self.path).to_owned()
	}

	fn location(&self) -> String {
		format!("{}/{}", self.image, self.path)
	}

	fn len(&self) -> u64 {
		self.contents.len() as u64
	}

	fn read_range(&self, range: Range<u64>) -> LinkedRead<'_> {
		let bytes = self.contents[range.start as usize..range.end as usize].to_vec();
		Box::pin(async move { Ok(bytes) })
	}

	fn write_back(&self, bytes: Vec<u8>) -> LinkedWrite<'_> {
		drop(bytes);
		let error = io::Error::new(
			io::ErrorKind::PermissionDenied,
			format!("{} is inside the flash image {}, which opens read only", self.name(), self.image),
		);
		Box::pin(async move { Err(error) })
	}
}

fn list(bytes: Vec<u8>) -> Result<Listing, String> {
	mount(&bytes).map(|mounted| mounted.listing)
}

fn extract((bytes, paths): (Vec<u8>, Vec<String>)) -> Result<Vec<(String, Vec<u8>)>, String> {
	let mounted = mount(&bytes)?;
	read_files(&bytes, &mounted, &paths)
}

/// Opens the image and the flash file system and memory unit partitions it has.
fn mount(bytes: &[u8]) -> Result<Mounted, String> {
	let source = SliceSource(bytes);
	let image = FlashImage::open(&source, bytes.len() as u64, FormatSelection::Auto)
		.map_err(|error| error.to_string())?
		.ignore_warnings();
	let mut mounted = Mounted {
		image,
		filesystem: None,
		unit: None,
		volumes: Vec::new(),
		files: HashMap::new(),
		listing: Listing { files: Vec::new(), problems: Vec::new() },
	};

	match mounted.image.filesystem(&source) {
		Ok(filesystem) => {
			let filesystem = filesystem.ignore_warnings();
			mounted.listing.files.push(folder(FLASH_ROOT));
			for entry in filesystem.entries() {
				let path = join_path(FLASH_ROOT, entry.name());
				mounted.listing.files.push(ListedFile {
					path: path.clone(),
					name: entry.name().to_owned(),
					is_dir: false,
					size: Some(entry.size()),
					modified: None,
				});
				mounted.files.insert(path, FileRef::Flash(entry.clone()));
			}
			mounted.filesystem = Some(filesystem);
		}
		Err(error) => mounted.listing.problems.push(format!("Flash file system: {error}")),
	}

	let big_block = matches!(
		mounted.image.layout(),
		sfcx::Layout::Raw(layout) if matches!(layout.geometry().kind(), RawKind::BigBlock | RawKind::BigBlock256K)
	);
	if big_block {
		match mounted.image.memory_unit(&source) {
			Ok(unit) => {
				let unit = unit.ignore_warnings();
				mount_memory_unit(&mut mounted, &unit, &source);
				mounted.unit = Some(unit);
			}
			Err(error) => mounted.listing.problems.push(format!("Memory unit: {error}")),
		}
	}

	if mounted.listing.files.is_empty() {
		return Err(mounted.listing.problems.join("; "));
	}
	Ok(mounted)
}

fn mount_memory_unit(mounted: &mut Mounted, unit: &MemoryUnit, source: &SliceSource<&[u8]>) {
	let unit_source = MemoryUnitSource::new(unit, source);
	let partitions = unit.partitions();
	for (root, range) in MU_ROOTS.into_iter().zip([partitions.data, partitions.system]) {
		let opened = Volume::open(&unit_source, range).and_then(|volume| {
			let listing = volume.walk(&unit_source)?.ignore_warnings();
			Ok((volume, listing))
		});
		let (volume, listing) = match opened {
			Ok(opened) => opened,
			Err(error) => {
				mounted.listing.problems.push(format!("{root}: {error}"));
				continue;
			}
		};

		let index = mounted.volumes.len();
		mounted.listing.files.push(folder(root));
		for listed in listing.entries() {
			let record = listed.record();
			let path = join_path(root, listed.path().trim_start_matches('/'));
			mounted.listing.files.push(ListedFile {
				path: path.clone(),
				name: record.name().to_owned(),
				is_dir: record.is_directory(),
				size: (!record.is_directory()).then_some(u64::from(record.size())),
				modified: record.modified().unix_seconds(),
			});
			if !record.is_directory() {
				mounted.files.insert(path, FileRef::MemoryUnit { volume: index, record: record.clone() });
			}
		}
		mounted.volumes.push(volume);
	}
}

fn folder(name: &str) -> ListedFile {
	ListedFile { path: name.to_owned(), name: name.to_owned(), is_dir: true, size: None, modified: None }
}

/// Reads the files at `paths`, and every file under a folder among them.
fn read_files(bytes: &[u8], mounted: &Mounted, paths: &[String]) -> Result<Vec<(String, Vec<u8>)>, String> {
	let source = SliceSource(bytes);
	let mut selected: Vec<(&String, &FileRef)> = mounted
		.files
		.iter()
		.filter(|(path, _)| paths.iter().any(|chosen| *path == chosen || path.starts_with(&format!("{chosen}/"))))
		.collect();
	selected.sort_by(|left, right| left.0.cmp(right.0));

	let mut files = Vec::with_capacity(selected.len());
	for (path, file) in selected {
		let contents = match file {
			FileRef::Flash(entry) => {
				let filesystem = mounted.filesystem.as_ref().expect("flash files come from the flash file system");
				mounted
					.image
					.read_file(&source, filesystem, entry)
					.map(|checked| checked.ignore_warnings())
					.map_err(|error| format!("{path}: {error}"))?
			}
			FileRef::MemoryUnit { volume, record } => {
				let unit = mounted.unit.as_ref().expect("memory unit files come from the memory unit");
				let unit_source = MemoryUnitSource::new(unit, &source);
				mounted.volumes[*volume].read_file(&unit_source, record).map_err(|error| format!("{path}: {error}"))?
			}
		};
		files.push((path.clone(), contents));
	}

	if files.is_empty() {
		return Err("Nothing to extract".to_owned());
	}
	Ok(files)
}
