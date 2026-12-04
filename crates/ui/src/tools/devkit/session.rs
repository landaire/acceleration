//! One connection to a console per tab. The tab queues [`Request`]s; a task off the UI thread
//! runs them in order on the connection and posts [`Event`]s back.

use std::net::Ipv4Addr;
use std::num::NonZeroU32;

use futures::AsyncReadExt;
use futures::AsyncWriteExt;
use futures::StreamExt;
use futures::channel::mpsc;
use futures::channel::oneshot;
use futures::io::AsyncRead;
use futures::io::AsyncWrite;
use openxbdm_client::Client;
use openxbdm_client::Connected;
use openxbdm_client::ErrorCode;
use openxbdm_client::RemoteStatus;
use openxbdm_client::commands::AltAddr;
use openxbdm_client::commands::ConsoleMem;
use openxbdm_client::commands::ConsoleType;
use openxbdm_client::commands::DbgName;
use openxbdm_client::commands::Delete;
use openxbdm_client::commands::DeviceName;
use openxbdm_client::commands::DirEntry;
use openxbdm_client::commands::DirList;
use openxbdm_client::commands::DmVersion;
use openxbdm_client::commands::DriveFreeSpace;
use openxbdm_client::commands::DriveList;
use openxbdm_client::commands::DriveSpace;
use openxbdm_client::commands::ExecutionState;
use openxbdm_client::commands::FileDownload;
use openxbdm_client::commands::FileUploadKind;
use openxbdm_client::commands::GetConsoleMem;
use openxbdm_client::commands::GetConsoleType;
use openxbdm_client::commands::GetFileAttributes;
use openxbdm_client::commands::GetFileRange;
use openxbdm_client::commands::GetMem;
use openxbdm_client::commands::GetPid;
use openxbdm_client::commands::MagicBoot;
use openxbdm_client::commands::MakeDirectory;
use openxbdm_client::commands::ModuleInfo;
use openxbdm_client::commands::Modules;
use openxbdm_client::commands::Notify;
use openxbdm_client::commands::Rename;
use openxbdm_client::commands::SectorCount;
use openxbdm_client::commands::SectorIndex;
use openxbdm_client::commands::ThreadDetail;
use openxbdm_client::commands::ThreadInfo;
use openxbdm_client::commands::Threads;
use openxbdm_client::commands::VirtualRegion;
use openxbdm_client::commands::WalkMem;
use openxbdm_client::commands::XbeInfo;
use openxbdm_client::commands::remote_path;
use openxbdm_client::disk::DeviceSize;
use openxbdm_client::disk::KNOWN_DEVICES;
use openxbdm_client::disk::Signature;

use super::protocol::ScreenshotFrame;
use super::protocol::SystemInfo;
use super::protocol::console_path;
use super::protocol::drive_entry_name;
use super::protocol::file_time_timestamp;
use super::transport;
use super::transport::Endpoint;
use crate::io::FileHandle;
use crate::io::FolderHandle;
use crate::io::OutputFile;
use crate::tasks::MaybeSend;
use crate::tasks::Progress;
use crate::tools::ToolKind;
use crate::widgets::common::format_size;
use crate::widgets::explorer::ExplorerEntry;
use crate::widgets::explorer::join_path;
use crate::widgets::explorer::parent_of;

/// Bytes moved per read or write while transferring files.
const TRANSFER_CHUNK: u64 = 1024 * 1024;
/// Bytes per `getmem`, which answers in hex text.
const MEMORY_CHUNK: u32 = 0x4000;
/// The largest console file opened from a monitor that cannot read files in ranges, which
/// means holding it in memory.
const OPEN_LIMIT: u64 = 256 * 1024 * 1024;
/// The most folders of one listing checked for a `default.xex`, one request each.
const TITLE_PROBE_LIMIT: usize = 128;

/// Why a console operation failed.
#[derive(Debug, Clone, thiserror::Error)]
pub enum SessionError {
	#[error("{message} ({})", code.raw())]
	Remote { code: RemoteStatus, message: String },
	/// The connection can no longer carry commands.
	#[error("{reason}")]
	Connection { reason: String },
	#[error("{reason}")]
	Protocol { reason: String },
	#[error("{name}: {reason}")]
	LocalFile { name: String, reason: String },
	#[error("{name} is {} and XBDM transfers at most 4 GiB", format_size(*size))]
	TooLarge { name: String, size: u64 },
	#[error("{name} is {} and too large to open; extract it instead", format_size(*size))]
	TooLargeToOpen { name: String, size: u64 },
	#[error("the console is locked; authenticated sessions are not supported")]
	Locked,
}

impl SessionError {
	pub(super) fn from_client(error: &openxbdm_client::Error) -> Self {
		use openxbdm_client::Error;

		match error {
			Error::Remote { code, message } => Self::Remote { code: *code, message: message.clone() },
			// The client's I/O variant displays without its cause.
			Error::Io(io) => Self::Connection { reason: io.to_string() },
			Error::ConnectionClosed
			| Error::Framing(_)
			| Error::Transport(_)
			| Error::StreamAbandoned { .. }
			| Error::EngineMisuse(_) => Self::Connection { reason: error.to_string() },
			other => Self::Protocol { reason: other.to_string() },
		}
	}

	pub(super) fn connection(error: std::io::Error) -> Self {
		Self::Connection { reason: error.to_string() }
	}

	pub fn is_fatal(&self) -> bool {
		matches!(self, Self::Connection { .. })
	}

	fn is_remote(&self, code: ErrorCode) -> bool {
		matches!(self, Self::Remote { code: remote, .. } if *remote == code)
	}
}

pub(super) trait ClientResultExt<T> {
	fn op(self) -> Result<T, SessionError>;
}

impl<T> ClientResultExt<T> for openxbdm_client::Result<T> {
	fn op(self) -> Result<T, SessionError> {
		self.map_err(|report| SessionError::from_client(report.current_context()))
	}
}

/// `Ok(None)` for a failure that leaves the connection usable, for details older monitors lack.
fn optional<T>(result: Result<T, SessionError>) -> Result<Option<T>, SessionError> {
	match result {
		Ok(value) => Ok(Some(value)),
		Err(error) if error.is_fatal() => Err(error),
		Err(_) => Ok(None),
	}
}

/// A drive and its free space.
#[derive(Debug, Clone)]
pub struct DriveInfo {
	pub name: String,
	pub space: Option<DriveSpace>,
}

/// What the console reports about itself.
#[derive(Debug, Clone)]
pub struct ConsoleInfo {
	pub address: String,
	pub name: String,
	pub console_type: Option<ConsoleType>,
	pub system: Option<SystemInfo>,
	pub xbdm_version: Option<String>,
	pub running_title: Option<String>,
	pub title_address: Option<Ipv4Addr>,
	pub memory: Option<ConsoleMem>,
	pub drives: Vec<DriveInfo>,
}

/// Progress of a queued long operation, so the tab can show it until [`Event::JobDone`].
#[derive(Clone)]
pub struct Job {
	pub id: u64,
	pub progress: Progress,
}

/// Something on the host to copy to the console.
#[derive(Clone)]
pub enum UploadItem {
	File(FileHandle),
	Folder(FolderHandle),
}

/// What probing a block device found.
#[derive(Debug, Clone, Copy)]
pub enum DiskProbe {
	/// The first sector does not read: no such device on this console.
	Absent,
	Present {
		size: DeviceSize,
		signature: Option<Signature>,
	},
}

/// A console file ready to open in another tool.
pub struct OpenedFile {
	/// Explorer path.
	pub path: String,
	pub size: u64,
	/// The whole file, when the monitor cannot read ranges.
	pub loaded: Option<Vec<u8>>,
	/// The tool to open it in; `None` picks the tool for its kind.
	pub target: Option<ToolKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebootKind {
	Warm,
	Cold,
}

#[derive(Debug, Clone)]
pub struct Launch {
	/// Console path of the XEX.
	pub path: String,
	pub command_line: Option<String>,
	pub cold: bool,
}

/// Work for the connection. Paths are explorer paths (see [`console_path`]).
pub enum Request {
	List {
		dir: String,
	},
	RefreshInfo,
	Download {
		paths: Vec<String>,
		job: Job,
	},
	/// Find the size of a console file and whether it reads in ranges, for opening in a tool.
	Open {
		path: String,
		target: Option<ToolKind>,
		job: Job,
	},
	ProbeDisks,
	Upload {
		dir: String,
		items: Vec<UploadItem>,
		job: Job,
	},
	Delete {
		targets: Vec<(String, bool)>,
		job: Job,
	},
	Rename {
		from: String,
		to: String,
	},
	CreateDir {
		path: String,
	},
	Reboot(RebootKind),
	Launch(Launch),
	Screenshot,
	Process,
	MemoryRegions,
	ReadMemory {
		address: u32,
		length: u32,
		job: Job,
	},
}

/// The running title's process.
pub struct ProcessInfo {
	pub pid: Option<u32>,
	pub executable: Option<String>,
	pub modules: Vec<ModuleInfo>,
	pub threads: Vec<ThreadDetail>,
}

/// Bytes read from console memory. Offsets in `unmapped` were not readable.
pub struct MemoryRead {
	pub address: u32,
	pub data: Vec<u8>,
	pub unmapped: Vec<u32>,
}

pub enum Event {
	Connected(ConsoleInfo),
	Info(ConsoleInfo),
	Listing {
		dir: String,
		result: Result<Vec<ExplorerEntry>, SessionError>,
	},
	/// The folders of `dir` that hold a `default.xex`.
	Titles {
		dir: String,
		folders: Vec<String>,
	},
	/// Folders whose listings changed.
	Changed {
		dirs: Vec<String>,
	},
	Downloaded {
		files: Vec<OutputFile>,
		archive_name: String,
	},
	Opened(OpenedFile),
	DiskProbed {
		name: &'static str,
		result: Result<DiskProbe, SessionError>,
	},
	ProbeDone,
	JobDone {
		id: u64,
	},
	/// The framebuffer, still tiled; the tab decodes it off the UI thread.
	Screenshot(ScreenshotFrame),
	Process(ProcessInfo),
	MemoryRegions(Vec<VirtualRegion>),
	Memory(MemoryRead),
	Failed(SessionError),
	/// The console is rebooting or launching a title; the connection ended.
	Rebooting,
	/// The connection ended, with the reason unless the tab closed it.
	Closed(Option<String>),
}

/// Posts events to the tab and wakes the UI.
struct Sink<E> {
	sender: mpsc::UnboundedSender<E>,
	ctx: egui::Context,
}

impl<E> Clone for Sink<E> {
	fn clone(&self) -> Self {
		Self { sender: self.sender.clone(), ctx: self.ctx.clone() }
	}
}

impl<E> Sink<E> {
	fn send(&self, event: E) {
		// The tab dropped its receiver: nobody is left to tell.
		let _ = self.sender.unbounded_send(event);
		self.ctx.request_repaint();
	}
}

/// The tab's end of a connection. Dropping it ends the connection, even mid-transfer.
pub struct SessionHandle {
	requests: mpsc::UnboundedSender<Request>,
	events: mpsc::UnboundedReceiver<Event>,
	_cancel: oneshot::Sender<()>,
}

impl SessionHandle {
	pub fn start(ctx: &egui::Context, endpoint: Endpoint) -> Self {
		let (requests, request_queue) = mpsc::unbounded();
		let (sender, events) = mpsc::unbounded();
		let sink = Sink { sender, ctx: ctx.clone() };
		let (cancel, cancelled) = oneshot::channel();

		spawn_cancellable(run(endpoint, request_queue, sink.clone()), cancelled, sink, |reason| {
			Event::Closed(Some(reason))
		});

		Self { requests, events, _cancel: cancel }
	}

	pub fn send(&self, request: Request) {
		// The task ended; its `Closed` event is already queued.
		let _ = self.requests.unbounded_send(request);
	}

	pub fn try_next(&mut self) -> Option<Event> {
		self.events.try_recv().ok()
	}
}

fn spawn_cancellable<F, E>(future: F, cancelled: oneshot::Receiver<()>, sink: Sink<E>, failed: fn(String) -> E)
where
	F: Future<Output = ()> + MaybeSend + 'static,
	E: MaybeSend + 'static,
{
	let job = async move {
		let future = std::pin::pin!(future);
		// Either the work finished or the tab dropped its handle.
		let _ = futures::future::select(future, cancelled).await;
	};
	transport::detach(job, move |reason| sink.send(failed(reason)));
}

/// Whether the session continues after a request.
enum Flow {
	Continue,
	/// The console is rebooting; the connection is about to drop.
	Reboot,
}

pub(super) async fn open(endpoint: &Endpoint) -> Result<Client<transport::Stream, Connected>, SessionError> {
	let stream = transport::connect(endpoint).await.map_err(|reason| SessionError::Connection { reason })?;
	let client = Client::new(stream).read_banner().await.op()?;
	if client.lock_challenge().op()?.is_some() {
		return Err(SessionError::Locked);
	}

	Ok(client)
}

async fn run(endpoint: Endpoint, mut requests: mpsc::UnboundedReceiver<Request>, sink: Sink<Event>) {
	let mut client = match open(&endpoint).await {
		Ok(client) => client,
		Err(error) => return sink.send(Event::Closed(Some(error.to_string()))),
	};

	let info = match console_info(&mut client, &endpoint.address).await {
		Ok(info) => info,
		Err(error) => return sink.send(Event::Closed(Some(error.to_string()))),
	};
	let mut name = info.name.clone();
	sink.send(Event::Connected(info));

	while let Some(request) = requests.next().await {
		match handle(&mut client, request, &sink, &endpoint, &mut name).await {
			Ok(Flow::Continue) => {}
			Ok(Flow::Reboot) => return sink.send(Event::Rebooting),
			Err(error) => return sink.send(Event::Closed(Some(error.to_string()))),
		}
	}

	// The tab is gone; a polite goodbye is all that is left.
	let _ = client.bye().await;
}

/// Runs one request. Failures that leave the connection usable become [`Event::Failed`];
/// the rest end the session.
async fn handle<T>(
	client: &mut Client<T, Connected>,
	request: Request,
	sink: &Sink<Event>,
	endpoint: &Endpoint,
	name: &mut String,
) -> Result<Flow, SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	let outcome = match request {
		Request::List { dir } => {
			let result = list(client, &dir).await;
			if let Err(error) = &result
				&& error.is_fatal()
			{
				return Err(error.clone());
			}
			let folders: Vec<String> = match &result {
				Ok(entries) if !dir.is_empty() => {
					entries.iter().filter(|entry| entry.is_dir).map(|entry| entry.path.clone()).collect()
				}
				_ => Vec::new(),
			};
			sink.send(Event::Listing { dir: dir.clone(), result });
			if !folders.is_empty() && folders.len() <= TITLE_PROBE_LIMIT {
				let titles = title_folders(client, folders).await?;
				sink.send(Event::Titles { dir, folders: titles });
			}
			Ok(())
		}
		Request::RefreshInfo => console_info(client, &endpoint.address).await.map(|info| {
			name.clone_from(&info.name);
			sink.send(Event::Info(info));
		}),
		Request::Download { paths, job } => {
			let outcome = download(client, &paths, name, &job.progress).await.map(|(files, archive_name)| {
				sink.send(Event::Downloaded { files, archive_name });
			});
			sink.send(Event::JobDone { id: job.id });
			outcome
		}
		Request::Open { path, target, job } => {
			let outcome = open_file(client, &path, &job.progress).await.map(|(size, loaded)| {
				sink.send(Event::Opened(OpenedFile { path, size, loaded, target }));
			});
			sink.send(Event::JobDone { id: job.id });
			outcome
		}
		Request::ProbeDisks => {
			let outcome = probe_disks(client, sink).await;
			sink.send(Event::ProbeDone);
			outcome
		}
		Request::Upload { dir, items, job } => {
			let outcome = upload(client, &dir, items, &job.progress).await;
			sink.send(Event::JobDone { id: job.id });
			// The parent is listed again too: a `default.xex` may have made `dir` a title folder.
			sink.send(Event::Changed { dirs: vec![String::new(), parent_of(&dir).to_owned(), dir] });
			outcome
		}
		Request::Delete { targets, job } => {
			let outcome = delete(client, &targets, &job.progress).await;
			sink.send(Event::JobDone { id: job.id });
			let mut dirs: Vec<String> = targets.iter().map(|(path, _)| parent_of(path).to_owned()).collect();
			dirs.push(String::new());
			dirs.sort_unstable();
			dirs.dedup();
			sink.send(Event::Changed { dirs });
			outcome
		}
		Request::Rename { from, to } => {
			let outcome = client.run(Rename { from: console_path(&from), to: console_path(&to) }).await.op();
			sink.send(Event::Changed { dirs: vec![parent_of(&from).to_owned(), parent_of(&to).to_owned()] });
			outcome
		}
		Request::CreateDir { path } => {
			let outcome = client.run(MakeDirectory { path: console_path(&path) }).await.op();
			sink.send(Event::Changed { dirs: vec![parent_of(&path).to_owned()] });
			outcome
		}
		Request::Reboot(kind) => {
			let boot = MagicBoot { cold: kind == RebootKind::Cold, ..MagicBoot::default() };
			match client.run(boot).await.op() {
				Ok(()) => return Ok(Flow::Reboot),
				Err(error) => Err(error),
			}
		}
		Request::Launch(launch) => {
			let directory = launch.path.rsplit_once('\\').map(|(directory, _)| format!("{directory}\\"));
			let boot = MagicBoot {
				cold: launch.cold,
				title: Some(launch.path),
				directory,
				cmd_line: launch.command_line,
				..MagicBoot::default()
			};
			match client.run(boot).await.op() {
				Ok(()) => return Ok(Flow::Reboot),
				Err(error) => Err(error),
			}
		}
		Request::Screenshot => {
			client.screenshot().await.op().map(|shot| sink.send(Event::Screenshot(ScreenshotFrame::new(shot))))
		}
		Request::Process => process(client).await.map(|info| sink.send(Event::Process(info))),
		Request::MemoryRegions => {
			client.run(WalkMem).await.op().map(|regions| sink.send(Event::MemoryRegions(regions)))
		}
		Request::ReadMemory { address, length, job } => {
			let outcome =
				read_memory(client, address, length, &job.progress).await.map(|read| sink.send(Event::Memory(read)));
			sink.send(Event::JobDone { id: job.id });
			outcome
		}
	};

	match outcome {
		Ok(()) => Ok(Flow::Continue),
		Err(error) if error.is_fatal() => Err(error),
		Err(error) => {
			sink.send(Event::Failed(error));
			Ok(Flow::Continue)
		}
	}
}

async fn console_info<T>(client: &mut Client<T, Connected>, address: &str) -> Result<ConsoleInfo, SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	let name = client.run(DbgName::Get).await.op()?;
	let console_type = optional(client.run(GetConsoleType).await.op())?;
	let system = optional(system_info(client).await)?;
	let xbdm_version = optional(client.run(DmVersion).await.op())?;
	let running_title = optional(client.run(XbeInfo::Running).await.op())?.map(|info| info.name);
	let title_address = optional(client.run(AltAddr).await.op())?;
	let memory = optional(client.run(GetConsoleMem).await.op())?;
	let drives = drives(client).await?;

	Ok(ConsoleInfo {
		address: address.to_owned(),
		name,
		console_type,
		system,
		xbdm_version,
		running_title,
		title_address,
		memory,
		drives,
	})
}

/// `systeminfo`, which the client does not model.
async fn system_info<T>(client: &mut Client<T, Connected>) -> Result<SystemInfo, SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	let response = client.send_raw("systeminfo").await.op()?;
	let lines = response.expect_multiline().map_err(|error| SessionError::from_client(&error))?;

	Ok(SystemInfo::parse(lines.iter().map(String::as_str)))
}

async fn drives<T>(client: &mut Client<T, Connected>) -> Result<Vec<DriveInfo>, SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	let names = client.run(DriveList).await.op()?;
	let mut drives = Vec::with_capacity(names.len());
	for name in names {
		let space = optional(client.run(DriveFreeSpace { drive: format!("{name}:\\") }).await.op())?;
		drives.push(DriveInfo { name, space });
	}

	Ok(drives)
}

/// The `folders` that hold a `default.xex`, which "Launch title" starts.
async fn title_folders<T>(client: &mut Client<T, Connected>, folders: Vec<String>) -> Result<Vec<String>, SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	let mut titles = Vec::new();
	for folder in folders {
		let xex = console_path(&join_path(&folder, "default.xex"));
		match optional(client.run(GetFileAttributes { path: xex }).await.op())? {
			Some(attributes) if !attributes.is_directory => titles.push(folder),
			_ => {}
		}
	}

	Ok(titles)
}

async fn list<T>(client: &mut Client<T, Connected>, dir: &str) -> Result<Vec<ExplorerEntry>, SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	if dir.is_empty() {
		let drives = drives(client).await?;
		return Ok(drives.into_iter().map(drive_entry).collect());
	}

	let entries = client.run(DirList { path: console_path(dir) }).await.op()?;

	Ok(entries.into_iter().map(|entry| listing_entry(dir, entry)).collect())
}

fn drive_entry(drive: DriveInfo) -> ExplorerEntry {
	let name = drive_entry_name(&drive.name);

	ExplorerEntry { path: name.clone(), name, is_dir: true, size: None, modified: None, detail: None }
}

fn listing_entry(dir: &str, entry: DirEntry) -> ExplorerEntry {
	ExplorerEntry {
		path: join_path(dir, &entry.name),
		is_dir: entry.is_directory,
		size: (!entry.is_directory).then_some(entry.size),
		modified: file_time_timestamp(entry.change_time),
		detail: None,
		name: entry.name,
	}
}

/// The last component of an explorer path, usable as a host file name: drives lose the colon.
fn host_name(path: &str) -> String {
	let name = path.rsplit('/').next().unwrap_or(path);

	name.trim_end_matches(':').to_owned()
}

/// A console file to fetch and where it goes under the save folder.
struct PlannedDownload {
	source: String,
	output: String,
	size: u64,
}

async fn download<T>(
	client: &mut Client<T, Connected>,
	paths: &[String],
	console: &str,
	progress: &Progress,
) -> Result<(Vec<OutputFile>, String), SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	progress.set_status("Listing");
	let mut planned = Vec::new();
	let mut folders: Vec<(String, String)> = Vec::new();
	for path in paths {
		let name = host_name(path);
		// A path without a folder separator is a drive.
		if !path.contains('/') {
			folders.push((path.clone(), name));
			continue;
		}

		let attributes = client.run(GetFileAttributes { path: console_path(path) }).await.op()?;
		if attributes.is_directory {
			folders.push((path.clone(), name));
		} else {
			planned.push(PlannedDownload { source: console_path(path), output: name, size: attributes.size });
		}
	}

	while let Some((dir, output)) = folders.pop() {
		for entry in client.run(DirList { path: console_path(&dir) }).await.op()? {
			let path = join_path(&dir, &entry.name);
			let output = format!("{output}/{}", entry.name);
			if entry.is_directory {
				folders.push((path, output));
			} else {
				planned.push(PlannedDownload { source: console_path(&path), output, size: entry.size });
			}
		}
	}

	progress.set_total(planned.iter().map(|file| file.size).sum());
	let mut files = Vec::with_capacity(planned.len());
	for file in planned {
		progress.set_status(file.output.clone());
		let transfer = client.get_file(&file.source, GetFileRange::WholeFile).await.op()?;
		let bytes = receive(transfer, progress, true).await?;
		files.push(OutputFile { path: file.output, bytes });
	}

	let archive_name = match paths {
		[single] => host_name(single),
		_ => console.to_owned(),
	};

	Ok((files, archive_name))
}

/// Reads a `getfile` transfer to its end, keeping the bytes when `keep` is set.
async fn receive<T>(mut transfer: FileDownload<'_, T>, progress: &Progress, keep: bool) -> Result<Vec<u8>, SessionError>
where
	T: AsyncRead + Unpin,
{
	let mut bytes = Vec::with_capacity(if keep { transfer.total() as usize } else { 0 });
	let mut chunk = vec![0u8; TRANSFER_CHUNK as usize];
	loop {
		let read = transfer.read(&mut chunk).await.map_err(SessionError::connection)?;
		if read == 0 {
			break;
		}
		if keep {
			bytes.extend_from_slice(&chunk[..read]);
		}
		progress.advance(read as u64);
	}

	Ok(bytes)
}

/// The size of the console file at `path` and, when the monitor cannot read ranges of it, its
/// whole contents, up to [`OPEN_LIMIT`].
async fn open_file<T>(
	client: &mut Client<T, Connected>,
	path: &str,
	progress: &Progress,
) -> Result<(u64, Option<Vec<u8>>), SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	/// Bytes of the ranged read that shows whether the monitor honors `OFFSET` and `SIZE`.
	const PROBE_LEN: u32 = 16;

	let source = console_path(path);
	let name = host_name(path);
	progress.set_status(name.clone());
	let attributes = client.run(GetFileAttributes { path: source.clone() }).await.op()?;
	if attributes.is_directory {
		return Err(SessionError::Protocol { reason: format!("{source} is a folder") });
	}
	let size = attributes.size;
	let Some(probe) = NonZeroU32::new(u32::try_from(size.min(u64::from(PROBE_LEN))).unwrap_or(PROBE_LEN)) else {
		return Ok((0, None));
	};

	match client.get_file(&source, GetFileRange::Range { offset: 0, size: Some(probe) }).await.op() {
		Ok(transfer) if transfer.total() == u64::from(probe.get()) => {
			receive(transfer, progress, false).await?;
			return Ok((size, None));
		}
		// The monitor ignored the range and is sending the whole file.
		Ok(transfer) => {
			progress.set_total(transfer.total());
			let keep = size <= OPEN_LIMIT;
			let bytes = receive(transfer, progress, keep).await?;
			if !keep {
				return Err(SessionError::TooLargeToOpen { name, size });
			}
			return Ok((size, Some(bytes)));
		}
		Err(error) if error.is_fatal() => return Err(error),
		// An older monitor rejects the range arguments; read the file whole.
		Err(_) => {}
	}

	if size > OPEN_LIMIT {
		return Err(SessionError::TooLargeToOpen { name, size });
	}
	progress.set_total(size);
	let transfer = client.get_file(&source, GetFileRange::WholeFile).await.op()?;
	let bytes = receive(transfer, progress, true).await?;

	Ok((size, Some(bytes)))
}

/// Probes every block device that is safe to probe, reporting each as it is found.
async fn probe_disks<T>(client: &mut Client<T, Connected>, sink: &Sink<Event>) -> Result<(), SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	for device in KNOWN_DEVICES.iter().filter(|device| device.is_probe_safe()) {
		let result = probe_disk(client, device.name).await;
		if let Err(error) = &result
			&& error.is_fatal()
		{
			return Err(error.clone());
		}
		sink.send(Event::DiskProbed { name: device.name, result });
	}

	Ok(())
}

async fn probe_disk<T>(client: &mut Client<T, Connected>, name: &str) -> Result<DiskProbe, SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	let device = DeviceName::new(name).map_err(|error| SessionError::Protocol { reason: error.to_string() })?;
	let Some(size) = client.discover_device_size(&device).await.op()? else {
		return Ok(DiskProbe::Absent);
	};
	let sector = client.read_sectors(&device, SectorIndex(0), SectorCount::ONE).await.op()?;

	Ok(DiskProbe::Present { size, signature: Signature::from_sector(&sector) })
}

/// A host file to send and its console path.
struct PlannedUpload {
	file: FileHandle,
	name: String,
	target: String,
	size: u64,
}

async fn upload<T>(
	client: &mut Client<T, Connected>,
	dir: &str,
	items: Vec<UploadItem>,
	progress: &Progress,
) -> Result<(), SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	let local = |name: &str, error: std::io::Error| SessionError::LocalFile {
		name: name.to_owned(),
		reason: error.to_string(),
	};

	progress.set_status("Reading folders");
	let base = console_path(dir);
	let mut folders: Vec<(FolderHandle, String)> = Vec::new();
	let mut created = Vec::new();
	let mut planned = Vec::new();
	for item in items {
		match item {
			UploadItem::File(file) => {
				let name = file.name();
				let size = file.len().map_err(|error| local(&name, error))?;
				planned.push(PlannedUpload { target: remote_path::join_path(&base, &name), name, file, size });
			}
			UploadItem::Folder(folder) => {
				let target = remote_path::join_path(&base, &folder.name());
				folders.push((folder, target));
			}
		}
	}

	while let Some((folder, target)) = folders.pop() {
		let entries = folder.entries().await.map_err(|error| local(&folder.name(), error))?;
		for entry in entries {
			let child = remote_path::join_path(&target, &entry.name);
			if entry.is_dir {
				let handle = folder.folder(&entry.name).await.map_err(|error| local(&entry.name, error))?;
				folders.push((handle, child));
			} else {
				let file = folder.file(&entry.name).await.map_err(|error| local(&entry.name, error))?;
				let size = file.len().map_err(|error| local(&entry.name, error))?;
				planned.push(PlannedUpload { file, name: entry.name, target: child, size });
			}
		}
		created.push(target);
	}

	if let Some(file) = planned.iter().find(|file| file.size > u64::from(u32::MAX)) {
		return Err(SessionError::TooLarge { name: file.name.clone(), size: file.size });
	}

	// Parents were found before their children, so creating in order works.
	for target in created {
		progress.set_status(target.clone());
		match client.run(MakeDirectory { path: target }).await.op() {
			Ok(()) => {}
			Err(error) if error.is_remote(ErrorCode::FileAlreadyExists) => {}
			Err(error) => return Err(error),
		}
	}

	progress.set_total(planned.iter().map(|file| file.size).sum());
	for file in planned {
		progress.set_status(file.name.clone());
		send_file(client, &file, progress).await?;
	}

	Ok(())
}

async fn send_file<T>(
	client: &mut Client<T, Connected>,
	file: &PlannedUpload,
	progress: &Progress,
) -> Result<(), SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	// Checked against u32::MAX by the caller.
	let size = file.size as u32;
	let mut transfer = client.send_file(&file.target, FileUploadKind::Create { size }).await.op()?;

	let mut offset = 0;
	while offset < file.size {
		let end = (offset + TRANSFER_CHUNK).min(file.size);
		// The console waits for the declared length, so a failed read leaves it unusable.
		let bytes = file
			.file
			.read_range(offset..end)
			.await
			.map_err(|error| SessionError::Connection { reason: format!("{}: {error}", file.name) })?;
		if bytes.is_empty() {
			return Err(SessionError::Connection { reason: format!("{} shrank while it was sent", file.name) });
		}
		transfer.write_all(&bytes).await.map_err(SessionError::connection)?;
		offset += bytes.len() as u64;
		progress.advance(bytes.len() as u64);
	}

	transfer.finish().await.op()
}

async fn delete<T>(
	client: &mut Client<T, Connected>,
	targets: &[(String, bool)],
	progress: &Progress,
) -> Result<(), SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	for (path, is_dir) in targets {
		if !is_dir {
			progress.set_status(path.clone());
			client.run(Delete { path: console_path(path), is_directory: false }).await.op()?;
			continue;
		}

		// A folder must be empty before it is deleted: remove files on the way down, then the
		// folders deepest first.
		let mut pending = vec![path.clone()];
		let mut folders = Vec::new();
		while let Some(dir) = pending.pop() {
			progress.set_status(dir.clone());
			for entry in client.run(DirList { path: console_path(&dir) }).await.op()? {
				let child = join_path(&dir, &entry.name);
				if entry.is_directory {
					pending.push(child);
				} else {
					client.run(Delete { path: console_path(&child), is_directory: false }).await.op()?;
				}
			}
			folders.push(dir);
		}
		for dir in folders.into_iter().rev() {
			client.run(Delete { path: console_path(&dir), is_directory: true }).await.op()?;
		}
	}

	Ok(())
}

async fn process<T>(client: &mut Client<T, Connected>) -> Result<ProcessInfo, SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	let pid = optional(client.run(GetPid).await.op())?;
	let executable = optional(client.run(XbeInfo::Running).await.op())?.map(|info| info.name);
	let modules = client.run(Modules).await.op()?;
	let ids = client.run(Threads).await.op()?;
	let mut threads = Vec::with_capacity(ids.len());
	for thread in ids {
		// A thread may exit between the listing and its query.
		if let Some(detail) = optional(client.run(ThreadInfo { thread }).await.op())? {
			threads.push(detail);
		}
	}

	Ok(ProcessInfo { pid, executable, modules, threads })
}

async fn read_memory<T>(
	client: &mut Client<T, Connected>,
	address: u32,
	length: u32,
	progress: &Progress,
) -> Result<MemoryRead, SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	progress.set_total(u64::from(length));
	progress.set_status(format!("{address:08X}"));
	let mut data = Vec::with_capacity(length as usize);
	let mut unmapped = Vec::new();
	let mut done = 0u32;
	while done < length {
		let size = (length - done).min(MEMORY_CHUNK);
		let snapshot = client.run(GetMem { address: address.wrapping_add(done), length: size }).await.op()?;
		unmapped.extend(snapshot.unmapped_offsets.iter().map(|offset| offset + done));
		data.extend_from_slice(&snapshot.data);
		done += size;
		progress.advance(u64::from(size));
	}

	Ok(MemoryRead { address, data, unmapped })
}

/// Lines from a console's notification channel.
pub enum LogEvent {
	Started(ExecutionState),
	Line(String),
	Closed(Option<String>),
}

/// The tab's end of a notification channel. Dropping it closes the channel.
pub struct LogHandle {
	events: mpsc::UnboundedReceiver<LogEvent>,
	_cancel: oneshot::Sender<()>,
}

impl LogHandle {
	pub fn start(ctx: &egui::Context, endpoint: Endpoint) -> Self {
		let (sender, events) = mpsc::unbounded();
		let sink = Sink { sender, ctx: ctx.clone() };
		let (cancel, cancelled) = oneshot::channel();

		spawn_cancellable(run_log(endpoint, sink.clone()), cancelled, sink, |reason| LogEvent::Closed(Some(reason)));

		Self { events, _cancel: cancel }
	}

	pub fn try_next(&mut self) -> Option<LogEvent> {
		self.events.try_recv().ok()
	}
}

async fn run_log(endpoint: Endpoint, sink: Sink<LogEvent>) {
	let client = match open(&endpoint).await {
		Ok(client) => client,
		Err(error) => return sink.send(LogEvent::Closed(Some(error.to_string()))),
	};
	let (mut channel, state) = match client.into_notification_channel(Notify::default()).await.op() {
		Ok(opened) => opened,
		Err(error) => return sink.send(LogEvent::Closed(Some(error.to_string()))),
	};
	sink.send(LogEvent::Started(state));

	loop {
		match channel.next_notification().await.op() {
			Ok(line) => sink.send(LogEvent::Line(line)),
			Err(error) => return sink.send(LogEvent::Closed(Some(error.to_string()))),
		}
	}
}
