//! The console's block devices: probing, opening one read-only in the FATX tool and pulling a
//! whole device into an image file, resumable, with a progress file of verified segments.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use egui::RichText;
use egui::Ui;
use egui_extras::Column;
use egui_extras::TableBuilder;
use egui_phosphor::regular as icons;
use openxbdm_client::Client;
use openxbdm_client::Connected;
use openxbdm_client::commands::DbgName;
use openxbdm_client::commands::DeviceName;
use openxbdm_client::disk::DeviceSize;
use openxbdm_client::disk::DiskError;
use openxbdm_client::disk::JournalError;
use openxbdm_client::disk::KNOWN_DEVICES;
use openxbdm_client::disk::KnownDevice;
use openxbdm_client::disk::Pull;
use openxbdm_client::disk::PullHeader;
use openxbdm_client::disk::PullStep;
use openxbdm_client::disk::RemoteDisk;
use openxbdm_client::disk::SegmentRecord;
use openxbdm_client::disk::Signature;
use parking_lot::Mutex;
use sha2::Digest;
use xenon_io::AsyncWriteAt;

use super::remote::device_label;
use super::session;
use super::session::ClientResultExt;
use super::session::DiskProbe;
use super::session::SessionError;
use super::transport;
use super::transport::Endpoint;
use crate::io::FileHandle;
use crate::notify::Notifier;
use crate::tasks::OffloadError;
use crate::tasks::TaskSlot;
use crate::theme;
use crate::widgets::common::format_size;
use crate::widgets::common::icon_button;
use crate::widgets::common::quiet_button;
use crate::widgets::copy::menu_item;

const ROW_HEIGHT: f32 = 24.0;
/// Seconds of progress the transfer speed is averaged over.
const SPEED_WINDOW: f64 = 3.0;

#[derive(Debug, Clone)]
enum ProbeState {
	/// Not safe to probe: reading some devices, such as the NAND, stops the kernel.
	Unsafe,
	Unprobed,
	Pending,
	Absent,
	Present {
		size: DeviceSize,
		signature: Option<Signature>,
	},
	Failed(String),
}

impl ProbeState {
	/// Order in the table: devices that are there first.
	fn rank(&self) -> u8 {
		match self {
			Self::Present { .. } => 0,
			Self::Pending | Self::Unprobed | Self::Failed(_) => 1,
			Self::Absent => 2,
			Self::Unsafe => 3,
		}
	}
}

struct DiskRow {
	device: &'static KnownDevice,
	state: ProbeState,
}

/// What the view asks the tab to do.
pub enum DiskAction {
	Probe,
	Open { device: &'static str, size: DeviceSize },
}

/// A device, its console and where it is, for starting a pull once the image file is chosen.
struct PendingPull {
	endpoint: Endpoint,
	console: String,
	device: DeviceName,
	size: DeviceSize,
}

pub struct DisksView {
	rows: Vec<DiskRow>,
	probing: bool,
	/// The view probes once per connection; Probe asks again.
	pub probed: bool,
	choosing: TaskSlot<io::Result<Option<FileHandle>>>,
	pending: Option<PendingPull>,
	pulls: Vec<PullJob>,
	/// The row under the pointer last frame, which shows its actions.
	hovered: Option<usize>,
}

impl DisksView {
	pub fn new() -> Self {
		let rows = KNOWN_DEVICES
			.iter()
			.map(|device| DiskRow {
				device,
				state: if device.is_probe_safe() { ProbeState::Unprobed } else { ProbeState::Unsafe },
			})
			.collect();

		Self {
			rows,
			probing: false,
			probed: false,
			choosing: TaskSlot::new(),
			pending: None,
			pulls: Vec::new(),
			hovered: None,
		}
	}

	/// Forgets what the last console had; pulls keep their own connections and continue.
	pub fn reset(&mut self) {
		for row in &mut self.rows {
			if row.device.is_probe_safe() {
				row.state = ProbeState::Unprobed;
			}
		}
		self.probing = false;
		self.probed = false;
	}

	pub fn start_probe(&mut self) {
		self.probing = true;
		self.probed = true;
		for row in &mut self.rows {
			if row.device.is_probe_safe() {
				row.state = ProbeState::Pending;
			}
		}
	}

	pub fn probed_one(&mut self, name: &str, result: Result<DiskProbe, SessionError>) {
		let Some(row) = self.rows.iter_mut().find(|row| row.device.name == name) else {
			return;
		};
		row.state = match result {
			Ok(DiskProbe::Absent) => ProbeState::Absent,
			Ok(DiskProbe::Present { size, signature }) => ProbeState::Present { size, signature },
			Err(error) => ProbeState::Failed(error.to_string()),
		};
	}

	pub fn probe_done(&mut self) {
		self.probing = false;
		for row in &mut self.rows {
			if matches!(row.state, ProbeState::Pending) {
				row.state = ProbeState::Unprobed;
			}
		}
		self.rows.sort_by_key(|row| row.state.rank());
	}

	/// Asks where to write an image of `device`.
	fn choose_image(
		&mut self,
		ctx: &egui::Context,
		endpoint: Endpoint,
		console: String,
		device: &str,
		size: DeviceSize,
	) {
		let Ok(device) = DeviceName::new(device) else {
			return;
		};
		let name = format!("{console} {}.img", device_label(device.as_str()));
		self.pending = Some(PendingPull { endpoint, console, device, size });
		self.choosing.set(crate::io::create_file(ctx, name));
	}

	pub fn poll(&mut self, ctx: &egui::Context, notify: &mut Notifier) {
		if let Some(result) = self.choosing.poll() {
			let pending = self.pending.take();
			match (result, pending) {
				(Ok(Some(image)), Some(pending)) => {
					let mut job = PullJob::new(pending, image);
					job.start(ctx);
					self.pulls.push(job);
				}
				(Ok(_), _) => {}
				(Err(error), _) => notify.error(format!("Pull image: {error}")),
			}
		}

		for job in &mut self.pulls {
			job.sample(ctx);
		}
	}

	/// The disks view's part of the view bar: probe again and what the probe found.
	pub fn bar(&mut self, ui: &mut Ui, actions: &mut Vec<DiskAction>) {
		let colors = theme::colors(ui);
		if self.probing {
			ui.spinner();
			ui.label(RichText::new("Probing").color(colors.dim));
			return;
		}

		if icon_button(ui, icons::ARROW_CLOCKWISE, "Probe again").clicked() {
			actions.push(DiskAction::Probe);
		}
		if self.probed {
			let present = self.rows.iter().filter(|row| matches!(row.state, ProbeState::Present { .. })).count();
			ui.label(RichText::new(format!("{present} present")).color(colors.dim));
		}
		if self.choosing.is_running() {
			ui.spinner();
		}
	}

	pub fn show(&mut self, ui: &mut Ui, endpoint: &Endpoint, console: &str, actions: &mut Vec<DiskAction>) {
		let colors = theme::colors(ui);
		if !self.pulls.is_empty() {
			egui::Panel::bottom("devkit_pulls").resizable(false).show(ui, |ui| {
				ui.add_space(6.0);
				self.pulls.retain_mut(|job| job.show(ui));
				ui.add_space(4.0);
			});
		}

		let mut chosen: Option<(&'static str, DeviceSize, bool)> = None;
		let choosing = self.choosing.is_running();
		let hovered = self.hovered;
		let mut hovered_now = None;
		ui.push_id("devkit_disks", |ui| {
			TableBuilder::new(ui)
				.striped(true)
				.resizable(true)
				.sense(egui::Sense::click())
				.auto_shrink([false, false])
				.column(Column::initial(300.0).at_least(160.0).clip(true))
				.column(Column::initial(120.0).clip(true))
				.column(Column::initial(90.0))
				.column(Column::remainder().at_least(140.0).clip(true))
				.column(Column::exact(60.0))
				.header(ROW_HEIGHT, |mut header| {
					for title in ["Device", "Drives", "Size", "Signature", ""] {
						header.col(|ui| {
							ui.strong(title);
						});
					}
				})
				.body(|body| {
					body.rows(ROW_HEIGHT, self.rows.len(), |mut row| {
						let row_index = row.index();
						let disk = &self.rows[row_index];
						let present = matches!(disk.state, ProbeState::Present { .. });
						let text_color = if present { colors.strong } else { colors.dim };
						row.col(|ui| {
							ui.label(RichText::new(disk.device.name).monospace().color(text_color))
								.on_hover_text(disk.device.contents);
						});
						row.col(|ui| {
							ui.label(RichText::new(disk.device.drives.join(" ")).color(colors.dim));
						});
						row.col(|ui| match &disk.state {
							ProbeState::Present { size, .. } => {
								ui.label(RichText::new(format_size(size.bytes())).monospace())
									.on_hover_text(format!("{} sectors", size.sectors()));
							}
							ProbeState::Pending => {
								ui.spinner();
							}
							ProbeState::Absent => {
								ui.label(RichText::new("Absent").color(colors.dim));
							}
							ProbeState::Unprobed => {
								ui.label(RichText::new("-").color(colors.dim));
							}
							ProbeState::Unsafe => {
								ui.label(RichText::new("Not probed").color(colors.dim))
									.on_hover_text("Reading this device can stop the console's kernel");
							}
							ProbeState::Failed(error) => {
								ui.label(RichText::new("Error").color(colors.error)).on_hover_text(error);
							}
						});
						row.col(|ui| {
							if let ProbeState::Present { signature: Some(signature), .. } = &disk.state {
								let text = match signature {
									Signature::Xtaf { serial } => {
										RichText::new(format!("XTAF {serial:08X}")).color(colors.accent)
									}
									Signature::Unrecognized(_) => {
										RichText::new(signature.to_string()).color(colors.dim)
									}
								};
								ui.label(text.monospace());
							}
						});
						row.col(|ui| {
							let ProbeState::Present { size, .. } = disk.state else {
								return;
							};
							if hovered != Some(row_index) {
								return;
							}
							ui.horizontal(|ui| {
								if icon_button(ui, icons::HARD_DRIVES, "Open in FATX").clicked() {
									chosen = Some((disk.device.name, size, false));
								}
								let pull = ui.add_enabled_ui(!choosing, |ui| {
									icon_button(ui, icons::DOWNLOAD_SIMPLE, "Pull image")
								});
								if pull.inner.clicked() {
									chosen = Some((disk.device.name, size, true));
								}
							});
						});

						let response = row.response();
						if response.contains_pointer() {
							hovered_now = Some(row_index);
						}
						if present
							&& response.double_clicked()
							&& let ProbeState::Present { size, .. } = disk.state
						{
							chosen = Some((disk.device.name, size, false));
						}
						response.context_menu(|ui| {
							if let ProbeState::Present { size, signature } = disk.state {
								if menu_item(ui, icons::HARD_DRIVES, "Open in FATX") {
									chosen = Some((disk.device.name, size, false));
								}
								if ui
									.add_enabled(
										!choosing,
										egui::Button::new(format!("{}  Pull image", icons::DOWNLOAD_SIMPLE)),
									)
									.clicked()
								{
									chosen = Some((disk.device.name, size, true));
								}
								ui.separator();
								if let Some(signature) = signature
									&& menu_item(ui, icons::COPY_SIMPLE, "Copy signature")
								{
									ui.ctx().copy_text(signature.to_string());
								}
							}
							if menu_item(ui, icons::COPY, "Copy device name") {
								ui.ctx().copy_text(disk.device.name.to_owned());
							}
						});
					});
				});
		});
		self.hovered = hovered_now;

		match chosen {
			Some((device, size, true)) => {
				self.choose_image(ui.ctx(), endpoint.clone(), console.to_owned(), device, size);
			}
			Some((device, size, false)) => actions.push(DiskAction::Open { device, size }),
			None => {}
		}
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
	Connecting,
	/// Checking the segments a progress file records against the image.
	Checking,
	Copying,
	Verifying,
	Done,
	Cancelled,
	Failed(String),
}

impl Phase {
	fn is_running(&self) -> bool {
		matches!(self, Self::Connecting | Self::Checking | Self::Copying | Self::Verifying)
	}
}

#[derive(Debug, Clone)]
struct PullStatus {
	phase: Phase,
	done: u64,
	total: u64,
}

#[derive(Debug, thiserror::Error)]
enum PullError {
	#[error("{0}")]
	Console(#[from] SessionError),
	#[error("image: {0}")]
	Image(#[from] io::Error),
	#[error("progress file: {0}")]
	Journal(#[from] JournalError),
	#[error("{0}")]
	Disk(#[from] DiskError),
	#[error("image bytes {start:#x}..{end:#x} do not match what was read from the console")]
	Verify { start: u64, end: u64 },
	#[error("{0}")]
	Hash(#[from] OffloadError),
	#[error("progress file is for {journal}, not this console")]
	OtherConsole { journal: String },
	#[error("progress file does not name its console")]
	UnboundJournal,
}

/// The console a pull copies from, written as the first line of its progress file so a pull
/// resumes only from the console it started on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConsoleIdentity {
	name: String,
	/// The console ID, which older monitors do not report.
	id: Option<String>,
}

impl ConsoleIdentity {
	const PREFIX: &str = "console ";

	/// Asks the console for its debug name and ID.
	async fn query<T>(client: &mut Client<T, Connected>) -> Result<Self, SessionError>
	where
		T: futures::io::AsyncRead + futures::io::AsyncWrite + Unpin,
	{
		let name = client.run(DbgName::Get).await.op()?;
		let id = match client.send_raw("getconsoleid").await.op() {
			Ok(response) => {
				response.expect_ok().ok().and_then(|text| text.trim().strip_prefix("consoleid=").map(str::to_owned))
			}
			Err(error) if error.is_fatal() => return Err(error),
			Err(_) => None,
		};

		Ok(Self { name, id })
	}

	/// The progress file line, with its line feed.
	fn line(&self) -> String {
		format!("{}id={} name={}\n", Self::PREFIX, self.id.as_deref().unwrap_or("-"), self.name)
	}

	/// The rest of `text`, a progress file, when its first line names this console.
	fn records<'a>(&self, text: &'a str) -> Result<&'a str, PullError> {
		let (first, rest) = text.split_once('\n').unwrap_or((text, ""));
		let Some(journal) = first.strip_prefix(Self::PREFIX) else {
			return Err(PullError::UnboundJournal);
		};
		if self.line().trim_end() != first {
			return Err(PullError::OtherConsole { journal: journal.to_owned() });
		}

		Ok(rest)
	}
}

/// The record of the segments in the image. On the desktop a file next to the image; in the
/// browser, which hands out one file at a time, it lives as long as the tab, so a pull resumes
/// after a dropped connection but not after a reload.
#[derive(Clone)]
enum Journal {
	#[cfg(not(target_arch = "wasm32"))]
	File(std::path::PathBuf),
	#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code, reason = "desktop images have a progress file"))]
	Memory(Arc<Mutex<String>>),
}

impl Journal {
	fn for_image(image: &FileHandle) -> Self {
		#[cfg(not(target_arch = "wasm32"))]
		if let FileHandle::Native(file) = image {
			let mut path = file.path().as_os_str().to_owned();
			path.push(".pull");
			return Self::File(path.into());
		}

		let _ = image;
		Self::Memory(Arc::default())
	}

	fn load(&self) -> io::Result<Option<String>> {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::File(path) => match std::fs::read_to_string(path) {
				Ok(text) => Ok(Some(text)),
				Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
				Err(error) => Err(error),
			},
			Self::Memory(text) => {
				let text = text.lock();
				Ok((!text.is_empty()).then(|| text.clone()))
			}
		}
	}

	fn reset(&self, text: &str) -> io::Result<()> {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::File(path) => std::fs::write(path, text),
			Self::Memory(memory) => {
				text.clone_into(&mut memory.lock());
				Ok(())
			}
		}
	}

	fn append(&self, line: &str) -> io::Result<()> {
		match self {
			#[cfg(not(target_arch = "wasm32"))]
			Self::File(path) => {
				use std::io::Write;

				let mut file = std::fs::OpenOptions::new().append(true).open(path)?;
				file.write_all(line.as_bytes())
			}
			Self::Memory(memory) => {
				memory.lock().push_str(line);
				Ok(())
			}
		}
	}
}

/// The SHA-256 of `bytes`, off the UI thread.
fn sha256(bytes: Vec<u8>) -> [u8; 32] {
	sha2::Sha256::digest(&bytes).into()
}

/// Whether the image holds the bytes of `record`.
async fn image_matches(image: &FileHandle, record: &SegmentRecord) -> Result<bool, PullError> {
	let range = record.range();
	let bytes = image.read_range(range.clone()).await?;
	if bytes.len() as u64 != range.end - range.start {
		return Ok(false);
	}

	Ok(crate::tasks::offloaded(bytes, sha256).await? == *record.sha256())
}

/// What a pull runs with; shared between the tab and the task.
#[derive(Clone)]
struct PullTask {
	endpoint: Endpoint,
	device: DeviceName,
	size: DeviceSize,
	image: FileHandle,
	journal: Journal,
	status: Arc<Mutex<PullStatus>>,
	cancel: Arc<AtomicBool>,
}

/// Whether the console still holds the bytes `record` was written for.
async fn console_matches(disk: &RemoteDisk<transport::Stream>, record: &SegmentRecord) -> Result<bool, PullError> {
	let bytes =
		disk.read(record.range()).await.map_err(|report| SessionError::from_client(report.current_context()))?;

	Ok(crate::tasks::offloaded(bytes, sha256).await? == *record.sha256())
}

impl PullTask {
	fn set_phase(&self, phase: Phase, done: u64, total: u64) {
		*self.status.lock() = PullStatus { phase, done, total };
	}

	fn advance(&self, amount: u64) {
		self.status.lock().done += amount;
	}

	fn cancelled(&self) -> bool {
		self.cancel.load(Ordering::Relaxed)
	}

	async fn run(self) {
		let phase = match self.pull().await {
			Ok(true) => Phase::Done,
			Ok(false) => Phase::Cancelled,
			Err(error) => Phase::Failed(error.to_string()),
		};
		self.status.lock().phase = phase;
	}

	/// Copies the device into the image and verifies it. `Ok(false)` when cancelled.
	async fn pull(&self) -> Result<bool, PullError> {
		self.set_phase(Phase::Connecting, 0, 0);
		let mut client = session::open(&self.endpoint).await?;
		let console = ConsoleIdentity::query(&mut client).await?;
		let disk = RemoteDisk::new(client, self.device.clone(), self.size);
		let header = PullHeader::new(self.device.clone(), self.size);
		// A browser file is a snapshot taken before the last run wrote it.
		let image = self.image.reopen().await?;

		let mut records = Vec::new();
		let mut pull = Pull::new(header.clone());
		if let Some(text) = self.journal.load()? {
			let mut lines = console.records(&text)?.lines();
			pull = Pull::resume(header.clone(), lines.next().unwrap_or_default())?;
			let recorded: Vec<&str> = lines.collect();
			self.set_phase(Phase::Checking, 0, recorded.len() as u64);
			for (index, line) in recorded.into_iter().enumerate() {
				// Records are appended once their bytes are durable; a torn last line is not one.
				// Line numbers count the console line and the header.
				let Ok(record) = pull.record(index + 3, line) else {
					break;
				};
				if image_matches(&image, &record).await? {
					pull.restore(&record);
					records.push(record);
				}
				self.advance(1);
				if self.cancelled() {
					return Ok(false);
				}
			}

			// The same console may have changed since: check the first and last kept segments
			// against the device, and start over when either differs.
			let first = records.iter().min_by_key(|record| record.range().start);
			let last = records
				.iter()
				.max_by_key(|record| record.range().start)
				.filter(|last| first.is_none_or(|first| first.range() != last.range()));
			let mut changed = false;
			for record in first.into_iter().chain(last) {
				if !console_matches(&disk, record).await? {
					changed = true;
					break;
				}
			}
			if changed {
				pull = Pull::new(header.clone());
				records.clear();
			}
		}

		let mut journal = console.line();
		journal.push_str(&header.line());
		for record in &records {
			journal.push_str(&record.line());
		}
		self.journal.reset(&journal)?;

		let writer = image.writer()?;
		writer.set_len(self.size.bytes()).await?;
		let copied = self.copy(&disk, &writer, &mut pull, &mut records).await;
		// Browser writes only land when the stream closes, so close it even after a failure.
		let flushed = writer.flush().await;
		drop(writer);
		let _ = disk.into_client().bye().await;
		if !copied? {
			return Ok(false);
		}
		flushed?;

		self.set_phase(Phase::Verifying, 0, self.size.bytes());
		let image = self.image.reopen().await?;
		records.sort_by_key(|record| record.range().start);
		for record in &records {
			if !image_matches(&image, record).await? {
				let range = record.range();
				return Err(PullError::Verify { start: range.start, end: range.end });
			}
			self.advance(record.range().end - record.range().start);
			if self.cancelled() {
				return Ok(false);
			}
		}

		Ok(true)
	}

	async fn copy(
		&self,
		disk: &RemoteDisk<transport::Stream>,
		writer: &crate::io::FileWriter,
		pull: &mut Pull,
		records: &mut Vec<SegmentRecord>,
	) -> Result<bool, PullError> {
		/// Whether the image is made durable before each segment is recorded. Browser writes
		/// land when the stream closes, and reopening one copies the whole file.
		const DURABLE_SEGMENTS: bool = cfg!(not(target_arch = "wasm32"));

		self.set_phase(Phase::Copying, pull.completed_bytes(), self.size.bytes());
		loop {
			if self.cancelled() {
				return Ok(false);
			}
			let range = match pull.step() {
				PullStep::Done => return Ok(true),
				PullStep::Read(range) => range,
			};

			let bytes =
				disk.read(range.clone()).await.map_err(|report| SessionError::from_client(report.current_context()))?;
			writer.write_at(range.start, &bytes).await?;
			let record = pull.feed(&bytes)?;
			self.advance(bytes.len() as u64);
			if let Some(record) = record {
				if DURABLE_SEGMENTS {
					writer.flush().await?;
				}
				self.journal.append(&record.line())?;
				records.push(record);
			}
		}
	}
}

/// A pull shown in the Disks view.
struct PullJob {
	console: String,
	image_name: String,
	task: PullTask,
	/// `(time, bytes done)` over the last few seconds while copying.
	samples: VecDeque<(f64, u64)>,
}

impl PullJob {
	fn new(pending: PendingPull, image: FileHandle) -> Self {
		let journal = Journal::for_image(&image);
		let task = PullTask {
			endpoint: pending.endpoint,
			device: pending.device,
			size: pending.size,
			image,
			journal,
			status: Arc::new(Mutex::new(PullStatus { phase: Phase::Connecting, done: 0, total: 0 })),
			cancel: Arc::new(AtomicBool::new(false)),
		};

		Self { console: pending.console, image_name: task.image.location(), task, samples: VecDeque::new() }
	}

	fn start(&mut self, ctx: &egui::Context) {
		self.task.cancel = Arc::new(AtomicBool::new(false));
		self.task.set_phase(Phase::Connecting, 0, 0);
		self.samples.clear();
		let task = self.task.clone();
		let status = Arc::clone(&self.task.status);
		transport::detach(task.run(), move |reason| status.lock().phase = Phase::Failed(reason));
		ctx.request_repaint();
	}

	fn sample(&mut self, ctx: &egui::Context) {
		let status = self.task.status.lock().clone();
		if !status.phase.is_running() {
			return;
		}

		let now = ctx.input(|input| input.time);
		if status.phase == Phase::Copying {
			self.samples.push_back((now, status.done));
			while self.samples.front().is_some_and(|(time, _)| now - time > SPEED_WINDOW) {
				self.samples.pop_front();
			}
		}
		ctx.request_repaint_after(std::time::Duration::from_millis(250));
	}

	/// Bytes per second over the sample window.
	fn speed(&self) -> Option<f64> {
		let (first_time, first_done) = self.samples.front()?;
		let (last_time, last_done) = self.samples.back()?;
		let elapsed = last_time - first_time;
		(elapsed > 0.5).then(|| last_done.saturating_sub(*first_done) as f64 / elapsed)
	}

	/// Shows the pull; `false` once the user dismisses it.
	fn show(&mut self, ui: &mut Ui) -> bool {
		let colors = theme::colors(ui);
		let status = self.task.status.lock().clone();
		let mut keep = true;
		let mut resume = false;

		ui.horizontal(|ui| {
			ui.label(RichText::new(device_label(self.task.device.as_str())).strong().color(colors.strong));
			ui.label(RichText::new(icons::ARROW_RIGHT).color(colors.dim));
			ui.label(RichText::new(&self.image_name).monospace().color(colors.dim)).on_hover_text(&self.console);

			ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
				if status.phase.is_running() {
					if quiet_button(ui, icons::X, "Cancel").clicked() {
						self.task.cancel.store(true, Ordering::Relaxed);
					}
				} else {
					if icon_button(ui, icons::X, "Dismiss").clicked() {
						keep = false;
					}
					if matches!(status.phase, Phase::Failed(_) | Phase::Cancelled)
						&& quiet_button(ui, icons::ARROW_CLOCKWISE, "Resume").clicked()
					{
						resume = true;
					}
				}

				match &status.phase {
					Phase::Connecting => {
						ui.spinner();
						ui.label(RichText::new("Connecting").color(colors.dim));
					}
					Phase::Checking | Phase::Copying | Phase::Verifying => {
						let fraction = if status.total > 0 { status.done as f32 / status.total as f32 } else { 0.0 };
						let text = match status.phase {
							Phase::Checking => format!("Checking {} of {} segments", status.done, status.total),
							Phase::Verifying => {
								format!("Verifying {} of {}", format_size(status.done), format_size(status.total))
							}
							_ => format!("{} of {}", format_size(status.done), format_size(status.total)),
						};
						if status.phase == Phase::Copying
							&& let Some(speed) = self.speed()
						{
							let remaining = status.total.saturating_sub(status.done) as f64 / speed.max(1.0);
							ui.label(RichText::new(format_eta(remaining)).monospace().color(colors.dim))
								.on_hover_text("Time left");
							ui.label(
								RichText::new(format!("{}/s", format_size(speed as u64))).monospace().color(colors.dim),
							);
						}
						ui.add(
							egui::ProgressBar::new(fraction).desired_width(260.0).text(RichText::new(text).size(11.0)),
						);
					}
					Phase::Done => {
						ui.label(
							RichText::new(format!("{}  Verified {}", icons::CHECK, format_size(status.total)))
								.color(colors.ok),
						);
					}
					Phase::Cancelled => {
						ui.label(RichText::new("Cancelled").color(colors.dim));
					}
					Phase::Failed(error) => {
						ui.add(egui::Label::new(RichText::new(error).color(colors.error)).truncate())
							.on_hover_text(error);
					}
				}
			});
		});

		if resume {
			self.start(ui.ctx());
		}

		keep
	}
}

impl Drop for PullJob {
	/// Closing the tab or dismissing a pull stops it; the image keeps what was copied.
	fn drop(&mut self) {
		self.task.cancel.store(true, Ordering::Relaxed);
	}
}

/// `seconds` as `h:mm:ss`, or `m:ss` under an hour.
fn format_eta(seconds: f64) -> String {
	let total = seconds.round() as u64;
	let (hours, minutes, seconds) = (total / 3600, total / 60 % 60, total % 60);
	if hours > 0 { format!("{hours}:{minutes:02}:{seconds:02}") } else { format!("{minutes}:{seconds:02}") }
}

#[cfg(test)]
mod tests {
	use super::*;

	const HEADER: &str = "xeedee-disk-pull 1 size=0x1000 segment=0x400000 device=\\Device\\Mu0\n";

	fn console(name: &str, id: Option<&str>) -> ConsoleIdentity {
		ConsoleIdentity { name: name.to_owned(), id: id.map(str::to_owned) }
	}

	#[test]
	fn progress_files_resume_only_on_their_console() {
		let kit = console("devkit 1", Some("123456789ABC"));
		let text = format!("{}{HEADER}", kit.line());

		assert_eq!(kit.records(&text).unwrap(), HEADER);
		for other in [
			console("devkit 1", Some("CBA987654321")),
			console("devkit 2", Some("123456789ABC")),
			console("devkit 1", None),
		] {
			assert!(matches!(other.records(&text), Err(PullError::OtherConsole { .. })), "{other:?}");
		}
	}

	#[test]
	fn progress_files_without_a_console_line_are_refused() {
		assert!(matches!(console("devkit", None).records(HEADER), Err(PullError::UnboundJournal)));
	}
}
