//! An opened device: its layout, the FATX volumes of its partitions, and the reads and changes
//! the tab makes to them. Every operation reads through the fatx machines; nothing reads a whole
//! image.

use std::collections::HashSet;
use std::io;
use std::ops::Range;

use fatx::ClusterNumber;
use fatx::DeletedOrigin;
use fatx::DirectoryError;
use fatx::EntryRecord;
use fatx::FatWidth;
use fatx::FatxError;
use fatx::GeometryError;
use fatx::Listing;
use fatx::Machine;
use fatx::PartitionKind;
use fatx::ReadError;
use fatx::ReadErrorKind;
use fatx::Request;
use fatx::SerialNumber;
use fatx::Step;
use fatx::Timestamp;
use fatx::UpdateError;
use fatx::Volume;
use fatx::VolumeOptions;
use fatx::WriteMode;
use fatx::forensic::Confidence;
use fatx::forensic::content::ContentCheck;
use fatx::forensic::orphan::OrphanEntry;
use fatx::forensic::orphan::OrphanOrigin;
use fatx::forensic::recover::RecoveryPlan;
use fatx::forensic::recover::RecoveryStrategy;
use fatx::forensic::scan::ScanOptions;
use xenon_disk::ByteCount;
use xenon_disk::DetectError;
use xenon_disk::DetectOptions;
use xenon_disk::DeviceKind;
use xenon_disk::DevkitSlot;
use xenon_disk::DiskWarning;
use xenon_disk::PartitionMap;
use xenon_disk::VolumeKind;
use xenon_disk::detect_async;
use xenon_io::AsyncReadAt;

use crate::detect::FileKind;
use crate::io::FileHandle;
use crate::io::FolderHandle;
use crate::io::OutputFile;
use crate::tasks::Progress;
use crate::tasks::yield_now;
use crate::tools::fatx::source::Backend;
use crate::tools::fatx::source::Origin;
use crate::tools::fatx::source::ReadOnlyReason;
use crate::tools::fatx::source::SourceError;
use crate::widgets::explorer::join_path;

/// The partition length the console mounts `xlaunch.fdf` with: xshell mounts it as
/// `\Device\LauncherData` through a 0x1000000-byte device (xflash's mount table).
const LAUNCHER_DATA_LENGTH: u64 = 0x0100_0000;
const LAUNCHER_DATA_NAME: &str = "xlaunch.fdf";
/// Bytes of a file read to tell whether another tool opens it.
const HEAD_SIZE: usize = 0x1000;

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
	#[error(transparent)]
	Source(#[from] SourceError),
	#[error("cannot read the length of the source")]
	Length(#[source] io::Error),
	#[error(transparent)]
	Detect(#[from] DetectError),
	#[error("the file is empty")]
	Empty,
}

#[derive(Debug, thiserror::Error)]
pub enum DiskError {
	#[error("the partition has no mounted volume")]
	NotMounted,
	#[error(transparent)]
	Fatx(#[from] FatxError),
	#[error("cannot change the volume: {0}")]
	ReadOnly(ReadOnlyReason),
	#[error("the volume failed {count} integrity checks; allow writes despite them to change it")]
	PendingWarnings { count: usize },
	#[error("the clock is outside the dates a FATX timestamp holds")]
	ClockOutOfRange,
	#[error("cannot open the source for writing")]
	OpenWriter(#[source] io::Error),
	#[error("cannot make the change durable")]
	Commit(#[source] io::Error),
	#[error("cannot read the source again after the change")]
	Refresh(#[source] io::Error),
	#[error("cannot read {name}")]
	ReadHost {
		name: String,
		#[source]
		source: io::Error,
	},
}

/// What the tab shows about a device.
#[derive(Debug, Clone)]
pub struct DeviceInfo {
	pub name: String,
	pub location: String,
	/// `None` for a lone volume, such as a partition image or `xlaunch.fdf`.
	pub kind: Option<DeviceKind>,
	pub length: u64,
	pub alternatives: Vec<DeviceKind>,
	pub evidence: Vec<String>,
	/// Failed integrity checks of the device metadata.
	pub warnings: Vec<DiskWarning>,
	pub devkit_table: Option<Vec<DevkitRow>>,
	pub security: Option<SecurityInfo>,
	pub partitions: Vec<PartitionInfo>,
	pub read_only: Option<ReadOnlyReason>,
	pub options: DetectOptions,
}

/// An assigned entry of a devkit partition table.
#[derive(Debug, Clone)]
pub struct DevkitRow {
	pub index: usize,
	pub slot: Option<&'static str>,
	pub start: u32,
	pub count: u32,
}

#[derive(Debug, Clone)]
pub struct SecurityInfo {
	pub serial: String,
	pub model: String,
	pub firmware: String,
	pub sectors: u32,
}

#[derive(Debug, Clone)]
pub struct PartitionInfo {
	pub name: String,
	pub start: u64,
	pub length: u64,
	/// The bytes of the partition the source holds.
	pub held: u64,
	pub alternate: bool,
	pub state: VolumeState,
}

impl PartitionInfo {
	pub fn summary(&self) -> Option<&VolumeSummary> {
		match &self.state {
			VolumeState::Mounted(summary) => Some(summary),
			_ => None,
		}
	}
}

#[derive(Debug, Clone)]
pub enum VolumeState {
	/// A partition the kernel reads raw, without a file system.
	Raw,
	PastEnd,
	NoVolume,
	Failed(String),
	Mounted(VolumeSummary),
}

#[derive(Debug, Clone)]
pub struct VolumeSummary {
	pub serial: SerialNumber,
	pub cluster_size: u32,
	pub fat_width: FatWidth,
	/// The clusters the source holds; fewer than the volume has for a truncated image.
	pub held_clusters: u32,
	pub free_clusters: u32,
	pub check: Check,
}

impl VolumeSummary {
	pub fn free_bytes(&self) -> u64 {
		u64::from(self.free_clusters) * u64::from(self.cluster_size)
	}

	pub fn held_bytes(&self) -> u64 {
		u64::from(self.held_clusters) * u64::from(self.cluster_size)
	}
}

/// The result of walking every directory of a volume.
#[derive(Debug, Clone)]
pub enum Check {
	Unchecked,
	Clean,
	Warnings(Vec<String>),
	Failed(String),
}

/// A directory listing.
#[derive(Debug, Clone)]
pub struct Listed {
	pub entries: Vec<EntryRecord>,
	/// Records the driver skips.
	pub skipped: usize,
}

/// A change to a volume. Paths are `/`-separated from the root, without a leading slash.
pub enum Edit {
	CreateDirectory {
		path: String,
	},
	Rename {
		from: String,
		to: String,
	},
	/// Files and folders with everything in them.
	Delete {
		items: Vec<(String, EntryRecord)>,
	},
	AddFiles {
		directory: String,
		files: Vec<FileHandle>,
	},
	/// Replaces the contents of a file, such as a package saved back from another tool.
	WriteFile {
		path: String,
		bytes: Vec<u8>,
	},
	AddFolders {
		directory: String,
		folders: Vec<FolderHandle>,
	},
}

/// What a change did.
#[derive(Debug, Clone)]
pub struct Edited {
	pub message: String,
	/// Paths that no longer exist.
	pub removed: Vec<String>,
}

/// Where a recoverable file was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundIn {
	LiveDirectory,
	DeletedDirectory,
	FreeCluster,
	DirectorySlack,
}

/// A deleted or orphaned file record that a recovery can read.
#[derive(Debug, Clone)]
pub struct Found {
	pub path: String,
	pub record: EntryRecord,
	pub found_in: FoundIn,
	pub confidence: Confidence,
	pub clusters: String,
	pub content: String,
}

#[derive(Debug, Clone)]
pub struct ScanReport {
	pub partition: usize,
	pub scanned_clusters: u64,
	pub found: Vec<Found>,
	pub carved: usize,
}

struct Mounted {
	volume: Volume,
	range: Range<u64>,
	options: VolumeOptions,
}

/// Where a partition's volume is, when it may hold one.
struct Planned {
	info: PartitionInfo,
	mount: Option<(Range<u64>, VolumeOptions)>,
}

pub struct Disk {
	backend: Backend,
	info: DeviceInfo,
	volumes: Vec<Option<Mounted>>,
}

impl Disk {
	/// Opens `origin`, identifies the device and reads the header and FAT of every partition
	/// that holds a volume.
	pub async fn open(origin: &Origin, options: DetectOptions, progress: &Progress) -> Result<Self, OpenError> {
		progress.set_status("Reading the layout");
		let backend = Backend::open(origin).await?;
		let length = backend.len().map_err(OpenError::Length)?;
		if length == 0 {
			return Err(OpenError::Empty);
		}
		let mut info = DeviceInfo {
			name: origin.name(),
			location: origin.location(),
			kind: None,
			length,
			alternatives: Vec::new(),
			evidence: Vec::new(),
			warnings: Vec::new(),
			devkit_table: None,
			security: None,
			partitions: Vec::new(),
			read_only: backend.writable().err(),
			options,
		};

		let planned = match backend.usb_layout() {
			Some(layout) => {
				let map = layout.partition_map();
				info.kind = Some(map.device());
				plan(&map, length)
			}
			None => match detect_async(&backend, ByteCount::new(length), options).await {
				Ok(checked) => {
					let (detection, warnings) = checked.into_parts();
					info.kind = Some(detection.kind());
					info.alternatives = detection.alternatives().to_vec();
					info.evidence = detection.evidence().iter().map(ToString::to_string).collect();
					info.warnings = warnings;
					info.devkit_table = detection.devkit_table().ok().map(|table| {
						table
							.entries()
							.iter()
							.enumerate()
							.filter(|(_, entry)| entry.is_assigned())
							.map(|(index, entry)| DevkitRow {
								index,
								slot: DevkitSlot::from_index(index).map(DevkitSlot::name),
								start: entry.start.get(),
								count: entry.count.get(),
							})
							.collect()
					});
					info.security = detection.security_sector().map(|sector| SecurityInfo {
						serial: sector.serial_number.to_string().trim().to_owned(),
						model: sector.model_number.to_string().trim().to_owned(),
						firmware: sector.firmware_revision.to_string().trim().to_owned(),
						sectors: sector.user_addressable_sectors.get(),
					});
					plan(detection.map(), length)
				}
				Err(DetectError::LoneVolume { .. }) => vec![lone_volume(&info.name, length)],
				Err(error) => return Err(error.into()),
			},
		};
		if info.read_only.is_none() && info.warnings.iter().any(makes_layout_unsafe) {
			info.read_only = Some(ReadOnlyReason::LayoutWarnings);
		}

		let mut volumes = Vec::with_capacity(planned.len());
		let mountable = planned.iter().filter(|planned| planned.mount.is_some()).count();
		progress.set_total(mountable as u64);
		for Planned { info: mut partition, mount } in planned {
			let Some((range, options)) = mount else {
				info.partitions.push(partition);
				volumes.push(None);
				continue;
			};

			progress.set_status(format!("Reading {}", partition.name));
			match Volume::open_with_async(&backend, range.clone(), options).await {
				Ok(volume) => {
					partition.state = VolumeState::Mounted(summarize(&volume, Check::Unchecked).await);
					volumes.push(Some(Mounted { volume, range, options }));
				}
				Err(FatxError::Geometry(GeometryError::BadSignature { .. })) => {
					partition.state = VolumeState::NoVolume;
					volumes.push(None);
				}
				Err(error) => {
					partition.state = VolumeState::Failed(describe_error(&error));
					volumes.push(None);
				}
			}
			info.partitions.push(partition);
			progress.advance(1);
			yield_now().await;
		}

		Ok(Self { backend, info, volumes })
	}

	pub fn info(&self) -> &DeviceInfo {
		&self.info
	}

	fn mounted(&self, partition: usize) -> Result<&Mounted, DiskError> {
		self.volumes.get(partition).and_then(Option::as_ref).ok_or(DiskError::NotMounted)
	}

	fn summary_mut(&mut self, partition: usize) -> Option<&mut VolumeSummary> {
		match &mut self.info.partitions.get_mut(partition)?.state {
			VolumeState::Mounted(summary) => Some(summary),
			_ => None,
		}
	}

	/// Lists the directory whose chain starts at `directory`, or the root.
	pub async fn list(&self, partition: usize, directory: Option<ClusterNumber>) -> Result<Listed, DiskError> {
		let mounted = self.mounted(partition)?;
		let first = directory.unwrap_or(mounted.volume.geometry().root_cluster());
		let (directory, warnings) = mounted.volume.read_directory_async(&self.backend, first).await?.into_parts();

		Ok(Listed { entries: directory.entries().to_vec(), skipped: warnings.len() })
	}

	pub async fn read_file(&self, partition: usize, record: &EntryRecord) -> Result<Vec<u8>, DiskError> {
		let mounted = self.mounted(partition)?;

		Ok(mounted.volume.read_file_async(&self.backend, record).await?)
	}

	/// Whether another tool opens the file, such as a package or an executable, from its first
	/// bytes.
	pub async fn is_openable(&self, partition: usize, record: &EntryRecord) -> Result<bool, DiskError> {
		let length = u64::from(record.size()).min(HEAD_SIZE as u64);
		let head = self.read_file_range(partition, record, 0..length).await?;
		let kind = FileKind::identify(record.name(), u64::from(record.size()), &head);

		Ok(kind.tool().is_some())
	}

	/// Reads `range` of a live file, which must lie within the file.
	pub async fn read_file_range(
		&self,
		partition: usize,
		record: &EntryRecord,
		range: Range<u64>,
	) -> Result<Vec<u8>, DiskError> {
		let mounted = self.mounted(partition)?;

		let mut bytes = Vec::with_capacity(
			usize::try_from(range.end.saturating_sub(range.start)).map_err(|_| FatxError::ReadTooLarge)?,
		);
		let mut offset = 0;
		for run in mounted.volume.file_ranges(record)? {
			if offset >= range.end {
				break;
			}
			let length = run.end - run.start;
			let start = range.start.max(offset);
			let end = range.end.min(offset + length);
			if start < end {
				let read_bytes = read(&self.backend, run.start + (start - offset)..run.start + (end - offset)).await?;
				bytes.extend_from_slice(read_bytes.as_ref());
			}
			offset += length;
		}

		Ok(bytes)
	}

	/// The live record at `path`, `/`-separated from the root; names match without regard to
	/// case, as the driver matches them.
	pub async fn find(&self, partition: usize, path: &str) -> Result<Option<EntryRecord>, DiskError> {
		let mounted = self.mounted(partition)?;

		// Collected first: an iterator with a closure held across the awaits below would keep the
		// future from being `Send` when boxed as a linked file's write.
		let names: Vec<&str> = path.split('/').filter(|name| !name.is_empty()).collect();
		let mut directory = mounted.volume.geometry().root_cluster();
		for (index, name) in names.iter().enumerate() {
			let listing = mounted.volume.read_directory_async(&self.backend, directory).await?.ignore_warnings();
			let Some(record) = listing.entries().iter().find(|record| record.name().eq_ignore_ascii_case(name)) else {
				return Ok(None);
			};
			if index + 1 == names.len() {
				return Ok(Some(record.clone()));
			}
			let Some(next) = record.first_cluster().filter(|_| record.is_directory()) else {
				return Ok(None);
			};
			directory = next;
		}

		Ok(None)
	}

	/// The files of `items` and of the folders among them, at paths relative to the folder that
	/// holds the items.
	pub async fn collect(
		&self,
		partition: usize,
		items: &[(String, EntryRecord)],
		progress: &Progress,
	) -> Result<Vec<OutputFile>, DiskError> {
		let mounted = self.mounted(partition)?;

		let mut pending: Vec<(String, EntryRecord)> =
			items.iter().map(|(_, record)| (record.name().to_owned(), record.clone())).collect();
		let mut files = Vec::new();
		while let Some((path, record)) = pending.pop() {
			if record.is_directory() {
				for child in self.children(mounted, &record).await? {
					pending.push((join_path(&path, child.name()), child));
				}
				continue;
			}

			progress.set_status(path.clone());
			let bytes = self.read_file(partition, &record).await?;
			progress.advance(bytes.len() as u64);
			yield_now().await;
			files.push(OutputFile { path, bytes });
		}

		Ok(files)
	}

	/// The live records of a directory. Records the driver skips are left out, as it leaves
	/// them out.
	async fn children(&self, mounted: &Mounted, directory: &EntryRecord) -> Result<Vec<EntryRecord>, DiskError> {
		let first = directory.first_cluster().ok_or(FatxError::Directory(DirectoryError::MissingFirstCluster))?;
		let listing = mounted.volume.read_directory_async(&self.backend, first).await?.ignore_warnings();

		Ok(listing.entries().to_vec())
	}

	/// Walks every directory of the volume and records what failed its checks.
	pub async fn check(&mut self, partition: usize, progress: &Progress) -> Result<Listing, DiskError> {
		let name = self.info.partitions.get(partition).map(|partition| partition.name.clone()).unwrap_or_default();
		progress.set_status(format!("Checking {name}"));

		let mounted = self.mounted(partition)?;
		let result = drive(mounted.volume.walker(), &self.backend, progress).await;
		let (check, outcome) = match result {
			Ok(checked) => {
				let (listing, warnings) = checked.into_parts();
				let check = if warnings.is_empty() {
					Check::Clean
				} else {
					Check::Warnings(warnings.iter().map(ToString::to_string).collect())
				};
				(check, Ok(listing))
			}
			Err(error) => (Check::Failed(describe_error(&error)), Err(error.into())),
		};
		if let Some(summary) = self.summary_mut(partition) {
			summary.check = check;
		}

		outcome
	}

	/// Makes a change, after checking the volume when it has not been checked. A volume that
	/// failed its checks is changed only when `force` is set.
	pub async fn edit(
		&mut self,
		partition: usize,
		edit: Edit,
		force: bool,
		progress: &Progress,
	) -> Result<Edited, DiskError> {
		if let Some(reason) = self.info.read_only {
			return Err(DiskError::ReadOnly(reason));
		}
		self.mounted(partition)?;
		self.ensure_checked(partition, force, progress).await?;
		let now = now().ok_or(DiskError::ClockOutOfRange)?;

		let result = self.run_edit(partition, edit, now, progress).await;

		// A change that failed part way may still have taken clusters.
		let previous = self.summary_mut(partition).map(|summary| summary.check.clone());
		let summary = match (self.volumes.get(partition).and_then(Option::as_ref), previous) {
			(Some(mounted), Some(check)) => Some(summarize(&mounted.volume, check).await),
			_ => None,
		};
		if let Some((current, summary)) = self.summary_mut(partition).zip(summary) {
			*current = summary;
		}

		result
	}

	async fn run_edit(
		&mut self,
		partition: usize,
		edit: Edit,
		now: Timestamp,
		progress: &Progress,
	) -> Result<Edited, DiskError> {
		let edited = match edit {
			Edit::CreateDirectory { path } => {
				self.apply(partition, Request::create_directory(&volume_path(&path), now).map_err(FatxError::from)?)
					.await?;
				Edited { message: format!("Created {path}"), removed: Vec::new() }
			}
			Edit::Rename { from, to } => {
				self.apply(
					partition,
					Request::rename(&volume_path(&from), &volume_path(&to)).map_err(FatxError::from)?,
				)
				.await?;
				Edited { message: format!("Renamed {from} to {to}"), removed: vec![from] }
			}
			Edit::Delete { items } => {
				// Everything in a folder goes before the folder.
				let mut order = Vec::new();
				let mut pending = items.clone();
				while let Some((path, record)) = pending.pop() {
					if record.is_directory() {
						let mounted = self.mounted(partition)?;
						for child in self.children(mounted, &record).await? {
							pending.push((join_path(&path, child.name()), child));
						}
					}
					order.push(path);
				}

				progress.set_total(order.len() as u64);
				for path in order.iter().rev() {
					progress.set_status(format!("Deleting {path}"));
					self.apply(partition, Request::remove(&volume_path(path)).map_err(FatxError::from)?).await?;
					progress.advance(1);
					yield_now().await;
				}
				let message = match items.as_slice() {
					[(path, _)] => format!("Deleted {path}"),
					_ => format!("Deleted {} items", items.len()),
				};
				Edited { message, removed: items.into_iter().map(|(path, _)| path).collect() }
			}
			Edit::WriteFile { path, bytes } => {
				progress.set_status(format!("Writing {path}"));
				let request = Request::write_file(&volume_path(&path), &bytes, WriteMode::Replace, now)
					.map_err(FatxError::from)?;
				self.apply(partition, request).await?;
				Edited { message: format!("Saved {path}"), removed: Vec::new() }
			}
			Edit::AddFiles { directory, files } => {
				progress.set_total(files.len() as u64);
				for file in &files {
					self.add_file(partition, &directory, file, now, progress).await?;
					progress.advance(1);
					yield_now().await;
				}
				Edited { message: added_files(files.len()), removed: Vec::new() }
			}
			Edit::AddFolders { directory, folders } => {
				let mut added = 0;
				let mut pending: Vec<(String, FolderHandle)> =
					folders.into_iter().map(|folder| (directory.clone(), folder)).collect();
				while let Some((parent, folder)) = pending.pop() {
					let path = join_path(&parent, &folder.name());
					progress.set_status(format!("Creating {path}"));
					match self
						.apply(partition, Request::create_directory(&volume_path(&path), now).map_err(FatxError::from)?)
						.await
					{
						Ok(_) | Err(DiskError::Fatx(FatxError::Update(UpdateError::AlreadyExists { .. }))) => {}
						Err(error) => return Err(error),
					}

					let entries =
						folder.entries().await.map_err(|source| DiskError::ReadHost { name: folder.name(), source })?;
					for entry in entries {
						if entry.is_dir {
							let child = folder
								.folder(&entry.name)
								.await
								.map_err(|source| DiskError::ReadHost { name: entry.name.clone(), source })?;
							pending.push((path.clone(), child));
							continue;
						}
						let file = folder
							.file(&entry.name)
							.await
							.map_err(|source| DiskError::ReadHost { name: entry.name.clone(), source })?;
						self.add_file(partition, &path, &file, now, progress).await?;
						added += 1;
					}
				}
				Edited { message: added_files(added), removed: Vec::new() }
			}
		};

		Ok(edited)
	}

	async fn add_file(
		&mut self,
		partition: usize,
		directory: &str,
		file: &FileHandle,
		now: Timestamp,
		progress: &Progress,
	) -> Result<(), DiskError> {
		let path = join_path(directory, &file.name());
		progress.set_status(format!("Writing {path}"));
		let bytes = file.read_all().await.map_err(|source| DiskError::ReadHost { name: file.name(), source })?;
		let request =
			Request::write_file(&volume_path(&path), &bytes, WriteMode::Replace, now).map_err(FatxError::from)?;
		self.apply(partition, request).await?;

		Ok(())
	}

	async fn ensure_checked(&mut self, partition: usize, force: bool, progress: &Progress) -> Result<(), DiskError> {
		let check = self.summary_mut(partition).map(|summary| summary.check.clone()).ok_or(DiskError::NotMounted)?;
		if matches!(check, Check::Unchecked | Check::Failed(_)) {
			self.check(partition, progress).await?;
		}

		let count = match self.info.partitions[partition].summary().map(|summary| &summary.check) {
			Some(Check::Warnings(warnings)) => warnings.len(),
			_ => 0,
		};
		if count > 0 && !force {
			return Err(DiskError::PendingWarnings { count });
		}

		Ok(())
	}

	/// Makes one change through a writer opened for it, then reads the source again. A failed
	/// write leaves the volume's FAT in memory unknown, so the volume is read again.
	async fn apply(&mut self, partition: usize, request: Request<'_>) -> Result<fatx::Change, DiskError> {
		let sink = self.backend.writer().map_err(DiskError::OpenWriter)?;
		let Some(mounted) = self.volumes.get_mut(partition).and_then(Option::as_mut) else {
			return Err(DiskError::NotMounted);
		};
		let result = mounted.volume.update_async(&sink, request).await;
		let committed = sink.commit().await;
		drop(sink);
		let refreshed = self.backend.refresh().await;

		match result {
			Ok(change) => {
				committed.map_err(DiskError::Commit)?;
				refreshed.map_err(DiskError::Refresh)?;
				Ok(change)
			}
			Err(error) => {
				if matches!(error, FatxError::Write(_)) {
					refreshed.map_err(DiskError::Refresh)?;
					self.remount(partition).await;
				}
				Err(error.into())
			}
		}
	}

	async fn remount(&mut self, partition: usize) {
		let Some(slot) = self.volumes.get_mut(partition) else {
			return;
		};
		let Some(mounted) = slot.take() else {
			return;
		};

		let state = match Volume::open_with_async(&self.backend, mounted.range.clone(), mounted.options).await {
			Ok(volume) => {
				let state = VolumeState::Mounted(summarize(&volume, Check::Unchecked).await);
				*slot = Some(Mounted { volume, ..mounted });
				state
			}
			Err(error) => VolumeState::Failed(describe_error(&error)),
		};
		self.info.partitions[partition].state = state;
	}

	/// Walks the volume and scans its free clusters for deleted and orphaned file records.
	pub async fn scan(&mut self, partition: usize, progress: &Progress) -> Result<ScanReport, DiskError> {
		let listing = self.check(partition, progress).await?;
		let free = self.info.partitions[partition].summary().map_or(0, VolumeSummary::free_bytes);
		let name = self.info.partitions[partition].name.clone();
		let mounted = self.mounted(partition)?;
		let volume = &mounted.volume;

		progress.set_status(format!("Scanning the free clusters of {name}"));
		progress.set_done(0);
		progress.set_total(free);
		let report = drive(volume.scanner(&listing, ScanOptions::new()), &self.backend, progress).await?;

		let mut found = Vec::new();
		for assessment in &report.deleted {
			let deleted = &listing.deleted()[assessment.entry];
			let record = deleted.record();
			if record.is_directory() {
				continue;
			}
			found.push(Found {
				path: deleted.path().trim_start_matches('/').to_owned(),
				record: record.clone(),
				found_in: match deleted.origin() {
					DeletedOrigin::LiveDirectory => FoundIn::LiveDirectory,
					DeletedOrigin::DeletedDirectory => FoundIn::DeletedDirectory,
				},
				confidence: assessment.confidence,
				clusters: match &assessment.plan {
					Ok(plan) => describe_plan(plan),
					Err(error) => error.to_string(),
				},
				content: match &assessment.content {
					Some(check) => describe_content(check),
					None => "first cluster in use".to_owned(),
				},
			});
		}
		let orphans = report.orphans.iter().chain(listing.slack().iter().map(|slack| slack.orphan()));
		for orphan in orphans.filter(|orphan| !orphan.record.is_directory()) {
			found.push(orphan_found(volume, orphan));
		}
		found.sort_by(|left, right| right.confidence.cmp(&left.confidence).then_with(|| left.path.cmp(&right.path)));

		Ok(ScanReport { partition, scanned_clusters: report.scanned_clusters, found, carved: report.carved.len() })
	}

	/// The data of deleted files as `strategy` recovers it, with the clusters it does not read
	/// as zero bytes.
	pub async fn recover(
		&self,
		partition: usize,
		items: &[(String, EntryRecord)],
		strategy: RecoveryStrategy,
		progress: &Progress,
	) -> Result<Vec<OutputFile>, DiskError> {
		let mounted = self.mounted(partition)?;

		let mut paths = HashSet::new();
		let mut files = Vec::with_capacity(items.len());
		progress.set_total(items.len() as u64);
		for (path, record) in items {
			progress.set_status(format!("Recovering {path}"));
			let recovery = mounted.volume.recover_async(&self.backend, record, strategy).await?;
			let size = usize::try_from(recovery.plan.size).map_err(|_| FatxError::ReadTooLarge)?;
			let mut bytes = vec![0; size];
			for segment in &recovery.segments {
				let start = segment.file_offset as usize;
				bytes[start..start + segment.bytes.len()].copy_from_slice(&segment.bytes);
			}

			// Deleted records of one name at different clusters each get a file.
			let mut path = path.clone();
			if !paths.insert(path.clone()) {
				let cluster = record.first_cluster().map_or(0, ClusterNumber::get);
				path = format!("{path}.{cluster:x}");
				paths.insert(path.clone());
			}
			files.push(OutputFile { path, bytes });
			progress.advance(1);
			yield_now().await;
		}

		Ok(files)
	}
}

/// The partitions of `map` and where their volumes would be in a `length`-byte source.
fn plan(map: &PartitionMap, length: u64) -> Vec<Planned> {
	map.partitions()
		.iter()
		.map(|partition| {
			let full = partition.range();
			let alternate = partition.volume() == VolumeKind::Alternate;
			let mut info = PartitionInfo {
				name: partition.name().to_owned(),
				start: full.start,
				length: full.end - full.start,
				held: full.end.min(length).saturating_sub(full.start),
				alternate,
				state: VolumeState::NoVolume,
			};
			if partition.is_raw_only() {
				info.state = VolumeState::Raw;
				return Planned { info, mount: None };
			}
			if full.start >= length {
				info.state = VolumeState::PastEnd;
				return Planned { info, mount: None };
			}

			let kind = if alternate { PartitionKind::Alternate } else { PartitionKind::Standard };
			let mut options = VolumeOptions::new().with_kind(kind);
			// The console mounts the partition's length, wherever the image ends.
			if full.end > length {
				options = options.with_partition_length(full.end - full.start);
			}

			Planned { info, mount: Some((full.start..full.end.min(length), options)) }
		})
		.collect()
}

/// A source that is one volume: a partition image, or a volume file such as `xlaunch.fdf`.
fn lone_volume(name: &str, length: u64) -> Planned {
	let mut options = VolumeOptions::new();
	let mut partition_length = length;
	if name.eq_ignore_ascii_case(LAUNCHER_DATA_NAME) && length < LAUNCHER_DATA_LENGTH {
		options = options.with_partition_length(LAUNCHER_DATA_LENGTH);
		partition_length = LAUNCHER_DATA_LENGTH;
	}

	Planned {
		info: PartitionInfo {
			name: "Volume".to_owned(),
			start: 0,
			length: partition_length,
			held: length,
			alternate: false,
			state: VolumeState::NoVolume,
		},
		mount: Some((0..length, options)),
	}
}

/// The volume's geometry and free space. Counting the free clusters of a large FAT takes a
/// while, so the page renders between chunks of it.
async fn summarize(volume: &Volume, check: Check) -> VolumeSummary {
	const CHUNK: u32 = 0x10_0000;

	let geometry = volume.geometry();
	let held_clusters = volume.image_cluster_count();
	let mut free_clusters = 0u32;
	let mut first = 1u32;
	while first <= held_clusters {
		// A volume has at most 0x0fffffff clusters, so these never overflow.
		let last = held_clusters.min(first + CHUNK - 1);
		free_clusters +=
			(first..=last).filter_map(ClusterNumber::new).filter(|cluster| volume.fat().is_free(*cluster)).count()
				as u32;
		first = last + 1;
		yield_now().await;
	}

	VolumeSummary {
		serial: geometry.serial_number(),
		cluster_size: geometry.bytes_per_cluster(),
		fat_width: geometry.fat_width(),
		held_clusters,
		free_clusters,
		check,
	}
}

fn orphan_found(volume: &Volume, orphan: &OrphanEntry) -> Found {
	let record = &orphan.record;
	let found_in = match orphan.origin {
		OrphanOrigin::FreeCluster => FoundIn::FreeCluster,
		OrphanOrigin::DirectorySlack { .. } => FoundIn::DirectorySlack,
	};
	let clusters = match volume.recovery_plan(record, RecoveryStrategy::ContiguousFree) {
		Ok(plan) => describe_plan(&plan),
		Err(error) => describe_error(&error),
	};

	Found {
		path: record.name().to_owned(),
		record: record.clone(),
		found_in,
		confidence: orphan.confidence,
		clusters,
		content: String::new(),
	}
}

/// The clusters a plan reads and what the FAT says about them now.
fn describe_plan(plan: &RecoveryPlan) -> String {
	let Some(run) = plan.clusters else {
		return "empty".to_owned();
	};

	let mut text = if run.count() == 1 {
		format!("{:#x}", run.first().get())
	} else {
		format!("{:#x}..={:#x}", run.first().get(), u64::from(run.first().get()) + u64::from(run.count()) - 1)
	};
	if !plan.allocated.is_empty() {
		text.push_str(&format!(", {} in use", plan.allocated.len()));
	}
	if plan.missing > 0 {
		text.push_str(&format!(", {} past the end", plan.missing));
	}

	text
}

fn describe_content(check: &ContentCheck) -> String {
	use fatx::forensic::content::Agreement;
	use fatx::forensic::content::ContentKind;
	use fatx::forensic::content::StfsKind;

	let Some(detected) = &check.detected else {
		return "no signature".to_owned();
	};
	let kind = match detected.kind {
		ContentKind::Xex2 => "XEX2",
		ContentKind::Stfs(StfsKind::Con) => "CON",
		ContentKind::Stfs(StfsKind::Live) => "LIVE",
		ContentKind::Stfs(StfsKind::Pirs) => "PIRS",
		ContentKind::Bink => "Bink",
		ContentKind::Xtaf => "FATX",
		ContentKind::Png => "PNG",
		ContentKind::Jpeg => "JPEG",
		ContentKind::Bmp => "BMP",
		ContentKind::Riff => "RIFF",
		ContentKind::Dds => "DDS",
		ContentKind::Xpr => "XPR",
		ContentKind::WaveBank => "Wave bank",
		ContentKind::SoundBank => "Sound bank",
		ContentKind::Xdbf => "XDBF",
		ContentKind::Text => "Text",
	};
	match (check.kind, check.size) {
		(Agreement::Disagrees, _) => format!("{kind}, name disagrees"),
		(_, Agreement::Disagrees) => format!("{kind}, size disagrees"),
		_ => kind.to_owned(),
	}
}

/// An error and its sources, for a message.
pub fn describe_error(error: &dyn std::error::Error) -> String {
	let mut text = error.to_string();
	let mut source = error.source();
	while let Some(cause) = source {
		text.push_str(": ");
		text.push_str(&cause.to_string());
		source = cause.source();
	}

	text
}

fn volume_path(path: &str) -> String {
	format!("/{path}")
}

async fn read<R>(source: &R, range: Range<u64>) -> Result<impl AsRef<[u8]>, FatxError>
where
	R: AsyncReadAt,
{
	AsyncReadAt::read_at(source, &(), range.clone())
		.await
		.map_err(|error| FatxError::Read(ReadError { range, kind: ReadErrorKind::Io(error) }))
}

/// Runs `machine` to completion, counting the bytes it reads as progress.
async fn drive<M, R>(mut machine: M, source: &R, progress: &Progress) -> Result<M::Output, M::Error>
where
	M: Machine,
	R: AsyncReadAt,
{
	let mut reads = 0u32;
	loop {
		let range = match machine.step()? {
			Step::Done(output) => return Ok(output),
			Step::Read(range) => range,
		};
		let bytes = AsyncReadAt::read_at(source, &(), range.clone())
			.await
			.map_err(|error| ReadError { range: range.clone(), kind: ReadErrorKind::Io(error) })?;
		progress.advance(range.end - range.start);
		machine.feed(bytes.as_ref())?;

		reads = reads.wrapping_add(1);
		if reads.is_multiple_of(32) {
			yield_now().await;
		}
	}
}

/// The local time, as the console stamps entries.
fn now() -> Option<Timestamp> {
	#[cfg(not(target_arch = "wasm32"))]
	{
		let now = jiff::Zoned::now();
		Timestamp::from_fields(
			u16::try_from(now.year()).ok()?,
			now.month() as u8,
			now.day() as u8,
			now.hour() as u8,
			now.minute() as u8,
			now.second() as u8,
		)
	}

	#[cfg(target_arch = "wasm32")]
	{
		let now = js_sys::Date::new_0();
		Timestamp::from_fields(
			u16::try_from(now.get_full_year()).ok()?,
			(now.get_month() + 1) as u8,
			now.get_date() as u8,
			now.get_hours() as u8,
			now.get_minutes() as u8,
			now.get_seconds() as u8,
		)
	}
}

fn added_files(count: usize) -> String {
	if count == 1 { "Added 1 file".to_owned() } else { format!("Added {count} files") }
}

/// Whether `warning` shows partition ranges that may overlap or leave the device, so a write
/// through them could land in another partition.
pub(super) fn makes_layout_unsafe(warning: &DiskWarning) -> bool {
	match warning {
		DiskWarning::DevkitTable(_) => true,
		DiskWarning::LogoDigestMismatch { .. }
		| DiskWarning::SecurityCountExceedsDevice { .. }
		| DiskWarning::SecurityCountRejected { .. }
		| DiskWarning::JoshCertificate(_)
		| DiskWarning::JoshConsoleSignature(_)
		| DiskWarning::JoshVersion { .. } => false,
	}
}
