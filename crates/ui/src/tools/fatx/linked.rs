//! A file inside an open FATX volume, handed to another tool. Its reads go through the volume,
//! and saving it in that tool replaces the file in the volume.

use std::io;
use std::ops::Range;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use fatx::EntryRecord;
use futures::lock::Mutex;

use crate::io::LinkedRead;
use crate::io::LinkedSource;
use crate::io::LinkedWrite;
use crate::tasks::Progress;
use crate::tools::fatx::disk::Disk;
use crate::tools::fatx::disk::Edit;
use crate::tools::fatx::disk::describe_error;

pub struct VolumeFile {
	/// The tab's disk, held weakly: closing the tab ends the link.
	disk: Weak<Mutex<Disk>>,
	/// Counts changes made from other tools, so the tab knows to read its listings again.
	changes: Arc<AtomicU64>,
	device: String,
	partition: usize,
	partition_name: String,
	path: String,
	/// The file's record, read again after each save.
	record: parking_lot::Mutex<EntryRecord>,
	writable: bool,
}

impl VolumeFile {
	pub fn new(
		disk: Weak<Mutex<Disk>>,
		changes: Arc<AtomicU64>,
		device: String,
		partition: (usize, String),
		path: String,
		record: EntryRecord,
		writable: bool,
	) -> Self {
		let (partition, partition_name) = partition;
		Self {
			disk,
			changes,
			device,
			partition,
			partition_name,
			path,
			record: parking_lot::Mutex::new(record),
			writable,
		}
	}

	fn disk(&self) -> io::Result<Arc<Mutex<Disk>>> {
		self.disk.upgrade().ok_or_else(|| {
			io::Error::new(io::ErrorKind::NotConnected, format!("the FATX tab of {} was closed", self.device))
		})
	}
}

impl LinkedSource for VolumeFile {
	fn name(&self) -> String {
		self.record.lock().name().to_owned()
	}

	fn location(&self) -> String {
		format!("{} {}:\\{}", self.device, self.partition_name, self.path.replace('/', "\\"))
	}

	fn len(&self) -> u64 {
		u64::from(self.record.lock().size())
	}

	fn read_range(&self, range: Range<u64>) -> LinkedRead<'_> {
		Box::pin(async move {
			let disk = self.disk()?;
			let record = self.record.lock().clone();
			let disk = disk.lock().await;

			disk.read_file_range(self.partition, &record, range)
				.await
				.map_err(|error| io::Error::other(describe_error(&error)))
		})
	}

	fn is_writable(&self) -> bool {
		self.writable
	}

	fn write_back(&self, bytes: Vec<u8>) -> LinkedWrite<'_> {
		Box::pin(async move {
			if !self.writable {
				return Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, format!("{} is read-only", self.device)));
			}
			let disk = self.disk()?;
			let mut disk = disk.lock().await;

			let edit = Edit::WriteFile { path: self.path.clone(), bytes };
			disk.edit(self.partition, edit, false, &Progress::new())
				.await
				.map_err(|error| io::Error::other(describe_error(&error)))?;
			self.changes.fetch_add(1, Ordering::Release);

			let record = disk
				.find(self.partition, &self.path)
				.await
				.map_err(|error| io::Error::other(describe_error(&error)))?;
			let Some(record) = record else {
				return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} is gone after the save", self.path)));
			};
			*self.record.lock() = record;

			Ok(())
		})
	}
}
