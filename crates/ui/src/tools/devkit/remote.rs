//! Console storage and files handed to other tools as linked files. A block device reads over
//! `gethddblk` through a block cache; a console file reads with ranged `getfile` and saves with
//! `sendfile`. Each has its own connection, closed while idle and opened again on demand.

use std::io;
use std::num::NonZeroU32;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures::AsyncReadExt;
use futures::AsyncWriteExt;
use futures::StreamExt;
use futures::channel::mpsc;
use futures::channel::oneshot;
use futures::future::Either;
use futures::io::AsyncRead;
use futures::io::AsyncWrite;
use openxbdm_client::Client;
use openxbdm_client::Connected;
use openxbdm_client::commands::DeviceName;
use openxbdm_client::commands::FileUploadKind;
use openxbdm_client::commands::GetFileRange;
use openxbdm_client::disk::DeviceSize;
use openxbdm_client::disk::RemoteDisk;

use super::cache::BlockCache;
use super::cache::CAPACITY_BLOCKS;
use super::cache::READ_AHEAD_BLOCKS;
use super::session;
use super::session::ClientResultExt;
use super::session::SessionError;
use super::transport;
use super::transport::Endpoint;
use crate::io::LinkedRead;
use crate::io::LinkedSource;
use crate::io::LinkedWrite;

/// How long a link keeps its connection open without work.
const IDLE_CLOSE: Duration = Duration::from_secs(15);
/// Bytes written per `sendfile` write.
const SEND_CHUNK: usize = 1024 * 1024;

/// Why a link's connection could not start, once known.
type Failure = Arc<parking_lot::Mutex<Option<String>>>;

fn link_ended(failure: &Failure) -> io::Error {
	let reason = failure.lock().clone().unwrap_or_else(|| "the console connection ended".to_owned());

	io::Error::new(io::ErrorKind::NotConnected, reason)
}

/// Runs a link's connection, keeping the reason when it cannot start for reads to report.
fn start_link<F>(future: F) -> Failure
where
	F: Future<Output = ()> + crate::tasks::MaybeSend + 'static,
{
	let failure = Failure::default();
	let slot = Arc::clone(&failure);
	transport::detach(future, move |reason| *slot.lock() = Some(reason));

	failure
}

fn to_io(error: &SessionError) -> io::Error {
	io::Error::other(error.to_string())
}

/// The device name without `\Device\`, with spaces for separators: `Harddisk0 Partition1`.
pub fn device_label(device: &str) -> String {
	let tail = device.strip_prefix(r"\Device\").unwrap_or(device);

	tail.replace('\\', " ")
}

enum Next<J> {
	Job(J),
	/// Nothing arrived for [`IDLE_CLOSE`].
	Idle,
	/// Every handle to the link is gone.
	Closed,
}

/// The next job; with `idle_timeout`, gives up after [`IDLE_CLOSE`] so the connection can close.
async fn next_job<J>(queue: &mut mpsc::UnboundedReceiver<J>, idle_timeout: bool) -> Next<J> {
	if !idle_timeout {
		return queue.next().await.map_or(Next::Closed, Next::Job);
	}

	let timer = std::pin::pin!(transport::sleep(IDLE_CLOSE));
	match futures::future::select(queue.next(), timer).await {
		Either::Left((Some(job), _)) => Next::Job(job),
		Either::Left((None, _)) => Next::Closed,
		Either::Right(_) => Next::Idle,
	}
}

struct DiskRead {
	range: Range<u64>,
	reply: oneshot::Sender<io::Result<Vec<u8>>>,
}

/// A console block device, read-only.
pub struct DiskSource {
	console: String,
	device: DeviceName,
	size: DeviceSize,
	requests: mpsc::UnboundedSender<DiskRead>,
	failure: Failure,
}

impl DiskSource {
	pub fn start(endpoint: Endpoint, console: String, device: DeviceName, size: DeviceSize) -> Self {
		let (requests, queue) = mpsc::unbounded();
		let failure = start_link(serve_disk(endpoint, device.clone(), size, queue));

		Self { console, device, size, requests, failure }
	}
}

impl LinkedSource for DiskSource {
	fn name(&self) -> String {
		device_label(self.device.as_str())
	}

	fn location(&self) -> String {
		format!("{} {}", self.console, self.device)
	}

	fn len(&self) -> u64 {
		self.size.bytes()
	}

	fn read_range(&self, range: Range<u64>) -> LinkedRead<'_> {
		let (reply, answer) = oneshot::channel();
		let sent = self.requests.unbounded_send(DiskRead { range, reply });

		Box::pin(async move {
			sent.map_err(|_| link_ended(&self.failure))?;
			answer.await.map_err(|_| link_ended(&self.failure))?
		})
	}
}

async fn serve_disk(
	endpoint: Endpoint,
	device: DeviceName,
	size: DeviceSize,
	mut queue: mpsc::UnboundedReceiver<DiskRead>,
) {
	let mut reader = CachedDisk::new(size);
	let mut disk: Option<RemoteDisk<transport::Stream>> = None;
	loop {
		let first = match next_job(&mut queue, disk.is_some()).await {
			Next::Job(read) => read,
			Next::Idle => {
				close_disk(disk.take()).await;
				continue;
			}
			Next::Closed => break,
		};

		// Reads queued while the last batch ran are served together, so shared blocks are fetched once.
		let mut batch = vec![first];
		while let Ok(read) = queue.try_recv() {
			batch.push(read);
		}

		if disk.is_none() {
			match session::open(&endpoint).await {
				Ok(client) => disk = Some(RemoteDisk::new(client, device.clone(), size)),
				Err(error) => {
					for read in batch {
						let _ = read.reply.send(Err(to_io(&error)));
					}
					continue;
				}
			}
		}
		let Some(remote) = &disk else {
			continue;
		};

		let ranges: Vec<Range<u64>> = batch.iter().map(|read| read.range.clone()).collect();
		let (results, connection_failed) = reader.read_batch(remote, &ranges).await;
		if connection_failed {
			disk = None;
		}
		for (read, result) in batch.into_iter().zip(results) {
			let _ = read.reply.send(result);
		}
	}

	close_disk(disk).await;
}

async fn close_disk(disk: Option<RemoteDisk<transport::Stream>>) {
	if let Some(disk) = disk {
		let _ = disk.into_client().bye().await;
	}
}

/// Reads of a device through a [`BlockCache`].
pub struct CachedDisk {
	cache: BlockCache,
}

impl CachedDisk {
	pub fn new(size: DeviceSize) -> Self {
		Self { cache: BlockCache::new(size.bytes(), CAPACITY_BLOCKS, READ_AHEAD_BLOCKS) }
	}

	/// Serves `ranges`, each cut at the end of the device. Returns their bytes in order and
	/// whether the connection failed, after which the caller connects again.
	pub async fn read_batch<T>(
		&mut self,
		disk: &RemoteDisk<T>,
		ranges: &[Range<u64>],
	) -> (Vec<io::Result<Vec<u8>>>, bool)
	where
		T: AsyncRead + AsyncWrite + Unpin,
	{
		let mut failure: Option<SessionError> = None;
		for run in self.cache.plan(ranges) {
			match disk.read(self.cache.byte_range(&run)).await {
				Ok(bytes) => self.cache.insert(run.start, &bytes),
				Err(report) => {
					let error = SessionError::from_client(report.current_context());
					let fatal = error.is_fatal();
					failure = Some(error);
					if fatal {
						break;
					}
				}
			}
		}

		let results = ranges
			.iter()
			.map(|range| {
				self.cache.read(range).ok_or_else(|| match &failure {
					Some(error) => to_io(error),
					None => io::Error::other("the block was not read"),
				})
			})
			.collect();
		self.cache.evict();

		(results, failure.as_ref().is_some_and(SessionError::is_fatal))
	}
}

enum FileJob {
	Read { range: Range<u64>, reply: oneshot::Sender<io::Result<Vec<u8>>> },
	Write { bytes: Vec<u8>, reply: oneshot::Sender<io::Result<()>> },
}

/// A file on the console: read in ranges and saved back whole.
pub struct ConsoleFile {
	console: String,
	/// Console path, `HDD:\...`.
	path: String,
	len: AtomicU64,
	/// The whole file, for a monitor that cannot read ranges; replaced on each save.
	loaded: parking_lot::Mutex<Option<Arc<[u8]>>>,
	jobs: mpsc::UnboundedSender<FileJob>,
	failure: Failure,
}

impl ConsoleFile {
	pub fn start(endpoint: Endpoint, console: String, path: String, len: u64, loaded: Option<Vec<u8>>) -> Self {
		let (jobs, queue) = mpsc::unbounded();
		let failure = start_link(serve_file(endpoint, path.clone(), queue));

		Self {
			console,
			path,
			len: AtomicU64::new(len),
			loaded: parking_lot::Mutex::new(loaded.map(Arc::from)),
			jobs,
			failure,
		}
	}
}

impl LinkedSource for ConsoleFile {
	fn name(&self) -> String {
		self.path.rsplit('\\').next().unwrap_or(&self.path).to_owned()
	}

	fn location(&self) -> String {
		format!("{} {}", self.console, self.path)
	}

	fn len(&self) -> u64 {
		self.len.load(Ordering::Acquire)
	}

	fn read_range(&self, range: Range<u64>) -> LinkedRead<'_> {
		if let Some(bytes) = self.loaded.lock().clone() {
			return Box::pin(async move {
				let end = (range.end as usize).min(bytes.len());
				let start = (range.start as usize).min(end);
				Ok(bytes[start..end].to_vec())
			});
		}

		let (reply, answer) = oneshot::channel();
		let sent = self.jobs.unbounded_send(FileJob::Read { range, reply });
		Box::pin(async move {
			sent.map_err(|_| link_ended(&self.failure))?;
			answer.await.map_err(|_| link_ended(&self.failure))?
		})
	}

	fn is_writable(&self) -> bool {
		true
	}

	fn write_back(&self, bytes: Vec<u8>) -> LinkedWrite<'_> {
		Box::pin(async move {
			if u32::try_from(bytes.len()).is_err() {
				return Err(io::Error::new(io::ErrorKind::FileTooLarge, "XBDM transfers at most 4 GiB"));
			}
			let len = bytes.len() as u64;
			let keep = self.loaded.lock().is_some().then(|| Arc::<[u8]>::from(bytes.as_slice()));

			let (reply, answer) = oneshot::channel();
			self.jobs.unbounded_send(FileJob::Write { bytes, reply }).map_err(|_| link_ended(&self.failure))?;
			answer.await.map_err(|_| link_ended(&self.failure))??;

			self.len.store(len, Ordering::Release);
			if keep.is_some() {
				*self.loaded.lock() = keep;
			}

			Ok(())
		})
	}
}

async fn serve_file(endpoint: Endpoint, path: String, mut queue: mpsc::UnboundedReceiver<FileJob>) {
	let mut client: Option<Client<transport::Stream, Connected>> = None;
	loop {
		let job = match next_job(&mut queue, client.is_some()).await {
			Next::Job(job) => job,
			Next::Idle => {
				if let Some(idle) = client.take() {
					let _ = idle.bye().await;
				}
				continue;
			}
			Next::Closed => break,
		};

		if client.is_none() {
			match session::open(&endpoint).await {
				Ok(opened) => client = Some(opened),
				Err(error) => {
					match job {
						FileJob::Read { reply, .. } => drop(reply.send(Err(to_io(&error)))),
						FileJob::Write { reply, .. } => drop(reply.send(Err(to_io(&error)))),
					}
					continue;
				}
			}
		}
		let Some(connection) = client.as_mut() else {
			continue;
		};

		let fatal = match job {
			FileJob::Read { range, reply } => {
				let result = read_file_range(connection, &path, range).await;
				let fatal = result.as_ref().is_err_and(SessionError::is_fatal);
				let _ = reply.send(result.map_err(|error| to_io(&error)));
				fatal
			}
			FileJob::Write { bytes, reply } => {
				let result = write_file(connection, &path, &bytes).await;
				let fatal = result.as_ref().is_err_and(SessionError::is_fatal);
				let _ = reply.send(result.map_err(|error| to_io(&error)));
				fatal
			}
		};
		if fatal {
			client = None;
		}
	}

	if let Some(connection) = client {
		let _ = connection.bye().await;
	}
}

/// `range` of the console file at `path` with one ranged `getfile`.
pub async fn read_file_range<T>(
	client: &mut Client<T, Connected>,
	path: &str,
	range: Range<u64>,
) -> Result<Vec<u8>, SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	let too_large = || SessionError::Protocol { reason: format!("{path}: XBDM reads at most 4 GiB") };
	let offset = u32::try_from(range.start).map_err(|_| too_large())?;
	let length = u32::try_from(range.end.saturating_sub(range.start)).map_err(|_| too_large())?;
	let Some(size) = NonZeroU32::new(length) else {
		return Ok(Vec::new());
	};

	let mut transfer = client.get_file(path, GetFileRange::Range { offset, size: Some(size) }).await.op()?;
	let mut bytes = Vec::with_capacity(transfer.total() as usize);
	transfer.read_to_end(&mut bytes).await.map_err(SessionError::connection)?;
	if bytes.len() != length as usize {
		return Err(SessionError::Protocol {
			reason: format!("{path}: the console sent {} bytes for a read of {length}", bytes.len()),
		});
	}

	Ok(bytes)
}

/// Replaces the console file at `path` with `bytes`, which the caller checked fit in 4 GiB.
async fn write_file<T>(client: &mut Client<T, Connected>, path: &str, bytes: &[u8]) -> Result<(), SessionError>
where
	T: AsyncRead + AsyncWrite + Unpin,
{
	let size = bytes.len() as u32;
	let mut transfer = client.send_file(path, FileUploadKind::Create { size }).await.op()?;
	for chunk in bytes.chunks(SEND_CHUNK) {
		transfer.write_all(chunk).await.map_err(SessionError::connection)?;
	}

	transfer.finish().await.op()
}

#[cfg(test)]
#[expect(clippy::single_range_in_vec_init, reason = "batch APIs take a list of ranges")]
mod tests {
	use futures::executor::block_on;
	use openxbdm_client::commands::SECTOR_SIZE;
	use openxbdm_client::transport::CaptureLog;
	use openxbdm_client::transport::Direction;
	use openxbdm_client::transport::MockTransport;

	use super::super::cache::BLOCK_LEN;
	use super::*;

	const DEVICE: &str = r"\Device\Mu0";

	fn pattern(offset: u64) -> u8 {
		(offset.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8
	}

	/// A console that answers exactly these `gethddblk` runs, `(first sector, count, accepted)`,
	/// in order; any other request fails the read.
	fn console(sectors: u64, runs: &[(u64, u64, bool)]) -> RemoteDisk<MockTransport> {
		let mut log = CaptureLog::new();
		log.push(Direction::ServerToClient, b"201- connected\r\n");
		for &(first, count, accepted) in runs {
			let line = format!("gethddblk name=\"{DEVICE}\" block=0x{first:08x} count=0x{count:08x}\r\n");
			log.push(Direction::ClientToServer, line.as_bytes());
			if accepted {
				let mut reply = b"203- binary response follows\r\n".to_vec();
				reply.extend((first * SECTOR_SIZE..(first + count) * SECTOR_SIZE).map(pattern));
				log.push(Direction::ServerToClient, &reply);
			} else {
				log.push(Direction::ServerToClient, b"400- \r\n");
			}
		}

		let client = block_on(Client::new(MockTransport::from_log(log)).read_banner()).unwrap();
		let size = DeviceSize::from_sectors(sectors).unwrap();

		RemoteDisk::new(client, DeviceName::new(DEVICE).unwrap(), size)
	}

	fn expected(range: Range<u64>) -> Vec<u8> {
		range.map(pattern).collect()
	}

	#[test]
	fn queued_reads_in_one_block_cost_one_request_and_later_reads_none() {
		let disk = console(0x1000, &[(0, 0x100, true)]);
		let mut reader = CachedDisk::new(disk.size());

		let (results, failed) = block_on(reader.read_batch(&disk, &[0x1000..0x1400, 0x10..0x20]));
		assert!(!failed);
		assert_eq!(results[0].as_ref().unwrap(), &expected(0x1000..0x1400));
		assert_eq!(results[1].as_ref().unwrap(), &expected(0x10..0x20));

		let (results, _) = block_on(reader.read_batch(&disk, &[0x8..0x10]));
		assert_eq!(results[0].as_ref().unwrap(), &expected(0x8..0x10));
	}

	#[test]
	fn unaligned_reads_fetch_whole_aligned_blocks() {
		let disk = console(0x1000, &[(0x100, 0x100, true), (0x200, 0x100, true)]);
		let mut reader = CachedDisk::new(disk.size());

		let range = 2 * BLOCK_LEN - 3..2 * BLOCK_LEN + 5;
		let (results, _) = block_on(reader.read_batch(&disk, std::slice::from_ref(&range)));

		assert_eq!(results[0].as_ref().unwrap(), &expected(range));
	}

	#[test]
	fn the_last_block_is_read_to_the_end_of_the_device() {
		let disk = console(0x101, &[(0x100, 1, true)]);
		let mut reader = CachedDisk::new(disk.size());

		let size = 0x101 * SECTOR_SIZE;
		let (results, _) = block_on(reader.read_batch(&disk, &[size - 4..size + 0x100]));

		assert_eq!(results[0].as_ref().unwrap(), &expected(size - 4..size));
	}

	#[test]
	fn sequential_reads_fetch_ahead() {
		let mut runs = vec![(0, 0x100, true)];
		runs.extend((1..=READ_AHEAD_BLOCKS).map(|block| (block * 0x100, 0x100, true)));
		let disk = console(0x4000, &runs);
		let mut reader = CachedDisk::new(disk.size());

		block_on(reader.read_batch(&disk, &[0..0x200])).0.remove(0).unwrap();
		block_on(reader.read_batch(&disk, &[0x200..0x400])).0.remove(0).unwrap();
		let (results, _) =
			block_on(reader.read_batch(&disk, &[BLOCK_LEN * READ_AHEAD_BLOCKS..BLOCK_LEN * READ_AHEAD_BLOCKS + 8]));

		assert_eq!(
			results[0].as_ref().unwrap(),
			&expected(BLOCK_LEN * READ_AHEAD_BLOCKS..BLOCK_LEN * READ_AHEAD_BLOCKS + 8)
		);
	}

	#[test]
	fn a_rejected_block_fails_only_the_reads_that_need_it() {
		let disk = console(0x1000, &[(0, 0x100, true), (0x500, 0x100, false)]);
		let mut reader = CachedDisk::new(disk.size());

		let (results, failed) = block_on(reader.read_batch(&disk, &[0..0x10, 5 * BLOCK_LEN..5 * BLOCK_LEN + 0x10]));

		assert!(!failed, "a rejected read leaves the connection usable");
		assert_eq!(results[0].as_ref().unwrap(), &expected(0..0x10));
		assert!(results[1].is_err());
	}

	#[test]
	fn a_dropped_connection_is_reported() {
		let disk = console(0x1000, &[]);
		let mut reader = CachedDisk::new(disk.size());

		let (results, failed) = block_on(reader.read_batch(&disk, &[0..0x10]));

		assert!(failed);
		assert!(results[0].is_err());
	}
}
