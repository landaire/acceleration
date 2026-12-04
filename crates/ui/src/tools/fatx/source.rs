//! The device a tab opens: an image file, the `Data####` files of a USB storage folder, or on the
//! desktop a raw block device, read and written through positional I/O.

use std::fmt;
use std::io;
use std::ops::Range;
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

use xenon_disk::ByteCount;
use xenon_disk::JoinedSource;
use xenon_disk::UsbStorageError;
use xenon_disk::UsbStorageLayout;
use xenon_disk::usb_storage::MAXIMUM_FILE_COUNT;
use xenon_io::AsyncReadAt;
use xenon_io::AsyncWriteAt;

use crate::io::FileHandle;
use crate::io::FileReader;
use crate::io::FileWriter;
use crate::io::FolderHandle;
#[cfg(not(target_arch = "wasm32"))]
use crate::tools::fatx::device::RawDevice;

/// The folder of a USB drive that holds the `Data####` files.
const USB_STORAGE_FOLDER: &str = "Xbox360";

/// Where a device comes from.
#[derive(Clone)]
pub enum Origin {
	Image(FileHandle),
	/// A folder of `Data####` files, or a drive root holding the `Xbox360` folder.
	UsbStorage(FolderHandle),
	#[cfg(not(target_arch = "wasm32"))]
	Device {
		path: PathBuf,
		writable: bool,
	},
}

impl Origin {
	pub fn name(&self) -> String {
		match self {
			Self::Image(file) => file.name(),
			Self::UsbStorage(folder) => folder.name(),
			#[cfg(not(target_arch = "wasm32"))]
			Self::Device { path, .. } => path.display().to_string(),
		}
	}

	pub fn location(&self) -> String {
		match self {
			Self::Image(file) => file.location(),
			#[cfg(not(target_arch = "wasm32"))]
			Self::UsbStorage(folder) => folder.path().display().to_string(),
			#[cfg(target_arch = "wasm32")]
			Self::UsbStorage(folder) => folder.name(),
			#[cfg(not(target_arch = "wasm32"))]
			Self::Device { path, .. } => path.display().to_string(),
		}
	}
}

/// Why a source cannot be changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOnlyReason {
	InMemory,
	/// A console disk read over the network.
	Remote,
	NoWriteAccess,
	#[cfg(not(target_arch = "wasm32"))]
	DeviceReadOnly,
	/// The device metadata failed integrity checks, so partition offsets cannot be trusted.
	LayoutWarnings,
}

impl fmt::Display for ReadOnlyReason {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::InMemory => f.write_str("the image is held in memory"),
			Self::Remote => f.write_str("remote devices are read-only"),
			#[cfg(target_arch = "wasm32")]
			Self::NoWriteAccess => f.write_str("opened without write access; use Open image in Chrome or Edge to write"),
			#[cfg(not(target_arch = "wasm32"))]
			Self::NoWriteAccess => f.write_str("opened without write access"),
			#[cfg(not(target_arch = "wasm32"))]
			Self::DeviceReadOnly => f.write_str("the device was opened read-only"),
			Self::LayoutWarnings => f.write_str("the partition layout failed integrity checks"),
		}
	}
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
	#[error("cannot read {name}")]
	Open {
		name: String,
		#[source]
		source: io::Error,
	},
	#[error("{folder} holds no Data0000 file")]
	NoDataFiles { folder: String },
	#[error(transparent)]
	UsbStorage(#[from] UsbStorageError),
}

/// An opened source, read through positional reads.
pub enum Backend {
	Image {
		file: FileHandle,
		reader: FileReader,
	},
	UsbStorage {
		files: Vec<FileHandle>,
		joined: JoinedSource<FileReader>,
	},
	#[cfg(not(target_arch = "wasm32"))]
	Device(Arc<RawDevice>),
}

impl Backend {
	pub async fn open(origin: &Origin) -> Result<Self, SourceError> {
		match origin {
			Origin::Image(file) => {
				let reader = file.reader().map_err(|source| SourceError::Open { name: file.name(), source })?;
				Ok(Self::Image { file: file.clone(), reader })
			}
			Origin::UsbStorage(folder) => open_usb_storage(folder).await,
			#[cfg(not(target_arch = "wasm32"))]
			Origin::Device { path, writable } => {
				let device = RawDevice::open(path, *writable)
					.map_err(|source| SourceError::Open { name: path.display().to_string(), source })?;
				Ok(Self::Device(Arc::new(device)))
			}
		}
	}

	/// The length of the device the source holds.
	pub fn len(&self) -> io::Result<u64> {
		match self {
			Self::Image { file, .. } => file.len(),
			Self::UsbStorage { joined, .. } => Ok(joined.layout().logical_length().get()),
			#[cfg(not(target_arch = "wasm32"))]
			Self::Device(device) => Ok(device.len()),
		}
	}

	pub fn usb_layout(&self) -> Option<&UsbStorageLayout> {
		match self {
			Self::UsbStorage { joined, .. } => Some(joined.layout()),
			_ => None,
		}
	}

	/// Whether writes can be attempted, or why not.
	pub fn writable(&self) -> Result<(), ReadOnlyReason> {
		match self {
			Self::Image { file: FileHandle::Memory(_), .. } => Err(ReadOnlyReason::InMemory),
			Self::Image { file: FileHandle::Linked(_), .. } => Err(ReadOnlyReason::Remote),
			Self::Image { file, .. } if !file.is_writable() => Err(ReadOnlyReason::NoWriteAccess),
			Self::Image { .. } => Ok(()),
			Self::UsbStorage { files, .. } if files.iter().any(|file| !file.is_writable()) => {
				Err(ReadOnlyReason::NoWriteAccess)
			}
			Self::UsbStorage { .. } => Ok(()),
			#[cfg(not(target_arch = "wasm32"))]
			Self::Device(device) if !device.is_writable() => Err(ReadOnlyReason::DeviceReadOnly),
			#[cfg(not(target_arch = "wasm32"))]
			Self::Device(_) => Ok(()),
		}
	}

	/// Opens the source for writing.
	pub fn writer(&self) -> io::Result<Sink> {
		match self {
			Self::Image { file, .. } => Ok(Sink::Image(file.writer()?)),
			Self::UsbStorage { files, joined } => {
				let writers = files.iter().map(FileHandle::writer).collect::<io::Result<Vec<_>>>()?;
				let joined = JoinedSource::new(*joined.layout(), writers).map_err(io::Error::other)?;
				Ok(Sink::UsbStorage(joined))
			}
			#[cfg(not(target_arch = "wasm32"))]
			Self::Device(device) => Ok(Sink::Device(Arc::clone(device))),
		}
	}

	/// Reads the files again after a write. A browser file is a snapshot that cannot be read
	/// once the file has changed.
	pub async fn refresh(&mut self) -> io::Result<()> {
		match self {
			Self::Image { file, reader } => {
				*file = file.reopen().await?;
				*reader = file.reader()?;
			}
			Self::UsbStorage { files, joined } => {
				let mut readers = Vec::with_capacity(files.len());
				for file in files.iter_mut() {
					*file = file.reopen().await?;
					readers.push(file.reader()?);
				}
				*joined = JoinedSource::new(*joined.layout(), readers).map_err(io::Error::other)?;
			}
			#[cfg(not(target_arch = "wasm32"))]
			Self::Device(_) => {
				// Reads and writes go through the same handle.
			}
		}

		Ok(())
	}
}

impl AsyncReadAt for Backend {
	async fn read_at(&self, context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		Ok(match self {
			Self::Image { reader, .. } => Bytes::Single(AsyncReadAt::read_at(reader, context, range).await?),
			Self::UsbStorage { joined, .. } => Bytes::Joined(joined.read_at_async(range).await?),
			#[cfg(not(target_arch = "wasm32"))]
			Self::Device(device) => Bytes::Owned(device.read(range)?),
		})
	}
}

/// A source opened for writing.
pub enum Sink {
	Image(FileWriter),
	UsbStorage(JoinedSource<FileWriter>),
	#[cfg(not(target_arch = "wasm32"))]
	Device(Arc<RawDevice>),
}

impl Sink {
	/// Makes every write durable. The browser applies a writable stream's writes when the stream
	/// closes, which this does, so a change lands whole or not at all there.
	pub async fn commit(&self) -> io::Result<()> {
		match self {
			Self::Image(writer) => AsyncWriteAt::flush(writer).await,
			Self::UsbStorage(joined) => joined.flush_async().await,
			#[cfg(not(target_arch = "wasm32"))]
			Self::Device(device) => device.flush(),
		}
	}
}

impl AsyncReadAt for Sink {
	async fn read_at(&self, context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		Ok(match self {
			Self::Image(writer) => Bytes::Single(AsyncReadAt::read_at(writer, context, range).await?),
			Self::UsbStorage(joined) => Bytes::Joined(joined.read_at_async(range).await?),
			#[cfg(not(target_arch = "wasm32"))]
			Self::Device(device) => Bytes::Owned(device.read(range)?),
		})
	}
}

impl AsyncWriteAt for Sink {
	async fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
		match self {
			Self::Image(writer) => AsyncWriteAt::write_at(writer, offset, data).await,
			Self::UsbStorage(joined) => joined.write_at_async(offset, data).await,
			#[cfg(not(target_arch = "wasm32"))]
			Self::Device(device) => device.write(offset, data),
		}
	}

	async fn flush(&self) -> io::Result<()> {
		// A browser stream closed here would make every later write of the change copy the
		// file again; the whole change is applied by `commit` instead.
		#[cfg(target_arch = "wasm32")]
		return Ok(());

		#[cfg(not(target_arch = "wasm32"))]
		return self.commit().await;
	}

	async fn set_len(&self, len: u64) -> io::Result<()> {
		match self {
			Self::Image(writer) => AsyncWriteAt::set_len(writer, len).await,
			_ => Err(io::Error::new(
				io::ErrorKind::Unsupported,
				format!("the device has a fixed length; it cannot become {len:#x} bytes"),
			)),
		}
	}
}

/// The bytes of a read from one of the kinds of source.
enum Bytes<S, J> {
	Single(S),
	Joined(J),
	#[cfg(not(target_arch = "wasm32"))]
	Owned(Vec<u8>),
}

impl<S, J> AsRef<[u8]> for Bytes<S, J>
where
	S: AsRef<[u8]>,
	J: AsRef<[u8]>,
{
	fn as_ref(&self) -> &[u8] {
		match self {
			Self::Single(bytes) => bytes.as_ref(),
			Self::Joined(bytes) => bytes.as_ref(),
			#[cfg(not(target_arch = "wasm32"))]
			Self::Owned(bytes) => bytes,
		}
	}
}

/// Opens the `Data0000`, `Data0001`, ... files of `folder`, or of its `Xbox360` folder, as the
/// one device the console joins them into. The files stop at the first missing name.
async fn open_usb_storage(folder: &FolderHandle) -> Result<Backend, SourceError> {
	let open_error = |name: String| move |source| SourceError::Open { name, source };

	let mut folder = folder.clone();
	let mut entries = folder.entries().await.map_err(open_error(folder.name()))?;
	let first = UsbStorageLayout::file_name(0);
	let has_first = |entries: &[crate::io::FolderEntry]| {
		entries.iter().any(|entry| !entry.is_dir && entry.name.eq_ignore_ascii_case(&first))
	};
	if !has_first(&entries) {
		let nested = entries.iter().find(|entry| entry.is_dir && entry.name.eq_ignore_ascii_case(USB_STORAGE_FOLDER));
		if let Some(nested) = nested {
			folder = folder.folder(&nested.name).await.map_err(open_error(nested.name.clone()))?;
			entries = folder.entries().await.map_err(open_error(folder.name()))?;
		}
	}

	let mut files = Vec::new();
	// One name past the maximum, so that a folder with too many files is rejected.
	for index in 0..=MAXIMUM_FILE_COUNT {
		let name = UsbStorageLayout::file_name(index);
		let Some(entry) = entries.iter().find(|entry| !entry.is_dir && entry.name.eq_ignore_ascii_case(&name)) else {
			break;
		};
		files.push(folder.file(&entry.name).await.map_err(open_error(entry.name.clone()))?);
	}
	if files.is_empty() {
		return Err(SourceError::NoDataFiles { folder: folder.name() });
	}

	let mut lengths = Vec::with_capacity(files.len());
	for file in &files {
		lengths.push(ByteCount::new(file.len().map_err(open_error(file.name()))?));
	}
	let layout = UsbStorageLayout::from_file_lengths(&lengths)?;

	let mut readers = Vec::with_capacity(files.len());
	for file in &files {
		readers.push(file.reader().map_err(open_error(file.name()))?);
	}
	let joined = JoinedSource::new(layout, readers)?;

	Ok(Backend::UsbStorage { files, joined })
}
