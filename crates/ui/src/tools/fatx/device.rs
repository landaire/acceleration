//! Raw block devices on the desktop, such as a console disk on a SATA or USB adapter at
//! `/dev/sdb` or `\\.\PhysicalDrive2`.

use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::ops::Range;
use std::path::Path;

/// Device reads and writes cover whole blocks of this size: Windows refuses raw I/O that is not
/// sector aligned, and a 4Kn drive has 4 KiB sectors.
const BLOCK_SIZE: u64 = 0x1000;

/// A block device read and written in whole blocks.
#[derive(Debug)]
pub struct RawDevice {
	file: File,
	length: u64,
	writable: bool,
}

impl RawDevice {
	/// Opens the device at `path`, for writing only when `writable`.
	pub fn open(path: &Path, writable: bool) -> io::Result<Self> {
		let file = OpenOptions::new().read(true).write(writable).open(path)?;
		let length = device_length(&file)?;

		Ok(Self { file, length, writable })
	}

	pub fn len(&self) -> u64 {
		self.length
	}

	pub fn is_writable(&self) -> bool {
		self.writable
	}

	/// The whole blocks that hold `range`, ending at the end of the device.
	fn blocks(&self, range: &Range<u64>) -> io::Result<Range<u64>> {
		if range.start > range.end || range.end > self.length {
			return Err(io::Error::new(
				io::ErrorKind::UnexpectedEof,
				format!("range {range:#x?} extends past the {:#x}-byte device", self.length),
			));
		}

		let start = range.start / BLOCK_SIZE * BLOCK_SIZE;
		let end = range.end.next_multiple_of(BLOCK_SIZE).min(self.length);

		Ok(start..end)
	}

	pub fn read(&self, range: Range<u64>) -> io::Result<Vec<u8>> {
		let blocks = self.blocks(&range)?;
		let mut bytes = vec![0; (blocks.end - blocks.start) as usize];
		read_exact_at(&self.file, &mut bytes, blocks.start)?;

		let start = (range.start - blocks.start) as usize;
		let length = (range.end - range.start) as usize;
		bytes.copy_within(start..start + length, 0);
		bytes.truncate(length);

		Ok(bytes)
	}

	/// Writes `data` at `offset`, reading the rest of the first and last blocks back when the
	/// write does not cover them.
	pub fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
		if !self.writable {
			return Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "the device was opened read-only"));
		}

		let range = offset..offset + data.len() as u64;
		let blocks = self.blocks(&range)?;
		if blocks == range {
			return write_all_at(&self.file, data, offset);
		}

		let mut bytes = vec![0; (blocks.end - blocks.start) as usize];
		read_exact_at(&self.file, &mut bytes, blocks.start)?;
		let start = (offset - blocks.start) as usize;
		bytes[start..start + data.len()].copy_from_slice(data);

		write_all_at(&self.file, &bytes, blocks.start)
	}

	pub fn flush(&self) -> io::Result<()> {
		self.file.sync_data()
	}
}

fn device_length(file: &File) -> io::Result<u64> {
	// A path to an image file works too.
	if file.metadata().is_ok_and(|metadata| metadata.is_file()) {
		return Ok(file.metadata()?.len());
	}

	block_device_length(file)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn block_device_length(file: &File) -> io::Result<u64> {
	use std::io::Seek;

	let mut file = file;

	file.seek(io::SeekFrom::End(0))
}

#[cfg(target_os = "macos")]
fn block_device_length(file: &File) -> io::Result<u64> {
	use std::os::fd::AsRawFd;

	// sys/disk.h: _IOR('d', 24, uint32_t) and _IOR('d', 25, uint64_t).
	const DKIOCGETBLOCKSIZE: libc::c_ulong = 0x4004_6418;
	const DKIOCGETBLOCKCOUNT: libc::c_ulong = 0x4008_6419;

	let mut block_size: u32 = 0;
	let mut block_count: u64 = 0;
	// SAFETY: the descriptor is open for both calls, and each request writes one value of the
	// type it is given.
	unsafe {
		if libc::ioctl(file.as_raw_fd(), DKIOCGETBLOCKSIZE, &mut block_size) != 0 {
			return Err(io::Error::last_os_error());
		}
		if libc::ioctl(file.as_raw_fd(), DKIOCGETBLOCKCOUNT, &mut block_count) != 0 {
			return Err(io::Error::last_os_error());
		}
	}

	Ok(u64::from(block_size) * block_count)
}

#[cfg(windows)]
fn block_device_length(file: &File) -> io::Result<u64> {
	use std::os::windows::io::AsRawHandle;

	use windows_sys::Win32::System::IO::DeviceIoControl;
	use windows_sys::Win32::System::Ioctl::GET_LENGTH_INFORMATION;
	use windows_sys::Win32::System::Ioctl::IOCTL_DISK_GET_LENGTH_INFO;

	let mut information = GET_LENGTH_INFORMATION { Length: 0 };
	let mut returned = 0u32;
	// SAFETY: the handle is open for the call, and the output buffer is one
	// GET_LENGTH_INFORMATION of the size passed.
	let succeeded = unsafe {
		DeviceIoControl(
			file.as_raw_handle(),
			IOCTL_DISK_GET_LENGTH_INFO,
			std::ptr::null(),
			0,
			(&raw mut information).cast(),
			size_of::<GET_LENGTH_INFORMATION>() as u32,
			&mut returned,
			std::ptr::null_mut(),
		)
	};
	if succeeded == 0 {
		return Err(io::Error::last_os_error());
	}

	u64::try_from(information.Length).map_err(io::Error::other)
}

#[cfg(unix)]
fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
	std::os::unix::fs::FileExt::read_exact_at(file, buffer, offset)
}

#[cfg(unix)]
fn write_all_at(file: &File, data: &[u8], offset: u64) -> io::Result<()> {
	std::os::unix::fs::FileExt::write_all_at(file, data, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut buffer: &mut [u8], mut offset: u64) -> io::Result<()> {
	use std::os::windows::fs::FileExt;

	while !buffer.is_empty() {
		match file.seek_read(buffer, offset) {
			Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the device ended before the read did")),
			Ok(read) => {
				buffer = &mut buffer[read..];
				offset += read as u64;
			}
			Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
			Err(error) => return Err(error),
		}
	}

	Ok(())
}

#[cfg(windows)]
fn write_all_at(file: &File, mut data: &[u8], mut offset: u64) -> io::Result<()> {
	use std::os::windows::fs::FileExt;

	while !data.is_empty() {
		match file.seek_write(data, offset) {
			Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "the device took no bytes")),
			Ok(written) => {
				data = &data[written..];
				offset += written as u64;
			}
			Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
			Err(error) => return Err(error),
		}
	}

	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn unaligned_writes_keep_the_rest_of_their_blocks() {
		let path = std::env::temp_dir().join(format!("fatx-raw-device-{}", std::process::id()));
		std::fs::write(&path, vec![0xAA; 0x3000]).unwrap();

		let device = RawDevice::open(&path, true).unwrap();
		device.write(0xFFE, &[1, 2, 3, 4]).unwrap();
		let read = device.read(0xFFC..0x1004).unwrap();
		let tail = device.read(0x2FFF..0x3000).unwrap();
		drop(device);
		std::fs::remove_file(&path).unwrap();

		assert_eq!(read, [0xAA, 0xAA, 1, 2, 3, 4, 0xAA, 0xAA]);
		assert_eq!(tail, [0xAA]);
	}
}
