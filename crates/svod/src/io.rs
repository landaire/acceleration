use std::io;
use std::ops::Range;

use fskit::ReadAt;
use xenon_io::WriteAt;

use crate::error::SvodError;
use crate::layout::DataFileIndex;
use crate::layout::SvodLayout;

/// In-memory data files, such as memory maps, indexed by [`DataFileIndex`].
#[derive(Debug, Clone)]
pub struct SliceDataFiles<T>(Vec<T>);

impl<T> SliceDataFiles<T>
where
	T: AsRef<[u8]>,
{
	/// The data files of `layout`, in [`SvodLayout::data_files`] order, each of a length the
	/// layout accepts; see [`SvodLayout::accepts_data_file_len`].
	pub fn new(layout: &SvodLayout, files: Vec<T>) -> Result<Self, SvodError> {
		let expected = layout.data_files().count();
		if files.len() != expected {
			return Err(SvodError::DataFileCount { expected, actual: files.len() });
		}

		for (file, data) in layout.data_files().zip(&files) {
			let actual = data.as_ref().len() as u64;
			if !layout.accepts_data_file_len(file, actual) {
				return Err(SvodError::DataFileLength { file, expected: layout.data_file_len(file), actual });
			}
		}

		Ok(Self(files))
	}

	pub fn files(&self) -> &[T] {
		&self.0
	}

	pub fn into_files(self) -> Vec<T> {
		self.0
	}
}

impl<T> ReadAt<DataFileIndex> for SliceDataFiles<T>
where
	T: AsRef<[u8]>,
{
	fn read_at(&self, file: &DataFileIndex, range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		let Some(data) = usize::try_from(file.0).ok().and_then(|index| self.0.get(index)) else {
			return Err(io::Error::new(io::ErrorKind::NotFound, format!("data file {file} is not present")));
		};
		let data = data.as_ref();

		let start = usize::try_from(range.start).ok();
		let end = usize::try_from(range.end).ok();
		let Some(bytes) = start.zip(end).and_then(|(start, end)| data.get(start..end)) else {
			return Err(io::Error::new(
				io::ErrorKind::UnexpectedEof,
				format!("range {range:#x?} exceeds the {:#x} bytes of data file {file}", data.len()),
			));
		};

		Ok(bytes)
	}
}

/// A data file read and written without context, such as a [`xenon_io::FileSource`], serving
/// as `Data0000`: reads with [`DataFileIndex`] `0` go to it, so one value serves both the reads
/// of a [`crate::SvodFileSystem`] and its commits.
#[derive(Debug, Clone)]
pub struct SingleDataFile<S>(pub S);

impl<S> SingleDataFile<S> {
	pub fn into_inner(self) -> S {
		self.0
	}
}

impl<S> ReadAt<DataFileIndex> for SingleDataFile<S>
where
	S: ReadAt,
{
	fn read_at(&self, file: &DataFileIndex, range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		if *file != DataFileIndex(0) {
			return Err(io::Error::new(io::ErrorKind::NotFound, format!("data file {file} is not present")));
		}

		self.0.read_at(&(), range)
	}
}

impl<S> ReadAt for SingleDataFile<S>
where
	S: ReadAt,
{
	fn read_at(&self, context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		self.0.read_at(context, range)
	}
}

impl<S> WriteAt for SingleDataFile<S>
where
	S: WriteAt,
{
	fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
		self.0.write_at(offset, data)
	}

	fn flush(&self) -> io::Result<()> {
		self.0.flush()
	}

	fn set_len(&self, len: u64) -> io::Result<()> {
		self.0.set_len(len)
	}
}
