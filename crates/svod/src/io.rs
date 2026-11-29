use std::io;
use std::ops::Range;

use fskit::ReadAt;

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
	/// The data files of `layout`, in [`SvodLayout::data_files`] order, each the length the
	/// layout requires.
	pub fn new(layout: &SvodLayout, files: Vec<T>) -> Result<Self, SvodError> {
		let expected = layout.data_files().count();
		if files.len() != expected {
			return Err(SvodError::DataFileCount { expected, actual: files.len() });
		}

		for (file, data) in layout.data_files().zip(&files) {
			let expected = layout.data_file_len(file);
			let actual = data.as_ref().len() as u64;
			if actual != expected {
				return Err(SvodError::DataFileLength { file, expected, actual });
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
