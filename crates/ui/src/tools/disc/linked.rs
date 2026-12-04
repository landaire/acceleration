//! Files of a disc image opened in other tabs: read where they lie in the image, read-only.

use std::ops::Range;
use std::sync::Arc;

use crate::io::FileHandle;
use crate::io::LinkedFile;
use crate::io::LinkedRead;
use crate::io::LinkedSource;

struct DiscFile {
	image: FileHandle,
	path: String,
	/// Bytes of the file in the image.
	range: Range<u64>,
}

/// The file at `path` of the disc image `image`, whose contents are `range` of the image.
pub fn disc_file(image: FileHandle, path: String, range: Range<u64>) -> FileHandle {
	FileHandle::Linked(LinkedFile::new(Arc::new(DiscFile { image, path, range })))
}

impl LinkedSource for DiscFile {
	fn name(&self) -> String {
		self.path.rsplit('/').next().unwrap_or(&self.path).to_owned()
	}

	fn location(&self) -> String {
		format!("{}/{}", self.image.name(), self.path)
	}

	fn len(&self) -> u64 {
		self.range.end - self.range.start
	}

	fn read_range(&self, range: Range<u64>) -> LinkedRead<'_> {
		let start = self.range.start + range.start;
		let end = self.range.start + range.end;
		Box::pin(async move { self.image.read_range(start..end).await })
	}
}

#[cfg(test)]
mod tests {
	use futures::executor::block_on;

	use super::*;
	use crate::io::MemoryFile;

	#[test]
	fn reads_the_file_where_it_lies_in_the_image() {
		let image = FileHandle::Memory(MemoryFile::new("game.iso", (0..=255u8).collect::<Vec<u8>>()));
		let file = disc_file(image, "media/default.xex".to_owned(), 0x10..0x20);

		assert_eq!(file.name(), "default.xex");
		assert_eq!(file.location(), "game.iso/media/default.xex");
		assert!(!file.is_writable());
		assert_eq!(block_on(file.read_all()).unwrap(), (0x10..0x20u8).collect::<Vec<u8>>());
		assert_eq!(block_on(file.read_range(4..100)).unwrap(), (0x14..0x20u8).collect::<Vec<u8>>());
	}
}
