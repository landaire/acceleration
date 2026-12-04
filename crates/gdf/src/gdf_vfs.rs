use std::fmt::Debug;
use std::io;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::ops::Range;
use std::sync::Arc;
use std::time::SystemTime;

use fskit::FileOpener;
use fskit::Metadata;
use fskit::ReadOnlyVfs;
use fskit::VfsTree;
use xenon_io::ReadAt;

use crate::error::GdfError;
use crate::volume::GdfVolume;

/// A read-only [`vfs::FileSystem`] over a GDF volume.
pub type GdfVfs<S> = ReadOnlyVfs<GdfFile, ExtentOpener<S>>;

/// Where a file's bytes are in the image. GDF stores one time, the volume's creation time,
/// which every entry reports.
#[derive(Debug, Clone)]
pub struct GdfFile {
	range: Range<u64>,
	time: Option<SystemTime>,
}

impl Metadata for GdfFile {
	fn len(&self) -> u64 {
		self.range.end - self.range.start
	}

	fn created(&self) -> Option<SystemTime> {
		self.time
	}

	fn modified(&self) -> Option<SystemTime> {
		self.time
	}
}

/// Opens a file of the volume as a reader of its range of the image.
#[derive(Debug)]
pub struct ExtentOpener<S> {
	source: Arc<S>,
}

impl<S> FileOpener<GdfFile> for ExtentOpener<S>
where
	S: ReadAt + Debug + Send + Sync + 'static,
{
	fn open(&self, file: &GdfFile) -> vfs::VfsResult<Box<dyn vfs::SeekAndRead + Send>> {
		Ok(Box::new(ExtentReader { source: Arc::clone(&self.source), range: file.range.clone(), position: 0 }))
	}
}

/// Reads a range of the image on demand.
struct ExtentReader<S> {
	source: Arc<S>,
	range: Range<u64>,
	/// Offset from the start of the range.
	position: u64,
}

impl<S> Read for ExtentReader<S>
where
	S: ReadAt,
{
	fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
		let start = self.range.start.saturating_add(self.position);
		let end = start.saturating_add(buf.len() as u64).min(self.range.end);
		if start >= end {
			return Ok(0);
		}

		let bytes = self.source.read_at(&(), start..end)?;
		let bytes = bytes.as_ref();
		buf[..bytes.len()].copy_from_slice(bytes);
		self.position += bytes.len() as u64;

		Ok(bytes.len())
	}
}

impl<S> Seek for ExtentReader<S> {
	fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
		let len = self.range.end - self.range.start;
		let target = match position {
			SeekFrom::Start(offset) => Some(offset),
			SeekFrom::End(delta) => len.checked_add_signed(delta),
			SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
		};

		let Some(target) = target else {
			return Err(io::Error::new(io::ErrorKind::InvalidInput, "seek before the start of the file"));
		};

		self.position = target;

		Ok(target)
	}
}

impl GdfVolume {
	/// A read-only VFS over the volume, reading file data from `source` on demand. Walks every
	/// directory first; see [`GdfVolume::walk`].
	pub fn vfs<S>(&self, source: Arc<S>) -> Result<GdfVfs<S>, GdfError>
	where
		S: ReadAt,
	{
		let time = self.creation_time().to_system_time();
		let mut tree = VfsTree::builder();
		for (path, entry) in self.walk(&*source)? {
			tree = if entry.is_directory() {
				tree.insert_dir(path, None)
			} else {
				tree.insert(path, GdfFile { range: self.image_range(entry.extent)?, time })
			};
		}

		Ok(ReadOnlyVfs::new(tree.build(), ExtentOpener { source }))
	}
}

#[cfg(test)]
mod tests {
	use std::io::Read;

	use vfs::VfsPath;
	use xenon_io::SliceSource;

	use super::*;
	use crate::test_image::Item;
	use crate::test_image::TestImage;

	#[test]
	fn files_read_and_seek_within_their_extent() {
		let mut image = TestImage::new();
		let media = image.directory(&[("intro.bik", Item::File(0x1001))]);
		image.root(&[("media", Item::Directory(media)), ("a.bin", Item::File(5))]);
		let bytes = image.finish();
		let source = Arc::new(SliceSource(bytes));
		let volume = GdfVolume::open(&*source, source.0.len() as u64).unwrap();
		let root = VfsPath::new(volume.vfs(Arc::clone(&source)).unwrap());

		let intro = volume.find(&*source, "media/intro.bik").unwrap();
		let mut contents = Vec::new();
		root.join("media/intro.bik").unwrap().open_file().unwrap().read_to_end(&mut contents).unwrap();
		assert_eq!(contents, vec![intro.extent.sector.0 as u8; 0x1001]);

		let mut file = root.join("a.bin").unwrap().open_file().unwrap();
		assert_eq!(file.seek(SeekFrom::End(-2)).unwrap(), 3);
		let mut tail = Vec::new();
		file.read_to_end(&mut tail).unwrap();
		assert_eq!(tail.len(), 2);
		assert!(file.seek(SeekFrom::Current(-6)).is_err());

		let mut names: Vec<String> = root.read_dir().unwrap().map(|path| path.filename()).collect();
		names.sort();
		assert_eq!(names, ["a.bin", "media"]);
		assert_eq!(root.join("media").unwrap().metadata().unwrap().file_type, vfs::VfsFileType::Directory);
	}
}
