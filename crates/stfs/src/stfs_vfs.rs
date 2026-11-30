//! [`vfs::FileSystem`] over an [`StfsFileSystem`].
//!
//! With [`ReadOnly`] access every change fails with `NotSupported`. With [`ReadWrite`] access
//! changes are staged in the shared file system: a file written through [`FileSystem::create_file`]
//! or [`FileSystem::append_file`] is staged when its writer is flushed or dropped. Commit the
//! staged changes through [`StfsVfs::filesystem`].

use std::fmt::Debug;
use std::io;
use std::io::Cursor;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::sync::Arc;
use std::sync::PoisonError;
use std::sync::RwLock;
use std::sync::RwLockReadGuard;
use std::sync::RwLockWriteGuard;

use vfs::FileSystem;
use vfs::VfsError;
use vfs::VfsFileType;
use vfs::VfsMetadata;
use vfs::VfsResult;
use vfs::error::VfsErrorKind;
use xenon_io::SharedBytes;
use xenon_io::access::Access;
use xenon_io::access::ReadOnly;
use xenon_io::access::ReadWrite;

use crate::error::StfsError;
use crate::fs::EntryKind;
use crate::fs::StfsFileSystem;
use crate::io::ReadAt;

/// A file system shared between a [`StfsVfs`] and its owner.
pub type SharedStfsFileSystem<A> = Arc<RwLock<StfsFileSystem<A>>>;

#[derive(Debug)]
pub struct StfsVfs<S, A: Access> {
	source: Arc<S>,
	filesystem: SharedStfsFileSystem<A>,
}

impl<S, A: Access> Clone for StfsVfs<S, A> {
	fn clone(&self) -> Self {
		Self { source: Arc::clone(&self.source), filesystem: Arc::clone(&self.filesystem) }
	}
}

impl<S, A: Access> StfsVfs<S, A> {
	pub fn new(source: S, filesystem: StfsFileSystem<A>) -> Self {
		Self::from_shared(Arc::new(source), Arc::new(RwLock::new(filesystem)))
	}

	pub fn from_shared(source: Arc<S>, filesystem: SharedStfsFileSystem<A>) -> Self {
		Self { source, filesystem }
	}

	pub fn source(&self) -> &Arc<S> {
		&self.source
	}

	/// The file system the VFS reads and changes, for a commit.
	pub fn filesystem(&self) -> &SharedStfsFileSystem<A> {
		&self.filesystem
	}

	fn read(&self) -> RwLockReadGuard<'_, StfsFileSystem<A>> {
		self.filesystem.read().unwrap_or_else(PoisonError::into_inner)
	}
}

/// The changes a VFS can make with access `Self`.
pub trait VfsAccess: Access {
	fn create_dir(filesystem: &SharedStfsFileSystem<Self>, path: &str) -> VfsResult<()>;

	fn write_file(filesystem: &SharedStfsFileSystem<Self>, path: &str, contents: SharedBytes) -> VfsResult<()>;

	fn remove(filesystem: &SharedStfsFileSystem<Self>, path: &str) -> VfsResult<()>;

	fn rename(filesystem: &SharedStfsFileSystem<Self>, from: &str, to: &str) -> VfsResult<()>;
}

impl VfsAccess for ReadOnly {
	fn create_dir(_filesystem: &SharedStfsFileSystem<Self>, _path: &str) -> VfsResult<()> {
		Err(VfsErrorKind::NotSupported.into())
	}

	fn write_file(_filesystem: &SharedStfsFileSystem<Self>, _path: &str, _contents: SharedBytes) -> VfsResult<()> {
		Err(VfsErrorKind::NotSupported.into())
	}

	fn remove(_filesystem: &SharedStfsFileSystem<Self>, _path: &str) -> VfsResult<()> {
		Err(VfsErrorKind::NotSupported.into())
	}

	fn rename(_filesystem: &SharedStfsFileSystem<Self>, _from: &str, _to: &str) -> VfsResult<()> {
		Err(VfsErrorKind::NotSupported.into())
	}
}

impl VfsAccess for ReadWrite {
	fn create_dir(filesystem: &SharedStfsFileSystem<Self>, path: &str) -> VfsResult<()> {
		write(filesystem).create_dir(path).map_err(vfs_error)
	}

	fn write_file(filesystem: &SharedStfsFileSystem<Self>, path: &str, contents: SharedBytes) -> VfsResult<()> {
		write(filesystem).write_file(path, contents).map_err(vfs_error)
	}

	fn remove(filesystem: &SharedStfsFileSystem<Self>, path: &str) -> VfsResult<()> {
		write(filesystem).remove(path).map_err(vfs_error)
	}

	fn rename(filesystem: &SharedStfsFileSystem<Self>, from: &str, to: &str) -> VfsResult<()> {
		write(filesystem).rename(from, to).map_err(vfs_error)
	}
}

fn write<A: Access>(filesystem: &SharedStfsFileSystem<A>) -> RwLockWriteGuard<'_, StfsFileSystem<A>> {
	filesystem.write().unwrap_or_else(PoisonError::into_inner)
}

fn vfs_error(error: StfsError) -> VfsError {
	let kind = match error {
		StfsError::NotFound { .. } => VfsErrorKind::FileNotFound,
		StfsError::AlreadyExists { .. } => VfsErrorKind::FileExists,
		StfsError::InvalidName { .. } | StfsError::RootDirectory { .. } => VfsErrorKind::InvalidPath,
		error => VfsErrorKind::IoError(io::Error::other(error)),
	};

	kind.into()
}

impl<S, A> StfsVfs<S, A>
where
	S: ReadAt,
	A: VfsAccess,
{
	fn kind(&self, path: &str) -> VfsResult<EntryKind> {
		Ok(self.read().metadata(path).map_err(vfs_error)?.kind)
	}

	fn contents(&self, path: &str) -> VfsResult<Vec<u8>> {
		self.read().read_file(&*self.source, path).map_err(vfs_error)
	}

	/// A writer that stages its bytes at `path` once they change, starting from `initial`.
	fn writer(&self, path: &str, initial: Vec<u8>) -> VfsResult<StagedWriter<A>> {
		if !A::WRITABLE {
			return Err(VfsErrorKind::NotSupported.into());
		}

		let mut buffer = Cursor::new(initial);
		buffer.seek(SeekFrom::End(0)).map_err(VfsError::from)?;

		Ok(StagedWriter { filesystem: Arc::clone(&self.filesystem), path: path.to_owned(), buffer, dirty: false })
	}

	fn remove_kind(&self, path: &str, expected: EntryKind) -> VfsResult<()> {
		if self.kind(path)? != expected {
			return Err(VfsErrorKind::Other(format!("{path} is not a {expected:?}")).into());
		}

		A::remove(&self.filesystem, path)
	}

	fn move_kind(&self, from: &str, to: &str, expected: EntryKind) -> VfsResult<()> {
		if self.kind(from)? != expected {
			return Err(VfsErrorKind::Other(format!("{from} is not a {expected:?}")).into());
		}

		A::rename(&self.filesystem, from, to)
	}
}

impl<S, A> FileSystem for StfsVfs<S, A>
where
	S: ReadAt + Debug + Send + Sync + 'static,
	A: VfsAccess,
{
	fn read_dir(&self, path: &str) -> VfsResult<Box<dyn Iterator<Item = String> + Send>> {
		let names = self.read().read_dir(path).map_err(vfs_error)?;

		Ok(Box::new(names.into_iter()))
	}

	fn create_dir(&self, path: &str) -> VfsResult<()> {
		A::create_dir(&self.filesystem, path)
	}

	fn open_file(&self, path: &str) -> VfsResult<Box<dyn vfs::SeekAndRead + Send>> {
		Ok(Box::new(Cursor::new(self.contents(path)?)))
	}

	fn create_file(&self, path: &str) -> VfsResult<Box<dyn vfs::SeekAndWrite + Send>> {
		// The file exists, empty, as soon as it is created.
		A::write_file(&self.filesystem, path, SharedBytes::from(Vec::new()))?;

		Ok(Box::new(self.writer(path, Vec::new())?))
	}

	fn append_file(&self, path: &str) -> VfsResult<Box<dyn vfs::SeekAndWrite + Send>> {
		let contents = self.contents(path)?;

		Ok(Box::new(self.writer(path, contents)?))
	}

	fn metadata(&self, path: &str) -> VfsResult<VfsMetadata> {
		let metadata = self.read().metadata(path).map_err(vfs_error)?;
		let file_type = match metadata.kind {
			EntryKind::File => VfsFileType::File,
			EntryKind::Directory => VfsFileType::Directory,
		};

		Ok(VfsMetadata { file_type, len: metadata.len, created: None, modified: None, accessed: None })
	}

	fn exists(&self, path: &str) -> VfsResult<bool> {
		Ok(self.read().exists(path))
	}

	fn remove_file(&self, path: &str) -> VfsResult<()> {
		self.remove_kind(path, EntryKind::File)
	}

	fn remove_dir(&self, path: &str) -> VfsResult<()> {
		self.remove_kind(path, EntryKind::Directory)
	}

	fn copy_file(&self, src: &str, dest: &str) -> VfsResult<()> {
		if !A::WRITABLE {
			return Err(VfsErrorKind::NotSupported.into());
		}
		if self.read().exists(dest) {
			return Err(VfsErrorKind::FileExists.into());
		}

		A::write_file(&self.filesystem, dest, SharedBytes::from(self.contents(src)?))
	}

	fn move_file(&self, src: &str, dest: &str) -> VfsResult<()> {
		self.move_kind(src, dest, EntryKind::File)
	}

	fn move_dir(&self, src: &str, dest: &str) -> VfsResult<()> {
		self.move_kind(src, dest, EntryKind::Directory)
	}
}

/// Buffers a file's new contents and stages them on flush and on drop.
struct StagedWriter<A: VfsAccess> {
	filesystem: SharedStfsFileSystem<A>,
	path: String,
	buffer: Cursor<Vec<u8>>,
	dirty: bool,
}

impl<A: VfsAccess> StagedWriter<A> {
	fn stage(&mut self) -> io::Result<()> {
		if !self.dirty {
			return Ok(());
		}

		let contents = SharedBytes::from(self.buffer.get_ref().clone());
		A::write_file(&self.filesystem, &self.path, contents).map_err(io::Error::other)?;
		self.dirty = false;

		Ok(())
	}
}

impl<A: VfsAccess> Write for StagedWriter<A> {
	fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
		self.dirty = true;
		self.buffer.write(bytes)
	}

	fn flush(&mut self) -> io::Result<()> {
		self.stage()
	}
}

impl<A: VfsAccess> Seek for StagedWriter<A> {
	fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
		self.buffer.seek(position)
	}
}

impl<A: VfsAccess> Drop for StagedWriter<A> {
	fn drop(&mut self) {
		// A writer cannot report a failure from drop; flush to see it. The entry exists since the
		// writer was opened, so staging fails only if it was moved or removed meanwhile.
		let _ = self.stage();
	}
}

#[cfg(feature = "async-vfs")]
const _: () = {
	use std::pin::Pin;
	use std::task::Context;
	use std::task::Poll;

	use async_trait::async_trait;
	use futures::io::AsyncWrite;
	use vfs::async_vfs::AsyncFileSystem;

	/// The async form of [`StagedWriter`]; the buffer is in memory, so every poll completes.
	struct AsyncStagedWriter<A: VfsAccess>(StagedWriter<A>);

	impl<A: VfsAccess> AsyncWrite for AsyncStagedWriter<A> {
		fn poll_write(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
			Poll::Ready(self.0.write(bytes))
		}

		fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
			Poll::Ready(self.0.stage())
		}

		fn poll_close(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
			Poll::Ready(self.0.stage())
		}
	}

	#[async_trait]
	impl<S, A> AsyncFileSystem for StfsVfs<S, A>
	where
		S: ReadAt + Debug + Send + Sync + 'static,
		A: VfsAccess,
	{
		async fn read_dir(&self, path: &str) -> VfsResult<Box<dyn Unpin + futures::Stream<Item = String> + Send>> {
			let names = self.read().read_dir(path).map_err(vfs_error)?;
			Ok(Box::new(futures::stream::iter(names)))
		}

		async fn create_dir(&self, path: &str) -> VfsResult<()> {
			A::create_dir(&self.filesystem, path)
		}

		async fn open_file(&self, path: &str) -> VfsResult<Box<dyn vfs::async_vfs::SeekAndRead + Send + Unpin>> {
			Ok(Box::new(futures::io::Cursor::new(self.contents(path)?)))
		}

		async fn create_file(&self, path: &str) -> VfsResult<Box<dyn AsyncWrite + Send + Unpin>> {
			A::write_file(&self.filesystem, path, SharedBytes::from(Vec::new()))?;
			Ok(Box::new(AsyncStagedWriter(self.writer(path, Vec::new())?)))
		}

		async fn append_file(&self, path: &str) -> VfsResult<Box<dyn AsyncWrite + Send + Unpin>> {
			let contents = self.contents(path)?;
			Ok(Box::new(AsyncStagedWriter(self.writer(path, contents)?)))
		}

		async fn metadata(&self, path: &str) -> VfsResult<VfsMetadata> {
			FileSystem::metadata(self, path)
		}

		async fn exists(&self, path: &str) -> VfsResult<bool> {
			Ok(self.read().exists(path))
		}

		async fn remove_file(&self, path: &str) -> VfsResult<()> {
			self.remove_kind(path, EntryKind::File)
		}

		async fn remove_dir(&self, path: &str) -> VfsResult<()> {
			self.remove_kind(path, EntryKind::Directory)
		}

		async fn copy_file(&self, src: &str, dest: &str) -> VfsResult<()> {
			FileSystem::copy_file(self, src, dest)
		}

		async fn move_file(&self, src: &str, dest: &str) -> VfsResult<()> {
			self.move_kind(src, dest, EntryKind::File)
		}

		async fn move_dir(&self, src: &str, dest: &str) -> VfsResult<()> {
			self.move_kind(src, dest, EntryKind::Directory)
		}
	}
};
