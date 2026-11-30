use std::io::Write;
use std::marker::PhantomData;

use fskit::ReadAt;
use serde::Serialize;
use xenon_io::Access;
use xenon_io::AsyncReadAt;
use xenon_io::AsyncWriteAt;
use xenon_io::SharedBytes;
use xenon_io::WriteAt;
use xenon_io::access::ReadOnly;
use xenon_io::access::ReadWrite;

use crate::commit::SvodCommit;
use crate::commit::SvodCommitted;
use crate::commit::plan;
use crate::error::SvodError;
use crate::gdf::Extent;
use crate::gdf::GdfAttributes;
use crate::gdf::GdfVolumeDescriptor;
use crate::gdf::check_new_name;
use crate::layout::DataFileIndex;
use crate::layout::SvodLayout;
use crate::package::SvodPackage;
use crate::read::HashCache;
use crate::read::read_data;
use crate::tree::DirectoryNode;
use crate::tree::FileNode;
use crate::tree::NodeId;
use crate::tree::NodeKind;
use crate::tree::Tree;
use crate::tree::normalize;

/// The GDF file system of an SVOD package, with changes staged in memory until a commit
/// writes them to the data file.
///
/// Paths are `/`-separated from the root and match entry names without regard to case, as
/// the host paths of the package do. Reads see the staged changes. Changes need
/// [`ReadWrite`] access, from [`SvodFileSystem::into_writable`].
///
/// A commit rewrites changed files and directory tables in place when they fit in the
/// sectors they occupy and appends them to the image otherwise; see [`SvodCommit`]. Space
/// that removed or moved data leaves behind stays in the data file, unreferenced.
#[derive(Debug, Clone)]
pub struct SvodFileSystem<A: Access> {
	layout: SvodLayout,
	volume_descriptor: GdfVolumeDescriptor,
	tree: Tree,
	/// Counts the changes staged and commits applied, so a commit planned before a later
	/// change is not applied over it.
	revision: u64,
	access: PhantomData<A>,
}

impl SvodFileSystem<ReadOnly> {
	/// Reads the directory tree of the package, as [`SvodPackage::open`] does.
	pub fn open<S>(source: &S, layout: SvodLayout) -> Result<Self, SvodError>
	where
		S: ReadAt<DataFileIndex>,
	{
		let package = SvodPackage::open(source, layout)?;

		Ok(Self::from_package(&package))
	}

	/// The file system of an opened package.
	pub fn from_package(package: &SvodPackage) -> Self {
		Self {
			layout: package.layout,
			volume_descriptor: package.volume_descriptor.clone(),
			tree: Tree::from_package(package),
			revision: 0,
			access: PhantomData,
		}
	}

	pub fn into_writable(self) -> SvodFileSystem<ReadWrite> {
		let Self { layout, volume_descriptor, tree, revision, access: _ } = self;

		SvodFileSystem { layout, volume_descriptor, tree, revision, access: PhantomData }
	}
}

impl<A> SvodFileSystem<A>
where
	A: Access,
{
	/// The layout of the data file as of the last commit.
	pub fn layout(&self) -> &SvodLayout {
		&self.layout
	}

	/// The volume descriptor as of the last commit.
	pub fn volume_descriptor(&self) -> &GdfVolumeDescriptor {
		&self.volume_descriptor
	}

	/// The file or directory at `path`. The root is the empty path.
	pub fn entry(&self, path: &str) -> Result<FileSystemEntry, SvodError> {
		let id = self.tree.resolve(path)?;

		Ok(self.describe(id))
	}

	/// The entries of the directory at `path`, in directory table order.
	pub fn read_dir(&self, path: &str) -> Result<Vec<FileSystemEntry>, SvodError> {
		let id = self.tree.resolve(path)?;
		if !matches!(self.tree.node(id).kind, NodeKind::Directory(_)) {
			return Err(SvodError::NotADirectory { path: normalize(path) });
		}

		Ok(self.tree.sorted_children(id).into_iter().map(|child| self.describe(child)).collect())
	}

	/// Every file and directory below the root, each directory before its entries.
	pub fn entries(&self) -> Vec<FileSystemEntry> {
		self.tree.preorder().into_iter().map(|id| self.describe(id)).collect()
	}

	/// Bytes of the file at `path`.
	pub fn file_len(&self, path: &str) -> Result<u64, SvodError> {
		match self.contents(path)? {
			FileContents::Stored(extent) => Ok(u64::from(extent.size)),
			FileContents::Staged(contents) => Ok(contents.len() as u64),
		}
	}

	/// Where the bytes of the file at `path` are.
	pub fn contents(&self, path: &str) -> Result<FileContents, SvodError> {
		let id = self.tree.resolve(path)?;

		match &self.tree.node(id).kind {
			NodeKind::File(FileNode::Stored(extent)) => Ok(FileContents::Stored(*extent)),
			NodeKind::File(FileNode::Staged { contents, .. }) => Ok(FileContents::Staged(SharedBytes::clone(contents))),
			NodeKind::Directory(_) => Err(SvodError::NotAFile { path: normalize(path) }),
		}
	}

	/// Writes the bytes of the file at `path` to `writer`: staged contents as they are, stored
	/// contents read from `source` and checked as [`SvodPackage::extract_file`] checks them.
	pub fn read_file<S, W>(&self, source: &S, path: &str, writer: &mut W) -> Result<(), SvodError>
	where
		S: ReadAt<DataFileIndex>,
		W: Write,
	{
		let extent = match self.contents(path)? {
			FileContents::Staged(contents) => return writer.write_all(&contents).map_err(SvodError::Write),
			FileContents::Stored(extent) => extent,
		};

		if extent.size == 0 {
			return Ok(());
		}

		let start = self.layout.data_offset(extent.sector.image_offset())?;
		let mut cache = HashCache::default();
		read_data(source, &self.layout, &mut cache, start, u64::from(extent.size), |bytes| {
			writer.write_all(bytes).map_err(SvodError::Write)
		})
	}

	fn describe(&self, id: NodeId) -> FileSystemEntry {
		let node = self.tree.node(id);
		let (len, extent) = match &node.kind {
			NodeKind::File(FileNode::Stored(extent)) => (u64::from(extent.size), Some(*extent)),
			NodeKind::File(FileNode::Staged { contents, .. }) => (contents.len() as u64, None),
			NodeKind::Directory(directory) => (0, directory.stored.as_ref().map(|stored| stored.extent)),
		};

		FileSystemEntry { path: self.tree.path(id), attributes: node.attributes, len, extent }
	}
}

impl SvodFileSystem<ReadWrite> {
	/// Creates an empty directory at `path`, whose parent must exist.
	pub fn create_dir(&mut self, path: &str) -> Result<(), SvodError> {
		let (parent, name) = self.tree.resolve_parent(path)?;
		if self.tree.child(parent, name).is_some() {
			return Err(SvodError::AlreadyExists { path: normalize(path) });
		}

		check_new_name(&normalize(path), name)?;

		let kind = NodeKind::Directory(DirectoryNode { children: Vec::new(), stored: None });
		self.tree.insert(parent, name.to_owned(), GdfAttributes::DIRECTORY, kind);
		self.revision += 1;

		Ok(())
	}

	/// Creates the file at `path`, or replaces the contents of the file there.
	pub fn write_file(&mut self, path: &str, contents: SharedBytes) -> Result<(), SvodError> {
		let size = contents.len() as u64;
		if size > u64::from(u32::MAX) {
			return Err(SvodError::FileTooLarge { path: normalize(path), size, limit: u64::from(u32::MAX) });
		}

		let (parent, name) = self.tree.resolve_parent(path)?;
		let Some(existing) = self.tree.child(parent, name) else {
			check_new_name(&normalize(path), name)?;

			let kind = NodeKind::File(FileNode::Staged { contents, previous: None });
			self.tree.insert(parent, name.to_owned(), GdfAttributes::ARCHIVE, kind);
			self.revision += 1;

			return Ok(());
		};

		let NodeKind::File(file) = &mut self.tree.node_mut(existing).kind else {
			return Err(SvodError::NotAFile { path: normalize(path) });
		};
		*file = FileNode::Staged { contents, previous: file.stored_extent() };
		self.revision += 1;

		Ok(())
	}

	/// Removes the file or empty directory at `path`.
	pub fn remove(&mut self, path: &str) -> Result<(), SvodError> {
		let id = self.tree.resolve(path)?;
		if id == Tree::ROOT {
			return Err(SvodError::RootPath { path: path.to_owned() });
		}

		if let NodeKind::Directory(directory) = &self.tree.node(id).kind
			&& !directory.children.is_empty()
		{
			return Err(SvodError::DirectoryNotEmpty { path: normalize(path) });
		}

		self.tree.remove(id);
		self.revision += 1;

		Ok(())
	}

	/// Moves the file or directory at `from` to `to`, whose parent must exist and which must
	/// not exist unless it names `from` itself, as a change of case does. The moved data stays
	/// where it is; only the directory tables change.
	pub fn rename(&mut self, from: &str, to: &str) -> Result<(), SvodError> {
		let id = self.tree.resolve(from)?;
		if id == Tree::ROOT {
			return Err(SvodError::RootPath { path: from.to_owned() });
		}

		let (parent, name) = self.tree.resolve_parent(to)?;
		if self.tree.child(parent, name).is_some_and(|existing| existing != id) {
			return Err(SvodError::AlreadyExists { path: normalize(to) });
		}

		if self.tree.is_within(parent, id) {
			return Err(SvodError::MoveIntoItself { from: normalize(from), to: normalize(to) });
		}

		check_new_name(&normalize(to), name)?;

		self.tree.reattach(id, parent, name.to_owned());
		self.revision += 1;

		Ok(())
	}

	/// A machine that writes the staged changes to the data file; see [`SvodCommit`]. Driving
	/// it leaves this file system as it is; pass its [`SvodCommitted`] to
	/// [`SvodFileSystem::apply_commit`] to read the committed image. A change the image cannot
	/// hold fails the machine's first step.
	pub fn committer(&self) -> SvodCommit {
		match plan(&self.layout, &self.volume_descriptor, &self.tree, self.revision) {
			Ok(commit) => commit,
			Err(error) => SvodCommit::failed(error),
		}
	}

	/// Makes the state a finished commit wrote current: the file system then reads the
	/// committed image, with nothing staged.
	///
	/// The commit must come from [`SvodFileSystem::committer`] of this file system, with no
	/// change staged or committed since; otherwise the staged changes would be lost, so it is
	/// refused.
	pub fn apply_commit(&mut self, committed: &SvodCommitted) -> Result<(), SvodError> {
		let planned = committed.planned_from;
		if planned.root_hash != self.layout.root_hash() || planned.revision != self.revision {
			return Err(SvodError::StaleCommit {
				planned_root_hash: planned.root_hash,
				root_hash: self.layout.root_hash(),
				planned_revision: planned.revision,
				revision: self.revision,
			});
		}

		self.layout = SvodLayout::new(committed.volume)?.with_verification(self.layout.verification());
		self.tree = committed.tree.clone();
		self.volume_descriptor = committed.volume_descriptor.clone();
		self.revision += 1;

		Ok(())
	}

	/// Writes the staged changes to `data_file`, the data file this file system was opened
	/// from, and applies the commit; [`SvodCommitted::volume`] holds the fields the XContent
	/// header must store.
	///
	/// A failed commit leaves the staged changes in place but may have written part of them;
	/// reopen the package before trusting the data file again.
	pub fn commit<S>(&mut self, data_file: &S) -> Result<SvodCommitted, SvodError>
	where
		S: ReadAt + WriteAt,
	{
		let committed = xenon_io::drive_write(self.committer(), data_file)?;
		self.apply_commit(&committed)?;

		Ok(committed)
	}

	/// The async form of [`SvodFileSystem::commit`].
	pub async fn commit_async<S>(&mut self, data_file: &S) -> Result<SvodCommitted, SvodError>
	where
		S: AsyncReadAt + AsyncWriteAt,
	{
		let committed = xenon_io::drive_write_async(self.committer(), data_file).await?;
		self.apply_commit(&committed)?;

		Ok(committed)
	}
}

/// A file or directory of an [`SvodFileSystem`], as the staged changes leave it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileSystemEntry {
	/// Path from the root, joined by `/`.
	pub path: String,
	pub attributes: GdfAttributes,
	/// Bytes of a file; 0 for a directory.
	pub len: u64,
	/// Where the image stores the file or directory table, or `None` for staged file contents
	/// and for a directory created since the last commit.
	pub extent: Option<Extent>,
}

impl FileSystemEntry {
	pub fn is_directory(&self) -> bool {
		self.attributes.is_directory()
	}
}

/// Where the bytes of a file are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileContents {
	/// In the image, read with hash checks.
	Stored(Extent),
	/// Staged in memory until the next commit.
	Staged(SharedBytes),
}

#[cfg(test)]
mod tests;
