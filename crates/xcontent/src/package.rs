//! An XContent package that can be read and, with [`ReadWrite`] access, changed and committed.
//!
//! A [`Package`] pairs the header, edited as a [`HeaderImage`], with the file system of its
//! volume, an [`StfsFileSystem`] or an [`SvodFileSystem`]. Opened from an existing package, it
//! inherits every header field and file; [`Package::new`] starts an STFS package from the
//! fields every package needs. Changes are staged in memory until a commit writes them in
//! place: the volume first, then the header with the new volume descriptor, content ID and
//! signature. Only bytes that change are written.
//!
//! An STFS package's volume format is chosen with [`Package::set_format`]. The default,
//! [`StfsFormatChoice::Auto`], follows the signer. A commit that changes the format writes the
//! staged changes, then lays the volume out again, which rewrites it whole; see
//! [`stfs::relayout`].
//!
//! Commits are sans-io [`WriteMachine`]s. [`Package::commit`] drives one against a source that
//! is both [`ReadAt`] and [`WriteAt`], such as [`xenon_io::FileSource`]; to write a new file
//! from an existing package, copy the package first and commit to the copy.

use std::collections::VecDeque;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::PoisonError;
use std::sync::RwLock;
use std::sync::RwLockReadGuard;
use std::sync::RwLockWriteGuard;

use stfs::OpenVolume;
use stfs::StfsCommit;
use stfs::StfsCommitted;
use stfs::StfsFileSystem;
use stfs::StfsFormat;
use stfs::StfsRelayout;
use stfs::StfsVolumeDescriptor;
use stfs::stfs_vfs::StfsVfs;
use svod::DataFileIndex;
use svod::SvodCommit;
use svod::SvodCommitted;
use svod::SvodFileSystem;
use svod::SvodLayout;
use svod::SvodVolume;
use svod::svod_vfs::SvodVfs;
use xecrypt::XContentSignatureType;
use xenon_io::AsyncReadAt;
use xenon_io::Effect;
use xenon_io::Machine;
use xenon_io::ReadAt;
use xenon_io::Step;
use xenon_io::WriteAt;
use xenon_io::WriteMachine;
use xenon_io::access::Access;
use xenon_io::access::ReadOnly;
use xenon_io::access::ReadWrite;
use xenon_types::ContentId;

use crate::error::XContentError;
use crate::header::HeaderImage;
use crate::header::RequiredMetadata;
use crate::header::TitleUpdateMetadata;
use crate::header::changed_ranges;
use crate::header::offsets;
use crate::parse::FileSystem;
use crate::parse::FileSystemKind;
use crate::parse::XContentHeader;
use crate::sign::PackageSigner;

mod sealed {
	pub trait Sealed {}
}

/// The file system an XContent package stores: [`Stfs`] or [`Svod`].
pub trait VolumeKind: sealed::Sealed + 'static {
	type FileSystem<A: Access>: std::fmt::Debug + Send + Sync;
	/// How the next commit lays out the volume.
	type Layout: std::fmt::Debug + Default;
	const KIND: FileSystemKind;
}

/// A package whose STFS volume follows its header in the same file.
#[derive(Debug)]
pub struct Stfs;

/// A package whose SVOD volume is in a separate data file.
#[derive(Debug)]
pub struct Svod;

impl sealed::Sealed for Stfs {}

impl VolumeKind for Stfs {
	type FileSystem<A: Access> = StfsFileSystem<A>;
	type Layout = StfsLayout;
	const KIND: FileSystemKind = FileSystemKind::Stfs;
}

impl sealed::Sealed for Svod {}

impl VolumeKind for Svod {
	type FileSystem<A: Access> = SvodFileSystem<A>;
	type Layout = ();
	const KIND: FileSystemKind = FileSystemKind::Svod;
}

/// How the next commit lays out an STFS volume.
#[derive(Debug, Default, Clone, Copy)]
pub struct StfsLayout {
	pub format: StfsFormatChoice,
	/// Drop the free blocks of a read-only volume.
	pub compact: bool,
}

/// The format the next commit gives an STFS volume.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum StfsFormatChoice {
	/// The format of the signer: read-write for CON, read-only for LIVE and PIRS. Only a console
	/// changes a package, and it signs only CON packages. Committing an existing package with a
	/// signer of the other kind changes its format.
	#[default]
	Auto,
	Explicit(StfsFormat),
}

/// A file system shared between a package and the VFS views of it.
pub type SharedFileSystem<V, A> = Arc<RwLock<<V as VolumeKind>::FileSystem<A>>>;

/// An XContent package; see the module documentation.
#[derive(Debug)]
pub struct Package<V: VolumeKind, A: Access> {
	header: HeaderImage,
	/// The header as the package stores it, or `None` for a new package not yet written.
	stored_header: Option<HeaderImage>,
	filesystem: SharedFileSystem<V, A>,
	layout: V::Layout,
	kind: PhantomData<V>,
}

/// What a commit wrote.
#[derive(Debug, Clone)]
pub struct CommittedPackage {
	pub content_id: ContentId,
	pub signature_type: XContentSignatureType,
	/// The header as written.
	pub header: HeaderImage,
	pub volume: CommittedVolume,
	/// The volume was laid out again, in another format or compacted, which rewrote it whole.
	pub relaid_out: bool,
}

#[derive(Debug, Clone)]
pub enum CommittedVolume {
	Stfs(StfsCommitted),
	Svod(SvodCommitted),
}

impl<V: VolumeKind, A: Access> Package<V, A> {
	fn from_parts(header: HeaderImage, stored_header: Option<HeaderImage>, filesystem: V::FileSystem<A>) -> Self {
		Self {
			header,
			stored_header,
			filesystem: Arc::new(RwLock::new(filesystem)),
			layout: V::Layout::default(),
			kind: PhantomData,
		}
	}

	/// The header, with any staged edits.
	pub fn header(&self) -> &HeaderImage {
		&self.header
	}

	/// The parsed header, with any staged edits. A new package's header has no magic until
	/// its first commit, so it does not parse.
	pub fn parsed_header(&self) -> Result<XContentHeader, XContentError> {
		self.header.header()
	}

	pub fn filesystem(&self) -> RwLockReadGuard<'_, V::FileSystem<A>> {
		self.filesystem.read().unwrap_or_else(PoisonError::into_inner)
	}

	/// The file system, shared with VFS views of the package.
	pub fn shared_filesystem(&self) -> &SharedFileSystem<V, A> {
		&self.filesystem
	}

	/// The file system on its own, or a copy of it while a VFS view still shares it.
	fn take_filesystem(self) -> V::FileSystem<A>
	where
		V::FileSystem<A>: Clone,
	{
		match Arc::try_unwrap(self.filesystem) {
			Ok(lock) => lock.into_inner().unwrap_or_else(PoisonError::into_inner),
			Err(shared) => shared.read().unwrap_or_else(PoisonError::into_inner).clone(),
		}
	}
}

impl<V: VolumeKind> Package<V, ReadWrite> {
	/// The header, to edit fields before the next commit.
	pub fn header_mut(&mut self) -> &mut HeaderImage {
		&mut self.header
	}

	pub fn filesystem_mut(&mut self) -> RwLockWriteGuard<'_, V::FileSystem<ReadWrite>> {
		self.filesystem.write().unwrap_or_else(PoisonError::into_inner)
	}
}

impl Package<Stfs, ReadOnly> {
	/// Opens the STFS package `source`.
	pub fn open_stfs<S>(source: &S) -> Result<Self, XContentError>
	where
		S: ReadAt,
	{
		xenon_io::drive(OpenStfsPackage::new(), source)
	}

	pub async fn open_stfs_async<S>(source: &S) -> Result<Self, XContentError>
	where
		S: AsyncReadAt,
	{
		xenon_io::drive_async(OpenStfsPackage::new(), source).await
	}

	pub fn into_writable(self) -> Package<Stfs, ReadWrite> {
		let header = self.header.clone();
		let stored_header = self.stored_header.clone();
		Package::from_parts(header, stored_header, self.take_filesystem().into_writable())
	}
}

impl<A: Access> Package<Stfs, A> {
	/// Checks the committed volume of `source` against its hash tree; see
	/// [`StfsFileSystem::verify`].
	pub fn verify<S>(&self, source: &S) -> Result<(), XContentError>
	where
		S: ReadAt,
	{
		Ok(self.filesystem().verify(source)?)
	}

	/// A VFS over the package's file system, which reads unchanged files from `source`.
	pub fn vfs<S>(&self, source: Arc<S>) -> StfsVfs<S, A> {
		StfsVfs::from_shared(source, Arc::clone(&self.filesystem))
	}
}

impl Package<Stfs, ReadWrite> {
	/// A new STFS package with `required` set and an empty volume, whose format the first
	/// commit sets.
	pub fn new(required: &RequiredMetadata) -> Result<Self, XContentError> {
		Ok(Self::with_empty_volume(HeaderImage::new(required, FileSystemKind::Stfs)?))
	}

	/// A new title update with an empty volume, as [`Package::new`] makes other packages.
	pub fn new_title_update(update: &TitleUpdateMetadata) -> Result<Self, XContentError> {
		Ok(Self::with_empty_volume(HeaderImage::new_title_update(update)?))
	}

	fn with_empty_volume(header: HeaderImage) -> Self {
		// An empty volume takes its format at the first commit without moving any block.
		let filesystem = StfsFileSystem::new(StfsFormat::ReadOnly, header.data_start_offset());

		Self::from_parts(header, None, filesystem)
	}

	pub fn layout(&self) -> StfsLayout {
		self.layout
	}

	/// The format of the volume after the next commit.
	pub fn set_format(&mut self, format: StfsFormatChoice) {
		self.layout.format = format;
	}

	/// Whether the next commit drops the free blocks of the volume, which must then be
	/// read-only. Compacting rewrites the volume whole.
	pub fn set_compact(&mut self, compact: bool) {
		self.layout.compact = compact;
	}

	/// A machine that writes the staged changes and the signed header to the package. When
	/// [`Package::layout`] calls for another format, or compaction, the volume is laid out again
	/// after the staged changes are written; see [`stfs::relayout`].
	pub fn committer(&self, signer: &PackageSigner) -> Result<StfsPackageCommit, XContentError> {
		let format = match self.layout.format {
			StfsFormatChoice::Explicit(format) => format,
			StfsFormatChoice::Auto => match signer {
				PackageSigner::Console(_) => StfsFormat::ReadWrite,
				PackageSigner::Live(_) | PackageSigner::Pirs(_) => StfsFormat::ReadOnly,
			},
		};
		if self.layout.compact && format == StfsFormat::ReadWrite {
			return Err(XContentError::CompactReadWrite);
		}

		let guard = self.filesystem();
		let previous_volume_len = guard.volume_len();
		// A volume without blocks takes its format before the commit lays out any.
		let mut reformatted = None;
		if previous_volume_len == 0 && guard.format() != format {
			let mut empty = guard.clone();
			empty.set_empty_format(format)?;
			reformatted = Some(empty);
		}
		let filesystem = reformatted.as_ref().unwrap_or(&*guard);
		let relayout = (filesystem.format() != format || self.layout.compact).then_some(Relayout {
			format,
			compact: self.layout.compact,
			filesystem: None,
		});
		// A relayout may follow the commit, so everything it checks is checked before the commit
		// writes.
		let stage = match relayout {
			Some(_) => Stage::Check(Box::new(filesystem.relayout_checker(format))),
			None => Stage::Volume(Box::new(filesystem.committer())),
		};

		Ok(StfsPackageCommit {
			stage,
			relayout,
			previous_volume_len,
			relaid_out: false,
			header: self.header.clone(),
			stored_header: self.stored_header.clone(),
			signer: signer.clone(),
		})
	}

	/// Makes what a [`StfsPackageCommit`] wrote the package's committed state.
	pub fn apply_commit(&mut self, committed: &CommittedPackage) {
		let CommittedVolume::Stfs(volume) = &committed.volume else {
			panic!("an STFS package was given the commit of an SVOD volume");
		};
		self.filesystem_mut().apply_commit(volume);
		self.header = committed.header.clone();
		self.stored_header = Some(committed.header.clone());
		self.layout.compact = false;
	}

	/// Writes the staged changes to `source`, the package, signed by `signer`.
	pub fn commit<S>(&mut self, source: &S, signer: &PackageSigner) -> Result<CommittedPackage, XContentError>
	where
		S: ReadAt + WriteAt,
	{
		let committed = xenon_io::drive_write(self.committer(signer)?, source)?;
		self.apply_commit(&committed);

		Ok(committed)
	}

	pub async fn commit_async<S>(
		&mut self,
		source: &S,
		signer: &PackageSigner,
	) -> Result<CommittedPackage, XContentError>
	where
		S: xenon_io::AsyncReadAt + xenon_io::AsyncWriteAt,
	{
		let committed = xenon_io::drive_write_async(self.committer(signer)?, source).await?;
		self.apply_commit(&committed);

		Ok(committed)
	}
}

impl Package<Svod, ReadOnly> {
	/// Opens the SVOD package whose header file is `header` and whose data files `data` reads.
	pub fn open_svod<H, D>(header: &H, data: &D) -> Result<Self, XContentError>
	where
		H: ReadAt,
		D: ReadAt<DataFileIndex>,
	{
		let image = xenon_io::drive(ReadHeader::new(), header)?;
		let parsed = image.header()?;
		let FileSystem::Svod(descriptor) = &parsed.metadata.volume_descriptor else {
			return Err(XContentError::WrongVolume {
				expected: FileSystemKind::Svod,
				found: parsed.metadata.volume_kind,
			});
		};
		let volume = SvodVolume {
			flags: svod::SvodFlags(descriptor.flags),
			data_block_count: descriptor.data_block_count,
			data_block_offset: descriptor.data_block_offset,
			data_file_count: parsed.metadata.data_file_count,
			data_file_combined_size: parsed.metadata.data_file_combined_size,
			root_hash: svod::Sha1Digest(descriptor.root_hash),
		};
		let filesystem = SvodFileSystem::open(data, SvodLayout::new(volume)?)?;

		Ok(Self::from_parts(image.clone(), Some(image), filesystem))
	}

	pub fn into_writable(self) -> Package<Svod, ReadWrite> {
		let header = self.header.clone();
		let stored_header = self.stored_header.clone();
		Package::from_parts(header, stored_header, self.take_filesystem().into_writable())
	}
}

impl<A: Access> Package<Svod, A> {
	/// A VFS over the package's file system, which reads unchanged files from `data`.
	pub fn vfs<S>(&self, data: Arc<S>) -> SvodVfs<S, A> {
		SvodVfs::from_shared(data, Arc::clone(&self.filesystem))
	}
}

impl Package<Svod, ReadWrite> {
	/// A machine that writes the staged changes to the data file. Its output goes to
	/// [`Package::header_committer`].
	pub fn data_committer(&self) -> SvodCommit {
		self.filesystem().committer()
	}

	/// A machine that writes the header for the volume a [`Package::data_committer`] wrote,
	/// signed by `signer`, to the header file.
	pub fn header_committer(
		&self,
		volume: &SvodCommitted,
		signer: &PackageSigner,
	) -> Result<HeaderCommit, XContentError> {
		let mut header = self.header.clone();
		set_svod_volume(&mut header, &volume.volume);
		let content_id = header.sign(signer)?;
		let committed = CommittedPackage {
			content_id,
			signature_type: signer.signature_type(),
			header,
			volume: CommittedVolume::Svod(volume.clone()),
			relaid_out: false,
		};

		Ok(HeaderCommit::new(self.stored_header.as_ref(), committed))
	}

	/// Makes what the data and header machines wrote the package's committed state.
	pub fn apply_commit(&mut self, committed: &CommittedPackage) -> Result<(), XContentError> {
		let CommittedVolume::Svod(volume) = &committed.volume else {
			panic!("an SVOD package was given the commit of an STFS volume");
		};
		self.filesystem_mut().apply_commit(volume)?;
		self.header = committed.header.clone();
		self.stored_header = Some(committed.header.clone());

		Ok(())
	}

	/// Writes the staged changes to `data_file`, then the header signed by `signer` to
	/// `header_file`.
	pub fn commit<H, D>(
		&mut self,
		header_file: &H,
		data_file: &D,
		signer: &PackageSigner,
	) -> Result<CommittedPackage, XContentError>
	where
		H: ReadAt + WriteAt,
		D: ReadAt + WriteAt,
	{
		let volume = xenon_io::drive_write(self.data_committer(), data_file)?;
		let committed = xenon_io::drive_write(self.header_committer(&volume, signer)?, header_file)?;
		self.apply_commit(&committed)?;

		Ok(committed)
	}
}

/// Writes a package's volume, then its signed header; see [`Package::committer`].
#[derive(Debug)]
pub struct StfsPackageCommit {
	stage: Stage,
	/// The relayout that may follow the volume commit.
	relayout: Option<Relayout>,
	/// The volume length before the commit, which the content size tracks when it equals it.
	previous_volume_len: u64,
	relaid_out: bool,
	header: HeaderImage,
	stored_header: Option<HeaderImage>,
	signer: PackageSigner,
}

/// A relayout to run once the staged changes are committed, if the committed volume needs it.
#[derive(Debug)]
struct Relayout {
	format: StfsFormat,
	compact: bool,
	/// The file system before the volume commit, once checked.
	filesystem: Option<Box<StfsFileSystem<ReadWrite>>>,
}

#[derive(Debug)]
enum Stage {
	Check(Box<StfsRelayout>),
	Volume(Box<StfsCommit>),
	Relayout(Box<StfsRelayout>),
	Header(Box<HeaderCommit>),
}

impl StfsPackageCommit {
	/// The header for the volume `committed` describes, signed.
	fn header_commit(&self, committed: StfsCommitted) -> Result<HeaderCommit, XContentError> {
		let mut header = self.header.clone();
		header.set_volume_descriptor(&committed.descriptor.to_bytes());
		// Console-created packages may record no content size; keep what the header records
		// unless it is the volume's length.
		if header.content_size() == self.previous_volume_len {
			header.set_content_size(committed.volume_len);
		}
		let content_id = header.sign(&self.signer)?;
		let committed = CommittedPackage {
			content_id,
			signature_type: self.signer.signature_type(),
			header,
			volume: CommittedVolume::Stfs(committed),
			relaid_out: self.relaid_out,
		};

		Ok(HeaderCommit::new(self.stored_header.as_ref(), committed))
	}
}

impl WriteMachine for StfsPackageCommit {
	type Output = CommittedPackage;
	type Error = XContentError;

	fn step(&mut self) -> Result<Effect<'_, CommittedPackage>, XContentError> {
		if let Stage::Check(check) = &mut self.stage {
			let filesystem = match check.step()? {
				Effect::Read(range) => return Ok(Effect::Read(range)),
				Effect::Done(filesystem) => filesystem,
				Effect::Write { .. } | Effect::Flush | Effect::SetLen(_) => {
					unreachable!("a relayout check writes nothing")
				}
			};
			let relayout = self.relayout.as_mut().expect("a check precedes a relayout");
			self.stage = Stage::Volume(Box::new(filesystem.committer()));
			relayout.filesystem = Some(Box::new(filesystem));
		}

		if let Stage::Volume(volume) = &mut self.stage
			&& volume.is_finished()
		{
			let committed = volume.take_output();
			let relayout = self.relayout.take().and_then(|relayout| {
				let mut filesystem = relayout.filesystem.expect("the check output the file system");
				filesystem.apply_commit(&committed);
				filesystem
					.needs_relayout(relayout.format, relayout.compact)
					.then(|| filesystem.relayouter(relayout.format))
			});
			self.stage = match relayout {
				Some(relayout) => Stage::Relayout(Box::new(relayout)),
				None => Stage::Header(Box::new(self.header_commit(committed)?)),
			};
		}

		if let Stage::Relayout(relayout) = &mut self.stage
			&& relayout.is_finished()
		{
			let committed = relayout.take_output().committed();
			self.relaid_out = true;
			self.stage = Stage::Header(Box::new(self.header_commit(committed)?));
		}

		match &mut self.stage {
			Stage::Check(_) => unreachable!("the check finished above"),
			Stage::Volume(volume) => Ok(forward(volume.step()?)),
			Stage::Relayout(relayout) => Ok(forward(relayout.step()?)),
			Stage::Header(header) => header.step(),
		}
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), XContentError> {
		match &mut self.stage {
			Stage::Check(check) => Ok(check.feed(bytes)?),
			Stage::Volume(volume) => Ok(volume.feed(bytes)?),
			Stage::Relayout(relayout) => Ok(relayout.feed(bytes)?),
			Stage::Header(header) => header.feed(bytes),
		}
	}
}

/// Writes the bytes of a header that differ from the stored header, or the whole header of a
/// new package, then flushes.
#[derive(Debug)]
pub struct HeaderCommit {
	writes: VecDeque<(usize, Box<[u8]>)>,
	current: Option<(usize, Box<[u8]>)>,
	flushed: bool,
	committed: Option<CommittedPackage>,
}

impl HeaderCommit {
	fn new(stored: Option<&HeaderImage>, committed: CommittedPackage) -> Self {
		let new = committed.header.as_bytes();
		let writes = match stored.map(HeaderImage::as_bytes) {
			Some(old) if old.len() == new.len() => {
				changed_ranges(old, new).into_iter().map(|range| (range.start, new[range].into())).collect()
			}
			_ => VecDeque::from([(0, new.into())]),
		};

		Self { writes, current: None, flushed: false, committed: Some(committed) }
	}
}

impl WriteMachine for HeaderCommit {
	type Output = CommittedPackage;
	type Error = XContentError;

	fn step(&mut self) -> Result<Effect<'_, CommittedPackage>, XContentError> {
		if let Some(write) = self.writes.pop_front() {
			let (offset, data) = self.current.insert(write);
			return Ok(Effect::Write { offset: *offset as u64, data });
		}

		if !self.flushed {
			self.flushed = true;
			return Ok(Effect::Flush);
		}

		Ok(Effect::Done(self.committed.take().expect("the header commit was stepped after it finished")))
	}

	fn feed(&mut self, _bytes: &[u8]) -> Result<(), XContentError> {
		panic!("a header commit requests no reads");
	}
}

/// Reads the page-aligned header at the start of a package: its size, then the header up to
/// the end of its last page.
#[derive(Debug)]
pub struct ReadHeader {
	/// The end of the header's last page, once its size is read.
	end: Option<u64>,
	image: Option<HeaderImage>,
	requested: Option<std::ops::Range<u64>>,
}

impl ReadHeader {
	pub fn new() -> Self {
		Self { end: None, image: None, requested: None }
	}
}

impl Default for ReadHeader {
	fn default() -> Self {
		Self::new()
	}
}

impl Machine for ReadHeader {
	type Output = HeaderImage;
	type Error = XContentError;

	fn step(&mut self) -> Result<Step<HeaderImage>, XContentError> {
		assert!(self.requested.is_none(), "ReadHeader stepped before the requested read was fed");

		if let Some(image) = self.image.take() {
			return Ok(Step::Done(image));
		}

		let range = match self.end {
			None => offsets::HEADER_SIZE as u64..offsets::METADATA as u64,
			Some(end) => 0..end,
		};
		self.requested = Some(range.clone());

		Ok(Step::Read(range))
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), XContentError> {
		const PAGE_SIZE: u64 = 0x1000;

		let range = self.requested.take().expect("ReadHeader fed without a requested read");
		xenon_io::expect_len(&range, bytes)?;
		match self.end {
			None => {
				let header_size = u32::from_be_bytes(bytes.try_into().expect("the length was checked"));
				self.end = Some(u64::from(header_size).next_multiple_of(PAGE_SIZE));
			}
			Some(_) => self.image = Some(HeaderImage::parse(bytes)?),
		}

		Ok(())
	}
}

/// Opens an STFS package: reads its header, then opens its volume with an [`OpenVolume`].
#[derive(Debug)]
pub struct OpenStfsPackage {
	state: OpenStfsState,
}

#[derive(Debug)]
enum OpenStfsState {
	Header(ReadHeader),
	Volume { header: HeaderImage, volume: OpenVolume },
}

impl OpenStfsPackage {
	pub fn new() -> Self {
		Self { state: OpenStfsState::Header(ReadHeader::new()) }
	}
}

impl Default for OpenStfsPackage {
	fn default() -> Self {
		Self::new()
	}
}

impl Machine for OpenStfsPackage {
	type Output = Package<Stfs, ReadOnly>;
	type Error = XContentError;

	fn step(&mut self) -> Result<Step<Self::Output>, XContentError> {
		match &mut self.state {
			OpenStfsState::Header(reader) => {
				let header = match reader.step()? {
					Step::Read(range) => return Ok(Step::Read(range)),
					Step::Done(header) => header,
				};
				let parsed = header.header()?;
				if parsed.metadata.volume_kind != FileSystemKind::Stfs {
					return Err(XContentError::WrongVolume {
						expected: FileSystemKind::Stfs,
						found: parsed.metadata.volume_kind,
					});
				}
				let descriptor = StfsVolumeDescriptor::parse(&descriptor_bytes(&header));
				let volume = OpenVolume::new(header.data_start_offset(), descriptor);
				self.state = OpenStfsState::Volume { header, volume };

				self.step()
			}
			OpenStfsState::Volume { header, volume } => {
				let filesystem = match volume.step()? {
					Step::Read(range) => return Ok(Step::Read(range)),
					Step::Done(filesystem) => filesystem,
				};

				Ok(Step::Done(Package::from_parts(header.clone(), Some(header.clone()), filesystem)))
			}
		}
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), XContentError> {
		match &mut self.state {
			OpenStfsState::Header(reader) => reader.feed(bytes),
			OpenStfsState::Volume { volume, .. } => Ok(volume.feed(bytes)?),
		}
	}
}

/// An effect of a volume machine, which never finishes while it is forwarded.
fn forward<T, U>(effect: Effect<'_, T>) -> Effect<'_, U> {
	match effect {
		Effect::Read(range) => Effect::Read(range),
		Effect::Write { offset, data } => Effect::Write { offset, data },
		Effect::Flush => Effect::Flush,
		Effect::SetLen(len) => Effect::SetLen(len),
		Effect::Done(_) => unreachable!("a finished volume machine is not stepped"),
	}
}

fn descriptor_bytes(header: &HeaderImage) -> [u8; StfsVolumeDescriptor::SIZE] {
	header.as_bytes()[offsets::VOLUME_DESCRIPTOR..offsets::VOLUME_DESCRIPTOR + StfsVolumeDescriptor::SIZE]
		.try_into()
		.expect("the descriptor is inside the header")
}

/// Stores the volume fields an SVOD commit returned in the header.
fn set_svod_volume(header: &mut HeaderImage, volume: &SvodVolume) {
	header.set_svod_root(&volume.root_hash.0, volume.data_block_count);
	header.set_data_files(volume.data_file_count, volume.data_file_combined_size);
}
