//! Converts a disc image to a Games on Demand package in a folder: the header file at
//! `<title ID>/<content type>/<media ID>` and its data files in the `.data` folder beside it, as
//! iso2god lays them out. Hashing runs offloaded a few groups at a time while the next groups are
//! read, and a check of the written files can follow.

use futures::future::join;
use svod::Sha1Digest;
use svod::SvodError;
use svod::SvodLayout;
use svod::god::GROUP_SIZE;
use svod::god::GodWriter;
use svod::god::GroupHashBlock;
use svod::layout::BLOCK_SIZE;
use svod::layout::HASHES_PER_BLOCK;
use xcontent::ContentType;
use xcontent::DiscInfo;
use xcontent::FileSystemKind;
use xcontent::HeaderImage;
use xcontent::PackageSigner;
use xcontent::RequiredMetadata;
use xcontent::XContentError;
use xcontent::XContentPackage;
use xcontent::XboxFilesystem;
use xenon_io::AsyncWriteAt;

use crate::io::FileHandle;
use crate::io::FileWriter;
use crate::io::FolderHandle;
use crate::tasks::OffloadError;
use crate::tasks::Progress;
use crate::tasks::offloaded;
use crate::tools::disc::extract::Cancel;
use crate::tools::disc::image::DiscError;
use crate::tools::disc::image::DiscImage;
use crate::tools::disc::image::used_len;
use crate::tools::disc::title::Executable;
use crate::tools::disc::title::TitleInfo;

/// Groups read, hashed and checked per step: 6.5 MiB.
const GROUPS_PER_STEP: u64 = 8;

/// What a conversion writes and how.
#[derive(Clone)]
pub struct GodOptions {
	pub folder: FolderHandle,
	pub display_name: String,
	/// Store only the used start of the game partition, as iso2god's trim does.
	pub trim: bool,
	/// Read the written files back and check their hash tree and header.
	pub verify: bool,
}

/// Where a package goes in its output folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GodPaths {
	/// `<title ID>/<content type>`, the folder holding the header and the data folder.
	pub folder: String,
	pub header: String,
	pub data_folder: String,
}

impl GodPaths {
	pub fn of(title: &TitleInfo) -> Self {
		let content_type = content_type(title.executable);
		// Original Xbox packages are named by title ID; they have no media ID.
		let name = match title.media_id {
			Some(media_id) if title.executable == Executable::Xex => format!("{:08X}", media_id.0),
			_ => format!("{:08X}", title.title_id.0),
		};
		let folder = format!("{:08X}/{:08X}", title.title_id.0, content_type as u32);

		Self { header: format!("{folder}/{name}"), data_folder: format!("{folder}/{name}.data"), folder }
	}

	fn data_file(&self, file: svod::DataFileIndex) -> String {
		format!("{}/{}", self.data_folder, file.file_name())
	}
}

pub fn content_type(executable: Executable) -> ContentType {
	match executable {
		Executable::Xex => ContentType::GameOnDemand,
		Executable::Xbe => ContentType::XboxOriginalGame,
	}
}

/// What a finished conversion wrote.
#[derive(Clone)]
pub struct GodOutcome {
	pub paths: GodPaths,
	pub header: FileHandle,
	pub data_files: u32,
	pub bytes: u64,
	pub image_len: u64,
	pub root_hash: Sha1Digest,
	pub verified: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum GodError {
	#[error(transparent)]
	Disc(#[from] DiscError),
	#[error("reading the image failed: {0}")]
	Read(std::io::Error),
	#[error(transparent)]
	Svod(#[from] SvodError),
	#[error("the header cannot be written: {0}")]
	Header(#[from] XContentError),
	#[error("writing {path} failed: {source}")]
	Write { path: String, source: std::io::Error },
	#[error("reading back {path} failed: {source}")]
	ReadBack { path: String, source: std::io::Error },
	#[error(transparent)]
	Offload(#[from] OffloadError),
	#[error("the check of the written package failed: {0}")]
	Check(String),
	#[error("cancelled")]
	Cancelled,
}

fn write_error(path: &str) -> impl FnOnce(std::io::Error) -> GodError + '_ {
	move |source| GodError::Write { path: path.to_owned(), source }
}

fn read_back_error(path: &str) -> impl FnOnce(std::io::Error) -> GodError + '_ {
	move |source| GodError::ReadBack { path: path.to_owned(), source }
}

/// The bytes a conversion stores: the used start of the game partition when trimming, the whole
/// partition otherwise.
pub async fn image_len(image: &DiscImage, trim: bool) -> Result<u64, DiscError> {
	if !trim {
		return Ok(image.partition_len());
	}
	let entries = image.walk().await?;

	Ok(used_len(&image.volume, &entries).min(image.partition_len()))
}

/// Hashes each group of `bytes`, image bytes of whole groups but the last. Returns the bytes
/// with the concatenated hash blocks. Runs offloaded.
fn hash_groups(bytes: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
	let mut hashes = vec![0; bytes.len().div_ceil(GROUP_SIZE as usize) * BLOCK_SIZE as usize];
	let groups = bytes.chunks(GROUP_SIZE as usize).zip(hashes.chunks_mut(BLOCK_SIZE as usize)).collect();
	each_group(groups, |(group, hash): (&[u8], &mut [u8])| hash.copy_from_slice(GroupHashBlock::of(group).as_bytes()));

	(bytes, hashes)
}

/// `work` applied to each group, results in group order. On the desktop the groups are split
/// over at most half the cores, where a step of groups hashes several times faster so; a worker
/// runs them in turn.
fn each_group<T, R>(groups: Vec<T>, work: impl Fn(T) -> R + Sync) -> Vec<R>
where
	T: Send,
	R: Send,
{
	#[cfg(not(target_arch = "wasm32"))]
	{
		let cores = std::thread::available_parallelism().map_or(1, usize::from);
		let threads = (cores / 2).max(1).min(groups.len());
		if threads <= 1 {
			return groups.into_iter().map(work).collect();
		}

		let per_thread = groups.len().div_ceil(threads);
		let mut runs: Vec<Vec<T>> = Vec::with_capacity(threads);
		let mut groups = groups.into_iter();
		loop {
			let run: Vec<T> = groups.by_ref().take(per_thread).collect();
			if run.is_empty() {
				break;
			}
			runs.push(run);
		}

		std::thread::scope(|scope| {
			let work = &work;
			let handles: Vec<_> = runs
				.into_iter()
				.map(|run| scope.spawn(move || run.into_iter().map(work).collect::<Vec<R>>()))
				.collect();
			handles
				.into_iter()
				.flat_map(|handle| handle.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
				.collect()
		})
	}

	#[cfg(target_arch = "wasm32")]
	groups.into_iter().map(work).collect()
}

/// Groups read back from a data file, each a hash block followed by its data blocks.
#[derive(serde::Serialize, serde::Deserialize)]
struct GroupCheck {
	first_group: u64,
	/// The digest the top hash block records for each group.
	expected: Vec<[u8; 20]>,
	/// Bytes of data blocks of each group.
	data_lens: Vec<u64>,
	bytes: Vec<u8>,
}

/// Checks groups read back. Runs offloaded.
fn check_groups(check: GroupCheck) -> Result<(), String> {
	let mut groups = Vec::with_capacity(check.expected.len());
	let mut at = 0usize;
	for (index, (expected, data_len)) in check.expected.iter().zip(&check.data_lens).enumerate() {
		let hash_block = &check.bytes[at..at + BLOCK_SIZE as usize];
		let data = &check.bytes[at + BLOCK_SIZE as usize..at + BLOCK_SIZE as usize + *data_len as usize];
		groups.push((check.first_group + index as u64, Sha1Digest(*expected), hash_block, data));
		at += BLOCK_SIZE as usize + *data_len as usize;
	}

	each_group(groups, |(group, expected, hash_block, data)| {
		svod::check::check_group(group, expected, hash_block, data)
	})
	.into_iter()
	.collect::<Result<(), SvodError>>()
	.map_err(|error| error.to_string())
}

/// The header of the package, signed.
fn header(
	title: &TitleInfo,
	display_name: &str,
	volume: &svod::SvodVolume,
	signer: &PackageSigner,
) -> Result<HeaderImage, XContentError> {
	let required = RequiredMetadata {
		content_type: content_type(title.executable),
		title_id: title.title_id,
		display_name: display_name.to_owned(),
	};
	let mut header = HeaderImage::new(&required, FileSystemKind::Svod)?;
	if let Some(media_id) = title.media_id {
		header.set_media_id(media_id);
	}
	header.set_version(title.version);
	if let Some(base_version) = title.base_version {
		header.set_base_version(base_version);
	}
	header.set_disc(DiscInfo {
		platform: title.platform,
		executable_type: title.executable_type,
		disc_number: title.disc_number,
		disc_count: title.disc_count,
	});
	header.set_title_name(title.name.as_deref().unwrap_or(display_name))?;
	// A title image too large for the header is left out; the dashboard shows a default one.
	if let Some(image) = &title.image
		&& header.set_thumbnail(image).is_ok()
	{
		header.set_title_thumbnail(image)?;
	}
	header.set_svod_volume(volume);
	header.sign(signer)?;

	Ok(header)
}

/// The data file writers, created as the groups reach them.
struct DataFiles<'a> {
	folder: &'a FolderHandle,
	paths: &'a GodPaths,
	files: Vec<(FileHandle, FileWriter)>,
}

impl DataFiles<'_> {
	async fn writer(&mut self, file: svod::DataFileIndex) -> Result<&FileWriter, GodError> {
		while self.files.len() <= file.0 as usize {
			let path = self.paths.data_file(svod::DataFileIndex(self.files.len() as u32));
			let handle = self.folder.create_file(&path).await.map_err(write_error(&path))?;
			let writer = handle.writer().map_err(write_error(&path))?;
			self.files.push((handle, writer));
		}

		Ok(&self.files[file.0 as usize].1)
	}

	/// Closes every data file after a conversion stopped early, so what was written reaches the
	/// files: a browser applies a writer's writes only when it closes. The error that stopped the
	/// conversion is the one reported, so a failure to close is not.
	async fn close(&self) {
		for (_, writer) in &self.files {
			let _ = writer.flush().await;
		}
	}
}

/// Reads, hashes and writes every group of the first `len` bytes of the game partition.
async fn write_groups(
	image: &DiscImage,
	len: u64,
	writer: &mut GodWriter,
	files: &mut DataFiles<'_>,
	progress: &Progress,
	cancel: &Cancel,
) -> Result<(), GodError> {
	progress.set_status("Hashing and writing");
	progress.set_total(len);
	progress.set_done(0);
	let step = GROUPS_PER_STEP * GROUP_SIZE;
	let read = |start: u64| async move {
		if start >= len {
			return Ok(Vec::new());
		}
		image.read_partition(start, step.min(len - start)).await.map_err(GodError::Read)
	};
	let mut start = 0;
	let mut bytes = read(start).await?;
	while !bytes.is_empty() {
		if cancel.is_cancelled() {
			return Err(GodError::Cancelled);
		}
		let (hashed, next) = join(offloaded(bytes, hash_groups), read(start + step)).await;
		let (data, hashes) = hashed?;
		for (group, hash) in data.chunks(GROUP_SIZE as usize).zip(hashes.as_chunks::<{ BLOCK_SIZE as usize }>().0) {
			let hash_block = GroupHashBlock::from_bytes(hash);
			for write in writer.push_group(group, &hash_block)? {
				let path = files.paths.data_file(write.file);
				files
					.writer(write.file)
					.await?
					.write_at(write.offset, &write.bytes)
					.await
					.map_err(write_error(&path))?;
			}
		}
		progress.advance(data.len() as u64);
		start += step;
		bytes = next?;
	}

	Ok(())
}

/// Converts `image` to a package under `options.folder`, signed by `signer`. A conversion that
/// stops early leaves the data files written so far, without the header that makes them a
/// package.
pub async fn convert(
	image: DiscImage,
	title: TitleInfo,
	options: GodOptions,
	signer: PackageSigner,
	progress: Progress,
	cancel: Cancel,
) -> Result<GodOutcome, GodError> {
	progress.set_status(if options.trim { "Finding the used space" } else { "Starting" });
	let len = image_len(&image, options.trim).await?;
	let mut writer = GodWriter::new(len)?;
	let paths = GodPaths::of(&title);
	let mut files = DataFiles { folder: &options.folder, paths: &paths, files: Vec::new() };

	if let Err(error) = write_groups(&image, len, &mut writer, &mut files, &progress, &cancel).await {
		files.close().await;
		return Err(error);
	}

	progress.set_status("Writing the header");
	let data_files = writer.data_file_count();
	let bytes_written = writer.data_files_len();
	let finished = writer.finish()?;
	for top in &finished.top_blocks {
		let path = paths.data_file(top.file);
		let writer = files.writer(top.file).await?;
		writer.write_at(0, &top.bytes).await.map_err(write_error(&path))?;
		writer.flush().await.map_err(write_error(&path))?;
	}
	let header = header(&title, &options.display_name, &finished.volume, &signer)?;
	let header_file = options.folder.create_file(&paths.header).await.map_err(write_error(&paths.header))?;
	let header_writer = header_file.writer().map_err(write_error(&paths.header))?;
	header_writer.write_at(0, header.as_bytes()).await.map_err(write_error(&paths.header))?;
	header_writer.flush().await.map_err(write_error(&paths.header))?;
	let header_file = header_file.reopen().await.map_err(read_back_error(&paths.header))?;

	if options.verify {
		let data: Vec<FileHandle> = files.files.into_iter().map(|(handle, _)| handle).collect();
		verify(&header_file, &data, &paths, &finished.volume, &progress, &cancel).await?;
	}

	Ok(GodOutcome {
		paths,
		header: header_file,
		data_files,
		bytes: bytes_written,
		image_len: len,
		root_hash: finished.volume.root_hash,
		verified: options.verify,
	})
}

/// Reads the package back: the header must parse, verify its signature and describe `volume`,
/// and the data files must pass the hash tree check.
async fn verify(
	header_file: &FileHandle,
	data: &[FileHandle],
	paths: &GodPaths,
	volume: &svod::SvodVolume,
	progress: &Progress,
	cancel: &Cancel,
) -> Result<(), GodError> {
	progress.set_status("Checking the header");
	let header = header_file.read_all().await.map_err(read_back_error(&paths.header))?;
	let parsed = XContentPackage::parse(&header)?;
	parsed
		.verify_signature(&header)
		.map_err(|error| GodError::Check(format!("the header signature does not verify: {error}")))?;
	let XboxFilesystem::Svod(stored) = parsed.inner_file_system else {
		return Err(GodError::Check("the header does not describe an SVOD volume".to_owned()));
	};
	let same = stored.flags == volume.flags
		&& stored.data_block_count == volume.data_block_count
		&& stored.data_file_count == volume.data_file_count
		&& stored.data_file_combined_size == volume.data_file_combined_size
		&& stored.root_hash == volume.root_hash;
	if !same {
		return Err(GodError::Check("the header does not describe the data files written".to_owned()));
	}
	let layout = SvodLayout::new(stored)?;

	let mut data_files = Vec::with_capacity(data.len());
	for (file, handle) in layout.data_files().zip(data) {
		let path = paths.data_file(file);
		let handle = handle.reopen().await.map_err(read_back_error(&path))?;
		let len = handle.len().map_err(read_back_error(&path))?;
		if len != layout.data_file_len(file) {
			return Err(GodError::Check(format!("{path} holds {len:#x} bytes, not {:#x}", layout.data_file_len(file))));
		}
		data_files.push(handle);
	}
	let mut tops = Vec::with_capacity(data_files.len());
	for (file, handle) in layout.data_files().zip(&data_files) {
		tops.push(
			handle
				.read_range(layout.top_hash_block_of(file).range)
				.await
				.map_err(read_back_error(&paths.data_file(file)))?,
		);
	}
	let digests = svod::check::check_top_blocks(&layout, &tops)?;

	progress.set_status("Checking the data files");
	progress.set_total(layout.data_len());
	progress.set_done(0);
	let mut group = 0;
	while group < layout.group_count() {
		if cancel.is_cancelled() {
			return Err(GodError::Cancelled);
		}
		// Groups of one data file are contiguous in it.
		let file = layout.group_hash_block(group).file;
		let mut last = group;
		while last + 1 < layout.group_count()
			&& last + 1 - group < GROUPS_PER_STEP
			&& layout.group_hash_block(last + 1).file == file
		{
			last += 1;
		}
		let data_len = |group: u64| {
			let first = group * HASHES_PER_BLOCK;
			(layout.data_block_total() - first).min(HASHES_PER_BLOCK) * BLOCK_SIZE
		};
		let start = layout.group_hash_block(group).range.start;
		let end = layout.group_hash_block(last).range.end + data_len(last);
		let path = paths.data_file(file);
		let bytes = data_files[file.0 as usize].read_range(start..end).await.map_err(read_back_error(&path))?;
		let check = GroupCheck {
			first_group: group,
			expected: (group..=last).map(|group| digests[group as usize].0).collect(),
			data_lens: (group..=last).map(data_len).collect(),
			bytes,
		};
		offloaded(check, check_groups).await?.map_err(|error| GodError::Check(format!("{path}: {error}")))?;
		progress.advance((group..=last).map(data_len).sum());
		group = last + 1;
	}

	Ok(())
}

#[cfg(test)]
mod tests {
	use futures::executor::block_on;
	use xcontent::xecrypt::ConsoleKind;
	use xcontent::xecrypt::StrongSigningKey;
	use xenon_types::MediaId;
	use xenon_types::TitleId;
	use xenon_types::Version;

	use super::*;
	use crate::io::MemoryFile;
	use crate::tools::disc::image::tests::xgd3_disc;

	fn title() -> TitleInfo {
		TitleInfo {
			executable: Executable::Xex,
			title_id: TitleId(0x4D53_07E6),
			media_id: Some(MediaId(0x1234_ABCD)),
			version: Version::from(0x0000_0001),
			base_version: Some(Version::from(0)),
			platform: 2,
			executable_type: 0,
			disc_number: 1,
			disc_count: 1,
			name: Some("Synthetic".to_owned()),
			image: None,
		}
	}

	#[test]
	fn a_cancelled_conversion_writes_no_header() {
		let image = block_on(DiscImage::open(FileHandle::Memory(MemoryFile::new("game.iso", xgd3_disc())))).unwrap();
		let directory = std::env::temp_dir().join(format!("disc-god-cancel-{}", std::process::id()));
		std::fs::create_dir_all(&directory).unwrap();
		let options = GodOptions {
			folder: FolderHandle::new(directory.clone()),
			display_name: "Synthetic".to_owned(),
			trim: false,
			verify: false,
		};
		let signer = PackageSigner::Live(StrongSigningKey::builtin(ConsoleKind::Devkit));
		let cancel = Cancel::default();
		cancel.cancel();

		let result = block_on(convert(image, title(), options, signer, Progress::new(), cancel));

		assert!(matches!(result, Err(GodError::Cancelled)));
		assert!(!directory.join(GodPaths::of(&title()).header).exists());
		std::fs::remove_dir_all(&directory).unwrap();
	}

	#[test]
	fn converts_to_a_package_that_checks() {
		let image = block_on(DiscImage::open(FileHandle::Memory(MemoryFile::new("game.iso", xgd3_disc())))).unwrap();
		let directory = std::env::temp_dir().join(format!("disc-god-{}", std::process::id()));
		std::fs::create_dir_all(&directory).unwrap();
		let options = GodOptions {
			folder: FolderHandle::new(directory.clone()),
			display_name: "Synthetic".to_owned(),
			trim: true,
			verify: true,
		};
		let signer = PackageSigner::Live(StrongSigningKey::builtin(ConsoleKind::Devkit));

		let outcome =
			block_on(convert(image.clone(), title(), options, signer, Progress::new(), Cancel::default())).unwrap();

		assert_eq!(outcome.paths.header, "4D5307E6/00007000/1234ABCD");
		assert!(outcome.verified);
		assert_eq!(outcome.image_len, block_on(image_len(&image, true)).unwrap());
		let header = std::fs::read(directory.join(&outcome.paths.header)).unwrap();
		let parsed = XContentPackage::parse(&header).unwrap();
		assert_eq!(parsed.header.metadata.content_type, ContentType::GameOnDemand);
		let data = std::fs::read(directory.join("4D5307E6/00007000/1234ABCD.data/Data0000")).unwrap();
		assert_eq!(data.len() as u64, outcome.bytes);

		// A changed data block fails the check.
		let mut corrupted = data;
		let last = corrupted.len() - 1;
		corrupted[last] ^= 1;
		std::fs::write(directory.join("4D5307E6/00007000/1234ABCD.data/Data0000"), &corrupted).unwrap();
		let handle =
			FileHandle::Native(crate::io::NativeFile::new(directory.join("4D5307E6/00007000/1234ABCD.data/Data0000")));
		let header_file = FileHandle::Native(crate::io::NativeFile::new(directory.join(&outcome.paths.header)));
		let XboxFilesystem::Svod(volume) = parsed.inner_file_system else { unreachable!() };
		let error =
			block_on(verify(&header_file, &[handle], &outcome.paths, &volume, &Progress::new(), &Cancel::default()))
				.unwrap_err();
		assert!(matches!(error, GodError::Check(_)), "{error}");
		std::fs::remove_dir_all(&directory).unwrap();
	}
}
