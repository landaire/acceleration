//! Opening an XCP: its kind, its folders and the files it holds.

use std::ops::Range;

use svod::Sha1Digest;
use svod::SvodFlags;
use svod::SvodLayout;
use svod::SvodVolume;
use xcontent::FileSystem;
use xcontent::XContentHeader;
use xenon_io::AsyncReadAt;
use xenon_io::Machine;
use xenon_io::ReadAt;
use xenon_io::Step;
use xenon_io::drive;
use xenon_io::drive_async;
use xenon_io::expect_len;

use crate::cabinet;
use crate::cabinet::CabinetHeader;
use crate::cabinet::Folder;
use crate::cabinet::FolderIndex;
use crate::error::XcpError;
use crate::inflate;
use crate::inflate::Inflater;
use crate::inflate::Status;
use crate::input::Input;
use crate::key::PackageKey;
use crate::key::RegionCipher;
use crate::key::RegionHeader;

/// Bytes read to tell the kinds apart. A compressed package's first bytes decode to its
/// header's magic within them.
const HEAD_SIZE: u64 = 0x1000;

/// The bytes of an encrypted cabinet's header that are encrypted. The header's own RC4_SHA
/// header follows them; the RC4_SHA headers of the folder table and the file table lie inside
/// them, in the header's reserved bytes.
const ENCRYPTED_HEADER: usize = 0x60;
const FOLDERS_REGION_HEADER: usize = 0x28;
const FILES_REGION_HEADER: usize = 0x44;
const ENCRYPTED_HEAD: usize = ENCRYPTED_HEADER + RegionHeader::SIZE;

/// Offset of the XContent header's size field, which ends the bytes needed to read it.
const HEADER_SIZE_END: usize = 0x344;
const MAX_HEADER_SIZE: u32 = 0x2_0000;
const PAGE_SIZE: u64 = 0x1000;

/// Bytes of a full SVOD data file; every data file of a package but the last is full.
pub const FULL_DATA_FILE_LEN: u64 = 0xA29_0000;

/// What an XCP is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XcpKind {
	/// A Microsoft cabinet, encrypted with the package key or plain.
	Cabinet { encrypted: bool },
	/// A package compressed as a run of zlib streams. They decode to the package's header file
	/// followed by its data files. Games on Demand and other SVOD packages are stored this way.
	Compressed,
}

/// How the files of an XCP form the package it delivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
	/// The files, concatenated in order, are the package; a package larger than a cabinet
	/// file can be is split. The reference unpacker writes `LIVE` over the result's magic; see
	/// [`crate::restore_magic`].
	Concatenated,
	/// Each file is a file of the package: its header file, then its data files.
	Separate,
}

/// Index of a file in [`Xcp::entries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryIndex(pub usize);

/// Where a file's bytes come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntrySource {
	/// From `offset` of the decoded folder.
	Cabinet { folder: FolderIndex, offset: u32 },
	/// From `offset` of the decompressed stream.
	Stream { offset: u64 },
}

/// A file of an XCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
	pub(crate) path: String,
	pub(crate) len: u64,
	pub(crate) source: EntrySource,
}

impl Entry {
	/// The stored path, with `/` separators. A compressed package's files are named for where
	/// a console keeps them: `TITLEID/CONTENTTYPE/CONTENTID` and `CONTENTID.data/DataNNNN` next
	/// to it.
	pub fn path(&self) -> &str {
		&self.path
	}

	pub fn len(&self) -> u64 {
		self.len
	}

	pub fn is_empty(&self) -> bool {
		self.len == 0
	}

	pub fn source(&self) -> EntrySource {
		self.source
	}
}

/// An opened XCP. It holds the archive's structure, not its contents; extraction reads the
/// archive again.
#[derive(Debug, Clone)]
pub struct Xcp {
	pub(crate) kind: XcpKind,
	pub(crate) archive_len: u64,
	pub(crate) data_reserve: u8,
	pub(crate) folders: Vec<Folder>,
	pub(crate) entries: Vec<Entry>,
	/// Bytes of the decompressed stream of a compressed package.
	pub(crate) stream_len: u64,
}

impl Xcp {
	/// Opens the XCP of `len` bytes in `source`. An encrypted cabinet needs its `key`.
	pub fn open<R>(source: &R, len: u64, key: Option<&PackageKey>) -> Result<Self, XcpError>
	where
		R: ReadAt,
	{
		drive(OpenXcp::new(len, key.cloned()), source)
	}

	pub async fn open_async<R>(source: &R, len: u64, key: Option<&PackageKey>) -> Result<Self, XcpError>
	where
		R: AsyncReadAt,
	{
		drive_async(OpenXcp::new(len, key.cloned()), source).await
	}

	pub fn kind(&self) -> XcpKind {
		self.kind
	}

	pub fn layout(&self) -> Layout {
		match self.kind {
			XcpKind::Cabinet { .. } => Layout::Concatenated,
			XcpKind::Compressed => Layout::Separate,
		}
	}

	/// The cabinet's folders; none for a compressed package.
	pub fn folders(&self) -> &[Folder] {
		&self.folders
	}

	pub fn entries(&self) -> &[Entry] {
		&self.entries
	}

	pub fn entry(&self, index: EntryIndex) -> Option<&Entry> {
		self.entries.get(index.0)
	}

	/// Bytes of every file together.
	pub fn total_len(&self) -> u64 {
		self.entries.iter().map(Entry::len).sum()
	}
}

/// Whether `head` starts like a zlib stream: deflate with a window of at most 32 KiB, no
/// preset dictionary, and a header checksum that holds.
fn looks_like_zlib(head: &[u8]) -> bool {
	let [method, flags, ..] = *head else {
		return false;
	};

	method & 0x0F == 8 && method >> 4 <= 7 && flags & 0x20 == 0 && u16::from_be_bytes([method, flags]) % 31 == 0
}

/// Whether `head` decompresses to the start of an XContent package.
fn decompresses_to_package(head: &[u8]) -> bool {
	let mut inflater = Inflater::new();
	let mut input = head;
	let mut output = Vec::new();
	while output.len() < 4 && !input.is_empty() {
		let Ok(inflated) = inflater.inflate(input, inflate::ZLIB, usize::MAX) else {
			return false;
		};
		output.extend_from_slice(inflater.window(inflated.output));
		input = &input[inflated.consumed..];
		if inflated.status != Status::WindowFull && inflated.consumed == 0 {
			break;
		}
	}

	matches!(output.get(..4), Some(b"CON " | b"LIVE" | b"PIRS"))
}

/// Opens an XCP: reads the kind from the first bytes, then the cabinet's tables or the
/// compressed package's header.
pub struct OpenXcp {
	len: u64,
	key: Option<PackageKey>,
	state: OpenState,
	requested: Option<Range<u64>>,
}

#[expect(clippy::large_enum_variant, reason = "one state machine per open archive; boxing saves nothing")]
enum OpenState {
	Head,
	Folders { header: CabinetHeader, ciphers: Option<TableCiphers> },
	Files { header: CabinetHeader, files_cipher: Option<RegionCipher>, folders: Vec<Folder> },
	Compressed(Box<HeaderInflate>),
	Done(Box<Xcp>),
	Finished,
}

struct TableCiphers {
	folders: RegionCipher,
	files: RegionCipher,
}

struct HeaderInflate {
	inflater: Inflater,
	input: Input,
	head: Vec<u8>,
}

impl OpenXcp {
	pub fn new(len: u64, key: Option<PackageKey>) -> Self {
		Self { len, key, state: OpenState::Head, requested: None }
	}

	fn read(&mut self, range: Range<u64>) -> Result<Step<Xcp>, XcpError> {
		if range.end > self.len {
			return Err(XcpError::Truncated {
				offset: self.len.max(range.start),
				needed: range.end - self.len.max(range.start),
				len: self.len,
			});
		}
		self.requested = Some(range.clone());

		Ok(Step::Read(range))
	}

	fn files_range(&self, header: &CabinetHeader, folders: &[Folder]) -> Result<Range<u64>, XcpError> {
		let files_offset = u64::from(header.files_offset);
		let data_offset = folders.iter().map(|folder| u64::from(folder.data_offset)).min().unwrap_or(self.len);
		if data_offset <= files_offset {
			return Err(XcpError::FileTableOverlapsData { files_offset, data_offset });
		}
		if files_offset >= self.len {
			return Err(XcpError::Truncated { offset: self.len, needed: files_offset + 1 - self.len, len: self.len });
		}

		// The table ends before the data and within the room its records can take. The table of a
		// truncated archive is cut short, which parsing reports.
		let end = data_offset.min(files_offset + header.max_file_table_len()).min(self.len);

		Ok(files_offset..end)
	}

	fn head(&mut self, head: &[u8]) -> Result<(), XcpError> {
		if head.len() < 4 {
			return Err(XcpError::TooShort { len: self.len });
		}

		if &head[..4] == cabinet::SIGNATURE {
			let header = CabinetHeader::parse(head, self.len)?;
			self.state = OpenState::Folders { header, ciphers: None };
			return Ok(());
		}

		if looks_like_zlib(head) && decompresses_to_package(head) {
			self.state = OpenState::Compressed(Box::new(HeaderInflate {
				inflater: Inflater::new(),
				input: Input::new(0, self.len, None),
				head: Vec::new(),
			}));
			return Ok(());
		}

		let Some(key) = &self.key else {
			return Err(XcpError::KeyRequired);
		};
		let Some(head) = head.first_chunk::<ENCRYPTED_HEAD>() else {
			return Err(XcpError::TooShort { len: self.len });
		};

		let region = head[ENCRYPTED_HEADER..].first_chunk().expect("the head holds the RC4 header");
		let mut decrypted = *head.first_chunk::<ENCRYPTED_HEADER>().expect("the head holds the header");
		RegionHeader::parse(region).cipher(key).apply(&mut decrypted);
		if &decrypted[..4] != cabinet::SIGNATURE {
			return Err(XcpError::WrongKey);
		}

		let header = CabinetHeader::parse(&decrypted, self.len)?;
		let reserve_needed = (ENCRYPTED_HEAD - FOLDERS_REGION_HEADER) as u16;
		if !header.reserve_present
			|| header.header_reserve < reserve_needed
			|| usize::from(header.folder_reserve) < RegionHeader::SIZE
		{
			return Err(XcpError::MissingReserve { header: header.header_reserve, folder: header.folder_reserve });
		}

		let region = |offset: usize| {
			let bytes = decrypted[offset..].first_chunk().expect("the region header lies in the decrypted header");
			RegionHeader::parse(bytes).cipher(key)
		};
		let ciphers = TableCiphers { folders: region(FOLDERS_REGION_HEADER), files: region(FILES_REGION_HEADER) };
		self.state = OpenState::Folders { header, ciphers: Some(ciphers) };

		Ok(())
	}

	fn folders(
		&mut self,
		header: CabinetHeader,
		ciphers: Option<TableCiphers>,
		table: &mut [u8],
	) -> Result<(), XcpError> {
		let mut files_cipher = None;
		let mut data_key = None;
		if let Some(TableCiphers { mut folders, files }) = ciphers {
			folders.apply(table);
			files_cipher = Some(files);
			data_key = self.key.as_ref();
		}

		let folders = table
			.chunks_exact(header.folder_entry_size())
			.enumerate()
			.map(|(index, entry)| {
				let (mut folder, reserve) = cabinet::parse_folder(entry, FolderIndex(index as u16))?;
				if let Some(key) = data_key {
					let region = reserve.first_chunk().expect("the reserve was checked to hold an RC4 header");
					folder.cipher = Some(RegionHeader::parse(region).cipher(key));
				}
				Ok(folder)
			})
			.collect::<Result<_, XcpError>>()?;

		self.state = OpenState::Files { header, files_cipher, folders };

		Ok(())
	}

	fn finish_cabinet(
		&mut self,
		header: CabinetHeader,
		folders: Vec<Folder>,
		table: &[u8],
		encrypted: bool,
	) -> Result<(), XcpError> {
		let entries = cabinet::parse_files(table, &header)?
			.into_iter()
			.map(|file| Entry {
				path: file.path,
				len: u64::from(file.size),
				source: EntrySource::Cabinet { folder: file.folder, offset: file.folder_offset },
			})
			.collect();

		self.state = OpenState::Done(Box::new(Xcp {
			kind: XcpKind::Cabinet { encrypted },
			archive_len: self.len,
			data_reserve: header.data_reserve,
			folders,
			entries,
			stream_len: 0,
		}));

		Ok(())
	}

	fn step_compressed(&mut self) -> Result<Step<Xcp>, XcpError> {
		let OpenState::Compressed(state) = &mut self.state else {
			unreachable!("called in the compressed state");
		};

		loop {
			let mut wanted = HEADER_SIZE_END;
			if state.head.len() >= HEADER_SIZE_END {
				let size =
					u32::from_be_bytes(state.head[HEADER_SIZE_END - 4..HEADER_SIZE_END].try_into().expect("4 bytes"));
				if !(HEADER_SIZE_END as u32..=MAX_HEADER_SIZE).contains(&size) {
					return Err(XcpError::HeaderSize { size });
				}

				wanted = u64::from(size).next_multiple_of(PAGE_SIZE) as usize;
				if state.head.len() >= wanted {
					let xcp = compressed_package(&state.head[..wanted], self.len)?;
					self.state = OpenState::Finished;
					return Ok(Step::Done(xcp));
				}
			}

			if state.input.available().is_empty() {
				match state.input.more() {
					Some(range) => return Ok(Step::Read(range)),
					None => {
						return Err(XcpError::StreamEnded {
							produced: state.head.len() as u64,
							expected: wanted as u64,
						});
					}
				}
			}

			let offset = state.input.offset();
			let inflated = state
				.inflater
				.inflate(state.input.available(), inflate::ZLIB, usize::MAX)
				.map_err(|_| XcpError::Inflate { offset })?;
			state.input.consume(inflated.consumed);
			state.head.extend_from_slice(state.inflater.window(inflated.output));
			match inflated.status {
				Status::Ended => state.inflater.restart(),
				Status::WindowFull => {}
				Status::NeedsInput | Status::InputEnded => {
					let pending = state.input.available().len();
					if pending > 0 {
						match state.input.need(pending + 1) {
							Ok(Some(range)) => return Ok(Step::Read(range)),
							Ok(None) => {}
							Err(_) => return Err(XcpError::Inflate { offset: state.input.offset() }),
						}
					}
				}
			}
		}
	}
}

/// The files of the compressed package whose header file is `header`.
fn compressed_package(header: &[u8], archive_len: u64) -> Result<Xcp, XcpError> {
	let parsed = XContentHeader::parse(header)?;
	let metadata = &parsed.metadata;
	let FileSystem::Svod(descriptor) = &metadata.volume_descriptor else {
		return Err(XcpError::UnsupportedVolume { kind: metadata.volume_kind });
	};
	let count = metadata.data_file_count;
	let size = metadata.data_file_combined_size;
	// The layout checks the count against the descriptor's 24-bit block count, which bounds it
	// to a few hundred data files, before anything is sized by it.
	SvodLayout::new(SvodVolume {
		flags: SvodFlags(descriptor.flags),
		data_block_count: descriptor.data_block_count,
		data_block_offset: descriptor.data_block_offset,
		data_file_count: count,
		data_file_combined_size: size,
		root_hash: Sha1Digest(descriptor.root_hash),
	})?;
	let full = u64::from(count) * FULL_DATA_FILE_LEN;
	if size > full || size + FULL_DATA_FILE_LEN <= full {
		return Err(XcpError::DataFiles { count, size });
	}

	let header_len = header.len() as u64;
	let base = format!("{}/{:08X}/{}", metadata.title_id, metadata.content_type as u32, parsed.content_id);
	let mut entries = Vec::with_capacity(count as usize + 1);
	entries.push(Entry { path: base.clone(), len: header_len, source: EntrySource::Stream { offset: 0 } });
	for index in 0..u64::from(count) {
		let start = index * FULL_DATA_FILE_LEN;
		entries.push(Entry {
			path: format!("{base}.data/Data{index:04}"),
			len: (size - start).min(FULL_DATA_FILE_LEN),
			source: EntrySource::Stream { offset: header_len + start },
		});
	}

	Ok(Xcp {
		kind: XcpKind::Compressed,
		archive_len,
		data_reserve: 0,
		folders: Vec::new(),
		entries,
		stream_len: header_len + size,
	})
}

impl Machine for OpenXcp {
	type Output = Xcp;
	type Error = XcpError;

	fn step(&mut self) -> Result<Step<Xcp>, XcpError> {
		match &self.state {
			OpenState::Head => self.read(0..self.len.min(HEAD_SIZE)),
			OpenState::Folders { header, .. } => {
				if header.folder_count == 0 {
					let OpenState::Folders { header, ciphers } =
						std::mem::replace(&mut self.state, OpenState::Finished)
					else {
						unreachable!("matched above");
					};
					self.finish_cabinet(header, Vec::new(), &[], ciphers.is_some())?;
					return self.step();
				}

				let start = header.folders_offset();
				let range = start..start + header.folder_table_len();
				self.read(range)
			}
			OpenState::Files { header, folders, files_cipher } => {
				if header.file_count == 0 {
					let encrypted = files_cipher.is_some();
					let OpenState::Files { header, folders, .. } =
						std::mem::replace(&mut self.state, OpenState::Finished)
					else {
						unreachable!("matched above");
					};
					self.finish_cabinet(header, folders, &[], encrypted)?;
					return self.step();
				}

				let range = self.files_range(header, folders)?;
				self.read(range)
			}
			OpenState::Compressed(_) => self.step_compressed(),
			OpenState::Done(_) => {
				let OpenState::Done(xcp) = std::mem::replace(&mut self.state, OpenState::Finished) else {
					unreachable!("matched above");
				};
				Ok(Step::Done(*xcp))
			}
			OpenState::Finished => unreachable!("a finished machine is not stepped"),
		}
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), XcpError> {
		if let OpenState::Compressed(state) = &mut self.state {
			return state.input.feed(bytes);
		}

		let range = self.requested.take().expect("bytes are fed only after a read was requested");
		expect_len(&range, bytes)?;
		match std::mem::replace(&mut self.state, OpenState::Finished) {
			OpenState::Head => self.head(bytes),
			OpenState::Folders { header, ciphers } => {
				let mut table = bytes.to_vec();
				self.folders(header, ciphers, &mut table)
			}
			OpenState::Files { header, files_cipher, folders } => {
				let encrypted = files_cipher.is_some();
				let mut table = bytes.to_vec();
				if let Some(mut cipher) = files_cipher {
					cipher.apply(&mut table);
				}
				self.finish_cabinet(header, folders, &table, encrypted)
			}
			OpenState::Compressed(_) | OpenState::Done(_) | OpenState::Finished => {
				unreachable!("no read is requested in this state")
			}
		}
	}
}
