//! Streaming extraction. An [`Extraction`] reads the archive front to back in large pieces,
//! decrypts and decodes it, and hands out the bytes of the chosen files in order. It keeps one
//! read and one decoded block in memory, whatever the size of the archive.

use std::ops::Range;

use xenon_io::AsyncReadAt;
use xenon_io::ReadAt;
use xenon_io::ReadError;
use xenon_io::ReadErrorKind;
use xenon_lzx::Decoder;

use crate::archive::EntryIndex;
use crate::archive::EntrySource;
use crate::archive::Xcp;
use crate::cabinet;
use crate::cabinet::Compression;
use crate::cabinet::FolderIndex;
use crate::cabinet::MAX_BLOCK_SIZE;
use crate::error::XcpError;
use crate::inflate;
use crate::inflate::Inflater;
use crate::inflate::Status;
use crate::input::Input;

/// A run of one file's bytes.
#[derive(Debug, Clone, Copy)]
pub struct Chunk<'a> {
	pub entry: EntryIndex,
	/// Offset of `data` in the file.
	pub offset: u64,
	pub data: &'a [u8],
}

/// What an [`Extraction`] needs or produced.
#[derive(Debug)]
pub enum ExtractStep<'a> {
	/// Read this range of the archive and pass its bytes to [`Extraction::feed`].
	Read(Range<u64>),
	/// The next bytes of a chosen file; step again for more.
	Data(Chunk<'a>),
	/// Every chosen file was produced in full.
	Done,
}

/// The bytes of a file, as offsets in its folder or in the decompressed stream.
#[derive(Debug, Clone, Copy)]
struct Target {
	entry: EntryIndex,
	start: u64,
	end: u64,
}

/// Hands out the chosen targets' parts of consecutive pieces of a decoded stream.
#[derive(Debug, Default)]
struct Targets {
	/// Ordered by start.
	targets: Vec<Target>,
	/// The first target that does not end before the current piece.
	first_open: usize,
	/// The next target to look at for the current piece.
	cursor: usize,
}

impl Targets {
	fn new(mut targets: Vec<Target>) -> Self {
		targets.retain(|target| target.end > target.start);
		targets.sort_by_key(|target| (target.start, target.entry));

		Self { targets, first_open: 0, cursor: 0 }
	}

	fn end(&self) -> u64 {
		self.targets.iter().map(|target| target.end).max().unwrap_or(0)
	}

	/// The next part of the piece at `piece` that belongs to a target: its target, its offset
	/// in the target, and its range in the piece.
	fn next_part(&mut self, piece: Range<u64>) -> Option<(EntryIndex, u64, Range<usize>)> {
		while let Some(target) = self.targets.get(self.cursor).copied() {
			if target.start >= piece.end {
				break;
			}

			self.cursor += 1;
			let start = target.start.max(piece.start);
			let end = target.end.min(piece.end);
			if start < end {
				let range = (start - piece.start) as usize..(end - piece.start) as usize;
				return Some((target.entry, start - target.start, range));
			}
		}

		None
	}

	/// Moves on from a piece that ended at `end`.
	fn finish_piece(&mut self, end: u64) {
		while self.targets.get(self.first_open).is_some_and(|target| target.end <= end) {
			self.first_open += 1;
		}
		self.cursor = self.first_open;
	}
}

/// Extracts the chosen files of an [`Xcp`]; see [`Xcp::extract`].
pub struct Extraction<'x> {
	xcp: &'x Xcp,
	total: u64,
	inner: Inner,
}

#[expect(clippy::large_enum_variant, reason = "one per extraction; the stream state is boxed for its inflate window")]
enum Inner {
	Cabinet(CabinetExtraction),
	Stream(Box<StreamExtraction>),
}

impl Xcp {
	/// Extracts `entries`, in the archive's order rather than the given one.
	pub fn extract(&self, entries: impl IntoIterator<Item = EntryIndex>) -> Extraction<'_> {
		let mut chosen: Vec<EntryIndex> = entries.into_iter().filter(|index| index.0 < self.entries.len()).collect();
		chosen.sort();
		chosen.dedup();

		let total = chosen.iter().map(|index| self.entries[index.0].len).sum();
		let inner = match self.kind {
			crate::XcpKind::Compressed => Inner::Stream(Box::new(StreamExtraction::new(self, &chosen))),
			crate::XcpKind::Cabinet { .. } => Inner::Cabinet(CabinetExtraction::new(self, &chosen)),
		};

		Extraction { xcp: self, total, inner }
	}

	pub fn extract_all(&self) -> Extraction<'_> {
		self.extract((0..self.entries.len()).map(EntryIndex))
	}

	/// Extracts `entries` from `source`, passing each run of bytes to `sink`.
	pub fn read_entries<R>(
		&self,
		source: &R,
		entries: impl IntoIterator<Item = EntryIndex>,
		mut sink: impl FnMut(Chunk<'_>),
	) -> Result<(), XcpError>
	where
		R: ReadAt,
	{
		let mut extraction = self.extract(entries);
		loop {
			let range = match extraction.step()? {
				ExtractStep::Read(range) => range,
				ExtractStep::Data(chunk) => {
					sink(chunk);
					continue;
				}
				ExtractStep::Done => return Ok(()),
			};
			let bytes = ReadAt::read_at(source, &(), range.clone())
				.map_err(|error| ReadError { range, kind: ReadErrorKind::Io(error) })?;
			extraction.feed(bytes.as_ref())?;
		}
	}

	pub async fn read_entries_async<R>(
		&self,
		source: &R,
		entries: impl IntoIterator<Item = EntryIndex>,
		mut sink: impl FnMut(Chunk<'_>),
	) -> Result<(), XcpError>
	where
		R: AsyncReadAt,
	{
		let mut extraction = self.extract(entries);
		loop {
			let range = match extraction.step()? {
				ExtractStep::Read(range) => range,
				ExtractStep::Data(chunk) => {
					sink(chunk);
					continue;
				}
				ExtractStep::Done => return Ok(()),
			};
			let bytes = AsyncReadAt::read_at(source, &(), range.clone())
				.await
				.map_err(|error| ReadError { range, kind: ReadErrorKind::Io(error) })?;
			extraction.feed(bytes.as_ref())?;
		}
	}
}

impl Extraction<'_> {
	/// Bytes of the chosen files together.
	pub fn total(&self) -> u64 {
		self.total
	}

	pub fn step(&mut self) -> Result<ExtractStep<'_>, XcpError> {
		match &mut self.inner {
			Inner::Cabinet(extraction) => extraction.step(self.xcp),
			Inner::Stream(extraction) => extraction.step(),
		}
	}

	/// Supplies the bytes of the range the last [`Extraction::step`] requested.
	pub fn feed(&mut self, bytes: &[u8]) -> Result<(), XcpError> {
		match &mut self.inner {
			Inner::Cabinet(extraction) => extraction.feed(bytes),
			Inner::Stream(extraction) => extraction.input.feed(bytes),
		}
	}
}

struct CabinetExtraction {
	/// Folders with chosen files, in folder order, each with its chosen files.
	plans: Vec<(FolderIndex, Targets)>,
	next_plan: usize,
	run: Option<FolderRun>,
}

struct FolderRun {
	folder: FolderIndex,
	targets: Targets,
	end: u64,
	input: Input,
	decoder: BlockDecoder,
	next_block: u16,
	block: Vec<u8>,
	/// Folder offset of the block's first byte.
	block_start: u64,
}

enum BlockDecoder {
	Stored,
	MsZip(Box<Inflater>),
	Lzx(Box<Decoder<Vec<u8>>>),
}

impl CabinetExtraction {
	fn new(xcp: &Xcp, chosen: &[EntryIndex]) -> Self {
		let mut by_folder: Vec<Vec<Target>> = vec![Vec::new(); xcp.folders.len()];
		for &index in chosen {
			let entry = &xcp.entries[index.0];
			let EntrySource::Cabinet { folder, offset } = entry.source else {
				continue;
			};
			let target = Target { entry: index, start: u64::from(offset), end: u64::from(offset) + entry.len };
			by_folder[usize::from(folder.0)].push(target);
		}

		let plans = by_folder
			.into_iter()
			.enumerate()
			.map(|(folder, targets)| (FolderIndex(folder as u16), Targets::new(targets)))
			.filter(|(_, targets)| !targets.targets.is_empty())
			.collect();

		Self { plans, next_plan: 0, run: None }
	}

	fn start_folder(xcp: &Xcp, folder: FolderIndex, targets: Targets) -> Result<FolderRun, XcpError> {
		let entry = &xcp.folders[usize::from(folder.0)];
		let decoder = match entry.compression {
			Compression::Stored => BlockDecoder::Stored,
			Compression::MsZip => BlockDecoder::MsZip(Box::new(Inflater::new())),
			Compression::Lzx { window_bits } => {
				let window = vec![0; 1usize << window_bits];
				let decoder = Decoder::new(window, MAX_BLOCK_SIZE).map_err(|source| XcpError::Lzx {
					folder,
					block: 0,
					source,
				})?;
				BlockDecoder::Lzx(Box::new(decoder))
			}
			Compression::Unsupported { kind } => return Err(XcpError::UnsupportedCompression { folder, kind }),
		};

		Ok(FolderRun {
			folder,
			end: targets.end(),
			targets,
			input: Input::new(u64::from(entry.data_offset), xcp.archive_len, entry.cipher.clone()),
			decoder,
			next_block: 0,
			block: Vec::with_capacity(MAX_BLOCK_SIZE),
			block_start: 0,
		})
	}

	fn step(&mut self, xcp: &Xcp) -> Result<ExtractStep<'_>, XcpError> {
		loop {
			let run = match &mut self.run {
				Some(run) => run,
				None => {
					let Some((folder, targets)) = self.plans.get_mut(self.next_plan) else {
						return Ok(ExtractStep::Done);
					};
					let folder = *folder;
					let targets = std::mem::take(targets);
					self.next_plan += 1;
					self.run.insert(Self::start_folder(xcp, folder, targets)?)
				}
			};

			let block_end = run.block_start + run.block.len() as u64;
			if let Some((entry, offset, range)) = run.targets.next_part(run.block_start..block_end) {
				let Some(run) = &self.run else {
					unreachable!("the run was just used");
				};
				return Ok(ExtractStep::Data(Chunk { entry, offset, data: &run.block[range] }));
			}

			run.targets.finish_piece(block_end);
			if block_end >= run.end {
				self.run = None;
				continue;
			}

			if let Some(range) = run.decode_block(xcp)? {
				return Ok(ExtractStep::Read(range));
			}
		}
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), XcpError> {
		let run = self.run.as_mut().expect("bytes are fed only while a folder is read");

		run.input.feed(bytes)
	}
}

impl FolderRun {
	/// Decodes the next block, or names the read it needs first.
	fn decode_block(&mut self, xcp: &Xcp) -> Result<Option<Range<u64>>, XcpError> {
		let folder = self.folder;
		let block = self.next_block;
		let block_count = xcp.folders[usize::from(folder.0)].block_count;
		if block >= block_count {
			return Err(XcpError::FolderEnded { folder, blocks: block_count });
		}

		let header_len = cabinet::DATA_HEADER_SIZE + usize::from(xcp.data_reserve);
		if let Some(range) = self.input.need(header_len)? {
			return Ok(Some(range));
		}
		let compressed_size = usize::from(cabinet::read_u16(self.input.available(), 4));
		if let Some(range) = self.input.need(header_len + compressed_size)? {
			return Ok(Some(range));
		}

		let available = self.input.available();
		let (header, payload) = available[..header_len + compressed_size].split_at(header_len);
		let stored_checksum = cabinet::read_u32(header, 0);
		let uncompressed_size = usize::from(cabinet::read_u16(header, 6));
		if uncompressed_size > MAX_BLOCK_SIZE {
			return Err(XcpError::BlockTooLarge { folder, block, size: uncompressed_size });
		}

		// A zero checksum means the packer did not compute one.
		if stored_checksum != 0 {
			let computed = cabinet::checksum(&header[4..], cabinet::checksum(payload, 0));
			if computed != stored_checksum {
				return Err(XcpError::Checksum { folder, block, stored: stored_checksum, computed });
			}
		}

		self.block_start += self.block.len() as u64;
		self.block.clear();
		match &mut self.decoder {
			BlockDecoder::Stored => {
				if compressed_size != uncompressed_size {
					return Err(XcpError::StoredSizeMismatch {
						folder,
						block,
						compressed: compressed_size,
						uncompressed: uncompressed_size,
					});
				}
				self.block.extend_from_slice(payload);
			}
			BlockDecoder::MsZip(inflater) => {
				let Some(mut input) = payload.strip_prefix(b"CK") else {
					return Err(XcpError::MsZipSignature { folder, block });
				};

				inflater.restart();
				loop {
					// One byte past the declared size is enough to tell that a block runs over.
					let limit = uncompressed_size - self.block.len() + 1;
					let inflated = inflater
						.inflate(input, inflate::RAW_WHOLE, limit)
						.map_err(|_| XcpError::MsZip { folder, block })?;
					input = &input[inflated.consumed..];
					let output = inflater.window(inflated.output);
					if self.block.len() + output.len() > uncompressed_size {
						return Err(XcpError::MsZip { folder, block });
					}
					self.block.extend_from_slice(output);
					match inflated.status {
						Status::Ended => break,
						Status::WindowFull => {}
						// A block may end at its declared size without a final deflate block.
						Status::NeedsInput | Status::InputEnded if self.block.len() == uncompressed_size => break,
						Status::NeedsInput | Status::InputEnded => return Err(XcpError::MsZip { folder, block }),
					}
				}
				if self.block.len() != uncompressed_size {
					return Err(XcpError::MsZip { folder, block });
				}
			}
			BlockDecoder::Lzx(decoder) => {
				self.block.resize(uncompressed_size, 0);
				decoder.decompress(payload, &mut self.block).map_err(|source| XcpError::Lzx {
					folder,
					block,
					source,
				})?;
			}
		}

		self.input.consume(header_len + compressed_size);
		self.next_block += 1;

		Ok(None)
	}
}

struct StreamExtraction {
	targets: Targets,
	end: u64,
	stream_len: u64,
	input: Input,
	inflater: Inflater,
	/// The decoded bytes not yet handed out, in the window.
	output: Range<usize>,
	/// Stream offset of the first byte of `output`.
	produced: u64,
}

impl StreamExtraction {
	fn new(xcp: &Xcp, chosen: &[EntryIndex]) -> Self {
		let targets: Vec<Target> = chosen
			.iter()
			.filter_map(|&index| {
				let entry = &xcp.entries[index.0];
				let EntrySource::Stream { offset } = entry.source else {
					return None;
				};
				Some(Target { entry: index, start: offset, end: offset + entry.len })
			})
			.collect();
		let targets = Targets::new(targets);

		Self {
			end: targets.end(),
			targets,
			stream_len: xcp.stream_len,
			input: Input::new(0, xcp.archive_len, None),
			inflater: Inflater::new(),
			output: 0..0,
			produced: 0,
		}
	}

	fn step(&mut self) -> Result<ExtractStep<'_>, XcpError> {
		loop {
			let piece = self.produced..self.produced + self.output.len() as u64;
			if let Some((entry, offset, range)) = self.targets.next_part(piece.clone()) {
				let start = self.output.start;
				let data = self.inflater.window(start + range.start..start + range.end);
				return Ok(ExtractStep::Data(Chunk { entry, offset, data }));
			}

			self.targets.finish_piece(piece.end);
			self.produced = piece.end;
			self.output = 0..0;
			if self.produced >= self.end {
				return Ok(ExtractStep::Done);
			}

			if self.input.available().is_empty() {
				match self.input.more() {
					Some(range) => return Ok(ExtractStep::Read(range)),
					None => return Err(XcpError::StreamEnded { produced: self.produced, expected: self.stream_len }),
				}
			}

			let offset = self.input.offset();
			let inflated = self
				.inflater
				.inflate(self.input.available(), inflate::ZLIB, usize::MAX)
				.map_err(|_| XcpError::Inflate { offset })?;
			self.input.consume(inflated.consumed);
			self.output = inflated.output;
			match inflated.status {
				Status::Ended => self.inflater.restart(),
				Status::WindowFull => {}
				Status::NeedsInput | Status::InputEnded => {
					let pending = self.input.available().len();
					if pending > 0 && self.output.is_empty() {
						match self.input.need(pending + 1) {
							Ok(Some(range)) => return Ok(ExtractStep::Read(range)),
							Ok(None) => {}
							Err(_) => {
								return Err(XcpError::StreamEnded {
									produced: self.produced,
									expected: self.stream_len,
								});
							}
						}
					}
				}
			}
		}
	}
}
