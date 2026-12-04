//! Streams the files of an XCP out of the archive: into a folder a file at a time, or into
//! memory for a browser that cannot write to a folder and for opening the package inside.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use xcp::EntryIndex;
use xcp::ExtractStep;
use xcp::Xcp;
use xcp::XcpError;
use xenon_io::AsyncReadAt;
use xenon_io::AsyncWriteAt;

use crate::io::FileHandle;
use crate::io::FileWriter;
use crate::io::FolderHandle;
use crate::tasks::Progress;
use crate::tasks::yield_now;
use crate::widgets::common::format_size;

/// Most bytes collected in memory.
pub const MEMORY_LIMIT: u64 = 1024 * 1024 * 1024;

/// Set by the UI to stop a running job between reads.
#[derive(Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
	pub fn cancel(&self) {
		self.0.store(true, Ordering::Relaxed);
	}

	fn is_cancelled(&self) -> bool {
		self.0.load(Ordering::Relaxed)
	}
}

#[derive(Debug, thiserror::Error)]
pub enum ExtractError {
	#[error("reading {name} failed: {source}")]
	Read { name: String, source: io::Error },
	#[error(transparent)]
	Xcp(#[from] XcpError),
	#[error("writing {path} failed: {source}")]
	Write { path: String, source: io::Error },
	#[error("{} is more than can be held in memory ({})", format_size(*.size), format_size(MEMORY_LIMIT))]
	TooLargeForMemory { size: u64 },
	#[error("cancelled")]
	Cancelled,
}

/// Where extracted files go.
pub enum Target<'a> {
	/// Files under a folder, at their paths in the archive.
	Folder(&'a FolderHandle),
	Memory,
}

/// The extracted files, in the order of `entries`.
pub enum Extracted {
	Files(Vec<FileHandle>),
	Bytes(Vec<Vec<u8>>),
}

struct OpenFile {
	handle: FileHandle,
	writer: FileWriter,
	written: u64,
}

/// Extracts `entries` of `xcp`, read from `file`, to `target`.
pub async fn extract(
	xcp: &Xcp,
	file: &FileHandle,
	entries: &[EntryIndex],
	target: Target<'_>,
	progress: &Progress,
	cancel: &Cancel,
) -> Result<Extracted, ExtractError> {
	let name = file.name();
	let read_error = |source| ExtractError::Read { name: name.clone(), source };
	let reader = file.reader().map_err(read_error)?;
	let mut extraction = xcp.extract(entries.iter().copied());
	let total = extraction.total();
	if matches!(target, Target::Memory) && total > MEMORY_LIMIT {
		return Err(ExtractError::TooLargeForMemory { size: total });
	}
	progress.set_total(total);

	let path = |index: EntryIndex| xcp.entry(index).map_or_else(String::new, |entry| entry.path().to_owned());
	let mut memory: HashMap<EntryIndex, Vec<u8>> = HashMap::new();
	let mut open: HashMap<EntryIndex, OpenFile> = HashMap::new();
	let mut done: HashMap<EntryIndex, FileHandle> = HashMap::new();
	if let Target::Folder(folder) = target {
		// Empty files produce no bytes, so they are created up front.
		for &index in entries.iter().filter(|index| xcp.entry(**index).is_some_and(|entry| entry.is_empty())) {
			let created = folder.create_file(&path(index)).await;
			let handle = created.map_err(|source| ExtractError::Write { path: path(index), source })?;
			done.insert(index, handle);
		}
	}

	let streamed: Result<(), ExtractError> = async {
		loop {
			let range = match extraction.step()? {
				ExtractStep::Read(range) => range,
				ExtractStep::Done => return Ok(()),
				ExtractStep::Data(chunk) => {
					let len = chunk.data.len() as u64;
					match target {
						Target::Memory => {
							let size = xcp.entry(chunk.entry).map_or(0, |entry| entry.len()) as usize;
							let bytes = memory.entry(chunk.entry).or_insert_with(|| Vec::with_capacity(size));
							bytes.extend_from_slice(chunk.data);
						}
						Target::Folder(folder) => {
							let index = chunk.entry;
							let write_error = |source| ExtractError::Write { path: path(index), source };
							let output = match open.entry(index) {
								Entry::Occupied(entry) => entry.into_mut(),
								Entry::Vacant(entry) => {
									progress.set_status(path(index));
									let handle = folder.create_file(&path(index)).await.map_err(write_error)?;
									let writer = handle.writer().map_err(write_error)?;
									entry.insert(OpenFile { handle, writer, written: 0 })
								}
							};
							output.writer.write_at(chunk.offset, chunk.data).await.map_err(write_error)?;
							output.written += len;

							// A browser applies a file's writes when its writer closes.
							if xcp.entry(index).is_some_and(|entry| entry.len() == output.written) {
								let output = open.remove(&index).expect("the file is open");
								output.writer.flush().await.map_err(write_error)?;
								done.insert(index, output.handle);
							}
						}
					}
					progress.advance(len);
					continue;
				}
			};

			if cancel.is_cancelled() {
				return Err(ExtractError::Cancelled);
			}
			let bytes = AsyncReadAt::read_at(&reader, &(), range).await.map_err(read_error)?;
			extraction.feed(bytes.as_ref())?;
			yield_now().await;
		}
	}
	.await;
	if let Err(error) = streamed {
		// A browser applies a file's writes when its writer closes, so a cut-short file keeps
		// what was written.
		for (_, output) in open {
			let _ = output.writer.flush().await;
		}
		return Err(error);
	}

	let extracted = match target {
		// An empty file produced no bytes.
		Target::Memory => {
			Extracted::Bytes(entries.iter().map(|index| memory.remove(index).unwrap_or_default()).collect())
		}
		Target::Folder(_) => Extracted::Files(entries.iter().filter_map(|index| done.remove(index)).collect()),
	};

	Ok(extracted)
}
