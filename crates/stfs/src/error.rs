use std::io;

use thiserror::Error;

use crate::types::HashTableLevel;
use crate::types::Sha1Digest;

/// A block whose hash the hash tree records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashedBlock {
	/// The data block with this number.
	Data { block: usize },
	/// The hash table of `level` with this index, counted across its level. The top table's hash
	/// is the top hash table hash in the volume descriptor.
	Table { level: HashTableLevel, index: usize },
}

#[derive(Error, Debug)]
pub enum StfsError {
	#[error("Invalid STFS package header")]
	InvalidHeader,
	#[error("I/O error: {0}")]
	Io(#[from] std::io::Error),
	#[error("Invalid package type")]
	InvalidPackageType,
	#[error("Read error at offset {offset:#X}: {message}")]
	ReadError { offset: usize, message: String },
	#[error("reading bytes {start:#X}..{end:#X} of the package failed")]
	Read {
		start: usize,
		end: usize,
		#[source]
		source: io::Error,
	},
	#[error("the source returned {actual:#X} bytes for {start:#X}..{end:#X}")]
	ShortRead { start: usize, end: usize, actual: usize },
	#[error("Invalid block reference: block {block:#X} (allocated: {allocated:#X})")]
	InvalidBlock { block: usize, allocated: usize },
	#[error("Corrupt file table: {0}")]
	CorruptFileTable(String),
	#[error("Source read failed: {0}")]
	SourceError(Box<dyn std::error::Error + Send + Sync>),
	#[error("{hashed:?} at {address:#X} hashes to {actual:?}, but the hash tree records {expected:?}")]
	HashMismatch { hashed: HashedBlock, address: usize, expected: Sha1Digest, actual: Sha1Digest },
	#[error("the block chain starting at block {first:#X} runs past {expected} blocks or loops")]
	CorruptChain { first: usize, expected: usize },
	#[error("block {block:#X} links to block {next:#X}, which is not allocated")]
	BrokenLink { block: usize, next: usize },
	#[error("block {block:#X} is in use but marked free")]
	FreeBlockInUse { block: usize },
	#[error("{path} does not exist")]
	NotFound { path: String },
	#[error("{path} already exists")]
	AlreadyExists { path: String },
	#[error("{path} is not a directory")]
	NotADirectory { path: String },
	#[error("{path} is a directory")]
	IsADirectory { path: String },
	#[error("the directory {path} is not empty")]
	DirectoryNotEmpty { path: String },
	#[error("{path} names the root directory, which cannot be changed")]
	RootDirectory { path: String },
	#[error("{to} is inside {from}, which cannot move into itself")]
	MoveIntoDescendant { from: String, to: String },
	#[error("{name:?} is not a valid STFS file name")]
	InvalidName { name: String },
	#[error("{path} holds {len:#X} bytes, more than the {limit:#X} an STFS file can hold")]
	FileTooLarge { path: String, len: u64, limit: u64 },
	#[error("the volume would need more than the {limit:#X} directory entries an STFS volume can hold")]
	TooManyEntries { limit: usize },
	#[error("the volume would need {required:#X} blocks, more than the {limit:#X} an STFS volume can hold")]
	VolumeFull { required: usize, limit: usize },
	#[error("the volume holds {blocks:#X} blocks, so only a relayout changes its format")]
	VolumeNotEmpty { blocks: usize },
	#[error(transparent)]
	SourceRead(#[from] xenon_io::ReadError),
	#[error(transparent)]
	SourceWrite(#[from] xenon_io::WriteError),
}
