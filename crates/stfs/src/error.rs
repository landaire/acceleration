use thiserror::Error;

use crate::geometry::TableCopy;
use crate::geometry::TableId;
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

/// A block whose hash differs from the hash the hash tree records for it.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("{hashed:?} at {address:#X} hashes to {actual:?}, but the hash tree records {expected:?}")]
pub struct HashMismatch {
	pub hashed: HashedBlock,
	/// Offset of the block in the package.
	pub address: usize,
	pub expected: Sha1Digest,
	pub actual: Sha1Digest,
}

#[derive(Error, Debug)]
pub enum StfsError {
	#[error("Invalid STFS package header")]
	InvalidHeader,
	#[error("I/O error: {0}")]
	Io(#[from] std::io::Error),
	#[error("Invalid package type")]
	InvalidPackageType,
	#[error(transparent)]
	HashMismatch(#[from] HashMismatch),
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
	#[error("{path} has staged contents and no committed blocks")]
	Staged { path: String },
	#[error("the volume has no {copy:?} copy of {table:?}")]
	NoSuchTable { table: TableId, copy: TableCopy },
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
