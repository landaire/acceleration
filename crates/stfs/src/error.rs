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
	#[error("the package is truncated: bytes {start:#X}..{end:#X} lie past its end at {len:#X}")]
	Truncated { start: usize, end: usize, len: usize },
	#[error("Invalid block reference: block {block:#X} (allocated: {allocated:#X})")]
	InvalidBlock { block: usize, allocated: usize },
	#[error("Corrupt file table: {0}")]
	CorruptFileTable(String),
	#[error("Source read failed: {0}")]
	SourceError(Box<dyn std::error::Error + Send + Sync>),
	#[error("{hashed:?} at {address:#X} hashes to {actual:?}, but the hash tree records {expected:?}")]
	HashMismatch { hashed: HashedBlock, address: usize, expected: Sha1Digest, actual: Sha1Digest },
	#[error("the new contents of {name} end after {actual:#X} bytes, but the file is {expected:#X} bytes")]
	ContentsTooShort { name: String, expected: usize, actual: usize },
	#[error("the new contents of {name} are longer than the file's {expected:#X} bytes")]
	ContentsTooLong { name: String, expected: usize },
	#[error("data block {block:#X} is rewritten more than once")]
	BlockRewrittenTwice { block: usize },
}
