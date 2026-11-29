use std::io;
use std::ops::Range;

use thiserror::Error;

use crate::gdf::Sector;
use crate::hash::HashedBlock;
use crate::hash::Sha1Digest;
use crate::layout::DataFileIndex;

#[derive(Debug, Error)]
pub enum SvodError {
	#[error("SVOD volume flags {flags:#04x} select a data layout that is not supported")]
	UnsupportedFlags { flags: u8 },
	#[error("SVOD packages with {count} data files are not supported")]
	UnsupportedDataFileCount { count: u32 },
	#[error("data block count {count:#x} exceeds the {capacity:#x} data blocks one data file holds")]
	DataBlockCountTooLarge { count: u32, capacity: u64 },
	#[error("the header declares {declared:#x} bytes of data files; the layout requires {required:#x}")]
	CombinedSizeMismatch { declared: u64, required: u64 },
	#[error("{actual} data files were supplied for a package of {expected}")]
	DataFileCount { expected: usize, actual: usize },
	#[error("data file {file} holds {actual:#x} bytes; the layout requires {expected:#x}")]
	DataFileLength { file: DataFileIndex, expected: u64, actual: u64 },
	#[error("image offset {image_offset:#x} precedes the stored data region")]
	BeforeDataRegion { image_offset: u64 },
	#[error("data range {range:#x?} extends past the {limit:#x} bytes of data blocks")]
	OutsideDataBlocks { range: Range<u64>, limit: u64 },
	#[error("reading {range:#x?} of data file {file} failed")]
	Read {
		file: DataFileIndex,
		range: Range<u64>,
		#[source]
		source: io::Error,
	},
	#[error("data file {file} returned {actual:#x} bytes for {range:#x?}")]
	ShortRead { file: DataFileIndex, range: Range<u64>, actual: usize },
	#[error("{block:?} has SHA-1 {calculated}, expected {expected}")]
	HashMismatch { block: HashedBlock, expected: Sha1Digest, calculated: Sha1Digest },
	#[error("the GDF volume descriptor magic is missing")]
	InvalidVolumeDescriptor,
	#[error("directory entry at {offset:#x} of the directory at sector {directory} is truncated")]
	TruncatedDirectoryEntry { directory: Sector, offset: usize },
	#[error("directory entry at {offset:#x} of the directory at sector {directory} is reached twice")]
	DirectoryEntryCycle { directory: Sector, offset: usize },
	#[error("directory entry at {offset:#x} of the directory at sector {directory} has invalid name {name:?}")]
	InvalidName { directory: Sector, offset: usize, name: Vec<u8> },
	#[error("the directory at sector {directory} is reached twice")]
	DirectoryCycle { directory: Sector },
	#[error(
		"the directory at sector {directory} holds {size:#x} bytes, past the {limit:#x} bytes its entries can link"
	)]
	DirectoryTableTooLarge { directory: Sector, size: u32, limit: u32 },
	#[error("the paths of the entries hold more than the {limit:#x} bytes of data blocks")]
	PathsExceedData { limit: u64 },
	#[error("{path} names the same host path as another entry, ignoring ASCII case")]
	DuplicatePath { path: String },
	#[error("the directory tables hold more than the {limit:#x} bytes of data blocks")]
	DirectoryTablesExceedData { limit: u64 },
	#[error("{path} is a directory")]
	NotAFile { path: String },
	#[error("writing extracted data failed")]
	Write(#[source] io::Error),
}
