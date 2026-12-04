use std::io;
use std::ops::Range;

use thiserror::Error;
use xenon_io::ReadError;
use xenon_io::WriteError;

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
	#[error("the header declares {declared} data files; its data blocks fill {required}")]
	DataFileCountMismatch { declared: u32, required: u64 },
	#[error("data block count {count:#x} exceeds the {capacity:#x} data blocks the data files hold")]
	DataBlockCountTooLarge { count: u32, capacity: u64 },
	#[error(
		"commits write only packages of one data file that stores the descriptor block (flags {flags:#04x}, \
		 {data_file_count} data files)"
	)]
	CommitUnsupported { flags: u8, data_file_count: u32 },
	#[error("an image of {len:#x} bytes ends before the end of its volume descriptor at {required:#x}")]
	ImageTooShort { len: u64, required: u64 },
	#[error("an image of {data_blocks:#x} data blocks exceeds the {limit:#x} an SVOD volume descriptor counts")]
	ImageTooLong { data_blocks: u64, limit: u64 },
	#[error("group {group} holds {actual:#x} image bytes; the writer expects {expected:#x}")]
	GroupLength { group: u64, expected: u64, actual: u64 },
	#[error("{written} of the {groups} groups were written before the package was finished")]
	Unfinished { written: u64, groups: u64 },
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
	#[error("{path} does not exist")]
	NotFound { path: String },
	#[error("{path} already exists")]
	AlreadyExists { path: String },
	#[error("{path} is not a directory")]
	NotADirectory { path: String },
	#[error("the directory {path} is not empty")]
	DirectoryNotEmpty { path: String },
	#[error("{path:?} names the root directory, which cannot be removed, renamed or replaced")]
	RootPath { path: String },
	#[error("{name:?} in {path} is not a valid entry name")]
	InvalidEntryName { path: String, name: String },
	#[error("{name:?} in {path} holds {len} bytes, past the {limit} bytes an entry name holds")]
	NameTooLong { path: String, name: String, len: usize, limit: usize },
	#[error("{to} lies inside {from}, which cannot move into itself")]
	MoveIntoItself { from: String, to: String },
	#[error("{path} holds {size:#x} bytes, past the {limit:#x} bytes a GDF entry describes")]
	FileTooLarge { path: String, size: u64, limit: u64 },
	#[error("the directory table of {path} needs {size:#x} bytes, past the {limit:#x} bytes its entries can link")]
	DirectoryTooLarge { path: String, size: u64, limit: u64 },
	#[error("the image needs {data_blocks:#x} data blocks, past the {capacity:#x} one data file holds")]
	CapacityExceeded { data_blocks: u64, capacity: u64 },
	#[error("data block {data_block:#x} maps to an image sector past the 32-bit sector numbers of GDF")]
	SectorOutOfRange { data_block: u64 },
	#[error(
		"the commit was planned from revision {planned_revision} of image {planned_root_hash}, not {revision} of {root_hash}"
	)]
	StaleCommit { planned_root_hash: Sha1Digest, root_hash: Sha1Digest, planned_revision: u64, revision: u64 },
	#[error("the data file of a commit failed a read")]
	DataFileRead(#[from] ReadError),
	#[error("the data file of a commit failed a write")]
	DataFileWrite(#[from] WriteError),
}
