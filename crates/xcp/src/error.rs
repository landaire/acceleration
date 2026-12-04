use svod::SvodError;
use thiserror::Error;
use xcontent::FileSystemKind;
use xcontent::XContentError;
use xenon_io::ReadError;

use crate::cabinet::FolderIndex;

#[derive(Debug, Error)]
pub enum XcpError {
	#[error(transparent)]
	Read(#[from] ReadError),
	#[error("{len} bytes is too short for an XCP package")]
	TooShort { len: u64 },
	#[error("the package is encrypted; its package key is needed")]
	KeyRequired,
	#[error("the package key does not decrypt this package")]
	WrongKey,
	#[error("the cabinet continues in other cabinets (flags {flags:#06x}), which is not supported")]
	Spanned { flags: u16 },
	#[error(
		"the encrypted cabinet reserves {header:#x} header bytes and {folder:#x} bytes per folder, too few for its \
		 RC4 headers"
	)]
	MissingReserve { header: u16, folder: u8 },
	#[error("the file table at {files_offset:#x} does not end before the first data block at {data_offset:#x}")]
	FileTableOverlapsData { files_offset: u64, data_offset: u64 },
	#[error("file {file} names folder {folder}, but the cabinet has {count} folders")]
	FolderOutOfRange { file: usize, folder: u16, count: u16 },
	#[error("file {file} is continued from or in another cabinet")]
	ContinuedFile { file: usize },
	#[error("the name of file {file} runs past the file table")]
	UnterminatedName { file: usize },
	#[error("the archive ends at {len:#x}; {needed:#x} more bytes were needed at {offset:#x}")]
	Truncated { offset: u64, needed: u64, len: u64 },
	#[error("folder {folder} uses compression type {kind:#06x}; only stored, MSZIP and LZX folders are supported")]
	UnsupportedCompression { folder: FolderIndex, kind: u16 },
	#[error("folder {folder} declares an LZX window of 2^{window_bits} bytes; cabinets use 2^15 to 2^21")]
	LzxWindow { folder: FolderIndex, window_bits: u8 },
	#[error("block {block} of folder {folder} decodes to {size:#x} bytes, more than a block holds")]
	BlockTooLarge { folder: FolderIndex, block: u16, size: usize },
	#[error("block {block} of folder {folder} stores checksum {stored:#010x}, but its bytes sum to {computed:#010x}")]
	Checksum { folder: FolderIndex, block: u16, stored: u32, computed: u32 },
	#[error("stored block {block} of folder {folder} holds {compressed:#x} bytes but declares {uncompressed:#x}")]
	StoredSizeMismatch { folder: FolderIndex, block: u16, compressed: usize, uncompressed: usize },
	#[error("MSZIP block {block} of folder {folder} does not start with its CK signature")]
	MsZipSignature { folder: FolderIndex, block: u16 },
	#[error("MSZIP block {block} of folder {folder} is corrupt")]
	MsZip { folder: FolderIndex, block: u16 },
	#[error("LZX block {block} of folder {folder} is corrupt: {source}")]
	Lzx {
		folder: FolderIndex,
		block: u16,
		#[source]
		source: xenon_lzx::Error,
	},
	#[error("folder {folder} ends after {blocks} blocks, before the files it holds")]
	FolderEnded { folder: FolderIndex, blocks: u16 },
	#[error("the compressed package is corrupt near offset {offset:#x}")]
	Inflate { offset: u64 },
	#[error("the compressed package ends after {produced:#x} of its {expected:#x} bytes")]
	StreamEnded { produced: u64, expected: u64 },
	#[error("the compressed package's header declares {size:#x} header bytes")]
	HeaderSize { size: u32 },
	#[error("the compressed package's header: {0}")]
	Header(#[from] XContentError),
	#[error("the compressed package holds a {kind:?} volume; only SVOD packages are unpacked")]
	UnsupportedVolume { kind: FileSystemKind },
	#[error("the compressed package's header declares {count} data files holding {size:#x} bytes")]
	DataFiles { count: u32, size: u64 },
	#[error("the compressed package's SVOD volume: {0}")]
	Volume(#[from] SvodError),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeyError {
	#[error("the key is empty")]
	Empty,
	#[error("the key has an odd number of hex digits")]
	OddLength,
	#[error("{character:?} at position {position} is not a hex digit")]
	NotHex { position: usize, character: char },
}
