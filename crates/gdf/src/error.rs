use thiserror::Error;

use crate::volume::Sector;

#[derive(Debug, Error)]
pub enum GdfError {
	#[error("no GDF volume descriptor at sector 32 of the image or of a known game partition")]
	UnrecognizedVolume,
	#[error("reading {len:#x} bytes at offset {offset:#x}")]
	Read {
		offset: u64,
		len: u64,
		#[source]
		source: std::io::Error,
	},
	#[error("the extent of {size:#x} bytes at sector {sector} ends past the {sector_count} sectors of the volume")]
	ExtentOutOfRange { sector: Sector, size: u32, sector_count: u64 },
	#[error("the entry at offset {offset:#x} of the directory at sector {directory} crosses a sector boundary")]
	EntryCrossesSector { directory: Sector, offset: u64 },
	#[error(
		"the entry at offset {from:#x} of the directory at sector {directory} links to offset {to:#x}, which is not \
		 after it in the table"
	)]
	InvalidSubtree { directory: Sector, from: u64, to: u64 },
	#[error("the directory at sector {directory} has an entry named {name:?}, which is not a usable path component")]
	InvalidName { directory: Sector, name: Vec<u8> },
	#[error("the directory at sector {directory} has more than one entry named {name:?}")]
	DuplicateName { directory: Sector, name: String },
	#[error("the directory table at sector {directory} is reachable through more than one entry")]
	DirectoryRevisited { directory: Sector },
	#[error("{path:?} does not exist")]
	NotFound { path: String },
	#[error("{path:?} is not a directory")]
	NotADirectory { path: String },
}
