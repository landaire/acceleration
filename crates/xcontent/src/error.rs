use stfs::StfsError;
use svod::SvodError;
use thiserror::Error;

use crate::header::HeaderField;
use crate::parse::FileSystemKind;

#[derive(Error, Debug)]
pub enum XContentError {
	#[error("Invalid XContent package magic")]
	InvalidMagic,
	#[error("Invalid XContent package header")]
	InvalidHeader,
	#[error("Invalid package type")]
	InvalidPackageType,
	#[error("Invalid STFS")]
	InvalidStfs(#[from] StfsError),
	#[error("the SVOD volume is invalid")]
	Svod(#[from] SvodError),
	#[error("{kind:?} file systems in XContent packages are not supported")]
	UnsupportedFilesystem { kind: FileSystemKind },
	#[error("the package stores a {found:?} volume, not a {expected:?} volume")]
	WrongVolume { expected: FileSystemKind, found: FileSystemKind },
	#[error("the SVOD file system is stored in the package data files, not in the header file")]
	SvodDataFilesRequired,
	#[error("I/O error")]
	Io(#[from] std::io::Error),
	#[error(transparent)]
	Read(#[from] xenon_io::ReadError),
	#[error(transparent)]
	Write(#[from] xenon_io::WriteError),
	#[error("{field:?} holds {len:#X} units, more than its {limit:#X}")]
	FieldTooLong { field: HeaderField, len: usize, limit: usize },
	#[error("{field:?} needs metadata version 2, but the header has version {metadata_version}")]
	FieldUnavailable { field: HeaderField, metadata_version: u32 },
	#[error("only a read-only volume can be compacted")]
	CompactReadWrite,
	#[error("signing the package failed")]
	Signing(#[from] xecrypt::Error),
}
