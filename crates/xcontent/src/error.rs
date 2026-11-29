use stfs::StfsError;
use thiserror::Error;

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
	#[error("{kind:?} file systems in XContent packages are not supported")]
	UnsupportedFilesystem { kind: FileSystemKind },
	#[error("the SVOD file system is stored in the package data files, not in the header file")]
	SvodDataFilesRequired,
	#[error("I/O error")]
	Io(#[from] std::io::Error),
}
