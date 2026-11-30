use std::path::PathBuf;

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
	#[error("the package has no file {path}")]
	FileNotFound { path: String },
	#[error("{path} is a directory in the package, not a file")]
	NotAFile { path: String },
	#[error("{path} is replaced more than once")]
	DuplicateReplacement { path: String },
	#[error("the replacement for {path} is {actual:#X} bytes, but the file in the package is {expected:#X} bytes")]
	ReplacementSize { path: String, expected: u64, actual: u64 },
	#[error("the package's STFS hash tree or data is corrupt or truncated")]
	CorruptPackage(#[source] StfsError),
	#[error("rebuilding the STFS volume failed")]
	Rebuild(#[source] StfsError),
	#[error("signing the package failed")]
	Signing(#[from] xecrypt::Error),
	#[error("the output {} already exists", path.display())]
	OutputExists { path: PathBuf },
	#[error("creating the output {} failed", path.display())]
	CreateOutput {
		path: PathBuf,
		#[source]
		source: std::io::Error,
	},
}
