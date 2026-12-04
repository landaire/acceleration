//! Xbox 360 SVOD (Secure Virtual Optical Disc) parser and extractor.
//!
//! An installed SVOD package is an XContent header file and a `<header>.data` directory of
//! data files. The data files store a GDF disc image in 0x1000-byte blocks interleaved with
//! SHA-1 hash blocks. [`SvodLayout`] maps image offsets to data file byte ranges,
//! [`SvodPackage`] reads the GDF directory tree, [`SvodFileSystem`] stages changes to it and
//! commits them to the data file, and `svod_vfs::SvodVfs` serves the files through
//! `vfs::FileSystem`. [`god::GodWriter`] writes the data files of a Games on Demand package
//! from a disc image, and [`check`] checks a package's hash tree a group at a time.
//!
//! Reads check every block they touch against the package hash tree unless the layout is
//! given [`Verification::Unchecked`].
//!
//! This crate is sans-IO: data files are read through [`fskit::ReadAt`] with a
//! [`DataFileIndex`] context. [`SliceDataFiles`] serves in-memory data files such as memory
//! maps, and [`SingleDataFile`] serves `Data0000` from a source that commits also write.
//!
//! # Features
//!
//! - `vfs` -- enables `svod_vfs`.

pub mod check;
pub mod commit;
pub mod error;
pub mod file_system;
pub mod gdf;
pub mod god;
pub mod hash;
pub mod io;
pub mod layout;
pub mod package;
mod read;
#[cfg(feature = "vfs")]
pub mod svod_vfs;
mod tree;

pub use commit::SvodCommit;
pub use commit::SvodCommitted;
pub use error::SvodError;
pub use file_system::FileContents;
pub use file_system::FileSystemEntry;
pub use file_system::SvodFileSystem;
pub use gdf::DirectoryEntry;
pub use gdf::Extent;
pub use gdf::GdfAttributes;
pub use gdf::GdfVolumeDescriptor;
pub use gdf::Sector;
pub use hash::HashTable;
pub use hash::HashedBlock;
pub use hash::Sha1Digest;
pub use hash::Verification;
pub use io::SingleDataFile;
pub use io::SliceDataFiles;
pub use layout::DataFileIndex;
pub use layout::SvodFlags;
pub use layout::SvodLayout;
pub use layout::SvodVolume;
pub use package::SvodEntry;
pub use package::SvodPackage;
