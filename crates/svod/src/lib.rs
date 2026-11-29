//! Xbox 360 SVOD (Secure Virtual Optical Disc) parser and extractor.
//!
//! An installed SVOD package is an XContent header file and a `<header>.data` directory of
//! data files. The data files store a GDF disc image in 0x1000-byte blocks interleaved with
//! SHA-1 hash blocks. [`SvodLayout`] maps image offsets to data file byte ranges,
//! [`SvodPackage`] reads the GDF directory tree, and `svod_vfs::SvodVfs` serves the files
//! through `vfs::FileSystem`.
//!
//! Reads check every block they touch against the package hash tree unless the layout is
//! given [`Verification::Unchecked`].
//!
//! This crate is sans-IO: data files are read through [`fskit::ReadAt`] with a
//! [`DataFileIndex`] context. [`SliceDataFiles`] serves in-memory data files such as memory
//! maps.
//!
//! # Features
//!
//! - `vfs` -- enables `svod_vfs`.

pub mod error;
pub mod gdf;
pub mod hash;
pub mod io;
pub mod layout;
pub mod package;
mod read;
#[cfg(feature = "vfs")]
pub mod svod_vfs;

pub use error::SvodError;
pub use gdf::DirectoryEntry;
pub use gdf::Extent;
pub use gdf::GdfAttributes;
pub use gdf::GdfVolumeDescriptor;
pub use gdf::Sector;
pub use hash::HashedBlock;
pub use hash::Sha1Digest;
pub use hash::Verification;
pub use io::SliceDataFiles;
pub use layout::DataFileIndex;
pub use layout::SvodFlags;
pub use layout::SvodLayout;
pub use layout::SvodVolume;
pub use package::SvodEntry;
pub use package::SvodPackage;
