//! Xbox 360 STFS (Secure Transacted File System) reader and writer.
//!
//! STFS is the filesystem format used inside Xbox 360 XContent packages
//! (CON, LIVE, PIRS). It's a hash-tree filesystem where every data block has
//! a SHA-1 hash stored in a separate hash table, making tampering detectable.
//!
//! This crate is sans-IO. Reads go through [`xenon_io::ReadAt`], so any random-access source
//! works: [`xenon_io::SliceSource`] over a byte slice or memory map, or [`xenon_io::FileSource`].
//! Changes are written by a [`xenon_io::WriteMachine`] that names each read and write.
//!
//! [`StfsFileSystem`] is the volume as a file system. It opens [`ReadOnly`]; with
//! [`ReadWrite`] access, files can be written at any size, created, moved, renamed and removed.
//! The changes are staged in memory until [`StfsFileSystem::commit`] writes them in place,
//! touching only the blocks, directory records and hash tables that change. The new volume
//! descriptor belongs in the XContent header, which the `xcontent` crate writes and signs.
//!
//! # Example
//!
//! ```no_run
//! use stfs::StfsFileSystem;
//! use xenon_io::FileSource;
//! use xenon_io::SharedBytes;
//!
//! let file = std::fs::OpenOptions::new().read(true).write(true).open("savegame.bin")?;
//! let source = FileSource::new(file);
//!
//! let mut volume = StfsFileSystem::open(&source)?.into_writable();
//! for path in volume.files() {
//!     println!("{path}");
//! }
//!
//! volume.rename("savegame.dat", "backup/savegame.dat").ok();
//! volume.write_file("savegame.dat", SharedBytes::from(vec![0u8; 0x2345]))?;
//! let committed = volume.commit(&source)?;
//! println!("new top hash: {:?}", committed.descriptor.top_hash_table_hash);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # VFS integration
//!
//! With the `vfs` feature enabled, [`stfs_vfs::StfsVfs`] implements [`vfs::FileSystem`] over a
//! [`StfsFileSystem`] of either access.
//!
//! # Features
//!
//! - `vfs` -- enables [`stfs_vfs`].
//! - `async-vfs`: also implements `vfs::async_vfs::AsyncFileSystem` for
//!   `StfsVfs`. Implies `vfs`.
//! - `base64-serde`: serializes byte-array fields as base64 strings instead
//!   of raw serde bytes.

pub mod commit;
pub mod error;
pub mod file_table;
pub mod fs;
mod geometry;
pub mod hash;
pub mod hashing;
pub mod header;
pub mod io;
pub mod package;
mod record;
pub mod relayout;
pub(crate) mod serde_bytes;
pub(crate) mod serde_hex;
#[cfg(feature = "vfs")]
pub mod stfs_vfs;
mod table;
pub mod types;

pub use commit::StfsCommit;
pub use commit::StfsCommitted;
pub use error::HashedBlock;
pub use error::StfsError;
pub use file_table::StfsFileEntry;
pub use file_table::StfsFileTable;
pub use file_table::StfsTreeNode;
pub use file_table::WalkEntry;
pub use fs::EntryKind;
pub use fs::EntryMetadata;
pub use fs::MAX_FILE_SIZE;
pub use fs::StfsFileSystem;
pub use geometry::TableId;
pub use hash::HashTableMeta;
pub use header::StfsVolumeDescriptor;
pub use header::SvodVolumeDescriptor;
pub use header::XContentHeader;
pub use io::ReadAt;
pub use io::SliceSource;
pub use package::StfsPackage;
pub use record::EntryIndex;
pub use record::StfsTimestamp;
pub use relayout::StfsRelayout;
pub use types::*;
pub use xenon_io::access::ReadOnly;
pub use xenon_io::access::ReadWrite;
