//! Reader for Xbox and Xbox 360 game disc (GDF) images, the file system that the tools also
//! call XDVDFS.
//!
//! The volume descriptor is sector 32 of the volume. A directory is a table of entries that
//! forms a binary search tree ordered by name, compared without regard to ASCII case. File data
//! is stored in one extent of whole 2048-byte sectors. An image may hold only the game
//! partition, or a whole Xbox or Xbox 360 disc with the game partition at the offset its disc
//! layout uses; [`GdfVolume::open`] finds the volume in either.
//!
//! Validation follows the console kernel: both signatures of the volume descriptor must match,
//! an extent must end inside the volume, an entry must not cross a sector, and a subtree link
//! must point forward inside its table.
//!
//! ```no_run
//! use xenon_io::SliceSource;
//!
//! fn list(image: &[u8]) -> Result<(), gdf::GdfError> {
//!     let source = SliceSource(image);
//!     let volume = gdf::GdfVolume::open(&source, image.len() as u64)?;
//!     for (path, entry) in volume.walk(&source)? {
//!         println!("{path} {:#x}", entry.extent.size);
//!     }
//!     Ok(())
//! }
//! ```
//!
//! # Features
//!
//! - `vfs` -- enables [`gdf_vfs`], a read-only [`vfs::FileSystem`] over a volume.
//! - `test-image` -- enables `test_image`, a builder of small images for other crates' tests.

mod directory;
mod error;
#[cfg(feature = "vfs")]
pub mod gdf_vfs;
#[cfg(any(test, feature = "test-image"))]
pub mod test_image;
mod volume;

pub use directory::Attributes;
pub use directory::DirectoryEntry;
pub use error::GdfError;
pub use volume::DiscLayout;
pub use volume::Extent;
pub use volume::FileTime;
pub use volume::GdfVolume;
pub use volume::SECTOR_SIZE;
pub use volume::Sector;
