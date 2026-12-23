//! Reader and writer for Xbox 360 XContent packages (CON, LIVE, PIRS).
//!
//! XContent packages wrap an [STFS](https://docs.rs/stfs) or SVOD file system in a
//! signed header containing the content type, title metadata, license
//! entries, display names in all supported languages, and thumbnail images.
//!
//! The package magic identifies the signature type:
//! - `"CON "` -- console-signed (by a specific Xbox 360's keyvault)
//! - `"LIVE"` -- Microsoft-signed (LIVE marketplace content)
//! - `"PIRS"` -- Microsoft-signed (offline content like patches)
//!
//! [`XContentPackage::parse`] parses a package header for inspection. [`Package`] reads and writes one:
//! it opens [`ReadOnly`](xenon_io::access::ReadOnly), becomes writable with
//! [`Package::into_writable`], stages file and header changes in memory, and commits them in
//! place, rehashed and signed by a [`PackageSigner`].
//!
//! # Example
//!
//! ```no_run
//! use xcontent::Package;
//! use xcontent::PackageSigner;
//! use xcontent::xecrypt::ConsoleKind;
//! use xcontent::xecrypt::StrongSigningKey;
//! use xenon_io::FileSource;
//! use xenon_io::SharedBytes;
//!
//! let file = std::fs::OpenOptions::new().read(true).write(true).open("content.live")?;
//! let source = FileSource::new(file);
//!
//! let mut package = Package::open_stfs(&source)?.into_writable();
//! package.header_mut().set_title_name("Patched")?;
//! package.filesystem_mut().write_file("default.xex", SharedBytes::from(std::fs::read("new.xex")?))?;
//!
//! let signer = PackageSigner::Pirs(StrongSigningKey::builtin(ConsoleKind::Devkit));
//! let committed = package.commit(&source, &signer)?;
//! println!("content ID {}", committed.content_id);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod error;
mod header;
mod package;
mod parse;
mod sign;

pub use crate::error::XContentError;
pub use crate::header::DiscInfo;
pub use crate::header::HeaderField;
pub use crate::header::HeaderImage;
pub use crate::header::Locale;
pub use crate::header::RequiredMetadata;
pub use crate::header::TitleUpdateMetadata;
pub use crate::package::CommittedPackage;
pub use crate::package::CommittedVolume;
pub use crate::package::HeaderCommit;
pub use crate::package::OpenStfsPackage;
pub use crate::package::Package;
pub use crate::package::ReadHeader;
pub use crate::package::SharedFileSystem;
pub use crate::package::Stfs;
pub use crate::package::StfsFormatChoice;
pub use crate::package::StfsLayout;
pub use crate::package::StfsPackageCommit;
pub use crate::package::Svod;
pub use crate::package::VolumeKind;
pub use crate::parse::*;
pub use crate::sign::PackageSigner;
pub use xecrypt;
