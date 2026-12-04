//! Reads Xbox 360 XDK remote recovery packages (`XDKRecoveryXenon*.exe`) and
//! plans the console operations of a development kit recovery.
//!
//! ```no_run
//! use rootcause::Report;
//! use xdk_recovery::Plan;
//! use xdk_recovery::Platform;
//! use xdk_recovery::RecoveryPackage;
//! use xdk_recovery::Selection;
//! use xdk_recovery::Step;
//!
//! fn list(executable: &[u8]) -> Result<(), Report> {
//!     let package = RecoveryPackage::from_executable(executable)?;
//!     let selection = Selection {
//!         platform: Platform("t".to_string()),
//!         version: package.settings().default_version(),
//!         optional_components: true,
//!         extended_packages: true,
//!     };
//!     let plan = Plan::new(&package, &selection)?;
//!     for step in plan.steps() {
//!         if let Step::Upload(upload) = step {
//!             println!("{} {:#x}", upload.name, upload.size);
//!         }
//!     }
//!     Ok(())
//! }
//! ```

pub mod cabinet;
mod crc;
mod error;
mod group;
mod manifest;
mod package;
mod plan;
mod settings;

pub use crc::UploadCrc;
pub use error::CabinetError;
pub use error::GroupError;
pub use error::ManifestError;
pub use error::PackageError;
pub use error::PlanError;
pub use error::SettingsError;
pub use group::Group;
pub use group::GroupBits;
pub use group::Platform;
pub use group::SystemVersion;
pub use manifest::Action;
pub use manifest::CopyRow;
pub use manifest::FileMetadata;
pub use manifest::FileRow;
pub use manifest::FileTime;
pub use manifest::LanguageId;
pub use manifest::Manifest;
pub use manifest::ManifestRow;
pub use manifest::RemoveRow;
pub use package::PayloadEntry;
pub use package::PayloadReader;
pub use package::RecoveryPackage;
pub use plan::ConsoleCopy;
pub use plan::Plan;
pub use plan::Selection;
pub use plan::Step;
pub use plan::Upload;
pub use settings::DeviceRoot;
pub use settings::Settings;
