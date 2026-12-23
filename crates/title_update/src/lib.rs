//! Builds an Xbox 360 title update from two versions of a title's executables.
//!
//! [`build`] makes the delta patch (XEXP) that turns each original executable
//! into the updated one, checks that it does, and stores the patches in a
//! LIVE package. The files may differ in signature, encryption and
//! compression.
//!
//! The caller chooses only the [`UpdateNumber`]. The versions, the package
//! name and the places of the patches follow from the original executables,
//! because XAM ignores an update that does not match them, or overwrites its
//! signature.
//!
//! ```no_run
//! use title_update::ExecutableName;
//! use title_update::ModuleUpdate;
//! use title_update::TitleUpdateOptions;
//! use title_update::UpdateNumber;
//! use xcontent::xecrypt::ConsoleKind;
//! use xcontent::xecrypt::StrongSigningKey;
//! use xex2::writer::TargetMachine;
//!
//! let original = std::fs::read("disc/default.xex")?;
//! let updated = std::fs::read("build/default.xex")?;
//! let modules = [ModuleUpdate {
//!     name: ExecutableName::default(),
//!     original: &original,
//!     updated: Some(&updated),
//! }];
//! let options = TitleUpdateOptions {
//!     number: UpdateNumber::new(1).expect("1 is not zero"),
//!     console: TargetMachine::Retail,
//!     title_name: Some("My game".to_owned()),
//!     title_image: None,
//!     time_stamp: None,
//! };
//!
//! let update = title_update::build(&modules, &options, &StrongSigningKey::builtin(ConsoleKind::Devkit))?;
//! let path = std::path::Path::new("hdd").join(update.path());
//! std::fs::create_dir_all(path.parent().unwrap())?;
//! std::fs::write(path, &update.package)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod error;
mod executable;
mod name;
mod number;
mod package;

pub use error::TitleUpdateError;
pub use executable::Disc;
pub use executable::Executable;
pub use executable::Role;
pub use executable::check_original_set;
pub use executable::check_pair;
pub use executable::check_same_release;
pub use name::ExecutableName;
pub use number::UpdateNumber;
pub use package::ModuleUpdate;
pub use package::Patch;
pub use package::TitleUpdate;
pub use package::TitleUpdateOptions;
pub use package::build;
pub use package::patch_path;
