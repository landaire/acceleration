//! [Diplomat] bridge over the workspace crates. `diplomat-tool` generates the C++ headers and
//! the nanobind extension of the `xex2` Python package from these modules.
//!
//! Each module is one bridge. Types of the `xex2` crate are in the root namespace; the other
//! crates each have their own namespace, which is a submodule in Python (`xex2.xcontent`).
//!
//! [Diplomat]: https://rust-diplomat.github.io/diplomat/

pub mod common;
pub mod fatx;
pub mod gdf;
pub mod sfcx;
pub mod xcontent;
pub mod xcp;
pub mod xecrypt;
pub mod xex2;
