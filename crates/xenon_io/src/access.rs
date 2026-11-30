//! Typestates for whether a file system opened over a source may be changed.
//!
//! A file system type takes an [`Access`] parameter. Its read operations are available with
//! either access, and its changes, such as writing, moving or removing files, only with
//! [`ReadWrite`]. A file system opens as [`ReadOnly`] and becomes [`ReadWrite`] by a conversion
//! that does no I/O, so code that only reads cannot change a package by mistake.

use std::fmt::Debug;

mod sealed {
	pub trait Sealed {}
}

/// [`ReadOnly`] or [`ReadWrite`].
pub trait Access: sealed::Sealed + Debug + Clone + Copy + Send + Sync + 'static {
	/// Whether changes are allowed.
	const WRITABLE: bool;
}

/// Reads only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadOnly;

/// Reads and staged changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadWrite;

impl sealed::Sealed for ReadOnly {}

impl Access for ReadOnly {
	const WRITABLE: bool = false;
}

impl sealed::Sealed for ReadWrite {}

impl Access for ReadWrite {
	const WRITABLE: bool = true;
}
