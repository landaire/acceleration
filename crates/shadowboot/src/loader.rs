//! The largest image the kernel that loads a shadowboot accepts. The devkit kernel reads the
//! whole file into one physically contiguous allocation between two physical addresses
//! (`ExpTryToBootMediaKernel`), so the window those addresses span bounds the file size. The
//! window belongs to the loading kernel, not to the image, and is given by the caller.

use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;

use thiserror::Error;

/// The largest file, in bytes, that the loading kernel reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoaderSizeLimit(usize);

impl LoaderSizeLimit {
	pub const fn new(bytes: usize) -> Self {
		Self(bytes)
	}

	pub const fn get(self) -> usize {
		self.0
	}
}

impl fmt::Display for LoaderSizeLimit {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(formatter, "{:#x}", self.0)
	}
}

/// Parses a byte count, hexadecimal with a `0x` prefix or decimal.
impl FromStr for LoaderSizeLimit {
	type Err = LoaderSizeLimitError;

	fn from_str(text: &str) -> Result<Self, Self::Err> {
		let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
			Some(digits) => usize::from_str_radix(digits, 16),
			None => text.parse(),
		};

		parsed.map(Self).map_err(|source| LoaderSizeLimitError { text: text.to_owned(), source })
	}
}

#[derive(Debug, Error)]
#[error("{text:?} is not a byte count")]
pub struct LoaderSizeLimitError {
	text: String,
	#[source]
	source: ParseIntError,
}
