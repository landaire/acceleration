//! The largest package that the kernel loading a shadowboot reads. The devkit kernel reads the
//! whole file into one physically contiguous allocation between two physical addresses
//! (`ExpTryToBootMediaKernel`), so the window those addresses span bounds the file size. The
//! window belongs to the loading kernel, not to the package.

use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;

use thiserror::Error;

/// The largest file, in bytes, that the loading kernel reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoaderSizeLimit(usize);

impl LoaderSizeLimit {
	/// The limit of the 16547 and 17489 devkit kernels. ExpTryToBootMediaKernel (`0x80081168` in
	/// both) allocates the file with MmAllocatePhysicalMemoryEx between `0x01000000` and
	/// `0x01800000` (the call at `0x80081248`). The highest acceptable address is inclusive: the
	/// allocator searches down from page `0x1800` (`HighestPfn + 1` in MmAllocatePhysicalMemoryEx,
	/// 16547 `0x800a75f8`, 17489 `0x800a75e8`), so pages `0x1000` through `0x1800` hold the file.
	pub const DEVKIT_KERNEL: Self = Self(0x80_1000);

	pub const fn new(bytes: usize) -> Self {
		Self(bytes)
	}

	pub const fn get(self) -> usize {
		self.0
	}

	/// Where the limit comes from, for an error that names it.
	pub(crate) fn origin(self) -> &'static str {
		if self == Self::DEVKIT_KERNEL {
			"the 16547 and 17489 devkit kernels allocate the file in physical pages 0x1000 through 0x1800 (ExpTryToBootMediaKernel)"
		} else {
			"the given loader size limit"
		}
	}
}

impl Default for LoaderSizeLimit {
	fn default() -> Self {
		Self::DEVKIT_KERNEL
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
