use std::fmt;
use std::num::NonZeroU16;

use xenon_types::Version;

use crate::error::TitleUpdateError;
use crate::executable::Executable;

/// The N of "Title Update N".
///
/// Published updates bring a title of base version `0.0.0.2` to `0.0.N.2`:
/// the number is added to the build field. XAM applies the update with the
/// highest version, so each update of a title needs a higher number than the
/// one before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UpdateNumber(NonZeroU16);

impl UpdateNumber {
	/// `None` for zero, which is the title without an update.
	pub fn new(number: u16) -> Option<Self> {
		NonZeroU16::new(number).map(Self)
	}

	pub fn get(self) -> u16 {
		self.0.get()
	}

	/// The highest number that has a version for `original`, or `None` when
	/// its base version leaves room for no update.
	pub fn highest(original: &Executable) -> Option<Self> {
		Self::new(u16::MAX - original.execution_info.base_version.build)
	}

	/// The lowest number whose version is newer than the version of
	/// `original` and at least that of `updated`.
	pub fn suggested(original: &Executable, updated: Option<&Executable>) -> Result<Self, TitleUpdateError> {
		/// Difference between the versions of consecutive numbers.
		const STEP: u32 = 1 << 8;

		let base = u32::from(original.execution_info.base_version);
		let newer = u32::from(original.execution_info.version).saturating_add(1);
		let wanted = updated.map_or(newer, |updated| newer.max(updated.execution_info.version.into()));
		let steps = wanted.saturating_sub(base).div_ceil(STEP).max(1);

		u16::try_from(steps)
			.ok()
			.and_then(Self::new)
			.filter(|number| Self::highest(original).is_some_and(|highest| *number <= highest))
			.ok_or(TitleUpdateError::NoUpdateNumber { base_version: original.execution_info.base_version })
	}

	/// The version this update brings `original` to.
	pub fn version(self, original: &Executable) -> Result<Version, TitleUpdateError> {
		let info = &original.execution_info;
		let build = info
			.base_version
			.build
			.checked_add(self.get())
			.ok_or(TitleUpdateError::NumberTooHigh { number: self, base_version: info.base_version })?;
		let version = Version { build, ..info.base_version };
		if u32::from(version) <= u32::from(info.version) {
			return Err(TitleUpdateError::NumberTooLow { number: self, version, original: info.version });
		}

		Ok(version)
	}
}

impl fmt::Display for UpdateNumber {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		self.0.fmt(f)
	}
}
