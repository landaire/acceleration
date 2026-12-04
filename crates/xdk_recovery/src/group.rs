//! Manifest row groups: `LETTERS[-platform...][.version...]`.
//!
//! Each letter contributes value and mask bits. A row applies when the
//! installation state agrees with the group under its mask, the console
//! platform is in the platform list (if any), and the installed system
//! version is in the version list (if any).

use rootcause::IntoReport;
use rootcause::Report;

use crate::error::GroupError;

/// Group selection bits, named after the manifest letters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct GroupBits(pub u16);

impl GroupBits {
	/// `C`: one of the two exclusive font configurations.
	pub const CONFIGURATION_C: Self = Self(0x0004);
	/// `D`: the other font configuration, the one the recovery tool selects.
	pub const CONFIGURATION_D: Self = Self(0x0008);
	/// `E`: system extended packages.
	pub const EXTENDED: Self = Self(0x0010);
	/// `F`.
	pub const F: Self = Self(0x0020);
	/// `N`: development kit.
	pub const DEVELOPMENT: Self = Self(0x0040);
	/// `R`: retail.
	pub const RETAIL: Self = Self(0x0080);
	/// `B`: the base set, installed in single-pass and first-pass recoveries.
	pub const BASE: Self = Self(0x0100);
	/// Rows without `B`, `0` or `1`: installed in single-pass and last-pass
	/// recoveries.
	pub const DEFAULT_PASS: Self = Self(0x0200);
	/// `U`: auto-update.
	pub const AUTO_UPDATE: Self = Self(0x0400);
	/// `P`: auto-update package.
	pub const AUTO_UPDATE_PACKAGE: Self = Self(0x0800);
	/// `O`: optional hard disk components (content and samples).
	pub const OPTIONAL: Self = Self(0x1000);
	/// `K`: kernel image.
	pub const KERNEL: Self = Self(0x2000);

	pub const fn union(self, other: Self) -> Self {
		Self(self.0 | other.0)
	}

	pub const fn contains(self, other: Self) -> bool {
		self.0 & other.0 == other.0
	}
}

/// A console platform name as `xbupdate!version` reports it, such as `t`
/// or `zt`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Platform(pub String);

/// A system software build number. `0` names the package's own build (the
/// manifest writes it as `0000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemVersion(pub u32);

/// A parsed group string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
	text: String,
	value: GroupBits,
	mask: GroupBits,
	platforms: Vec<String>,
	versions: Vec<SystemVersion>,
}

impl Group {
	pub fn parse(text: &str) -> Result<Self, Report<GroupError>> {
		let (letters, rest) = text.split_at(text.find(['-', '.']).unwrap_or(text.len()));
		let (platform_list, version_list) = match rest.find('.') {
			Some(dot) => (&rest[..dot], Some(&rest[dot + 1..])),
			None => (rest, None),
		};

		let mut value = 0u16;
		let mut mask = 0u16;
		for letter in letters.chars() {
			let (letter_value, letter_mask) = match letter {
				'0' => (0x0101, 0x0103),
				'1' => (0x0202, 0x0203),
				'B' => (0x0100, 0x0100),
				'C' => (0x0004, 0x000C),
				'D' => (0x0008, 0x000C),
				'E' => (0x0010, 0x0010),
				'F' => (0x0020, 0x0020),
				'N' => (0x0040, 0x00C0),
				'R' => (0x0080, 0x00C0),
				'U' => (0x0400, 0x0400),
				'P' => (0x0800, 0x0800),
				'O' => (0x1000, 0x1000),
				'K' => (0x2000, 0x2000),
				_ => return Err(GroupError::Letter { group: text.to_string(), letter }.into_report()),
			};
			value |= letter_value;
			mask |= letter_mask;
		}

		// A group outside both pass classes belongs to the default pass.
		if mask & 0x0300 == 0 {
			value |= GroupBits::DEFAULT_PASS.0;
			mask |= GroupBits::DEFAULT_PASS.0;
		}

		let platforms = match platform_list.strip_prefix('-') {
			Some(list) => list.split('-').map(str::to_string).collect(),
			None => Vec::new(),
		};
		let mut versions = Vec::new();
		for version in version_list.into_iter().flat_map(|list| list.split('.')) {
			let Ok(number) = version.parse() else {
				return Err(GroupError::Version { group: text.to_string(), version: version.to_string() }.into_report());
			};
			versions.push(SystemVersion(number));
		}

		Ok(Self { text: text.to_string(), value: GroupBits(value), mask: GroupBits(mask), platforms, versions })
	}

	pub fn text(&self) -> &str {
		&self.text
	}

	pub fn bits(&self) -> GroupBits {
		self.value
	}

	pub fn mask(&self) -> GroupBits {
		self.mask
	}

	pub fn platforms(&self) -> &[String] {
		&self.platforms
	}

	pub fn versions(&self) -> &[SystemVersion] {
		&self.versions
	}

	pub fn matches(&self, state: GroupBits, platform: &Platform, version: SystemVersion) -> bool {
		let bits_match = state.0 & self.mask.0 == self.value.0 & self.mask.0;
		let platform_matches = self.platforms.is_empty() || self.platforms.contains(&platform.0);
		let version_matches = self.versions.is_empty() || self.versions.contains(&version);

		bits_match && platform_matches && version_matches
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn state() -> GroupBits {
		GroupBits::KERNEL
			.union(GroupBits::OPTIONAL)
			.union(GroupBits::DEVELOPMENT)
			.union(GroupBits::EXTENDED)
			.union(GroupBits::CONFIGURATION_D)
			.union(GroupBits::BASE)
			.union(GroupBits::DEFAULT_PASS)
	}

	fn matches(group: &str, platform: &str, version: u32) -> bool {
		Group::parse(group).unwrap().matches(state(), &Platform(platform.to_string()), SystemVersion(version))
	}

	#[test]
	fn selects_development_rows_for_one_platform_and_version() {
		assert!(matches("NBK-t.17489", "t", 17489));
		assert!(!matches("NBK-t.17489", "tt", 17489));
		assert!(!matches("RBK-t.17489", "t", 17489));
		assert!(!matches("NBK-t.1888", "t", 17489));
		assert!(matches("NBK-w2t-tw2.17489", "tw2", 17489));
		assert!(matches("E.17489", "t", 17489));
		assert!(!matches("NO.0000", "t", 17489));
		assert!(matches("NO", "t", 17489));
		assert!(matches("", "t", 17489));
		assert!(matches("D", "t", 17489));
		assert!(!matches("C", "t", 17489));
		assert!(!matches("R", "t", 17489));
	}

	#[test]
	fn rejects_unknown_letters() {
		assert!(Group::parse("NX.17489").is_err());
	}
}
