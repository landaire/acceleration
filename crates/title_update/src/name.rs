use std::fmt;

use crate::error::TitleUpdateError;

/// The file name of an executable on the console, such as `default.xex`.
///
/// The console finds the patch by this name, so it must be the name on the
/// disc or hard disk, not that of a copy on a computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableName(String);

impl ExecutableName {
	/// Accepts the name of an `.xex` file that an STFS package can hold.
	pub fn new(name: &str) -> Result<Self, TitleUpdateError> {
		/// STFS file names have at most 40 characters; the patch adds one.
		const MAX_LEN: usize = 39;
		const EXTENSION: &str = ".xex";

		let has_stem = name
			.len()
			.checked_sub(EXTENSION.len())
			.and_then(|at| name.split_at_checked(at))
			.filter(|(_, extension)| extension.eq_ignore_ascii_case(EXTENSION))
			.is_some_and(|(stem, _)| stem.trim() == stem && stem.bytes().any(|byte| byte != b'.'));
		let is_plain = name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-$ ".contains(&byte));
		if !has_stem || !is_plain || name.len() > MAX_LEN {
			return Err(TitleUpdateError::ExecutableName { name: name.to_owned() });
		}

		Ok(Self(name.to_owned()))
	}

	/// The likely name on the console of the file `name` on a computer. Marks
	/// that copying or downloading a file adds are dropped, as in
	/// `default (1).xex` and `default - Copy.xex`. Any other name that cannot
	/// be a console's gives `default.xex`.
	pub fn from_copy(name: &str) -> Self {
		let Some((mut stem, extension)) = name.rsplit_once('.') else {
			return Self::default();
		};
		loop {
			let trimmed = stem.trim_end();
			let trimmed = trimmed.strip_suffix(" - Copy").unwrap_or(trimmed);
			let trimmed = without_copy_number(trimmed);
			if trimmed == stem {
				break;
			}
			stem = trimmed;
		}

		Self::new(&format!("{stem}.{extension}")).unwrap_or_default()
	}

	pub fn as_str(&self) -> &str {
		&self.0
	}

	/// The name of the patch file, which the console makes by adding a `p`.
	pub fn patch_name(&self) -> String {
		format!("{}p", self.0)
	}
}

/// The name of the executable that a disc boots.
impl Default for ExecutableName {
	fn default() -> Self {
		Self("default.xex".to_owned())
	}
}

impl fmt::Display for ExecutableName {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str(&self.0)
	}
}

/// `stem` without a trailing number in parentheses.
fn without_copy_number(stem: &str) -> &str {
	let Some((rest, number)) = stem.strip_suffix(')').and_then(|stem| stem.rsplit_once('(')) else {
		return stem;
	};
	if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
		return stem;
	}

	rest.trim_end()
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn copies_get_the_name_on_the_console() {
		let cases = [
			("default.xex", "default.xex"),
			("default (1).xex", "default.xex"),
			("default(2).xex", "default.xex"),
			("default - Copy (3).xex", "default.xex"),
			("default_mp.xex", "default_mp.xex"),
			("Default.XEX", "Default.XEX"),
			("default.xex.bak", "default.xex"),
			("game", "default.xex"),
			("(1).xex", "default.xex"),
		];
		for (copy, name) in cases {
			assert_eq!(ExecutableName::from_copy(copy).as_str(), name, "{copy}");
		}
		assert_eq!(ExecutableName::default().patch_name(), "default.xexp");
	}

	#[test]
	fn names_the_package_cannot_hold_are_rejected() {
		for name in [
			"",
			".xex",
			" .xex",
			"..xex",
			" default.xex",
			"default .xex",
			"default.exe",
			"disc001/default.xex",
			"d\u{e9}faut.xex",
			&format!("{:036}.xex", 0),
		] {
			assert!(ExecutableName::new(name).is_err(), "{name:?}");
		}
	}
}
