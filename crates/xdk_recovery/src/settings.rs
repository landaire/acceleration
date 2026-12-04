//! `settings.ini`: device roots and version defaults.
//!
//! The file mixes code pages: localized sections are in the code page of
//! their language. Only the sections this crate reads must be ASCII.

use rootcause::IntoReport;
use rootcause::Report;

use crate::error::SettingsError;
use crate::group::SystemVersion;
use crate::manifest::LanguageId;

/// Where a manifest device's files go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceRoot {
	/// `XboxPath:`: a path on the console.
	Console(String),
	/// `XboxBoot:`: a path in the boot flash image the console updater
	/// builds. Uploads to it are marked ` bootstrap`.
	Boot(String),
	/// Any other type: a path on the host PC, unused by a remote recovery.
	Host { kind: String, path: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
	devices: Vec<(String, DeviceRoot)>,
	unpacker: Vec<(String, String)>,
	default_version: SystemVersion,
	base_version: SystemVersion,
	default_language: LanguageId,
}

impl Settings {
	pub fn parse(bytes: &[u8]) -> Result<Self, Report<SettingsError>> {
		let sections = sections(bytes);
		let paths = section(&sections, "UnpackerPaths")?;
		let unpacker = section(&sections, "UnpackerSettings")?;

		let mut devices = Vec::with_capacity(paths.len());
		for (name, value) in paths {
			// A value without a type, such as `DEFAULT`, names a host location.
			let root = match value.split_once(':') {
				Some((kind, path)) if kind.eq_ignore_ascii_case("XboxPath") => DeviceRoot::Console(path.to_string()),
				Some((kind, path)) if kind.eq_ignore_ascii_case("XboxBoot") => DeviceRoot::Boot(path.to_string()),
				Some((kind, path)) => DeviceRoot::Host { kind: kind.to_string(), path: path.to_string() },
				None => DeviceRoot::Host { kind: value.clone(), path: String::new() },
			};
			devices.push((name.clone(), root));
		}

		let number = |key: &str| -> Result<u32, Report<SettingsError>> {
			let Some(value) = lookup(&unpacker, key) else {
				return Err(SettingsError::MissingKey { key: key.to_string() }.into_report());
			};

			value
				.parse()
				.map_err(|_| SettingsError::Number { key: key.to_string(), value: value.to_string() }.into_report())
		};
		let default_version = SystemVersion(number("DefaultKernelVersion")?);
		let base_version = SystemVersion(number("BaseKernelVersion")?);
		let Some(language) = lookup(&unpacker, "DefaultLanguage") else {
			return Err(SettingsError::MissingKey { key: "DefaultLanguage".to_string() }.into_report());
		};
		let Ok(language) = u16::from_str_radix(language, 16) else {
			return Err(
				SettingsError::Number { key: "DefaultLanguage".to_string(), value: language.to_string() }.into_report()
			);
		};

		Ok(Self { devices, unpacker, default_version, base_version, default_language: LanguageId(language) })
	}

	/// The root of a manifest device, matched without regard to ASCII case.
	pub fn device(&self, name: &str) -> Option<&DeviceRoot> {
		self.devices.iter().find(|(device, _)| device.eq_ignore_ascii_case(name)).map(|(_, root)| root)
	}

	/// The system version the package installs unless told otherwise.
	pub fn default_version(&self) -> SystemVersion {
		self.default_version
	}

	/// The version of the base kernel the package's update chain starts
	/// from. It is never offered as an installation choice.
	pub fn base_version(&self) -> SystemVersion {
		self.base_version
	}

	pub fn default_language(&self) -> LanguageId {
		self.default_language
	}

	/// The description the package gives a system version, such as
	/// `- Current Production Flash`.
	pub fn version_label(&self, version: SystemVersion) -> Option<&str> {
		lookup(&self.unpacker, &format!("{:04}Text", version.0))
	}
}

struct Section<'a> {
	name: &'a [u8],
	lines: Vec<&'a [u8]>,
}

fn sections(bytes: &[u8]) -> Vec<Section<'_>> {
	let mut sections: Vec<Section<'_>> = Vec::new();
	for line in bytes.split(|&byte| byte == b'\n') {
		let line = line.strip_suffix(b"\r").unwrap_or(line).trim_ascii();
		if line.is_empty() || line.starts_with(b";") {
			continue;
		}

		if let Some(name) = line.strip_prefix(b"[").and_then(|rest| rest.strip_suffix(b"]")) {
			sections.push(Section { name, lines: Vec::new() });
			continue;
		}

		if let Some(section) = sections.last_mut() {
			section.lines.push(line);
		}
	}

	sections
}

fn section(sections: &[Section<'_>], name: &str) -> Result<Vec<(String, String)>, Report<SettingsError>> {
	let Some(section) = sections.iter().find(|section| section.name.eq_ignore_ascii_case(name.as_bytes())) else {
		return Err(SettingsError::MissingSection { section: name.to_string() }.into_report());
	};

	let mut entries = Vec::with_capacity(section.lines.len());
	for line in &section.lines {
		let Some(text) = core::str::from_utf8(line).ok().filter(|text| text.is_ascii()) else {
			return Err(SettingsError::NotAscii { section: name.to_string() }.into_report());
		};

		let Some((key, value)) = text.split_once('=') else {
			return Err(SettingsError::Line { section: name.to_string(), line: text.to_string() }.into_report());
		};
		entries.push((key.trim().to_string(), value.trim().to_string()));
	}

	Ok(entries)
}

fn lookup<'e>(entries: &'e [(String, String)], key: &str) -> Option<&'e str> {
	entries.iter().find(|(name, _)| name.eq_ignore_ascii_case(key)).map(|(_, value)| value.as_str())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn reads_device_roots_and_versions() {
		let settings = Settings::parse(
			b"[UnpackerSettings]\r\nDefaultKernelVersion=17489\r\n17489Text=- Current Production Flash\r\n\
			  BaseKernelVersion=1888\r\nDefaultLanguage=0409\r\n[UnpackerSettings_0411]\r\n17489Text=\x8c\xbb\r\n\
			  [UnpackerPaths]\r\nXDKRECOVERY=DEFAULT\r\nXBOXFLASH=XboxBoot:\\\r\n\
			  KERNEL=XboxPath:\\Device\\Harddisk0\\Partition1\r\n",
		)
		.unwrap();

		assert_eq!(settings.default_version(), SystemVersion(17489));
		assert_eq!(settings.base_version(), SystemVersion(1888));
		assert_eq!(settings.default_language(), LanguageId(0x409));
		assert_eq!(settings.version_label(SystemVersion(17489)), Some("- Current Production Flash"));
		assert_eq!(settings.device("xboxflash"), Some(&DeviceRoot::Boot("\\".to_string())));
		assert_eq!(
			settings.device("KERNEL"),
			Some(&DeviceRoot::Console("\\Device\\Harddisk0\\Partition1".to_string()))
		);
		assert!(matches!(settings.device("XDKRECOVERY"), Some(DeviceRoot::Host { .. })));
	}
}
