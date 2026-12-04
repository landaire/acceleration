//! `manifest.csv`: the ordered list of actions the recovery performs.
//!
//! Rows are comma separated without quoting:
//!
//! - `languages,group,file,DEVICE,DEVICE\path,flags,depth,metadata`
//! - `languages,group,copy,DEVICE,DEVICE\source,DEVICE\destination,flags,depth,metadata`
//! - `languages,group,remove,DEVICE,path,flags` (and `removedir`)
//! - `languages,group,nextcab`
//!
//! The N-th `file` row describes the N-th payload cabinet entry; `nextcab`
//! moves to the next payload cabinet.

use rootcause::IntoReport;
use rootcause::Report;

use crate::error::ManifestError;
use crate::group::Group;

/// A Windows language identifier. `0` applies to every language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LanguageId(pub u16);

/// A Windows FILETIME: 100 ns intervals since 1601-01-01 UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileTime(pub u64);

impl FileTime {
	pub fn low(self) -> u32 {
		self.0 as u32
	}

	pub fn high(self) -> u32 {
		(self.0 >> 32) as u32
	}
}

/// The 24 bytes a manifest stores for each file, written as 48 letters
/// `A` to `P` (one per nibble, high nibble first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMetadata {
	pub size: u32,
	pub attributes: u32,
	pub modified: FileTime,
}

/// A `file` row: install a payload cabinet entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRow {
	pub device: String,
	/// The cabinet entry name, `DEVICE\relative\path`.
	pub cabinet_path: String,
	pub metadata: FileMetadata,
}

/// A `copy` row: the console copies a file it already received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyRow {
	pub device: String,
	/// `DEVICE\relative\path` of the existing file.
	pub source: String,
	/// `DEVICE\relative\path` of the new file.
	pub destination: String,
	pub metadata: FileMetadata,
}

/// A `remove` or `removedir` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveRow {
	pub device: String,
	/// Path relative to the device root.
	pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
	File(FileRow),
	Copy(CopyRow),
	Remove(RemoveRow),
	RemoveDirectory(RemoveRow),
	NextCabinet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRow {
	/// 1-based line number in `manifest.csv`.
	pub line: usize,
	pub languages: Vec<LanguageId>,
	pub group: Group,
	pub action: Action,
}

impl ManifestRow {
	pub fn applies_to_language(&self, language: LanguageId) -> bool {
		self.languages.iter().any(|&entry| entry == LanguageId(0) || entry == language)
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
	rows: Vec<ManifestRow>,
}

impl Manifest {
	pub fn parse(text: &str) -> Result<Self, Report<ManifestError>> {
		let mut rows = Vec::new();
		for (index, raw) in text.split('\n').enumerate() {
			let line = index + 1;
			let raw = raw.strip_suffix('\r').unwrap_or(raw);
			if raw.is_empty() {
				continue;
			}

			rows.push(parse_row(line, raw)?);
		}

		Ok(Self { rows })
	}

	pub fn rows(&self) -> &[ManifestRow] {
		&self.rows
	}

	/// The `file` rows of each payload cabinet, split at `nextcab` rows.
	pub fn sections(&self) -> Vec<Vec<&FileRow>> {
		let mut sections = vec![Vec::new()];
		for row in &self.rows {
			match &row.action {
				Action::File(file) => sections.last_mut().expect("sections starts non-empty").push(file),
				Action::NextCabinet => sections.push(Vec::new()),
				Action::Copy(_) | Action::Remove(_) | Action::RemoveDirectory(_) => {
					// Not tied to a cabinet entry.
				}
			}
		}

		sections
	}
}

fn parse_row(line: usize, raw: &str) -> Result<ManifestRow, Report<ManifestError>> {
	let fields: Vec<&str> = raw.split(',').collect();
	let field = |index: usize| {
		fields.get(index).copied().ok_or_else(|| ManifestError::MissingField { line, field: index }.into_report())
	};

	let mut languages = Vec::new();
	for entry in field(0)?.split(':') {
		let Ok(id) = u16::from_str_radix(entry, 16) else {
			return Err(ManifestError::Language { line, text: entry.to_string() }.into_report());
		};
		languages.push(LanguageId(id));
	}

	let group = Group::parse(field(1)?).map_err(|report| report.context(ManifestError::Group { line }))?;
	let action = match field(2)? {
		"file" => {
			reject_flags(line, field(5)?)?;
			Action::File(FileRow {
				device: field(3)?.to_string(),
				cabinet_path: field(4)?.to_string(),
				metadata: parse_metadata(line, field(7)?)?,
			})
		}
		"copy" => {
			reject_flags(line, field(6)?)?;
			Action::Copy(CopyRow {
				device: field(3)?.to_string(),
				source: field(4)?.to_string(),
				destination: field(5)?.to_string(),
				metadata: parse_metadata(line, field(8)?)?,
			})
		}
		"remove" => {
			reject_flags(line, field(5)?)?;
			Action::Remove(RemoveRow { device: field(3)?.to_string(), path: field(4)?.to_string() })
		}
		"removedir" => {
			reject_flags(line, field(5)?)?;
			Action::RemoveDirectory(RemoveRow { device: field(3)?.to_string(), path: field(4)?.to_string() })
		}
		"nextcab" => Action::NextCabinet,
		other => return Err(ManifestError::Action { line, action: other.to_string() }.into_report()),
	};

	Ok(ManifestRow { line, languages, group, action })
}

/// Row flag letters select installer behavior on the host PC (shared files,
/// uninstall bookkeeping). None of them has a defined meaning for a console
/// target, so a row that carries any is refused.
fn reject_flags(line: usize, flags: &str) -> Result<(), Report<ManifestError>> {
	if !flags.is_empty() {
		return Err(ManifestError::Flags { line, flags: flags.to_string() }.into_report());
	}

	Ok(())
}

fn parse_metadata(line: usize, text: &str) -> Result<FileMetadata, Report<ManifestError>> {
	let letters = text.as_bytes();
	if letters.len() != 48 || !letters.iter().all(|letter| (b'A'..=b'P').contains(letter)) {
		return Err(ManifestError::Metadata { line, text: text.to_string() }.into_report());
	}

	let mut bytes = [0u8; 24];
	for (byte, [high, low]) in bytes.iter_mut().zip(letters.as_chunks::<2>().0) {
		*byte = ((high - b'A') << 4) | (low - b'A');
	}

	let word =
		|offset: usize| u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]]);

	Ok(FileMetadata {
		size: word(0),
		attributes: word(4),
		modified: FileTime(u64::from(word(8)) | (u64::from(word(12)) << 32)),
	})
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn decodes_file_metadata() {
		let manifest = Manifest::parse(
			"0000,NBK-w2.17489,file,KERNEL,KERNEL\\xboxrom_update.bin,,,AAEAANAACAAAAAAAPOMPNECKNOOKNAABAAAAAAAAAAAAAAAA\r\n",
		)
		.unwrap();
		let Action::File(file) = &manifest.rows()[0].action else {
			panic!("expected a file row");
		};

		assert_eq!(file.metadata.size, 0xD4000);
		assert_eq!(file.metadata.attributes, 0x20);
		assert_eq!(file.metadata.modified, FileTime(0x01D0_EADE_2AD4_CFFE));
	}

	#[test]
	fn splits_sections_at_nextcab() {
		let manifest = Manifest::parse(concat!(
			"0000,,remove,XBOX,xbdm.ini,\r\n",
			"0000,N,file,DEVKIT,DEVKIT\\a,,,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n",
			"0000,,nextcab\r\n",
			"0000,N,file,DEVKIT,DEVKIT\\b,,,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n",
		))
		.unwrap();
		let sections = manifest.sections();

		assert_eq!(sections.len(), 2);
		assert_eq!(sections[0][0].cabinet_path, "DEVKIT\\a");
		assert_eq!(sections[1][0].cabinet_path, "DEVKIT\\b");
	}
}
