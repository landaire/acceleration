//! The recovery package: the setup cabinet (settings, manifest, console
//! updater) and the payload cabinets, in manifest order.
//!
//! `XDKRecoveryXenon*.exe` appends its cabinets to the setup program. The
//! DOS header field at offset 0x1C holds the end of a table that follows
//! them: the cabinet sizes in order, then a cabinet count and the magic
//! `XBOX`. Cabinet 1 is the setup cabinet; the others are the payload
//! cabinets in the order of the manifest's sections.

use rootcause::IntoReport;
use rootcause::Report;

use crate::cabinet::Cabinet;
use crate::cabinet::FileIndex;
use crate::cabinet::FolderIndex;
use crate::cabinet::FolderReader;
use crate::error::PackageError;
use crate::group::GroupBits;
use crate::group::Platform;
use crate::group::SystemVersion;
use crate::manifest::Manifest;
use crate::settings::Settings;

/// A payload cabinet entry: the cabinet's position in manifest order and
/// the entry's index in that cabinet's file table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PayloadEntry {
	pub cabinet: usize,
	pub file: FileIndex,
}

#[derive(Debug)]
pub struct RecoveryPackage<'a> {
	settings: Settings,
	manifest: Manifest,
	console_updater: Vec<u8>,
	payload: Vec<Cabinet<'a>>,
}

impl<'a> RecoveryPackage<'a> {
	/// Open a recovery executable, usually a memory map of it.
	pub fn from_executable(data: &'a [u8]) -> Result<Self, Report<PackageError>> {
		const TABLE_END_OFFSET: usize = 0x1C;
		const MAGIC: u32 = u32::from_le_bytes(*b"XBOX");
		const SETUP_CABINET: usize = 1;

		let Some(end) = data.get(TABLE_END_OFFSET..TABLE_END_OFFSET + 4) else {
			return Err(PackageError::NotExecutable { len: data.len() }.into_report());
		};

		let end = u32::from_le_bytes([end[0], end[1], end[2], end[3]]) as usize;
		let trailer = end.checked_sub(8).and_then(|start| data.get(start..end));
		let Some(trailer) = trailer else {
			return Err(PackageError::FooterOutOfBounds { end: end as u64, len: data.len() }.into_report());
		};

		let count = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]) as usize;
		let magic = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
		if magic != MAGIC {
			return Err(PackageError::FooterMagic { magic }.into_report());
		}

		let table_start = count.checked_mul(4).and_then(|len| (end - 8).checked_sub(len));
		let Some(table_start) = table_start else {
			return Err(PackageError::FooterOutOfBounds { end: end as u64, len: data.len() }.into_report());
		};

		// The cabinets end where the table starts; walk back from the last.
		let table = &data[table_start..end - 8];
		let mut cabinets = vec![&data[..0]; count];
		let mut cabinet_end = table_start;
		for index in (0..count).rev() {
			let entry = &table[index * 4..index * 4 + 4];
			let size = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
			let Some(start) = cabinet_end.checked_sub(size as usize) else {
				return Err(PackageError::CabinetOutOfBounds { index, size }.into_report());
			};

			cabinets[index] = &data[start..cabinet_end];
			cabinet_end = start;
		}

		if count < 2 {
			return Err(PackageError::CabinetCount { count }.into_report());
		}

		let setup = parse_cabinet(SETUP_CABINET, cabinets[SETUP_CABINET])?;
		let mut payload = Vec::with_capacity(count - 1);
		for (index, cabinet) in cabinets.iter().enumerate().filter(|&(index, _)| index != SETUP_CABINET) {
			payload.push(parse_cabinet(index, cabinet)?);
		}

		let (settings, manifest, console_updater) = read_setup(&setup)?;
		check_sections(&manifest, &payload)?;

		Ok(Self { settings, manifest, console_updater, payload })
	}

	/// Open the cabinets of a recovery executable that were split out of it,
	/// given in any order. The setup cabinet is the one holding
	/// `manifest.csv` and `settings.ini`; each payload cabinet is placed at
	/// the manifest section whose file rows name its entries in order.
	pub fn from_cabinets(data: &[&'a [u8]]) -> Result<Self, Report<PackageError>> {
		let mut cabinets = Vec::with_capacity(data.len());
		for (index, bytes) in data.iter().enumerate() {
			cabinets.push(parse_cabinet(index, bytes)?);
		}

		let is_setup =
			|cabinet: &Cabinet<'_>| cabinet.find("manifest.csv").is_some() && cabinet.find("settings.ini").is_some();
		let setup_count = cabinets.iter().filter(|cabinet| is_setup(cabinet)).count();
		if setup_count != 1 {
			return Err(PackageError::SetupCabinet { count: setup_count }.into_report());
		}

		let setup_index = cabinets.iter().position(is_setup).expect("one setup cabinet was counted");
		let setup = cabinets.remove(setup_index);
		let (settings, manifest, console_updater) = read_setup(&setup)?;

		let sections = manifest.sections();
		if sections.len() != cabinets.len() {
			return Err(PackageError::SectionCount { sections: sections.len(), cabinets: cabinets.len() }.into_report());
		}

		let mut ordered = Vec::with_capacity(cabinets.len());
		for (section, rows) in sections.iter().enumerate() {
			let holds_section = |cabinet: &Cabinet<'_>| {
				cabinet.files().len() == rows.len()
					&& cabinet
						.files()
						.iter()
						.zip(rows)
						.all(|(entry, row)| entry.name().eq_ignore_ascii_case(&row.cabinet_path))
			};
			let mut matches = cabinets.iter().enumerate().filter(|(_, cabinet)| holds_section(cabinet));
			let Some((position, _)) = matches.next() else {
				return Err(PackageError::SectionNotFound { section, files: rows.len() }.into_report());
			};

			if matches.next().is_some() {
				return Err(PackageError::SectionAmbiguous { section }.into_report());
			}

			ordered.push(cabinets.remove(position));
		}

		check_sections(&manifest, &ordered)?;

		Ok(Self { settings, manifest, console_updater, payload: ordered })
	}

	pub fn settings(&self) -> &Settings {
		&self.settings
	}

	pub fn manifest(&self) -> &Manifest {
		&self.manifest
	}

	/// `xbupdate.sfu`: the console-side updater the recovery starts on the
	/// console before installing anything.
	pub fn console_updater(&self) -> &[u8] {
		&self.console_updater
	}

	/// The payload cabinets in manifest order.
	pub fn payload(&self) -> &[Cabinet<'a>] {
		&self.payload
	}

	/// The size of a payload entry.
	pub fn entry_size(&self, entry: PayloadEntry) -> u32 {
		self.payload[entry.cabinet].files()[entry.file.0 as usize].size()
	}

	/// The system versions the package can install on a development kit of
	/// `platform`: the versions of its kernel images for that platform,
	/// without the base version. `0` is the package's own build.
	pub fn system_versions(&self, platform: &Platform) -> Vec<SystemVersion> {
		let base = self.settings.base_version();
		let mut versions: Vec<SystemVersion> = self
			.manifest
			.rows()
			.iter()
			.filter(|row| {
				let group = &row.group;
				group.bits().contains(GroupBits::KERNEL)
					&& !group.bits().contains(GroupBits::RETAIL)
					&& group.platforms().contains(&platform.0)
			})
			.flat_map(|row| row.group.versions().iter().copied())
			.filter(|&version| version != base)
			.collect();
		versions.sort();
		versions.dedup();

		versions
	}

	/// Start reading payload entries. Entries must be requested in manifest
	/// order; entries in between are decoded and discarded.
	pub fn payload_reader(&self) -> PayloadReader<'_, 'a> {
		PayloadReader { package: self, folder: None, current: None, remaining: 0 }
	}
}

/// Reads payload entries in manifest order, decoding each folder once.
pub struct PayloadReader<'p, 'a> {
	package: &'p RecoveryPackage<'a>,
	folder: Option<(usize, FolderIndex, FolderReader<'p, 'a>)>,
	current: Option<PayloadEntry>,
	remaining: u32,
}

impl<'p, 'a> PayloadReader<'p, 'a> {
	/// The next run of `entry`'s bytes, or `None` once all of them have been
	/// produced.
	pub fn next_chunk(&mut self, entry: PayloadEntry) -> Result<Option<&[u8]>, Report<PackageError>> {
		if self.current != Some(entry) {
			self.seek(entry)?;
		}

		if self.remaining == 0 {
			return Ok(None);
		}

		let error = || PackageError::Cabinet { index: entry.cabinet };
		let (_, _, reader) = self.folder.as_mut().expect("seek opened the entry's folder");
		let chunk = reader.next_chunk().map_err(|report| report.context(error()))?;
		let Some(chunk) = chunk.filter(|chunk| chunk.file == entry.file) else {
			return Err(PackageError::EntryOrder { cabinet: entry.cabinet, file: entry.file }.into_report());
		};

		self.remaining -= chunk.data.len() as u32;

		Ok(Some(chunk.data))
	}

	fn seek(&mut self, entry: PayloadEntry) -> Result<(), Report<PackageError>> {
		let cabinet = &self.package.payload[entry.cabinet];
		let file = &cabinet.files()[entry.file.0 as usize];
		let error = || PackageError::Cabinet { index: entry.cabinet };
		let order_error = || PackageError::EntryOrder { cabinet: entry.cabinet, file: entry.file }.into_report();

		self.current = Some(entry);
		self.remaining = file.size();
		if file.size() == 0 {
			return Ok(());
		}

		let position = (entry.cabinet, file.folder());
		let reopen = match &self.folder {
			None => true,
			Some((cabinet, folder, _)) => {
				if (*cabinet, *folder) > position {
					return Err(order_error());
				}

				(*cabinet, *folder) != position
			}
		};
		if reopen {
			let reader = cabinet.folder_reader(file.folder()).map_err(|report| report.context(error()))?;
			self.folder = Some((entry.cabinet, file.folder(), reader));
		}

		let (_, _, reader) = self.folder.as_mut().expect("the folder was opened above");
		loop {
			match reader.next_file() {
				Some(next) if next == entry.file => return Ok(()),
				Some(_) => reader.skip_file().map_err(|report| report.context(error()))?,
				None => return Err(order_error()),
			}
		}
	}
}

impl core::fmt::Debug for PayloadReader<'_, '_> {
	fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
		f.debug_struct("PayloadReader")
			.field("current", &self.current)
			.field("remaining", &self.remaining)
			.finish_non_exhaustive()
	}
}

fn parse_cabinet(index: usize, data: &[u8]) -> Result<Cabinet<'_>, Report<PackageError>> {
	Cabinet::parse(data).map_err(|report| report.context(PackageError::Cabinet { index }))
}

fn read_setup(setup: &Cabinet<'_>) -> Result<(Settings, Manifest, Vec<u8>), Report<PackageError>> {
	let read = |name: &'static str| -> Result<Vec<u8>, Report<PackageError>> {
		let Some(index) = setup.find(name) else {
			return Err(PackageError::MissingSetupFile { name }.into_report());
		};

		setup.read_file(index).map_err(|report| report.context(PackageError::MissingSetupFile { name }))
	};

	let settings = Settings::parse(&read("settings.ini")?).map_err(|report| report.context(PackageError::Settings))?;
	let manifest_bytes = read("manifest.csv")?;
	let Ok(manifest_text) = core::str::from_utf8(&manifest_bytes) else {
		return Err(PackageError::SetupText { name: "manifest.csv" }.into_report());
	};

	let manifest = Manifest::parse(manifest_text).map_err(|report| report.context(PackageError::Manifest))?;
	let console_updater = read("xbupdate.sfu")?;

	Ok((settings, manifest, console_updater))
}

/// Every `file` row must name its cabinet entry and agree with its size.
fn check_sections(manifest: &Manifest, payload: &[Cabinet<'_>]) -> Result<(), Report<PackageError>> {
	let sections = manifest.sections();
	if sections.len() != payload.len() {
		return Err(PackageError::SectionCount { sections: sections.len(), cabinets: payload.len() }.into_report());
	}

	for (section, (rows, cabinet)) in sections.iter().zip(payload).enumerate() {
		let entries = cabinet.files();
		let names_match = entries.len() == rows.len()
			&& entries.iter().zip(rows.iter()).all(|(entry, row)| {
				entry.name().eq_ignore_ascii_case(&row.cabinet_path) && entry.size() == row.metadata.size
			});
		if !names_match {
			return Err(PackageError::SectionNotFound { section, files: rows.len() }.into_report());
		}
	}

	Ok(())
}
