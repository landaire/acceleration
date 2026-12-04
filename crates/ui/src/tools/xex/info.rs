//! What the info views show of a XEX: its fields grouped into sections, each with the bytes it
//! occupies in the file so the hex view can highlight it.

use std::ops::Range;

use xenon_types::GameRegion;
use xex2::Xex2;
use xex2::delta::DeltaPatchDescriptor;
use xex2::header::CompressionType;
use xex2::header::EncryptionType;
use xex2::header::OptionalHeaderKey;
use xex2::opt::AllowedMediaTypes;
use xex2::page_descriptors::SectionType;
use xex2::writer::TargetMachine;

use crate::widgets::common::format_size;
use crate::widgets::common::hex_string;

/// SecurityInfo offsets of the ImageInfo fields and what follows it.
mod security {
	pub const HEADER_SIZE: usize = 0x000;
	pub const IMAGE_SIZE: usize = 0x004;
	pub const SIGNATURE: usize = 0x008;
	pub const IMAGE_FLAGS: usize = 0x10C;
	pub const LOAD_ADDRESS: usize = 0x110;
	pub const IMAGE_HASH: usize = 0x114;
	pub const IMPORT_COUNT: usize = 0x128;
	pub const IMPORT_HASH: usize = 0x12C;
	pub const MEDIA_ID: usize = 0x140;
	pub const FILE_KEY: usize = 0x150;
	pub const EXPORT_TABLE: usize = 0x160;
	pub const HEADER_HASH: usize = 0x164;
	pub const GAME_REGIONS: usize = 0x178;
	pub const ALLOWED_MEDIA: usize = 0x17C;
	pub const DESCRIPTOR_COUNT: usize = 0x180;
	pub const DESCRIPTORS: usize = 0x184;
}

const DIRECTORY: usize = 0x18;
const PAGE_DESCRIPTOR_SIZE: usize = 24;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum Value {
	Text(String),
	Mono(String),
	Flags { bits: u32, names: Vec<String>, unknown: u32 },
	Status { ok: bool, text: String },
	Absent,
}

impl Value {
	fn hex(value: u32) -> Self {
		Self::Mono(format!("0x{value:08X}"))
	}

	fn bytes(bytes: &[u8]) -> Self {
		Self::Mono(hex_string(bytes))
	}

	/// The text the value copies as.
	pub fn text(&self) -> String {
		match self {
			Self::Text(text) | Self::Mono(text) => text.clone(),
			Self::Flags { bits, names, unknown } => {
				let mut text = format!("0x{bits:08X}");
				for name in names {
					text.push_str("  ");
					text.push_str(name);
				}
				if *unknown != 0 {
					text.push_str(&format!("  0x{unknown:08X}"));
				}
				text
			}
			Self::Status { text, .. } => text.clone(),
			Self::Absent => "None".to_owned(),
		}
	}
}

/// The names of the set flags, then the set bits no name covers.
macro_rules! flags {
	($flags:expr) => {{
		let flags = $flags;
		let mut names = flags.iter_names();
		let set: Vec<String> = names.by_ref().map(|(name, _)| name.to_owned()).collect();
		Value::Flags { bits: flags.bits(), names: set, unknown: names.remaining().bits() }
	}};
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Field {
	pub label: String,
	pub value: Value,
	/// The bytes of the field in the file.
	pub span: Option<Range<u64>>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Section {
	pub title: String,
	pub fields: Vec<Field>,
}

impl Section {
	fn new(title: &str) -> Self {
		Self { title: title.to_owned(), fields: Vec::new() }
	}

	fn push(&mut self, label: impl Into<String>, value: Value, span: Option<Range<usize>>) {
		self.fields.push(Field {
			label: label.into(),
			value,
			span: span.map(|span| span.start as u64..span.end as u64),
		});
	}
}

/// One entry of the optional header directory.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HeaderRow {
	pub key: u32,
	pub name: Option<String>,
	/// The directory entry.
	pub entry: Range<u64>,
	pub value: HeaderValue,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum HeaderValue {
	Inline(u32),
	Data(Range<u64>),
	/// The data lies outside the file.
	Invalid(u32),
}

impl HeaderRow {
	/// The bytes to highlight: the data, or the entry of an inline value.
	pub fn span(&self) -> Range<u64> {
		match &self.value {
			HeaderValue::Data(range) => range.clone(),
			HeaderValue::Inline(_) | HeaderValue::Invalid(_) => self.entry.clone(),
		}
	}
}

/// An import library with its records.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Library {
	pub name: String,
	pub version: String,
	pub version_min: String,
	pub records: Vec<u32>,
	pub span: Option<Range<u64>>,
}

/// Everything the views show of one file.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Info {
	pub sections: Vec<Section>,
	pub headers: Vec<HeaderRow>,
	pub libraries: Vec<Library>,
	pub is_patch: bool,
}

impl Info {
	pub fn build(data: &[u8], xex: &Xex2) -> Self {
		let headers = header_rows(data, xex);
		let is_patch = xex.header.get_optional_header(OptionalHeaderKey::DeltaPatchDescriptor).is_some();

		let reader = Reader { data, xex, headers: &headers };
		let mut sections = vec![reader.module(), reader.execution(), reader.restrictions()];
		sections.extend(reader.ratings());
		sections.push(reader.format());
		sections.push(reader.security_section());
		sections.extend(reader.page_descriptors());
		sections.extend(reader.delta());
		sections.extend(reader.tls());
		sections.extend(reader.resources());
		let libraries = reader.libraries();
		if !libraries.is_empty() {
			let mut section = Section::new("Import libraries");
			for library in &libraries {
				section.fields.push(Field {
					label: library.name.clone(),
					value: Value::Text(format!(
						"{}   min {}   {} records",
						library.version,
						library.version_min,
						library.records.len()
					)),
					span: library.span.clone(),
				});
			}
			sections.push(section);
		}

		Self { sections, headers, libraries, is_patch }
	}
}

fn header_rows(data: &[u8], xex: &Xex2) -> Vec<HeaderRow> {
	let word = |offset: usize| data.get(offset..offset + 4).map(|bytes| u32::from_be_bytes(bytes.try_into().unwrap()));

	let mut rows = Vec::new();
	for index in 0..xex.header.optional_header_count as usize {
		let entry = DIRECTORY + index * 8;
		let (Some(key), Some(value)) = (word(entry), word(entry + 4)) else {
			break;
		};
		let data_len = match key & 0xFF {
			0x00 | 0x01 => None,
			0xFF => word(value as usize).map(|size| size as usize),
			words => Some(words as usize * 4),
		};
		let value = match data_len {
			None => HeaderValue::Inline(value),
			Some(len) => {
				let start = value as usize;
				match start.checked_add(len).filter(|end| *end <= data.len()) {
					Some(end) => HeaderValue::Data(start as u64..end as u64),
					None => HeaderValue::Invalid(value),
				}
			}
		};
		rows.push(HeaderRow {
			key,
			name: OptionalHeaderKey::from_u32(key).map(|key| key.to_string()),
			entry: entry as u64..entry as u64 + 8,
			value,
		});
	}

	rows
}

struct Reader<'a> {
	data: &'a [u8],
	xex: &'a Xex2,
	headers: &'a [HeaderRow],
}

impl Reader<'_> {
	fn security(&self, field: usize, len: usize) -> Option<Range<usize>> {
		let start = self.xex.header.security_offset as usize + field;
		(start + len <= self.data.len()).then_some(start..start + len)
	}

	fn blob(&self, key: OptionalHeaderKey) -> Option<Range<usize>> {
		self.xex.header.optional_header_source_range(self.data, key).map(|span| span.as_range())
	}

	/// The value word of an inline optional header's directory entry.
	fn inline(&self, key: OptionalHeaderKey) -> Option<Range<usize>> {
		let row = self.headers.iter().find(|row| row.key == key as u32)?;
		let start = row.entry.start as usize + 4;
		Some(start..start + 4)
	}

	fn module(&self) -> Section {
		let header = &self.xex.header;
		let mut section = Section::new("Module");
		section.push("Module flags", flags!(header.module_flags), Some(0x04..0x08));
		section.push("Header size", Value::hex(header.data_offset), Some(0x08..0x0C));
		section.push("Security info", Value::hex(header.security_offset), Some(0x10..0x14));
		section.push("Optional headers", Value::Text(header.optional_header_count.to_string()), Some(0x14..0x18));
		section.push(
			"Original PE name",
			header.original_pe_name().map_or(Value::Absent, Value::Text),
			self.blob(OptionalHeaderKey::OriginalPeName),
		);

		let inline = [
			("Entry point", OptionalHeaderKey::EntryPoint),
			("Original base", OptionalHeaderKey::OriginalBaseAddress),
			("Image base", OptionalHeaderKey::ImageBaseAddress),
			("Default stack", OptionalHeaderKey::DefaultStackSize),
			("Default heap", OptionalHeaderKey::DefaultHeapSize),
			("File cache", OptionalHeaderKey::DefaultFsCacheSize),
			("Title workspace", OptionalHeaderKey::TitleWorkspaceSize),
			("Additional memory", OptionalHeaderKey::AdditionalTitleMemory),
		];
		for (label, key) in inline {
			if let Some(value) = header.get_optional_inline(key) {
				section.push(label, Value::hex(value), self.inline(key));
			}
		}
		if let Some(flags) = header.system_flags() {
			section.push("System flags", flags!(flags), self.inline(OptionalHeaderKey::SystemFlags));
		}
		if let Some(privileges) = header.privileges() {
			section.push("Privileges", flags!(privileges), self.inline(OptionalHeaderKey::Privileges));
		}

		section
	}

	fn execution(&self) -> Section {
		let mut section = Section::new("Execution");
		let (Some(exec), Some(blob)) = (self.xex.header.execution_info(), self.blob(OptionalHeaderKey::ExecutionInfo))
		else {
			section.push("Execution info", Value::Absent, None);
			return section;
		};
		let at = |offset: usize, len: usize| Some(blob.start + offset..blob.start + offset + len);

		section.push("Title ID", Value::Mono(exec.title_id.to_string()), at(12, 4));
		section.push("Media ID", Value::Mono(format!("{:08X}", exec.media_id.0)), at(0, 4));
		section.push("Version", Value::Text(exec.version.to_string()), at(4, 4));
		section.push("Base version", Value::Text(exec.base_version.to_string()), at(8, 4));
		section.push("Disc", Value::Text(format!("{} of {}", exec.disc_number, exec.disc_count)), at(18, 2));
		section.push("Platform", Value::Text(exec.platform.to_string()), at(16, 1));
		section.push("Executable table", Value::Text(exec.executable_table.to_string()), at(17, 1));
		section.push("Savegame ID", Value::Mono(format!("{:08X}", exec.savegame_id)), at(20, 4));

		section
	}

	fn restrictions(&self) -> Section {
		let header = &self.xex.header;
		let info = &self.xex.security_info.image_info;
		let mut section = Section::new("Restrictions");

		let regions = if info.game_regions == u32::MAX {
			Value::Text("All (0xFFFFFFFF)".to_owned())
		} else {
			flags!(GameRegion::from_bits_retain(info.game_regions))
		};
		section.push("Game regions", regions, self.security(security::GAME_REGIONS, 4));

		let media = if info.allowed_media_types.bits() == u32::MAX {
			Value::Text("All (0xFFFFFFFF)".to_owned())
		} else {
			flags!(AllowedMediaTypes::from_bits_retain(info.allowed_media_types.bits()))
		};
		section.push("Allowed media", media, self.security(security::ALLOWED_MEDIA, 4));
		section.push("Image media ID", Value::bytes(&info.media_id), self.security(security::MEDIA_ID, 16));
		section.push(
			"Bounding path",
			header.bounding_path().map_or(Value::Absent, Value::Mono),
			self.blob(OptionalHeaderKey::BoundingPath),
		);
		section.push(
			"Device ID",
			header.device_id().map_or(Value::Absent, |id| Value::Mono(id.to_string().to_uppercase())),
			self.blob(OptionalHeaderKey::DeviceId),
		);

		let serials = self.blob(OptionalHeaderKey::ConsoleSerialList);
		let serial_value = match serials.clone() {
			Some(range) if range.len() > 4 => {
				let body = &self.data[range.start + 4..range.end];
				if body.len() <= 40 { Value::bytes(body) } else { Value::Text(format!("{} bytes", body.len())) }
			}
			Some(_) => Value::Text("Empty".to_owned()),
			None => Value::Absent,
		};
		section.push("Console ID restriction", serial_value, serials);

		let date_value = match header.date_range() {
			Some(range) => Value::Text(format!(
				"{}  to  {}",
				range.not_before.map_or_else(|| "any".to_owned(), filetime),
				range.not_after.map_or_else(|| "any".to_owned(), filetime)
			)),
			None => Value::Absent,
		};
		section.push("Date range", date_value, self.blob(OptionalHeaderKey::DateRange));

		if let Some(blob) = self.blob(OptionalHeaderKey::KvPrivilegeRequirement) {
			section.push("Console features", Value::bytes(&self.data[blob.clone()]), Some(blob));
		}

		section
	}

	fn ratings(&self) -> Option<Section> {
		let ratings = self.xex.header.game_ratings()?;
		let blob = self.blob(OptionalHeaderKey::GameRatings)?;
		let at = |index: usize| Some(blob.start + index..blob.start + index + 1);

		let mut section = Section::new("Ratings");
		section.push("ESRB", Value::Text(ratings.esrb.to_string()), at(0));
		section.push("PEGI", Value::Text(ratings.pegi.to_string()), at(1));
		section.push("PEGI (FI)", Value::Text(ratings.pegi_fi.to_string()), at(2));
		section.push("PEGI (PT)", Value::Text(ratings.pegi_pt.to_string()), at(3));
		section.push("BBFC", Value::Text(ratings.bbfc.to_string()), at(4));
		section.push("CERO", Value::Text(ratings.cero.to_string()), at(5));
		section.push("USK", Value::Text(ratings.usk.to_string()), at(6));
		section.push("OFLC (AU)", Value::Text(ratings.oflc_au.to_string()), at(7));
		section.push("OFLC (NZ)", Value::Text(ratings.oflc_nz.to_string()), at(8));

		Some(section)
	}

	fn format(&self) -> Section {
		let mut section = Section::new("Format");
		let blob = self.blob(OptionalHeaderKey::FileFormatInfo);
		let format = match self.xex.header.file_format_info() {
			Ok(format) => format,
			Err(error) => {
				section.push(
					"File format",
					Value::Status { ok: false, text: error.current_context().to_string() },
					blob,
				);
				return section;
			}
		};
		let at = |offset: usize, len: usize| blob.as_ref().map(|blob| blob.start + offset..blob.start + offset + len);

		let encryption = match format.encryption_type {
			EncryptionType::None => "None",
			EncryptionType::Normal => "AES-128-CBC",
		};
		let compression = match format.compression_type {
			CompressionType::None => "None",
			CompressionType::Basic => "Basic (zero runs)",
			CompressionType::Normal => "LZX",
			CompressionType::Delta => "Delta (patch)",
		};
		section.push("Encryption", Value::Text(encryption.to_owned()), at(4, 2));
		section.push("Compression", Value::Text(compression.to_owned()), at(6, 2));
		if let Some(window) = format.window_size {
			section.push("LZX window", Value::hex(window), at(8, 4));
		}
		if let Some(size) = format.first_block_size {
			section.push("First block", Value::Text(format_size(u64::from(size))), at(12, 4));
		}
		if format.compression_type == CompressionType::Basic {
			let stored: u64 = format.blocks.iter().map(|block| u64::from(block.data_size)).sum();
			section.push(
				"Basic runs",
				Value::Text(format!("{} runs, {} stored", format.blocks.len(), format_size(stored))),
				blob.clone(),
			);
		}
		let data_len = self.data.len().saturating_sub(self.xex.header.data_offset as usize);
		section.push(
			"Data",
			Value::Text(format_size(data_len as u64)),
			Some(self.xex.header.data_offset as usize..self.data.len()),
		);

		section
	}

	fn security_section(&self) -> Section {
		let security_info = &self.xex.security_info;
		let info = &security_info.image_info;
		let mut section = Section::new("Security");

		let status = match xex2::hashes::verify_headers(self.data, self.xex) {
			Ok(TargetMachine::Retail) => Value::Status { ok: true, text: "Retail".to_owned() },
			Ok(TargetMachine::Devkit) => Value::Status { ok: true, text: "Devkit".to_owned() },
			Err(error) => Value::Status { ok: false, text: error.current_context().to_string() },
		};
		section.push("Signature", status, self.security(security::SIGNATURE, 0x100));
		section.push("Load address", Value::hex(info.load_address.0), self.security(security::LOAD_ADDRESS, 4));
		section.push(
			"Image size",
			Value::Text(format!(
				"0x{:08X}  {}",
				security_info.image_size,
				format_size(u64::from(security_info.image_size))
			)),
			self.security(security::IMAGE_SIZE, 4),
		);
		section.push("Image flags", flags!(info.image_flags), self.security(security::IMAGE_FLAGS, 4));
		section.push(
			"Security info size",
			Value::hex(security_info.header_size),
			self.security(security::HEADER_SIZE, 4),
		);
		section.push("Image hash", Value::bytes(&*info.image_hash), self.security(security::IMAGE_HASH, 20));
		section.push("Header hash", Value::bytes(&*info.header_hash), self.security(security::HEADER_HASH, 20));
		section.push(
			"Import tables",
			Value::Text(info.import_table_count.to_string()),
			self.security(security::IMPORT_COUNT, 4),
		);
		section.push(
			"Import table hash",
			Value::bytes(&*info.import_table_hash),
			self.security(security::IMPORT_HASH, 20),
		);
		section.push("File key", Value::bytes(&info.file_key.0), self.security(security::FILE_KEY, 16));
		section.push("Export table", Value::hex(info.export_table_address), self.security(security::EXPORT_TABLE, 4));
		if let Some(key) = self.xex.header.lan_key() {
			section.push("LAN key", Value::bytes(&key), self.blob(OptionalHeaderKey::LanKey));
		}

		section
	}

	fn page_descriptors(&self) -> Option<Section> {
		let security_info = &self.xex.security_info;
		let count = security_info.page_descriptor_count;
		let mut section = Section::new("Page descriptors");
		section.push("Descriptors", Value::Text(count.to_string()), self.security(security::DESCRIPTOR_COUNT, 4));

		let table = self.security(security::DESCRIPTORS, count as usize * PAGE_DESCRIPTOR_SIZE);
		let slots = match xex2::page_descriptors::descriptor_slots(self.data, self.xex.header.security_offset, count) {
			Ok(slots) => slots,
			Err(error) => {
				section.push("Table", Value::Status { ok: false, text: error.current_context().to_string() }, None);
				return Some(section);
			}
		};
		if slots.is_empty() {
			return Some(section);
		}

		let small_pages = security_info.image_info.image_flags.contains(xex2::opt::ImageFlags::SMALL_PAGES);
		let page_size: u64 = if small_pages { 0x1000 } else { 0x1_0000 };
		section.push("Page size", Value::Text(format_size(page_size)), None);
		let mut totals = [0u64; 4];
		for slot in &slots {
			let index = match slot.section_type {
				SectionType::Code => 0,
				SectionType::Data => 1,
				SectionType::ReadOnlyData => 2,
				SectionType::Other(_) => 3,
			};
			totals[index] += u64::from(slot.page_count);
		}
		for (label, pages) in ["Code", "Data", "Read-only", "Other"].into_iter().zip(totals) {
			if pages == 0 && label == "Other" {
				continue;
			}
			section.push(
				label,
				Value::Text(format!("{pages} pages, {}", format_size(pages * page_size))),
				table.clone(),
			);
		}

		Some(section)
	}

	fn delta(&self) -> Option<Section> {
		let blob = self.blob(OptionalHeaderKey::DeltaPatchDescriptor)?;
		let mut section = Section::new("Delta patch");
		let descriptor = match DeltaPatchDescriptor::parse(&self.data[blob.clone()]) {
			Ok(descriptor) => descriptor,
			Err(error) => {
				section.push(
					"Descriptor",
					Value::Status { ok: false, text: error.current_context().to_string() },
					Some(blob),
				);
				return Some(section);
			}
		};
		let at = |offset: usize, len: usize| Some(blob.start + offset..blob.start + offset + len);
		let span = |span: xex2::delta::Span| Value::Mono(format!("0x{:08X} + 0x{:X}", span.offset, span.size));

		section.push("Target version", Value::Text(descriptor.target_version.to_string()), at(0x04, 4));
		section.push("Source version", Value::Text(descriptor.source_version.to_string()), at(0x08, 4));
		section.push("Base signature digest", Value::bytes(&*descriptor.base_signature_digest), at(0x0C, 20));
		section.push("Base image key", Value::bytes(&descriptor.base_image_key.0), at(0x20, 16));
		section.push("Patched header size", Value::hex(descriptor.target_header_size), at(0x30, 4));
		section.push("Header copy", span(descriptor.header_source), at(0x34, 8));
		section.push("Header copy target", Value::hex(descriptor.header_target_offset), at(0x3C, 4));
		section.push("Image copy", span(descriptor.image_source), at(0x40, 8));
		section.push("Image copy target", Value::hex(descriptor.image_target_offset), at(0x48, 4));
		section.push(
			"Header delta",
			Value::Text(format_size(descriptor.header_records.len() as u64)),
			Some(blob.start + 0x4C..blob.end),
		);

		Some(section)
	}

	fn tls(&self) -> Option<Section> {
		let tls = self.xex.header.tls_info()?;
		let blob = self.blob(OptionalHeaderKey::TlsInfo)?;
		let at = |offset: usize| Some(blob.start + offset..blob.start + offset + 4);

		let mut section = Section::new("TLS");
		section.push("Slots", Value::Text(tls.slot_count.to_string()), at(0));
		section.push("Raw data address", Value::hex(tls.raw_data_address), at(4));
		section.push("Data size", Value::hex(tls.data_size), at(8));
		section.push("Raw data size", Value::hex(tls.raw_data_size), at(12));

		Some(section)
	}

	fn resources(&self) -> Option<Section> {
		let resources = self.xex.header.resource_info()?;
		let blob = self.blob(OptionalHeaderKey::ResourceInfo)?;

		let mut section = Section::new("Resources");
		for (index, resource) in resources.resources.iter().enumerate() {
			let start = blob.start + 4 + index * 16;
			section.push(
				resource.name.to_string(),
				Value::Mono(format!("0x{:08X}  0x{:X}", resource.address.0, resource.size)),
				Some(start..start + 16),
			);
		}

		Some(section)
	}

	fn libraries(&self) -> Vec<Library> {
		let Some(table) = self.xex.header.import_table() else {
			return Vec::new();
		};
		let blob = self.blob(OptionalHeaderKey::ImportLibraries);
		let ranges = blob.as_ref().and_then(|blob| {
			xex2::imports::library_entry_ranges(&self.data[blob.clone()]).map(|ranges| (blob.start, ranges))
		});

		table
			.libraries
			.into_iter()
			.enumerate()
			.map(|(index, library)| Library {
				name: library.name,
				version: library.version.to_string(),
				version_min: library.version_min.to_string(),
				records: library.records,
				span: ranges.as_ref().and_then(|(start, ranges)| {
					ranges.get(index).map(|range| (start + range.start) as u64..(start + range.end) as u64)
				}),
			})
			.collect()
	}
}

fn filetime(value: u64) -> String {
	xenon_types::filetime_to_unix_secs(value)
		.and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
		.map_or_else(|| format!("0x{value:016X}"), |timestamp| timestamp.strftime("%Y-%m-%d %H:%M:%S UTC").to_string())
}
