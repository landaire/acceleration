//! What a disc's executable says about the title: the execution info of `default.xex`, the name
//! and image of its SPA resource, or the certificate of an original Xbox `default.xbe`.

use xenon_types::MediaId;
use xenon_types::TitleId;
use xenon_types::Version;
use xex2::Xex2;

/// Largest executable read whole to find its title name and image.
const MAX_EXECUTABLE_LEN: u64 = 256 * 1024 * 1024;

/// The executable a disc boots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Executable {
	/// `default.xex`, an Xbox 360 title.
	Xex,
	/// `default.xbe`, an original Xbox title.
	Xbe,
}

impl Executable {
	pub fn file_name(self) -> &'static str {
		match self {
			Self::Xex => "default.xex",
			Self::Xbe => "default.xbe",
		}
	}
}

/// The title a disc holds.
#[derive(Debug, Clone)]
pub struct TitleInfo {
	pub executable: Executable,
	pub title_id: TitleId,
	/// Absent on original Xbox discs.
	pub media_id: Option<MediaId>,
	pub version: Version,
	pub base_version: Option<Version>,
	pub platform: u8,
	pub executable_type: u8,
	pub disc_number: u8,
	pub disc_count: u8,
	pub name: Option<String>,
	/// The title image of the SPA resource, a PNG.
	pub image: Option<Vec<u8>>,
}

#[derive(Debug, thiserror::Error)]
pub enum TitleError {
	#[error("{name} holds {len:#x} bytes, more than the {MAX_EXECUTABLE_LEN:#x} read to identify it")]
	TooLarge { name: &'static str, len: u64 },
	#[error("default.xex is not a valid XEX2: {message}")]
	Xex { message: String },
	#[error("default.xex has no execution info")]
	NoExecutionInfo,
	#[error("default.xbe is not a valid XBE")]
	Xbe,
}

/// Checks that an executable of `len` bytes is small enough to read whole.
pub fn check_len(executable: Executable, len: u64) -> Result<(), TitleError> {
	if len > MAX_EXECUTABLE_LEN {
		return Err(TitleError::TooLarge { name: executable.file_name(), len });
	}

	Ok(())
}

/// The name and title image the SPA resource of an executable records.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SpaTitle {
	pub name: Option<String>,
	pub image: Option<Vec<u8>>,
}

/// The title info of `default.xex`, without the SPA title, which [`spa_title`] reads.
pub fn xex_title(bytes: &[u8]) -> Result<TitleInfo, TitleError> {
	let xex = Xex2::parse(bytes).map_err(|error| TitleError::Xex { message: error.to_string() })?;
	let info = xex.header.execution_info().ok_or(TitleError::NoExecutionInfo)?;

	Ok(TitleInfo {
		executable: Executable::Xex,
		title_id: info.title_id,
		media_id: Some(info.media_id),
		version: info.version,
		base_version: Some(info.base_version),
		platform: info.platform,
		executable_type: info.executable_table,
		disc_number: info.disc_number,
		disc_count: info.disc_count,
		name: None,
		image: None,
	})
}

/// The SPA resource of `default.xex`, the XDBF named by its title ID: decrypts and decompresses
/// the executable, which takes a while, so it runs offloaded. `None` when the executable has no
/// such resource or cannot be decrypted.
pub fn spa_title(bytes: Vec<u8>) -> SpaTitle {
	read_spa_title(&bytes)
}

/// [`spa_title`] of bytes that offloaded work already holds.
pub fn read_spa_title(bytes: &[u8]) -> SpaTitle {
	let Ok(xex) = Xex2::parse(bytes) else {
		return SpaTitle::default();
	};
	let Some(info) = xex.header.execution_info() else {
		return SpaTitle::default();
	};
	let resource_name = format!("{:08X}", info.title_id.0);
	let Some(resource) = xex.header.resource_info().and_then(|resources| {
		resources.resources.into_iter().find(|resource| resource.name.as_bytes() == resource_name.as_bytes())
	}) else {
		return SpaTitle::default();
	};
	let Ok(basefile) = xex.extract_basefile(bytes) else {
		return SpaTitle::default();
	};

	let load_address = xex.security_info.image_info.load_address.0;
	let start = resource.address.0.wrapping_sub(load_address) as usize;
	let Some(spa) = basefile.get(start..start.saturating_add(resource.size as usize)) else {
		return SpaTitle::default();
	};

	parse_spa(spa)
}

/// The title name and image of an SPA, an XDBF database.
fn parse_spa(spa: &[u8]) -> SpaTitle {
	const HEADER_SIZE: usize = 24;
	const ENTRY_SIZE: usize = 18;
	const FREE_ENTRY_SIZE: usize = 8;
	const METADATA: u16 = 1;
	const IMAGE: u16 = 2;
	const STRINGS: u16 = 3;
	const TITLE_ID: u64 = 0x8000;
	const XSTC: u64 = 0x5853_5443;
	const ENGLISH: u64 = 1;

	let word = |at: usize| spa.get(at..at + 4).map(|bytes| u32::from_be_bytes(bytes.try_into().expect("four bytes")));
	if spa.get(..4) != Some(b"XDBF") {
		return SpaTitle::default();
	}
	let (Some(entry_capacity), Some(entry_count), Some(free_capacity)) = (word(8), word(12), word(16)) else {
		return SpaTitle::default();
	};
	let table_end = (entry_capacity as usize).checked_mul(ENTRY_SIZE).and_then(|len| len.checked_add(HEADER_SIZE));
	let data_start = (free_capacity as usize)
		.checked_mul(FREE_ENTRY_SIZE)
		.and_then(|free| table_end.and_then(|end| end.checked_add(free)));
	let (Some(table), Some(data_start)) = (table_end.and_then(|end| spa.get(HEADER_SIZE..end)), data_start) else {
		return SpaTitle::default();
	};

	let entry = |namespace: u16, id: u64| -> Option<&[u8]> {
		table.as_chunks::<ENTRY_SIZE>().0.iter().take(entry_count as usize).find_map(|bytes| {
			let entry_namespace = u16::from_be_bytes([bytes[0], bytes[1]]);
			let entry_id = u64::from_be_bytes(bytes[2..10].try_into().expect("eight bytes"));
			if entry_namespace != namespace || entry_id != id {
				return None;
			}
			let offset = u32::from_be_bytes(bytes[10..14].try_into().expect("four bytes")) as usize;
			let len = u32::from_be_bytes(bytes[14..18].try_into().expect("four bytes")) as usize;
			let start = data_start.checked_add(offset)?;
			spa.get(start..start.checked_add(len)?)
		})
	};

	// XSTC records the default language; its string table holds the title name.
	let language = entry(METADATA, XSTC)
		.filter(|xstc| xstc.get(..4) == Some(b"XSTC"))
		.and_then(|xstc| xstc.get(12..16))
		.map_or(ENGLISH, |bytes| u64::from(u32::from_be_bytes(bytes.try_into().expect("four bytes"))));
	let name =
		entry(STRINGS, language).or_else(|| entry(STRINGS, ENGLISH)).and_then(|table| string(table, TITLE_ID as u16));
	let image = entry(IMAGE, TITLE_ID).filter(|png| png.starts_with(b"\x89PNG")).map(<[u8]>::to_vec);

	SpaTitle { name, image }
}

/// String `id` of an XSTR string table.
fn string(table: &[u8], id: u16) -> Option<String> {
	const HEADER_SIZE: usize = 12;

	if table.get(..4) != Some(b"XSTR") {
		return None;
	}
	let count = u16::from_be_bytes(table.get(HEADER_SIZE..HEADER_SIZE + 2)?.try_into().ok()?);
	let mut at = HEADER_SIZE + 2;
	for _ in 0..count {
		let entry_id = u16::from_be_bytes(table.get(at..at + 2)?.try_into().ok()?);
		let len = u16::from_be_bytes(table.get(at + 2..at + 4)?.try_into().ok()?) as usize;
		let text = table.get(at + 4..at + 4 + len)?;
		if entry_id == id {
			return Some(String::from_utf8_lossy(text).trim_end_matches('\0').to_owned());
		}
		at += 4 + len;
	}

	None
}

/// The title info of an original Xbox `default.xbe` from the headers at its start.
pub fn xbe_title(headers: &[u8]) -> Result<TitleInfo, TitleError> {
	const BASE_ADDRESS: usize = 0x104;
	const CERTIFICATE_ADDRESS: usize = 0x118;
	const TITLE_ID: usize = 0x8;
	const TITLE_NAME: usize = 0xC;
	const TITLE_NAME_UNITS: usize = 40;
	const DISC_NUMBER: usize = 0xA8;
	const VERSION: usize = 0xAC;

	let word =
		|at: usize| headers.get(at..at + 4).map(|bytes| u32::from_le_bytes(bytes.try_into().expect("four bytes")));
	if headers.get(..4) != Some(b"XBEH") {
		return Err(TitleError::Xbe);
	}
	let (Some(base), Some(certificate)) = (word(BASE_ADDRESS), word(CERTIFICATE_ADDRESS)) else {
		return Err(TitleError::Xbe);
	};
	let certificate = certificate.checked_sub(base).ok_or(TitleError::Xbe)? as usize;
	let field = |offset: usize| word(certificate + offset).ok_or(TitleError::Xbe);

	let name_bytes = headers
		.get(certificate + TITLE_NAME..certificate + TITLE_NAME + TITLE_NAME_UNITS * 2)
		.ok_or(TitleError::Xbe)?;
	let units: Vec<u16> = name_bytes
		.as_chunks::<2>()
		.0
		.iter()
		.map(|unit| u16::from_le_bytes(*unit))
		.take_while(|unit| *unit != 0)
		.collect();
	let name = String::from_utf16_lossy(&units);

	Ok(TitleInfo {
		executable: Executable::Xbe,
		title_id: TitleId(field(TITLE_ID)?),
		media_id: None,
		version: Version::from(field(VERSION)?),
		base_version: None,
		platform: 0,
		executable_type: 0,
		disc_number: (field(DISC_NUMBER)? as u8).saturating_add(1),
		disc_count: 1,
		name: (!name.is_empty()).then_some(name),
		image: None,
	})
}

/// Bytes of an XBE to read for [`xbe_title`]: the size of its headers, from the first page.
pub fn xbe_headers_len(first_page: &[u8]) -> Option<u64> {
	const HEADERS_SIZE: usize = 0x108;

	let bytes = first_page.get(HEADERS_SIZE..HEADERS_SIZE + 4)?;

	Some(u64::from(u32::from_le_bytes(bytes.try_into().ok()?)))
}

#[cfg(test)]
mod tests {
	use super::*;

	/// An SPA with a default language of French, whose strings hold the title name, and a title
	/// image.
	fn spa() -> Vec<u8> {
		let xstc = [b"XSTC".as_slice(), &1u32.to_be_bytes(), &4u32.to_be_bytes(), &3u32.to_be_bytes()].concat();
		let mut xstr = [b"XSTR".as_slice(), &1u32.to_be_bytes(), &0u32.to_be_bytes(), &2u16.to_be_bytes()].concat();
		for (id, text) in [(1u16, "Other"), (0x8000, "Jeu")] {
			xstr.extend_from_slice(&id.to_be_bytes());
			xstr.extend_from_slice(&(text.len() as u16).to_be_bytes());
			xstr.extend_from_slice(text.as_bytes());
		}
		let png = b"\x89PNG\r\n\x1a\nimage".to_vec();

		let blobs: [(u16, u64, &[u8]); 3] = [(1, 0x5853_5443, &xstc), (3, 3, &xstr), (2, 0x8000, &png)];
		let mut header = [
			b"XDBF".as_slice(),
			&0x10000u32.to_be_bytes(),
			&4u32.to_be_bytes(),
			&3u32.to_be_bytes(),
			&1u32.to_be_bytes(),
			&0u32.to_be_bytes(),
		]
		.concat();
		let mut data = Vec::new();
		for (namespace, id, blob) in blobs {
			header.extend_from_slice(&namespace.to_be_bytes());
			header.extend_from_slice(&id.to_be_bytes());
			header.extend_from_slice(&(data.len() as u32).to_be_bytes());
			header.extend_from_slice(&(blob.len() as u32).to_be_bytes());
			data.extend_from_slice(blob);
		}
		// One unused entry and one free entry before the data.
		header.extend_from_slice(&[0; 18 + 8]);

		[header, data].concat()
	}

	#[test]
	fn spa_title_follows_the_default_language() {
		let title = parse_spa(&spa());

		assert_eq!(title.name.as_deref(), Some("Jeu"));
		assert_eq!(title.image.as_deref(), Some(&b"\x89PNG\r\n\x1a\nimage"[..]));
		assert_eq!(parse_spa(b"XDBF"), SpaTitle::default());
	}

	#[test]
	fn xbe_certificate_names_the_title() {
		let mut headers = vec![0u8; 0x400];
		headers[..4].copy_from_slice(b"XBEH");
		headers[0x104..0x108].copy_from_slice(&0x1_0000u32.to_le_bytes());
		headers[0x118..0x11C].copy_from_slice(&0x1_0200u32.to_le_bytes());
		let certificate = 0x200;
		headers[certificate + 8..certificate + 12].copy_from_slice(&0x4D53_0004u32.to_le_bytes());
		for (index, unit) in "Halo".encode_utf16().enumerate() {
			headers[certificate + 0xC + index * 2..certificate + 0xE + index * 2].copy_from_slice(&unit.to_le_bytes());
		}
		headers[certificate + 0xAC..certificate + 0xB0].copy_from_slice(&0x0000_0002u32.to_le_bytes());

		let title = xbe_title(&headers).unwrap();
		assert_eq!(title.title_id, TitleId(0x4D53_0004));
		assert_eq!(title.name.as_deref(), Some("Halo"));
		assert_eq!(title.disc_number, 1);
		assert!(matches!(xbe_title(&headers[..0x100]), Err(TitleError::Xbe)));
	}
}
