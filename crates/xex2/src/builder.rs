//! Build an XEX file from scratch.
//!
//! [`Xex2Builder`] assembles a valid XEX2 layout around a user-supplied PE
//! image. It supports normal compression, devkit and retail payload encryption,
//! import tables, and devkit executable signatures.
//!
//! # Example
//!
//! ```no_run
//! use xex2::builder::Xex2Builder;
//! use xenon_types::{TitleId, VirtualAddress};
//!
//! let pe = std::fs::read("game.pe").unwrap();
//! let bytes = Xex2Builder::new(pe)
//!     .title_id(TitleId(0x4D530914))
//!     .load_address(VirtualAddress(0x82000000))
//!     .build()
//!     .unwrap();
//! std::fs::write("game.xex", bytes).unwrap();
//! ```

use crate::error::BasefileDefect;
use crate::error::Result;
use crate::error::Xex2Error;
use crate::hashes;
use crate::header::AesKey;
use crate::header::CompressionType;
use crate::header::EncryptionType;
use crate::header::OptionalHeaderKey;
use crate::imports::ImportLibrary;
use crate::imports::serialize_import_libraries;
use crate::opt::ImageFlags;
use crate::opt::ModuleFlags;
use crate::opt::ResourceEntry;
use crate::opt::TlsInfo;
use crate::opt::resource_info_bytes;
use crate::page_descriptors;
use crate::page_descriptors::SectionType;
use byteorder::BigEndian;
use byteorder::ByteOrder;
use rootcause::IntoReport;
use xenon_types::MediaId;
use xenon_types::TitleId;
use xenon_types::Version;
use xenon_types::VirtualAddress;

/// Master-key domain used to wrap the payload session key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionTarget {
	Devkit,
	Retail,
}

impl EncryptionTarget {
	fn master_key(self, image_flags: ImageFlags) -> AesKey {
		let machine = match self {
			Self::Devkit => crate::writer::TargetMachine::Devkit,
			Self::Retail => crate::writer::TargetMachine::Retail,
		};

		crate::crypto::master_key(machine, image_flags)
	}
}

/// Build a valid, devkit-signed XEX from a PE image + metadata.
pub struct Xex2Builder {
	pe: Vec<u8>,
	module_flags: ModuleFlags,
	image_flags: ImageFlags,
	load_address: VirtualAddress,
	title_id: TitleId,
	media_id: MediaId,
	version: Version,
	base_version: Version,
	entry_point: Option<VirtualAddress>,
	/// If `Some(window_size_bytes)`, the builder LZX-compresses `pe` and emits
	/// a Normal-compressed stream. Otherwise the PE is stored as Basic runs.
	compress_window: Option<u32>,
	encryption_target: Option<EncryptionTarget>,
	/// Import libraries to emit in the `ImportLibraries` optional header. Empty
	/// yields the minimal empty table.
	imports: Vec<ImportLibrary>,
	bounding_path: Option<BoundingPath>,
	export_table: Option<VirtualAddress>,
	tls_info: Option<TlsInfo>,
	/// Entries of the `ResourceInfo` header. Empty omits the header.
	resources: Vec<ResourceEntry>,
}

/// Resolved device path the loaded file must match. On a flash `\SystemRoot`
/// boot the console requires one when the load flags include `0x40000000`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundingPath(String);

impl BoundingPath {
	/// Accepts printable ASCII without NUL, as stored in the NUL-terminated
	/// optional header.
	pub fn new(path: impl Into<String>) -> Result<Self> {
		let path = path.into();
		if path.is_empty() || !path.bytes().all(|byte| byte.is_ascii_graphic() || byte == b' ') {
			return Err(Xex2Error::InvalidBoundingPath { path }.into_report());
		}
		Ok(Self(path))
	}

	pub fn as_str(&self) -> &str {
		&self.0
	}
}

impl Xex2Builder {
	pub fn new(pe: Vec<u8>) -> Self {
		Self {
			pe,
			module_flags: ModuleFlags::TITLE,
			image_flags: ImageFlags::empty(),
			load_address: VirtualAddress(0x82000000),
			title_id: TitleId(0),
			media_id: MediaId(0),
			version: Version::from(0),
			base_version: Version::from(0),
			entry_point: None,
			compress_window: None,
			encryption_target: None,
			imports: Vec::new(),
			bounding_path: None,
			export_table: None,
			tls_info: None,
			resources: Vec::new(),
		}
	}

	/// Emit a `BoundingPath` optional header.
	pub fn bounding_path(mut self, path: BoundingPath) -> Self {
		self.bounding_path = Some(path);
		self
	}

	/// Record the address of the in-image export table in the security info.
	pub fn export_table(mut self, addr: VirtualAddress) -> Self {
		self.export_table = Some(addr);
		self
	}

	/// Emit a `TlsInfo` optional header. The kernel sizes the per-thread TLS
	/// slot array from `slot_count`; without the header a title has no slots.
	pub fn tls_info(mut self, tls: TlsInfo) -> Self {
		self.tls_info = Some(tls);
		self
	}

	/// Emit a `ResourceInfo` optional header. Each entry names a region of
	/// the image that `XexGetModuleSection` returns by name; the region's
	/// bytes must already be in the PE image at its address.
	pub fn resources(mut self, resources: Vec<ResourceEntry>) -> Self {
		self.resources = resources;
		self
	}

	/// Set the import libraries emitted in the `ImportLibraries` header. Each
	/// library's records are VAs of import descriptors inside the PE image.
	pub fn imports(mut self, imports: Vec<ImportLibrary>) -> Self {
		self.imports = imports;
		self
	}

	/// Emit an LZX-compressed (Normal) XEX using the default 64 KB window,
	/// which matches what most shipping XEX files use. Call
	/// [`Self::compress_with`] to pick a different window size.
	pub fn compress(self) -> Self {
		self.compress_with(lzxc::WindowSize::KB64)
	}

	/// Emit an LZX-compressed (Normal) XEX with an explicit window size.
	pub fn compress_with(mut self, window: lzxc::WindowSize) -> Self {
		self.compress_window = Some(window.bytes());
		self
	}

	/// Encrypt the payload for the selected console key domain. The session
	/// key is derived from the PE content so identical inputs remain reproducible.
	pub fn encrypt(mut self, target: EncryptionTarget) -> Self {
		self.encryption_target = Some(target);
		self
	}

	pub fn module_flags(mut self, flags: ModuleFlags) -> Self {
		self.module_flags = flags;
		self
	}

	pub fn image_flags(mut self, flags: ImageFlags) -> Self {
		self.image_flags = flags;
		self
	}

	pub fn load_address(mut self, addr: VirtualAddress) -> Self {
		self.load_address = addr;
		self
	}

	pub fn title_id(mut self, id: TitleId) -> Self {
		self.title_id = id;
		self
	}

	pub fn media_id(mut self, id: MediaId) -> Self {
		self.media_id = id;
		self
	}

	pub fn version(mut self, version: Version) -> Self {
		self.version = version;
		self
	}

	pub fn base_version(mut self, version: Version) -> Self {
		self.base_version = version;
		self
	}

	pub fn entry_point(mut self, addr: VirtualAddress) -> Self {
		self.entry_point = Some(addr);
		self
	}

	pub fn build(self) -> Result<Vec<u8>> {
		build_inner(self)
	}
}

// XEX layout constants.
const MAGIC: &[u8; 4] = b"XEX2";
const OPT_INDEX_START: usize = 0x18;
const PAGE_ALIGN: usize = 0x1000;

fn build_inner(b: Xex2Builder) -> Result<Vec<u8>> {
	check_imports(&b.imports)?;

	// Optional headers we emit, indexed in ascending key order:
	// - 0x000002FF ResourceInfo (variable) -- if provided
	// - 0x000003FF FileFormatInfo (Basic runs or the Normal LZX descriptor)
	// - 0x000080FF BoundingPath (variable) -- if provided
	// - 0x00010100 EntryPoint (inline u32) -- if provided
	// - 0x00010201 ImageBaseAddress (inline u32)
	// - 0x000103FF ImportLibraries (variable)
	// - 0x00020104 TlsInfo (0x10 bytes of data) -- if provided
	// - 0x00040006 ExecutionInfo (0x18 bytes of data)
	//
	// Each entry is keyed by (key_u32, value_u32). The low byte of the key
	// encodes the size class:
	//   - 0x00 / 0x01: inline (value IS the data)
	//   - 0xFF:        variable-length (value is a file offset to u32 size + body)
	//   - other:       (N * 4) bytes (value is a file offset)

	// Select the image data format before laying out headers.
	let encryption = if b.encryption_target.is_some() { EncryptionType::Normal } else { EncryptionType::None };
	let session_key = b.encryption_target.map(|_| {
		let digest = xecrypt::symmetric::xe_crypt_sha(&b.pe);
		let mut key = [0u8; 16];
		key.copy_from_slice(&digest[..16]);
		AesKey(key)
	});
	let image_data = match b.compress_window {
		// Blocks are sector-sized, so the stream is already AES-block aligned.
		Some(window) => ImageData::Normal(crate::compress::compress_normal(&b.pe, window)?),
		// The console rejects the uncompressed format (0), so an image without
		// LZX is stored in the Basic format.
		None => ImageData::Basic(basic_layout(&b.pe)?),
	};

	// Build optional-header data blobs we'll need to place in the file.
	let exec_info = execution_info_bytes(&b);
	let import_libs =
		if b.imports.is_empty() { empty_import_libraries_bytes() } else { serialize_import_libraries(&b.imports) };
	let file_format = match &image_data {
		ImageData::Normal(stream) => crate::compress::file_format_info_blob_normal(encryption, stream),
		ImageData::Basic(layout) => file_format_info_basic(encryption, &layout.runs),
	};

	// Compute file layout:
	//   0x00..0x18: main header
	//   0x18..:     optional header index (8 bytes per entry)
	//   data blobs: BoundingPath, ExecutionInfo, ImportLibraries, FileFormatInfo, TlsInfo, ResourceInfo
	//   security_info
	//   pad to page_align
	//   PE data
	let mut entries: Vec<OptEntry> = Vec::new();
	let mut blob_bytes: Vec<BlobPlacement> = Vec::new();

	// Calculate where blobs will land. Start placing them right after the
	// optional-header index.
	let resource_info = checked_resource_info(&b)?;
	let entry_count = 4
		+ b.entry_point.is_some() as usize
		+ b.bounding_path.is_some() as usize
		+ b.tls_info.is_some() as usize
		+ resource_info.is_some() as usize;
	let mut cursor = OPT_INDEX_START + entry_count * 8;

	// BoundingPath: u32 blob size, NUL-terminated path, zero padding.
	if let Some(path) = &b.bounding_path {
		let bounding = bounding_path_bytes(path);
		entries.push(OptEntry::Data { key: OptionalHeaderKey::BoundingPath as u32, offset: cursor as u32 });
		blob_bytes.push(BlobPlacement { offset: cursor, bytes: bounding.clone() });
		cursor += bounding.len();
	}

	// ExecutionInfo: fixed-size 0x18 bytes, key has size_class = 0x18/4 = 0x06.
	let exec_info_off = cursor;
	entries.push(OptEntry::Data { key: OptionalHeaderKey::ExecutionInfo as u32, offset: exec_info_off as u32 });
	blob_bytes.push(BlobPlacement { offset: exec_info_off, bytes: exec_info.clone() });
	cursor += exec_info.len();
	cursor = align_up(cursor, 4);

	// ImportLibraries: variable-length (size_class 0xFF).
	let import_libs_off = cursor;
	entries.push(OptEntry::Data { key: OptionalHeaderKey::ImportLibraries as u32, offset: import_libs_off as u32 });
	blob_bytes.push(BlobPlacement { offset: import_libs_off, bytes: import_libs.clone() });
	cursor += import_libs.len();
	cursor = align_up(cursor, 4);

	// FileFormatInfo: variable-length (size_class 0xFF).
	let file_format_off = cursor;
	entries.push(OptEntry::Data { key: OptionalHeaderKey::FileFormatInfo as u32, offset: file_format_off as u32 });
	blob_bytes.push(BlobPlacement { offset: file_format_off, bytes: file_format.clone() });
	cursor += file_format.len();
	cursor = align_up(cursor, 4);

	if let Some(tls) = b.tls_info {
		entries.push(OptEntry::Data { key: OptionalHeaderKey::TlsInfo as u32, offset: cursor as u32 });
		blob_bytes.push(BlobPlacement { offset: cursor, bytes: tls.to_bytes().to_vec() });
		cursor += TlsInfo::SIZE;
	}

	if let Some(resources) = resource_info {
		let len = resources.len();
		entries.push(OptEntry::Data { key: OptionalHeaderKey::ResourceInfo as u32, offset: cursor as u32 });
		blob_bytes.push(BlobPlacement { offset: cursor, bytes: resources });
		cursor += len;
	}

	// EntryPoint: inline value.
	if let Some(entry) = b.entry_point {
		entries.push(OptEntry::Inline { key: OptionalHeaderKey::EntryPoint as u32, value: entry.0 });
	}
	entries.push(OptEntry::Inline { key: OptionalHeaderKey::ImageBaseAddress as u32, value: b.load_address.0 });
	// The kernel looks keys up with a binary search, so the index must be in
	// ascending key order.
	entries.sort_by_key(|entry| match *entry {
		OptEntry::Inline { key, .. } | OptEntry::Data { key, .. } => key,
	});

	// Page descriptors: one per page, each recording the page's section type.
	// The kernel and hypervisor read this to protect memory: a page that is not
	// marked as code is not added to the executable range, so code placed there
	// cannot run. Derive each page's type from the PE section covering it. The
	// hash chain applies to every page regardless of type.
	let page_size: u32 = if b.image_flags.contains(ImageFlags::SMALL_PAGES) { 0x1000 } else { 0x10000 };
	let page_count_total = (b.pe.len() as u32).div_ceil(page_size);
	let page_types = page_section_types(&b.pe, page_size, page_count_total)?;
	if let Some(table) = b.export_table {
		require_export_table_in_code(&b.pe, b.load_address, table, page_size, &page_types)?;
	}
	let template: Vec<page_descriptors::DescriptorSlot> = page_types
		.into_iter()
		.map(|section_type| page_descriptors::DescriptorSlot { page_count: 1, section_type })
		.collect();
	let page_descriptors::GeneratedDescriptors { descriptors, image_hash } =
		page_descriptors::generate(&b.pe, page_size, Some(&template));

	// security_info: fixed 0x184 + descriptors*24 bytes.
	let security_offset = cursor;
	let security_info_len = 0x184 + descriptors.len() * 24;
	cursor += security_info_len;

	// Image data at page-aligned offset: the LZX stream or the Basic data runs.
	let data_region: &[u8] = match &image_data {
		ImageData::Normal(stream) => &stream.data,
		ImageData::Basic(layout) => &layout.data,
	};
	let data_offset = align_up(cursor, PAGE_ALIGN);
	let total_size = data_offset + data_region.len();

	// Assemble the file.
	let mut out = vec![0u8; total_size];

	// XEX main header.
	out[0..4].copy_from_slice(MAGIC);
	BigEndian::write_u32(&mut out[0x04..0x08], b.module_flags.bits());
	BigEndian::write_u32(&mut out[0x08..0x0C], data_offset as u32);
	// +0x0C: reserved (already zero)
	BigEndian::write_u32(&mut out[0x10..0x14], security_offset as u32);
	BigEndian::write_u32(&mut out[0x14..0x18], entry_count as u32);

	// Optional header index entries.
	for (i, entry) in entries.iter().enumerate() {
		let off = OPT_INDEX_START + i * 8;
		let (key, value) = match *entry {
			OptEntry::Inline { key, value } => (key, value),
			OptEntry::Data { key, offset } => (key, offset),
		};
		BigEndian::write_u32(&mut out[off..off + 4], key);
		BigEndian::write_u32(&mut out[off + 4..off + 8], value);
	}

	// Optional header data blobs.
	for blob in &blob_bytes {
		out[blob.offset..blob.offset + blob.bytes.len()].copy_from_slice(&blob.bytes);
	}

	// security_info header_size (at security_offset + 0x00) and image_size.
	BigEndian::write_u32(&mut out[security_offset..security_offset + 4], security_info_len as u32);
	BigEndian::write_u32(&mut out[security_offset + 0x04..security_offset + 0x08], b.pe.len() as u32);
	// RSA signature placeholder at security_offset + 0x08..0x108 (filled after signing).

	// image_info at security_offset + 0x108, 0x74 bytes.
	let ii_start = security_offset + 0x108;
	BigEndian::write_u32(&mut out[ii_start..ii_start + 0x04], 0x174); // info_size
	BigEndian::write_u32(&mut out[ii_start + 0x04..ii_start + 0x08], b.image_flags.bits()); // image_flags
	BigEndian::write_u32(&mut out[ii_start + 0x08..ii_start + 0x0C], b.load_address.0); // load_address
	out[ii_start + 0x0C..ii_start + 0x20].copy_from_slice(&*image_hash);
	// import_table_count = number of import libraries.
	BigEndian::write_u32(&mut out[ii_start + 0x20..ii_start + 0x24], b.imports.len() as u32);
	// media_id left zero
	if let (Some(key), Some(target)) = (session_key, b.encryption_target) {
		let wrapped = crate::crypto::wrap_file_key(&key, &target.master_key(b.image_flags));
		out[ii_start + 0x48..ii_start + 0x58].copy_from_slice(&*wrapped);
	}
	if let Some(table) = b.export_table {
		BigEndian::write_u32(&mut out[ii_start + 0x58..ii_start + 0x5C], table.0);
	}
	// header_hash: to be computed after optional-header region is finalized.
	// game_regions default to 0xFFFFFFFF so the game can run on any region.
	BigEndian::write_u32(&mut out[ii_start + 0x70..ii_start + 0x74], 0xFFFFFFFFu32);

	// allowed_media_types at security_offset + 0x17C (outside image_info).
	BigEndian::write_u32(&mut out[security_offset + 0x17C..security_offset + 0x180], 0xFFFFFFFFu32);

	// page_descriptor_count + descriptors.
	BigEndian::write_u32(&mut out[security_offset + 0x180..security_offset + 0x184], descriptors.len() as u32);
	for (i, d) in descriptors.iter().enumerate() {
		let off = security_offset + 0x184 + i * 24;
		out[off..off + 24].copy_from_slice(&d.to_bytes());
	}

	// PE data (or compressed stream, selected above).
	out[data_offset..data_offset + data_region.len()].copy_from_slice(data_region);
	if let Some(key) = session_key {
		xecrypt::symmetric::xe_crypt_aes_cbc_encrypt(&key, &[0u8; 16], &mut out[data_offset..]);
	}

	// Chain the import-library digests and record image_info.import_table_hash.
	// The real kernel recomputes this chain and rejects a non-empty import
	// table whose hash is zero, so it must be set before header_hash + signing.
	if !b.imports.is_empty() {
		let blob = &mut out[import_libs_off..import_libs_off + import_libs.len()];
		if let Some(hash) = hashes::rewrite_import_table_hashes(blob) {
			out[ii_start + 0x24..ii_start + 0x38].copy_from_slice(&*hash);
		}
	}

	// Compute header_hash now that the whole pre-PE region is finalized.
	// We need a Xex2Header value to call compute_header_hash -- re-parse.
	let parsed = crate::header::Xex2Header::parse(&out[..])?;
	let parsed_sec = crate::header::SecurityInfo::parse(&out[..], parsed.security_offset as usize)?;
	let header_hash = hashes::compute_header_hash(&out, &parsed, &parsed_sec)?;
	out[ii_start + 0x5C..ii_start + 0x70].copy_from_slice(&*header_hash);

	let image_info = &out[ii_start..ii_start + 0x74];
	let sig = hashes::sign_image_info(image_info)?;
	out[security_offset + 0x08..security_offset + 0x108].copy_from_slice(&sig);

	Ok(out)
}

enum OptEntry {
	Inline { key: u32, value: u32 },
	Data { key: u32, offset: u32 },
}

struct BlobPlacement {
	offset: usize,
	bytes: Vec<u8>,
}

fn align_up(x: usize, align: usize) -> usize {
	x.div_ceil(align) * align
}

// PE section header characteristics bits.
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

// Export table header: eleven words, the last two being the slot count and the
// first ordinal. One word per ordinal slot follows.
const EXPORT_TABLE_HEADER_SIZE: u32 = 0x2C;
const EXPORT_TABLE_SLOT_COUNT_OFFSET: u32 = 0x24;

/// Require every page of the export table to be code. The hypervisor resolves
/// imports only against a table in pages it loaded into protected memory,
/// which for the section types this builder emits are the code pages. Import
/// resolution against any other table fails with `C0000156`.
fn require_export_table_in_code(
	pe: &[u8],
	load_address: VirtualAddress,
	table: VirtualAddress,
	page_size: u32,
	page_types: &[SectionType],
) -> Result<()> {
	if !table.0.is_multiple_of(4) {
		return Err(Xex2Error::ExportTableUnaligned { address: table.0 }.into_report());
	}
	let outside = || Xex2Error::ExportTableOutsideImage { address: table.0 }.into_report();
	let start = table.0.checked_sub(load_address.0).ok_or_else(outside)?;
	let count_offset = start.checked_add(EXPORT_TABLE_SLOT_COUNT_OFFSET).ok_or_else(outside)? as usize;
	let slot_count = pe.get(count_offset..count_offset + 4).map(BigEndian::read_u32).ok_or_else(outside)?;
	let end = slot_count
		.checked_mul(4)
		.and_then(|slots| slots.checked_add(EXPORT_TABLE_HEADER_SIZE))
		.and_then(|size| size.checked_add(start))
		.ok_or_else(outside)?;
	for page in start / page_size..end.div_ceil(page_size) {
		match page_types.get(page as usize) {
			Some(SectionType::Code) => {}
			Some(_) => {
				let page = load_address.0 + page * page_size;
				return Err(Xex2Error::ExportTableNotInCode { address: table.0, page }.into_report());
			}
			None => return Err(outside()),
		}
	}
	Ok(())
}

/// Determine the section type of each page from the PE sections that cover it.
///
/// A page may span sections with different protections when the linker packs
/// code and data together. A page descriptor records one section type, not a
/// set, so the type is chosen by precedence: a page covered by any executable
/// section is code; otherwise a page covered by any writable section is data;
/// otherwise it is read-only data. A page that holds both code and writable
/// data is therefore mapped read-only, so writable data must occupy a separate
/// page to remain writable. Pages that no section covers, such as the PE
/// headers, are read-only data.
///
/// A parse failure returns an error rather than a default, because typing every
/// page as read-only data would yield a XEX with no executable page whose entry
/// point cannot run.
fn page_section_types(pe: &[u8], page_size: u32, page_count: u32) -> Result<Vec<SectionType>> {
	let rd_u32 =
		|off: usize| -> Option<u32> { pe.get(off..off + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap())) };
	let rd_u16 =
		|off: usize| -> Option<u16> { pe.get(off..off + 2).map(|b| u16::from_le_bytes(b.try_into().unwrap())) };
	let defect = |d: BasefileDefect| Xex2Error::MalformedBasefilePe(d).into_report();

	let lfanew = rd_u32(0x3C).map(|v| v as usize).ok_or_else(|| defect(BasefileDefect::TruncatedDosHeader))?;
	// COFF header at lfanew + 4: NumberOfSections at + 2, SizeOfOptionalHeader at + 16.
	let num_sections = rd_u16(lfanew + 6).ok_or_else(|| defect(BasefileDefect::TruncatedCoffHeader))?;
	let opt_size =
		rd_u16(lfanew + 20).map(|v| v as usize).ok_or_else(|| defect(BasefileDefect::TruncatedCoffHeader))?;
	let sec_table = lfanew + 4 + 20 + opt_size;

	let mut any_exec = vec![false; page_count as usize];
	let mut any_write = vec![false; page_count as usize];
	for i in 0..num_sections as usize {
		let hdr = sec_table + i * 40;
		let (Some(vsize), Some(vaddr), Some(chars)) = (rd_u32(hdr + 8), rd_u32(hdr + 12), rd_u32(hdr + 36)) else {
			return Err(defect(BasefileDefect::TruncatedSectionHeader));
		};
		let first_page = vaddr / page_size;
		let last_page = vaddr.saturating_add(vsize).div_ceil(page_size).min(page_count);
		for p in first_page..last_page {
			if chars & SCN_MEM_EXECUTE != 0 {
				any_exec[p as usize] = true;
			}
			if chars & SCN_MEM_WRITE != 0 {
				any_write[p as usize] = true;
			}
		}
	}
	Ok((0..page_count as usize)
		.map(|p| {
			if any_exec[p] {
				SectionType::Code
			} else if any_write[p] {
				SectionType::Data
			} else {
				SectionType::ReadOnlyData
			}
		})
		.collect())
}

/// Reject import libraries the `ImportLibraries` header cannot store: a name
/// that its NUL-terminated string table would lose or cut short, and counts
/// past the 16-bit name index and record count.
fn check_imports(imports: &[ImportLibrary]) -> Result<()> {
	if imports.len() > usize::from(u16::MAX) {
		return Err(Xex2Error::TooManyImportLibraries { count: imports.len() }.into_report());
	}

	for library in imports {
		if library.name.is_empty() || library.name.contains('\0') {
			return Err(Xex2Error::InvalidImportLibraryName { name: library.name.clone() }.into_report());
		}
		if library.records.len() > usize::from(u16::MAX) {
			return Err(Xex2Error::TooManyImportRecords {
				library: library.name.clone(),
				count: library.records.len(),
			}
			.into_report());
		}
	}

	Ok(())
}

/// Serialize the `ResourceInfo` blob, or `None` without resources. The kernel
/// returns the first entry whose name matches, so a repeated name would hide
/// later entries. It returns the stored address without checking it, so an
/// entry outside the image would point at unmapped memory.
fn checked_resource_info(b: &Xex2Builder) -> Result<Option<Vec<u8>>> {
	if b.resources.is_empty() {
		return Ok(None);
	}

	let image_start = u64::from(b.load_address.0);
	let image_end = image_start + b.pe.len() as u64;

	for (idx, entry) in b.resources.iter().enumerate() {
		if b.resources[..idx].iter().any(|earlier| earlier.name == entry.name) {
			return Err(Xex2Error::DuplicateResourceName { name: entry.name }.into_report());
		}

		let start = u64::from(entry.address.0);
		if start < image_start || start + u64::from(entry.size) > image_end {
			return Err(Xex2Error::ResourceOutsideImage {
				name: entry.name,
				address: entry.address.0,
				size: entry.size,
			}
			.into_report());
		}
	}

	Ok(Some(resource_info_bytes(&b.resources)))
}

pub(crate) fn bounding_path_bytes(path: &BoundingPath) -> Vec<u8> {
	let size = align_up(4 + path.as_str().len() + 1, 4);
	let mut out = Vec::with_capacity(size);
	out.extend_from_slice(&(size as u32).to_be_bytes());
	out.extend_from_slice(path.as_str().as_bytes());
	out.resize(size, 0);
	out
}

fn execution_info_bytes(b: &Xex2Builder) -> Vec<u8> {
	// 0x18 bytes:
	//   +0x00: media_id (u32)
	//   +0x04: version (u32)
	//   +0x08: base_version (u32)
	//   +0x0C: title_id (u32)
	//   +0x10: platform (u8)
	//   +0x11: executable_table (u8)
	//   +0x12: disc_number (u8)
	//   +0x13: disc_count (u8)
	//   +0x14: savegame_id (u32)
	let mut out = vec![0u8; 0x18];
	BigEndian::write_u32(&mut out[0x00..0x04], b.media_id.0);
	BigEndian::write_u32(&mut out[0x04..0x08], u32::from(b.version));
	BigEndian::write_u32(&mut out[0x08..0x0C], u32::from(b.base_version));
	BigEndian::write_u32(&mut out[0x0C..0x10], b.title_id.0);
	out
}

fn empty_import_libraries_bytes() -> Vec<u8> {
	// u32 total_size, u32 strings_size=0, u32 lib_count=0
	let mut out = vec![0u8; 12];
	BigEndian::write_u32(&mut out[0..4], 12);
	out
}

/// The stored form of the image.
enum ImageData {
	/// LZX-compressed stream.
	Normal(crate::compress::CompressedStream),
	/// Data runs with zero fill.
	Basic(BasicLayout),
}

/// One Basic-format run: `data_size` image bytes stored in the file, then
/// `zero_size` bytes of zero fill.
pub(crate) struct BasicRun {
	data_size: u32,
	zero_size: u32,
}

pub(crate) struct BasicLayout {
	pub(crate) runs: Vec<BasicRun>,
	/// Concatenated stored bytes of every run.
	pub(crate) data: Vec<u8>,
}

/// Split the image into Basic runs on 4 KB page boundaries. All-zero pages
/// become zero fill. The console reads each run straight from the file into
/// the image, so run sizes stay page-sized to keep file offsets, lengths, and
/// destinations sector-aligned.
pub(crate) fn basic_layout(pe: &[u8]) -> Result<BasicLayout> {
	const BLOCK: usize = 0x1000;
	if !pe.len().is_multiple_of(BLOCK) {
		return Err(Xex2Error::InvalidBasefileSize { expected: align_up(pe.len(), BLOCK), got: pe.len() }.into_report());
	}
	let mut runs = Vec::new();
	let mut data = Vec::new();
	let mut blocks = pe.as_chunks::<BLOCK>().0.iter().peekable();
	while blocks.peek().is_some() {
		let mut data_size = 0u32;
		while let Some(block) = blocks.next_if(|block| block.iter().any(|&byte| byte != 0)) {
			data.extend_from_slice(block);
			data_size += BLOCK as u32;
		}
		let mut zero_size = 0u32;
		while blocks.next_if(|block| block.iter().all(|&byte| byte == 0)).is_some() {
			zero_size += BLOCK as u32;
		}
		runs.push(BasicRun { data_size, zero_size });
	}
	// The console loader rejects a Basic table whose final run ends in zero
	// fill, so the image tail is stored as data.
	if let Some(last) = runs.last_mut()
		&& last.zero_size != 0
	{
		data.resize(data.len() + last.zero_size as usize, 0);
		last.data_size += last.zero_size;
		last.zero_size = 0;
	}
	Ok(BasicLayout { runs, data })
}

pub(crate) fn file_format_info_basic(encryption: EncryptionType, runs: &[BasicRun]) -> Vec<u8> {
	// u32 info_size, u16 encryption_type, u16 compression_type=Basic, then
	// (u32 data_size, u32 zero_size) per run.
	let mut out = Vec::with_capacity(8 + runs.len() * 8);
	out.extend_from_slice(&((8 + runs.len() * 8) as u32).to_be_bytes());
	out.extend_from_slice(&(encryption as u16).to_be_bytes());
	out.extend_from_slice(&(CompressionType::Basic as u16).to_be_bytes());
	for run in runs {
		out.extend_from_slice(&run.data_size.to_be_bytes());
		out.extend_from_slice(&run.zero_size.to_be_bytes());
	}
	out
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::header::OptionalHeaderValue;
	use crate::opt::ResourceInfo;
	use crate::opt::ResourceName;

	/// Build a little-endian PE that populates only the header fields
	/// [`page_section_types`] reads. Each section is `(virtual_address,
	/// virtual_size, characteristics)`.
	fn synthetic_pe(sections: &[(u32, u32, u32)]) -> Vec<u8> {
		let lfanew = 0x40usize;
		let opt_size = 0xE0usize;
		let sec_table = lfanew + 24 + opt_size;
		let mut pe = vec![0u8; sec_table + sections.len() * 40];
		pe[0x3C..0x40].copy_from_slice(&(lfanew as u32).to_le_bytes());
		pe[lfanew..lfanew + 4].copy_from_slice(b"PE\0\0");
		pe[lfanew + 6..lfanew + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
		pe[lfanew + 20..lfanew + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
		for (i, (vaddr, vsize, chars)) in sections.iter().enumerate() {
			let h = sec_table + i * 40;
			pe[h + 8..h + 12].copy_from_slice(&vsize.to_le_bytes());
			pe[h + 12..h + 16].copy_from_slice(&vaddr.to_le_bytes());
			pe[h + 36..h + 40].copy_from_slice(&chars.to_le_bytes());
		}
		pe
	}

	#[test]
	fn page_type_follows_section_protection() {
		let ps = 0x10000u32;
		let pe = synthetic_pe(&[(0x10000, ps, SCN_MEM_EXECUTE), (0x20000, ps, SCN_MEM_WRITE), (0x30000, ps, 0)]);
		let types = page_section_types(&pe, ps, 5).unwrap();
		assert_eq!(
			types,
			vec![
				SectionType::ReadOnlyData, // page 0: no section (PE headers)
				SectionType::Code,         // page 1: executable
				SectionType::Data,         // page 2: writable
				SectionType::ReadOnlyData, // page 3: read-only
				SectionType::ReadOnlyData, // page 4: no section
			]
		);
	}

	#[test]
	fn code_takes_precedence_on_a_shared_page() {
		let ps = 0x10000u32;
		let pe = synthetic_pe(&[(0x10000, 0x1000, SCN_MEM_EXECUTE), (0x18000, 0x1000, SCN_MEM_WRITE)]);
		let types = page_section_types(&pe, ps, 2).unwrap();
		assert_eq!(types, vec![SectionType::ReadOnlyData, SectionType::Code]);
	}

	#[test]
	fn truncated_pe_reports_a_defect() {
		let err = page_section_types(&[0u8; 8], 0x10000, 1).unwrap_err();
		assert!(matches!(err.current_context(), Xex2Error::MalformedBasefilePe(BasefileDefect::TruncatedDosHeader)));
	}

	#[test]
	fn bounding_path_round_trips_with_stock_blob_layout() {
		let path = r"\Device\Harddisk0\Partition1\DEVKIT\FlashEx\xbdm.xex";
		let mut pe = synthetic_pe(&[(0x1000, 0x1000, SCN_MEM_EXECUTE)]);
		pe.resize(0x2000, 0);
		let xex = Xex2Builder::new(pe)
			.load_address(VirtualAddress(0x91f00000))
			.image_flags(ImageFlags::SMALL_PAGES)
			.bounding_path(BoundingPath::new(path).unwrap())
			.build()
			.unwrap();
		let parsed = crate::Xex2::parse(&xex).unwrap();
		assert_eq!(parsed.header.bounding_path().as_deref(), Some(path));
		// Stock XBDM stores `\Device\Flash\xbdm.xex` in a 0x1c-byte blob: the
		// size word counts itself, the terminator, and padding to 4 bytes.
		assert_eq!(bounding_path_bytes(&BoundingPath::new(r"\Device\Flash\xbdm.xex").unwrap()).len(), 0x1c);
	}

	#[test]
	fn rejects_import_libraries_the_header_cannot_store() {
		let build = |name: &str, record_count: usize| {
			let mut pe = synthetic_pe(&[]);
			pe.resize(0x1_0000, 0);
			let library = ImportLibrary {
				name: name.to_owned(),
				digest: xenon_types::Sha1Hash::ZERO,
				import_id: 0,
				version: Version::from(0),
				version_min: Version::from(0),
				records: vec![0x8200_0000; record_count],
			};
			Xex2Builder::new(pe).imports(vec![library]).build()
		};

		for name in ["", "xam\0.xex"] {
			let error = build(name, 1).unwrap_err();
			assert!(matches!(error.current_context(), Xex2Error::InvalidImportLibraryName { .. }));
		}

		let error = build("xam.xex", 0x1_0000).unwrap_err();
		assert!(matches!(error.current_context(), Xex2Error::TooManyImportRecords { count: 0x1_0000, .. }));
	}

	#[test]
	fn export_table_address_lands_in_image_info() {
		let mut pe = synthetic_pe(&[(0x1000, 0x1000, SCN_MEM_EXECUTE)]);
		pe.resize(0x2000, 0);
		let xex = Xex2Builder::new(pe)
			.load_address(VirtualAddress(0x91f00000))
			.image_flags(ImageFlags::SMALL_PAGES)
			.export_table(VirtualAddress(0x91f01800))
			.build()
			.unwrap();
		let parsed = crate::Xex2::parse(&xex).unwrap();
		assert_eq!(parsed.security_info.image_info.export_table_address, 0x91f01800);
	}

	#[test]
	fn devkit_image_with_page_type_flags_decrypts() {
		let mut pe = synthetic_pe(&[(0x1000, 0x1000, SCN_MEM_EXECUTE)]);
		pe.resize(0x2000, 0x5A);
		let flags = ImageFlags::SMALL_PAGES | ImageFlags::PAGE_TYPE_MASK;
		let xex = Xex2Builder::new(pe.clone())
			.load_address(VirtualAddress(0x91f00000))
			.image_flags(flags)
			.encrypt(EncryptionTarget::Devkit)
			.build()
			.unwrap();
		let parsed = crate::Xex2::parse(&xex).unwrap();

		assert_eq!(parsed.extract_basefile(&xex).unwrap(), pe);
	}

	#[test]
	fn image_slot_flags_round_trip() {
		let mut pe = synthetic_pe(&[(0x10000, 0x10000, SCN_MEM_EXECUTE)]);
		pe.resize(0x20000, 0);
		let flags = ImageFlags::IMAGE_SLOT_8;
		let xex = Xex2Builder::new(pe).image_flags(flags).build().unwrap();
		let parsed = crate::Xex2::parse(&xex).unwrap();

		assert_eq!(parsed.security_info.image_info.image_flags, flags);
	}

	#[test]
	fn tls_info_round_trips() {
		let mut pe = synthetic_pe(&[(0x1000, 0x1000, SCN_MEM_EXECUTE)]);
		pe.resize(0x2000, 0);
		let tls = TlsInfo { slot_count: 64, raw_data_address: 0x82001000, data_size: 0x20, raw_data_size: 0x10 };
		let xex = Xex2Builder::new(pe)
			.load_address(VirtualAddress(0x82000000))
			.entry_point(VirtualAddress(0x82001000))
			.image_flags(ImageFlags::SMALL_PAGES)
			.tls_info(tls)
			.build()
			.unwrap();
		let parsed = crate::Xex2::parse(&xex).unwrap();
		assert_eq!(parsed.header.tls_info(), Some(tls));

		// Index entries in file order, as the kernel's binary search sees them.
		let index = (0..parsed.header.optional_header_count as usize)
			.map(|i| {
				let off = OPT_INDEX_START + i * 8;
				let key = BigEndian::read_u32(&xex[off..off + 4]);
				let name = OptionalHeaderKey::from_u32(key).map_or_else(|| "Unknown".to_owned(), |k| k.to_string());
				let value = match &parsed.header.optional_headers[&key] {
					OptionalHeaderValue::Inline(v) => format!("inline {v:#010x}"),
					OptionalHeaderValue::Data(bytes) => format!("{} bytes", bytes.len()),
				};
				format!("{key:#010x} {name}: {value}")
			})
			.collect::<Vec<_>>()
			.join("\n");
		// The raw blob pins the field order the kernel reads.
		let OptionalHeaderValue::Data(blob) = &parsed.header.optional_headers[&(OptionalHeaderKey::TlsInfo as u32)]
		else {
			panic!("TLS info is not a data blob");
		};
		let words = blob
			.as_chunks::<4>()
			.0
			.iter()
			.map(|word| format!("{:08x}", u32::from_be_bytes(*word)))
			.collect::<Vec<_>>()
			.join(" ");
		insta::assert_snapshot!(format!("{index}\n\nTlsInfo blob: {words}"));
	}

	#[test]
	fn export_table_must_occupy_code_pages() {
		let mut pe = synthetic_pe(&[(0x1000, 0x1000, SCN_MEM_EXECUTE), (0x2000, 0x1000, 0)]);
		pe.resize(0x3000, 0);
		let build = |pe: Vec<u8>, table: u32| {
			Xex2Builder::new(pe)
				.load_address(VirtualAddress(0x91f00000))
				.image_flags(ImageFlags::SMALL_PAGES)
				.export_table(VirtualAddress(table))
				.build()
		};

		let err = build(pe.clone(), 0x91f02000).unwrap_err();
		assert!(matches!(
			err.current_context(),
			Xex2Error::ExportTableNotInCode { address: 0x91f02000, page: 0x91f02000 }
		));

		// Header in the code page, ordinal slots spilling into read-only data.
		BigEndian::write_u32(&mut pe[0x1fc0 + 0x24..0x1fc0 + 0x28], 8);
		let err = build(pe, 0x91f01fc0).unwrap_err();
		assert!(matches!(
			err.current_context(),
			Xex2Error::ExportTableNotInCode { address: 0x91f01fc0, page: 0x91f02000 }
		));
	}

	#[test]
	fn bounding_path_rejects_control_bytes() {
		let err = BoundingPath::new("a\0b").unwrap_err();
		assert!(matches!(err.current_context(), Xex2Error::InvalidBoundingPath { .. }));
	}

	fn resource(name: &str, address: u32, size: u32) -> ResourceEntry {
		ResourceEntry { name: ResourceName::new(name).unwrap(), address: VirtualAddress(address), size }
	}

	fn build_with_resources(resources: Vec<ResourceEntry>) -> Result<Vec<u8>> {
		let mut pe = synthetic_pe(&[(0x1000, 0x1000, SCN_MEM_EXECUTE)]);
		pe.resize(0x4000, 0);
		Xex2Builder::new(pe)
			.load_address(VirtualAddress(0x82000000))
			.image_flags(ImageFlags::SMALL_PAGES)
			.resources(resources)
			.build()
	}

	#[test]
	fn resources_must_lie_inside_the_image() {
		for (address, size) in [(0x81fff000, 0x10), (0x82003ff0, 0x11)] {
			let err = build_with_resources(vec![resource("dvd", address, size)]).unwrap_err();
			assert!(matches!(err.current_context(), Xex2Error::ResourceOutsideImage { .. }));
		}
		assert!(build_with_resources(vec![resource("dvd", 0x82003ff0, 0x10)]).is_ok());
	}

	#[test]
	fn resource_info_blob_layout() {
		let resources = vec![
			resource("dashmain", 0x82002000, 0x1a86),
			resource("FFFE07D1", 0x82003a00, 0x52),
			resource("dvd", 0x82003a80, 0x10),
		];
		let xex = build_with_resources(resources.clone()).unwrap();
		let parsed = crate::Xex2::parse(&xex).unwrap();
		assert_eq!(parsed.header.resource_info(), Some(ResourceInfo { resources }));

		let OptionalHeaderValue::Data(blob) =
			&parsed.header.optional_headers[&(OptionalHeaderKey::ResourceInfo as u32)]
		else {
			panic!("resource info is not a data blob");
		};
		// The size word, then one row per 16-byte entry.
		let (size, entries) = blob.split_at(4);
		let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(" ");
		let rows = entries.chunks(16).map(hex).collect::<Vec<_>>().join("\n");
		let first_key = BigEndian::read_u32(&xex[OPT_INDEX_START..OPT_INDEX_START + 4]);
		insta::assert_snapshot!(format!("first index key: {first_key:#010x}\n\n{}\n{rows}", hex(size)));
	}

	#[test]
	fn resource_names_must_be_unique() {
		let err = build_with_resources(vec![resource("dvd", 0x82002000, 0x10), resource("dvd", 0x82002010, 0x10)])
			.unwrap_err();
		assert!(matches!(err.current_context(), Xex2Error::DuplicateResourceName { .. }));
	}

	#[test]
	fn resource_name_is_one_to_eight_bytes_without_nul() {
		assert!(ResourceName::new("dashmain").is_ok());
		for name in ["", "dashmain1", "da\0sh"] {
			let err = ResourceName::new(name).unwrap_err();
			assert!(matches!(err.current_context(), Xex2Error::InvalidResourceName { .. }));
		}
	}

	#[test]
	fn resource_info_parse_follows_kernel_reads() {
		let xex = build_with_resources(vec![resource("dvd", 0x82002000, 0x10)]).unwrap();
		let blob = BigEndian::read_u32(&xex[OPT_INDEX_START + 4..OPT_INDEX_START + 8]) as usize;
		let parse_with = |edit: &dyn Fn(&mut [u8])| {
			let mut xex = xex.clone();
			edit(&mut xex[blob..]);
			crate::Xex2::parse(&xex).unwrap().header.resource_info()
		};
		let dvd = Some(ResourceInfo { resources: vec![resource("dvd", 0x82002000, 0x10)] });

		// Bytes after the name's NUL are ignored.
		assert_eq!(parse_with(&|blob| blob[8..12].copy_from_slice(b"xyz\0")), dvd);
		// A partial trailing entry is ignored.
		assert_eq!(parse_with(&|blob| BigEndian::write_u32(&mut blob[0..4], 4 + 16 + 8)), dvd);
		// A size word smaller than itself is malformed.
		assert_eq!(parse_with(&|blob| BigEndian::write_u32(&mut blob[0..4], 3)), None);
	}
}
