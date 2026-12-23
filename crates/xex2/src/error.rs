use rootcause::IntoReport;
use thiserror::Error;

use crate::delta::Span;
use crate::header::Sha1Hash;
use crate::opt::ResourceName;

#[derive(Debug, Error)]
pub enum Xex2Error {
	#[error("invalid XEX magic: {}", hex4(.found))]
	InvalidMagic { found: [u8; 4] },
	#[error("the {len}-byte input is shorter than the XEX2 fixed header")]
	FixedHeaderTruncated { len: usize },
	#[error("header offset {offset:#x} exceeds file size {file_size:#x}")]
	InvalidHeaderOffset { offset: u32, file_size: usize },
	#[error("security offset {offset:#x} exceeds file size {file_size:#x}")]
	InvalidSecurityOffset { offset: u32, file_size: usize },
	#[error("missing required optional header {0:#010x}")]
	MissingOptionalHeader(u32),
	#[error("an optional header directory of {count} entries extends past the {header_size:#x}-byte header")]
	OptionalHeaderDirectoryOutOfBounds { count: u32, header_size: usize },
	#[error("the bounding path cannot be both removed and set")]
	BoundingPathRemovedAndSet,
	#[error("optional header {key:#010x} has invalid size {size}")]
	InvalidOptionalHeaderSize { key: u32, size: usize },
	#[error("optional header {key:#010x} data at {offset:#x} lies outside the {buffer_size:#x}-byte buffer")]
	OptionalHeaderDataOutOfBounds { key: u32, offset: u32, buffer_size: usize },
	#[error("invalid compression format: {0}")]
	InvalidCompressionFormat(u16),
	#[error("invalid encryption type: {0}")]
	InvalidEncryptionType(u16),
	#[error("LZX window size {size:#x} is not a power of two from 0x8000 to 0x200000")]
	InvalidWindowSize { size: u32 },
	#[error("compressed LZX chunk of {size:#x} bytes does not fit in a 64 KB block")]
	CompressedChunkTooLarge { size: usize },
	#[error("bounding path {path:?} must be non-empty printable ASCII")]
	InvalidBoundingPath { path: String },
	#[error("XEX header has no free {size:#x}-byte region for a relocated optional header")]
	NoOptionalHeaderSpace { size: usize },
	#[error("optional header key {current:#010x} follows larger key {previous:#010x}")]
	OptionalHeaderOrder { previous: u32, current: u32 },
	#[error("invalid image patch magic")]
	InvalidImagePatchMagic,
	#[error("unsupported image patch version {version}")]
	UnsupportedImagePatchVersion { version: u32 },
	#[error("image patch is truncated at {offset:#x}: need {needed:#x} bytes, have {available:#x}")]
	ImagePatchTruncated { offset: usize, needed: usize, available: usize },
	#[error("image patch has {len:#x} trailing bytes")]
	ImagePatchTrailingData { len: usize },
	#[error("image patch expects image base {expected:#010x}, got {actual:#010x}")]
	ImagePatchBase { expected: u32, actual: u32 },
	#[error("image patch expects image size {expected:#x}, got {actual:#x}")]
	ImagePatchSize { expected: usize, actual: usize },
	#[error("image patch source SHA-1 mismatch: expected {expected}, got {actual}")]
	ImagePatchHash { expected: Sha1Hash, actual: Sha1Hash },
	#[error("image patch write at {address:#010x}+{len:#x} is outside the image address region")]
	ImagePatchAddress { address: u32, len: usize },
	#[error("image patch contains overlapping writes")]
	ImagePatchOverlap,
	#[error("export table at {address:#010x} is not 4-byte aligned")]
	ExportTableUnaligned { address: u32 },
	#[error("export table at {address:#010x} extends outside the image")]
	ExportTableOutsideImage { address: u32 },
	#[error("export table at {address:#010x} occupies non-code page {page:#010x}")]
	ExportTableNotInCode { address: u32, page: u32 },
	#[error("export table at {address:#010x} does not begin with the export table magic")]
	ExportTableMagic { address: u32 },
	#[error("export table at {address:#010x} lists {count} ordinals from {base_ordinal}, past the largest ordinal")]
	ExportOrdinalRange { address: u32, base_ordinal: u32, count: u32 },
	#[error("resource name \"{}\" must be 1 to 8 bytes without NUL", .name.escape_ascii())]
	InvalidResourceName { name: Vec<u8> },
	#[error("resource name \"{name}\" appears more than once")]
	DuplicateResourceName { name: ResourceName },
	#[error("resource \"{name}\" at {address:#010x} with size {size:#x} extends outside the image")]
	ResourceOutsideImage { name: ResourceName, address: u32, size: u32 },
	#[error("resource metadata is malformed")]
	InvalidResourceInfo,
	#[error("resource \"{name}\" to replace does not exist")]
	ReplacedResourceMissing { name: ResourceName },
	#[error("resource \"{name}\" is both added and replaced")]
	ResourceAddedAndReplaced { name: ResourceName },
	#[error("page type range at {address:#010x} has type {value}; only code, data and read-only are accepted")]
	PageTypeRangeType { address: u32, value: u8 },
	#[error("page type range {address:#010x}+{length:#x} is empty or not aligned to the {page_size:#x}-byte page")]
	PageTypeRangeAlignment { address: u32, length: u32, page_size: u32 },
	#[error(
		"page type range {address:#010x}+{length:#x} is outside the appended pages {appended_start:#010x}..{appended_end:#010x}"
	)]
	PageTypeRangeOutsideAppended { address: u32, length: u32, appended_start: u64, appended_end: u64 },
	#[error("page type ranges at {first:#010x} and {second:#010x} overlap")]
	PageTypeRangeOverlap { first: u32, second: u32 },
	#[error("page type ranges require a replacement image")]
	PageTypesNeedImage,
	#[error("page descriptor table extends past the file")]
	PageDescriptorsTruncated,
	#[error("basefile size mismatch: expected {expected:#x}, got {got:#x}")]
	InvalidBasefileSize { expected: usize, got: usize },
	#[error("page descriptor {descriptor_index} does not match its pages")]
	PageDescriptorMismatch { descriptor_index: usize },
	#[error("RSA signing failed")]
	SigningFailed,
	#[error("patch write at {offset:#x}+{len:#x} exceeds buffer size {buf_len:#x}")]
	PatchOutOfBounds { offset: u64, len: usize, buf_len: usize },
	#[error("patch has overlapping writes")]
	PatchOverlap,
	#[error("requested rebuild transform is not implemented")]
	RebuildTransformNotImplemented,
	#[error("no import library {library:?} has a record of ordinal {ordinal}")]
	ImportOrdinalNotFound { library: String, ordinal: u16 },
	#[error("import record {address:#010x} lies outside the {image_size:#x}-byte image")]
	ImportRecordOutOfRange { address: u32, image_size: usize },
	#[error("import record {address:#010x} holds {word:#010x}, which is not an import address or thunk word")]
	InvalidImportRecord { address: u32, word: u32 },
	#[error("the ImportLibraries header is malformed")]
	MalformedImportLibraries,
	#[error("the digest of import library {library_index} does not match the next library entry")]
	ImportDigestMismatch { library_index: usize },
	#[error("import table hash {computed} does not match ImageInfo {expected}")]
	ImportTableHashMismatch { expected: Sha1Hash, computed: Sha1Hash },
	#[error("an import library record does not fit in one header page")]
	ImportRecordTooLarge,
	#[error("import library name {name:?} must be non-empty and without NUL")]
	InvalidImportLibraryName { name: String },
	#[error("import library {library:?} has {count} records; at most 65535 fit its record count")]
	TooManyImportRecords { library: String, count: usize },
	#[error("{count} import libraries exceed the 65535 a name index addresses")]
	TooManyImportLibraries { count: usize },
	#[error("malformed basefile PE: {0}")]
	MalformedBasefilePe(BasefileDefect),
	#[error("FileFormatInfo does not describe its data format")]
	InvalidFileFormatInfo,
	#[error("image range {start:#x}..{end:#x} is not within the {image_size:#x}-byte image")]
	InvalidImageRange { start: u32, end: u32, image_size: u32 },
	#[error("data block {block_index} at {offset:#x} with size {size:#x} extends past the file")]
	DataBlockOutOfRange { block_index: usize, offset: usize, size: u32 },
	#[error("data block {block_index} has size {size:#x}; blocks are 0x800-byte multiples of at most 0x10000 bytes")]
	DataBlockSize { block_index: usize, size: u32 },
	#[error("data block {block_index} does not match its SHA-1")]
	DataBlockHashMismatch { block_index: usize },
	#[error("Basic run {run_index} has data size {size:#x}, which is not a multiple of 0x800")]
	BasicRunSize { run_index: usize, size: u32 },
	#[error("LZX frame at offset {offset:#x} of data block {block_index} extends past the block")]
	LzxFrameOutOfRange { block_index: usize, offset: usize },
	#[error("LZX decompression failed")]
	Lzx(#[source] xenon_lzx::Error),
	#[error("delta patch data applies to a base XEX")]
	DeltaPatchNeedsBase,
	#[error("base XEX has patch module flags {module_flags:#010x}")]
	BaseHasPatchFlags { module_flags: u32 },
	#[error("the base and target are different kinds of module (flags {base:#010x} and {target:#010x})")]
	ModuleKindMismatch { base: u32, target: u32 },
	/// The kernel keeps the headers of a title executable in one hypervisor
	/// buffer. The headers of a patch with the title flag replace the base
	/// headers there, and the base signature digest no longer matches.
	#[error("patch XEX module flags {module_flags:#010x} hold the title flag, so the console cannot apply it")]
	PatchHasTitleFlag { module_flags: u32 },
	#[error("patch XEX module flags {module_flags:#010x} lack the patch flag")]
	PatchFlagMissing { module_flags: u32 },
	#[error("delta patch descriptor of {len:#x} bytes is shorter than its 0x4c-byte fixed part")]
	DeltaDescriptorTruncated { len: usize },
	#[error("delta patch descriptor declares {declared:#x} bytes; {available:#x} are present")]
	DeltaDescriptorSize { declared: u32, available: usize },
	#[error(
		"delta header copy of {source_span:?} to {target_offset:#x} does not fit the {base_header_size:#x}-byte base and {target_header_size:#x}-byte patched headers"
	)]
	DeltaHeaderRange { source_span: Span, target_offset: u32, base_header_size: u32, target_header_size: u32 },
	#[error(
		"delta image copy of {source_span:?} to {target_offset:#x} does not fit the {image_size:#x}-byte patched image"
	)]
	DeltaImageRange { source_span: Span, target_offset: u32, image_size: u32 },
	#[error("patched headers of {requested:#x} bytes exceed the {limit:#x}-byte limit")]
	DeltaHeaderTooLarge { requested: u32, limit: u32 },
	#[error("could not allocate {size:#x} bytes")]
	AllocationFailed { size: usize },
	#[error("delta record at offset {offset:#x} is invalid")]
	InvalidDeltaRecord { offset: usize },
	#[error("base XEX signature does not match the patch's base signature digest")]
	BaseSignatureDigestMismatch,
	#[error("header size {size:#x} is not a 0x800-byte multiple from 0x800 to 0x10000")]
	HeaderSize { size: u32 },
	#[error("reserved header word is {value:#x}, not zero")]
	ReservedHeaderWord { value: u32 },
	#[error(
		"SecurityInfo of {security_size:#x} bytes at {security_offset:#x} does not fit the {header_size:#x}-byte headers"
	)]
	SecurityInfoOutOfBounds { security_offset: u32, security_size: u32, header_size: u32 },
	#[error("ImageInfo size {size:#x} is outside 0x104..=0x174")]
	ImageInfoSize { size: u32 },
	#[error("header signature does not verify with the retail or development executable key ({salt})")]
	SignatureInvalid { salt: &'static str },
	#[error("header hash {computed} does not match ImageInfo {expected}")]
	HeaderHashMismatch { expected: Sha1Hash, computed: Sha1Hash },
	#[error("image size {image_size:#x} exceeds the 32-bit XEX field")]
	ImageSizeTooLarge { image_size: usize },
	#[error("image size {image_size:#x} is not a multiple of the {page_size:#x}-byte page")]
	ImageSizeAlignment { image_size: u32, page_size: u32 },
	#[error("load address {address:#010x} is not 64 KiB aligned")]
	LoadAddressAlignment { address: u32 },
	#[error("load address {address:#010x} is outside 0x80000000..0xa0000000")]
	LoadAddressRegion { address: u32 },
	#[error("load address {address:#010x} and the small page flag ({small_pages}) disagree")]
	LoadAddressPageSize { address: u32, small_pages: bool },
	#[error("image of {image_size:#x} bytes at {address:#010x} crosses its 256 MiB region")]
	ImageCrossesRegion { address: u32, image_size: u32 },
	#[error("I/O error")]
	Io(#[source] std::io::Error),
}

/// A structural defect in a basefile PE that prevents deriving its page
/// section types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BasefileDefect {
	#[error("truncated DOS header")]
	TruncatedDosHeader,
	#[error("truncated COFF header")]
	TruncatedCoffHeader,
	#[error("truncated section header")]
	TruncatedSectionHeader,
}

fn hex4(bytes: &[u8; 4]) -> String {
	bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub type Report = rootcause::Report<Xex2Error>;
pub type Result<T, E = Report> = std::result::Result<T, E>;

pub(crate) trait IoResultExt<T> {
	fn io(self) -> Result<T>;
}

impl<T> IoResultExt<T> for std::result::Result<T, std::io::Error> {
	fn io(self) -> Result<T> {
		self.map_err(|e| Xex2Error::Io(e).into_report())
	}
}
