use thiserror::Error;

use crate::cabinet::FileIndex;
use crate::cabinet::FolderIndex;

#[derive(Debug, Error)]
pub enum CabinetError {
	#[error("the data does not start with the cabinet signature")]
	Signature,
	#[error("{needed:#x} bytes at offset {offset:#x} extend past the {available:#x} bytes available")]
	Truncated { offset: usize, needed: usize, available: usize },
	#[error("the cabinet continues from or into another cabinet (flags {flags:#06x})")]
	Spanned { flags: u16 },
	#[error("folder {folder:?} uses compression type {kind:#06x}, which is not stored or LZX")]
	UnsupportedCompression { folder: FolderIndex, kind: u16 },
	#[error("file {file:?} names folder {folder}, which does not exist")]
	FolderOutOfRange { file: FileIndex, folder: u16 },
	#[error("folder {folder:?} does not exist")]
	FolderIndexOutOfRange { folder: FolderIndex },
	#[error("file {file:?} does not exist")]
	FileOutOfRange { file: FileIndex },
	#[error("the name of file {file:?} has no terminator")]
	UnterminatedName { file: FileIndex },
	#[error("the name of file {file:?} is neither ASCII nor marked as UTF-8")]
	FileName { file: FileIndex },
	#[error("file {file:?} starts inside the previous file of its folder")]
	OverlappingFiles { file: FileIndex },
	#[error("folder {folder:?} ended after {blocks} data blocks, before its last file")]
	FolderEnded { folder: FolderIndex, blocks: u16 },
	#[error("data block {block} of folder {folder:?} expands to {size:#x} bytes, more than 0x8000")]
	BlockTooLarge { folder: FolderIndex, block: u16, size: usize },
	#[error("data block {block} of folder {folder:?} has checksum {computed:#010x}, the block stores {stored:#010x}")]
	Checksum { folder: FolderIndex, block: u16, stored: u32, computed: u32 },
	#[error(
		"stored data block {block} of folder {folder:?} holds {compressed:#x} bytes but declares {uncompressed:#x}"
	)]
	StoredSizeMismatch { folder: FolderIndex, block: u16, compressed: usize, uncompressed: usize },
	#[error("data block {block} of folder {folder:?} could not be decoded")]
	Lzx { folder: FolderIndex, block: u16, source: xenon_lzx::Error },
}

#[derive(Debug, Error)]
pub enum PackageError {
	#[error("the file is {len:#x} bytes, too short for an executable header")]
	NotExecutable { len: usize },
	#[error("the payload table ends at {end:#x}, outside the {len:#x}-byte file")]
	FooterOutOfBounds { end: u64, len: usize },
	#[error("the payload table has magic {magic:#010x}, not \"XBOX\"")]
	FooterMagic { magic: u32 },
	#[error("cabinet {index} ({size:#x} bytes) does not fit before the payload table")]
	CabinetOutOfBounds { index: usize, size: u32 },
	#[error("the package has {count} cabinets; it needs the setup cabinet and at least one payload cabinet")]
	CabinetCount { count: usize },
	#[error("cabinet {index} could not be read")]
	Cabinet { index: usize },
	#[error("{count} cabinets contain manifest.csv and settings.ini; exactly one setup cabinet is expected")]
	SetupCabinet { count: usize },
	#[error("the setup cabinet has no {name}")]
	MissingSetupFile { name: &'static str },
	#[error("{name} is not UTF-8 text")]
	SetupText { name: &'static str },
	#[error("manifest.csv could not be parsed")]
	Manifest,
	#[error("settings.ini could not be parsed")]
	Settings,
	#[error("the manifest describes {sections} payload cabinets, the package has {cabinets}")]
	SectionCount { sections: usize, cabinets: usize },
	#[error("no payload cabinet holds the {files} files of manifest section {section} in order")]
	SectionNotFound { section: usize, files: usize },
	#[error("more than one payload cabinet holds the files of manifest section {section}")]
	SectionAmbiguous { section: usize },
	#[error("payload cabinet {cabinet} entry {file:?} was requested after a later entry")]
	EntryOrder { cabinet: usize, file: FileIndex },
}

#[derive(Debug, Error)]
pub enum ManifestError {
	#[error("line {line} has no field {field}")]
	MissingField { line: usize, field: usize },
	#[error("line {line} has language list entry {text:?}, which is not hexadecimal")]
	Language { line: usize, text: String },
	#[error("line {line} has an invalid group")]
	Group { line: usize },
	#[error("line {line} has action {action:?}, which a remote recovery does not perform")]
	Action { line: usize, action: String },
	#[error("line {line} has row flags {flags:?}, which have no meaning for a console")]
	Flags { line: usize, flags: String },
	#[error("line {line} has file metadata {text:?}, which is not 48 letters A to P")]
	Metadata { line: usize, text: String },
}

#[derive(Debug, Error)]
pub enum GroupError {
	#[error("group {group:?} has unknown letter {letter:?}")]
	Letter { group: String, letter: char },
	#[error("group {group:?} has version {version:?}, which is not a decimal number")]
	Version { group: String, version: String },
}

#[derive(Debug, Error)]
pub enum SettingsError {
	#[error("settings.ini has no [{section}] section")]
	MissingSection { section: String },
	#[error("section [{section}] is not ASCII")]
	NotAscii { section: String },
	#[error("section [{section}] has line {line:?}, which is not key=value")]
	Line { section: String, line: String },
	#[error("[UnpackerSettings] has no {key}")]
	MissingKey { key: String },
	#[error("{key} is {value:?}, which is not a number")]
	Number { key: String, value: String },
}

#[derive(Debug, Error)]
pub enum PlanError {
	#[error("manifest line {line} names device {device}, which settings.ini does not define")]
	UnknownDevice { line: usize, device: String },
	#[error("manifest line {line} names device {device}, which is a location on the host PC")]
	HostDevice { line: usize, device: String },
	#[error("manifest line {line} has path {path:?}, which does not start with a device directory")]
	CabinetPath { line: usize, path: String },
	#[error("the package has no kernel image for platform {platform:?} at system version {version}")]
	NoKernelImage { platform: String, version: u32 },
	#[error("the payload could not be read")]
	Payload,
}
