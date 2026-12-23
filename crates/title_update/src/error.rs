use stfs::StfsError;
use thiserror::Error;
use xcontent::XContentError;
use xenon_types::TitleId;
use xenon_types::Version;

use crate::executable::Disc;
use crate::executable::Role;
use crate::number::UpdateNumber;

#[derive(Debug, Error)]
pub enum TitleUpdateError {
	#[error("the {role} executable cannot be used: {}", .report.current_context())]
	Executable { role: Role, report: xex2::error::Report },
	#[error("the {role} file is a patch (XEXP), not a complete executable")]
	PatchFile { role: Role },
	#[error("the {role} executable is not one a title starts, such as default.xex")]
	NotTitleExecutable { role: Role },
	#[error("the {role} executable has no execution info, so its title is not known")]
	NoExecutionInfo { role: Role },
	#[error("the {role} executable is of disc {number} of a title on {count} discs")]
	DiscNumber { role: Role, number: u8, count: u8 },
	#[error("{name:?} is not the file name of an executable on the console, such as default.xex")]
	ExecutableName { name: String },

	#[error("the files are of different titles: {:08X} and {:08X}", .original.0, .updated.0)]
	TitleMismatch { original: TitleId, updated: TitleId },
	#[error("the original file is of {} and the updated file of {}", disc_name(*.original), disc_name(*.updated))]
	DiscMismatch { original: Option<Disc>, updated: Option<Disc> },
	#[error("the updated file has version {updated}, older than the original's {original}; the files may be swapped")]
	UpdatedIsOlder { original: Version, updated: Version },
	#[error("the original and the updated file hold the same program")]
	SameProgram,

	#[error("no executable is given")]
	NoModules,
	#[error("no executable has an updated file")]
	NothingUpdated,
	#[error("the original files are of titles {:08X} and {:08X}; an update is for one title", .first.0, .other.0)]
	OriginalTitles { first: TitleId, other: TitleId },
	#[error("the original files have versions {first} and {other}; an update is for one release of a title")]
	OriginalVersions { first: Version, other: Version },
	#[error("two executables would both be patched by {path}")]
	DuplicatePatch { path: String },
	#[error("disc {number} of {count} has no original file; the console does not start a disc the update leaves out")]
	MissingDisc { number: u8, count: u8 },
	#[error("the original files are of titles on {first} and {other} discs")]
	DiscCounts { first: u8, other: u8 },

	#[error("update {number} has version {version}, which is not newer than the original's {original}")]
	NumberTooLow { number: UpdateNumber, version: Version, original: Version },
	#[error("update {number} has version {version}, which is older than the updated file's {updated}")]
	NumberBelowUpdated { number: UpdateNumber, version: Version, updated: Version },
	#[error("update {number} has no version after base version {base_version}")]
	NumberTooHigh { number: UpdateNumber, base_version: Version },
	#[error("no update number gives a version after the files' that starts from base version {base_version}")]
	NoUpdateNumber { base_version: Version },

	#[error("the patch {path} cannot be built: {}", .report.current_context())]
	Patch { path: String, report: xex2::error::Report },
	#[error("the patch {path} does not produce the updated executable: {}", .report.current_context())]
	PatchCheck { path: String, report: xex2::error::Report },
	#[error("the patch {path} produces another executable than the updated one")]
	PatchResult { path: String },
	#[error("{path} cannot be stored in the package: {source}")]
	PatchFileName { path: String, source: StfsError },
	#[error("the package cannot be written: {0}")]
	Package(#[from] XContentError),
}

fn disc_name(disc: Option<Disc>) -> String {
	disc.map_or_else(|| "a title on one disc".to_owned(), |disc| disc.to_string())
}
