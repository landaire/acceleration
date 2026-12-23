use std::collections::BTreeMap;
use std::fmt;

use xenon_types::Sha1Hash;
use xenon_types::Version;
use xex2::Xex2;
use xex2::header::CompressionType;
use xex2::header::EncryptionType;
use xex2::header::ExecutionInfo;
use xex2::header::OptionalHeaderKey;
use xex2::header::OptionalHeaderValue;
use xex2::opt::ModuleFlags;
use xex2::writer::TargetMachine;

use crate::error::TitleUpdateError;

/// Which side of the update an executable is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
	/// The file on the disc or hard disk, which the console patches.
	Original,
	Updated,
}

impl fmt::Display for Role {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str(match self {
			Self::Original => "original",
			Self::Updated => "updated",
		})
	}
}

/// The place of an executable in a title of several discs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disc {
	/// From 1 to `count`.
	pub number: u8,
	pub count: u8,
}

impl fmt::Display for Disc {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "disc {} of {}", self.number, self.count)
	}
}

/// What the headers of an executable say about it.
#[derive(Debug)]
pub struct Executable {
	pub execution_info: ExecutionInfo,
	/// The console type whose executable key signs the headers.
	pub signed_by: TargetMachine,

	pub encryption: EncryptionType,
	pub compression: CompressionType,

	program: Program,
}

/// What a file runs and how, whatever its version, signature, encryption and
/// compression.
#[derive(Debug, PartialEq)]
struct Program {
	image_size: u32,
	/// Digest of the first page, which holds the digest of the next and so on.
	image_hash: Sha1Hash,
	image_flags: u32,
	game_regions: u32,
	allowed_media: u32,
	optional_headers: BTreeMap<u32, HeaderValue>,
}

#[derive(Debug, PartialEq)]
enum HeaderValue {
	Inline(u32),
	Data(Vec<u8>),
}

impl Program {
	fn of(xex: &Xex2) -> Self {
		let optional_headers = xex
			.header
			.optional_headers
			.iter()
			.filter(|(key, _)| {
				![OptionalHeaderKey::FileFormatInfo as u32, OptionalHeaderKey::ExecutionInfo as u32].contains(key)
			})
			.map(|(key, value)| {
				let value = match value {
					OptionalHeaderValue::Inline(value) => HeaderValue::Inline(*value),
					OptionalHeaderValue::Data(data) => HeaderValue::Data(data.clone()),
				};
				(*key, value)
			})
			.collect();
		let info = &xex.security_info.image_info;

		Self {
			image_size: xex.security_info.image_size,
			image_hash: info.image_hash,
			image_flags: info.image_flags.bits(),
			game_regions: info.game_regions,
			allowed_media: info.allowed_media_types.bits(),
			optional_headers,
		}
	}
}

impl Executable {
	/// Reads the headers of the XEX `bytes` and checks that it can take `role`
	/// in an update. The image is not decrypted.
	pub fn parse(role: Role, bytes: &[u8]) -> Result<Self, TitleUpdateError> {
		let unusable = |report| TitleUpdateError::Executable { role, report };
		let xex = Xex2::parse(bytes).map_err(unusable)?;
		let flags = xex.header.module_flags;
		if flags.intersects(ModuleFlags::PATCH | ModuleFlags::PATCH_FULL) {
			return Err(TitleUpdateError::PatchFile { role });
		}
		if !flags.contains(ModuleFlags::TITLE) || flags.intersects(ModuleFlags::DLL | ModuleFlags::USER_MODE) {
			return Err(TitleUpdateError::NotTitleExecutable { role });
		}

		xex2::hashes::check_file_layout(bytes, &xex).map_err(unusable)?;
		let signed_by = xex2::hashes::verify_headers(bytes, &xex).map_err(unusable)?;
		let format = xex.header.file_format_info().map_err(unusable)?;
		let execution_info = xex.header.execution_info().ok_or(TitleUpdateError::NoExecutionInfo { role })?;
		let (number, count) = (execution_info.disc_number, execution_info.disc_count);
		if count > 1 && !(1..=count).contains(&number) {
			return Err(TitleUpdateError::DiscNumber { role, number, count });
		}

		Ok(Self {
			execution_info,
			signed_by,
			encryption: format.encryption_type,
			compression: format.compression_type,
			program: Program::of(&xex),
		})
	}

	/// The disc the executable is on, or `None` for a title on a single disc.
	pub fn disc(&self) -> Option<Disc> {
		let info = &self.execution_info;

		(info.disc_count > 1).then_some(Disc { number: info.disc_number, count: info.disc_count })
	}

	/// Whether the executable runs in every region that `other` runs in. The
	/// hypervisor checks the regions of the patched headers, so an update
	/// without one of the original's stops the title there.
	pub fn runs_in_regions_of(&self, other: &Self) -> bool {
		other.program.game_regions & !self.program.game_regions == 0
	}
}

/// Checks that `updated` is a later program of the same title and disc as
/// `original`.
pub fn check_pair(original: &Executable, updated: &Executable) -> Result<(), TitleUpdateError> {
	let (from, to) = (&original.execution_info, &updated.execution_info);
	if from.title_id != to.title_id {
		return Err(TitleUpdateError::TitleMismatch { original: from.title_id, updated: to.title_id });
	}
	if original.disc() != updated.disc() {
		return Err(TitleUpdateError::DiscMismatch { original: original.disc(), updated: updated.disc() });
	}
	if u32::from(to.version) < u32::from(from.version) {
		return Err(TitleUpdateError::UpdatedIsOlder { original: from.version, updated: to.version });
	}
	if original.program == updated.program {
		return Err(TitleUpdateError::SameProgram);
	}

	Ok(())
}

/// Checks that `originals` are executables of one release of a title. Returns
/// the first.
pub fn check_same_release<'a>(
	originals: impl IntoIterator<Item = &'a Executable>,
) -> Result<&'a Executable, TitleUpdateError> {
	let mut originals = originals.into_iter();
	let first = originals.next().ok_or(TitleUpdateError::NoModules)?;
	let count = first.disc().map(|disc| disc.count);
	for other in originals {
		let (first_info, other_info) = (&first.execution_info, &other.execution_info);
		if first_info.title_id != other_info.title_id {
			return Err(TitleUpdateError::OriginalTitles { first: first_info.title_id, other: other_info.title_id });
		}
		for (first, other) in
			[(first_info.version, other_info.version), (first_info.base_version, other_info.base_version)]
		{
			if first != other {
				return Err(TitleUpdateError::OriginalVersions { first, other });
			}
		}
		if other.disc().map(|disc| disc.count) != count {
			return Err(TitleUpdateError::DiscCounts { first: first_info.disc_count, other: other_info.disc_count });
		}
	}

	Ok(first)
}

/// Checks that `originals` are executables of one release of a title, with
/// every disc of it. Returns the first.
///
/// XAM offers a package to each executable of its title and base version. One
/// without a patch in the package does not start.
pub fn check_original_set<'a>(
	originals: impl IntoIterator<Item = &'a Executable> + Clone,
) -> Result<&'a Executable, TitleUpdateError> {
	let first = check_same_release(originals.clone())?;
	let count = first.disc().map_or(0, |disc| disc.count);
	for number in 1..=count {
		if !originals.clone().into_iter().filter_map(Executable::disc).any(|disc| disc.number == number) {
			return Err(TitleUpdateError::MissingDisc { number, count });
		}
	}

	Ok(first)
}

/// Rewrites the versions of the XEX `bytes`, which leaves it signed with the
/// development key.
pub(crate) fn with_versions(
	role: Role,
	bytes: &[u8],
	version: Version,
	base_version: Version,
) -> Result<Vec<u8>, TitleUpdateError> {
	let unusable = |report| TitleUpdateError::Executable { role, report };
	let mut out = Vec::with_capacity(bytes.len());
	Xex2::parse(bytes)
		.map_err(unusable)?
		.rebuild(bytes)
		.set_version(version)
		.set_base_version(base_version)
		.write_to(&mut out)
		.map_err(unusable)?;

	Ok(out)
}
