use stfs::StfsTimestamp;
use xcontent::ContentType;
use xcontent::Package;
use xcontent::PackageSigner;
use xcontent::TitleUpdateMetadata;
use xcontent::xecrypt::StrongSigningKey;
use xenon_io::MemorySource;
use xenon_io::SharedBytes;
use xenon_types::Version;
use xex2::delta::FILE_HEADER_LIMIT;
use xex2::delta::apply_delta_patch;
use xex2::delta::create_delta_patch_for;
use xex2::writer::TargetMachine;

use crate::error::TitleUpdateError;
use crate::executable::Executable;
use crate::executable::Role;
use crate::executable::check_original_set;
use crate::executable::check_pair;
use crate::executable::with_version;
use crate::name::ExecutableName;
use crate::number::UpdateNumber;

/// An executable of the title and what the update makes of it.
#[derive(Debug, Clone)]
pub struct ModuleUpdate<'a> {
	pub name: ExecutableName,
	/// The file on the console, byte for byte: the patch names its signature.
	pub original: &'a [u8],
	/// `None` for an executable that only gets the new version, as those of
	/// the other discs or modes of a title need.
	pub updated: Option<&'a [u8]>,
}

/// The parts of an update that the executables do not determine.
#[derive(Debug, Clone)]
pub struct TitleUpdateOptions {
	pub number: UpdateNumber,
	/// The consoles the update is for. The patches are signed with the
	/// development key, so a retail console must run with signature checks
	/// disabled.
	pub console: TargetMachine,

	/// Shown with the update's number as the name of the package.
	pub title_name: Option<String>,
	/// A PNG image. One too large for the package header is left out.
	pub title_image: Option<Vec<u8>>,

	/// Recorded for the patch files.
	pub time_stamp: Option<StfsTimestamp>,
}

/// A delta patch (XEXP) of an update.
#[derive(Debug, Clone)]
pub struct Patch {
	/// Where the package holds it.
	pub path: String,
	pub bytes: Vec<u8>,
}

/// A finished title update.
#[derive(Debug, Clone)]
pub struct TitleUpdate {
	/// The folder on a console's hard disk or USB storage.
	pub folder: String,
	/// The name XAM looks for. An update under the name of another base
	/// version is not used, and XAM overwrites its signature.
	pub file_name: String,
	pub version: Version,

	pub package: Vec<u8>,
	pub patches: Vec<Patch>,
}

impl TitleUpdate {
	/// Where the package goes, from the root of the storage.
	pub fn path(&self) -> String {
		format!("{}/{}", self.folder, self.file_name)
	}
}

/// Builds the title update for `modules`, a LIVE package signed with `key`.
/// Every patch is applied to its original before it is packaged, so an update
/// that does not produce the updated images is never returned.
pub fn build(
	modules: &[ModuleUpdate<'_>],
	options: &TitleUpdateOptions,
	key: &StrongSigningKey,
) -> Result<TitleUpdate, TitleUpdateError> {
	let originals = modules
		.iter()
		.map(|module| Executable::parse(Role::Original, module.original))
		.collect::<Result<Vec<_>, _>>()?;
	let first = check_original_set(&originals)?;
	if modules.iter().all(|module| module.updated.is_none()) {
		return Err(TitleUpdateError::NothingUpdated);
	}
	for (module, original) in modules.iter().zip(&originals) {
		if let Some(updated) = module.updated {
			check_pair(original, &Executable::parse(Role::Updated, updated)?)?;
		}
	}

	let version = options.number.version(first)?;
	let mut patches: Vec<Patch> = Vec::with_capacity(modules.len());
	for (module, original) in modules.iter().zip(&originals) {
		let path = patch_path(original, &module.name);
		if patches.iter().any(|patch| patch.path.eq_ignore_ascii_case(&path)) {
			return Err(TitleUpdateError::DuplicatePatch { path });
		}

		let bytes = module_patch(module, version, options.console, &path)?;
		patches.push(Patch { path, bytes });
	}

	let package = package(first, version, &patches, options, key)?;
	let info = &first.execution_info;

	Ok(TitleUpdate {
		folder: format!("Content/0000000000000000/{:08X}/{:08X}", info.title_id.0, ContentType::Installer as u32),
		file_name: format!("tu{:08x}_00000000", u32::from(info.base_version)),
		version,
		package,
		patches,
	})
}

/// Where the console looks for the patch of `name`: XAM links `UPDATE:` to a
/// folder per disc for a title of several discs, else to the package root.
fn patch_path(original: &Executable, name: &ExecutableName) -> String {
	match original.disc() {
		Some(disc) => format!("disc{:03}/{}", disc.number, name.patch_name()),
		None => name.patch_name(),
	}
}

fn module_patch(
	module: &ModuleUpdate<'_>,
	version: Version,
	console: TargetMachine,
	path: &str,
) -> Result<Vec<u8>, TitleUpdateError> {
	let (role, bytes) = match module.updated {
		Some(updated) => (Role::Updated, updated),
		None => (Role::Original, module.original),
	};
	let target = with_version(role, bytes, version)?;

	let patch = create_delta_patch_for(module.original, &target, console)
		.map_err(|report| TitleUpdateError::Patch { path: path.to_owned(), report })?;
	apply_delta_patch(module.original, &patch, FILE_HEADER_LIMIT)
		.map_err(|report| TitleUpdateError::PatchCheck { path: path.to_owned(), report })?;

	Ok(patch)
}

fn package(
	original: &Executable,
	version: Version,
	patches: &[Patch],
	options: &TitleUpdateOptions,
	key: &StrongSigningKey,
) -> Result<Vec<u8>, TitleUpdateError> {
	let info = &original.execution_info;
	let suffix = format!("Title Update #{}", options.number);
	let display_name = match &options.title_name {
		Some(title_name) => format!("{title_name} {suffix}"),
		None => suffix,
	};
	let mut package = Package::new_title_update(&TitleUpdateMetadata {
		title_id: info.title_id,
		display_name,
		base_version: info.base_version,
		update_version: version,
	})?;

	let header = package.header_mut();
	header.set_media_id(info.media_id);
	if let Some(title_name) = &options.title_name {
		header.set_title_name(title_name)?;
	}
	if let Some(image) = &options.title_image
		&& header.set_thumbnail(image).is_ok()
	{
		header.set_title_thumbnail(image)?;
	}

	{
		let mut filesystem = package.filesystem_mut();
		filesystem.set_time_stamp(options.time_stamp);
		for patch in patches {
			let stored = |source| TitleUpdateError::PatchFileName { path: patch.path.clone(), source };
			if let Some((folder, _)) = patch.path.rsplit_once('/')
				&& filesystem.metadata(folder).is_err()
			{
				filesystem.create_dir(folder).map_err(stored)?;
			}
			filesystem.write_file(&patch.path, SharedBytes::from(patch.bytes.as_slice())).map_err(stored)?;
		}
	}

	let destination = MemorySource::growable(Vec::new());
	package.commit(&destination, &PackageSigner::Live(key.clone()))?;

	Ok(destination.into_inner())
}
