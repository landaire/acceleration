//! Title updates: a delta patch (XEXP), bare or in the CON/LIVE package that delivers it, applied
//! to its base XEX and merged into a standalone XEX.

use xex2::Xex2;
use xex2::error::Report;
use xex2::header::CompressionType;
use xex2::writer::TargetCompression;

use crate::io::FileHandle;

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
	#[error("cannot read {name}: {source}")]
	Read { name: String, source: std::io::Error },
	#[error("{name} is not a CON/LIVE package or an XEXP")]
	NotAnUpdate { name: String },
	#[error("{name}: {source}")]
	Package { name: String, source: xcontent::XContentError },
	#[error("{name}: {source}")]
	Stfs { name: String, source: stfs::StfsError },
	#[error("{name} holds no .xexp")]
	NoPatch { name: String },
	#[error("{name} holds several patches and none is named {wanted}: {}", .candidates.join(", "))]
	Ambiguous { name: String, wanted: String, candidates: Vec<String> },
	#[error("{}", .0.current_context())]
	Xex(Report),
}

impl From<Report> for UpdateError {
	fn from(report: Report) -> Self {
		Self::Xex(report)
	}
}

/// Reads the delta patch for the XEX `base` that `update` holds: the file itself when it is an
/// XEXP, or from a package the `.xexp` named after `base_name` (`default.xex` takes
/// `default.xexp`), else its only one. An update of a title on several discs has a folder of
/// patches for each disc.
pub async fn read_patch(update: &FileHandle, base: &[u8], base_name: &str) -> Result<Vec<u8>, UpdateError> {
	let name = update.name();
	let read_error = |source| UpdateError::Read { name: name.clone(), source };

	let head = update.read_range(0..4).await.map_err(read_error)?;
	match head.as_slice() {
		b"XEX2" => update.read_all().await.map_err(read_error),
		b"CON " | b"LIVE" | b"PIRS" => {
			let reader = update.reader().map_err(read_error)?;
			read_package_patch(&reader, &name, base_name, disc_number(base)).await
		}
		_ => Err(UpdateError::NotAnUpdate { name }),
	}
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_package_patch(
	reader: &crate::io::FileReader,
	name: &str,
	base_name: &str,
	disc: Option<u8>,
) -> Result<Vec<u8>, UpdateError> {
	let package = xcontent::Package::open_stfs(reader)
		.map_err(|source| UpdateError::Package { name: name.to_owned(), source })?;
	let filesystem = package.filesystem();
	let path = choose_patch(filesystem.files(), name, base_name, disc)?;

	filesystem.read_file(reader, &path).map_err(|source| UpdateError::Stfs { name: name.to_owned(), source })
}

#[cfg(target_arch = "wasm32")]
async fn read_package_patch(
	reader: &crate::io::FileReader,
	name: &str,
	base_name: &str,
	disc: Option<u8>,
) -> Result<Vec<u8>, UpdateError> {
	let package = xcontent::Package::open_stfs_async(reader)
		.await
		.map_err(|source| UpdateError::Package { name: name.to_owned(), source })?;
	let filesystem = package.filesystem();
	let path = choose_patch(filesystem.files(), name, base_name, disc)?;

	filesystem
		.read_file_async(reader, &path)
		.await
		.map_err(|source| UpdateError::Stfs { name: name.to_owned(), source })
}

/// The disc of the XEX `base`, for a title on several.
fn disc_number(base: &[u8]) -> Option<u8> {
	let info = Xex2::parse(base).ok()?.header.execution_info()?;

	(info.disc_count > 1).then_some(info.disc_number)
}

/// The number in the name of the disc folder (`disc001`) that holds `path`.
fn disc_folder(path: &str) -> Option<u16> {
	let (folder, _) = path.split_once('/')?;
	let (prefix, number) = folder.split_at_checked(4)?;

	(prefix.eq_ignore_ascii_case("disc") && number.len() == 3).then(|| number.parse().ok()).flatten()
}

fn choose_patch(files: Vec<String>, name: &str, base_name: &str, disc: Option<u8>) -> Result<String, UpdateError> {
	let file_name = |path: &str| path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
	let wanted = format!("{}.xexp", stem(base_name).to_ascii_lowercase());

	let mut patches: Vec<String> = files.into_iter().filter(|path| file_name(path).ends_with(".xexp")).collect();
	if let Some(disc) = disc {
		// Patches outside of the disc folders can be for any disc.
		patches.retain(|path| disc_folder(path).is_none_or(|folder| folder == u16::from(disc)));
		if patches.iter().any(|path| disc_folder(path).is_some()) {
			patches.retain(|path| disc_folder(path).is_some());
		}
	}
	if let Some(index) = patches.iter().position(|path| file_name(path) == wanted) {
		return Ok(patches.swap_remove(index));
	}

	match patches.len() {
		0 => Err(UpdateError::NoPatch { name: name.to_owned() }),
		1 => Ok(patches.remove(0)),
		_ => Err(UpdateError::Ambiguous { name: name.to_owned(), wanted, candidates: patches }),
	}
}

/// Applies the delta patch `patch` to `base` and merges the result into a standalone XEX,
/// compressed when the base is.
pub fn apply(base: &[u8], patch: &[u8]) -> Result<Vec<u8>, Report> {
	let compression = match Xex2::parse(base)?.header.file_format_info()?.compression_type {
		CompressionType::Normal => TargetCompression::Normal,
		CompressionType::None | CompressionType::Basic | CompressionType::Delta => TargetCompression::Uncompressed,
	};
	let patched = xex2::delta::apply_delta_patch(base, patch, xex2::delta::FILE_HEADER_LIMIT)?;

	patched.into_xex(compression)
}

/// The file name without its last extension.
pub fn stem(name: &str) -> &str {
	name.rsplit_once('.').map_or(name, |(stem, _)| stem)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn paths(names: &[&str]) -> Vec<String> {
		names.iter().map(|name| (*name).to_owned()).collect()
	}

	#[test]
	fn picks_the_patch_named_after_the_base() {
		let files = paths(&["content/default.xexp", "content/game.xexp", "readme.txt"]);
		let choose = |files: &[String], base_name: &str| choose_patch(files.to_vec(), "tu", base_name, None);
		assert_eq!(choose(&files, "Default.xex").unwrap(), "content/default.xexp");
		assert_eq!(choose(&files, "game.xex").unwrap(), "content/game.xexp");
		assert!(matches!(choose(&files, "other.xex"), Err(UpdateError::Ambiguous { .. })));
		assert_eq!(choose(&paths(&["default.xexp"]), "other.xex").unwrap(), "default.xexp");
		assert!(matches!(choose(&paths(&["readme.txt"]), "default.xex"), Err(UpdateError::NoPatch { .. })));
	}

	#[test]
	fn picks_the_patch_of_the_base_disc() {
		let files = paths(&["disc001/default.xexp", "disc002/default.xexp"]);
		let choose = |base_name: &str, disc: u8| choose_patch(files.clone(), "tu", base_name, Some(disc)).unwrap();
		assert_eq!(choose("default.xex", 1), "disc001/default.xexp");
		assert_eq!(choose("default.xex", 2), "disc002/default.xexp");
		// A copy with another name is still the base of its disc's only patch.
		assert_eq!(choose("disc2.xex", 2), "disc002/default.xexp");
		assert!(matches!(choose_patch(files.clone(), "tu", "default.xex", Some(3)), Err(UpdateError::NoPatch { .. })));
	}
}
