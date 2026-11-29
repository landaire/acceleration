use thiserror::Error;

#[derive(Debug, Error)]
pub enum SystemUpdateError {
	#[error("the update package could not be parsed")]
	Package(#[source] xcontent::XContentError),
	#[error("the update package signature does not verify")]
	PackageSignature,
	#[error("the update package is console signed; system updates are LIVE or PIRS signed")]
	ConsoleSigned,
	#[error(
		"the package has content type {content_type:#x} and installer type {installer_type:?}, not a system update"
	)]
	NotSystemUpdate { content_type: u32, installer_type: Option<u32> },
	#[error("the update package file system is not STFS")]
	NotStfs,
	#[error("package file {name} could not be read")]
	PackageFile { name: String, source: stfs::StfsError },
	#[error("delta patch {patch} could not be applied to {base}")]
	DeltaPatch { patch: String, base: String },
	#[error("{name} is not in the flash file set")]
	MissingFile { name: String },
	#[error("the loaded image of patched module {name} was dropped after it was verified")]
	ImageDropped { name: String },
	#[error("module {name} could not be loaded")]
	Module { name: String },
	#[error("resource \"{resource}\" of module {module} at {address:#010x} with size {size:#x} is outside the image")]
	ResourceOutsideImage { module: String, resource: String, address: u32, size: u32 },
}
