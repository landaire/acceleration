use rootcause::IntoReport;
use rootcause::Report;
use stfs::EntryKind;
use stfs::ReadOnly;
use stfs::SliceSource;
use stfs::StfsFileSystem;
use xcontent::ContentType;
use xcontent::InstallerType;
use xcontent::XContentHeader;
use xcontent::XContentPackage;
use xcontent::XboxFilesystem;
use xcontent::xecrypt::XContentSignatureType;
use xcontent::xecrypt::XContentVerification;

use crate::error::SystemUpdateError;

/// A signed system update package (content type Installer, installer type
/// `SUPD`) over the caller's package bytes, usually a memory map.
pub struct UpdatePackage<'a> {
	data: &'a [u8],
	header: XContentHeader,
	filesystem: StfsFileSystem<ReadOnly>,
}

/// A file in the root of an update package.
#[derive(Debug, Clone)]
pub struct PackageFile {
	name: String,
	size: usize,
}

impl PackageFile {
	pub fn name(&self) -> &str {
		&self.name
	}

	pub fn size(&self) -> usize {
		self.size
	}

	/// The name the update installs the file under on the system flash
	/// volume, or `None` for a file it does not install there.
	pub fn flash_name(&self) -> Option<&str> {
		// xam strips the seven characters of the prefix from each name (6717
		// xam `0x81906f28`).
		const FLASH_PREFIX: &str = "$flash_";

		self.name().strip_prefix(FLASH_PREFIX)
	}
}

impl<'a> UpdatePackage<'a> {
	/// Parse the package and verify its LIVE or PIRS signature.
	pub fn parse(data: &'a [u8]) -> Result<Self, Report<SystemUpdateError>> {
		let package = XContentPackage::parse(data).map_err(|e| SystemUpdateError::Package(e).into_report())?;
		if package.header.signature_type == XContentSignatureType::Console {
			return Err(SystemUpdateError::ConsoleSigned.into_report());
		}
		let verification =
			package.verify_signature(data).map_err(|_| SystemUpdateError::PackageSignature.into_report())?;
		if !matches!(verification, XContentVerification::Strong(_)) {
			return Err(SystemUpdateError::PackageSignature.into_report());
		}

		let metadata = &package.header.metadata;
		let is_system_update = metadata.content_type == ContentType::Installer
			&& matches!(metadata.installer_type, Some(InstallerType::SystemUpdate));
		if !is_system_update {
			return Err(SystemUpdateError::NotSystemUpdate {
				content_type: metadata.content_type as u32,
				installer_type: metadata.installer_type.map(|installer| installer as u32),
			}
			.into_report());
		}

		let XboxFilesystem::Stfs(descriptor) = package.inner_file_system else {
			return Err(SystemUpdateError::NotStfs.into_report());
		};
		let filesystem =
			StfsFileSystem::open_volume(&SliceSource(data), package.header.data_start_offset(), descriptor)
				.map_err(|source| SystemUpdateError::Package(source.into()).into_report())?;

		Ok(Self { data, header: package.header, filesystem })
	}

	pub fn header(&self) -> &XContentHeader {
		&self.header
	}

	/// The files in the package root, in file table order.
	pub fn files(&self) -> impl Iterator<Item = PackageFile> {
		let names = self.filesystem.read_dir("").expect("the root is a directory");
		names.into_iter().filter_map(|name| {
			let metadata = self.filesystem.metadata(&name).expect("a listed entry exists");
			(metadata.kind == EntryKind::File).then_some(PackageFile { name, size: metadata.len as usize })
		})
	}

	pub fn file(&self, name: &str) -> Option<PackageFile> {
		self.files().find(|file| file.name() == name)
	}

	/// Copy a file out of the package. STFS interleaves hash tables with the
	/// data, so the contents are not one slice of the package.
	pub fn read(&self, file: &PackageFile) -> Result<Vec<u8>, Report<SystemUpdateError>> {
		self.filesystem
			.read_file(&SliceSource(self.data), file.name())
			.map_err(|source| SystemUpdateError::PackageFile { name: file.name().to_string(), source }.into_report())
	}
}
