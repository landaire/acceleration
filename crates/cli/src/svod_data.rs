use std::fs::File;
use std::path::Path;
use std::path::PathBuf;

use anyhow::Context;
use memmap2::MmapOptions;
use svod::SliceDataFiles;
use svod::SvodFileSystem;
use svod::SvodLayout;
use svod::SvodPackage;
use svod::SvodVolume;
use svod::svod_vfs::SvodVfs;
use vfs::VfsPath;

/// Opens the file system of the installed SVOD package whose header file is `header_path`,
/// mapping its data files from the `<header>.data` directory beside it.
pub fn open_vfs_path(header_path: &Path, volume: SvodVolume) -> anyhow::Result<VfsPath> {
	let layout = SvodLayout::new(volume)?;

	let mut data_directory = header_path.as_os_str().to_owned();
	data_directory.push(".data");
	let data_directory = PathBuf::from(data_directory);

	let mut maps = Vec::new();
	for index in layout.data_files() {
		let path = data_directory.join(index.file_name());
		let file = File::open(&path).with_context(|| format!("opening SVOD data file {}", path.display()))?;
		// SAFETY: the mapping is read-only; the tool does not modify the file.
		let map = unsafe { MmapOptions::new().map(&file)? };
		maps.push(map);
	}

	let source = SliceDataFiles::new(&layout, maps)?;
	let package = SvodPackage::open(&source, layout)?;

	Ok(VfsPath::new(SvodVfs::new(source, SvodFileSystem::from_package(&package))))
}
