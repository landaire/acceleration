use std::sync::Arc;

use gdf::GdfVolume;
use memmap2::Mmap;
use serde_json::json;
use vfs::VfsPath;
use xenon_io::SliceSource;

use crate::Commands;
use crate::GENERAL_PADDING;
use crate::browse;
use crate::format_date;

/// Runs a command on a game disc image.
pub fn run(command: Option<Commands>, volume: GdfVolume, image: Mmap) -> anyhow::Result<()> {
	let command = command.unwrap_or(Commands::Info { long: false, json: false, json_pretty: false });
	if let Commands::Info { long: _, json, json_pretty } = command {
		return info(&volume, json, json_pretty);
	}

	let source = Arc::new(SliceSource(image));

	browse(command, VfsPath::new(volume.vfs(source)?))
}

fn info(volume: &GdfVolume, json: bool, json_pretty: bool) -> anyhow::Result<()> {
	let root = volume.root_directory();
	if json || json_pretty {
		let value = json!({
			"volume": volume,
			"partition_offset": volume.layout().partition_offset(),
		});
		if json_pretty {
			serde_json::to_writer_pretty(std::io::stdout(), &value)?;
		} else {
			serde_json::to_writer(std::io::stdout(), &value)?;
		}

		return Ok(());
	}

	let layout = format!("{:?} (game partition at {:#x})", volume.layout(), volume.layout().partition_offset());
	println!("{: <GENERAL_PADDING$} {layout}", "Disc Layout:");
	println!("{: <GENERAL_PADDING$} {:#x}", "Sectors:", volume.sector_count());
	println!("{: <GENERAL_PADDING$} sector {}, {:#x} bytes", "Root Directory:", root.sector, root.size);
	println!("{: <GENERAL_PADDING$} {}", "Created:", format_date(volume.creation_time().to_system_time())?);

	Ok(())
}
