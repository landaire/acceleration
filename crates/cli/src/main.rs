mod disc_image;
mod package_edit;
mod svod_data;

use std::collections::HashMap;
use std::collections::VecDeque;
use std::fs::File;
use std::ops::Deref;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use clap::Parser;
use clap::Subcommand;
use gdf::GdfError;
use gdf::GdfVolume;
use humansize::DECIMAL;
use jiff::Timestamp;
use memmap2::MmapOptions;
use serde_json::json;
use system_update::FlashFile;
use system_update::FlashFiles;
use system_update::UpdatePackage;
use vfs::VfsPath;
use xcontent::Package;
use xcontent::XboxFilesystem;
use xcontent::xecrypt::XContentKeyMaterial;
use xcontent::xecrypt::XContentVerification;
use xenon_io::SliceSource;

#[derive(Debug, Subcommand)]
enum Commands {
	Info {
		/// Has no effect
		#[arg(short, long)]
		long: bool,
		#[arg(long)]
		json: bool,
		#[arg(long)]
		json_pretty: bool,
	},
	/// Lists files
	List {
		/// Present a tree view of the files, drawn with Unicode box-drawing characters
		#[arg(short, long)]
		tree: bool,
		/// Has no effect; the flat listing always shows size and dates
		#[arg(short, long)]
		long: bool,
		/// Has no effect; --tree always recurses and the flat listing shows only root entries
		#[arg(short, long)]
		recursive: bool,
		/// Directory to start the --tree view from (ignored without --tree)
		path: Option<String>,
	},
	Extract {
		/// File path to extract from the package
		file_name: String,
		/// Where to write the output file
		#[arg(default_value = ".")]
		output_path: PathBuf,
	},
	/// Install a system update package over a directory of system flash files
	ApplyUpdate {
		/// Directory holding the files of the system flash volume
		#[arg(long)]
		base: PathBuf,
		/// Directory to write the updated flash files to. A module rebuilt by a
		/// delta patch is written as `<name>.headers` and `<name>.basefile`.
		#[arg(long)]
		output: PathBuf,
	},
	/// Changes the files and header of a package in place, or of a copy of it with --output, and
	/// commits them rehashed and signed. Without changes, the package is re-signed. Only the
	/// bytes that change are written.
	Edit {
		#[command(flatten)]
		changes: package_edit::ChangeArgs,
		#[command(flatten)]
		signing: package_edit::SigningArgs,
		/// Write the changed package to this new file and leave FILE as it is
		#[arg(long)]
		output: Option<PathBuf>,
	},
	/// Creates a new STFS package at FILE, which must not exist
	Create {
		/// The title ID, in hexadecimal
		#[arg(long, value_parser = package_edit::parse_hex_u32)]
		title_id: u32,
		/// The content type, in hexadecimal; 1 is a saved game, 0xB0000 an installer
		#[arg(long, value_parser = package_edit::parse_hex_u32)]
		content_type: u32,
		/// The English display name, the name the dashboard shows
		#[arg(long = "name")]
		name: String,
		#[command(flatten)]
		changes: package_edit::ChangeArgs,
		#[command(flatten)]
		signing: package_edit::SigningArgs,
	},
}

/// Xbox 360 STFS package and game disc image tool
#[derive(Parser, Debug)]
#[command(name = "acceleration", version, about, long_about = None)]
struct Args {
	#[structopt(name = "FILE")]
	file_name: PathBuf,

	#[command(subcommand)]
	command: Option<Commands>,
}

const GENERAL_PADDING: usize = 25;

/// The filesystem may not record a time; such entries show `-`.
fn format_date(time: Option<SystemTime>) -> anyhow::Result<String> {
	let Some(time) = time else {
		return Ok("-".to_string());
	};

	Ok(Timestamp::try_from(time)?.strftime("%Y/%m/%d").to_string())
}

fn apply_update(package: &[u8], base: &Path, output: &Path) -> anyhow::Result<()> {
	let mut maps = Vec::new();
	for entry in std::fs::read_dir(base)? {
		let entry = entry?;
		if !entry.file_type()?.is_file() {
			continue;
		}

		let file = File::open(entry.path())?;
		// SAFETY: the mapping is read-only; the tool does not modify the file.
		let map = unsafe { MmapOptions::new().map(&file)? };
		maps.push((entry.file_name().to_string_lossy().into_owned(), map));
	}

	let mut files = FlashFiles::new();
	for (name, map) in &maps {
		files.insert(name.as_str(), FlashFile::Supplied(map));
	}

	let applied = files.apply_update(&UpdatePackage::parse(package)?)?;
	for name in &applied.patches_without_base {
		println!("no base module for {}; copied unapplied", name.as_str());
	}

	std::fs::create_dir_all(output)?;
	for (name, file) in files.iter() {
		match file {
			FlashFile::Supplied(bytes) => std::fs::write(output.join(name.as_str()), bytes)?,
			FlashFile::Update(bytes) => std::fs::write(output.join(name.as_str()), bytes)?,
			FlashFile::Patched { module, .. } => {
				std::fs::write(output.join(format!("{}.headers", name.as_str())), &module.headers)?;
				std::fs::write(output.join(format!("{}.basefile", name.as_str())), &module.image)?;
			}
			FlashFile::PatchedHeaders { headers, .. } => {
				std::fs::write(output.join(format!("{}.headers", name.as_str())), headers)?;
			}
		}
	}

	Ok(())
}

fn main() -> anyhow::Result<()> {
	let args = Args::parse();
	match &args.command {
		Some(Commands::Edit { changes, signing, output }) => {
			return package_edit::edit(&args.file_name, output.as_deref(), changes, signing);
		}
		Some(Commands::Create { title_id, content_type, name, changes, signing }) => {
			let required = package_edit::required_metadata(*title_id, *content_type, name)?;
			return package_edit::create(&args.file_name, &required, changes, signing);
		}
		_ => {}
	}

	let file = File::open(&args.file_name)?;
	// SAFETY: the mapping is read-only; the tool does not modify the file while it is mapped.
	let mmap = unsafe { MmapOptions::new().map(&file)? };

	if let Some(Commands::ApplyUpdate { base, output }) = &args.command {
		return apply_update(&mmap, base, output);
	}

	let package = match xcontent::XContentPackage::parse(&mmap[..]) {
		Ok(package) => package,
		// Not a package; read the file as a game disc image.
		Err(package_error) => match GdfVolume::open(&SliceSource(&mmap[..]), mmap.len() as u64) {
			Ok(volume) => return disc_image::run(args.command, volume, mmap),
			Err(GdfError::UnrecognizedVolume) => return Err(package_error.into()),
			Err(error) => return Err(error.into()),
		},
	};

	if let Commands::Info { long: _, json, json_pretty } =
		args.command.as_ref().unwrap_or(&Commands::Info { long: false, json: false, json_pretty: false })
	{
		let header = &package.header;
		let header_hash = header.header_hash(&mmap[..]);
		let header_hash_hex = hex::encode(header_hash);
		let metadata = &header.metadata;
		let signature_verification = package.verify_signature(&mmap[..]);
		let storage_path = package.storage_path();

		if *json || *json_pretty {
			let value = json!({
				"calculated": {
					"header_hash": header_hash_hex,
					"storage_path": storage_path,
				},
				"header": serde_json::value::to_value(header).expect("failed to convert XContentHeader to JSON Value"),
				"metadata": serde_json::value::to_value(metadata).expect("failed to convert XContentMetadata to JSON Value"),
			});

			if *json_pretty {
				serde_json::to_writer_pretty(std::io::stdout(), &value).expect("failed to write JSON output");
			} else {
				serde_json::to_writer(std::io::stdout(), &value).expect("failed to write JSON output");
			}
			return Ok(());
		}

		println!("=== Calculated ===");
		println!("{: <padding$} {}", "Expected Signed Hash:", header_hash_hex, padding = GENERAL_PADDING);
		println!(
			"{: <padding$} {}",
			"Hash Valid:",
			match &signature_verification {
				Ok(XContentVerification::Strong(console_kind)) => format!("\u{2705} ({console_kind:?})"),
				Ok(XContentVerification::Console(verification)) => {
					let mark = if verification.is_verified() { "\u{2705}" } else { "\u{274c}" };
					let signature = match verification.signature {
						Ok(()) => "package signature verified".to_owned(),
						Err(error) => format!("package signature: {error}"),
					};
					format!("{mark} (certificate {}; {signature})", verification.certificate)
				}
				Err(_) => "\u{274c}".to_string(),
			},
			padding = GENERAL_PADDING,
		);
		println!("{: <padding$} {}", "Storage Path:", storage_path, padding = GENERAL_PADDING,);

		let content_id = header.content_id.to_string();
		let signature = match &header.key_material {
			XContentKeyMaterial::ConsoleSignature(signature) => {
				hex::encode(xcontent::xecrypt::raw_signature_to_standard(&signature.signature))
			}
			XContentKeyMaterial::Signature(sig, _) => hex::encode(xcontent::xecrypt::raw_signature_to_standard(sig)),
		};
		println!();
		println!("=== XContentHeader ===");
		println!("{: <padding$} {}", "Signature Type:", header.signature_type, padding = GENERAL_PADDING);
		println!("{: <padding$} {}", "Signature:", signature, padding = GENERAL_PADDING);
		println!("{: <padding$} {}", "Content ID (Header Hash):", content_id, padding = GENERAL_PADDING);

		println!();
		println!("=== XContentMetadata ===");
		println!(
			"{: <padding$} {:?} (0x{:08X})",
			"Content Type:",
			metadata.content_type,
			metadata.content_type as u32,
			padding = GENERAL_PADDING
		);
		println!(
			"{: <padding$} {} ({:X} bytes)",
			"Content Size:",
			humansize::format_size(metadata.content_size, DECIMAL),
			metadata.content_size,
			padding = GENERAL_PADDING
		);
		println!("{: <padding$} 0x{:08X}", "Media ID:", metadata.media_id, padding = GENERAL_PADDING);
		println!("{: <padding$} {}", "Metadata Version:", metadata.metadata_version, padding = GENERAL_PADDING);
		println!("{: <padding$} {}", "Version:", metadata.version, padding = GENERAL_PADDING);
		println!("{: <padding$} {}", "Base Version:", metadata.base_version, padding = GENERAL_PADDING);
		println!("{: <padding$} 0x{:08X}", "Title ID:", metadata.title_id, padding = GENERAL_PADDING);
		println!("{: <padding$} {}", "Platform:", metadata.platform, padding = GENERAL_PADDING);
		println!("{: <padding$} {}", "Executable Type:", metadata.executable_type, padding = GENERAL_PADDING);
		println!("{: <padding$} {}", "Disc Number:", metadata.disc_number, padding = GENERAL_PADDING);
		println!("{: <padding$} {}", "Disc in Set:", metadata.disc_in_set, padding = GENERAL_PADDING);
		println!("{: <padding$} 0x{:08X}", "Savegame ID:", metadata.savegame_id, padding = GENERAL_PADDING);
		println!("{: <padding$} {}", "Console ID:", metadata.console_id, padding = GENERAL_PADDING);
		println!("{: <padding$} {:016X}", "Creator XUID:", metadata.creator_xuid, padding = GENERAL_PADDING);

		println!();
		println!("{: <padding$} {}", "Title Name:", metadata.title_name, padding = GENERAL_PADDING);
		println!("{: <padding$} {}", "Publisher Name:", metadata.publisher_name, padding = GENERAL_PADDING);
		for (lang_id, display_name) in metadata.display_name.iter().enumerate() {
			if display_name.is_empty() {
				continue;
			}
			println!(
				"{: <padding$} {}",
				format!("Display Name ({}):", lang_id),
				display_name.deref(),
				padding = GENERAL_PADDING
			)
		}

		println!();
		for (lang_id, description) in metadata.display_description.iter().enumerate() {
			if description.is_empty() {
				continue;
			}
			println!(
				"{: <padding$} {}",
				format!("Description ({}):", lang_id),
				description.deref(),
				padding = GENERAL_PADDING
			)
		}

		// pub content_type: ContentType,
		// pub metadata_version: u32,
		// pub content_size: u64,
		// pub media_id: u32,
		// pub version: u32,
		// pub base_version: u32,
		// pub title_id: u32,
		// pub platform: u8,
		// pub executable_type: u8,
		// pub disc_number: u8,
		// pub disc_in_set: u8,
		// pub savegame_id: u32,
		// pub console_id: [u8; 5],
		// pub profile_id: u64,

		// #[brw(seek_before = std::io::SeekFrom::Start(0x3a9))]
		// pub volume_kind: FileSystemKind,

		// #[brw(seek_before = std::io::SeekFrom::Start(0x379))]
		// #[br(args(volume_kind))]
		// pub volume_descriptor: FileSystem,

		// // Start metadata v1
		// pub data_file_count: u32,
		// pub data_file_combined_size: u64,

		// // TODO: parse the inbetween data
		// #[brw(seek_before = std::io::SeekFrom::Start(0x3fd))]
		// pub device_id: [u8; 0x14],

		// // TODO: support localized names
		// pub display_name: [FixedLengthNullWideString; 12],

		// #[brw(seek_before = std::io::SeekFrom::Start(0xd11))]
		// pub display_description: [FixedLengthNullWideString; 12],

		// #[serde(serialize_with = "serialize_null_wide_string")]
		// #[brw(seek_before = std::io::SeekFrom::Start(0x1611))]
		// #[br(dbg)]
		// pub publisher_name: NullWideString,

		// #[serde(serialize_with = "serialize_null_wide_string")]
		// #[brw(seek_before = std::io::SeekFrom::Start(0x1691))]
		// #[br(dbg)]
		// pub title_name: NullWideString,

		// #[brw(seek_before = std::io::SeekFrom::Start(0x1711))]
		// pub transfer_flags: u8,
		// #[br(dbg)]
		// pub thumbnail_image_size: u32,
		// #[br(dbg)]
		// pub title_thumbnail_image_size: u32,

		// #[br(count = thumbnail_image_size)]
		// #[brw(pad_size_to(MAX_IMAGE_SIZE))]
		// pub thumbnail_image: Vec<u8>,

		// #[br(count = title_thumbnail_image_size)]
		// #[brw(pad_size_to(MAX_IMAGE_SIZE))]
		// pub title_image: Vec<u8>,

		// #[br(if(((header_size + 0xFFF) & 0xFFFFF000) - 0x971A > 0x15F4))]
		// #[br(dbg)]
		// pub installer_type: Option<InstallerType>,
		return Ok(());
	}

	let path: VfsPath = match package.inner_file_system {
		XboxFilesystem::Svod(volume) => svod_data::open_vfs_path(&args.file_name, volume)?,
		XboxFilesystem::Stfs(_) => {
			let source = Arc::new(SliceSource(mmap));
			VfsPath::new(Package::open_stfs(&*source)?.vfs(source))
		}
	};

	browse(args.command.expect("default command should have been handled"), path)
}

/// Runs a command that reads the files of a package or disc image.
fn browse(command: Commands, mut path: VfsPath) -> anyhow::Result<()> {
	match command {
		Commands::Info { long: _, json: _, json_pretty: _ }
		| Commands::ApplyUpdate { .. }
		| Commands::Edit { .. }
		| Commands::Create { .. } => {
			unreachable!("Handled above")
		}
		Commands::List { tree: true, long: _, recursive: _, path: start_path } => {
			let mut tree = HashMap::new();
			if start_path.is_none() {
				// need to ensure root directory is represented
				tree.insert("".to_string(), vec![]);
			}

			if let Some(start_path) = &start_path {
				path = path.join(start_path)?;
			}

			for path in path.walk_dir()? {
				let path = path?;
				let children = tree.entry(path.parent().as_str().to_string()).or_default();
				children.push(path);
			}

			let mut queue = VecDeque::new();
			if start_path.is_none() {
				queue.push_back((0, "", ".".to_string(), tree.remove("")));
			} else {
				let path_as_str = path.as_str().to_owned();
				let children = tree.remove(&path_as_str);

				queue.push_back((0, "", path_as_str, children));
			}
			while let Some((depth, tree_char, name, children)) = queue.pop_front() {
				let file_name = name.split('/').next_back().unwrap_or(name.as_ref());
				println!(
					"{tree_char:>width$}{space}{file_name}",
					space = if depth == 0 { "" } else { " " },
					width = depth * 3
				);
				if let Some(mut children) = children {
					children.sort_by_key(|child| child.is_file().unwrap());
					let mut first = true;
					while let Some(child) = children.pop() {
						let tree_char = if children.is_empty() {
							"\u{2514}\u{2500}\u{2500}"
						} else if first {
							first = false;
							"\u{251c}\u{2500}\u{2500}"
						} else {
							"\u{251c}\u{2500}\u{2500}"
						};

						let children = tree.remove(child.as_str());
						queue.push_back(((depth + 1), tree_char, child.filename(), children));
					}
				}
			}
		}
		Commands::List { tree: false, long: _, recursive: _, path: _start_path } => {
			for file in path.walk_dir()? {
				let file = file?;
				let meta = file.metadata()?;
				if file.as_str().chars().filter(|c| *c == '/').count() == 1 {
					println!(
						"{} {}b {} {} {}",
						if file.is_file()? { "f" } else { "d" },
						meta.len,
						format_date(meta.created)?,
						format_date(meta.accessed)?,
						file.filename()
					);
				}
			}
		}
		Commands::Extract { file_name, output_path } => {
			let path = path.join(&file_name)?;
			println!("{:?}", path.as_str());

			if path.is_dir()? {
				let target_path = output_path.join(path.filename());
				std::fs::create_dir_all(&target_path)?;

				// We're extracting a dir
				for file in path.walk_dir()? {
					let file = file?;
					let target_path =
						output_path.join(&file.as_str().strip_prefix(path.parent().as_str()).unwrap()[1..]);
					if file.is_dir()? {
						std::fs::create_dir_all(&target_path)?;
					} else {
						let mut out_file = File::create(&target_path)?;
						println!("writing output file: {:?}, {:?}", target_path, file.metadata()?);
						std::io::copy(&mut file.open_file()?, &mut out_file)?;
					}
				}
			} else {
				let mut out_file = if output_path.is_dir() {
					File::create(output_path.join(path.filename()))?
				} else {
					File::create(output_path)?
				};

				std::io::copy(&mut path.open_file()?, &mut out_file)?;
			}
		}
	}

	// for path in path.walk_dir()? {
	// 	let path = path?;
	// 	println!("name={:?}, meta={:#?}", path.as_str(), path.metadata());
	// }

	// let mut out_file = File::create("default.xex")?;
	// std::io::copy(&mut path.join("default.xex")?.open_file()?, &mut out_file)?;

	// let metadata = xcontent_package.metadata("default.xex")?;
	// println!("{:#X?}", metadata);
	// for file in xcontent_package.read_dir("/maps")? {
	// 	println!("{}", file);
	// }
	// panic!("{:#X?}", xcontent_package);
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn edit_takes_changes_and_a_signature() {
		let args = Args::try_parse_from([
			"acceleration",
			"in.live",
			"edit",
			"--put",
			"default.xex=new.xex",
			"--put",
			"media/a=b=c",
			"--move",
			"old.bin=new/old.bin",
			"--sign",
			"pirs",
		])
		.unwrap();
		let Some(Commands::Edit { changes, signing, output }) = args.command else {
			panic!("expected edit");
		};
		assert_eq!(
			changes.puts,
			[("default.xex".to_owned(), PathBuf::from("new.xex")), ("media/a".to_owned(), PathBuf::from("b=c"))]
		);
		assert_eq!(changes.moves, [("old.bin".to_owned(), "new/old.bin".to_owned())]);
		assert_eq!(signing.kind, package_edit::SignatureKind::Pirs);
		assert_eq!(signing.key, package_edit::StrongKey::Devkit);
		assert_eq!(output, None);

		let invalid = Args::try_parse_from(["acceleration", "in.live", "edit", "--put", "x", "--sign", "pirs"]);
		assert_eq!(invalid.err().unwrap().kind(), clap::error::ErrorKind::ValueValidation);

		let unsigned = Args::try_parse_from(["acceleration", "in.live", "edit"]);
		assert_eq!(unsigned.err().unwrap().kind(), clap::error::ErrorKind::MissingRequiredArgument);
	}
}
