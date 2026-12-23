use std::fs;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;

use clap::Parser;
use clap::Subcommand;
use clap::ValueEnum;
use memmap2::Mmap;
use system_update::SignedHeaders;
use tempfile::Builder as TempFileBuilder;
use xex2::Xex2;
use xex2::header::OptionalHeaderKey;
use xex2::opt::Privileges;
use xex2::opt::SystemFlags;

mod flags;
mod flash;
mod idc;
mod kernel_exports;
mod report;
mod xml;

use crate::flags::DecodedFlags;
use crate::flash::BaseFiles;
use crate::flash::Condition;
use crate::flash::FlashSurvey;
use crate::flash::ModuleFilter;
use crate::flash::ModuleKind;
use crate::report::Cell;
use crate::report::Report;
use crate::report::Section;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
enum OutputFormat {
	#[default]
	Text,
	Json,
	/// Markdown tables; supported by `info`, `imports` and `flash`, and by
	/// the `info` and `imports` operations of `flash`
	Markdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
enum GeneratedPatchFormat {
	#[default]
	Xexp,
	/// Suture patch serialized as JSON
	Suture,
}

#[derive(Parser)]
#[command(name = "xex2ool", version, about = "Xbox 360 XEX2 tool")]
struct Args {
	/// Output format
	#[arg(short, long, global = true, default_value = "text")]
	format: OutputFormat,

	#[command(subcommand)]
	command: Commands,
}

#[derive(clap::Args, Default)]
struct LimitArgs {
	/// Remove all restrictions
	#[arg(short = 'a', long = "all")]
	all: bool,

	/// Remove media type restrictions
	#[arg(short = 'm', long)]
	media: bool,

	/// Remove region restrictions
	#[arg(short = 'r', long)]
	region: bool,

	/// Remove the bounding path optional header entry
	#[arg(short = 'b', long)]
	bounding_path: bool,

	/// Remove the device ID optional header entry
	#[arg(short = 'd', long)]
	device_id: bool,

	/// Remove console ID restriction
	#[arg(short = 'i', long)]
	console_id: bool,

	/// Remove date restrictions
	#[arg(short = 'y', long)]
	dates: bool,

	/// Remove the console feature requirement (clears image flag FEATURE_CHECK)
	#[arg(short = 'v', long)]
	kv_privileges: bool,

	/// Remove the title ownership requirement (clears image flag OWNERSHIP_CHECK)
	#[arg(short = 'k', long)]
	signed_kv_only: bool,

	/// Remove minimum library version restrictions
	#[arg(short = 'l', long)]
	lib_versions: bool,

	/// Zero the media ID
	#[arg(short = 'z', long)]
	zero_media_id: bool,

	/// Remove the revocation check (clears image flag REVOCATION_SALT)
	#[arg(long)]
	revocation_check: bool,
}

impl From<&LimitArgs> for xex2::writer::RemoveLimits {
	fn from(args: &LimitArgs) -> Self {
		if args.all {
			return xex2::writer::RemoveLimits::all();
		}
		xex2::writer::RemoveLimits {
			media: args.media,
			region: args.region,
			bounding_path: args.bounding_path,
			device_id: args.device_id,
			console_id: args.console_id,
			dates: args.dates,
			keyvault_privileges: args.kv_privileges,
			signed_keyvault_only: args.signed_kv_only,
			library_versions: args.lib_versions,
			zero_media_id: args.zero_media_id,
			revocation_check: args.revocation_check,
		}
	}
}

#[derive(Subcommand)]
enum Commands {
	/// Print info about a XEX file
	Info {
		/// Print extended info (security, optional headers)
		#[arg(short, long)]
		extended: bool,

		/// Path to the XEX file
		file: PathBuf,
	},
	/// Extract the basefile (PE image) from a XEX
	Basefile {
		/// Path to the XEX file
		file: PathBuf,

		/// Delta patch (.xexp) to apply to the XEX first
		#[arg(long)]
		patch: Option<PathBuf>,

		/// Output path (defaults to <input>.pe)
		#[arg(short, long)]
		output: Option<PathBuf>,

		/// Also write the patched XEX headers, the first `data_offset` bytes
		/// of the patched module, to this path
		#[arg(long, requires = "patch")]
		headers_output: Option<PathBuf>,

		/// Skip the header signature, header hash and page descriptor checks,
		/// decrypting with this console type's master key
		#[arg(long, value_enum, conflicts_with = "patch")]
		unchecked: Option<Machine>,
	},
	/// Extract resources from a XEX
	Resources {
		/// Path to the XEX file
		file: PathBuf,

		/// Delta patch (.xexp) to apply to the XEX first
		#[arg(long)]
		patch: Option<PathBuf>,

		/// Output directory (defaults to current directory)
		#[arg(short, long, default_value = ".")]
		output_dir: PathBuf,

		/// Skip the header signature, header hash and page descriptor checks,
		/// decrypting with this console type's master key
		#[arg(long, value_enum, conflicts_with = "patch")]
		unchecked: Option<Machine>,
	},
	/// List import libraries and their imports
	Imports {
		/// Path to the XEX file
		file: PathBuf,
	},
	/// Generate IDA Pro IDC script
	Idc {
		/// Path to the XEX file
		file: PathBuf,

		/// Output path (defaults to <input>.idc)
		#[arg(short, long)]
		output: Option<PathBuf>,
	},
	/// Output metadata as XML
	Xml {
		/// Path to the XEX file
		file: PathBuf,
	},
	/// Inspect the XEX modules of system flash files after system updates.
	/// Updates are applied in memory: delta patched modules are rebuilt
	/// virtually and no intermediate file is written. Lists the selected
	/// modules, or runs an operation on them. Only the idc, basefile, xex
	/// and resources operations write files, and only their own outputs
	Flash {
		/// Base flash files: a ZIP archive or a directory of flash files
		base: PathBuf,

		/// System update input: an XContent package, a ZIP archive, or an
		/// extracted update directory, searched recursively in path order
		/// without following symbolic links; may repeat. Packages apply in
		/// order. Archive members and directory files are recognized by
		/// their magic. XEX files a package does not install on flash and
		/// XEX files stored directly in an archive or directory are
		/// inspected too
		#[arg(short, long)]
		update: Vec<PathBuf>,

		/// Select modules by FIELD=VALUE; may repeat, and every condition
		/// must hold. FIELD is name, kind, signed-by, module-flags,
		/// image-flags, allowed-media, game-regions, bounding-path or
		/// device-id. A flag field takes flag names as printed and numeric
		/// masks, separated by commas, and matches when all are set. A delta
		/// patch file whose target was not rebuilt, and a module whose
		/// headers fail to verify, are kept as unknown when a condition on
		/// their signed fields cannot be decided
		#[arg(long = "filter", value_name = "FIELD=VALUE")]
		filters: Vec<Condition>,

		/// Operation to run on the selected modules; without one, they are
		/// listed
		#[command(subcommand)]
		operation: Option<FlashOperation>,
	},
	/// Generate a patch from a base XEX and a patched XEX
	GeneratePatch {
		/// Original XEX the patch applies to
		base: PathBuf,

		/// Patched XEX the result must reproduce
		patched: PathBuf,

		/// Patch format
		#[arg(long, value_enum, default_value = "xexp")]
		patch_format: GeneratedPatchFormat,

		/// Make the XEXP for retail consoles whatever the patched XEX is made
		/// for. They must run with signature checks disabled
		#[arg(long, conflicts_with = "devkit")]
		retail: bool,

		/// Make the XEXP for development consoles whatever the patched XEX is
		/// made for
		#[arg(long)]
		devkit: bool,

		/// Output patch path
		#[arg(short, long)]
		output: PathBuf,
	},
	/// Modify a XEX: remove restrictions, convert format, apply patches
	Patch {
		/// Path to the XEX file
		file: PathBuf,

		/// Output path (defaults to in-place modification)
		#[arg(short, long)]
		output: Option<PathBuf>,

		/// Apply a delta patch (.xexp) file (not implemented; fails)
		#[arg(long)]
		apply_patch: Option<PathBuf>,

		/// Merge patch into standalone XEX (not implemented; fails)
		#[arg(long, requires = "apply_patch")]
		merge_patch: bool,
		/// Replace the bounding path, relocating its header data if necessary
		#[arg(long)]
		set_bounding_path: Option<String>,
		/// Apply a verified patch to the extracted PE image
		#[arg(long)]
		image_patch: Option<PathBuf>,

		/// Add resource metadata as NAME=ADDRESS:SIZE
		#[arg(long)]
		add_resource: Vec<String>,

		/// Repoint an existing resource as NAME=ADDRESS:SIZE
		#[arg(long)]
		replace_resource: Vec<String>,

		/// Section type of appended pages as ADDRESS:LENGTH:TYPE, TYPE one of
		/// code, data, ro (requires --image-patch)
		#[arg(long)]
		page_type: Vec<String>,

		/// Remove the import records of an ordinal as LIBRARY:ORDINAL; the
		/// loader leaves its address words and thunks unresolved, and a call
		/// through them faults
		#[arg(long)]
		drop_import: Vec<String>,

		/// Convert to devkit format
		#[arg(long, conflicts_with = "retail")]
		devkit: bool,

		/// Convert to retail format
		#[arg(long, conflicts_with = "devkit")]
		retail: bool,

		/// Encrypt the output
		#[arg(long, conflicts_with = "decrypt")]
		encrypt: bool,

		/// Decrypt the output
		#[arg(long, conflicts_with = "encrypt")]
		decrypt: bool,

		/// Compress the output
		#[arg(long, conflicts_with_all = ["decompress", "basic_compress"])]
		compress: bool,

		/// Decompress the output (remove all compression)
		#[arg(long, conflicts_with_all = ["compress", "basic_compress"])]
		decompress: bool,

		/// Use basic compression (uncompressed runs with zero fill)
		#[arg(long, conflicts_with_all = ["compress", "decompress"])]
		basic_compress: bool,

		/// Remove restrictions
		#[command(flatten)]
		limits: LimitArgs,
	},
}

/// An operation on the modules a `flash` command selects. Each reads the
/// modules in memory, as the top-level command of its name reads a XEX file.
#[derive(Subcommand)]
enum FlashOperation {
	/// Print info about each selected module
	Info {
		/// Print extended info (security, optional headers)
		#[arg(short, long)]
		extended: bool,
	},
	/// List the import libraries and imports of each selected module
	Imports,
	/// Output the metadata of the selected module as XML
	Xml,
	/// Generate an IDA Pro IDC script for the selected module
	Idc {
		/// Output path (defaults to <module>.idc)
		#[arg(short, long)]
		output: Option<PathBuf>,
	},
	/// Extract the basefile (PE image) of the selected module
	Basefile {
		/// Output path (defaults to <module>.pe)
		#[arg(short, long)]
		output: Option<PathBuf>,

		/// Also write the rebuilt XEX headers of a virtual XEXP result, the
		/// first `data_offset` bytes of the patched module, to this path
		#[arg(long)]
		headers_output: Option<PathBuf>,
	},
	/// Write the XEX file of the selected module as its input stores it,
	/// after verifying it as the console loads it. A virtual XEXP result has
	/// no XEX file and fails
	Xex {
		/// Output path (defaults to the module name)
		#[arg(short, long)]
		output: Option<PathBuf>,
	},
	/// Extract the resources of the selected module
	Resources {
		/// Output directory (defaults to current directory)
		#[arg(short, long, default_value = ".")]
		output_dir: PathBuf,
	},
}

/// Rejects Markdown for commands that have no Markdown output.
fn check_format(args: &Args) -> Result<(), clap::Error> {
	let supports_markdown = match &args.command {
		Commands::Info { .. } | Commands::Imports { .. } => true,
		Commands::Flash { operation, .. } => {
			matches!(operation, None | Some(FlashOperation::Info { .. } | FlashOperation::Imports))
		}
		_ => false,
	};
	if args.format == OutputFormat::Markdown && !supports_markdown {
		return Err(<Args as clap::CommandFactory>::command().error(
			clap::error::ErrorKind::ArgumentConflict,
			"--format markdown is supported only by the info, imports and flash commands and by the info and \
			 imports operations of flash",
		));
	}

	Ok(())
}

fn main() -> anyhow::Result<()> {
	let args = Args::parse();
	if let Err(error) = check_format(&args) {
		error.exit();
	}
	let fmt = args.format;

	match args.command {
		Commands::Info { extended, file } => cmd_info(&file, extended, fmt),
		Commands::Basefile { file, patch, output, headers_output, unchecked } => {
			cmd_basefile(&file, patch.as_ref(), output, headers_output, unchecked)
		}
		Commands::Resources { file, patch, output_dir, unchecked } => {
			cmd_resources(&file, patch.as_ref(), &output_dir, unchecked)
		}
		Commands::Imports { file } => cmd_imports(&file, fmt),
		Commands::Idc { file, output } => cmd_idc(&file, output),
		Commands::Xml { file } => cmd_xml(&file),
		Commands::Flash { base, update, filters, operation } => {
			cmd_flash(&base, &update, ModuleFilter::new(filters), operation, fmt)
		}
		Commands::GeneratePatch { base, patched, patch_format, retail, devkit, output } => {
			let machine = match (retail, devkit) {
				(true, _) => Some(xex2::writer::TargetMachine::Retail),
				(_, true) => Some(xex2::writer::TargetMachine::Devkit),
				_ => None,
			};
			cmd_generate_patch(&base, &patched, patch_format, machine, &output)
		}
		Commands::Patch {
			file,
			output,
			apply_patch,
			merge_patch,
			set_bounding_path,
			image_patch,
			add_resource,
			replace_resource,
			page_type,
			drop_import,
			devkit,
			retail,
			encrypt,
			decrypt,
			compress,
			decompress,
			basic_compress,
			limits,
		} => {
			let machine = match (devkit, retail) {
				(true, _) => Some(xex2::writer::TargetMachine::Devkit),
				(_, true) => Some(xex2::writer::TargetMachine::Retail),
				_ => None,
			};
			let encryption = match (encrypt, decrypt) {
				(true, _) => Some(xex2::writer::TargetEncryption::Encrypted),
				(_, true) => Some(xex2::writer::TargetEncryption::Decrypted),
				_ => None,
			};
			let compression = match (compress, decompress, basic_compress) {
				(true, _, _) => Some(xex2::writer::TargetCompression::Normal),
				(_, true, _) => Some(xex2::writer::TargetCompression::Uncompressed),
				(_, _, true) => Some(xex2::writer::TargetCompression::Basic),
				_ => None,
			};
			cmd_patch(
				&file,
				output,
				apply_patch,
				merge_patch,
				set_bounding_path,
				image_patch,
				add_resource,
				replace_resource,
				page_type,
				drop_import,
				machine,
				compression,
				encryption,
				&limits,
			)
		}
	}
}

fn cmd_info(path: &PathBuf, extended: bool, fmt: OutputFormat) -> anyhow::Result<()> {
	let data = fs::read(path)?;
	let xex = Xex2::parse(&data)?;

	match fmt {
		OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&info_json(&xex, &data, extended)?)?),
		OutputFormat::Text => print!("{}", info_report(&xex, &data, extended)?.to_text()),
		OutputFormat::Markdown => print!("{}", info_report(&xex, &data, extended)?.to_markdown()),
	}

	Ok(())
}

fn cmd_flash(
	base: &Path,
	updates: &[PathBuf],
	filter: ModuleFilter,
	operation: Option<FlashOperation>,
	fmt: OutputFormat,
) -> anyhow::Result<()> {
	let base = BaseFiles::read(base)?;
	let survey = FlashSurvey::new(&base, updates, &filter)?;

	let Some(operation) = operation else {
		match fmt {
			OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&survey.to_json())?),
			OutputFormat::Text => print!("{}", survey.to_report().to_text()),
			OutputFormat::Markdown => print!("{}", survey.to_report().to_markdown()),
		}
		return Ok(());
	};

	match operation {
		FlashOperation::Info { extended } => {
			let output = flash_modules_output(
				&survey,
				fmt,
				"info",
				|headers| info_json(headers.xex(), headers.bytes(), extended),
				|headers| info_report(headers.xex(), headers.bytes(), extended),
			)?;
			print!("{output}");
		}
		FlashOperation::Imports => {
			let output = flash_modules_output(&survey, fmt, "imports", flash_imports_json, flash_imports_report)?;
			print!("{output}");
		}
		FlashOperation::Xml => {
			let headers = survey.headers(survey.single()?)?;
			print!("{}", xml::generate_xml(headers.xex()));
		}
		FlashOperation::Idc { output } => {
			let module = survey.single()?;
			let headers = survey.headers(module)?;
			write_idc(headers.xex(), &output.unwrap_or_else(|| Path::new(&module.name).with_extension("idc")))?;
		}
		FlashOperation::Basefile { output, headers_output } => {
			let module = survey.single()?;
			if headers_output.is_some() && module.kind != ModuleKind::VirtualXexp {
				anyhow::bail!(
					"--headers-output needs a virtual XEXP result; {} is a {}, whose headers are the start of its XEX \
					 file",
					module.name,
					module.kind.label()
				);
			}

			let loaded = survey.load(module)?;
			let out_path = output.unwrap_or_else(|| Path::new(&module.name).with_extension("pe"));
			write_basefile(&loaded.image, &out_path, headers_output.as_deref().zip(loaded.patched_headers.as_deref()))?;
		}
		FlashOperation::Xex { output } => {
			let module = survey.single()?;
			let bytes = survey.xex_file(module)?;
			verify_xex(&bytes)?;
			let out_path = output.unwrap_or_else(|| PathBuf::from(&module.name));
			fs::write(&out_path, &bytes)?;
			println!("Wrote {} bytes to {}", bytes.len(), out_path.display());
		}
		FlashOperation::Resources { output_dir } => {
			let module = survey.single()?;
			let loaded = survey.load(module)?;
			extract_resources(&loaded.xex, &loaded.image, &output_dir)?;
		}
	}

	Ok(())
}

/// The output of an operation on every module a `flash` command selects.
/// JSON gives each module's output under `key` beside the fields that
/// identify it. Text and Markdown give a table of the selected modules, then
/// each module's sections titled with its name.
fn flash_modules_output(
	survey: &FlashSurvey<'_>,
	fmt: OutputFormat,
	key: &str,
	json: impl Fn(&SignedHeaders<'_>) -> anyhow::Result<serde_json::Value>,
	report: impl Fn(&SignedHeaders<'_>) -> anyhow::Result<Report>,
) -> anyhow::Result<String> {
	match fmt {
		OutputFormat::Json => {
			let mut modules = Vec::new();
			for module in survey.selected() {
				let mut entry = module.identity_json();
				entry.insert(key.to_owned(), json(&survey.headers(module)?)?);
				modules.push(serde_json::Value::Object(entry));
			}

			Ok(format!("{}\n", serde_json::to_string_pretty(&survey.operation_json(modules))?))
		}
		OutputFormat::Text | OutputFormat::Markdown => {
			let mut output = survey.selection_report();
			for module in survey.selected() {
				output.append_titled(&module.name, report(&survey.headers(module)?)?);
			}
			output.sections.extend(survey.uninspected_sections());

			Ok(if fmt == OutputFormat::Markdown { output.to_markdown() } else { output.to_text() })
		}
	}
}

/// The import table of a flash module, or null when it has none.
fn flash_imports_json(headers: &SignedHeaders<'_>) -> anyhow::Result<serde_json::Value> {
	let Some(table) = headers.xex().header.import_table() else {
		return Ok(serde_json::Value::Null);
	};

	Ok(serde_json::to_value(&table)?)
}

fn flash_imports_report(headers: &SignedHeaders<'_>) -> anyhow::Result<Report> {
	let Some(table) = headers.xex().header.import_table() else {
		let mut section = Section::fields("Imports");
		section.field("Import Table", "none");
		return Ok(Report { sections: vec![section] });
	};

	Ok(imports_report(&table))
}

fn info_report(xex: &Xex2, data: &[u8], extended: bool) -> anyhow::Result<Report> {
	let header = &xex.header;
	let security = &xex.security_info;
	let file_format = header.file_format_info()?;
	let flags = |decoded: DecodedFlags| Cell::lines(decoded.to_lines());

	let mut report = Report::default();
	let mut info = Section::fields("Module Info");

	info.field("Module Flags", flags(DecodedFlags::new(header.module_flags)));
	info.field("Image Flags", flags(DecodedFlags::image_flags(security.image_info.image_flags)));
	if let Some(system_flags) = header.system_flags() {
		info.field("System Flags", flags(DecodedFlags::new(system_flags)));
	}
	if let Some(privileges) = header.privileges() {
		info.field("Privileges", flags(DecodedFlags::new(privileges)));
	}

	info.field("Data Offset", format!("{:#010x}", header.data_offset));
	info.field("Load Address", format!("{:#010x}", security.image_info.load_address));
	info.field("Image Size", format!("{:#010x}", security.image_size));

	if let Some(entry) = header.entry_point() {
		info.field("Entry Point", format!("{entry:#010x}"));
	}
	if let Some(base) = header.original_base_address() {
		info.field("Original Base", format!("{base:#010x}"));
	}
	if let Some(stack) = header.default_stack_size() {
		info.field("Default Stack", format!("{stack:#010x}"));
	}
	if let Some(heap) = header.default_heap_size() {
		info.field("Default Heap", format!("{heap:#010x}"));
	}

	if let Some(exec) = header.execution_info() {
		info.field("Title ID", exec.title_id.to_string());
		info.field("Media ID", exec.media_id.to_string());
		info.field("Version", exec.version.to_string());
		info.field("Base Version", exec.base_version.to_string());
		info.field("Disc", format!("{}/{}", exec.disc_number, exec.disc_count));
		info.field("Savegame ID", format!("{:08X}", exec.savegame_id));
	}

	info.field("Encryption", format!("{:?}", file_format.encryption_type));
	info.field("Compression", format!("{:?}", file_format.compression_type));
	if let Some(ws) = file_format.window_size {
		info.field("LZX Window", format!("{ws:#x}"));
	}

	if let Some(dr) = header.date_range() {
		let fmt_ft = |ft: u64| -> String {
			xenon_types::filetime_to_timestamp(ft)
				.map(|ts| ts.strftime("%Y-%m-%d %H:%M:%S UTC").to_string())
				.unwrap_or_else(|| format!("0x{:016x}", ft))
		};
		let before = dr.not_before.map(&fmt_ft).unwrap_or_else(|| "none".into());
		let after = dr.not_after.map(&fmt_ft).unwrap_or_else(|| "none".into());
		info.field("Date Range", format!("{before} -- {after}"));
	}

	info.field("Game Regions", flags(DecodedFlags::game_regions(security.image_info.game_regions)));
	info.field("Allowed Media", flags(DecodedFlags::new(security.image_info.allowed_media_types)));

	if let Some(ratings) = header.game_ratings() {
		info.field("ESRB", ratings.esrb.to_string());
		info.field("PEGI", ratings.pegi.to_string());
		info.field("CERO", ratings.cero.to_string());
	}

	if let Some(bp) = header.bounding_path() {
		info.field("Bounding Path", bp);
	}

	if let Some(tls) = header.tls_info() {
		info.field("TLS Slots", tls.slot_count.to_string());
		info.field("TLS Data Addr", format!("{:#010x}", tls.raw_data_address));
		info.field("TLS Data Size", format!("{:#x}", tls.data_size));
	}

	if let Some(res) = header.resource_info() {
		info.field("Resources", res.resources.len().to_string());
	}

	if let Some(table) = header.import_table() {
		info.field("Import Libraries", table.libraries.len().to_string());
	}

	report.sections.push(info);

	if let Some(res) = header.resource_info()
		&& !res.resources.is_empty()
	{
		let mut section = Section::table("Resources", vec!["name", "address", "size"]);
		for resource in &res.resources {
			section.push(vec![
				Cell::from(resource.name.to_string()),
				Cell::from(format!("{:#010x}", resource.address.0)),
				Cell::from(format!("{:#x}", resource.size)),
			]);
		}
		report.sections.push(section);
	}

	if let Some(imports) = header.import_table() {
		let mut section = Section::table("Import Libraries", vec!["library", "version", "imports"]);
		for lib in &imports.libraries {
			section.push(vec![
				Cell::from(lib.name.clone()),
				Cell::from(lib.version.to_string()),
				Cell::from((lib.records.len() / 2).to_string()),
			]);
		}
		report.sections.push(section);
	}

	if extended {
		let mut section = Section::table("Optional Headers", vec!["key", "name", "value"]);
		for (key, value) in &header.optional_headers {
			let value = match value {
				xex2::header::OptionalHeaderValue::Inline(v) => match decoded_inline_header(*key, *v) {
					Some(decoded) => flags(decoded),
					None => Cell::from(format!("{v:#010x}")),
				},
				xex2::header::OptionalHeaderValue::Data(data) if data.len() <= 16 => Cell::from(hex_str(data)),
				xex2::header::OptionalHeaderValue::Data(data) => Cell::from(format!("[{} bytes]", data.len())),
			};
			section.push(vec![Cell::from(format!("{key:#010x}")), Cell::from(optional_header_name(*key)), value]);
		}
		report.sections.push(section);

		let mut security_section = Section::fields("Security Info");
		security_section.field("Header Size", format!("{:#010x}", security.header_size));
		security_section.field("Page Desc Count", security.page_descriptor_count.to_string());
		security_section.field("File Key", hex_str(&security.image_info.file_key.0));
		security_section.field("Image Hash", hex_str(&*security.image_info.image_hash));
		security_section.field("Header Hash", hex_str(&*security.image_info.header_hash));
		security_section.field("Import Count", security.image_info.import_table_count.to_string());

		if let Some(key) = header.lan_key() {
			security_section.field("LAN Key", hex_str(&key));
		}
		if let Some(device) = header.device_id() {
			security_section.field("Device ID", hex_str(&*device));
		}
		report.sections.push(security_section);

		if let Some(descriptors) = page_descriptor_rows(xex, data) {
			let mut section = Section::table("Page Descriptors", vec!["address", "pages", "type"]);
			for descriptor in &descriptors {
				section.push(vec![
					Cell::from(format!("{:#010x}", descriptor.address)),
					Cell::from(descriptor.page_count.to_string()),
					Cell::from(descriptor.section_type.to_string()),
				]);
			}
			report.sections.push(section);
		}
	}

	Ok(report)
}

/// The decoded flags of an inline optional header that holds a flag word.
fn decoded_inline_header(key: u32, value: u32) -> Option<DecodedFlags> {
	match OptionalHeaderKey::from_u32(key)? {
		OptionalHeaderKey::SystemFlags => Some(DecodedFlags::new(SystemFlags::from_bits_retain(value))),
		OptionalHeaderKey::Privileges => Some(DecodedFlags::new(Privileges::from_bits_retain(value))),
		_ => None,
	}
}

/// One stored page descriptor, placed at the address its pages start at.
#[derive(Debug, PartialEq, Eq)]
struct DescriptorInfo {
	address: u64,
	page_count: u32,
	section_type: xex2::page_descriptors::SectionType,
}

/// The stored page descriptors with their start addresses. `None` when the
/// descriptor table runs past `data`.
fn page_descriptor_rows(xex: &Xex2, data: &[u8]) -> Option<Vec<DescriptorInfo>> {
	let security = &xex.security_info;
	let slots =
		xex2::page_descriptors::descriptor_slots(data, xex.header.security_offset, security.page_descriptor_count)
			.ok()?;
	let page_size: u64 =
		if security.image_info.image_flags.contains(xex2::opt::ImageFlags::SMALL_PAGES) { 0x1000 } else { 0x10000 };
	let mut address = u64::from(security.image_info.load_address.0);
	Some(
		slots
			.into_iter()
			.map(|slot| {
				let info = DescriptorInfo { address, page_count: slot.page_count, section_type: slot.section_type };
				address += u64::from(slot.page_count) * page_size;
				info
			})
			.collect(),
	)
}

fn info_json(xex: &Xex2, data: &[u8], extended: bool) -> anyhow::Result<serde_json::Value> {
	let header = &xex.header;
	let security = &xex.security_info;
	let file_format = header.file_format_info()?;

	let mut info = serde_json::Map::new();

	info.insert("module_flags".into(), DecodedFlags::new(header.module_flags).to_json());
	info.insert("image_flags".into(), DecodedFlags::image_flags(security.image_info.image_flags).to_json());
	if let Some(flags) = header.system_flags() {
		info.insert("system_flags".into(), DecodedFlags::new(flags).to_json());
	}
	if let Some(privileges) = header.privileges() {
		info.insert("privileges".into(), DecodedFlags::new(privileges).to_json());
	}
	info.insert("data_offset".into(), serde_json::to_value(header.data_offset)?);
	info.insert("image_size".into(), serde_json::to_value(security.image_size)?);
	info.insert("load_address".into(), serde_json::to_value(security.image_info.load_address.0)?);

	if let Some(entry) = header.entry_point() {
		info.insert("entry_point".into(), serde_json::to_value(entry)?);
	}
	if let Some(base) = header.original_base_address() {
		info.insert("original_base_address".into(), serde_json::to_value(base)?);
	}
	if let Some(stack) = header.default_stack_size() {
		info.insert("default_stack_size".into(), serde_json::to_value(stack)?);
	}
	if let Some(heap) = header.default_heap_size() {
		info.insert("default_heap_size".into(), serde_json::to_value(heap)?);
	}
	if let Some(exec) = header.execution_info() {
		info.insert("execution_info".into(), serde_json::to_value(&exec)?);
	}

	info.insert("encryption".into(), serde_json::to_value(file_format.encryption_type)?);
	info.insert("compression".into(), serde_json::to_value(file_format.compression_type)?);
	if let Some(ws) = file_format.window_size {
		info.insert("lzx_window_size".into(), serde_json::to_value(ws)?);
	}

	info.insert("game_regions".into(), DecodedFlags::game_regions(security.image_info.game_regions).to_json());
	info.insert("allowed_media_types".into(), DecodedFlags::new(security.image_info.allowed_media_types).to_json());

	if let Some(ratings) = header.game_ratings() {
		info.insert("game_ratings".into(), serde_json::to_value(&ratings)?);
	}
	if let Some(path) = header.bounding_path() {
		info.insert("bounding_path".into(), serde_json::to_value(path)?);
	}
	if let Some(tls) = header.tls_info() {
		info.insert("tls_info".into(), serde_json::to_value(tls)?);
	}
	if let Some(res) = header.resource_info() {
		info.insert("resources".into(), serde_json::to_value(&res)?);
	}
	if let Some(table) = header.import_table() {
		info.insert("import_libraries".into(), serde_json::to_value(&table)?);
	}

	if extended {
		// The flag fields of ImageInfo appear decoded at the top level.
		let mut security_json = serde_json::to_value(security)?;
		if let Some(image_info) = security_json.get_mut("image_info").and_then(serde_json::Value::as_object_mut) {
			for field in ["image_flags", "game_regions", "allowed_media_types"] {
				image_info.remove(field);
			}
		}
		info.insert("security_info".into(), security_json);

		let headers: serde_json::Map<String, serde_json::Value> = header
			.optional_headers
			.iter()
			.map(|(k, v)| {
				let key_str = k.to_string();
				let val = match v {
					xex2::header::OptionalHeaderValue::Inline(v) => match decoded_inline_header(*k, *v) {
						Some(decoded) => serde_json::json!({ "type": "inline", "value": decoded.to_json() }),
						None => serde_json::json!({ "type": "inline", "value": v }),
					},
					xex2::header::OptionalHeaderValue::Data(d) => {
						serde_json::json!({ "type": "data", "size": d.len() })
					}
				};
				(key_str, val)
			})
			.collect();
		info.insert("optional_headers".into(), serde_json::Value::Object(headers));

		if let Some(descriptors) = page_descriptor_rows(xex, data) {
			let descriptors: Vec<_> = descriptors
				.iter()
				.map(|d| {
					serde_json::json!({
						"address": d.address,
						"page_count": d.page_count,
						"type": d.section_type.to_string(),
					})
				})
				.collect();
			info.insert("page_descriptors".into(), serde_json::Value::Array(descriptors));
		}
	}

	Ok(serde_json::Value::Object(info))
}

/// A XEX's headers and image, after any delta patch.
struct Module {
	xex: Xex2,
	image: Vec<u8>,
	/// The headers a delta patch produced.
	patched_headers: Option<Vec<u8>>,
}

impl Module {
	/// Parse a XEX and extract its image. With `unchecked`, the image is
	/// extracted for that console type without verifying the headers or page
	/// descriptors.
	fn extract(data: &[u8], unchecked: Option<Machine>) -> anyhow::Result<Self> {
		let xex = Xex2::parse(data)?;
		let image = match unchecked {
			Some(machine) => xex.extract_basefile_unchecked(data, machine.into())?,
			None => xex.extract_basefile(data)?,
		};

		Ok(Self { xex, image, patched_headers: None })
	}

	/// Apply a delta patch to its base XEX.
	fn patched(base: &[u8], patch: &[u8]) -> anyhow::Result<Self> {
		let patched = xex2::delta::apply_delta_patch(base, patch, xex2::delta::FILE_HEADER_LIMIT)?;
		let xex = patched.xex()?;

		Ok(Self { xex, image: patched.image, patched_headers: Some(patched.headers) })
	}
}

/// Map a file read-only.
fn map_file(path: &PathBuf) -> anyhow::Result<Mmap> {
	let file = fs::File::open(path)?;
	// SAFETY: the mapping is read-only; the tool does not modify the file
	// while it is mapped.
	Ok(unsafe { Mmap::map(&file)? })
}

/// Parse a XEX and extract its image, applying `patch` first when given.
/// With `unchecked`, the image is extracted for that console type without
/// verifying the headers or page descriptors.
fn load_module(path: &PathBuf, patch: Option<&PathBuf>, unchecked: Option<Machine>) -> anyhow::Result<Module> {
	let data = map_file(path)?;
	let Some(patch) = patch else {
		return Module::extract(&data, unchecked);
	};

	Module::patched(&data, &map_file(patch)?)
}

/// Console type, for the master key of an unchecked extraction.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum Machine {
	Retail,
	Devkit,
}

impl From<Machine> for xex2::writer::TargetMachine {
	fn from(machine: Machine) -> Self {
		match machine {
			Machine::Retail => Self::Retail,
			Machine::Devkit => Self::Devkit,
		}
	}
}

fn cmd_basefile(
	path: &PathBuf,
	patch: Option<&PathBuf>,
	output: Option<PathBuf>,
	headers_output: Option<PathBuf>,
	unchecked: Option<Machine>,
) -> anyhow::Result<()> {
	let module = load_module(path, patch, unchecked)?;
	let out_path = output.unwrap_or_else(|| path.with_extension("pe"));

	write_basefile(&module.image, &out_path, headers_output.as_deref().zip(module.patched_headers.as_deref()))
}

/// Write a module's image, and with `headers` its patched headers.
fn write_basefile(image: &[u8], out_path: &Path, headers: Option<(&Path, &[u8])>) -> anyhow::Result<()> {
	fs::write(out_path, image)?;
	println!("Wrote {} bytes to {}", image.len(), out_path.display());

	if let Some((headers_path, headers)) = headers {
		fs::write(headers_path, headers)?;
		println!("Wrote {} bytes of patched headers to {}", headers.len(), headers_path.display());
	}

	Ok(())
}

fn cmd_resources(
	path: &PathBuf,
	patch: Option<&PathBuf>,
	output_dir: &Path,
	unchecked: Option<Machine>,
) -> anyhow::Result<()> {
	let module = load_module(path, patch, unchecked)?;

	extract_resources(&module.xex, &module.image, output_dir)
}

/// Write each resource of a module, read from its image, to `output_dir`.
fn extract_resources(xex: &Xex2, basefile: &[u8], output_dir: &Path) -> anyhow::Result<()> {
	let resources = match xex.header.resource_info() {
		Some(r) => r,
		None => {
			println!("No resources found");
			return Ok(());
		}
	};

	let base_addr = xex.security_info.image_info.load_address;

	fs::create_dir_all(output_dir)?;

	for res in &resources.resources {
		let offset = (res.address.0 - base_addr.0) as usize;
		if offset + res.size as usize > basefile.len() {
			eprintln!("Resource {} extends past basefile (addr={:#x} size={:#x})", res.name, res.address.0, res.size);
			continue;
		}

		let res_data = &basefile[offset..offset + res.size as usize];
		if res.name.as_bytes().is_empty() {
			eprintln!("Resource at {:#x} has an empty name", res.address.0);
			continue;
		}
		let out_path = output_dir.join(&*String::from_utf8_lossy(res.name.as_bytes()));
		fs::write(&out_path, res_data)?;
		println!("Extracted {} ({} bytes)", res.name, res.size);
	}

	Ok(())
}

fn cmd_imports(path: &PathBuf, fmt: OutputFormat) -> anyhow::Result<()> {
	let data = fs::read(path)?;
	let xex = Xex2::parse(&data)?;

	let table = match xex.header.import_table() {
		Some(t) => t,
		None => {
			println!("No import table found");
			return Ok(());
		}
	};

	match fmt {
		OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&table)?),
		OutputFormat::Text => print!("{}", imports_report(&table).to_text()),
		OutputFormat::Markdown => print!("{}", imports_report(&table).to_markdown()),
	}

	Ok(())
}

/// One table per import library, of its IAT and thunk address pairs.
fn imports_report(table: &xex2::imports::ImportTable) -> Report {
	let mut report = Report::default();
	for lib in &table.libraries {
		let title = format!("{} (v{}, min v{})", lib.name, lib.version, lib.version_min);
		let mut section = Section::table(title, vec!["#", "IAT", "Thunk"]);
		for (index, [iat, thunk]) in lib.records.as_chunks::<2>().0.iter().enumerate() {
			section.push(vec![
				Cell::from(index.to_string()),
				Cell::from(format!("{iat:#010x}")),
				Cell::from(format!("{thunk:#010x}")),
			]);
		}
		report.sections.push(section);
	}

	report
}

fn cmd_generate_patch(
	base_path: &Path,
	patched_path: &Path,
	patch_format: GeneratedPatchFormat,
	machine: Option<xex2::writer::TargetMachine>,
	output_path: &Path,
) -> anyhow::Result<()> {
	if machine.is_some() && matches!(patch_format, GeneratedPatchFormat::Suture) {
		anyhow::bail!("--retail and --devkit apply to the xexp patch format only");
	}

	let base = fs::read(base_path)?;
	let patched = fs::read(patched_path)?;
	let bytes = match patch_format {
		GeneratedPatchFormat::Xexp => {
			// Applying the patch makes the console's checks of it and of the module it produces.
			let limit = xex2::delta::FILE_HEADER_LIMIT;
			match machine {
				Some(machine) => {
					let patch = xex2::delta::create_delta_patch_for(&base, &patched, machine)?;
					xex2::delta::apply_delta_patch_for(&base, &patch, limit, machine)?;
					patch
				}
				None => {
					let patch = xex2::delta::create_delta_patch(&base, &patched)?;
					xex2::delta::apply_delta_patch(&base, &patch, limit)?;
					patch
				}
			}
		}
		GeneratedPatchFormat::Suture => {
			verify_xex(&base)?;
			verify_xex(&patched)?;
			let prefix = base.iter().zip(&patched).take_while(|(left, right)| left == right).count();
			let remaining_base = base.len() - prefix;
			let remaining_patched = patched.len() - prefix;
			let suffix = base[prefix..]
				.iter()
				.rev()
				.zip(patched[prefix..].iter().rev())
				.take(remaining_base.min(remaining_patched))
				.take_while(|(left, right)| left == right)
				.count();
			let metadata = suture::metadata::SourceMetadata::new(base.len() as u64)
				.with_digest(suture::metadata::HashAlgorithm::Crc32.digest(&base));
			let mut patch = suture::Patch::with_metadata(metadata);
			if prefix + suffix != base.len() || prefix + suffix != patched.len() {
				patch.splice(
					prefix as u64,
					(base.len() - prefix - suffix) as u64,
					patched[prefix..patched.len() - suffix].to_vec(),
				)?;
			}
			serde_json::to_vec_pretty(&patch)?
		}
	};
	fs::write(output_path, bytes)?;
	println!("Wrote patch to {}", output_path.display());
	Ok(())
}

fn verify_xex(data: &[u8]) -> xex2::error::Result<()> {
	let xex = Xex2::parse(data)?;
	xex2::hashes::check_file_layout(data, &xex)?;
	xex.extract_basefile(data)?;
	Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_patch(
	path: &PathBuf,
	output: Option<PathBuf>,
	apply_patch: Option<PathBuf>,
	merge_patch: bool,
	set_bounding_path: Option<String>,
	image_patch: Option<PathBuf>,
	add_resources: Vec<String>,
	replace_resources: Vec<String>,
	page_types: Vec<String>,
	drop_imports: Vec<String>,
	machine: Option<xex2::writer::TargetMachine>,
	compression: Option<xex2::writer::TargetCompression>,
	encryption: Option<xex2::writer::TargetEncryption>,
	limits: &LimitArgs,
) -> anyhow::Result<()> {
	if apply_patch.is_some() {
		anyhow::bail!("delta patch application (XEXP) is not yet implemented");
	}
	if merge_patch {
		anyhow::bail!("patch merging is not yet implemented");
	}

	let data = fs::read(path)?;
	let xex = Xex2::parse(&data)?;

	let limits = xex2::writer::RemoveLimits::from(limits);
	let out_path = output.unwrap_or_else(|| path.clone());
	let patched_pe = if let Some(patch_path) = image_patch {
		let patch_data = fs::read(patch_path)?;
		let image_patch = xex2::image_patch::ImagePatch::parse(&patch_data)?;
		let mut pe = xex.extract_basefile(&data)?;
		image_patch.apply(&mut pe, xex.security_info.image_info.load_address)?;
		Some(pe)
	} else {
		None
	};
	let resources = add_resources.into_iter().map(|spec| parse_resource(&spec)).collect::<anyhow::Result<Vec<_>>>()?;
	let replaced =
		replace_resources.into_iter().map(|spec| parse_resource(&spec)).collect::<anyhow::Result<Vec<_>>>()?;
	let page_types = page_types.into_iter().map(|spec| parse_page_type(&spec)).collect::<anyhow::Result<Vec<_>>>()?;
	let drop_imports = drop_imports.into_iter().map(|spec| parse_import(&spec)).collect::<anyhow::Result<Vec<_>>>()?;
	let mut rb = xex.rebuild(&data).remove_limits(limits);
	if let Some(e) = encryption {
		rb = rb.target_encryption(e);
	}
	if let Some(c) = compression {
		rb = rb.target_compression(c);
	}
	if let Some(m) = machine {
		rb = rb.target_machine(m);
	}
	if let Some(path) = set_bounding_path {
		rb = rb.set_bounding_path(xex2::builder::BoundingPath::new(path)?);
	}
	if let Some(pe) = patched_pe {
		rb = rb.replace_pe(pe);
	}
	for resource in resources {
		rb = rb.add_resource(resource);
	}
	for resource in replaced {
		rb = rb.replace_resource(resource);
	}
	for range in page_types {
		rb = rb.page_type(range);
	}
	for import in drop_imports {
		rb = rb.drop_import(import);
	}
	let parent = out_path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
	let output_permissions = match fs::metadata(&out_path) {
		Ok(metadata) => Some(metadata.permissions()),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
		Err(error) => return Err(error.into()),
	};
	let mut builder = TempFileBuilder::new();
	#[cfg(unix)]
	if output_permissions.is_none() {
		use std::os::unix::fs::PermissionsExt;
		builder.permissions(fs::Permissions::from_mode(0o666));
	}
	let mut out_file = builder.tempfile_in(parent)?;
	rb.write_to(out_file.as_file_mut())?;
	out_file.as_file_mut().flush()?;
	if let Some(permissions) = output_permissions {
		out_file.as_file().set_permissions(permissions)?;
	}
	out_file.persist(&out_path).map_err(|error| error.error)?;
	println!("Wrote patched XEX to {}", out_path.display());

	Ok(())
}

fn parse_u32(value: &str) -> Result<u32, std::num::ParseIntError> {
	match value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
		Some(hex) => u32::from_str_radix(hex, 16),
		None => value.parse(),
	}
}

fn parse_resource(spec: &str) -> anyhow::Result<xex2::opt::ResourceEntry> {
	let (name, location) = spec.split_once('=').ok_or_else(|| anyhow::anyhow!("resource must be NAME=ADDRESS:SIZE"))?;
	let (address, size) =
		location.split_once(':').ok_or_else(|| anyhow::anyhow!("resource must be NAME=ADDRESS:SIZE"))?;
	Ok(xex2::opt::ResourceEntry {
		name: xex2::opt::ResourceName::new(name)?,
		address: xenon_types::VirtualAddress(parse_u32(address)?),
		size: parse_u32(size)?,
	})
}

fn parse_import(spec: &str) -> anyhow::Result<xex2::imports::ImportOrdinal> {
	let (library, ordinal) = spec.rsplit_once(':').ok_or_else(|| anyhow::anyhow!("import must be LIBRARY:ORDINAL"))?;
	Ok(xex2::imports::ImportOrdinal { library: library.to_owned(), ordinal: u16::try_from(parse_u32(ordinal)?)? })
}

fn parse_page_type(spec: &str) -> anyhow::Result<xex2::page_descriptors::PageTypeRange> {
	use xex2::page_descriptors::SectionType;
	let usage = || anyhow::anyhow!("page type must be ADDRESS:LENGTH:TYPE with TYPE code, data or ro");
	let mut parts = spec.split(':');
	let (Some(address), Some(length), Some(kind), None) = (parts.next(), parts.next(), parts.next(), parts.next())
	else {
		return Err(usage());
	};
	let section_type = match kind {
		"code" => SectionType::Code,
		"data" => SectionType::Data,
		"ro" => SectionType::ReadOnlyData,
		_ => return Err(usage()),
	};
	Ok(xex2::page_descriptors::PageTypeRange {
		address: xenon_types::VirtualAddress(parse_u32(address)?),
		length: parse_u32(length)?,
		section_type,
	})
}

fn cmd_idc(path: &PathBuf, output: Option<PathBuf>) -> anyhow::Result<()> {
	let data = fs::read(path)?;
	let xex = Xex2::parse(&data)?;

	write_idc(&xex, &output.unwrap_or_else(|| path.with_extension("idc")))
}

/// Write an IDA Pro IDC script for a module.
fn write_idc(xex: &Xex2, out_path: &Path) -> anyhow::Result<()> {
	let idc = idc::generate_idc(&xex.header, xex.security_info.image_info.load_address.0, xex.security_info.image_size);

	fs::write(out_path, &idc)?;
	println!("Wrote IDC to {}", out_path.display());

	Ok(())
}

fn cmd_xml(path: &PathBuf) -> anyhow::Result<()> {
	let data = fs::read(path)?;
	let xex = Xex2::parse(&data)?;
	print!("{}", xml::generate_xml(&xex));
	Ok(())
}

fn optional_header_name(key: u32) -> String {
	match xex2::header::OptionalHeaderKey::from_u32(key) {
		Some(k) => k.to_string(),
		None => String::new(),
	}
}

fn hex_str(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A XEX with every flag field set to named and unknown bits.
	fn flagged_xex(system_flags: Option<u32>, game_regions: u32) -> (Vec<u8>, Xex2) {
		use xex2::opt::AllowedMediaTypes;
		use xex2::opt::ImageFlags;
		use xex2::opt::ModuleFlags;

		let mut pe = vec![0u8; 64 * 1024];
		pe[0..2].copy_from_slice(b"MZ");
		let data = xex2::builder::Xex2Builder::new(pe)
			.module_flags(ModuleFlags::from_bits_retain(0x0000_0109))
			.image_flags(ImageFlags::from_bits_retain(0x0001_0005))
			.build()
			.unwrap();
		let mut xex = Xex2::parse(&data).unwrap();

		xex.security_info.image_info.game_regions = game_regions;
		xex.security_info.image_info.allowed_media_types = AllowedMediaTypes::from_bits_retain(0x0000_0045);
		if let Some(flags) = system_flags {
			xex.header
				.optional_headers
				.insert(OptionalHeaderKey::SystemFlags as u32, xex2::header::OptionalHeaderValue::Inline(flags));
			xex.header
				.optional_headers
				.insert(OptionalHeaderKey::Privileges as u32, xex2::header::OptionalHeaderValue::Inline(0x0000_00C1));
		}

		(data, xex)
	}

	#[test]
	fn info_text_decodes_every_flag_field() {
		let (data, xex) = flagged_xex(Some(0x0000_0051), 0x8000_00FF);
		let text = info_report(&xex, &data, true).unwrap().to_text();

		for expected in [
			"0x00000109",
			"TITLE",
			"DLL",
			"Unknown(0x00000100)",
			"0x00010005",
			"IMAGE_SLOT_8",
			"PAGE_TYPE_MASK",
			"0x00000051",
			"NO_FORCED_REBOOT",
			"INSECURE_SOCKETS",
			"Unknown(0x00000010)",
			"0x000000c1",
			"LASER_ALWAYS_ON",
			"LASER_ALWAYS_ON_2",
			"0x800000ff",
			"NORTH_AMERICA",
			"Unknown(0x80000000)",
			"0x00000045",
			"HARD_DISK",
			"DVD_CD",
			"Unknown(0x00000040)",
		] {
			assert!(text.contains(expected), "{expected} missing from:\n{text}");
		}
		assert!(text.contains("System Flags"));
	}

	#[test]
	fn info_json_decodes_every_flag_field() {
		let (data, xex) = flagged_xex(Some(0x0000_0051), 0xFFFF_FFFF);
		let info = info_json(&xex, &data, true).unwrap();

		assert_eq!(
			info["module_flags"],
			serde_json::json!({ "bits": 0x109, "names": ["TITLE", "DLL"], "unknown": 0x100 })
		);
		assert_eq!(
			info["image_flags"],
			serde_json::json!({ "bits": 0x0001_0005, "names": ["IMAGE_SLOT_8", "PAGE_TYPE_MASK"], "unknown": 0x1 })
		);
		let system_flags =
			serde_json::json!({ "bits": 0x51, "names": ["NO_FORCED_REBOOT", "INSECURE_SOCKETS"], "unknown": 0x10 });
		assert_eq!(info["system_flags"], system_flags);
		let privileges =
			serde_json::json!({ "bits": 0xC1, "names": ["LASER_ALWAYS_ON", "LASER_ALWAYS_ON_2"], "unknown": 0x1 });
		assert_eq!(info["privileges"], privileges);
		let key = format!("{}", OptionalHeaderKey::Privileges as u32);
		assert_eq!(info["optional_headers"][&key]["value"], privileges);
		assert_eq!(info["game_regions"], serde_json::json!({ "bits": 0xFFFF_FFFFu32, "names": ["ALL"], "unknown": 0 }));
		assert_eq!(
			info["allowed_media_types"],
			serde_json::json!({ "bits": 0x45, "names": ["HARD_DISK", "DVD_CD"], "unknown": 0x40 })
		);

		// Extended output carries no raw copy of these fields.
		let image_info = info["security_info"]["image_info"].as_object().unwrap();
		for field in ["image_flags", "game_regions", "allowed_media_types"] {
			assert!(!image_info.contains_key(field), "{field}");
		}
		let key = format!("{}", OptionalHeaderKey::SystemFlags as u32);
		assert_eq!(info["optional_headers"][&key]["value"], system_flags);
	}

	#[test]
	fn info_markdown_decodes_flags_and_escapes_strings() {
		let (data, mut xex) = flagged_xex(Some(0x0000_0051), 0x8000_00FF);
		let path = b"\\Device\\a|b\nc";
		let mut blob = ((4 + path.len() + 1 + 3) as u32 & !3).to_be_bytes().to_vec();
		blob.extend_from_slice(path);
		blob.resize(u32::from_be_bytes(blob[..4].try_into().unwrap()) as usize, 0);
		xex.header
			.optional_headers
			.insert(OptionalHeaderKey::BoundingPath as u32, xex2::header::OptionalHeaderValue::Data(blob));

		let normal = info_report(&xex, &data, false).unwrap().to_markdown();
		let extended = info_report(&xex, &data, true).unwrap().to_markdown();

		let row = |name: &str, lines: &[&str]| {
			let cells: Vec<_> = lines.iter().map(|line| crate::report::escape_markdown(line)).collect();
			format!("| {name} | {} |", cells.join("<br>"))
		};
		let expected_rows = [
			row("Module Flags", &["0x00000109", "TITLE", "DLL", "Unknown(0x00000100)"]),
			row("Image Flags", &["0x00010005", "IMAGE_SLOT_8", "PAGE_TYPE_MASK", "Unknown(0x00000001)"]),
			row("System Flags", &["0x00000051", "NO_FORCED_REBOOT", "INSECURE_SOCKETS", "Unknown(0x00000010)"]),
			row("Privileges", &["0x000000c1", "LASER_ALWAYS_ON", "LASER_ALWAYS_ON_2", "Unknown(0x00000001)"]),
			row("Game Regions", &["0x800000ff", "NORTH_AMERICA", "Unknown(0x80000000)"]),
			row("Allowed Media", &["0x00000045", "HARD_DISK", "DVD_CD", "Unknown(0x00000040)"]),
			"| Bounding Path | &#92;Device&#92;a&#124;b&#10;c |".to_owned(),
		];
		for expected in &expected_rows {
			assert!(normal.contains(expected.as_str()), "{expected} missing from:\n{normal}");
			assert!(extended.contains(expected.as_str()), "{expected} missing from:\n{extended}");
		}
		assert!(normal.contains("## Module Info\n\n| Field | Value |\n"));
		assert!(!normal.contains("## Optional Headers"));
		assert!(extended.contains("## Optional Headers\n\n| key | name | value |\n| --- | --- | --- |\n"));
		let system_flags = ["0x00000051", "NO_FORCED_REBOOT", "INSECURE_SOCKETS", "Unknown(0x00000010)"];
		assert!(extended.contains(&format!(
			"| 0x00030000 | SystemFlags | {} |",
			system_flags.iter().map(|line| crate::report::escape_markdown(line)).collect::<Vec<_>>().join("<br>")
		)));
		assert!(extended.contains("## Security Info"));

		// Every table row keeps its column count.
		for line in extended.lines().filter(|line| line.starts_with('|')) {
			let separators = line.matches('|').count();
			assert!(separators == 3 || separators == 4, "{line}");
		}
	}

	#[test]
	fn markdown_is_rejected_for_other_commands() {
		let info = Args::try_parse_from(["xex2ool", "--format", "markdown", "info", "a.xex"]).unwrap();
		assert!(check_format(&info).is_ok());

		let imports = Args::try_parse_from(["xex2ool", "-f", "markdown", "imports", "a.xex"]).unwrap();
		assert!(check_format(&imports).is_ok());

		let xml = Args::try_parse_from(["xex2ool", "--format", "markdown", "xml", "a.xex"]).unwrap();
		assert_eq!(check_format(&xml).unwrap_err().kind(), clap::error::ErrorKind::ArgumentConflict);

		for (operation, supported) in
			[(None, true), (Some("info"), true), (Some("imports"), true), (Some("xml"), false)]
		{
			let mut command = vec!["xex2ool", "-f", "markdown", "flash", "fs.zip"];
			command.extend(operation);
			let flash = Args::try_parse_from(command).unwrap();
			assert_eq!(check_format(&flash).is_ok(), supported, "{operation:?}");
		}
	}

	#[test]
	fn flash_takes_filters_then_an_operation() {
		let args = Args::try_parse_from([
			"xex2ool",
			"flash",
			"fs_1888.zip",
			"-u",
			"update.zip",
			"--filter",
			"image-flags=IMAGE_SLOT_8",
			"--filter",
			"name=dash.xex",
			"info",
			"--extended",
		])
		.unwrap();
		let Commands::Flash { base, update, filters, operation } = args.command else {
			panic!("expected flash command");
		};
		assert_eq!(base, PathBuf::from("fs_1888.zip"));
		assert_eq!(update, [PathBuf::from("update.zip")]);
		assert_eq!(filters.len(), 2);
		assert!(matches!(operation, Some(FlashOperation::Info { extended: true })));

		let args = Args::try_parse_from(["xex2ool", "flash", "fs_1888.zip", "basefile", "-o", "dash.pe"]).unwrap();
		let Commands::Flash { filters, operation, .. } = args.command else {
			panic!("expected flash command");
		};
		assert!(filters.is_empty());
		assert!(matches!(operation, Some(FlashOperation::Basefile { output: Some(_), headers_output: None })));

		let invalid = Args::try_parse_from(["xex2ool", "flash", "fs_1888.zip", "--filter", "image-flags=SLOT"]);
		assert_eq!(invalid.err().unwrap().kind(), clap::error::ErrorKind::ValueValidation);
		for removed in ["--image-slot-8", "--module"] {
			let result = Args::try_parse_from(["xex2ool", "flash", "fs_1888.zip", removed]);
			assert_eq!(result.err().unwrap().kind(), clap::error::ErrorKind::UnknownArgument, "{removed}");
		}
	}

	#[test]
	fn info_omits_absent_system_flags() {
		let (data, xex) = flagged_xex(None, 0);

		let info = info_json(&xex, &data, false).unwrap();
		assert!(info.get("system_flags").is_none());
		assert_eq!(info["game_regions"], serde_json::json!({ "bits": 0, "names": [], "unknown": 0 }));

		assert!(info.get("privileges").is_none());
		let text = info_report(&xex, &data, false).unwrap().to_text();
		assert!(!text.contains("System Flags"));
		assert!(!text.contains("Privileges"));
	}

	#[test]
	fn invalid_in_place_image_patch_preserves_input() {
		let directory = tempfile::tempdir().unwrap();
		let input_path = directory.path().join("default.xex");
		let patch_path = directory.path().join("invalid.xepatch");
		let mut pe = vec![0u8; 64 * 1024];
		pe[0..2].copy_from_slice(b"MZ");
		let source = xex2::builder::Xex2Builder::new(pe).build().unwrap();
		fs::write(&input_path, &source).unwrap();
		fs::write(&patch_path, b"invalid image patch").unwrap();

		let result = cmd_patch(
			&input_path,
			None,
			None,
			false,
			None,
			Some(patch_path),
			Vec::new(),
			Vec::new(),
			Vec::new(),
			Vec::new(),
			None,
			None,
			None,
			&LimitArgs::default(),
		);

		assert!(result.is_err());
		assert_eq!(fs::read(input_path).unwrap(), source);
	}

	#[test]
	fn extended_json_info_lists_page_descriptors() {
		let mut pe = vec![0u8; 0x3000];
		pe[0..2].copy_from_slice(b"MZ");
		let source = xex2::builder::Xex2Builder::new(pe)
			.load_address(xenon_types::VirtualAddress(0x9200_0000))
			.image_flags(xex2::opt::ImageFlags::SMALL_PAGES)
			.build()
			.unwrap();
		let xex = Xex2::parse(&source).unwrap();
		let rows = page_descriptor_rows(&xex, &source).unwrap();
		let expected: Vec<_> = rows
			.iter()
			.map(
				|d| serde_json::json!({ "address": d.address, "page_count": d.page_count, "type": d.section_type.to_string() }),
			)
			.collect();
		assert_eq!(rows.first().unwrap().address, 0x9200_0000);
		assert_eq!(rows.iter().map(|d| d.page_count).sum::<u32>(), 3);

		let info = info_json(&xex, &source, true).unwrap();
		assert_eq!(info["page_descriptors"], serde_json::Value::Array(expected));
		assert!(info_json(&xex, &source, false).unwrap().get("page_descriptors").is_none());
	}

	#[test]
	fn generate_patch_uses_its_own_format_option() {
		let args = Args::try_parse_from([
			"xex2ool",
			"generate-patch",
			"base.xex",
			"patched.xex",
			"--patch-format",
			"suture",
			"-o",
			"patch.json",
		])
		.unwrap();

		let Commands::GeneratePatch { patch_format, .. } = args.command else {
			panic!("expected generate-patch command");
		};
		assert_eq!(patch_format, GeneratedPatchFormat::Suture);
	}

	#[test]
	fn suture_generation_rejects_non_xex_input() {
		let directory = tempfile::tempdir().unwrap();
		let base_path = directory.path().join("base.xex");
		let patched_path = directory.path().join("patched.xex");
		let output_path = directory.path().join("patch.json");
		fs::write(&base_path, b"not a XEX").unwrap();
		fs::write(&patched_path, b"also not a XEX").unwrap();

		let result = cmd_generate_patch(&base_path, &patched_path, GeneratedPatchFormat::Suture, None, &output_path);

		assert!(result.is_err());
		assert!(!output_path.exists());
	}

	#[cfg(unix)]
	#[test]
	fn in_place_patch_preserves_permissions() {
		use std::os::unix::fs::PermissionsExt;

		let directory = tempfile::tempdir().unwrap();
		let input_path = directory.path().join("default.xex");
		let mut pe = vec![0u8; 64 * 1024];
		pe[0..2].copy_from_slice(b"MZ");
		let source = xex2::builder::Xex2Builder::new(pe).build().unwrap();
		fs::write(&input_path, source).unwrap();
		fs::set_permissions(&input_path, fs::Permissions::from_mode(0o755)).unwrap();

		cmd_patch(
			&input_path,
			None,
			None,
			false,
			None,
			None,
			Vec::new(),
			Vec::new(),
			Vec::new(),
			Vec::new(),
			None,
			None,
			None,
			&LimitArgs::default(),
		)
		.unwrap();

		assert_eq!(fs::metadata(input_path).unwrap().permissions().mode() & 0o777, 0o755);
	}
}
