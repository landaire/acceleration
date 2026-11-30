//! The `edit` and `create` commands: stage file and header changes, then commit them signed.

use std::fs::File;
use std::fs::OpenOptions;
use std::path::Path;
use std::path::PathBuf;

use anyhow::Context;
use clap::Args;
use clap::ValueEnum;
use jiff::Zoned;
use stfs::StfsFileSystem;
use stfs::StfsFormat;
use stfs::StfsTimestamp;
use svod::SingleDataFile;
use svod::SvodFileSystem;
use xcontent::CommittedPackage;
use xcontent::ContentType;
use xcontent::FileSystemKind;
use xcontent::HeaderImage;
use xcontent::Locale;
use xcontent::Package;
use xcontent::PackageSigner;
use xcontent::RequiredMetadata;
use xcontent::Stfs;
use xcontent::StfsFormatChoice;
use xcontent::XContentHeader;
use xcontent::xecrypt::ConsoleKind;
use xcontent::xecrypt::ConsoleSigningKey;
use xcontent::xecrypt::StrongSigningKey;
use xcontent::xecrypt::keyvault::KeyVault;
use xcontent::xecrypt::signing::XECRYPT_RSAPRV_2048_SIZE;
use xenon_io::FileSource;
use xenon_io::SharedBytes;
use xenon_io::access::ReadWrite;
use xenon_types::TitleId;

/// The kind of package a commit writes, which selects the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SignatureKind {
	/// Console-signed, with the console key of `--keyvault`.
	Con,
	/// LIVE strong signature, with `--key`.
	Live,
	/// PIRS strong signature, with `--key`.
	Pirs,
}

/// The format of an STFS volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FormatArg {
	/// The format of `--sign`: read-write for CON, read-only for LIVE and PIRS
	Auto,
	/// One copy of each hash table; the console never writes the volume.
	ReadOnly,
	/// Two copies of each hash table, which the console alternates as it writes.
	ReadWrite,
}

impl From<FormatArg> for StfsFormatChoice {
	fn from(format: FormatArg) -> Self {
		match format {
			FormatArg::Auto => StfsFormatChoice::Auto,
			FormatArg::ReadOnly => StfsFormatChoice::Explicit(StfsFormat::ReadOnly),
			FormatArg::ReadWrite => StfsFormatChoice::Explicit(StfsFormat::ReadWrite),
		}
	}
}

/// The key of a LIVE or PIRS signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrongKey {
	Devkit,
	Retail,
	/// A file holding an XECRYPT_RSAPRV_2048 private key.
	File(PathBuf),
}

#[derive(Debug, Args)]
pub struct SigningArgs {
	/// The kind of package to write
	#[arg(long = "sign", value_enum)]
	pub kind: SignatureKind,
	/// The LIVE or PIRS key: `devkit`, `retail`, or the path of an XECRYPT_RSAPRV_2048 key file
	#[arg(long, default_value = "devkit", value_parser = parse_strong_key)]
	pub key: StrongKey,
	/// The decrypted key vault whose console key and certificate sign a CON package
	#[arg(long)]
	pub keyvault: Option<PathBuf>,
}

/// Changes to the files and header of a package, applied in the order of the options' groups:
/// directories, files, moves, removals, then header fields.
#[derive(Debug, Args)]
pub struct ChangeArgs {
	/// A directory to create
	#[arg(long = "mkdir", value_name = "PACKAGE_PATH")]
	pub directories: Vec<String>,
	/// A file to create or replace with the contents of a host file, of any length
	#[arg(long = "put", value_name = "PACKAGE_PATH=FILE", value_parser = parse_put)]
	pub puts: Vec<(String, PathBuf)>,
	/// A file or directory to move or rename; only its directory entry changes
	#[arg(long = "move", value_name = "FROM=TO", value_parser = parse_move)]
	pub moves: Vec<(String, String)>,
	/// A file or empty directory to remove
	#[arg(long = "remove", value_name = "PACKAGE_PATH")]
	pub removals: Vec<String>,
	/// The English display name
	#[arg(long)]
	pub display_name: Option<String>,
	/// The English description
	#[arg(long)]
	pub description: Option<String>,
	#[arg(long)]
	pub title_name: Option<String>,
	#[arg(long)]
	pub publisher_name: Option<String>,
	/// The STFS volume format. A change of format rewrites the whole volume
	#[arg(long, value_enum, default_value_t = FormatArg::Auto)]
	pub format: FormatArg,
	/// Drop the free blocks of a read-only STFS volume, which rewrites the whole volume
	#[arg(long)]
	pub compact: bool,
}

/// The file system changes both volume kinds support.
trait Changes {
	fn create_dir(&mut self, path: &str) -> anyhow::Result<()>;
	fn write_file(&mut self, path: &str, contents: SharedBytes) -> anyhow::Result<()>;
	fn rename(&mut self, from: &str, to: &str) -> anyhow::Result<()>;
	fn remove(&mut self, path: &str) -> anyhow::Result<()>;
}

impl Changes for StfsFileSystem<ReadWrite> {
	fn create_dir(&mut self, path: &str) -> anyhow::Result<()> {
		Ok(StfsFileSystem::create_dir(self, path)?)
	}

	fn write_file(&mut self, path: &str, contents: SharedBytes) -> anyhow::Result<()> {
		Ok(StfsFileSystem::write_file(self, path, contents)?)
	}

	fn rename(&mut self, from: &str, to: &str) -> anyhow::Result<()> {
		Ok(StfsFileSystem::rename(self, from, to)?)
	}

	fn remove(&mut self, path: &str) -> anyhow::Result<()> {
		Ok(StfsFileSystem::remove(self, path)?)
	}
}

impl Changes for SvodFileSystem<ReadWrite> {
	fn create_dir(&mut self, path: &str) -> anyhow::Result<()> {
		Ok(SvodFileSystem::create_dir(self, path)?)
	}

	fn write_file(&mut self, path: &str, contents: SharedBytes) -> anyhow::Result<()> {
		Ok(SvodFileSystem::write_file(self, path, contents)?)
	}

	fn rename(&mut self, from: &str, to: &str) -> anyhow::Result<()> {
		Ok(SvodFileSystem::rename(self, from, to)?)
	}

	fn remove(&mut self, path: &str) -> anyhow::Result<()> {
		Ok(SvodFileSystem::remove(self, path)?)
	}
}

impl ChangeArgs {
	fn apply_files(&self, filesystem: &mut dyn Changes) -> anyhow::Result<()> {
		for directory in &self.directories {
			filesystem.create_dir(directory).with_context(|| format!("creating {directory}"))?;
		}
		for (package_path, host_path) in &self.puts {
			let contents = std::fs::read(host_path).with_context(|| format!("reading {}", host_path.display()))?;
			filesystem
				.write_file(package_path, SharedBytes::from(contents))
				.with_context(|| format!("writing {package_path}"))?;
		}
		for (from, to) in &self.moves {
			filesystem.rename(from, to).with_context(|| format!("moving {from} to {to}"))?;
		}
		for path in &self.removals {
			filesystem.remove(path).with_context(|| format!("removing {path}"))?;
		}

		Ok(())
	}

	fn apply_layout(&self, package: &mut Package<Stfs, ReadWrite>) {
		package.set_format(self.format.into());
		package.set_compact(self.compact);
	}

	fn apply_header(&self, header: &mut HeaderImage) -> anyhow::Result<()> {
		if let Some(name) = &self.display_name {
			header.set_display_name(Locale::English, name)?;
		}
		if let Some(description) = &self.description {
			header.set_description(Locale::English, description)?;
		}
		if let Some(name) = &self.title_name {
			header.set_title_name(name)?;
		}
		if let Some(name) = &self.publisher_name {
			header.set_publisher_name(name)?;
		}

		Ok(())
	}
}

/// Applies `changes` to the package at `path`, or to a copy of it at `output`, and commits them
/// signed. The STFS volume is checked against its hash tree first, so that a package a console
/// would reject is never signed.
pub fn edit(path: &Path, output: Option<&Path>, changes: &ChangeArgs, signing: &SigningArgs) -> anyhow::Result<()> {
	let signer = signer(signing)?;
	let header = XContentHeader::parse(&read_header_bytes(path)?)?;

	let committed = match header.metadata.volume_kind {
		FileSystemKind::Stfs => {
			let target = match output {
				Some(output) => {
					copy_new(path, output)?;
					output
				}
				None => path,
			};
			edit_stfs(target, changes, &signer)?
		}
		FileSystemKind::Svod => {
			anyhow::ensure!(
				output.is_none(),
				"SVOD packages are edited in place; copy the header file and data directory first"
			);
			anyhow::ensure!(
				changes.format == FormatArg::Auto && !changes.compact,
				"--format and --compact apply to STFS volumes, not SVOD volumes"
			);
			edit_svod(path, changes, &signer)?
		}
		FileSystemKind::Fatx => anyhow::bail!("FATX volumes in XContent packages are not supported"),
	};

	print_committed(output.unwrap_or(path), &committed);

	Ok(())
}

/// Creates a new STFS package at `path` from `changes`.
pub fn create(
	path: &Path,
	required: &RequiredMetadata,
	changes: &ChangeArgs,
	signing: &SigningArgs,
) -> anyhow::Result<()> {
	let signer = signer(signing)?;

	let mut package = Package::new(required)?;
	package.filesystem_mut().set_time_stamp(now());
	changes.apply_files(&mut *package.filesystem_mut())?;
	changes.apply_header(package.header_mut())?;
	changes.apply_layout(&mut package);

	let file = OpenOptions::new()
		.read(true)
		.write(true)
		.create_new(true)
		.open(path)
		.with_context(|| format!("creating {}", path.display()))?;
	let source = FileSource::new(file);
	let committed = match package.commit(&source, &signer) {
		Ok(committed) => committed,
		Err(error) => {
			drop(source);
			// Best effort: the file is incomplete, and the commit error is reported.
			let _ = std::fs::remove_file(path);
			return Err(error.into());
		}
	};

	print_committed(path, &committed);

	Ok(())
}

fn edit_stfs(path: &Path, changes: &ChangeArgs, signer: &PackageSigner) -> anyhow::Result<CommittedPackage> {
	let source = FileSource::new(open_read_write(path)?);
	let package = Package::open_stfs(&source)?;
	package.verify(&source).context("the package's STFS volume does not match its hash tree")?;

	let mut package = package.into_writable();
	package.filesystem_mut().set_time_stamp(now());
	changes.apply_files(&mut *package.filesystem_mut())?;
	changes.apply_header(package.header_mut())?;
	changes.apply_layout(&mut package);

	Ok(package.commit(&source, signer)?)
}

fn edit_svod(path: &Path, changes: &ChangeArgs, signer: &PackageSigner) -> anyhow::Result<CommittedPackage> {
	let mut data_path = path.as_os_str().to_owned();
	data_path.push(".data");
	let data_path = PathBuf::from(data_path).join(svod::DataFileIndex(0).file_name());

	let header = FileSource::new(open_read_write(path)?);
	let data = SingleDataFile(FileSource::new(open_read_write(&data_path)?));
	let mut package = Package::open_svod(&header, &data)?.into_writable();
	changes.apply_files(&mut *package.filesystem_mut())?;
	changes.apply_header(package.header_mut())?;

	Ok(package.commit(&header, &data, signer)?)
}

fn signer(signing: &SigningArgs) -> anyhow::Result<PackageSigner> {
	let strong = || -> anyhow::Result<StrongSigningKey> {
		let key = match &signing.key {
			StrongKey::Devkit => StrongSigningKey::builtin(ConsoleKind::Devkit),
			StrongKey::Retail => StrongSigningKey::builtin(ConsoleKind::Retail),
			StrongKey::File(path) => {
				let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
				let bytes: [u8; XECRYPT_RSAPRV_2048_SIZE] = bytes.try_into().map_err(|bytes: Vec<u8>| {
					anyhow::anyhow!("{} holds {:#x} bytes, not an XECRYPT_RSAPRV_2048 key", path.display(), bytes.len())
				})?;
				StrongSigningKey::from_xecrypt(&bytes)?
			}
		};

		Ok(key)
	};

	let signer = match signing.kind {
		SignatureKind::Con => {
			let path = signing.keyvault.as_ref().context("a CON package needs --keyvault")?;
			let keyvault =
				KeyVault::parse(std::fs::read(path).with_context(|| format!("reading {}", path.display()))?)?;
			PackageSigner::Console(Box::new(ConsoleSigningKey::from_keyvault(&keyvault)?))
		}
		SignatureKind::Live => PackageSigner::Live(strong()?),
		SignatureKind::Pirs => PackageSigner::Pirs(strong()?),
	};

	Ok(signer)
}

/// The required fields of a new package, from the command line.
pub fn required_metadata(title_id: u32, content_type: u32, display_name: &str) -> anyhow::Result<RequiredMetadata> {
	let content_type =
		ContentType::try_from(content_type).map_err(|_| anyhow::anyhow!("{content_type:#x} is not a content type"))?;

	Ok(RequiredMetadata { content_type, title_id: TitleId(title_id), display_name: display_name.to_owned() })
}

fn print_committed(path: &Path, committed: &CommittedPackage) {
	const PADDING: usize = crate::GENERAL_PADDING;

	println!("{: <PADDING$} {}", "Package:", path.display());
	println!("{: <PADDING$} {}", "Signature Type:", committed.signature_type);
	println!("{: <PADDING$} {}", "Content ID:", committed.content_id);
	if committed.relaid_out {
		println!("{: <PADDING$} laid out again and rewritten", "Volume:");
	}
}

/// The local time as a time stamp for changed entries, or none outside the range it holds.
fn now() -> Option<StfsTimestamp> {
	let now = Zoned::now();
	StfsTimestamp::new(
		u16::try_from(now.year()).ok()?,
		u8::try_from(now.month()).ok()?,
		u8::try_from(now.day()).ok()?,
		u8::try_from(now.hour()).ok()?,
		u8::try_from(now.minute()).ok()?,
		u8::try_from(now.second()).ok()?,
	)
}

/// The header at the start of `path`, read without mapping the file.
fn read_header_bytes(path: &Path) -> anyhow::Result<Vec<u8>> {
	use std::io::Read;

	const MAX_HEADER: u64 = 0x10000;

	let mut bytes = Vec::new();
	File::open(path)
		.with_context(|| format!("opening {}", path.display()))?
		.take(MAX_HEADER)
		.read_to_end(&mut bytes)?;

	Ok(bytes)
}

fn open_read_write(path: &Path) -> anyhow::Result<File> {
	OpenOptions::new()
		.read(true)
		.write(true)
		.open(path)
		.with_context(|| format!("opening {} for writing", path.display()))
}

/// Copies `from` to the new file `to`, refusing to replace an existing file.
fn copy_new(from: &Path, to: &Path) -> anyhow::Result<()> {
	let mut target = OpenOptions::new()
		.write(true)
		.create_new(true)
		.open(to)
		.with_context(|| format!("creating {}", to.display()))?;
	let mut source = File::open(from).with_context(|| format!("opening {}", from.display()))?;
	std::io::copy(&mut source, &mut target).with_context(|| format!("copying to {}", to.display()))?;

	Ok(())
}

fn parse_put(argument: &str) -> Result<(String, PathBuf), String> {
	let (package_path, file) =
		argument.split_once('=').ok_or_else(|| format!("expected PACKAGE_PATH=FILE, not `{argument}`"))?;
	Ok((package_path.to_owned(), PathBuf::from(file)))
}

fn parse_move(argument: &str) -> Result<(String, String), String> {
	let (from, to) = argument.split_once('=').ok_or_else(|| format!("expected FROM=TO, not `{argument}`"))?;
	Ok((from.to_owned(), to.to_owned()))
}

fn parse_strong_key(argument: &str) -> Result<StrongKey, String> {
	Ok(match argument {
		"devkit" => StrongKey::Devkit,
		"retail" => StrongKey::Retail,
		path => StrongKey::File(PathBuf::from(path)),
	})
}

pub fn parse_hex_u32(argument: &str) -> Result<u32, String> {
	let digits = argument.strip_prefix("0x").or_else(|| argument.strip_prefix("0X")).unwrap_or(argument);
	u32::from_str_radix(digits, 16).map_err(|error| format!("`{argument}` is not a hexadecimal number: {error}"))
}
