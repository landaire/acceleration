//! The CPU-bound steps of the tool, run off the UI thread through [`crate::tasks::offload`]:
//! checking a package's signature and hash tree, and rehashing and signing its staged changes.
//! Inputs and results are owned data, which cross to a Web Worker in the browser.

use serde::Deserialize;
use serde::Serialize;
use stfs::HashedBlock;
use stfs::SliceSource;
use stfs::StfsTimestamp;
use svod::SingleDataFile;
use xcontent::CommittedPackage;
use xcontent::HeaderImage;
use xcontent::Package;
use xcontent::PackageSigner;
use xcontent::XContentHeader;
use xcontent::xecrypt::ConsoleKind;
use xcontent::xecrypt::XContentVerification;
use xenon_io::MemorySource;
use xenon_io::SharedBytes;
use xenon_io::access::ReadWrite;

use crate::keys::KeyVaultChoice;
use crate::tools::xcontent::header::HeaderForm;
use crate::tools::xcontent::signing::FormatChoice;
use crate::tools::xcontent::signing::SignatureChoice;
use crate::tools::xcontent::signing::StrongKeyChoice;
use crate::tools::xcontent::signing::signer;

/// Offset of the metadata, whose hash from here to the end of the header is the content ID.
const METADATA_START: usize = 0x344;

/// A staged change to a package's file system, replayed by the commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FileOp {
	CreateDir { path: String },
	Write { path: String, contents: Vec<u8> },
	Rename { from: String, to: String },
	Remove { path: String },
}

/// The key a commit signs with.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignerSpec {
	pub signature: SignatureChoice,
	pub keyvault: KeyVaultChoice,
	pub strong: StrongKeyChoice,
}

/// The header fields the user changed: everything in `form` that differs from `base`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderEdit {
	pub form: HeaderForm,
	pub base: HeaderForm,
}

/// What an STFS commit starts from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StfsBase {
	/// The committed package.
	Existing(Vec<u8>),
	/// A new package, whose required fields are those of the edit's base form.
	New,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StfsCommitJob {
	pub base: StfsBase,
	pub ops: Vec<FileOp>,
	pub header: HeaderEdit,
	pub format: FormatChoice,
	pub compact: bool,
	pub signer: SignerSpec,
	/// Stamped on the entries the commit creates or changes.
	pub time_stamp: Option<u32>,
}

/// Where an SVOD commit writes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SvodFiles {
	/// To copies in memory of the header file and `Data0000`, which come back to be saved.
	Copy { header: Vec<u8>, data: Vec<u8> },
	/// To copies beside the files, which replace them once the commit succeeded. Desktop only.
	#[cfg(not(target_arch = "wasm32"))]
	InPlace { header: std::path::PathBuf, data: std::path::PathBuf },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SvodCommitJob {
	pub files: SvodFiles,
	pub ops: Vec<FileOp>,
	pub header: HeaderEdit,
	pub signer: SignerSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CommitJob {
	Stfs(StfsCommitJob),
	Svod(SvodCommitJob),
}

/// What a commit wrote.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitReport {
	pub content_id: [u8; 20],
	pub signature: SignatureChoice,
	/// The volume was laid out again, in another format or compacted.
	pub relaid_out: bool,
	pub output: CommitOutput,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CommitOutput {
	/// The new STFS package.
	Stfs(Vec<u8>),
	/// The new header file and `Data0000` of an SVOD package, to save.
	SvodCopy { header: Vec<u8>, data: Vec<u8> },
	/// The header file as written in place.
	#[cfg(not(target_arch = "wasm32"))]
	SvodInPlace { header: Vec<u8> },
}

/// Why a commit wrote nothing. Errors cross the worker boundary as their messages.
#[derive(Debug, Clone, thiserror::Error, Serialize, Deserialize)]
pub enum JobError {
	#[error("cannot sign as {signature}: {message}")]
	Signer { signature: String, message: String },
	#[error("{0}")]
	Header(String),
	#[error("{path}: {message}")]
	File { path: String, message: String },
	#[error("{0}")]
	Package(String),
	#[error("{0}")]
	Io(String),
}

/// Rehashes and signs the staged changes of a package.
pub fn commit(job: CommitJob) -> Result<CommitReport, JobError> {
	match job {
		CommitJob::Stfs(job) => commit_stfs(job),
		CommitJob::Svod(job) => commit_svod(job),
	}
}

fn package_error(error: impl std::fmt::Display) -> JobError {
	JobError::Package(error.to_string())
}

fn build_signer(spec: &SignerSpec) -> Result<PackageSigner, JobError> {
	signer(spec.signature, &spec.keyvault, &spec.strong)
		.map_err(|error| JobError::Signer { signature: spec.signature.label().to_owned(), message: error.to_string() })
}

fn apply_header(edit: &HeaderEdit, image: &mut HeaderImage) -> Result<(), JobError> {
	edit.form.apply(&edit.base, image).map_err(|error| JobError::Header(error.to_string()))
}

/// Replays `ops` on a file system through `apply`.
fn replay(ops: Vec<FileOp>, mut apply: impl FnMut(FileOp) -> Result<(), String>) -> Result<(), JobError> {
	for op in ops {
		let path = match &op {
			FileOp::CreateDir { path } | FileOp::Write { path, .. } | FileOp::Remove { path } => path.clone(),
			FileOp::Rename { from, .. } => from.clone(),
		};
		apply(op).map_err(|message| JobError::File { path, message })?;
	}

	Ok(())
}

fn commit_stfs(job: StfsCommitJob) -> Result<CommitReport, JobError> {
	let signer = build_signer(&job.signer)?;
	let (mut package, source) = match job.base {
		StfsBase::Existing(bytes) => {
			let package = Package::open_stfs(&SliceSource(bytes.as_slice())).map_err(package_error)?.into_writable();
			(package, MemorySource::growable(bytes))
		}
		StfsBase::New => {
			let required = job
				.header
				.base
				.required()
				.ok_or_else(|| JobError::Header("the new package has no title ID or display name".to_owned()))?;
			(Package::new(&required).map_err(package_error)?, MemorySource::growable(Vec::new()))
		}
	};

	package.filesystem_mut().set_time_stamp(job.time_stamp.map(StfsTimestamp));
	{
		let mut filesystem = package.filesystem_mut();
		replay(job.ops, |op| {
			let result = match op {
				FileOp::CreateDir { path } => filesystem.create_dir(&path),
				FileOp::Write { path, contents } => filesystem.write_file(&path, SharedBytes::from(contents)),
				FileOp::Rename { from, to } => filesystem.rename(&from, &to),
				FileOp::Remove { path } => filesystem.remove(&path),
			};
			result.map_err(|error| error.to_string())
		})?;
	}
	apply_header(&job.header, package.header_mut())?;
	package.set_format(job.format.choice());
	package.set_compact(job.compact);

	let committed = package.commit(&source, &signer).map_err(package_error)?;

	Ok(report(&committed, CommitOutput::Stfs(source.into_inner())))
}

fn report(committed: &CommittedPackage, output: CommitOutput) -> CommitReport {
	CommitReport {
		content_id: committed.content_id.0,
		signature: SignatureChoice::of(committed.signature_type),
		relaid_out: committed.relaid_out,
		output,
	}
}

fn commit_svod(job: SvodCommitJob) -> Result<CommitReport, JobError> {
	let signer = build_signer(&job.signer)?;
	match job.files {
		SvodFiles::Copy { header, data } => {
			let header_file = MemorySource::growable(header);
			let data_file = SingleDataFile(MemorySource::growable(data));
			let committed = commit_svod_to(&header_file, &data_file, job.ops, &job.header, &signer)?;
			let output =
				CommitOutput::SvodCopy { header: header_file.into_inner(), data: data_file.into_inner().into_inner() };
			Ok(report(&committed, output))
		}
		#[cfg(not(target_arch = "wasm32"))]
		SvodFiles::InPlace { header, data } => {
			// Committed into copies that replace the originals only once the commit succeeded.
			commit_to_copies([data.as_path(), header.as_path()], |[data_copy, header_copy]| {
				let open = |path: &std::path::Path| {
					std::fs::OpenOptions::new()
						.read(true)
						.write(true)
						.open(path)
						.map(xenon_io::FileSource::new)
						.map_err(|error| JobError::Io(format!("cannot open {} for writing: {error}", path.display())))
				};
				let committed = {
					let header_file = open(header_copy)?;
					let data_file = SingleDataFile(open(data_copy)?);
					commit_svod_to(&header_file, &data_file, job.ops, &job.header, &signer)?
				};
				let written = std::fs::read(header_copy).map_err(|error| JobError::Io(error.to_string()))?;
				Ok(report(&committed, CommitOutput::SvodInPlace { header: written }))
			})
		}
	}
}

/// Runs `commit` on copies of `files` made beside them, then replaces the originals with the
/// copies as one step (see [`replace_with_copies`]). When anything fails the originals are left
/// as they were and the copies are removed.
#[cfg(not(target_arch = "wasm32"))]
fn commit_to_copies<const N: usize, T>(
	files: [&std::path::Path; N],
	commit: impl FnOnce(&[std::path::PathBuf; N]) -> Result<T, JobError>,
) -> Result<T, JobError> {
	commit_to_copies_with(files, |from, to| std::fs::rename(from, to), commit)
}

/// [`commit_to_copies`] moving files with `rename`.
#[cfg(not(target_arch = "wasm32"))]
fn commit_to_copies_with<const N: usize, T>(
	files: [&std::path::Path; N],
	rename: impl Fn(&std::path::Path, &std::path::Path) -> std::io::Result<()>,
	commit: impl FnOnce(&[std::path::PathBuf; N]) -> Result<T, JobError>,
) -> Result<T, JobError> {
	let copies = files.map(|file| sibling(file, ".commit"));
	for (file, copy) in files.iter().zip(&copies) {
		if let Err(error) = std::fs::copy(file, copy) {
			remove_all(&copies);
			return Err(JobError::Io(format!("cannot copy {} to commit into: {error}", file.display())));
		}
	}

	let result = match commit(&copies) {
		Ok(result) => result,
		Err(error) => {
			remove_all(&copies);
			return Err(error);
		}
	};

	replace_with_copies(&files, &copies, &rename)?;

	Ok(result)
}

/// Moves every file to a `.old` backup, then every copy over its file, and removes the backups
/// once all of them are in. When a step fails, the backups that were made are moved back, so the
/// files never mix new and old contents; the copies are removed.
#[cfg(not(target_arch = "wasm32"))]
fn replace_with_copies(
	files: &[&std::path::Path],
	copies: &[std::path::PathBuf],
	rename: &impl Fn(&std::path::Path, &std::path::Path) -> std::io::Result<()>,
) -> Result<(), JobError> {
	let backups: Vec<std::path::PathBuf> = files.iter().map(|file| sibling(file, ".old")).collect();

	let restore = |count: usize, error: String| {
		let failures: Vec<String> = files[..count]
			.iter()
			.zip(&backups)
			.filter_map(|(file, backup)| {
				rename(backup, file)
					.err()
					.map(|error| format!("{} (kept as {}): {error}", file.display(), backup.display()))
			})
			.collect();
		remove_all(copies);
		if failures.is_empty() {
			JobError::Io(error)
		} else {
			JobError::Io(format!("{error}; cannot restore {}", failures.join(", ")))
		}
	};

	for (index, (file, backup)) in files.iter().zip(&backups).enumerate() {
		if let Err(error) = rename(file, backup) {
			return Err(restore(index, format!("cannot move {} aside: {error}", file.display())));
		}
	}
	for (file, copy) in files.iter().zip(copies) {
		if let Err(error) = rename(copy, file) {
			return Err(restore(files.len(), format!("cannot replace {}: {error}", file.display())));
		}
	}
	remove_all(&backups);

	Ok(())
}

/// `file` with `suffix` appended to its name.
#[cfg(not(target_arch = "wasm32"))]
fn sibling(file: &std::path::Path, suffix: &str) -> std::path::PathBuf {
	let mut name = file.file_name().unwrap_or_default().to_owned();
	name.push(suffix);
	file.with_file_name(name)
}

#[cfg(not(target_arch = "wasm32"))]
fn remove_all(files: &[std::path::PathBuf]) {
	for file in files {
		let _ = std::fs::remove_file(file);
	}
}

/// Commits the replayed changes of the SVOD package in `header_file` and `data_file` in place.
fn commit_svod_to<H, D>(
	header_file: &H,
	data_file: &SingleDataFile<D>,
	ops: Vec<FileOp>,
	edit: &HeaderEdit,
	signer: &PackageSigner,
) -> Result<CommittedPackage, JobError>
where
	H: xenon_io::ReadAt + xenon_io::WriteAt,
	D: xenon_io::ReadAt + xenon_io::WriteAt,
{
	let mut package: Package<xcontent::Svod, ReadWrite> =
		Package::open_svod(header_file, data_file).map_err(package_error)?.into_writable();
	{
		let mut filesystem = package.filesystem_mut();
		replay(ops, |op| {
			let result = match op {
				FileOp::CreateDir { path } => filesystem.create_dir(&path),
				FileOp::Write { path, contents } => filesystem.write_file(&path, SharedBytes::from(contents)),
				FileOp::Rename { from, to } => filesystem.rename(&from, &to),
				FileOp::Remove { path } => filesystem.remove(&path),
			};
			result.map_err(|error| error.to_string())
		})?;
	}
	apply_header(edit, package.header_mut())?;
	package.commit(header_file, data_file, signer).map_err(package_error)
}

/// The package to check: the whole STFS package, or the header file of an SVOD package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeJob {
	pub package: Vec<u8>,
	pub stfs: bool,
}

/// What checking a committed package found.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
	pub signature: SignatureCheck,
	/// The content ID is the hash of the metadata.
	pub content_id_valid: bool,
	/// The hash the signature covers.
	pub header_hash: [u8; 20],
	pub stfs: Option<StfsReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SignatureCheck {
	/// A LIVE or PIRS signature that the retail or the devkit key verifies.
	Strong {
		retail: bool,
	},
	/// A CON signature: the certificate and the signature are checked separately.
	Console {
		certificate: String,
		certificate_valid: bool,
		signature: Result<(), String>,
	},
	Invalid(String),
}

/// Where the committed files of an STFS volume lie, and what its hash tree scan found.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StfsReport {
	/// By path.
	pub files: Vec<ChainReport>,
	pub scan: Result<ScanReport, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainReport {
	pub path: String,
	pub len: u64,
	pub blocks: Result<Vec<u32>, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
	pub tables: usize,
	pub data_blocks: usize,
	pub mismatches: Vec<MismatchReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MismatchReport {
	pub block: String,
	pub address: u64,
}

/// Checks the signature and content ID of a package, and for STFS follows every file's chain
/// and scans the hash tree.
pub fn analyze(job: AnalyzeJob) -> Result<AnalysisReport, JobError> {
	let header = XContentHeader::parse(&job.package).map_err(package_error)?;
	let header_hash = header.header_hash(&job.package);
	let signature =
		match xcontent::xecrypt::verify_xcontent_signature(header.signature_type, &header.key_material, &header_hash) {
			Ok(XContentVerification::Strong(kind)) => SignatureCheck::Strong { retail: kind == ConsoleKind::Retail },
			Ok(XContentVerification::Console(verification)) => SignatureCheck::Console {
				certificate: verification.certificate.to_string(),
				certificate_valid: verification.certificate.is_verified(),
				signature: verification.signature.map_err(|error| error.to_string()),
			},
			Err(error) => SignatureCheck::Invalid(error.to_string()),
		};
	let end = header.data_start_offset().min(job.package.len());
	let content_id_valid = job
		.package
		.get(METADATA_START..end)
		.is_some_and(|metadata| stfs::hash_block(metadata).0 == header.content_id.0);

	let stfs = match job.stfs {
		true => Some(stfs_report(&job.package)?),
		false => None,
	};

	Ok(AnalysisReport { signature, content_id_valid, header_hash, stfs })
}

fn stfs_report(bytes: &[u8]) -> Result<StfsReport, JobError> {
	let source = SliceSource(bytes);
	let package = Package::open_stfs(&source).map_err(package_error)?;
	let filesystem = package.filesystem();

	let mut paths = filesystem.files();
	paths.sort();
	let files = paths
		.into_iter()
		.map(|path| {
			let len = filesystem.metadata(&path).map_or(0, |metadata| metadata.len);
			let blocks = filesystem
				.file_blocks(&source, &path)
				.map(|blocks| blocks.into_iter().map(|block| block.0 as u32).collect())
				.map_err(|error| error.to_string());
			ChainReport { path, len, blocks }
		})
		.collect();

	let scan = filesystem
		.scan(&source)
		.map(|scan| {
			let (summary, mismatches) = scan.into_parts();
			ScanReport {
				tables: summary.tables,
				data_blocks: summary.data_blocks,
				mismatches: mismatches
					.into_iter()
					.map(|mismatch| MismatchReport {
						block: match mismatch.hashed {
							HashedBlock::Data { block } => format!("Data block {block:06X}"),
							HashedBlock::Table { level, index } => format!("L{} table {index:X}", level as usize),
						},
						address: mismatch.address as u64,
					})
					.collect(),
			}
		})
		.map_err(|error| error.to_string());

	Ok(StfsReport { files, scan })
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Cargo and Buck2 set CARGO_MANIFEST_DIR when they run a test; Buck2 sets it relative to
	/// the project root, where its tests run, so the compile-time value does not serve.
	fn fixture(name: &str) -> Vec<u8> {
		let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("the test runner sets CARGO_MANIFEST_DIR");
		let path = std::path::Path::new(&manifest_dir).join("../xcontent/tests/fixtures").join(name);
		std::fs::read(&path).unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
	}

	/// A console save edited, resigned as CON with the bundled keyvault and checked again, as
	/// the tab does it.
	#[test]
	fn con_resign_with_the_bundled_keyvault_verifies() {
		let input = fixture("con_a.bin");
		let base = HeaderForm::from_header(&XContentHeader::parse(&input).unwrap());
		let mut form = base.clone();
		form.title_name = "Resigned".to_owned();
		form.null_ids();
		let job = CommitJob::Stfs(StfsCommitJob {
			base: StfsBase::Existing(input),
			ops: vec![
				FileOp::CreateDir { path: "notes".to_owned() },
				FileOp::Write { path: "notes/a.txt".to_owned(), contents: b"hello".to_vec() },
			],
			header: HeaderEdit { form, base },
			format: FormatChoice::Auto,
			compact: false,
			signer: SignerSpec {
				signature: SignatureChoice::Con,
				keyvault: KeyVaultChoice::Bundled,
				strong: StrongKeyChoice::Devkit,
			},
			time_stamp: None,
		});

		let report = commit(job).unwrap();
		let CommitOutput::Stfs(output) = report.output else {
			panic!("an STFS commit returns the package");
		};
		let analysis = analyze(AnalyzeJob { package: output.clone(), stfs: true }).unwrap();

		assert!(
			matches!(analysis.signature, SignatureCheck::Console { signature: Ok(()), .. }),
			"{:?}",
			analysis.signature
		);
		assert!(analysis.content_id_valid);
		let stfs = analysis.stfs.unwrap();
		assert!(stfs.scan.unwrap().mismatches.is_empty());
		assert!(stfs.files.iter().any(|file| file.path == "notes/a.txt" && file.len == 5));
		let header = XContentHeader::parse(&output).unwrap();
		assert_eq!(header.metadata.title_name, "Resigned");
		assert_eq!(header.metadata.console_id.0, [0; 5]);
		assert_eq!(header.content_id.0, report.content_id);
	}

	/// A fresh directory holding `data` and `header` files.
	#[cfg(not(target_arch = "wasm32"))]
	fn package_files(test: &str) -> (std::path::PathBuf, std::path::PathBuf) {
		let dir = std::env::temp_dir().join(format!("acceleration-xcontent-{test}-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let data = dir.join("Data0000");
		let header = dir.join("header");
		std::fs::write(&data, b"old data").unwrap();
		std::fs::write(&header, b"old header").unwrap();
		(data, header)
	}

	#[cfg(not(target_arch = "wasm32"))]
	#[test]
	fn a_failed_svod_commit_leaves_the_files_untouched() {
		let (data, header) = package_files("failed");

		let result: Result<(), JobError> = commit_to_copies([data.as_path(), header.as_path()], |[data_copy, _]| {
			std::fs::write(data_copy, b"half written").unwrap();
			Err(JobError::Io("disk full".to_owned()))
		});

		assert!(matches!(result, Err(JobError::Io(message)) if message == "disk full"));
		assert_eq!(std::fs::read(&data).unwrap(), b"old data");
		assert_eq!(std::fs::read(&header).unwrap(), b"old header");
		assert_eq!(std::fs::read_dir(data.parent().unwrap()).unwrap().count(), 2, "the copies are removed");
		std::fs::remove_dir_all(data.parent().unwrap()).unwrap();
	}

	#[cfg(not(target_arch = "wasm32"))]
	#[test]
	fn a_successful_svod_commit_replaces_both_files() {
		let (data, header) = package_files("succeeded");

		commit_to_copies([data.as_path(), header.as_path()], |[data_copy, header_copy]| {
			assert_eq!(std::fs::read(data_copy).unwrap(), b"old data");
			std::fs::write(data_copy, b"new data").unwrap();
			std::fs::write(header_copy, b"new header").unwrap();
			Ok(())
		})
		.unwrap();

		assert_eq!(std::fs::read(&data).unwrap(), b"new data");
		assert_eq!(std::fs::read(&header).unwrap(), b"new header");
		assert_eq!(std::fs::read_dir(data.parent().unwrap()).unwrap().count(), 2);
		std::fs::remove_dir_all(data.parent().unwrap()).unwrap();
	}

	#[cfg(not(target_arch = "wasm32"))]
	#[test]
	fn a_failed_header_replacement_restores_the_old_data_file() {
		let (data, header) = package_files("rollback");
		let renames = std::cell::Cell::new(0);
		// Both originals move aside, the new data file moves in, then the header fails.
		let rename = |from: &std::path::Path, to: &std::path::Path| {
			renames.set(renames.get() + 1);
			match renames.get() {
				4 => Err(std::io::Error::other("device removed")),
				_ => std::fs::rename(from, to),
			}
		};

		let result = commit_to_copies_with([data.as_path(), header.as_path()], rename, |[data_copy, header_copy]| {
			std::fs::write(data_copy, b"new data").unwrap();
			std::fs::write(header_copy, b"new header").unwrap();
			Ok(())
		});

		assert!(
			matches!(&result, Err(JobError::Io(message)) if message.contains("device removed") && !message.contains("cannot restore")),
			"{result:?}"
		);
		assert_eq!(std::fs::read(&data).unwrap(), b"old data");
		assert_eq!(std::fs::read(&header).unwrap(), b"old header");
		assert_eq!(std::fs::read_dir(data.parent().unwrap()).unwrap().count(), 2, "no copies or backups are left");
		std::fs::remove_dir_all(data.parent().unwrap()).unwrap();
	}
}
