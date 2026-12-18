//! The documents of the shadowboot tool: the base image, the inputs that replace parts of it, and
//! the build. Decompressing SE and compiling run off the UI thread through
//! [`crate::tasks::offload`], so their inputs and results are plain serializable data.

use std::io;
use std::ops::Range;
use std::sync::Arc;

use serde::Deserialize;
use serde::Serialize;
use sfcx::BootRegion;
use sfcx::BootStage;
use sfcx::ChainKind;
use sfcx::Checked;
use sfcx::FlashImage;
use sfcx::FormatSelection;
use sfcx::ImageFormat;
use sfcx::IntegrityPolicy;
use sfcx::StageName;
use sfcx::StageRole;
use shadowboot::BootInput;
use shadowboot::BuildOptions;
use shadowboot::Copyright;
use shadowboot::LayerInputs;
use shadowboot::LoaderSizeLimit;
use shadowboot::Payload;

use crate::io::FileHandle;
use crate::tasks::OffloadError;
use crate::tasks::Progress;
use crate::tasks::offloaded;

/// The name under which the devkit kernel loads a shadowboot image from the HDD root.
pub const CONSOLE_FILE_NAME: &str = "xboxromw2d.bin";

/// The copyright text of the flash header, NUL-terminated.
const COPYRIGHT_FIELD: Range<usize> = 0x10..0x60;

/// An error raised by the compiler in a worker, which reaches the UI as its message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{message}")]
pub struct CompilerError {
	message: String,
}

impl CompilerError {
	fn new(error: impl std::fmt::Display) -> Self {
		Self { message: error.to_string() }
	}
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
	#[error("cannot read {name}: {source}")]
	Read {
		name: String,
		#[source]
		source: io::Error,
	},
	#[error("{name}: {source}")]
	Flash {
		name: String,
		#[source]
		source: sfcx::SfcxError,
	},
	#[error("{name}: {source}")]
	Integrity {
		name: String,
		#[source]
		source: sfcx::IntegrityError,
	},
	#[error("{name} has no {role} stage")]
	MissingStage { name: String, role: StageRole },
	#[error("{name}: {source}")]
	Payload {
		name: String,
		#[source]
		source: CompilerError,
	},
	#[error("{name} is empty")]
	Empty { name: String },
	#[error("{name} is not a stage of the base chain, hypervisor.bin or xboxkrnl.exe")]
	Unrecognized { name: String },
	#[error("{name}: {source}")]
	Worker {
		name: String,
		#[source]
		source: OffloadError,
	},
}

#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
pub enum BuildError {
	#[error(transparent)]
	Compile(CompilerError),
	#[error("{} integrity checks failed", warnings.len())]
	Integrity { warnings: Vec<String> },
}

/// The decompressed SE of a base and the failed checks of its SD.
pub struct BasePayload {
	pub payload: Payload,
	pub warnings: Vec<String>,
}

/// The image a build starts from: a flash image or a shadowboot image.
pub struct Base {
	file: FileHandle,
	image: FlashImage,
	bytes: Arc<[u8]>,
	flash_warnings: Vec<String>,
	payload: Result<BasePayload, CompilerError>,
}

impl Base {
	pub fn file(&self) -> &FileHandle {
		&self.file
	}

	pub fn format(&self) -> ImageFormat {
		self.image.format()
	}

	pub fn region(&self) -> BootRegion<'_> {
		self.image.boot_region()
	}

	/// The boot region, which is what a build writes.
	pub fn bytes(&self) -> &Arc<[u8]> {
		&self.bytes
	}

	/// Failed integrity checks of the flash, such as ECC mismatches in a raw image.
	pub fn flash_warnings(&self) -> &[String] {
		&self.flash_warnings
	}

	/// The decompressed SE and the checks of the base SD, or why there is none.
	pub fn payload(&self) -> Result<&BasePayload, &CompilerError> {
		self.payload.as_ref()
	}

	pub fn kind(&self) -> ChainKind {
		self.region().chain().kind()
	}

	/// The copyright text of the flash header, or `None` when it is empty.
	pub fn copyright(&self) -> Option<String> {
		let field = self.bytes.get(COPYRIGHT_FIELD)?;

		// Latin-1 bytes are the first 256 code points.
		let text: String = field.iter().take_while(|byte| **byte != 0).map(|byte| char::from(*byte)).collect();
		(!text.is_empty()).then_some(text)
	}

	/// The inputs a layer can supply for this base: its stages in flash order, then the
	/// hypervisor and kernel of a devkit chain.
	pub fn inputs(&self) -> Vec<BootInput> {
		let region = self.region();
		let mut inputs: Vec<BootInput> = region.chain().stages().map(|(role, _)| BootInput::Stage(role)).collect();
		if region.chain().kind() == ChainKind::Devkit {
			inputs.extend([BootInput::Hypervisor, BootInput::Kernel]);
		}

		inputs
	}

	pub fn stage(&self, role: StageRole) -> Option<BootStage> {
		self.region().chain().stage(role)
	}

	/// Where the base stage of `role` lies in the boot region.
	pub fn stage_range(&self, role: StageRole) -> Option<Range<u64>> {
		let stage = self.stage(role)?;
		let start = stage.offset().get() as u64;

		Some(start..start + stage.size().get() as u64)
	}

	/// The base's own bytes of `input`.
	pub fn input_bytes(&self, input: BootInput) -> Option<&[u8]> {
		match input {
			BootInput::Stage(role) => {
				let range = self.stage_range(role)?;
				Some(&self.bytes[range.start as usize..range.end as usize])
			}
			BootInput::Hypervisor => self.payload.as_ref().ok().map(|base| base.payload.hypervisor()),
			BootInput::Kernel => self.payload.as_ref().ok().map(|base| base.payload.kernel()),
		}
	}

	/// The stage names of the base chain, to tell which role a stage file takes.
	pub fn stage_names(&self) -> Vec<(StageRole, StageName)> {
		self.region().chain().stages().map(|(role, stage)| (role, stage.name())).collect()
	}
}

/// Bytes that replace an input of the base, and where they came from.
#[derive(Clone)]
pub struct Input {
	pub source: String,
	pub bytes: Arc<[u8]>,
}

impl AsRef<[u8]> for Input {
	fn as_ref(&self) -> &[u8] {
		&self.bytes
	}
}

pub struct LoadedInput {
	pub input: BootInput,
	pub data: Input,
}

/// The parsed header of an input: the 16-byte loader header that stages and the hypervisor
/// start with. The kernel is a PE image without one.
pub fn input_header(input: BootInput, bytes: &[u8]) -> Option<Result<BootStage, sfcx::ParseError>> {
	match input {
		BootInput::Stage(_) | BootInput::Hypervisor => Some(BootStage::parse(bytes)),
		BootInput::Kernel => None,
	}
}

async fn open_flash(file: &FileHandle, format: FormatSelection) -> Result<Checked<FlashImage>, LoadError> {
	let name = file.name();
	let len = file.len().map_err(|source| LoadError::Read { name: name.clone(), source })?;
	let reader = file.reader().map_err(|source| LoadError::Read { name: name.clone(), source })?;

	FlashImage::open_async(&reader, len, format).await.map_err(|source| LoadError::Flash { name, source })
}

fn policy(strict: bool) -> IntegrityPolicy {
	if strict { IntegrityPolicy::Deny } else { IntegrityPolicy::Ignore }
}

/// The decompressed SE of a boot region and the failed checks of its SD, as they cross from a
/// worker.
#[derive(Serialize, Deserialize)]
struct Extracted {
	payload: Vec<u8>,
	warnings: Vec<String>,
}

/// Decompresses the SE of the boot region `region`. Runs in a worker.
fn extract(region: Vec<u8>) -> Result<Extracted, CompilerError> {
	let region = BootRegion::parse(&region).map_err(CompilerError::new)?;
	let report = shadowboot::payload(&region, false).map_err(CompilerError::new)?;
	let warnings = report.warnings.iter().map(ToString::to_string).collect();

	Ok(Extracted { payload: report.payload.into_bytes(), warnings })
}

/// The SE payload of the boot region `region`, decompressed in a worker.
async fn extract_payload(name: &str, region: &[u8]) -> Result<Result<BasePayload, CompilerError>, LoadError> {
	let extracted = offloaded(region.to_vec(), extract)
		.await
		.map_err(|source| LoadError::Worker { name: name.to_owned(), source })?;

	Ok(extracted.and_then(|extracted| {
		let payload = Payload::parse(extracted.payload).map_err(CompilerError::new)?;
		Ok(BasePayload { payload, warnings: extracted.warnings })
	}))
}

/// Opens `file` as a base. With `strict`, a failed integrity check of the flash is an error.
pub async fn load_base(
	file: FileHandle,
	format: FormatSelection,
	strict: bool,
	progress: Progress,
) -> Result<Base, LoadError> {
	progress.set_status("Reading boot chain");
	let name = file.name();
	let checked = open_flash(&file, format).await?;
	let flash_warnings = checked.warnings().iter().map(ToString::to_string).collect();
	let image =
		checked.resolve(policy(strict)).map_err(|source| LoadError::Integrity { name: name.clone(), source })?;
	let bytes: Arc<[u8]> = Arc::from(image.boot_region().bytes());

	progress.set_status("Decompressing SE");
	let payload = extract_payload(&name, &bytes).await?;

	Ok(Base { file, image, bytes, flash_warnings, payload })
}

/// Reads a file that replaces `target`, or the input that its name or header names: a layer
/// file name such as `sd.bin` or `xboxkrnl.exe`, a PE image as the kernel, or a stage whose name
/// only one stage of `chain` has.
pub async fn load_input_file(
	file: FileHandle,
	target: Option<BootInput>,
	chain: Vec<(StageRole, StageName)>,
) -> Result<LoadedInput, LoadError> {
	let name = file.name();
	let bytes = file.read_all().await.map_err(|source| LoadError::Read { name: name.clone(), source })?;
	if bytes.is_empty() {
		return Err(LoadError::Empty { name });
	}
	let Some(input) = target.or_else(|| identify(&name, &bytes, &chain)) else {
		return Err(LoadError::Unrecognized { name });
	};

	Ok(LoadedInput { input, data: Input { source: name, bytes: bytes.into() } })
}

fn identify(name: &str, bytes: &[u8], chain: &[(StageRole, StageName)]) -> Option<BootInput> {
	if let Some(input) = BootInput::from_file_name(&name.to_ascii_lowercase()) {
		return Some(input);
	}
	if bytes.starts_with(b"MZ") {
		return Some(BootInput::Kernel);
	}

	let stage = BootStage::parse(bytes).ok()?;
	let mut roles = chain.iter().filter(|(_, candidate)| *candidate == stage.name());
	let (role, _) = roles.next()?;
	if roles.next().is_some() {
		return None;
	}

	Some(BootInput::Stage(*role))
}

/// Takes `input` from the flash or shadowboot image `file`: the stage of the same role, or the
/// hypervisor or kernel of its SE.
pub async fn load_input_from_image(
	file: FileHandle,
	input: BootInput,
	format: FormatSelection,
	strict: bool,
) -> Result<LoadedInput, LoadError> {
	let name = file.name();
	let image = open_flash(&file, format)
		.await?
		.resolve(policy(strict))
		.map_err(|source| LoadError::Integrity { name: name.clone(), source })?;
	let region = image.boot_region();
	let bytes = match input {
		BootInput::Stage(role) => {
			let Some(stage) = region.chain().stage(role) else {
				return Err(LoadError::MissingStage { name, role });
			};
			Arc::from(region.boot_stage_data(&stage))
		}
		BootInput::Hypervisor | BootInput::Kernel => {
			let base = extract_payload(&name, region.bytes())
				.await?
				.map_err(|source| LoadError::Payload { name: name.clone(), source })?;
			match input {
				BootInput::Hypervisor => Arc::from(base.payload.hypervisor()),
				_ => Arc::from(base.payload.kernel()),
			}
		}
	};

	Ok(LoadedInput { input, data: Input { source: format!("{input} of {name}"), bytes } })
}

/// A build as it crosses to a worker: the base boot region, the inputs by their layer file
/// names, and the options.
#[derive(Serialize, Deserialize)]
pub struct BuildJob {
	pub region: Vec<u8>,
	pub inputs: Vec<(String, Vec<u8>)>,
	pub rebuild_se: bool,
	pub bind: bool,
	pub copyright: Option<String>,
	pub ignore_retail_checks: bool,
	pub strict: bool,
}

/// What the compiler reports about a build.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildSummary {
	pub replaced_boot_stages: usize,
	pub rebuilt_se: bool,
	pub updated_sd_signature: bool,
	pub binding: String,
	pub warnings: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub struct BuildOutput {
	pub image: Vec<u8>,
	pub summary: BuildSummary,
}

/// Compiles `job` as the CLI does: with `strict`, a failed integrity check is an error. Runs in a
/// worker.
pub fn build(job: BuildJob) -> Result<BuildOutput, BuildError> {
	let region = BootRegion::parse(&job.region).map_err(|error| BuildError::Compile(CompilerError::new(error)))?;
	let mut inputs = LayerInputs::new();
	for (name, bytes) in job.inputs {
		let input = BootInput::from_file_name(&name).expect("inputs cross under their layer file names");
		inputs.insert(input, bytes);
	}
	let copyright = job
		.copyright
		.as_deref()
		.map(str::parse::<Copyright>)
		.transpose()
		.map_err(|error| BuildError::Compile(CompilerError::new(error)))?;
	let options = BuildOptions {
		rebuild_se: job.rebuild_se,
		bind: job.bind,
		copyright,
		ignore_retail_checks: job.ignore_retail_checks,
		loader_size_limit: LoaderSizeLimit::DEVKIT_KERNEL,
	};

	let build = inputs.build(&region, &options).map_err(|error| BuildError::Compile(CompilerError::new(error)))?;
	let warnings: Vec<String> = build.report.warnings.iter().map(ToString::to_string).collect();
	if job.strict && !warnings.is_empty() {
		return Err(BuildError::Integrity { warnings });
	}

	let summary = BuildSummary {
		replaced_boot_stages: build.report.replaced_boot_stages,
		rebuilt_se: build.report.rebuilt_se,
		updated_sd_signature: build.report.updated_sd_signature,
		binding: build.report.binding.to_string(),
		warnings,
	};

	Ok(BuildOutput { image: build.image, summary })
}
