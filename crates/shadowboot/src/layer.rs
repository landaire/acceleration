//! A layer's boot inputs as a front end collects them: from the files of a layer directory, or
//! from buffers. Every front end compiles through [`LayerInputs::compile`], so the same inputs
//! give the same image.

use std::fmt;

use sfcx::BootRegion;
use sfcx::ChainKind;
use sfcx::StageRole;

use crate::BootLayer;
use crate::BuildReport;
use crate::ChainLayout;
use crate::Copyright;
use crate::DevkitOperation;
use crate::Error;
use crate::Payload;
use crate::SE_ALIGNMENT;
use crate::retail;
use crate::se::HYPERVISOR_SIZE_FIELD;

/// A boot input of a layer, named by its file in the layer's `boot` directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BootInput {
	/// A complete encrypted stage, named by its role in lower case, such as `sb.bin` or
	/// `cb_a.bin`.
	Stage(StageRole),
	/// `hypervisor.bin`: the plaintext hypervisor, the size of the base hypervisor.
	Hypervisor,
	/// `xboxkrnl.exe`: the plaintext kernel image, the size of the base kernel.
	Kernel,
}

impl BootInput {
	const HYPERVISOR_FILE: &str = "hypervisor.bin";
	const KERNEL_FILE: &str = "xboxkrnl.exe";

	/// The input that a file of a layer's `boot` directory supplies, matched exactly as the
	/// compiler names them.
	pub fn from_file_name(name: &str) -> Option<Self> {
		match name {
			Self::HYPERVISOR_FILE => Some(Self::Hypervisor),
			Self::KERNEL_FILE => Some(Self::Kernel),
			_ => {
				let stem = name.strip_suffix(".bin")?;
				StageRole::ALL.into_iter().find(|role| role.label().to_ascii_lowercase() == stem).map(Self::Stage)
			}
		}
	}

	/// The name of the file that supplies this input in a layer's `boot` directory.
	pub fn file_name(self) -> String {
		match self {
			Self::Stage(role) => format!("{}.bin", role.label().to_ascii_lowercase()),
			Self::Hypervisor => Self::HYPERVISOR_FILE.to_owned(),
			Self::Kernel => Self::KERNEL_FILE.to_owned(),
		}
	}
}

impl fmt::Display for BootInput {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Stage(role) => formatter.write_str(role.label()),
			Self::Hypervisor => formatter.write_str("hypervisor"),
			Self::Kernel => formatter.write_str("kernel"),
		}
	}
}

/// The compiler options that are not boot inputs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildOptions {
	/// Recompress the base SE payload even when no component bytes change.
	pub rebuild_se: bool,
	/// Keep the console binding of the written SB.
	pub bind: bool,
	/// Replace the copyright text of the flash header; `None` keeps the base's text.
	pub copyright: Option<Copyright>,
	/// Accept a retail base with a warning, for the changes that need no stage keys.
	pub ignore_retail_checks: bool,
}

/// A compiled image and where its stages lie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
	pub image: Vec<u8>,
	pub report: BuildReport,
	pub layout: ChainLayout,
}

/// The boot inputs of a layer, each held as `T`, such as a mapped file or a buffer. A stage
/// is supplied at most once per role.
#[derive(Debug, Clone)]
pub struct LayerInputs<T> {
	stages: Vec<(StageRole, T)>,
	hypervisor: Option<T>,
	kernel: Option<T>,
}

impl<T> Default for LayerInputs<T> {
	fn default() -> Self {
		Self { stages: Vec::new(), hypervisor: None, kernel: None }
	}
}

impl<T> LayerInputs<T>
where
	T: AsRef<[u8]>,
{
	pub fn new() -> Self {
		Self::default()
	}

	/// Supplies `input`, returning the bytes it replaces.
	pub fn insert(&mut self, input: BootInput, bytes: T) -> Option<T> {
		match input {
			BootInput::Stage(role) => {
				if let Some((_, existing)) = self.stages.iter_mut().find(|(candidate, _)| *candidate == role) {
					return Some(std::mem::replace(existing, bytes));
				}
				self.stages.push((role, bytes));
				None
			}
			BootInput::Hypervisor => self.hypervisor.replace(bytes),
			BootInput::Kernel => self.kernel.replace(bytes),
		}
	}

	pub fn remove(&mut self, input: BootInput) -> Option<T> {
		match input {
			BootInput::Stage(role) => {
				let index = self.stages.iter().position(|(candidate, _)| *candidate == role)?;
				Some(self.stages.remove(index).1)
			}
			BootInput::Hypervisor => self.hypervisor.take(),
			BootInput::Kernel => self.kernel.take(),
		}
	}

	pub fn get(&self, input: BootInput) -> Option<&T> {
		match input {
			BootInput::Stage(role) => {
				self.stages.iter().find_map(|(candidate, bytes)| (*candidate == role).then_some(bytes))
			}
			BootInput::Hypervisor => self.hypervisor.as_ref(),
			BootInput::Kernel => self.kernel.as_ref(),
		}
	}

	pub fn is_empty(&self) -> bool {
		self.stages.is_empty() && self.hypervisor.is_none() && self.kernel.is_none()
	}

	/// The supplied inputs, stages first in the order they were supplied.
	pub fn iter(&self) -> impl Iterator<Item = (BootInput, &T)> {
		let stages = self.stages.iter().map(|(role, bytes)| (BootInput::Stage(*role), bytes));
		let hypervisor = self.hypervisor.iter().map(|bytes| (BootInput::Hypervisor, bytes));
		let kernel = self.kernel.iter().map(|bytes| (BootInput::Kernel, bytes));

		stages.chain(hypervisor).chain(kernel)
	}

	/// Compiles `region` with these inputs into `output`, which must be
	/// [`crate::output_size`] bytes long.
	pub fn compile(
		&self,
		region: &BootRegion<'_>,
		output: &mut [u8],
		options: &BuildOptions,
	) -> Result<BuildReport, Error> {
		let stages: Vec<(StageRole, &[u8])> = self.stages.iter().map(|(role, bytes)| (*role, bytes.as_ref())).collect();
		let layer = BootLayer {
			stages: &stages,
			hypervisor: self.hypervisor.as_ref().map(AsRef::as_ref),
			kernel: self.kernel.as_ref().map(AsRef::as_ref),
			rebuild_se: options.rebuild_se,
			bind: options.bind,
			copyright: options.copyright.as_ref(),
			ignore_retail_checks: options.ignore_retail_checks,
		};

		crate::compile(region, output, &layer)
	}

	/// Compiles `region` with these inputs into a new image.
	pub fn build(&self, region: &BootRegion<'_>, options: &BuildOptions) -> Result<Build, Error> {
		let mut image = vec![0u8; crate::output_size(region)?];
		let report = self.compile(region, &mut image, options)?;
		let compiled = BootRegion::parse(&image).map_err(|source| Error::OutputChainUnparsable { source })?;
		let layout = ChainLayout::of(&compiled);

		Ok(Build { image, report, layout })
	}
}

/// Checks `bytes` on its own as the boot input `input` for the base `region`, as [`crate::compile`]
/// checks it: a stage of the base chain that keeps the base stage's name, declares its own size,
/// and ends on a 16-byte boundary unless it is the base stage; a hypervisor or kernel the size of
/// the one in the base `payload`, when the base payload decodes. Checks that involve several
/// inputs, such as key dependencies between stages, are left to the compiler.
pub fn check_input(
	region: &BootRegion<'_>,
	payload: Option<&Payload>,
	input: BootInput,
	bytes: &[u8],
) -> Result<(), Error> {
	let kind = region.chain().kind();
	let role = match (input, kind) {
		(BootInput::Stage(role), _) => role,
		(BootInput::Hypervisor, ChainKind::Retail) => {
			return Err(Error::RequiresDevkitChain { operation: DevkitOperation::ReplaceHypervisor });
		}
		(BootInput::Kernel, ChainKind::Retail) => {
			return Err(Error::RequiresDevkitChain { operation: DevkitOperation::ReplaceKernel });
		}
		(BootInput::Hypervisor, ChainKind::Devkit) => {
			return payload.map_or(Ok(()), |payload| check_hypervisor(payload, bytes));
		}
		(BootInput::Kernel, ChainKind::Devkit) => {
			return payload.map_or(Ok(()), |payload| {
				crate::validate_component_size("kernel", payload.kernel().len(), bytes.len())
			});
		}
	};

	let Some(stage) = region.chain().stage(role) else {
		return Err(Error::LayerStageNotInChain { stage: role, kind });
	};
	let base = region.boot_stage_data(&stage);
	match kind {
		ChainKind::Devkit => crate::validate_boot_stage(stage.name(), bytes)?,
		ChainKind::Retail => {
			retail::validate_stage(role, stage.name(), bytes)?;
			if matches!(role, StageRole::Cb | StageRole::CbA) {
				retail::keep_chain_shape(base, bytes)?;
			}
		}
	}
	if bytes != base && !bytes.len().is_multiple_of(SE_ALIGNMENT) {
		return Err(Error::UnalignedBootStage { stage: stage.name(), size: bytes.len() });
	}

	Ok(())
}

/// A replacement hypervisor must have the size of the base's and declare it in its header, where
/// the compiler splits the payload.
fn check_hypervisor(payload: &Payload, bytes: &[u8]) -> Result<(), Error> {
	let expected = payload.hypervisor().len();
	crate::validate_component_size("hypervisor", expected, bytes.len())?;
	// The base hypervisor declares its size in this field, so one of its size holds it too.
	let field = &bytes[HYPERVISOR_SIZE_FIELD];
	let declared = u32::from_be_bytes(field.try_into().expect("fixed hypervisor size field")) as usize;
	if declared != expected {
		return Err(Error::HypervisorDeclaredSize { declared, expected });
	}

	Ok(())
}
