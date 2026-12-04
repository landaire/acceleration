//! The CPU-bound steps of the tool, as plain functions that `tasks::offload` runs on a thread on
//! the desktop and in a Web Worker in the browser. Inputs and results are owned and serde.

use xex2::Xex2;
use xex2::writer::TargetMachine;

use super::info::Info;
use super::patch;
use super::patch::Machine;
use super::patch::PatchOptions;
use super::patch::Patched;
use super::update;

/// A file and what the views show of it, or why it does not parse.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Analyzed {
	pub bytes: Vec<u8>,
	pub info: Result<Info, String>,
}

pub fn analyze(bytes: Vec<u8>) -> Analyzed {
	let info =
		Xex2::parse(&bytes).map(|xex| Info::build(&bytes, &xex)).map_err(|error| error.current_context().to_string());

	Analyzed { bytes, info }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct PatchJob {
	pub data: Vec<u8>,
	pub options: PatchOptions,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub enum PatchResult {
	/// The patched file, analyzed for the views.
	Changed(Analyzed),
	Unchanged,
	Failed(String),
}

/// Patches a XEX and analyzes the result.
pub fn patch(job: PatchJob) -> PatchResult {
	match patch::apply(&job.data, &job.options) {
		Ok(Patched::Changed(bytes)) => PatchResult::Changed(analyze(bytes)),
		Ok(Patched::Unchanged) => PatchResult::Unchanged,
		Err(error) => PatchResult::Failed(error.current_context().to_string()),
	}
}

/// Patches a XEX for a batch, without analyzing it. `None` when the options change nothing.
pub fn patch_only(job: PatchJob) -> Result<Option<Vec<u8>>, String> {
	match patch::apply(&job.data, &job.options) {
		Ok(Patched::Changed(bytes)) => Ok(Some(bytes)),
		Ok(Patched::Unchanged) => Ok(None),
		Err(error) => Err(error.current_context().to_string()),
	}
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct ImagePatchJob {
	pub data: Vec<u8>,
	pub image_patch: Vec<u8>,
}

/// Applies a verified image patch to a XEX's basefile and analyzes the result.
pub fn image_patch(job: ImagePatchJob) -> PatchResult {
	match patch::apply_image_patch(&job.data, &job.image_patch) {
		Ok(bytes) => PatchResult::Changed(analyze(bytes)),
		Err(error) => PatchResult::Failed(error.current_context().to_string()),
	}
}

/// Applies a verified image patch for a batch, without analyzing the result.
pub fn image_patch_only(job: ImagePatchJob) -> Result<Vec<u8>, String> {
	patch::apply_image_patch(&job.data, &job.image_patch).map_err(|error| error.current_context().to_string())
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct MergeJob {
	pub base: Vec<u8>,
	pub patch: Vec<u8>,
}

/// Applies a delta patch to its base XEX and merges the result into a standalone XEX.
pub fn merge(job: MergeJob) -> Result<Vec<u8>, String> {
	update::apply(&job.base, &job.patch).map_err(|error| error.current_context().to_string())
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct BasefileJob {
	pub data: Vec<u8>,
	/// `None` checks the headers; a machine extracts unchecked with its master key.
	pub machine: Option<Machine>,
}

pub fn basefile(job: BasefileJob) -> Result<Vec<u8>, String> {
	let data = &job.data;
	let extracted = Xex2::parse(data).and_then(|xex| match job.machine {
		None => xex.extract_basefile(data),
		Some(Machine::Retail) => xex.extract_basefile_unchecked(data, TargetMachine::Retail),
		Some(Machine::Devkit) => xex.extract_basefile_unchecked(data, TargetMachine::Devkit),
	});

	extracted.map_err(|error| error.current_context().to_string())
}
