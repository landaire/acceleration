//! The files of an update and the work on them that runs offloaded: checking an executable when
//! it is chosen, and building the package.

use std::sync::Arc;

use stfs::StfsTimestamp;
use title_update::Executable;
use title_update::ExecutableName;
use title_update::ModuleUpdate;
use title_update::Role;
use title_update::TitleUpdateOptions;
use title_update::UpdateNumber;
use xcontent::xecrypt::ConsoleKind;
use xcontent::xecrypt::StrongSigningKey;
use xenon_types::Version;
use xex2::Xex2;
use xex2::writer::TargetMachine;

use crate::io::FileHandle;
use crate::tasks::offloaded;
use crate::tools::disc::title::SpaTitle;
use crate::tools::disc::title::read_spa_title;

/// The consoles an update is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Console {
	Retail,
	Devkit,
}

impl Console {
	fn machine(self) -> TargetMachine {
		match self {
			Self::Retail => TargetMachine::Retail,
			Self::Devkit => TargetMachine::Devkit,
		}
	}
}

impl From<TargetMachine> for Console {
	fn from(machine: TargetMachine) -> Self {
		match machine {
			TargetMachine::Retail => Self::Retail,
			TargetMachine::Devkit => Self::Devkit,
		}
	}
}

/// A chosen file that can take its role in an update.
pub struct Loaded {
	pub name: String,
	pub bytes: Arc<[u8]>,
	pub executable: Executable,
	/// The consoles that decrypt the file, or that its signature names when it is not encrypted.
	pub console: Console,
	pub title: SpaTitle,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Checked {
	bytes: Vec<u8>,
	report: Result<CheckReport, String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CheckReport {
	/// `None` when the file is not encrypted.
	key: Option<Console>,
	title: SpaTitle,
}

/// Decrypts the image and checks it against the headers. Runs offloaded.
fn check(bytes: Vec<u8>) -> Checked {
	let report = Xex2::parse(&bytes)
		.and_then(|xex| xex.file_key_machine(&bytes))
		.map(|key| CheckReport { key: key.map(Console::from), title: read_spa_title(&bytes) })
		.map_err(|error| error.current_context().to_string());

	Checked { bytes, report }
}

pub async fn load(file: FileHandle, role: Role) -> Result<Loaded, String> {
	let name = file.name();
	let bytes = file.read_all().await.map_err(|error| format!("cannot read the file: {error}"))?;
	let executable = Executable::parse(role, &bytes).map_err(|error| error.to_string())?;

	let checked = offloaded(bytes, check).await.map_err(|error| error.to_string())?;
	let report = checked.report.map_err(|error| format!("the {role} executable is damaged: {error}"))?;
	let console = report.key.unwrap_or_else(|| executable.signed_by.into());

	Ok(Loaded { name, bytes: checked.bytes.into(), executable, console, title: report.title })
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct BuildModule {
	pub name: String,
	pub original: Vec<u8>,
	pub updated: Option<Vec<u8>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct BuildJob {
	pub modules: Vec<BuildModule>,
	pub number: u16,
	pub console: Console,
	pub title_name: Option<String>,
	pub title_image: Option<Vec<u8>>,
	/// An [`StfsTimestamp`].
	pub time_stamp: Option<u32>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct BuiltPatch {
	pub path: String,
	pub bytes: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Built {
	/// Where the package goes, from the root of the console's storage.
	pub path: String,
	pub file_name: String,
	pub version: Version,
	pub package: Vec<u8>,
	pub patches: Vec<BuiltPatch>,
}

/// Builds and checks the update. Runs offloaded, so errors cross as their messages.
pub fn build(job: BuildJob) -> Result<Built, String> {
	let modules = job
		.modules
		.iter()
		.map(|module| {
			Ok(ModuleUpdate {
				name: ExecutableName::new(&module.name)?,
				original: &module.original,
				updated: module.updated.as_deref(),
			})
		})
		.collect::<Result<Vec<_>, title_update::TitleUpdateError>>()
		.map_err(|error| error.to_string())?;
	let options = TitleUpdateOptions {
		number: UpdateNumber::new(job.number).ok_or("an update number is at least 1")?,
		console: job.console.machine(),
		title_name: job.title_name,
		title_image: job.title_image,
		time_stamp: job.time_stamp.map(StfsTimestamp),
	};

	// The patches are signed with the development key too, so a console that runs them accepts it.
	let key = StrongSigningKey::builtin(ConsoleKind::Devkit);
	let update = title_update::build(&modules, &options, &key).map_err(|error| error.to_string())?;

	Ok(Built {
		path: update.path(),
		file_name: update.file_name,
		version: update.version,
		package: update.package,
		patches: update.patches.into_iter().map(|patch| BuiltPatch { path: patch.path, bytes: patch.bytes }).collect(),
	})
}
