mod filter;

use std::collections::BTreeMap;
use std::fs;
use std::fs::File;
use std::io::Read;
use std::io::Seek;
use std::path::Path;
use std::path::PathBuf;

use anyhow::Context;
use system_update::AppliedUpdate;
use system_update::FlashFile;
use system_update::FlashFiles;
use system_update::FlashName;
use system_update::PackageFile;
use system_update::SignedHeaders;
use system_update::SystemUpdateError;
use system_update::UpdatePackage;
use xenon_types::DeviceId;
use xenon_types::Version;
use xex2::delta::DeltaPatchDescriptor;
use xex2::header::OptionalHeaderKey;
use xex2::opt::AllowedMediaTypes;
use xex2::opt::ImageFlags;
use xex2::opt::ModuleFlags;
use xex2::writer::TargetMachine;

use crate::Module;
use crate::flags::DecodedFlags;
use crate::report::Cell;
use crate::report::Report;
use crate::report::Section;

pub use filter::Condition;
pub use filter::ModuleFilter;
pub use filter::Selection;

const XEX2_MAGIC: &[u8] = b"XEX2";

/// Why a module could not be read for an operation.
#[derive(Debug, thiserror::Error)]
pub enum FlashError {
	#[error(
		"the operation needs exactly one module; the filters select {} and leave {} that cannot be inspected. \
		 Select one with --filter name=MODULE or --filter kind=KIND",
		name_list(selected),
		name_list(uninspectable)
	)]
	NotOneModule {
		selected: Vec<String>,
		/// Modules the filters keep as unknown, and modules whose headers
		/// fail to verify.
		uninspectable: Vec<String>,
	},
	#[error("{module} is not in the flash file set")]
	MissingFile { module: String },
	#[error("the update package that patched {module} is not recorded")]
	PatchSourceUnknown { module: String },
	#[error("update package {package} has no delta patch for {module}")]
	MissingPatch { package: String, module: String },
	#[error(
		"{module} is a virtual XEXP result: the console keeps its base file and delta patch and rebuilds it in \
		 memory, so no XEX file of it exists"
	)]
	NoXexFile { module: String },
	#[error("update package {package} has no file {file}")]
	MissingPackageFile { package: String, file: String },
	#[error("{module} read again from {input} differs from the module the survey read; the input changed")]
	InputChanged { module: String, input: String },
}

/// A file of an input, read into memory.
pub struct InputFile {
	/// The file path, or the archive path followed by `:<member>` for a ZIP
	/// member.
	pub source: String,
	/// The file name without its directories.
	pub name: String,
	pub bytes: Vec<u8>,
}

/// The base flash files, read into memory: delta patches apply to them.
pub struct BaseFiles {
	/// The base archive or directory.
	source: String,
	files: Vec<InputFile>,
}

impl BaseFiles {
	/// Read the base flash files from a ZIP archive or a directory. Nothing
	/// is extracted to disk.
	pub fn read(path: &Path) -> anyhow::Result<Self> {
		let files = if path.is_dir() { read_directory(path)? } else { read_zip_files(File::open(path)?, path)? };

		Ok(Self { source: path.display().to_string(), files })
	}
}

/// What an input held.
#[derive(Debug)]
pub enum InputContents {
	Base {
		files: usize,
	},
	SystemUpdate {
		/// The XContent metadata versions. Retail system updates leave them
		/// at the base flash version; the module versions identify the
		/// update.
		version: Version,
		base_version: Version,
		signature: String,
		content_id: String,
		installed: Vec<String>,
		patches_without_base: Vec<String>,
	},
	/// An XContent package that is not a signed system update.
	SkippedPackage {
		reason: String,
	},
}

#[derive(Debug)]
pub struct InputSummary {
	pub source: String,
	pub contents: InputContents,
}

/// How a module came to be in the inspected state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleKind {
	/// A full XEX file of the base flash files that no update replaced.
	BaseXex,
	/// A full XEX file installed by an update package.
	UpdateXex,
	/// A delta patch an update installed without a base module to apply it
	/// to.
	UnappliedXexp,
	/// A module rebuilt in memory from a base XEX and a delta patch. No XEX
	/// file of it exists.
	VirtualXexp,
	/// A XEX file of an update package that the update does not install on
	/// the flash volume, such as `$install_extender.xex`.
	PackageXex,
	/// A XEX file stored directly in an update archive or directory, outside
	/// any package.
	InputXex,
}

impl ModuleKind {
	pub const ALL: [ModuleKind; 6] = [
		ModuleKind::BaseXex,
		ModuleKind::UpdateXex,
		ModuleKind::UnappliedXexp,
		ModuleKind::VirtualXexp,
		ModuleKind::PackageXex,
		ModuleKind::InputXex,
	];

	pub fn label(self) -> &'static str {
		match self {
			ModuleKind::BaseXex => "full XEX (base)",
			ModuleKind::UpdateXex => "full XEX (update)",
			ModuleKind::UnappliedXexp => "unapplied XEXP",
			ModuleKind::VirtualXexp => "virtual XEXP result",
			ModuleKind::PackageXex => "full XEX (package member, not flash)",
			ModuleKind::InputXex => "full XEX (update archive or directory file)",
		}
	}

	/// The stable name of the kind, used in JSON and by `--filter kind=`.
	pub fn key(self) -> &'static str {
		match self {
			ModuleKind::BaseXex => "base_xex",
			ModuleKind::UpdateXex => "update_xex",
			ModuleKind::UnappliedXexp => "unapplied_xexp",
			ModuleKind::VirtualXexp => "virtual_xexp",
			ModuleKind::PackageXex => "package_xex",
			ModuleKind::InputXex => "input_xex",
		}
	}
}

/// The DeviceId optional header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceIdField {
	Absent,
	Present(DeviceId),
	/// The header is present but shorter than a device ID.
	Malformed {
		len: usize,
	},
}

/// The BoundingPath optional header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundingPathField {
	Absent,
	Present(String),
	/// The header is present but shorter than its size field.
	Malformed {
		len: usize,
	},
}

/// The signed policy fields of a module's headers.
#[derive(Debug)]
pub struct ModuleMetadata {
	/// The version in the ExecutionInfo header.
	pub version: Option<Version>,
	/// The base module version a delta patch file applies to, from its
	/// delta patch descriptor.
	pub patch_base_version: Option<Version>,
	/// The file is a delta patch whose target module was not rebuilt. Its
	/// fields describe the patch file, so the target's fields are unknown.
	pub target_unresolved: bool,
	/// The console type whose executable key verifies the headers.
	pub machine: TargetMachine,

	pub module_flags: ModuleFlags,
	pub image_flags: ImageFlags,
	pub allowed_media_types: AllowedMediaTypes,
	pub game_regions: u32,
	pub bounding_path: BoundingPathField,
	pub device_id: DeviceIdField,
}

impl ModuleMetadata {
	fn new(headers: &SignedHeaders<'_>) -> Self {
		let xex = headers.xex();
		let image_info = &xex.security_info.image_info;
		let device_id = match xex.header.get_optional_data(OptionalHeaderKey::DeviceId) {
			None => DeviceIdField::Absent,
			Some(data) => match xex.header.device_id() {
				Some(id) => DeviceIdField::Present(id),
				None => DeviceIdField::Malformed { len: data.len() },
			},
		};
		let bounding_path = match xex.header.get_optional_data(OptionalHeaderKey::BoundingPath) {
			None => BoundingPathField::Absent,
			Some(data) => match xex.header.bounding_path() {
				Some(path) => BoundingPathField::Present(path),
				None => BoundingPathField::Malformed { len: data.len() },
			},
		};
		let patch_base_version = xex
			.header
			.get_optional_data(OptionalHeaderKey::DeltaPatchDescriptor)
			.and_then(|data| DeltaPatchDescriptor::parse(data).ok())
			.map(|descriptor| descriptor.source_version);

		Self {
			version: xex.header.execution_info().map(|info| info.version),
			patch_base_version,
			target_unresolved: xex
				.header
				.module_flags
				.intersects(ModuleFlags::PATCH | ModuleFlags::PATCH_FULL | ModuleFlags::PATCH_DELTA),
			machine: headers.machine(),
			module_flags: xex.header.module_flags,
			image_flags: image_info.image_flags,
			allowed_media_types: image_info.allowed_media_types,
			game_regions: image_info.game_regions,
			bounding_path,
			device_id,
		}
	}
}

/// A module the filter kept, and where its bytes are.
#[derive(Debug)]
pub struct ModuleSummary {
	pub name: String,
	pub source: String,
	pub kind: ModuleKind,
	pub metadata: ModuleMetadata,
	pub selection: Selection,
	location: ModuleLocation,
}

impl ModuleSummary {
	/// The fields that identify the module in an operation's JSON output.
	pub fn identity_json(&self) -> serde_json::Map<String, serde_json::Value> {
		let mut json = serde_json::Map::new();
		json.insert("name".into(), self.name.clone().into());
		json.insert("source".into(), self.source.clone().into());
		json.insert("version".into(), self.metadata.version.map(|version| version.to_string()).into());
		json.insert("kind".into(), self.kind.key().into());
		json.insert("signed_by".into(), machine_name(self.metadata.machine).into());

		json
	}

	fn input_changed(&self) -> FlashError {
		FlashError::InputChanged { module: self.name.clone(), input: self.source.clone() }
	}
}

/// A module whose headers do not parse or verify.
#[derive(Debug)]
pub struct ModuleFailure {
	pub name: String,
	pub source: String,
	pub kind: ModuleKind,
	pub error: String,
}

/// The modules the filter keeps among the base flash files after every
/// update package of the inputs and the other XEX files of the update
/// inputs, with the flash files they are read from.
pub struct FlashSurvey<'a> {
	pub inputs: Vec<InputSummary>,
	/// Flash modules by name, then the XEX files outside the flash files in
	/// input order.
	pub modules: Vec<ModuleSummary>,
	/// Modules whose headers fail to verify, unless the filter excludes
	/// them by name or kind.
	pub failures: Vec<ModuleFailure>,
	files: FlashFiles<'a>,
	updates: Vec<PathBuf>,
}

impl<'a> FlashSurvey<'a> {
	/// Apply the system update packages of the update inputs to the base
	/// files in input order and inspect the resulting modules, the XEX files
	/// of the packages that are not installed on the flash volume, and the
	/// XEX files stored directly in the update archives and directories. An
	/// update input is a system update package, a ZIP archive, or a
	/// directory searched recursively; archive members and directory files
	/// are told apart by their magic, not their names. One package or XEX
	/// file is in memory at a time, beside the flash files. A package that
	/// is not a signed system update is skipped; a system update that fails
	/// to apply is an error. Only the modules `filter` keeps are retained,
	/// with the headers of those outside the flash files.
	pub fn new(base: &'a BaseFiles, updates: &[PathBuf], filter: &ModuleFilter) -> anyhow::Result<Self> {
		let mut scan = UpdateScan::new(base, filter);
		for path in updates {
			scan.read_update(path)?;
		}

		Ok(scan.finish())
	}

	/// The modules that meet every condition of the filter.
	pub fn selected(&self) -> impl Iterator<Item = &ModuleSummary> {
		self.modules.iter().filter(|module| module.selection == Selection::Match)
	}

	/// The module of an operation that produces one artifact: the filter
	/// must select exactly one module and leave none unknown or unverified.
	pub fn single(&self) -> Result<&ModuleSummary, FlashError> {
		let selected: Vec<_> = self.selected().collect();
		let uninspectable: Vec<_> = self
			.modules
			.iter()
			.filter(|module| module.selection == Selection::Unknown)
			.map(|module| module.name.clone())
			.chain(self.failures.iter().map(|failure| failure.name.clone()))
			.collect();
		if let [module] = selected[..]
			&& uninspectable.is_empty()
		{
			return Ok(module);
		}

		Err(FlashError::NotOneModule {
			selected: selected.iter().map(|module| module.name.clone()).collect(),
			uninspectable,
		})
	}

	/// The verified headers of a kept module. Nothing is read from the
	/// inputs: they are the headers of a flash file, or the headers kept for
	/// a XEX file outside the flash files.
	pub fn headers<'s>(&'s self, module: &'s ModuleSummary) -> anyhow::Result<SignedHeaders<'s>> {
		let headers = match &module.location {
			ModuleLocation::Flash { .. } => self.files.signed_headers(&module.name)?,
			ModuleLocation::Loose { headers, .. } => SignedHeaders::from_xex_file(headers)?,
		};

		Ok(headers)
	}

	/// The headers and loaded image of a kept module. A virtual XEXP result
	/// is rebuilt from its base file and the patch read again from the
	/// package that installed it, and a XEX file outside the flash files is
	/// read again from its input. Either holds one input member in memory
	/// beside the image.
	pub fn load(&self, module: &ModuleSummary) -> anyhow::Result<Module> {
		let (installed_by, file) = match &module.location {
			ModuleLocation::Loose { headers, file } => {
				let bytes = self.read_loose(file, &module.source)?;
				if !bytes.starts_with(headers) {
					return Err(module.input_changed().into());
				}

				return Module::extract(&bytes, None);
			}
			ModuleLocation::Flash { installed_by } => {
				let file = self
					.files
					.get(&module.name)
					.ok_or_else(|| FlashError::MissingFile { module: module.name.clone() })?;
				(installed_by, file)
			}
		};

		let (base, headers) = match file {
			FlashFile::Supplied(bytes) => return Module::extract(bytes, None),
			FlashFile::Update(bytes) => return Module::extract(bytes, None),
			FlashFile::Patched { base, module } => (base, &module.headers),
			FlashFile::PatchedHeaders { base, headers, .. } => (base, headers),
		};

		let Some(package) = installed_by else {
			return Err(FlashError::PatchSourceUnknown { module: module.name.clone() }.into());
		};

		let is_patch = |file: &PackageFile| file.flash_name().is_some_and(|name| is_patch_name(name, &module.name));
		let Some(patch) = self.read_package_file(package, is_patch)? else {
			return Err(FlashError::MissingPatch { package: module.source.clone(), module: module.name.clone() }.into());
		};
		let rebuilt = Module::patched(base, &patch)?;
		if rebuilt.patched_headers.as_deref() != Some(headers.as_slice()) {
			return Err(module.input_changed().into());
		}

		Ok(rebuilt)
	}

	/// The XEX file of a kept module as its input stores it: a full XEX of
	/// the base flash files or of an update, or a XEX file outside the flash
	/// files read again from its input. A virtual XEXP result has no XEX
	/// file.
	pub fn xex_file(&self, module: &ModuleSummary) -> anyhow::Result<Vec<u8>> {
		match &module.location {
			ModuleLocation::Loose { headers, file } => {
				let bytes = self.read_loose(file, &module.source)?;
				if !bytes.starts_with(headers) {
					return Err(module.input_changed().into());
				}

				Ok(bytes)
			}
			ModuleLocation::Flash { .. } => {
				match self
					.files
					.get(&module.name)
					.ok_or_else(|| FlashError::MissingFile { module: module.name.clone() })?
				{
					FlashFile::Supplied(bytes) => Ok(bytes.to_vec()),
					FlashFile::Update(bytes) => Ok(bytes.clone()),
					FlashFile::Patched { .. } | FlashFile::PatchedHeaders { .. } => {
						Err(FlashError::NoXexFile { module: module.name.clone() }.into())
					}
				}
			}
		}
	}

	/// The modules table, with every signed policy field.
	pub fn to_report(&self) -> Report {
		let flags = |decoded: DecodedFlags| Cell::lines(decoded.to_lines());

		let mut inputs = Section::table("Inputs", vec!["source", "contents"]);
		for input in &self.inputs {
			inputs.push(vec![Cell::from(input.source.clone()), Cell::lines(contents_lines(&input.contents))]);
		}

		let mut modules = Section::table(
			"Modules",
			vec![
				"module",
				"source",
				"version",
				"kind",
				"signed by",
				"module flags",
				"image flags",
				"allowed media",
				"game regions",
				"bounding path",
				"device id",
				"filter",
			],
		);
		for module in &self.modules {
			let metadata = &module.metadata;
			modules.push(vec![
				Cell::from(module.name.clone()),
				Cell::from(module.source.clone()),
				Cell::from(version_text(metadata)),
				Cell::from(module.kind.label()),
				Cell::from(machine_name(metadata.machine)),
				flags(DecodedFlags::new(metadata.module_flags)),
				flags(DecodedFlags::image_flags(metadata.image_flags)),
				flags(DecodedFlags::new(metadata.allowed_media_types)),
				flags(DecodedFlags::game_regions(metadata.game_regions)),
				Cell::from(bounding_path_text(&metadata.bounding_path)),
				Cell::from(device_id_text(metadata.device_id)),
				Cell::from(selection_text(module.selection)),
			]);
		}

		let mut report = Report { sections: vec![inputs, modules] };
		if !self.failures.is_empty() {
			report.sections.push(self.failures_section());
		}

		report
	}

	pub fn to_json(&self) -> serde_json::Value {
		let inputs: Vec<_> = self.inputs.iter().map(input_json).collect();
		let modules: Vec<_> = self
			.modules
			.iter()
			.map(|module| {
				let metadata = &module.metadata;
				serde_json::json!({
					"name": module.name,
					"source": module.source,
					"version": metadata.version.map(|version| version.to_string()),
					"patch_base_version": metadata.patch_base_version.map(|version| version.to_string()),
					"kind": module.kind.key(),
					"signed_by": machine_name(metadata.machine),
					"module_flags": DecodedFlags::new(metadata.module_flags).to_json(),
					"image_flags": DecodedFlags::image_flags(metadata.image_flags).to_json(),
					"allowed_media_types": DecodedFlags::new(metadata.allowed_media_types).to_json(),
					"game_regions": DecodedFlags::game_regions(metadata.game_regions).to_json(),
					"bounding_path": bounding_path_json(&metadata.bounding_path),
					"device_id": device_id_json(metadata.device_id),
					"target_metadata_unknown": metadata.target_unresolved,
					"filter": module.selection.key(),
				})
			})
			.collect();

		serde_json::json!({ "inputs": inputs, "modules": modules, "failures": self.failures_json() })
	}

	/// The selected modules, for the output of an operation on each.
	pub fn selection_report(&self) -> Report {
		let mut selected = Section::table("Selected Modules", vec!["module", "source", "version", "kind", "signed by"]);
		for module in self.selected() {
			selected.push(vec![
				Cell::from(module.name.clone()),
				Cell::from(module.source.clone()),
				Cell::from(version_text(&module.metadata)),
				Cell::from(module.kind.label()),
				Cell::from(machine_name(module.metadata.machine)),
			]);
		}

		Report { sections: vec![selected] }
	}

	/// The kept modules an operation does not apply to: those the filter
	/// keeps as unknown, and those whose headers fail to verify.
	pub fn uninspected_sections(&self) -> Vec<Section> {
		let mut unknown = Section::table("Unknown Modules", vec!["module", "source", "kind", "reason"]);
		for module in self.modules.iter().filter(|module| module.selection == Selection::Unknown) {
			unknown.push(vec![
				Cell::from(module.name.clone()),
				Cell::from(module.source.clone()),
				Cell::from(module.kind.label()),
				Cell::from(selection_text(module.selection)),
			]);
		}

		let mut sections = Vec::new();
		if !unknown.rows.is_empty() {
			sections.push(unknown);
		}
		if !self.failures.is_empty() {
			sections.push(self.failures_section());
		}

		sections
	}

	/// An operation's JSON output: `modules` holds an object per selected
	/// module, `unknown` and `failures` the kept modules it does not apply
	/// to.
	pub fn operation_json(&self, modules: Vec<serde_json::Value>) -> serde_json::Value {
		let unknown: Vec<_> = self
			.modules
			.iter()
			.filter(|module| module.selection == Selection::Unknown)
			.map(|module| {
				serde_json::json!({
					"name": module.name,
					"source": module.source,
					"kind": module.kind.key(),
					"reason": selection_text(module.selection),
				})
			})
			.collect();

		serde_json::json!({ "modules": modules, "unknown": unknown, "failures": self.failures_json() })
	}

	fn failures_section(&self) -> Section {
		let mut failures = Section::table("Unverified Modules", vec!["module", "source", "kind", "error"]);
		for failure in &self.failures {
			failures.push(vec![
				Cell::from(failure.name.clone()),
				Cell::from(failure.source.clone()),
				Cell::from(failure.kind.label()),
				Cell::lines(failure.error.lines().map(str::to_owned).collect()),
			]);
		}

		failures
	}

	fn failures_json(&self) -> Vec<serde_json::Value> {
		self.failures
			.iter()
			.map(|failure| {
				serde_json::json!({
					"name": failure.name,
					"source": failure.source,
					"kind": failure.kind.key(),
					"error": failure.error,
				})
			})
			.collect()
	}

	/// Read a file of an update input again.
	fn read_member(&self, member: &UpdateMember) -> anyhow::Result<Vec<u8>> {
		let (input, index) = match member {
			UpdateMember::File(path) => return Ok(fs::read(path)?),
			UpdateMember::Archive { input, index } => (*input, *index),
		};

		let mut archive = zip::ZipArchive::new(File::open(&self.updates[input])?)?;
		let mut file = archive.by_index(index)?;
		let mut bytes = Vec::new();
		file.read_to_end(&mut bytes)?;

		Ok(bytes)
	}

	/// The last file of an update package that `wanted` accepts. Only that
	/// file outlives the call.
	fn read_package_file(
		&self,
		package: &UpdateMember,
		wanted: impl Fn(&PackageFile) -> bool,
	) -> anyhow::Result<Option<Vec<u8>>> {
		let bytes = self.read_member(package)?;
		let package = UpdatePackage::parse(&bytes)?;
		let Some(file) = package.files().filter(|file| wanted(file)).last() else {
			return Ok(None);
		};

		Ok(Some(package.read(&file)?))
	}

	fn read_loose(&self, file: &LooseFile, source: &str) -> anyhow::Result<Vec<u8>> {
		match file {
			LooseFile::Input(member) => self.read_member(member),
			LooseFile::Package { package, name } => {
				self.read_package_file(package, |file| file.name() == name)?.ok_or_else(|| {
					FlashError::MissingPackageFile { package: source.to_owned(), file: name.clone() }.into()
				})
			}
		}
	}
}

/// A file of an update input.
#[derive(Debug, Clone)]
enum UpdateMember {
	/// A package given as an update input, or a file of an update
	/// directory.
	File(PathBuf),
	/// A member of an update archive.
	Archive {
		/// The index of the archive among the update inputs.
		input: usize,
		/// The index of the member in the archive.
		index: usize,
	},
}

/// Where the bytes of a kept module are.
#[derive(Debug)]
enum ModuleLocation {
	/// A file of the flash files. A patched module's patch is in the package
	/// that installed it.
	Flash { installed_by: Option<UpdateMember> },
	/// A XEX file outside the flash files: its headers, and where to read
	/// the file again.
	Loose { headers: Vec<u8>, file: LooseFile },
}

/// A XEX file outside the flash files.
#[derive(Debug)]
enum LooseFile {
	/// A XEX file stored directly in an update archive or directory.
	Input(UpdateMember),
	/// A file of an update package.
	Package { package: UpdateMember, name: String },
}

/// The input that last installed a flash file.
#[derive(Debug)]
struct Origin {
	source: String,
	kind: ModuleKind,
	/// The update package, or `None` for a base file.
	installed_by: Option<UpdateMember>,
}

/// A survey while its update inputs are read: the flash files in memory, and
/// summaries of what has been read.
struct UpdateScan<'a, 'f> {
	state: FlashState<'a>,
	filter: &'f ModuleFilter,
	inputs: Vec<InputSummary>,
	updates: Vec<PathBuf>,
	/// The kept XEX files outside the flash files, inspected as they were
	/// read.
	loose: Vec<ModuleSummary>,
	loose_failures: Vec<ModuleFailure>,
}

impl<'a, 'f> UpdateScan<'a, 'f> {
	fn new(base: &'a BaseFiles, filter: &'f ModuleFilter) -> Self {
		let inputs = vec![InputSummary {
			source: base.source.clone(),
			contents: InputContents::Base { files: base.files.len() },
		}];

		Self {
			state: FlashState::from_base(&base.files),
			filter,
			inputs,
			updates: Vec::new(),
			loose: Vec::new(),
			loose_failures: Vec::new(),
		}
	}

	/// Read an update input: a package, a ZIP archive, or a directory whose
	/// packages and XEX files are read and handled one file at a time.
	/// Other files are read only as far as their magic.
	fn read_update(&mut self, path: &Path) -> anyhow::Result<()> {
		let input = self.updates.len();
		self.updates.push(path.to_owned());

		if path.is_dir() {
			for file in regular_files(path)? {
				let Some(bytes) = read_kept(File::open(&file)?, is_update_file)? else {
					continue;
				};

				let member = InputFile { source: file.display().to_string(), name: file_name(&file), bytes };
				self.add_member(UpdateMember::File(file), member)?;
			}
			return Ok(());
		}

		let mut file = File::open(path)?;
		let mut magic = Vec::new();
		file.by_ref().take(4).read_to_end(&mut magic)?;
		file.rewind()?;

		if !is_package(&magic) {
			let archive = zip::ZipArchive::new(file).with_context(|| {
				format!("{} is neither a directory, an XContent package nor a ZIP archive", path.display())
			})?;
			return for_each_zip_member(archive, path, is_update_file, |index, member| {
				self.add_member(UpdateMember::Archive { input, index }, member)
			});
		}

		let mut bytes = Vec::new();
		file.read_to_end(&mut bytes)?;

		self.add_package(UpdateMember::File(path.to_owned()), &path.display().to_string(), &bytes)
	}

	fn add_member(&mut self, location: UpdateMember, member: InputFile) -> anyhow::Result<()> {
		if member.bytes.starts_with(XEX2_MAGIC) {
			self.inspect_loose(&member.name, &member.source, ModuleKind::InputXex, &member.bytes, || {
				LooseFile::Input(location)
			});
			return Ok(());
		}

		self.add_package(location, &member.source, &member.bytes)
	}

	/// Apply a system update package and inspect its XEX files that are not
	/// installed on the flash volume, or note why the package was skipped.
	fn add_package(&mut self, location: UpdateMember, source: &str, bytes: &[u8]) -> anyhow::Result<()> {
		let package_error = |report: rootcause::Report<SystemUpdateError>| {
			anyhow::Error::from(report).context(format!("update package {source}"))
		};
		let package = match UpdatePackage::parse(bytes) {
			Ok(package) => package,
			Err(report) => {
				let skipped = matches!(
					report.current_context(),
					SystemUpdateError::NotSystemUpdate { .. } | SystemUpdateError::ConsoleSigned
				);
				if !skipped {
					return Err(package_error(report));
				}

				let reason = report.current_context().to_string();
				self.inputs.push(InputSummary {
					source: source.to_owned(),
					contents: InputContents::SkippedPackage { reason },
				});
				return Ok(());
			}
		};

		let applied = self.state.apply_update(source, location.clone(), &package).map_err(package_error)?;
		let header = package.header();
		self.inputs.push(InputSummary {
			source: source.to_owned(),
			contents: InputContents::SystemUpdate {
				version: header.metadata.version,
				base_version: header.metadata.base_version,
				signature: header.signature_type.to_string(),
				content_id: header.content_id.to_string(),
				installed: applied.installed.iter().map(|name| name.as_str().to_owned()).collect(),
				patches_without_base: applied
					.patches_without_base
					.iter()
					.map(|name| name.as_str().to_owned())
					.collect(),
			},
		});

		for file in package.files().filter(|file| file.flash_name().is_none()) {
			let contents = package.read(&file).map_err(package_error)?;
			if contents.starts_with(XEX2_MAGIC) {
				let member_source = format!("{source}:{}", file.name());
				self.inspect_loose(file.name(), &member_source, ModuleKind::PackageXex, &contents, || {
					LooseFile::Package { package: location.clone(), name: file.name().to_owned() }
				});
			}
		}

		Ok(())
	}

	/// Inspect a XEX file outside the flash files, and keep it with its
	/// headers when the filter does.
	fn inspect_loose(
		&mut self,
		name: &str,
		source: &str,
		kind: ModuleKind,
		bytes: &[u8],
		file: impl FnOnce() -> LooseFile,
	) {
		let headers = match SignedHeaders::from_xex_file(bytes) {
			Ok(headers) => headers,
			Err(report) => {
				if self.filter.select(name, kind, None).is_some() {
					self.loose_failures.push(ModuleFailure {
						name: name.to_owned(),
						source: source.to_owned(),
						kind,
						error: report.to_string(),
					});
				}
				return;
			}
		};

		let metadata = ModuleMetadata::new(&headers);
		let Some(selection) = self.filter.select(name, kind, Some(&metadata)) else {
			return;
		};

		self.loose.push(ModuleSummary {
			name: name.to_owned(),
			source: source.to_owned(),
			kind,
			metadata,
			selection,
			location: ModuleLocation::Loose { headers: headers.bytes().to_vec(), file: file() },
		});
	}

	fn finish(self) -> FlashSurvey<'a> {
		let UpdateScan { state, filter, inputs, updates, loose, loose_failures } = self;
		let (mut modules, mut failures) = state.modules(filter);
		modules.extend(loose);
		failures.extend(loose_failures);

		FlashSurvey { inputs, modules, failures, files: state.files, updates }
	}
}

/// The flash files in memory, and for each file the input that last
/// installed it. Patched modules keep only their headers: each loaded image
/// is dropped once it is verified, before the next input is read.
struct FlashState<'a> {
	files: FlashFiles<'a>,
	origins: BTreeMap<FlashName, Origin>,
}

impl<'a> FlashState<'a> {
	fn from_base(base: &'a [InputFile]) -> Self {
		let mut files = FlashFiles::headers_only();
		let mut origins = BTreeMap::new();
		for file in base {
			files.insert(file.name.as_str(), FlashFile::Supplied(&file.bytes));
			let name = FlashName::new(file.name.as_str());
			let origin = Origin { source: file.source.clone(), kind: ModuleKind::BaseXex, installed_by: None };
			// A later file whose name differs only in ASCII case replaces the
			// earlier one, name included, as it does in the file set.
			origins.remove(&name);
			origins.insert(name, origin);
		}

		Self { files, origins }
	}

	fn apply_update(
		&mut self,
		source: &str,
		location: UpdateMember,
		package: &UpdatePackage<'_>,
	) -> Result<AppliedUpdate, rootcause::Report<SystemUpdateError>> {
		let applied = self.files.apply_update(package)?;
		self.record(source, Some(location), &applied);

		Ok(applied)
	}

	/// Note the package as the origin of every file `applied` installed, and
	/// forget the files it removed.
	fn record(&mut self, source: &str, installed_by: Option<UpdateMember>, applied: &AppliedUpdate) {
		for name in &applied.removed {
			self.origins.remove(name);
		}

		for name in &applied.installed {
			let kind = match self.files.get(name.as_str()) {
				Some(FlashFile::Patched { .. } | FlashFile::PatchedHeaders { .. }) => ModuleKind::VirtualXexp,
				_ if applied.patches_without_base.contains(name) => ModuleKind::UnappliedXexp,
				_ => ModuleKind::UpdateXex,
			};
			self.origins.remove(name);
			let origin = Origin { source: source.to_owned(), kind, installed_by: installed_by.clone() };
			self.origins.insert(name.clone(), origin);
		}
	}

	/// The XEX modules the filter keeps, by name, read from the headers
	/// alone.
	fn modules(&self, filter: &ModuleFilter) -> (Vec<ModuleSummary>, Vec<ModuleFailure>) {
		let mut modules = Vec::new();
		let mut failures = Vec::new();
		for (name, origin) in &self.origins {
			// Every origin names a file of the set.
			let Some(file) = self.files.get(name.as_str()) else {
				continue;
			};

			if !file.is_xex() {
				continue;
			}

			let headers = match self.files.signed_headers(name.as_str()) {
				Ok(headers) => headers,
				Err(report) => {
					if filter.select(name.as_str(), origin.kind, None).is_some() {
						failures.push(ModuleFailure {
							name: name.as_str().to_owned(),
							source: origin.source.clone(),
							kind: origin.kind,
							error: report.to_string(),
						});
					}
					continue;
				}
			};

			let metadata = ModuleMetadata::new(&headers);
			let Some(selection) = filter.select(name.as_str(), origin.kind, Some(&metadata)) else {
				continue;
			};

			modules.push(ModuleSummary {
				name: name.as_str().to_owned(),
				source: origin.source.clone(),
				kind: origin.kind,
				metadata,
				selection,
				location: ModuleLocation::Flash { installed_by: origin.installed_by.clone() },
			});
		}

		(modules, failures)
	}
}

/// Whether `name` is the delta patch of `module`: `<module>p`, ignoring
/// ASCII case.
fn is_patch_name(name: &str, module: &str) -> bool {
	let (name, module) = (name.as_bytes(), module.as_bytes());

	name.len() == module.len() + 1
		&& name[..module.len()].eq_ignore_ascii_case(module)
		&& name[module.len()].eq_ignore_ascii_case(&b'p')
}

fn name_list(names: &[String]) -> String {
	match names {
		[] => "no modules".to_owned(),
		[name] => format!("1 module ({name})"),
		names => format!("{} modules ({})", names.len(), names.join(", ")),
	}
}

fn is_package(magic: &[u8]) -> bool {
	matches!(magic, b"LIVE" | b"PIRS" | b"CON ")
}

fn file_name(path: &Path) -> String {
	path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_else(|| path.display().to_string())
}

/// The regular files of a directory, without its subdirectories, read in
/// path order: of two names that differ only in ASCII case, the later one
/// replaces the earlier in the flash files.
fn read_directory(path: &Path) -> anyhow::Result<Vec<InputFile>> {
	let mut paths = Vec::new();
	for entry in fs::read_dir(path)? {
		let entry = entry?;
		if entry.file_type()?.is_file() {
			paths.push(entry.path());
		}
	}
	paths.sort();

	paths
		.into_iter()
		.map(|path| {
			let bytes = fs::read(&path)?;
			Ok(InputFile { source: path.display().to_string(), name: file_name(&path), bytes })
		})
		.collect()
}

/// Decompress into memory every member of a ZIP archive.
fn read_zip_files<R>(reader: R, archive_path: &Path) -> anyhow::Result<Vec<InputFile>>
where
	R: Read + Seek,
{
	let archive = zip::ZipArchive::new(reader)
		.with_context(|| format!("{} is neither a directory nor a ZIP archive", archive_path.display()))?;
	let mut files = Vec::new();
	for_each_zip_member(
		archive,
		archive_path,
		|_| true,
		|_, file| {
			files.push(file);
			Ok(())
		},
	)?;

	Ok(files)
}

/// Decompress into memory, one at a time, the members of a ZIP archive whose
/// first four bytes `keep` accepts, and hand each to `visit` with its index.
/// A rejected member is read only as far as those bytes.
fn for_each_zip_member<R>(
	mut archive: zip::ZipArchive<R>,
	archive_path: &Path,
	keep: impl Fn(&[u8]) -> bool,
	mut visit: impl FnMut(usize, InputFile) -> anyhow::Result<()>,
) -> anyhow::Result<()>
where
	R: Read + Seek,
{
	for index in 0..archive.len() {
		let member = archive.by_index(index)?;
		if member.is_dir() {
			continue;
		}

		let member_name = member.name()?.into_owned();
		let Some(bytes) = read_kept(member, &keep)? else {
			continue;
		};

		let name = member_name.rsplit('/').next().unwrap_or(&member_name).to_owned();
		visit(index, InputFile { source: format!("{}:{member_name}", archive_path.display()), name, bytes })?;
	}

	Ok(())
}

/// The regular files under `root`, in path order. Symbolic links are not
/// followed: a linked directory is not entered and a linked file is
/// skipped.
fn regular_files(root: &Path) -> anyhow::Result<Vec<PathBuf>> {
	let mut files = Vec::new();
	let mut directories = vec![root.to_owned()];
	while let Some(directory) = directories.pop() {
		for entry in fs::read_dir(&directory)? {
			let entry = entry?;
			let file_type = entry.file_type()?;
			if file_type.is_dir() {
				directories.push(entry.path());
			} else if file_type.is_file() {
				files.push(entry.path());
			}
		}
	}

	files.sort();

	Ok(files)
}

/// Whether a file of an update archive or directory is read: a package or a
/// XEX file, by its first four bytes.
fn is_update_file(magic: &[u8]) -> bool {
	is_package(magic) || magic == XEX2_MAGIC
}

/// The contents of `reader` when `keep` accepts its first four bytes. A
/// rejected file is read only as far as those bytes.
fn read_kept(mut reader: impl Read, keep: impl Fn(&[u8]) -> bool) -> std::io::Result<Option<Vec<u8>>> {
	let mut bytes = Vec::new();
	reader.by_ref().take(4).read_to_end(&mut bytes)?;
	if !keep(&bytes) {
		return Ok(None);
	}

	reader.read_to_end(&mut bytes)?;

	Ok(Some(bytes))
}

/// The ExecutionInfo version, and for a delta patch file the base version it
/// applies to.
fn version_text(metadata: &ModuleMetadata) -> String {
	let version = match metadata.version {
		Some(version) => version.to_string(),
		None => "none".to_owned(),
	};

	match metadata.patch_base_version {
		Some(base) => format!("{version} (patches {base})"),
		None => version,
	}
}

/// How the module passes the filter. Only a delta patch file whose target
/// was not rebuilt is kept as unknown: its fields are not the target's.
fn selection_text(selection: Selection) -> &'static str {
	match selection {
		Selection::Match => "match",
		Selection::Unknown => "unknown: delta patch file; target module fields not reconstructed",
	}
}

fn machine_name(machine: TargetMachine) -> &'static str {
	match machine {
		TargetMachine::Retail => "retail",
		TargetMachine::Devkit => "devkit",
	}
}

fn bounding_path_text(bounding_path: &BoundingPathField) -> String {
	match bounding_path {
		BoundingPathField::Absent => "none".to_owned(),
		BoundingPathField::Present(path) => path.clone(),
		BoundingPathField::Malformed { len } => format!("present: malformed ({len:#x} bytes)"),
	}
}

fn bounding_path_json(bounding_path: &BoundingPathField) -> serde_json::Value {
	match bounding_path {
		BoundingPathField::Absent => serde_json::json!({ "present": false }),
		BoundingPathField::Present(path) => serde_json::json!({ "present": true, "value": path }),
		BoundingPathField::Malformed { len } => serde_json::json!({ "present": true, "malformed_size": len }),
	}
}

fn device_id_text(device_id: DeviceIdField) -> String {
	match device_id {
		DeviceIdField::Absent => "absent".to_owned(),
		DeviceIdField::Present(id) => format!("present: {}", crate::hex_str(&*id)),
		DeviceIdField::Malformed { len } => format!("present: malformed ({len:#x} bytes)"),
	}
}

fn device_id_json(device_id: DeviceIdField) -> serde_json::Value {
	match device_id {
		DeviceIdField::Absent => serde_json::json!({ "present": false }),
		DeviceIdField::Present(id) => serde_json::json!({ "present": true, "value": crate::hex_str(&*id) }),
		DeviceIdField::Malformed { len } => serde_json::json!({ "present": true, "malformed_size": len }),
	}
}

fn contents_lines(contents: &InputContents) -> Vec<String> {
	match contents {
		InputContents::Base { files } => vec![format!("base flash files: {files}")],
		InputContents::SystemUpdate {
			version,
			base_version,
			signature,
			content_id,
			installed,
			patches_without_base,
		} => {
			let mut lines = vec![
				format!("XContent version {version} (base version {base_version})"),
				format!("signature: {signature}"),
				format!("content ID: {content_id}"),
				format!("files installed: {}", installed.len()),
			];
			lines.extend(patches_without_base.iter().map(|name| format!("patch without base: {name}")));
			lines
		}
		InputContents::SkippedPackage { reason } => vec![format!("skipped package: {reason}")],
	}
}

fn input_json(input: &InputSummary) -> serde_json::Value {
	match &input.contents {
		InputContents::Base { files } => serde_json::json!({ "source": input.source, "kind": "base", "files": files }),
		InputContents::SystemUpdate {
			version,
			base_version,
			signature,
			content_id,
			installed,
			patches_without_base,
		} => serde_json::json!({
			"source": input.source,
			"kind": "system_update",
			"xcontent_version": version.to_string(),
			"xcontent_base_version": base_version.to_string(),
			"signature": signature,
			"content_id": content_id,
			"installed": installed,
			"patches_without_base": patches_without_base,
		}),
		InputContents::SkippedPackage { reason } => {
			serde_json::json!({ "source": input.source, "kind": "skipped_package", "reason": reason })
		}
	}
}

#[cfg(test)]
mod tests {
	use std::io::Cursor;
	use std::io::Write;

	use xenon_types::VirtualAddress;
	use xex2::Xex2;
	use xex2::builder::BoundingPath;
	use xex2::builder::EncryptionTarget;
	use xex2::builder::Xex2Builder;

	use super::*;
	use crate::OutputFormat;

	const LOAD_ADDRESS: u32 = 0x8200_0000;

	fn build(image_flags: ImageFlags, fill: u8) -> Vec<u8> {
		let mut image = vec![fill; 0x1_0000];
		image[..0x200].fill(0);
		image[..2].copy_from_slice(b"MZ");
		Xex2Builder::new(image)
			.entry_point(VirtualAddress(LOAD_ADDRESS + 0x1000))
			.load_address(VirtualAddress(LOAD_ADDRESS))
			.image_flags(image_flags)
			.encrypt(EncryptionTarget::Devkit)
			.compress()
			.build()
			.unwrap()
	}

	fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
		let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
		let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
		for (name, bytes) in files {
			writer.start_file(*name, options).unwrap();
			writer.write_all(bytes).unwrap();
		}

		writer.finish().unwrap().into_inner()
	}

	fn base_of(files: &[(&str, &[u8])]) -> BaseFiles {
		let files = read_zip_files(Cursor::new(zip_of(files)), Path::new("fs_1888.zip")).unwrap();

		BaseFiles { source: "fs_1888.zip".to_owned(), files }
	}

	fn filter_of(conditions: &[&str]) -> ModuleFilter {
		ModuleFilter::new(conditions.iter().map(|condition| condition.parse().unwrap()).collect())
	}

	fn names<'m>(modules: impl Iterator<Item = &'m ModuleSummary>) -> Vec<&'m str> {
		modules.map(|module| module.name.as_str()).collect()
	}

	fn unknown<'s>(survey: &'s FlashSurvey<'_>) -> Vec<&'s str> {
		names(survey.modules.iter().filter(|module| module.selection == Selection::Unknown))
	}

	/// A base archive of two modules and a font. `xam.xex` has the slots
	/// beside IMAGE_SLOT_8.
	fn patched_base() -> BaseFiles {
		base_of(&[
			("dash.xex", &build(ImageFlags::empty(), 0x11)),
			("xam.xex", &build(ImageFlags::IMAGE_SLOT_7 | ImageFlags::IMAGE_SLOT_9, 0x22)),
			("xenonclatin.xtt", b"font"),
		])
	}

	/// The base after an update of a delta patch that gives `dash.xex`
	/// IMAGE_SLOT_8 and a patch whose base module is absent, filtered by
	/// `conditions`.
	fn patched_survey<'a>(base: &'a BaseFiles, conditions: &[&str]) -> FlashSurvey<'a> {
		let dash = &base.files.iter().find(|file| file.name == "dash.xex").unwrap().bytes;
		let patch = xex2::delta::create_delta_patch(dash, &build(ImageFlags::IMAGE_SLOT_8, 0x33)).unwrap();
		let orphan_patch =
			xex2::delta::create_delta_patch(&build(ImageFlags::empty(), 0x44), &build(ImageFlags::empty(), 0x55))
				.unwrap();
		let filter = filter_of(conditions);

		let mut scan = UpdateScan::new(base, &filter);
		let applied = scan
			.state
			.files
			.install([("dash.xexp".to_owned(), patch), ("nomni.xexp".to_owned(), orphan_patch)])
			.unwrap();
		scan.state.record("update", None, &applied);

		scan.finish()
	}

	/// The survey keeps only the headers of a patched module, and a later
	/// cumulative patch still applies to the kept base file.
	#[test]
	fn the_survey_state_keeps_only_headers_of_patched_modules() {
		let dash = build(ImageFlags::empty(), 0x11);
		let first = xex2::delta::create_delta_patch(&dash, &build(ImageFlags::IMAGE_SLOT_8, 0x33)).unwrap();
		let second = xex2::delta::create_delta_patch(&dash, &build(ImageFlags::IMAGE_SLOT_9, 0x44)).unwrap();
		let base = base_of(&[("dash.xex", &dash)]);
		let filter = ModuleFilter::default();
		let mut scan = UpdateScan::new(&base, &filter);
		let image_flags = |scan: &UpdateScan<'_, '_>| {
			scan.state.files.signed_headers("dash.xex").unwrap().xex().security_info.image_info.image_flags
		};

		let applied = scan.state.files.install([("dash.xexp".to_owned(), first)]).unwrap();
		scan.state.record("first", None, &applied);
		assert!(matches!(scan.state.files.get("dash.xex"), Some(FlashFile::PatchedHeaders { .. })));
		assert_eq!(image_flags(&scan), ImageFlags::IMAGE_SLOT_8);

		let applied = scan.state.files.install([("dash.xexp".to_owned(), second)]).unwrap();
		scan.state.record("second", None, &applied);

		let Some(FlashFile::PatchedHeaders { base: kept, .. }) = scan.state.files.get("dash.xex") else {
			panic!("dash.xex keeps more than its headers");
		};
		assert_eq!(kept.as_ptr(), base.files[0].bytes.as_ptr());
		assert_eq!(image_flags(&scan), ImageFlags::IMAGE_SLOT_9);
		let error = scan.state.files.module("dash.xex").err().unwrap();
		assert!(matches!(error.current_context(), SystemUpdateError::ImageDropped { .. }));
		let survey = scan.finish();
		assert_eq!(survey.modules[0].source, "second");
		assert_eq!(survey.modules[0].kind, ModuleKind::VirtualXexp);
	}

	/// A patch stored without a base by one update is removed when a later
	/// update applies a patch of the same name, so no unknown row remains.
	#[test]
	fn an_applied_patch_removes_the_earlier_unapplied_one() {
		let nomni = build(ImageFlags::empty(), 0x11);
		let early_patch = xex2::delta::create_delta_patch(&nomni, &build(ImageFlags::empty(), 0x22)).unwrap();
		let late_patch = xex2::delta::create_delta_patch(&nomni, &build(ImageFlags::empty(), 0x33)).unwrap();
		let base = base_of(&[("dash.xex", &build(ImageFlags::empty(), 0x44))]);
		let filter = filter_of(&["image-flags=IMAGE_SLOT_8"]);
		let mut scan = UpdateScan::new(&base, &filter);

		let applied = scan.state.files.install([("nomni.xexp".to_owned(), early_patch)]).unwrap();
		scan.state.record("early", None, &applied);
		let applied =
			scan.state.files.install([("nomni.xex".to_owned(), nomni), ("nomni.xexp".to_owned(), late_patch)]).unwrap();
		scan.state.record("late", None, &applied);

		assert_eq!(applied.removed, [FlashName::new("nomni.xexp")]);
		assert!(scan.state.files.get("nomni.xexp").is_none());
		let rows: Vec<_> = scan.state.origins.iter().map(|(name, origin)| (name.as_str(), origin.kind)).collect();
		assert_eq!(rows, [("dash.xex", ModuleKind::BaseXex), ("nomni.xex", ModuleKind::VirtualXexp)]);

		let survey = scan.finish();
		assert!(survey.modules.is_empty());
		assert!(survey.failures.is_empty());
	}

	#[test]
	fn a_delta_patched_module_is_inspected_in_memory() {
		let base = patched_base();
		let survey = patched_survey(&base, &[]);

		assert!(survey.failures.is_empty());
		assert_eq!(names(survey.modules.iter()), ["dash.xex", "nomni.xexp", "xam.xex"]);

		let dash = &survey.modules[0];
		assert_eq!(dash.kind, ModuleKind::VirtualXexp);
		assert_eq!(dash.source, "update");
		assert_eq!(dash.metadata.image_flags, ImageFlags::IMAGE_SLOT_8);
		assert!(!dash.metadata.target_unresolved);
		assert_eq!(dash.metadata.machine, TargetMachine::Devkit);
		assert_eq!(dash.metadata.device_id, DeviceIdField::Absent);
		assert_eq!(survey.modules[2].kind, ModuleKind::BaseXex);
		assert_eq!(survey.modules[2].source, "fs_1888.zip:xam.xex");

		let markdown = survey.to_report().to_markdown();
		let image_flags = ["0x00010000", "IMAGE_SLOT_8"].map(crate::report::escape_markdown).join("<br>");
		let dash_row = markdown.lines().find(|line| line.starts_with("| dash&#46;xex |")).unwrap();
		assert!(dash_row.contains("| virtual XEXP result | devkit |"), "{dash_row}");
		assert!(dash_row.contains(&format!("| {image_flags} |")), "{dash_row}");
		assert!(dash_row.ends_with("| none | absent | match |"), "{dash_row}");
	}

	#[test]
	fn flag_filters_accept_printed_names_and_numeric_masks() {
		let base = patched_base();

		for condition in
			["image-flags=IMAGE_SLOT_8", "image-flags=image_slot_8", "image-flags=0x10000", "image-flags=65536"]
		{
			let survey = patched_survey(&base, &[condition]);
			assert_eq!(names(survey.selected()), ["dash.xex"], "{condition}");
			assert_eq!(unknown(&survey), ["nomni.xexp"], "{condition}");
		}

		for condition in ["module-flags=TITLE", "module-flags=1"] {
			let survey = patched_survey(&base, &[condition]);
			assert_eq!(names(survey.selected()), ["dash.xex", "xam.xex"], "{condition}");
		}

		// Builder modules allow every region, which allows each named one.
		for condition in ["game-regions=ALL", "game-regions=NORTH_AMERICA,EUROPE", "game-regions=0xff"] {
			let survey = patched_survey(&base, &[condition]);
			assert_eq!(names(survey.selected()), ["dash.xex", "xam.xex"], "{condition}");
		}

		for (condition, error) in [
			("image-flags=IMAGE_SLOT_99", "unknown flag \"IMAGE_SLOT_99\""),
			("image-flags=0", "mask 0 has no bit set"),
			("image-flags=0xZZ", "invalid mask 0xZZ"),
			("slot=8", "unknown filter field slot"),
			("kind=virtual-xexp", "unknown kind virtual-xexp"),
			("device-id=12", "device ID \"12\" is not absent, present or 40 hex digits"),
		] {
			let message = condition.parse::<Condition>().unwrap_err().to_string();
			assert!(message.starts_with(error), "{condition}: {message}");
		}
	}

	#[test]
	fn conditions_must_all_hold() {
		let base = patched_base();

		let survey = patched_survey(&base, &["name=XAM.XEX", "image-flags=IMAGE_SLOT_9"]);
		assert_eq!(names(survey.selected()), ["xam.xex"]);

		let survey = patched_survey(&base, &["name=xam.xex", "image-flags=IMAGE_SLOT_8"]);
		assert!(survey.modules.is_empty());

		let survey = patched_survey(&base, &["kind=base_xex", "image-flags=IMAGE_SLOT_7,IMAGE_SLOT_9"]);
		assert_eq!(names(survey.selected()), ["xam.xex"]);

		let survey = patched_survey(&base, &["kind=base_xex", "image-flags=IMAGE_SLOT_7,IMAGE_SLOT_8"]);
		assert!(survey.modules.is_empty());

		let survey = patched_survey(&base, &["kind=virtual_xexp", "signed-by=devkit", "bounding-path=none"]);
		assert_eq!(names(survey.selected()), ["dash.xex"]);

		let survey = patched_survey(&base, &["signed-by=retail", "device-id=absent"]);
		assert!(survey.selected().next().is_none());
		assert_eq!(unknown(&survey), ["nomni.xexp"]);
	}

	/// A delta patch file whose target was not rebuilt, and a module whose
	/// headers fail to verify, stay as unknown under conditions on signed
	/// fields instead of being dropped as non-matches.
	#[test]
	fn undecided_modules_are_kept_as_unknown() {
		let base = patched_base();
		let survey = patched_survey(&base, &["image-flags=IMAGE_SLOT_8"]);

		let orphan = survey.modules.iter().find(|module| module.name == "nomni.xexp").unwrap();
		assert_eq!(orphan.kind, ModuleKind::UnappliedXexp);
		assert_eq!(orphan.selection, Selection::Unknown);
		assert!(!orphan.metadata.image_flags.contains(ImageFlags::IMAGE_SLOT_8));

		let json = survey.to_json();
		assert_eq!(json["modules"][0]["name"], "dash.xex");
		assert_eq!(json["modules"][0]["filter"], "match");
		assert_eq!(json["modules"][0]["target_metadata_unknown"], false);
		assert_eq!(json["modules"][1]["kind"], "unapplied_xexp");
		assert_eq!(json["modules"][1]["filter"], "unknown");
		assert_eq!(json["modules"][1]["target_metadata_unknown"], true);

		let markdown = survey.to_report().to_markdown();
		let orphan_row = markdown.lines().find(|line| line.starts_with("| nomni&#46;xexp |")).unwrap();
		let unknown_text = crate::report::escape_markdown(selection_text(Selection::Unknown));
		assert!(orphan_row.ends_with(&format!("| {unknown_text} |")), "{orphan_row}");

		// Name and kind are known for every module.
		let by_kind = patched_survey(&base, &["kind=unapplied_xexp"]);
		assert_eq!(names(by_kind.selected()), ["nomni.xexp"]);

		let unverified = b"XEX2\0\0\0\0\xff\xff\xff\xff";
		let base = base_of(&[("dash.xex", &build(ImageFlags::IMAGE_SLOT_8, 0x11)), ("bad.xex", unverified)]);
		let failures = |conditions: &[&str]| -> Vec<String> {
			let filter = filter_of(conditions);
			UpdateScan::new(&base, &filter).finish().failures.into_iter().map(|failure| failure.name).collect()
		};
		assert_eq!(failures(&["image-flags=IMAGE_SLOT_8"]), ["bad.xex"]);
		assert_eq!(failures(&["kind=base_xex", "signed-by=devkit"]), ["bad.xex"]);
		assert!(failures(&["name=dash.xex"]).is_empty());
		assert!(failures(&["kind=update_xex"]).is_empty());
	}

	#[test]
	fn info_runs_on_a_virtual_xexp_result() {
		let base = patched_base();
		let info = |survey: &FlashSurvey<'_>, fmt| {
			crate::flash_modules_output(
				survey,
				fmt,
				"info",
				|headers| crate::info_json(headers.xex(), headers.bytes(), true),
				|headers| crate::info_report(headers.xex(), headers.bytes(), true),
			)
			.unwrap()
		};

		let survey = patched_survey(&base, &["image-flags=IMAGE_SLOT_8"]);
		let json: serde_json::Value = serde_json::from_str(&info(&survey, OutputFormat::Json)).unwrap();
		assert_eq!(json["modules"].as_array().unwrap().len(), 1);
		let dash = &json["modules"][0];
		assert_eq!(dash["name"], "dash.xex");
		assert_eq!(dash["kind"], "virtual_xexp");
		assert_eq!(dash["signed_by"], "devkit");
		assert_eq!(dash["info"]["image_flags"]["names"], serde_json::json!(["IMAGE_SLOT_8"]));
		assert!(dash["info"]["page_descriptors"].as_array().is_some_and(|descriptors| !descriptors.is_empty()));
		assert_eq!(json["unknown"][0]["name"], "nomni.xexp");
		assert_eq!(json["failures"], serde_json::json!([]));

		let markdown = info(&survey, OutputFormat::Markdown);
		assert!(markdown.starts_with("## Selected Modules\n"), "{markdown}");
		assert!(markdown.contains("\n## dash&#46;xex&#58; Module Info\n"), "{markdown}");
		assert!(markdown.contains("\n## dash&#46;xex&#58; Page Descriptors\n"), "{markdown}");
		assert!(markdown.contains("\n## Unknown Modules\n"), "{markdown}");

		// Several modules give one JSON document and one heading per section.
		let survey = patched_survey(&base, &["module-flags=TITLE"]);
		let json: serde_json::Value = serde_json::from_str(&info(&survey, OutputFormat::Json)).unwrap();
		let modules: Vec<_> = json["modules"].as_array().unwrap().iter().map(|module| &module["name"]).collect();
		assert_eq!(modules, ["dash.xex", "xam.xex"]);
		let markdown = info(&survey, OutputFormat::Markdown);
		for name in ["dash&#46;xex", "xam&#46;xex"] {
			assert_eq!(markdown.matches(&format!("\n## {name}&#58; Module Info\n")).count(), 1, "{markdown}");
		}
	}

	#[test]
	fn single_module_operations_need_exactly_one_inspectable_module() {
		let base = patched_base();

		let error = patched_survey(&base, &[]).single().unwrap_err();
		let FlashError::NotOneModule { selected, uninspectable } = &error else {
			panic!("{error}");
		};
		assert_eq!(selected, &["dash.xex", "nomni.xexp", "xam.xex"]);
		assert!(uninspectable.is_empty());

		let survey = patched_survey(&base, &["image-flags=IMAGE_SLOT_8"]);
		let error = survey.single().unwrap_err();
		let FlashError::NotOneModule { selected, uninspectable } = &error else {
			panic!("{error}");
		};
		assert_eq!(selected, &["dash.xex"]);
		assert_eq!(uninspectable, &["nomni.xexp"]);

		let error = patched_survey(&base, &["name=none.xex"]).single().unwrap_err();
		assert!(error.to_string().starts_with("the operation needs exactly one module; the filters select no modules"));

		for conditions in
			[&["name=dash.xex"][..], &["kind=virtual_xexp"], &["name=dash.xex", "image-flags=IMAGE_SLOT_8"]]
		{
			let survey = patched_survey(&base, conditions);
			assert_eq!(survey.single().unwrap().name, "dash.xex", "{conditions:?}");
		}
	}

	/// A XEX file stored in an update archive keeps only its headers in the
	/// survey, and is read again for an operation that needs its image.
	#[test]
	fn an_archive_xex_is_read_again_for_its_image() {
		let directory = tempfile::tempdir().unwrap();
		let tool = build(ImageFlags::IMAGE_SLOT_8, 0x66);
		let update = directory.path().join("update.zip");
		fs::write(&update, zip_of(&[("readme.txt", b"text"), ("tools/tool.xex", &tool)])).unwrap();
		let base = patched_base();
		let filter = filter_of(&["kind=input_xex"]);

		let survey = FlashSurvey::new(&base, &[update], &filter).unwrap();
		let module = survey.single().unwrap();
		assert_eq!(module.name, "tool.xex");
		let ModuleLocation::Loose { headers, .. } = &module.location else {
			panic!("an archive XEX is not a flash file");
		};
		assert!(headers.len() < tool.len());
		assert_eq!(survey.headers(module).unwrap().bytes(), headers.as_slice());

		let loaded = survey.load(module).unwrap();
		let expected = Xex2::parse(&tool).unwrap().extract_basefile(&tool).unwrap();
		assert_eq!(loaded.image, expected);
		assert!(loaded.patched_headers.is_none());
	}

	/// An update directory is searched recursively in path order. Files are
	/// told apart by magic, symbolic links are not followed, and each XEX
	/// file is labeled with its path and read again from it.
	#[test]
	fn an_update_directory_is_read_file_by_file() {
		let directory = tempfile::tempdir().unwrap();
		let update = directory.path().join("update");
		let tool = build(ImageFlags::IMAGE_SLOT_8, 0x66);
		let helper = build(ImageFlags::IMAGE_SLOT_8, 0x77);
		fs::create_dir_all(update.join("b/nested")).unwrap();
		fs::create_dir_all(update.join("a")).unwrap();
		fs::write(update.join("b/nested/tool.xex"), &tool).unwrap();
		fs::write(update.join("a/helper.bin"), &helper).unwrap();
		fs::write(update.join("a/readme.txt"), b"text").unwrap();
		let outside = directory.path().join("outside");
		fs::create_dir_all(&outside).unwrap();
		fs::write(outside.join("linked.xex"), &tool).unwrap();
		#[cfg(unix)]
		{
			std::os::unix::fs::symlink(&outside, update.join("c")).unwrap();
			std::os::unix::fs::symlink(outside.join("linked.xex"), update.join("linked.xex")).unwrap();
		}
		let base = patched_base();
		let filter = filter_of(&["kind=input_xex"]);

		let survey = FlashSurvey::new(&base, std::slice::from_ref(&update), &filter).unwrap();
		let rows: Vec<_> = survey.modules.iter().map(|module| (module.name.as_str(), module.source.as_str())).collect();
		let helper_source = update.join("a").join("helper.bin").display().to_string();
		let tool_source = update.join("b").join("nested").join("tool.xex").display().to_string();
		assert_eq!(rows, [("helper.bin", helper_source.as_str()), ("tool.xex", tool_source.as_str())]);
		assert!(survey.failures.is_empty());

		let error = survey.single().unwrap_err();
		assert!(matches!(error, FlashError::NotOneModule { .. }), "{error}");
		let loaded = survey.load(&survey.modules[1]).unwrap();
		assert_eq!(loaded.image, Xex2::parse(&tool).unwrap().extract_basefile(&tool).unwrap());
	}

	/// Base directory files are inserted in path order, so of two names that
	/// differ only in ASCII case the later path wins on every platform.
	#[test]
	fn base_directory_files_are_read_in_path_order() {
		let directory = tempfile::tempdir().unwrap();
		fs::write(directory.path().join("xam.xex"), build(ImageFlags::IMAGE_SLOT_9, 0x22)).unwrap();
		fs::write(directory.path().join("XAM.xex"), build(ImageFlags::IMAGE_SLOT_7, 0x11)).unwrap();
		// A file system that ignores case holds one file under both names.
		if fs::read_dir(directory.path()).unwrap().count() < 2 {
			return;
		}

		let base = BaseFiles::read(directory.path()).unwrap();
		let file_names: Vec<_> = base.files.iter().map(|file| file.name.as_str()).collect();
		assert_eq!(file_names, ["XAM.xex", "xam.xex"]);

		let survey = FlashSurvey::new(&base, &[], &ModuleFilter::default()).unwrap();
		assert_eq!(names(survey.modules.iter()), ["xam.xex"]);
		assert_eq!(survey.modules[0].source, directory.path().join("xam.xex").display().to_string());
		assert_eq!(survey.modules[0].metadata.image_flags, ImageFlags::IMAGE_SLOT_9);
	}

	/// An update input that is not a package is parsed as a ZIP archive, so
	/// an empty archive is accepted, and other files are rejected by path.
	#[test]
	fn an_empty_zip_update_is_accepted() {
		let directory = tempfile::tempdir().unwrap();
		let empty = directory.path().join("empty.zip");
		fs::write(&empty, zip_of(&[])).unwrap();
		assert!(!fs::read(&empty).unwrap().starts_with(b"PK\x03\x04"));
		let base = patched_base();

		let survey = FlashSurvey::new(&base, std::slice::from_ref(&empty), &ModuleFilter::default()).unwrap();
		assert_eq!(survey.inputs.len(), 1);
		assert_eq!(names(survey.modules.iter()), ["dash.xex", "xam.xex"]);

		let invalid = directory.path().join("notes.txt");
		fs::write(&invalid, b"not an update").unwrap();
		let error = FlashSurvey::new(&base, std::slice::from_ref(&invalid), &ModuleFilter::default()).err().unwrap();
		let expected = format!("{} is neither a directory, an XContent package nor a ZIP archive", invalid.display());
		assert_eq!(error.to_string(), expected);
	}

	/// A devkit-signed XEX whose signed BoundingPath header is two bytes
	/// long, shorter than its own size field.
	fn malformed_bounding_path() -> Vec<u8> {
		const OPTIONAL_HEADER_COUNT_OFFSET: usize = 0x14;
		const OPTIONAL_HEADERS_OFFSET: usize = 0x18;
		const SECURITY_OFFSET_FIELD: usize = 0x10;
		const SIGNATURE_OFFSET: usize = 0x08;
		const IMAGE_INFO_OFFSET: usize = 0x108;
		const IMAGE_INFO_SIGNED_SIZE: usize = 0x74;
		const HEADER_HASH_OFFSET: usize = 0x5C;
		let word = |data: &[u8], offset: usize| u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap());

		let mut image = vec![0u8; 0x1_0000];
		image[..2].copy_from_slice(b"MZ");
		let mut data = Xex2Builder::new(image)
			.load_address(VirtualAddress(LOAD_ADDRESS))
			.bounding_path(BoundingPath::new(r"\Device\Flash\dash.xex").unwrap())
			.encrypt(EncryptionTarget::Devkit)
			.build()
			.unwrap();
		let security_offset = word(&data, SECURITY_OFFSET_FIELD) as usize;

		let entry = (0..word(&data, OPTIONAL_HEADER_COUNT_OFFSET) as usize)
			.map(|index| OPTIONAL_HEADERS_OFFSET + index * 8)
			.find(|&entry| word(&data, entry) == OptionalHeaderKey::BoundingPath as u32)
			.unwrap();
		let blob = word(&data, entry + 4) as usize;
		data[blob..blob + 4].copy_from_slice(&2u32.to_be_bytes());

		let xex = Xex2::parse(&data).unwrap();
		let header_hash = xex2::hashes::compute_header_hash(&data, &xex.header, &xex.security_info).unwrap();
		let image_info = security_offset + IMAGE_INFO_OFFSET;
		data[image_info + HEADER_HASH_OFFSET..image_info + HEADER_HASH_OFFSET + 20].copy_from_slice(&*header_hash);
		let digest =
			xecrypt::symmetric::xe_crypt_rot_sum_sha(&data[image_info..image_info + IMAGE_INFO_SIGNED_SIZE], &[]);
		let signature = xecrypt::xex_sig::sign_devkit(&digest).unwrap();
		data[security_offset + SIGNATURE_OFFSET..security_offset + IMAGE_INFO_OFFSET].copy_from_slice(&signature);

		data
	}

	/// A signed BoundingPath header too short to hold a path is present,
	/// not absent: `present` matches it, while `none` and a path do not.
	#[test]
	fn a_malformed_bounding_path_is_present() {
		let dash = malformed_bounding_path();
		let headers = SignedHeaders::from_xex_file(&dash).unwrap();
		assert_eq!(headers.machine(), TargetMachine::Devkit);
		assert_eq!(ModuleMetadata::new(&headers).bounding_path, BoundingPathField::Malformed { len: 2 });

		let base = base_of(&[("dash.xex", &dash), ("xam.xex", &build(ImageFlags::empty(), 0x22))]);
		let selected = |conditions: &[&str]| -> Vec<String> {
			let filter = filter_of(conditions);
			UpdateScan::new(&base, &filter).finish().modules.into_iter().map(|module| module.name).collect()
		};
		assert_eq!(selected(&["bounding-path=present"]), ["dash.xex"]);
		assert_eq!(selected(&["bounding-path=none"]), ["xam.xex"]);
		assert!(selected(&[r"bounding-path=\Device\Flash\dash.xex"]).is_empty());

		let filter = ModuleFilter::default();
		let survey = UpdateScan::new(&base, &filter).finish();
		let json = survey.to_json();
		assert_eq!(json["modules"][0]["bounding_path"], serde_json::json!({ "present": true, "malformed_size": 2 }));
		assert_eq!(json["modules"][1]["bounding_path"], serde_json::json!({ "present": false }));
		let markdown = survey.to_report().to_markdown();
		let dash_row = markdown.lines().find(|line| line.starts_with("| dash&#46;xex |")).unwrap();
		let malformed = crate::report::escape_markdown("present: malformed (0x2 bytes)");
		assert!(dash_row.contains(&format!("| {malformed} |")), "{dash_row}");
	}
}
