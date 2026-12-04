//! The ordered console operations of a single-pass development kit
//! recovery.
//!
//! The recovery walks the manifest in order. Each selected row becomes one
//! console operation: an upload of a payload entry, a copy of a file already
//! uploaded, or a removal. Console paths are the device root from
//! settings.ini joined with the row's path; `file` and `copy` paths drop
//! their leading device directory.

use rootcause::IntoReport;
use rootcause::Report;

use crate::cabinet::FileIndex;
use crate::crc::UploadCrc;
use crate::error::PlanError;
use crate::group::GroupBits;
use crate::group::Platform;
use crate::group::SystemVersion;
use crate::manifest::Action;
use crate::manifest::FileTime;
use crate::package::PayloadEntry;
use crate::package::RecoveryPackage;
use crate::settings::DeviceRoot;

/// What to install on a development kit with a hard disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
	/// The console platform from `xbupdate!version`.
	pub platform: Platform,
	/// The system version to install.
	pub version: SystemVersion,
	/// Content and samples (`O` rows).
	pub optional_components: bool,
	/// System extended packages (`E` rows).
	pub extended_packages: bool,
}

impl Selection {
	/// The group state of a single-pass development kit recovery: kernel,
	/// development kit, the default font configuration, both pass classes,
	/// and the chosen components.
	pub fn group_state(&self) -> GroupBits {
		let mut state = GroupBits::KERNEL
			.union(GroupBits::DEVELOPMENT)
			.union(GroupBits::CONFIGURATION_D)
			.union(GroupBits::BASE)
			.union(GroupBits::DEFAULT_PASS);
		if self.optional_components {
			state = state.union(GroupBits::OPTIONAL);
		}

		if self.extended_packages {
			state = state.union(GroupBits::EXTENDED);
		}

		state
	}
}

/// Upload a payload entry to `name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
	pub entry: PayloadEntry,
	pub name: String,
	/// The destination is in the boot flash image.
	pub bootstrap: bool,
	pub size: u32,
	pub crc: u32,
	pub modified: FileTime,
	/// The row installs the kernel image.
	pub kernel: bool,
}

/// Copy the already uploaded `source` to `name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleCopy {
	pub name: String,
	pub source: String,
	pub modified: FileTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
	Upload(Upload),
	Copy(ConsoleCopy),
	Remove { name: String },
	RemoveDirectory { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
	steps: Vec<Step>,
}

impl Plan {
	/// Select the manifest rows for `selection` and compute the checksum of
	/// every upload. This decodes the whole payload once, so a damaged
	/// package is found before anything is sent to a console.
	pub fn new(package: &RecoveryPackage<'_>, selection: &Selection) -> Result<Self, Report<PlanError>> {
		let settings = package.settings();
		let state = selection.group_state();
		let language = settings.default_language();

		let mut steps = Vec::new();
		let mut cabinet = 0;
		let mut file = 0u16;
		let mut has_kernel = false;
		for row in package.manifest().rows() {
			let selected =
				row.applies_to_language(language) && row.group.matches(state, &selection.platform, selection.version);
			let line = row.line;
			match &row.action {
				Action::NextCabinet => {
					cabinet += 1;
					file = 0;
				}
				Action::File(file_row) => {
					let entry = PayloadEntry { cabinet, file: FileIndex(file) };
					file += 1;
					if !selected {
						continue;
					}

					let (root, bootstrap) = device_root(settings, line, &file_row.device)?;
					let kernel = row.group.bits().contains(GroupBits::KERNEL);
					has_kernel |= kernel;
					steps.push(Step::Upload(Upload {
						entry,
						name: join(root, strip_device(line, &file_row.cabinet_path)?),
						bootstrap,
						size: package.entry_size(entry),
						crc: 0,
						modified: file_row.metadata.modified,
						kernel,
					}));
				}
				Action::Copy(copy) if selected => {
					let (root, _) = device_root(settings, line, &copy.device)?;
					steps.push(Step::Copy(ConsoleCopy {
						name: join(root, strip_device(line, &copy.destination)?),
						source: join(root, strip_device(line, &copy.source)?),
						modified: copy.metadata.modified,
					}));
				}
				Action::Remove(remove) if selected => {
					let (root, _) = device_root(settings, line, &remove.device)?;
					steps.push(Step::Remove { name: join(root, &remove.path) });
				}
				Action::RemoveDirectory(remove) if selected => {
					let (root, _) = device_root(settings, line, &remove.device)?;
					steps.push(Step::RemoveDirectory { name: join(root, &remove.path) });
				}
				Action::Copy(_) | Action::Remove(_) | Action::RemoveDirectory(_) => {
					// Not selected.
				}
			}
		}

		if !has_kernel {
			return Err(PlanError::NoKernelImage {
				platform: selection.platform.0.clone(),
				version: selection.version.0,
			}
			.into_report());
		}

		let mut reader = package.payload_reader();
		for step in &mut steps {
			let Step::Upload(upload) = step else {
				continue;
			};

			let mut crc = UploadCrc::new();
			while let Some(chunk) =
				reader.next_chunk(upload.entry).map_err(|report| report.context(PlanError::Payload))?
			{
				crc.update(chunk);
			}
			upload.crc = crc.value();
		}

		Ok(Self { steps })
	}

	pub fn steps(&self) -> &[Step] {
		&self.steps
	}

	/// The bytes of all uploads.
	pub fn upload_bytes(&self) -> u64 {
		self.uploads().map(|upload| u64::from(upload.size)).sum()
	}

	pub fn uploads(&self) -> impl Iterator<Item = &Upload> {
		self.steps.iter().filter_map(|step| match step {
			Step::Upload(upload) => Some(upload),
			Step::Copy(_) | Step::Remove { .. } | Step::RemoveDirectory { .. } => None,
		})
	}
}

/// The console root of a device and whether it is in the boot flash image.
fn device_root<'s>(
	settings: &'s crate::settings::Settings,
	line: usize,
	device: &str,
) -> Result<(&'s str, bool), Report<PlanError>> {
	match settings.device(device) {
		Some(DeviceRoot::Console(root)) => Ok((root, false)),
		Some(DeviceRoot::Boot(root)) => Ok((root, true)),
		Some(DeviceRoot::Host { .. }) => Err(PlanError::HostDevice { line, device: device.to_string() }.into_report()),
		None => Err(PlanError::UnknownDevice { line, device: device.to_string() }.into_report()),
	}
}

fn strip_device(line: usize, path: &str) -> Result<&str, Report<PlanError>> {
	match path.split_once('\\') {
		Some((_, rest)) => Ok(rest),
		None => Err(PlanError::CabinetPath { line, path: path.to_string() }.into_report()),
	}
}

fn join(root: &str, path: &str) -> String {
	if root.ends_with('\\') { format!("{root}{path}") } else { format!("{root}\\{path}") }
}
