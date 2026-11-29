//! The `--filter FIELD=VALUE` conditions of the `flash` command.

use std::num::ParseIntError;
use std::str::FromStr;

use bitflags::Flags;
use xenon_types::DeviceId;
use xenon_types::GameRegion;
use xex2::opt::AllowedMediaTypes;
use xex2::opt::ImageFlags;
use xex2::opt::ModuleFlags;
use xex2::writer::TargetMachine;

use super::BoundingPathField;
use super::DeviceIdField;
use super::ModuleKind;
use super::ModuleMetadata;
use super::machine_name;
use crate::flags::UNRESTRICTED_GAME_REGIONS;

/// A `--filter` value that does not parse.
#[derive(Debug, thiserror::Error)]
pub enum FilterError {
	#[error(
		"expected FIELD=VALUE, FIELD one of name, kind, signed-by, module-flags, image-flags, allowed-media, \
		 game-regions, bounding-path, device-id"
	)]
	MissingSeparator,
	#[error(
		"unknown filter field {field}; expected one of name, kind, signed-by, module-flags, image-flags, \
		 allowed-media, game-regions, bounding-path, device-id"
	)]
	UnknownField { field: String },
	#[error("the {field} value is empty")]
	EmptyValue { field: &'static str },
	#[error("unknown kind {value}; expected one of {}", ModuleKind::ALL.map(ModuleKind::key).join(", "))]
	UnknownKind { value: String },
	#[error("unknown signer {value}; expected retail or devkit")]
	UnknownSigner { value: String },
	#[error("invalid mask {token}")]
	InvalidMask { token: String, source: ParseIntError },
	#[error("mask {token} has no bit set")]
	EmptyMask { token: String },
	#[error("unknown flag {token:?}; expected a numeric mask or one of {}", .field.name_list())]
	UnknownFlag { field: FlagField, token: String },
	#[error("device ID {value:?} is not absent, present or 40 hex digits")]
	InvalidDeviceId { value: String },
}

/// How a module passes a filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
	/// Every condition holds.
	Match,
	/// No condition fails, but a condition on signed fields cannot be
	/// decided: the module is a delta patch file whose target was not
	/// rebuilt, or its headers fail to verify.
	Unknown,
}

impl Selection {
	pub fn key(self) -> &'static str {
		match self {
			Selection::Match => "match",
			Selection::Unknown => "unknown",
		}
	}
}

/// The conditions of a module filter; a module must meet all of them.
#[derive(Debug, Default)]
pub struct ModuleFilter {
	conditions: Vec<Condition>,
}

impl ModuleFilter {
	pub fn new(conditions: Vec<Condition>) -> Self {
		Self { conditions }
	}

	/// How the module passes the filter, or `None` when a condition fails.
	/// `metadata` is `None` for a module whose headers fail to verify. The
	/// signed fields of a delta patch file whose target was not rebuilt
	/// describe the patch file, so conditions on them are not decided.
	pub fn select(&self, name: &str, kind: ModuleKind, metadata: Option<&ModuleMetadata>) -> Option<Selection> {
		let metadata = metadata.filter(|metadata| !metadata.target_unresolved);
		let mut selection = Selection::Match;
		for condition in &self.conditions {
			match condition.holds(name, kind, metadata) {
				Some(true) => {}
				Some(false) => return None,
				None => selection = Selection::Unknown,
			}
		}

		Some(selection)
	}
}

/// One `FIELD=VALUE` condition.
#[derive(Debug, Clone)]
pub enum Condition {
	/// The module name, ignoring ASCII case.
	Name(String),
	Kind(ModuleKind),
	SignedBy(TargetMachine),
	/// Every term holds for the field's value.
	Flags(FlagField, Vec<FlagTerm>),
	BoundingPath(BoundingPathCondition),
	DeviceId(DeviceIdCondition),
}

impl Condition {
	/// Whether the condition holds, or `None` when it reads signed fields
	/// that are unknown.
	fn holds(&self, name: &str, kind: ModuleKind, metadata: Option<&ModuleMetadata>) -> Option<bool> {
		let holds = match self {
			Condition::Name(expected) => expected.eq_ignore_ascii_case(name),
			Condition::Kind(expected) => *expected == kind,
			Condition::SignedBy(machine) => metadata?.machine == *machine,
			Condition::Flags(field, terms) => {
				let bits = field.bits(metadata?);
				terms.iter().all(|term| term.holds(bits))
			}
			Condition::BoundingPath(condition) => condition.holds(&metadata?.bounding_path),
			Condition::DeviceId(condition) => condition.holds(metadata?.device_id),
		};

		Some(holds)
	}
}

impl FromStr for Condition {
	type Err = FilterError;

	fn from_str(spec: &str) -> Result<Self, FilterError> {
		let (field, value) = spec.split_once('=').ok_or(FilterError::MissingSeparator)?;
		match field {
			"name" if value.is_empty() => Err(FilterError::EmptyValue { field: "name" }),
			"name" => Ok(Condition::Name(value.to_owned())),
			"kind" => ModuleKind::ALL
				.into_iter()
				.find(|kind| kind.key() == value)
				.map(Condition::Kind)
				.ok_or_else(|| FilterError::UnknownKind { value: value.to_owned() }),
			"signed-by" => [TargetMachine::Retail, TargetMachine::Devkit]
				.into_iter()
				.find(|machine| machine_name(*machine) == value)
				.map(Condition::SignedBy)
				.ok_or_else(|| FilterError::UnknownSigner { value: value.to_owned() }),
			"module-flags" => FlagField::ModuleFlags.parse(value),
			"image-flags" => FlagField::ImageFlags.parse(value),
			"allowed-media" => FlagField::AllowedMedia.parse(value),
			"game-regions" => FlagField::GameRegions.parse(value),
			"bounding-path" => Ok(Condition::BoundingPath(match value {
				"" => return Err(FilterError::EmptyValue { field: "bounding-path" }),
				"none" => BoundingPathCondition::Absent,
				"present" => BoundingPathCondition::Present,
				path => BoundingPathCondition::Equals(path.to_owned()),
			})),
			"device-id" => Ok(Condition::DeviceId(match value {
				"absent" => DeviceIdCondition::Absent,
				"present" => DeviceIdCondition::Present,
				id => DeviceIdCondition::Equals(parse_device_id(id)?),
			})),
			_ => Err(FilterError::UnknownField { field: field.to_owned() }),
		}
	}
}

/// A flag word of the signed headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagField {
	ModuleFlags,
	ImageFlags,
	AllowedMedia,
	GameRegions,
}

impl FlagField {
	fn bits(self, metadata: &ModuleMetadata) -> u32 {
		match self {
			FlagField::ModuleFlags => metadata.module_flags.bits(),
			FlagField::ImageFlags => metadata.image_flags.bits(),
			FlagField::AllowedMedia => metadata.allowed_media_types.bits(),
			FlagField::GameRegions => metadata.game_regions,
		}
	}

	/// The names the field's flags are printed with, and their bits.
	fn names(self) -> Vec<(&'static str, u32)> {
		fn defined<F>() -> impl Iterator<Item = (&'static str, u32)>
		where
			F: Flags<Bits = u32>,
		{
			F::FLAGS.iter().filter(|flag| !flag.name().is_empty()).map(|flag| (flag.name(), flag.value().bits()))
		}

		match self {
			FlagField::ModuleFlags => defined::<ModuleFlags>().collect(),
			FlagField::ImageFlags => defined::<ImageFlags>().collect(),
			FlagField::AllowedMedia => defined::<AllowedMediaTypes>().collect(),
			FlagField::GameRegions => defined::<GameRegion>().chain([UNRESTRICTED_GAME_REGIONS]).collect(),
		}
	}

	fn name_list(self) -> String {
		self.names().iter().map(|(name, _)| *name).collect::<Vec<_>>().join(", ")
	}

	/// Parse comma-separated flag names and numeric masks.
	fn parse(self, value: &str) -> Result<Condition, FilterError> {
		let names = self.names();
		let terms = value
			.split(',')
			.map(|token| {
				let token = token.trim();
				if token.starts_with(|character: char| character.is_ascii_digit()) {
					let bits = crate::parse_u32(token)
						.map_err(|source| FilterError::InvalidMask { token: token.to_owned(), source })?;
					if bits == 0 {
						return Err(FilterError::EmptyMask { token: token.to_owned() });
					}

					return Ok(FlagTerm { bits, any: false });
				}

				let Some((_, bits)) = names.iter().find(|(name, _)| name.eq_ignore_ascii_case(token)) else {
					return Err(FilterError::UnknownFlag { field: self, token: token.to_owned() });
				};

				// ImageFlags are printed with every name that shares a set
				// bit, so a multi-bit field such as PAGE_TYPE_MASK is named,
				// and matches, when any of its bits is set.
				Ok(FlagTerm { bits: *bits, any: self == FlagField::ImageFlags })
			})
			.collect::<Result<Vec<_>, _>>()?;

		Ok(Condition::Flags(self, terms))
	}
}

/// One flag name or numeric mask of a flag condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagTerm {
	bits: u32,
	/// Whether one set bit suffices, rather than all of them.
	any: bool,
}

impl FlagTerm {
	fn holds(self, value: u32) -> bool {
		if self.any { value & self.bits != 0 } else { value & self.bits == self.bits }
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundingPathCondition {
	Absent,
	/// The header is present, even when it is malformed.
	Present,
	/// The parsed path, ignoring ASCII case.
	Equals(String),
}

impl BoundingPathCondition {
	fn holds(&self, bounding_path: &BoundingPathField) -> bool {
		match self {
			BoundingPathCondition::Absent => *bounding_path == BoundingPathField::Absent,
			BoundingPathCondition::Present => *bounding_path != BoundingPathField::Absent,
			BoundingPathCondition::Equals(expected) => {
				matches!(bounding_path, BoundingPathField::Present(path) if path.eq_ignore_ascii_case(expected))
			}
		}
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceIdCondition {
	Absent,
	/// The header is present, even when it is malformed.
	Present,
	Equals(DeviceId),
}

impl DeviceIdCondition {
	fn holds(&self, device_id: DeviceIdField) -> bool {
		match self {
			DeviceIdCondition::Absent => device_id == DeviceIdField::Absent,
			DeviceIdCondition::Present => device_id != DeviceIdField::Absent,
			DeviceIdCondition::Equals(expected) => device_id == DeviceIdField::Present(*expected),
		}
	}
}

/// A device ID as printed: 40 hex digits.
fn parse_device_id(text: &str) -> Result<DeviceId, FilterError> {
	let invalid = || FilterError::InvalidDeviceId { value: text.to_owned() };
	let digit = |byte: u8| char::from(byte).to_digit(16).ok_or_else(invalid);

	let mut id = [0u8; 0x14];
	if text.len() != id.len() * 2 {
		return Err(invalid());
	}

	for (byte, [high, low]) in id.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
		let (high, low) = (digit(*high)?, digit(*low)?);
		*byte = ((high << 4) | low) as u8;
	}

	Ok(DeviceId(id))
}
