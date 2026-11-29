use bitflags::Flags;
use xenon_types::GameRegion;
use xex2::opt::ImageFlags;

/// The GameRegions value that allows every region, and the name it is printed as.
pub const UNRESTRICTED_GAME_REGIONS: (&str, u32) = ("ALL", 0xFFFF_FFFF);

/// Flag bits with the names of the defined flags they set.
#[derive(Debug, PartialEq, Eq)]
pub struct DecodedFlags {
	pub bits: u32,
	pub names: Vec<&'static str>,
	/// Set bits that no listed name covers.
	pub unknown: u32,
}

impl DecodedFlags {
	/// Names every defined flag whose bits are all set, skipping a flag whose bits earlier
	/// names already cover.
	pub fn new<F>(flags: F) -> Self
	where
		F: Flags<Bits = u32>,
	{
		let mut iter = flags.iter_names();
		let names = iter.by_ref().map(|(name, _)| name).collect();
		let unknown = iter.remaining().bits();

		Self { bits: flags.bits(), names, unknown }
	}

	/// Names every defined flag that shares a set bit, so a nonzero `PAGE_TYPE_MASK` field is
	/// named whichever of its bits are set.
	pub fn image_flags(flags: ImageFlags) -> Self {
		let mut names = Vec::new();
		let mut covered = 0u32;
		for flag in ImageFlags::FLAGS {
			let set = flag.value().bits() & flags.bits();
			if set == 0 {
				continue;
			}

			covered |= set;
			names.push(flag.name());
		}

		Self { bits: flags.bits(), names, unknown: flags.bits() & !covered }
	}

	/// All bits set means unrestricted: `Xex2Builder` writes it, as do retail images. It is
	/// shown as `ALL` instead of the named regions and the unnamed bits.
	pub fn game_regions(bits: u32) -> Self {
		let (name, unrestricted) = UNRESTRICTED_GAME_REGIONS;
		if bits == unrestricted {
			return Self { bits, names: vec![name], unknown: 0 };
		}

		Self::new(GameRegion::from_bits_retain(bits))
	}

	/// The raw value, then one line per name, then any unknown bits.
	pub fn to_lines(&self) -> Vec<String> {
		let mut lines = vec![format!("{:#010x}", self.bits)];
		lines.extend(self.names.iter().map(|name| (*name).to_owned()));
		if self.unknown != 0 {
			lines.push(format!("Unknown({:#010x})", self.unknown));
		}

		lines
	}

	pub fn to_json(&self) -> serde_json::Value {
		serde_json::json!({ "bits": self.bits, "names": self.names, "unknown": self.unknown })
	}
}

#[cfg(test)]
mod tests {
	use xex2::opt::AllowedMediaTypes;
	use xex2::opt::ModuleFlags;
	use xex2::opt::SystemFlags;

	use super::*;

	#[test]
	fn module_flags() {
		let decoded = DecodedFlags::new(ModuleFlags::from_bits_retain(0x0000_0009 | 0x100));

		assert_eq!(decoded.to_lines().join("\n"), "0x00000109\nTITLE\nDLL\nUnknown(0x00000100)");
		assert_eq!(
			decoded.to_json(),
			serde_json::json!({ "bits": 0x109, "names": ["TITLE", "DLL"], "unknown": 0x100 })
		);
	}

	#[test]
	fn image_flags_name_partial_composites() {
		let flags = ImageFlags::from_bits_retain(0x1001_0005);
		let decoded = DecodedFlags::image_flags(flags);

		assert_eq!(
			decoded.to_lines().join("\n"),
			"0x10010005\nIMAGE_SLOT_8\nSMALL_PAGES\nPAGE_TYPE_MASK\nUnknown(0x00000001)"
		);
		assert_eq!(DecodedFlags::image_flags(ImageFlags::from_bits_retain(0x6)).names, ["PAGE_TYPE_MASK"]);

		// The second policy bit and the second revocation bit have no names.
		let unnamed = DecodedFlags::image_flags(ImageFlags::from_bits_retain(0x6000_0030));
		assert_eq!(unnamed.names, ["NO_REGION_CHECK", "POLICY_REQUIRED"]);
		assert_eq!(unnamed.unknown, 0x4000_0020);
	}

	#[test]
	fn allowed_media_types() {
		let decoded = DecodedFlags::new(AllowedMediaTypes::from_bits_retain(0x0000_0005 | 0x40));

		assert_eq!(decoded.names, ["HARD_DISK", "DVD_CD"]);
		assert_eq!(decoded.unknown, 0x40);
	}

	#[test]
	fn system_flags() {
		let decoded = DecodedFlags::new(SystemFlags::from_bits_retain(0x0000_0041 | 0x10));

		assert_eq!(
			decoded.to_json(),
			serde_json::json!({ "bits": 0x51, "names": ["NO_FORCED_REBOOT", "INSECURE_SOCKETS"], "unknown": 0x10 })
		);
	}

	#[test]
	fn game_regions() {
		let unrestricted = DecodedFlags::game_regions(0xFFFF_FFFF);
		assert_eq!(unrestricted.to_lines().join("\n"), "0xffffffff\nALL");
		assert_eq!(unrestricted.unknown, 0);

		// Areas 0 to 2: sub-region 1 of area 1 has no name.
		let areas = DecodedFlags::game_regions(0x00FF_FFFF);
		assert_eq!(areas.names, ["NORTH_AMERICA", "JAPAN", "OTHER_ASIA", "AUSTRALIA_NEW_ZEALAND", "EUROPE"]);
		assert_eq!(areas.unknown, 0x0000_0200);

		// A region is named only when all of its bits are set.
		let partial = DecodedFlags::game_regions(0x0000_00FF | 0x0000_0400 | 0x8000_0000);
		assert_eq!(partial.names, ["NORTH_AMERICA"]);
		assert_eq!(partial.unknown, 0x8000_0400);
	}

	#[test]
	fn empty_values() {
		for decoded in [
			DecodedFlags::new(ModuleFlags::empty()),
			DecodedFlags::image_flags(ImageFlags::empty()),
			DecodedFlags::new(AllowedMediaTypes::empty()),
			DecodedFlags::new(SystemFlags::empty()),
			DecodedFlags::game_regions(0),
		] {
			assert_eq!(decoded.to_lines().join("\n"), "0x00000000");
			assert_eq!(decoded.to_json(), serde_json::json!({ "bits": 0, "names": [], "unknown": 0 }));
		}
	}
}
