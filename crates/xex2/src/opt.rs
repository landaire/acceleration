//! Typed accessors for XEX2 optional headers.
//!
//! The XEX2 header contains a table of `(key, offset)` pairs, each
//! pointing to a different piece of metadata. This module defines
//! typed structs and enums for the values that the kernel or the
//! dashboard actually reads.
//!
//! # Example
//!
//! ```no_run
//! use xex2::Xex2;
//!
//! let data = std::fs::read("game.xex").unwrap();
//! let xex = Xex2::parse(&data).unwrap();
//!
//! if let Some(ratings) = xex.header.game_ratings() {
//!     println!("ESRB: {}", ratings.esrb);
//!     println!("PEGI: {}", ratings.pegi);
//! }
//!
//! if let Some(range) = xex.header.date_range() {
//!     println!("Not before: {:?}", range.not_before);
//!     println!("Not after:  {:?}", range.not_after);
//! }
//!
//! if let Some(tls) = xex.header.tls_info() {
//!     println!("TLS slot count: {}", tls.slot_count);
//! }
//! ```

use bitflags::bitflags;
use byteorder::BigEndian;
use byteorder::ReadBytesExt;
use num_enum::TryFromPrimitive;
use rootcause::IntoReport;
#[cfg(feature = "serde")]
use serde::Serialize;
#[cfg(feature = "serde")]
use serde::Serializer;
use std::io::Cursor;
use xenon_types::VirtualAddress;

use crate::error::Xex2Error;
use crate::header::OptionalHeaderKey;
use crate::header::Xex2Header;

#[cfg(feature = "serde")]
macro_rules! impl_bitflags_serialize {
	($t:ty) => {
		impl Serialize for $t {
			fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
				s.serialize_u32(self.bits())
			}
		}
	};
}

/// `TlsInfo` optional header: a fixed 16-byte record with no size prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct TlsInfo {
	pub slot_count: u32,
	pub raw_data_address: u32,
	pub data_size: u32,
	pub raw_data_size: u32,
}

impl TlsInfo {
	pub(crate) const SIZE: usize = 16;

	pub(crate) fn to_bytes(self) -> [u8; Self::SIZE] {
		let mut out = [0u8; Self::SIZE];
		out[0..4].copy_from_slice(&self.slot_count.to_be_bytes());
		out[4..8].copy_from_slice(&self.raw_data_address.to_be_bytes());
		out[8..12].copy_from_slice(&self.data_size.to_be_bytes());
		out[12..16].copy_from_slice(&self.raw_data_size.to_be_bytes());
		out
	}
}

/// `ResourceInfo` optional header: named regions of the loaded image, which
/// `XexGetModuleSection` looks up by name.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct ResourceInfo {
	pub resources: Vec<ResourceEntry>,
}

/// The `ResourceInfo` blob as stored: a size word that counts itself, then one
/// 16-byte entry per resource.
pub(crate) fn resource_info_bytes(resources: &[ResourceEntry]) -> Vec<u8> {
	let size = 4 + resources.len() * ResourceEntry::SIZE;
	let mut out = Vec::with_capacity(size);
	out.extend_from_slice(&(size as u32).to_be_bytes());
	for entry in resources {
		out.extend_from_slice(&entry.to_bytes());
	}

	out
}

/// One resource: its name, absolute virtual address, and size in bytes. The
/// kernel returns the address as stored, without relocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct ResourceEntry {
	pub name: ResourceName,
	pub address: VirtualAddress,
	pub size: u32,
}

impl ResourceEntry {
	pub(crate) const SIZE: usize = 16;

	fn parse(bytes: &[u8; Self::SIZE]) -> Self {
		let word = |offset: usize| u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap());

		Self {
			name: ResourceName::from_field(bytes[0..8].try_into().unwrap()),
			address: VirtualAddress(word(8)),
			size: word(12),
		}
	}

	fn to_bytes(self) -> [u8; Self::SIZE] {
		let mut out = [0u8; Self::SIZE];
		out[0..8].copy_from_slice(&self.name.field);
		out[8..12].copy_from_slice(&self.address.0.to_be_bytes());
		out[12..16].copy_from_slice(&self.size.to_be_bytes());

		out
	}
}

/// Name of a resource: one to eight bytes, none of them NUL. The kernel
/// compares names byte for byte, so case is significant. A name read from a
/// file may be empty, because the kernel accepts an all-NUL field.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResourceName {
	/// The stored field: the name, then NUL padding to eight bytes.
	field: [u8; Self::MAX_LEN],
}

impl ResourceName {
	pub const MAX_LEN: usize = 8;

	pub fn new(name: impl AsRef<[u8]>) -> crate::error::Result<Self> {
		let name = name.as_ref();
		if name.is_empty() || name.len() > Self::MAX_LEN || name.contains(&0) {
			return Err(Xex2Error::InvalidResourceName { name: name.to_vec() }.into_report());
		}

		let mut field = [0u8; Self::MAX_LEN];
		field[..name.len()].copy_from_slice(name);

		Ok(Self { field })
	}

	/// The kernel reads a stored name up to its first NUL, or all eight bytes
	/// when there is none, and ignores bytes after the NUL.
	fn from_field(mut field: [u8; Self::MAX_LEN]) -> Self {
		if let Some(end) = field.iter().position(|byte| *byte == 0) {
			field[end..].fill(0);
		}

		Self { field }
	}

	pub fn as_bytes(&self) -> &[u8] {
		let len = self.field.iter().position(|byte| *byte == 0).unwrap_or(Self::MAX_LEN);
		&self.field[..len]
	}
}

impl std::fmt::Debug for ResourceName {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "\"{self}\"")
	}
}

/// Escaped as by `<[u8]>::escape_ascii`.
impl std::fmt::Display for ResourceName {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{}", self.as_bytes().escape_ascii())
	}
}

#[cfg(feature = "serde")]
impl Serialize for ResourceName {
	fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.collect_str(self)
	}
}

/// A rating from a specific board.
///
/// Ordered by severity: `Rated(lowest) < Rated(highest) < Unknown(_) < Unrated`.
/// Unrated and Unknown values sort higher than any recognized rating so that
/// filtering "at most rating X" excludes content that can't be verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rating<T> {
	Rated(T),
	/// The raw byte didn't match any known variant for this board. Used when
	/// a newer console firmware added rating tiers the current enum doesn't know.
	Unknown(u8),
	/// No rating assigned (0xFF).
	Unrated,
}

impl<T: Ord> PartialOrd for Rating<T> {
	fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
		Some(self.cmp(other))
	}
}

impl<T: Ord> Ord for Rating<T> {
	fn cmp(&self, other: &Self) -> std::cmp::Ordering {
		use std::cmp::Ordering::*;
		match (self, other) {
			(Rating::Rated(a), Rating::Rated(b)) => a.cmp(b),
			(Rating::Rated(_), _) => Less,
			(_, Rating::Rated(_)) => Greater,
			(Rating::Unknown(a), Rating::Unknown(b)) => a.cmp(b),
			(Rating::Unknown(_), Rating::Unrated) => Less,
			(Rating::Unrated, Rating::Unknown(_)) => Greater,
			(Rating::Unrated, Rating::Unrated) => Equal,
		}
	}
}

impl<T: std::fmt::Display> std::fmt::Display for Rating<T> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Rating::Rated(v) => v.fmt(f),
			Rating::Unknown(b) => write!(f, "Unknown(0x{:02x})", b),
			Rating::Unrated => f.write_str("Unrated"),
		}
	}
}

#[cfg(feature = "serde")]
impl<T: Serialize> Serialize for Rating<T> {
	fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		match self {
			Rating::Rated(v) => v.serialize(s),
			Rating::Unknown(b) => s.serialize_u8(*b),
			Rating::Unrated => s.serialize_none(),
		}
	}
}

impl<T: TryFrom<u8>> From<u8> for Rating<T> {
	fn from(value: u8) -> Self {
		if value == 0xFF {
			Rating::Unrated
		} else {
			match T::try_from(value) {
				Ok(v) => Rating::Rated(v),
				Err(_) => Rating::Unknown(value),
			}
		}
	}
}

/// Entertainment Software Rating Board (North America).
/// Verified: Portal 2 = E10+ (0x04), Deus Ex HR = M (0x08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, TryFromPrimitive)]
#[cfg_attr(feature = "serde", derive(Serialize))]
#[repr(u8)]
pub enum EsrbRating {
	EC = 0x00,
	E = 0x02,
	E10 = 0x04,
	T = 0x06,
	M = 0x08,
	/// Rating Pending. Dashboard has ESRB_RP.png icon.
	RP = 0x0A,
}

impl std::fmt::Display for EsrbRating {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::EC => f.write_str("eC"),
			Self::E => f.write_str("E"),
			Self::E10 => f.write_str("E10+"),
			Self::T => f.write_str("T"),
			Self::M => f.write_str("M"),
			Self::RP => f.write_str("RP"),
		}
	}
}

/// Pan European Game Information.
/// Verified: Portal 2 = Twelve (0x09), Deus Ex HR = Eighteen (0x0E).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, TryFromPrimitive)]
#[cfg_attr(feature = "serde", derive(Serialize))]
#[repr(u8)]
pub enum PegiRating {
	Three = 0x03,
	Seven = 0x05,
	Twelve = 0x09,
	Sixteen = 0x0D,
	Eighteen = 0x0E,
}

impl std::fmt::Display for PegiRating {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Three => f.write_str("3+"),
			Self::Seven => f.write_str("7+"),
			Self::Twelve => f.write_str("12+"),
			Self::Sixteen => f.write_str("16+"),
			Self::Eighteen => f.write_str("18+"),
		}
	}
}

/// Computer Entertainment Rating Organization (Japan).
/// Verified: Portal 2 = A (0x00), Deus Ex HR = unrated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, TryFromPrimitive)]
#[cfg_attr(feature = "serde", derive(Serialize))]
#[repr(u8)]
pub enum CeroRating {
	A = 0x00,
	B = 0x02,
	C = 0x04,
	D = 0x06,
	Z = 0x08,
}

impl std::fmt::Display for CeroRating {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::A => f.write_str("A"),
			Self::B => f.write_str("B (12+)"),
			Self::C => f.write_str("C (15+)"),
			Self::D => f.write_str("D (17+)"),
			Self::Z => f.write_str("Z (18+)"),
		}
	}
}

/// Unterhaltungssoftware Selbstkontrolle (Germany).
/// Verified: Portal 2 = Twelve (0x04), Halo 3 = Sixteen (0x06), Deus Ex HR = Eighteen (0x08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, TryFromPrimitive)]
#[cfg_attr(feature = "serde", derive(Serialize))]
#[repr(u8)]
pub enum UskRating {
	Zero = 0x00,
	Six = 0x02,
	Twelve = 0x04,
	Sixteen = 0x06,
	Eighteen = 0x08,
}

impl std::fmt::Display for UskRating {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Zero => f.write_str("0"),
			Self::Six => f.write_str("6+"),
			Self::Twelve => f.write_str("12+"),
			Self::Sixteen => f.write_str("16+"),
			Self::Eighteen => f.write_str("18+"),
		}
	}
}

/// Office of Film and Literature Classification (Australia).
/// Verified: Portal 2 = PG (0x03), Halo 3 = M (0x04), Deus Ex HR = MA15 (0x06).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, TryFromPrimitive)]
#[cfg_attr(feature = "serde", derive(Serialize))]
#[repr(u8)]
pub enum OflcAuRating {
	/// Dashboard icon: OFLC_AU_A.png
	A = 0x00,
	/// Dashboard icon: OFLC_AU_G8P.png (G with 8+ parental guidance)
	G8P = 0x02,
	/// Verified: Portal 2 = PG.
	PG = 0x03,
	/// Dashboard icon: OFLC_AU_M15P.png. Verified: Halo 3 = M.
	M15P = 0x04,
	/// Dashboard icon: OFLC_AU_MA15P.png. Verified: Deus Ex HR = MA15+.
	MA15P = 0x06,
}

impl std::fmt::Display for OflcAuRating {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::A => f.write_str("A"),
			Self::G8P => f.write_str("G8+"),
			Self::PG => f.write_str("PG"),
			Self::M15P => f.write_str("M"),
			Self::MA15P => f.write_str("MA15+"),
		}
	}
}

/// British Board of Film Classification.
/// Verified: Portal 2 = Twelve (0x09), Halo 3 = Fifteen (0x0C), Deus Ex HR = Fifteen (0x0C).
/// Values partially overlap with PEGI but are a distinct system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, TryFromPrimitive)]
#[cfg_attr(feature = "serde", derive(Serialize))]
#[repr(u8)]
pub enum BbfcRating {
	U = 0x03,
	PG = 0x05,
	Twelve = 0x09,
	TwelveA = 0x0B,
	Fifteen = 0x0C,
	Eighteen = 0x0E,
}

impl std::fmt::Display for BbfcRating {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::U => f.write_str("U"),
			Self::PG => f.write_str("PG"),
			Self::Twelve => f.write_str("12"),
			Self::TwelveA => f.write_str("12A"),
			Self::Fifteen => f.write_str("15"),
			Self::Eighteen => f.write_str("18"),
		}
	}
}

/// Finland VET rating system (used as PEGI-FI in Xbox 360 era).
/// Verified: Portal 2 = K11 (0x08), Halo 3 = K15 (0x0C), Deus Ex HR = K18 (0x0E).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, TryFromPrimitive)]
#[cfg_attr(feature = "serde", derive(Serialize))]
#[repr(u8)]
pub enum PegiFiRating {
	S = 0x03,
	K7 = 0x05,
	K11 = 0x08,
	K15 = 0x0C,
	K18 = 0x0E,
}

impl std::fmt::Display for PegiFiRating {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::S => f.write_str("S"),
			Self::K7 => f.write_str("K-7"),
			Self::K11 => f.write_str("K-11"),
			Self::K15 => f.write_str("K-15"),
			Self::K18 => f.write_str("K-18"),
		}
	}
}

/// Office of Film and Literature Classification (New Zealand).
/// Verified: Portal 2 = PG (0x02), Halo 3 = M (0x04), Deus Ex HR = R18 (0x20).
/// The R-restricted tiers use bit 5 (0x20) set; exact tier values for
/// R13/R15/R16 are unknown -- games with those ratings will appear as
/// `Rating::Unknown(byte)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, TryFromPrimitive)]
#[cfg_attr(feature = "serde", derive(Serialize))]
#[repr(u8)]
pub enum OflcNzRating {
	G = 0x00,
	PG = 0x02,
	M = 0x04,
	R18 = 0x20,
}

impl std::fmt::Display for OflcNzRating {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::G => f.write_str("G"),
			Self::PG => f.write_str("PG"),
			Self::M => f.write_str("M"),
			Self::R18 => f.write_str("R18"),
		}
	}
}

/// Game content ratings from each regional rating board.
///
/// The full optional header data is 64 bytes, but only the first 12
/// are rating board fields; the rest are reserved (always 0xFF).
///
/// Rating values are board-specific enum indices, NOT literal ages.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct GameRatings {
	pub esrb: Rating<EsrbRating>,
	pub pegi: Rating<PegiRating>,
	/// Finland VET system, not standard PEGI.
	pub pegi_fi: Rating<PegiFiRating>,
	/// PEGI Portugal (uses standard PEGI values).
	pub pegi_pt: Rating<PegiRating>,
	pub bbfc: Rating<BbfcRating>,
	pub cero: Rating<CeroRating>,
	pub usk: Rating<UskRating>,
	pub oflc_au: Rating<OflcAuRating>,
	pub oflc_nz: Rating<OflcNzRating>,
	/// Korea Media Rating Board. No observed values -- all test games unrated.
	pub kmrb: u8,
	/// Brazil (DJCTQ). Uses 0x40+ range. Observed: 0x40 (Deus Ex HR, real
	/// rating 18+) and 0x50 (unknown game, likely 18+ variant). Exact tier
	/// mapping unverified, left as raw byte.
	pub brazil: u8,
	/// Film and Publication Board (South Africa). Observed: 0x0A (Portal 2),
	/// 0x0D (Halo 3), 0x0E (Deus Ex HR). Exact tier mapping unverified.
	pub fpb: u8,
	pub reserved: [u8; 4],
}

bitflags! {
	/// XEX system flags (optional header 0x00030000).
	///
	/// These are privilege bits 0-31 checked by XexCheckExecutablePrivilege.
	/// The kernel reads them from the signed XEX header to control what
	/// system APIs the executable is allowed to call.
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub struct SystemFlags: u32 {
		/// Bit 0. Gates NtSetSystemTime and XexTransformImageKey.
		/// Without it, titles cannot set the system clock or perform
		/// cryptographic key transformations.
		const NO_FORCED_REBOOT         = 0x0000_0001;
		/// Bit 1. Gates persistent task scheduling in XS::ScheduleTask.
		const FOREGROUND_TASKS         = 0x0000_0002;
		const NO_ODD_MAPPING           = 0x0000_0004;
		const HANDLES_GAMEPAD_DISCONNECT = 0x0000_0008;
		/// Bit 6. Allows creation of unencrypted network sockets.
		/// Also gates IP grey list configuration. Without it, all
		/// network traffic must use Xbox LIVE encryption.
		const INSECURE_SOCKETS         = 0x0000_0040;
		const XBOX1_INTEROPERABILITY   = 0x0000_0080;
		/// Bit 8. Allows XamSetDashContext -- controls what the
		/// dashboard displays about the current title's activity.
		const DASH_CONTEXT             = 0x0000_0100;
		/// Bit 9. Required for titles using Game Voice Channel.
		const USES_GAME_VOICE_CHANNEL  = 0x0000_0200;
		const PAL50_INCOMPATIBLE       = 0x0000_1000;
		const INSECURE_UTILITY_DRIVE   = 0x0000_2000;
		const XAM_HOOKS                = 0x0000_4000;
		const ACCESS_PIP               = 0x0000_8000;
		const PREFER_BIG_BUTTON_INPUT  = 0x0010_0000;
		const ALLOW_CONTROLLER_SWAPPING = 0x0200_0000;
	}
}
#[cfg(feature = "serde")]
impl_bitflags_serialize!(SystemFlags);

bitflags! {
	/// Privileges 32-63 (optional header 0x00030100): bit n is privilege
	/// 32 + n, checked by XexCheckExecutablePrivilege like [`SystemFlags`].
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub struct Privileges: u32 {
		/// Privilege 38. The Kinect camera driver leaves its laser on
		/// instead of switching it off after the idle timeout.
		const LASER_ALWAYS_ON          = 0x0000_0040;
		/// Privilege 39. Same effect as [`Self::LASER_ALWAYS_ON`].
		const LASER_ALWAYS_ON_2        = 0x0000_0080;
	}
}
#[cfg(feature = "serde")]
impl_bitflags_serialize!(Privileges);

bitflags! {
	/// ImageInfo flags (SecurityInfo + 0x10C).
	///
	/// Bits 8 through 19 populate the hypervisor's global image slots 0
	/// through 11 while the image mapping exists.
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub struct ImageFlags: u32 {
		/// Populates hypervisor image slot 0.
		const IMAGE_SLOT_0              = 0x0000_0100;
		/// Populates hypervisor image slot 1.
		const IMAGE_SLOT_1              = 0x0000_0200;
		/// Populates hypervisor image slot 2.
		const IMAGE_SLOT_2              = 0x0000_0400;
		/// Populates hypervisor image slot 3.
		const IMAGE_SLOT_3              = 0x0000_0800;
		/// Populates hypervisor image slot 4.
		const IMAGE_SLOT_4              = 0x0000_1000;
		/// Populates hypervisor image slot 5.
		const IMAGE_SLOT_5              = 0x0000_2000;
		/// Populates hypervisor image slot 6.
		const IMAGE_SLOT_6              = 0x0000_4000;
		/// Populates hypervisor image slot 7.
		const IMAGE_SLOT_7              = 0x0000_8000;
		/// Populates hypervisor image slot 8.
		const IMAGE_SLOT_8              = 0x0001_0000;
		/// Populates hypervisor image slot 9.
		const IMAGE_SLOT_9              = 0x0002_0000;
		/// Populates hypervisor image slot 10.
		const IMAGE_SLOT_10             = 0x0004_0000;
		/// Populates hypervisor image slot 11.
		const IMAGE_SLOT_11             = 0x0008_0000;
		/// Image uses 4K pages instead of 64K. The load address must lie in
		/// `0x90000000..0x9fffffff` exactly when this is set.
		const SMALL_PAGES              = 0x1000_0000;
		/// The console features optional header (`0x00004004`) holds a mask and
		/// value the console feature mask must match.
		const FEATURE_CHECK            = 0x0400_0000;
		/// The title must be owned on the console. Cleared when the console
		/// image policy does not require ownership.
		const OWNERSHIP_CHECK          = 0x0800_0000;
		/// Skips the game region check.
		const NO_REGION_CHECK          = 0x2000_0000;
		/// Requires the image ID to match the cached key.
		const INVERT_ID_CHECK          = 0x0000_0008;
		/// Two-bit page type field. A nonzero value makes the hypervisor unwrap
		/// the file key with the key block wrap key (hypervisor 17559 `0x29a68`);
		/// without relaxed policy only 0 and 6 are accepted (`0x2cc98`). System
		/// modules in flash set 6.
		const PAGE_TYPE_MASK           = 0x0000_0006;
		/// Rejected unless the hypervisor accepted key 0x36. Bit `0x20` of the
		/// same two-bit policy field has no identified meaning.
		const POLICY_REQUIRED          = 0x0000_0010;
		const REVOCATION_SALT          = 0x8000_0000;
	}
}
#[cfg(feature = "serde")]
impl_bitflags_serialize!(ImageFlags);

bitflags! {
	/// Allowed media types bitmask (ImageInfo.allowed_media_types).
	///
	/// Checked by XexpVerifyMediaType against the current boot media.
	/// Setting all bits (0xFFFFFFFF) allows execution from any media.
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub struct AllowedMediaTypes: u32 {
		const HARD_DISK                = 0x0000_0001;
		/// DVDX2 disc (Xbox 360 game disc format).
		const DVD_X2                   = 0x0000_0002;
		const DVD_CD                   = 0x0000_0004;
		/// Single-layer DVD (4.7 GB).
		const DVD_5                    = 0x0000_0008;
		/// Dual-layer DVD (8.5 GB).
		const DVD_9                    = 0x0000_0010;
		/// Internal NAND flash filesystem.
		const SYSTEM_FLASH             = 0x0000_0020;
		/// Xbox 360 Memory Unit (removable flash storage).
		const MEMORY_UNIT              = 0x0000_0080;
		const USB_MASS_STORAGE         = 0x0000_0100;
		const NETWORK                  = 0x0000_0200;
		/// Loaded directly from memory (not from a filesystem).
		const DIRECT_FROM_MEMORY       = 0x0000_0400;
		const RAM_DRIVE                = 0x0000_0800;
		/// Streamed VOD (SVOD) container format.
		const SVOD                     = 0x0000_1000;
		/// Package media: `INSECURE_PACKAGE` shifted left by the package kind.
		const INSECURE_PACKAGE         = 0x0100_0000;
		const SAVEGAME_PACKAGE         = 0x0200_0000;
		/// CON-signed content package (console-signed).
		const LOCALLY_SIGNED_PACKAGE   = 0x0400_0000;
		/// LIVE-signed content package (Microsoft-signed).
		const LIVE_SIGNED_PACKAGE      = 0x0800_0000;
		const XBOX_PACKAGE             = 0x1000_0000;
	}
}
#[cfg(feature = "serde")]
impl_bitflags_serialize!(AllowedMediaTypes);

bitflags! {
	/// XEX module flags (XEX header offset 0x04).
	///
	/// Identifies the module type. Checked during load to ensure
	/// consistency with the loader's expectations.
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub struct ModuleFlags: u32 {
		/// User-mode title executable. The kernel enforces an isolation
		/// boundary: title modules can only load other title modules, and
		/// system modules can only load system modules. The TITLE bit in
		/// the XEX header must match the loading context or the load
		/// fails with STATUS_ACCESS_DENIED.
		const TITLE            = 0x0000_0001;
		/// Exports symbols visible to title modules. Without this, the
		/// import resolver rejects cross-boundary imports -- a title
		/// trying to import from a system module without this flag gets
		/// STATUS_ACCESS_DENIED. This is why xboxkrnl.exe and xam.xex
		/// have it set: they export APIs to games.
		const EXPORTS_TO_TITLE = 0x0000_0002;
		/// System debugger module (e.g. xbdm.xex). Creates a separate
		/// trust domain: debugger modules can only be loaded by other
		/// debugger modules. The kernel XORs this bit between the XEX
		/// header and the loading context, rejecting mismatches. This
		/// prevents debug tools from being injected into non-debug
		/// execution contexts.
		const SYSTEM_DEBUGGER  = 0x0000_0004;
		/// Dynamic link library.
		const DLL              = 0x0000_0008;
		/// Module is a patch (XEXP). The kernel rejects direct loads
		/// of modules with this flag -- they must be applied through
		/// the patch system.
		const PATCH            = 0x0000_0010;
		/// Full patch file applied to a base XEX.
		const PATCH_FULL       = 0x0000_0020;
		/// Headers produced by a delta patch.
		const PATCH_DELTA      = 0x0000_0040;
		/// Loaded as a user-mode module.
		const USER_MODE        = 0x0000_0080;
	}
}
#[cfg(feature = "serde")]
impl_bitflags_serialize!(ModuleFlags);

/// Date range restriction for time-limited executables (header key 0x4104).
///
/// Timestamps are Windows FILETIME values (100ns intervals since 1601-01-01),
/// stored as (high_u32_LE, low_u32_LE) pairs in the XEX header.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct DateRange {
	pub not_before: Option<u64>,
	pub not_after: Option<u64>,
}

impl DateRange {
	pub fn not_before_unix(&self) -> Option<i64> {
		self.not_before.and_then(xenon_types::filetime_to_unix_secs)
	}

	pub fn not_after_unix(&self) -> Option<i64> {
		self.not_after.and_then(xenon_types::filetime_to_unix_secs)
	}
}

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct PageHeapOptions {
	pub size: u32,
	pub flags: u32,
}

/// One entry of the `StaticLibraries` optional header: a library the
/// executable was linked with and its version.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct StaticLibrary {
	pub name: String,
	pub major: u16,
	pub minor: u16,
	pub build: u16,
	/// Approval flags the linker records, as stored.
	pub approval: u8,
	pub qfe: u8,
}

impl StaticLibrary {
	const SIZE: usize = 16;

	fn parse(bytes: &[u8; Self::SIZE]) -> Self {
		let half = |offset: usize| u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
		let name = &bytes[..8];
		let end = name.iter().position(|byte| *byte == 0).unwrap_or(name.len());

		Self {
			name: String::from_utf8_lossy(&name[..end]).into_owned(),
			major: half(8),
			minor: half(10),
			build: half(12),
			approval: bytes[14],
			qfe: bytes[15],
		}
	}
}

impl Xex2Header {
	pub fn tls_info(&self) -> Option<TlsInfo> {
		let data = self.get_optional_data(OptionalHeaderKey::TlsInfo)?;
		let mut c = Cursor::new(data.get(..TlsInfo::SIZE)?);
		Some(TlsInfo {
			slot_count: c.read_u32::<BigEndian>().ok()?,
			raw_data_address: c.read_u32::<BigEndian>().ok()?,
			data_size: c.read_u32::<BigEndian>().ok()?,
			raw_data_size: c.read_u32::<BigEndian>().ok()?,
		})
	}

	/// The kernel reads `(size - 4) / 16` entries after the size word and
	/// ignores a partial trailing entry.
	pub fn resource_info(&self) -> Option<ResourceInfo> {
		let data = self.get_optional_data(OptionalHeaderKey::ResourceInfo)?;
		let size = u32::from_be_bytes(data.get(..4)?.try_into().unwrap()) as usize;
		let entries = data.get(4..size)?;

		let resources = entries.as_chunks::<{ ResourceEntry::SIZE }>().0.iter().map(ResourceEntry::parse).collect();

		Some(ResourceInfo { resources })
	}

	/// The `StaticLibraries` optional header: a size word that counts itself,
	/// then one 16-byte entry per library.
	pub fn static_libraries(&self) -> Option<Vec<StaticLibrary>> {
		let data = self.get_optional_data(OptionalHeaderKey::StaticLibraries)?;
		let size = u32::from_be_bytes(data.get(..4)?.try_into().unwrap()) as usize;
		let entries = data.get(4..size)?;

		Some(entries.as_chunks::<{ StaticLibrary::SIZE }>().0.iter().map(StaticLibrary::parse).collect())
	}

	pub fn game_ratings(&self) -> Option<GameRatings> {
		let data = self.get_optional_data(OptionalHeaderKey::GameRatings)?;
		if data.len() < 16 {
			return None;
		}
		Some(GameRatings {
			esrb: data[0].into(),
			pegi: data[1].into(),
			pegi_fi: data[2].into(),
			pegi_pt: data[3].into(),
			bbfc: data[4].into(),
			cero: data[5].into(),
			usk: data[6].into(),
			oflc_au: data[7].into(),
			oflc_nz: data[8].into(),
			kmrb: data[9],
			brazil: data[10],
			fpb: data[11],
			reserved: [data[12], data[13], data[14], data[15]],
		})
	}

	/// The inline value of the SystemFlags optional header, if present.
	pub fn system_flags(&self) -> Option<SystemFlags> {
		self.get_optional_inline(OptionalHeaderKey::SystemFlags).map(SystemFlags::from_bits_retain)
	}

	/// The inline value of the Privileges optional header, if present.
	pub fn privileges(&self) -> Option<Privileges> {
		self.get_optional_inline(OptionalHeaderKey::Privileges).map(Privileges::from_bits_retain)
	}

	pub fn lan_key(&self) -> Option<[u8; 16]> {
		let data = self.get_optional_data(OptionalHeaderKey::LanKey)?;
		if data.len() < 16 {
			return None;
		}
		let mut key = [0u8; 16];
		key.copy_from_slice(&data[..16]);
		Some(key)
	}

	pub fn xbox_360_logo(&self) -> Option<&[u8]> {
		let data = self.get_optional_data(OptionalHeaderKey::Xbox360Logo)?;
		if data.len() < 4 {
			return None;
		}
		let size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
		if data.len() < size {
			return None;
		}
		Some(&data[4..size])
	}

	pub fn bounding_path(&self) -> Option<String> {
		let data = self.get_optional_data(OptionalHeaderKey::BoundingPath)?;
		if data.len() < 4 {
			return None;
		}
		let size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
		let str_data = &data[4..std::cmp::min(size, data.len())];
		// Bounding path may fill the entire buffer without null terminator
		let end = str_data.iter().position(|b| *b == 0).unwrap_or(str_data.len());
		Some(String::from_utf8_lossy(&str_data[..end]).into_owned())
	}

	/// The `OriginalPeName` optional header: the file name of the PE the
	/// executable was built from.
	pub fn original_pe_name(&self) -> Option<String> {
		let data = self.get_optional_data(OptionalHeaderKey::OriginalPeName)?;
		let size = u32::from_be_bytes(data.get(..4)?.try_into().unwrap()) as usize;
		let name = data.get(4..size.min(data.len()))?;
		let end = name.iter().position(|byte| *byte == 0).unwrap_or(name.len());

		Some(String::from_utf8_lossy(&name[..end]).into_owned())
	}

	pub fn device_id(&self) -> Option<xenon_types::DeviceId> {
		let data = self.get_optional_data(OptionalHeaderKey::DeviceId)?;
		if data.len() < 20 {
			return None;
		}
		let mut id = [0u8; 20];
		id.copy_from_slice(&data[..20]);
		Some(xenon_types::DeviceId(id))
	}

	pub fn default_fs_cache_size(&self) -> Option<u32> {
		self.get_optional_inline(OptionalHeaderKey::DefaultFsCacheSize)
	}

	pub fn default_heap_size(&self) -> Option<u32> {
		self.get_optional_inline(OptionalHeaderKey::DefaultHeapSize)
	}

	pub fn page_heap_options(&self) -> Option<PageHeapOptions> {
		let data = self.get_optional_data(OptionalHeaderKey::PageHeapSizeAndFlags)?;
		if data.len() < 8 {
			return None;
		}
		let mut c = Cursor::new(data);
		Some(PageHeapOptions { size: c.read_u32::<BigEndian>().ok()?, flags: c.read_u32::<BigEndian>().ok()? })
	}

	pub fn title_workspace_size(&self) -> Option<u32> {
		self.get_optional_inline(OptionalHeaderKey::TitleWorkspaceSize)
	}

	pub fn additional_title_memory(&self) -> Option<u32> {
		self.get_optional_inline(OptionalHeaderKey::AdditionalTitleMemory)
	}

	pub fn multidisc_media_ids(&self) -> Option<Vec<[u8; 4]>> {
		let data = self.get_optional_data(OptionalHeaderKey::MultidiscMediaIds)?;
		if data.len() < 4 {
			return None;
		}
		let size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
		let count = (size - 4) / 4;
		let mut ids = Vec::with_capacity(count);
		for i in 0..count {
			let off = 4 + i * 4;
			if off + 4 > data.len() {
				break;
			}
			ids.push([data[off], data[off + 1], data[off + 2], data[off + 3]]);
		}
		Some(ids)
	}

	pub fn alternate_title_ids(&self) -> Option<Vec<u32>> {
		let data = self.get_optional_data(OptionalHeaderKey::AlternateTitleIds)?;
		if data.len() < 4 {
			return None;
		}
		let size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
		let count = (size - 4) / 4;
		let mut ids = Vec::with_capacity(count);
		let mut c = Cursor::new(&data[4..]);
		for _ in 0..count {
			if let Ok(id) = c.read_u32::<BigEndian>() {
				ids.push(id);
			}
		}
		Some(ids)
	}
}
