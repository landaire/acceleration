//! Shared newtypes and utilities for Xbox 360 file formats.
//!
//! This crate provides common identifiers and data types used across
//! [`xex2`](https://docs.rs/xex2), [`xcontent`](https://docs.rs/xcontent),
//! [`xecrypt`](https://docs.rs/xecrypt), and other Xbox 360 crates. Keeping
//! them here avoids type-mismatch friction between crates (e.g. xcontent's
//! `MediaId` is the same type as xex2's `MediaId`).
//!
//! # Features
//!
//! - `jiff` (default off): enables `filetime_to_timestamp` and
//!   `timestamp_to_filetime` for converting between Windows FILETIME values
//!   and `jiff::Timestamp`.

mod serde_hex;
mod text;

use bitflags::bitflags;
use serde::Deserialize;
use serde::Serialize;
use serde::Serializer;

pub use text::FixedText;

/// Xbox 360 title identifier (32-bit).
///
/// The high 16 bits encode the publisher (e.g. `0x4D53` = Microsoft, `0x5351`
/// = Square Enix). The low 16 bits identify the game within that publisher.
/// Display formats as uppercase hex: `4D53885C`.
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TitleId(pub u32);

/// Media identifier (32-bit).
///
/// Identifies the disc or media build a title or content package belongs
/// to. XEX execution info and XContent headers both carry it.
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MediaId(pub u32);

/// Savegame/content identifier (32-bit).
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SavegameId(pub u32);

/// 5-byte console identifier from the keyvault.
///
/// Unique per console. Used in CON-signed content packages to bind them
/// to the specific console that created them.
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConsoleId(#[serde(with = "serde_hex::fixed5")] pub [u8; 5]);

impl std::ops::Deref for ConsoleId {
	type Target = [u8; 5];
	fn deref(&self) -> &Self::Target {
		&self.0
	}
}

/// 8-byte Xbox LIVE profile identifier (XUID).
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProfileId(#[serde(with = "serde_hex::fixed8")] pub [u8; 8]);

impl std::ops::Deref for ProfileId {
	type Target = [u8; 8];
	fn deref(&self) -> &Self::Target {
		&self.0
	}
}

/// 20-byte device identifier used for HDD/MU/USB device binding.
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceId(#[serde(with = "serde_hex::fixed20")] pub [u8; 0x14]);

impl std::ops::Deref for DeviceId {
	type Target = [u8; 0x14];
	fn deref(&self) -> &Self::Target {
		&self.0
	}
}

/// 20-byte content identifier from an XContent package header.
///
/// For LIVE/PIRS-signed content this is a SHA-1 hash (uppercase-hex-encoded,
/// used as the on-disk filename stem under
/// `Content/<xuid>/<title_id>/<content_type>/<content_id>`). For CON-signed
/// content it's derived from the console's key material.
///
/// # Example
///
/// ```
/// use xenon_types::ContentId;
///
/// let id = ContentId([
///     0x0F, 0xFB, 0xDC, 0xD7, 0xBD, 0xFB, 0x59, 0x81, 0xB7, 0x44,
///     0x29, 0xE6, 0x6A, 0xDF, 0x1A, 0xBC, 0xC6, 0x28, 0xDA, 0xE5,
/// ]);
/// assert_eq!(id.to_string(), "0FFBDCD7BDFB5981B74429E66ADF1ABCC628DAE5");
/// ```
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContentId(#[serde(with = "serde_hex::fixed20")] pub [u8; 0x14]);

impl std::ops::Deref for ContentId {
	type Target = [u8; 0x14];
	fn deref(&self) -> &Self::Target {
		&self.0
	}
}

impl std::fmt::Display for ContentId {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		for b in &self.0 {
			write!(f, "{:02X}", b)?;
		}
		Ok(())
	}
}

/// A 20-byte SHA-1 digest.
///
/// Used pervasively across Xbox 360 file formats for integrity verification:
/// XEX page descriptors, import-library chain, STFS hash table, etc. A
/// dedicated newtype prevents mixing it up with other 20-byte values
/// ([`ContentId`], `DeviceId`) that live in the same address space but have
/// entirely different semantics.
///
/// Implements `Deref<Target = [u8; 20]>`, so `&hash` coerces to `&[u8]` at
/// call sites that want raw bytes (e.g. `copy_from_slice(&hash)`).
///
/// # Example
///
/// ```
/// use xenon_types::Sha1Hash;
///
/// let h = Sha1Hash([0x42; 20]);
/// assert_eq!(h.to_string(), "4242424242424242424242424242424242424242");
/// ```
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Sha1Hash(#[serde(with = "serde_hex::fixed20")] pub [u8; 20]);

impl Sha1Hash {
	pub const ZERO: Self = Self([0u8; 20]);
}

impl std::ops::Deref for Sha1Hash {
	type Target = [u8; 20];
	fn deref(&self) -> &Self::Target {
		&self.0
	}
}

impl From<[u8; 20]> for Sha1Hash {
	fn from(v: [u8; 20]) -> Self {
		Self(v)
	}
}

impl std::fmt::Display for Sha1Hash {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		for b in &self.0 {
			write!(f, "{:02x}", b)?;
		}
		Ok(())
	}
}

/// 32-bit virtual address in PowerPC address space (Xbox 360 is big-endian PPC).
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VirtualAddress(pub u32);

/// An absolute offset into an on-disk file (XEX, STFS, etc.). Distinguishes
/// file positions from in-memory sizes/indices, and from virtual addresses.
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileOffset(pub u64);

impl FileOffset {
	pub const ZERO: Self = Self(0);

	pub fn get(self) -> u64 {
		self.0
	}

	pub fn as_usize(self) -> usize {
		self.0 as usize
	}
}

impl From<usize> for FileOffset {
	fn from(v: usize) -> Self {
		Self(v as u64)
	}
}

impl From<u32> for FileOffset {
	fn from(v: u32) -> Self {
		Self(v as u64)
	}
}

impl From<u64> for FileOffset {
	fn from(v: u64) -> Self {
		Self(v)
	}
}

impl std::ops::Add<usize> for FileOffset {
	type Output = Self;
	fn add(self, rhs: usize) -> Self {
		Self(self.0 + rhs as u64)
	}
}

impl std::fmt::Display for FileOffset {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{:#x}", self.0)
	}
}

/// 128-bit AES key.
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AesKey(pub [u8; 16]);

impl std::ops::Deref for AesKey {
	type Target = [u8; 16];
	fn deref(&self) -> &Self::Target {
		&self.0
	}
}

/// Xbox 360 version format (major.minor.build.revision).
///
/// Packed into a single u32 for storage: `[major:4][minor:4][build:16][revision:8]`.
///
/// # Example
///
/// ```
/// use xenon_types::Version;
///
/// let v = Version::from(0x20247000u32);
/// assert_eq!(v.major, 2);
/// assert_eq!(v.minor, 0);
/// assert_eq!(v.build, 0x2470);
/// assert_eq!(v.to_string(), "2.0.9328.0");
/// ```
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
	pub major: u16,
	pub minor: u16,
	pub build: u16,
	pub revision: u16,
}

impl std::fmt::Display for Version {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{}.{}.{}.{}", self.major, self.minor, self.build, self.revision)
	}
}

impl From<u32> for Version {
	fn from(input: u32) -> Self {
		Version {
			major: ((input & 0xF000_0000) >> 28) as u16,
			minor: ((input & 0x0F00_0000) >> 24) as u16,
			build: ((input & 0x00FF_FF00) >> 8) as u16,
			revision: (input & 0xFF) as u16,
		}
	}
}

impl From<Version> for u32 {
	fn from(v: Version) -> Self {
		((v.major as u32) << 28) | ((v.minor as u32) << 24) | ((v.build as u32) << 8) | (v.revision as u32)
	}
}

impl std::fmt::Display for ConsoleId {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		for b in &self.0 {
			write!(f, "{:02x}", b)?;
		}
		Ok(())
	}
}

impl std::fmt::Display for ProfileId {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		for b in &self.0 {
			write!(f, "{:02x}", b)?;
		}
		Ok(())
	}
}

impl std::fmt::Display for DeviceId {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		for b in &self.0 {
			write!(f, "{:02x}", b)?;
		}
		Ok(())
	}
}

bitflags! {
	/// XEX ImageInfo game regions. Byte n holds the sub-regions of console
	/// region area n: the hypervisor loads an image on a console whose
	/// [`ConsoleGameRegion`] has area A and sub-region bits S when
	/// `(S << 8 * A) & regions` is nonzero. Area names follow the default
	/// locales the dashboard picks for each region.
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub struct GameRegion: u32 {
		/// Area 0.
		const NORTH_AMERICA         = 0x0000_00FF;
		/// Area 1, sub-region 0: console region 0x101.
		const JAPAN                 = 0x0000_0100;
		/// Area 1, sub-regions 2 to 7, which the dashboard lists as other
		/// Asian regions.
		const OTHER_ASIA            = 0x0000_FC00;
		/// Area 2, sub-region 0: console region 0x201.
		const AUSTRALIA_NEW_ZEALAND = 0x0001_0000;
		/// Area 2, sub-regions 1 to 7.
		const EUROPE                = 0x00FE_0000;
	}
}

/// A console's game region, stored in the keyvault: the area in the high byte
/// and a set of sub-region bits in the low byte. See [`GameRegion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConsoleGameRegion(pub u16);

impl Serialize for ConsoleGameRegion {
	fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_u16(self.0)
	}
}

impl<'de> Deserialize<'de> for ConsoleGameRegion {
	fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		Ok(ConsoleGameRegion(u16::deserialize(d)?))
	}
}

impl Serialize for GameRegion {
	fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_u32(self.bits())
	}
}

impl<'de> Deserialize<'de> for GameRegion {
	fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		Ok(GameRegion::from_bits_retain(u32::deserialize(d)?))
	}
}

/// Number of FILETIME ticks (100 ns intervals since 1601-01-01 00:00:00 UTC)
/// at the Unix epoch, 1970-01-01 00:00:00 UTC.
pub const FILETIME_UNIX_EPOCH_DELTA: u64 = 116_444_736_000_000_000;

/// Decode a FILETIME from Xbox 360 on-disk format: two little-endian u32s
/// stored as (high, low).
pub fn filetime_from_xe_bytes(bytes: &[u8; 8]) -> u64 {
	let hi = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
	let lo = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
	((hi as u64) << 32) | lo as u64
}

/// Convert a Windows FILETIME to a Unix timestamp in seconds.
pub fn filetime_to_unix_secs(ft: u64) -> Option<i64> {
	ft.checked_sub(FILETIME_UNIX_EPOCH_DELTA).map(|v| (v / 10_000_000) as i64)
}

/// Convert a Windows FILETIME to a `jiff::Timestamp`.
#[cfg(feature = "jiff")]
pub fn filetime_to_timestamp(ft: u64) -> Option<jiff::Timestamp> {
	let unix_secs = filetime_to_unix_secs(ft)?;
	let nanos_remainder = ((ft - FILETIME_UNIX_EPOCH_DELTA) % 10_000_000) * 100;
	jiff::Timestamp::new(unix_secs, nanos_remainder as i32).ok()
}

/// Convert a `jiff::Timestamp` to a Windows FILETIME (100-ns intervals since
/// 1601-01-01). Returns `None` for timestamps before the FILETIME epoch.
#[cfg(feature = "jiff")]
pub fn timestamp_to_filetime(ts: jiff::Timestamp) -> Option<u64> {
	let unix_secs = ts.as_second();
	let subsec_nanos = ts.subsec_nanosecond();
	if unix_secs < 0 {
		return None;
	}
	let ticks_from_unix = (unix_secs as u64).checked_mul(10_000_000)?;
	let ticks_subsec = (subsec_nanos as u64) / 100;
	FILETIME_UNIX_EPOCH_DELTA.checked_add(ticks_from_unix)?.checked_add(ticks_subsec)
}

macro_rules! impl_u32_hex_display {
	($ty:ty) => {
		impl std::fmt::Display for $ty {
			fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
				write!(f, "{:08X}", self.0)
			}
		}

		impl std::fmt::LowerHex for $ty {
			fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
				write!(f, "{:08x}", self.0)
			}
		}

		impl std::fmt::UpperHex for $ty {
			fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
				write!(f, "{:08X}", self.0)
			}
		}
	};
}

impl_u32_hex_display!(TitleId);
impl_u32_hex_display!(MediaId);
impl_u32_hex_display!(SavegameId);

impl std::fmt::LowerHex for VirtualAddress {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{:08x}", self.0)
	}
}

impl std::fmt::UpperHex for VirtualAddress {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{:08X}", self.0)
	}
}
