//! Xbox 360 keyvault parser, decryption and encryption.
//!
//! The keyvault is a 16KB blob stored encrypted on the console's flash, containing per-console
//! cryptographic material: serial numbers, RSA private keys, the DVD key, XSM3 device keys, and
//! the signed console certificate.
//!
//! Both owned ([`KeyVault`]) and zerocopy ([`KeyVaultRef`]) variants are provided. The zerocopy
//! variant borrows from the input buffer without copying large keys/certificates. Both parse a
//! *decrypted* keyvault in any of the [`KeyVaultLayout`]s tools dump.
//!
//! [`decrypt`] and [`encrypt`] convert between the flash form and the decrypted form with the
//! console's [`CpuKey`].
//!
//! # Example
//!
//! ```no_run
//! use xecrypt::keyvault::KeyVault;
//!
//! let data = std::fs::read("kv.bin")?;
//! let kv = KeyVault::parse(&data)?;
//!
//! println!("Console serial: {}", kv.console_serial());
//! println!("Part number:    {}", kv.console_certificate.console_part_number);
//! println!("Hardware rev:   {:?}", kv.revision());
//! println!("Is retail:      {}", kv.is_retail());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use bitflags::bitflags;
use byteorder::BigEndian;
use byteorder::ReadBytesExt;
use std::io::Cursor;
use std::io::Read;
use std::ops::Range;
use std::str::FromStr;
use thiserror::Error;

use crate::console::CONSOLE_CERTIFICATE_SIZE;
use crate::console::ConsoleCertificate;
use crate::console::ConsoleRevision;
use crate::console::ConsoleType;
use crate::symmetric::xe_crypt_hmac_sha;
use crate::symmetric::xe_crypt_rc4;

pub const KEYVAULT_SIZE_FULL: usize = 0x4000;
pub const KEYVAULT_SIZE_TRUNCATED: usize = 0x3FF0;
/// The HMAC-SHA1 digest that starts the full keyvault; also the nonce of its RC4 key.
const DIGEST_SIZE: usize = 0x10;
const CONFOUNDER_SIZE: usize = 0x08;
/// The bytes the hypervisor appends to the keyvault body when it computes the digest.
const DIGEST_SUFFIX: [u8; 2] = [0x07, 0x12];
/// The modulus size in 64-bit words that starts the console private key (`XECRYPT_RSAPRV_1024`).
const CONSOLE_KEY_WORDS: u32 = 0x10;

mod offsets {
	use std::ops::Range;

	// Relative to the data, which follows the digest and the confounder.
	pub const CONSOLE_SERIAL: Range<usize> = 0x98..0xA4;
	pub const MOBO_SERIAL: Range<usize> = 0xA4..0xB0;
	pub const GAME_REGION: Range<usize> = 0xB0..0xB2;

	pub const CONSOLE_OBFUSCATION_KEY: Range<usize> = 0xB8..0xC8;
	pub const KEY_OBFUSCATION_KEY: Range<usize> = 0xC8..0xD8;
	pub const ROAMABLE_OBFUSCATION_KEY: Range<usize> = 0xD8..0xE8;
	pub const DVD_KEY: Range<usize> = 0xE8..0xF8;
	pub const PRIMARY_ACTIVATION_KEY: Range<usize> = 0xF8..0x110;
	pub const SECONDARY_ACTIVATION_KEY: Range<usize> = 0x110..0x120;

	pub const GLOBAL_DEVICE_2DES_KEY1: Range<usize> = 0x120..0x130;
	pub const GLOBAL_DEVICE_2DES_KEY2: Range<usize> = 0x130..0x140;
	pub const WIRELESS_CONTROLLER_MS_2DES_KEY1: Range<usize> = 0x140..0x150;
	pub const WIRELESS_CONTROLLER_MS_2DES_KEY2: Range<usize> = 0x150..0x160;
	pub const WIRED_WEBCAM_MS_2DES_KEY: Range<usize> = 0x160..0x170;
	pub const WIRED_CONTROLLER_MS_2DES_KEY: Range<usize> = 0x170..0x180;
	pub const MEMORY_UNIT_MS_2DES_KEY: Range<usize> = 0x180..0x190;
	pub const OTHER_XSM3_DEVICE_MS_2DES_KEY: Range<usize> = 0x190..0x1A0;
	pub const WIRELESS_CONTROLLER_2DES_KEY1: Range<usize> = 0x1A0..0x1B0;
	pub const WIRELESS_CONTROLLER_2DES_KEY2: Range<usize> = 0x1B0..0x1C0;
	pub const WIRED_WEBCAM_2DES_KEY: Range<usize> = 0x1C0..0x1D0;
	pub const WIRED_CONTROLLER_2DES_KEY: Range<usize> = 0x1D0..0x1E0;
	pub const MEMORY_UNIT_2DES_KEY: Range<usize> = 0x1E0..0x1F0;
	pub const OTHER_XSM3_DEVICE_2DES_KEY: Range<usize> = 0x1F0..0x200;

	pub const CONSOLE_PRIVATE_KEY: Range<usize> = 0x0280..0x0450;
	pub const XEIKA_PRIVATE_KEY: Range<usize> = 0x0450..0x07E0;
	pub const CARDEA_PRIVATE_KEY: Range<usize> = 0x07E0..0x09B0;

	pub const CONSOLE_CERTIFICATE: Range<usize> = 0x09B0..0x0B58;

	pub const XEIKA_CERTIFICATE: Range<usize> = 0x0B58..0x1EE0;
	pub const CARDEA_CERTIFICATE: Range<usize> = 0x1EE0..0x3FE8;
}

#[derive(Error, Debug)]
pub enum KeyVaultError {
	#[error("a keyvault is {expected:#x} or {:#x} bytes, not {got:#x}", KEYVAULT_SIZE_TRUNCATED)]
	InvalidSize { expected: usize, got: usize },
	/// Neither a console certificate nor a console private key is where a decrypted keyvault
	/// layout puts it: the data is encrypted or not a keyvault.
	#[error("no console certificate or console key at the offsets of a decrypted keyvault")]
	UnrecognizedLayout,
	#[error("the console serial number is not ASCII")]
	InvalidSerialNumber,
	#[error("I/O error: {0}")]
	Io(#[from] std::io::Error),
}

/// Where the data of a decrypted keyvault file starts and what it is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum KeyVaultLayout {
	/// The 0x4000 bytes the console stores: digest, confounder, data.
	Full,
	/// 0x3FF0 bytes: the full layout without its last 0x10 bytes.
	TruncatedTail,
	/// 0x3FF0 bytes: the full layout without the leading digest, as most tools dump it.
	WithoutDigest,
}

impl KeyVaultLayout {
	/// Finds the layout of a decrypted keyvault by where its console certificate size or its
	/// console private key header is.
	pub fn detect(data: &[u8]) -> Result<Self, KeyVaultError> {
		let candidates: &[Self] = match data.len() {
			KEYVAULT_SIZE_FULL => &[Self::Full],
			KEYVAULT_SIZE_TRUNCATED => &[Self::TruncatedTail, Self::WithoutDigest],
			got => return Err(KeyVaultError::InvalidSize { expected: KEYVAULT_SIZE_FULL, got }),
		};

		candidates.iter().copied().find(|layout| layout.has_structure(data)).ok_or(KeyVaultError::UnrecognizedLayout)
	}

	fn has_structure(self, data: &[u8]) -> bool {
		let start = self.data_start();
		let certificate = start + offsets::CONSOLE_CERTIFICATE.start;
		let private_key = start + offsets::CONSOLE_PRIVATE_KEY.start;
		let certificate_size = u16::from_be_bytes([data[certificate], data[certificate + 1]]);
		let word_count =
			u32::from_be_bytes(data[private_key..private_key + 4].try_into().expect("the range is 4 bytes"));

		usize::from(certificate_size) == CONSOLE_CERTIFICATE_SIZE || word_count == CONSOLE_KEY_WORDS
	}

	/// The file size of the layout.
	pub const fn size(self) -> usize {
		match self {
			Self::Full => KEYVAULT_SIZE_FULL,
			Self::TruncatedTail | Self::WithoutDigest => KEYVAULT_SIZE_TRUNCATED,
		}
	}

	/// The file offset of the data (the manufacturing mode byte).
	pub const fn data_start(self) -> usize {
		match self {
			Self::Full | Self::TruncatedTail => DIGEST_SIZE + CONFOUNDER_SIZE,
			Self::WithoutDigest => CONFOUNDER_SIZE,
		}
	}

	/// The file range of `field`, clipped to the file; `None` when the layout lacks it.
	pub fn field_range(self, field: KeyVaultField) -> Option<Range<usize>> {
		let range = match field {
			KeyVaultField::HmacDigest => match self {
				Self::Full | Self::TruncatedTail => 0..DIGEST_SIZE,
				Self::WithoutDigest => return None,
			},
			KeyVaultField::Confounder => self.data_start() - CONFOUNDER_SIZE..self.data_start(),
			field => {
				let data = field.data_range();
				self.data_start() + data.start..self.data_start() + data.end
			}
		};

		let end = range.end.min(self.size());
		(range.start < end).then_some(range.start..end)
	}
}

/// A field of the keyvault, for locating it in a file with [`KeyVaultLayout::field_range`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyVaultField {
	HmacDigest,
	Confounder,
	ManufacturingMode,
	AlternateKeyVault,
	RestrictedPrivilegesFlags,
	OddFeatures,
	OddAuthType,
	RestrictedHvextLoader,
	PolicyFlashSize,
	PolicyBuiltinUsbmuSize,
	RestrictedPrivileges,
	ConsoleSerialNumber,
	MoboSerialNumber,
	GameRegion,
	ConsoleObfuscationKey,
	KeyObfuscationKey,
	RoamableObfuscationKey,
	DvdKey,
	PrimaryActivationKey,
	SecondaryActivationKey,
	GlobalDevice2desKey1,
	GlobalDevice2desKey2,
	WirelessControllerMs2desKey1,
	WirelessControllerMs2desKey2,
	WiredWebcamMs2desKey,
	WiredControllerMs2desKey,
	MemoryUnitMs2desKey,
	OtherXsm3DeviceMs2desKey,
	WirelessController2desKey1,
	WirelessController2desKey2,
	WiredWebcam2desKey,
	WiredController2desKey,
	MemoryUnit2desKey,
	OtherXsm3Device2desKey,
	ConsolePrivateKey,
	XeikaPrivateKey,
	CardeaPrivateKey,
	ConsoleCertificate,
	XeikaCertificate,
	CardeaCertificate,
}

impl KeyVaultField {
	pub const ALL: [Self; 40] = [
		Self::HmacDigest,
		Self::Confounder,
		Self::ManufacturingMode,
		Self::AlternateKeyVault,
		Self::RestrictedPrivilegesFlags,
		Self::OddFeatures,
		Self::OddAuthType,
		Self::RestrictedHvextLoader,
		Self::PolicyFlashSize,
		Self::PolicyBuiltinUsbmuSize,
		Self::RestrictedPrivileges,
		Self::ConsoleSerialNumber,
		Self::MoboSerialNumber,
		Self::GameRegion,
		Self::ConsoleObfuscationKey,
		Self::KeyObfuscationKey,
		Self::RoamableObfuscationKey,
		Self::DvdKey,
		Self::PrimaryActivationKey,
		Self::SecondaryActivationKey,
		Self::GlobalDevice2desKey1,
		Self::GlobalDevice2desKey2,
		Self::WirelessControllerMs2desKey1,
		Self::WirelessControllerMs2desKey2,
		Self::WiredWebcamMs2desKey,
		Self::WiredControllerMs2desKey,
		Self::MemoryUnitMs2desKey,
		Self::OtherXsm3DeviceMs2desKey,
		Self::WirelessController2desKey1,
		Self::WirelessController2desKey2,
		Self::WiredWebcam2desKey,
		Self::WiredController2desKey,
		Self::MemoryUnit2desKey,
		Self::OtherXsm3Device2desKey,
		Self::ConsolePrivateKey,
		Self::XeikaPrivateKey,
		Self::CardeaPrivateKey,
		Self::ConsoleCertificate,
		Self::XeikaCertificate,
		Self::CardeaCertificate,
	];

	/// The range relative to the data; the digest and the confounder precede the data.
	fn data_range(self) -> Range<usize> {
		match self {
			Self::HmacDigest | Self::Confounder => unreachable!("the header precedes the data"),
			Self::ManufacturingMode => 0x00..0x01,
			Self::AlternateKeyVault => 0x01..0x02,
			Self::RestrictedPrivilegesFlags => 0x02..0x03,
			Self::OddFeatures => 0x04..0x06,
			Self::OddAuthType => 0x06..0x08,
			Self::RestrictedHvextLoader => 0x08..0x0C,
			Self::PolicyFlashSize => 0x0C..0x10,
			Self::PolicyBuiltinUsbmuSize => 0x10..0x14,
			Self::RestrictedPrivileges => 0x18..0x20,
			Self::ConsoleSerialNumber => offsets::CONSOLE_SERIAL,
			Self::MoboSerialNumber => offsets::MOBO_SERIAL,
			Self::GameRegion => offsets::GAME_REGION,
			Self::ConsoleObfuscationKey => offsets::CONSOLE_OBFUSCATION_KEY,
			Self::KeyObfuscationKey => offsets::KEY_OBFUSCATION_KEY,
			Self::RoamableObfuscationKey => offsets::ROAMABLE_OBFUSCATION_KEY,
			Self::DvdKey => offsets::DVD_KEY,
			Self::PrimaryActivationKey => offsets::PRIMARY_ACTIVATION_KEY,
			Self::SecondaryActivationKey => offsets::SECONDARY_ACTIVATION_KEY,
			Self::GlobalDevice2desKey1 => offsets::GLOBAL_DEVICE_2DES_KEY1,
			Self::GlobalDevice2desKey2 => offsets::GLOBAL_DEVICE_2DES_KEY2,
			Self::WirelessControllerMs2desKey1 => offsets::WIRELESS_CONTROLLER_MS_2DES_KEY1,
			Self::WirelessControllerMs2desKey2 => offsets::WIRELESS_CONTROLLER_MS_2DES_KEY2,
			Self::WiredWebcamMs2desKey => offsets::WIRED_WEBCAM_MS_2DES_KEY,
			Self::WiredControllerMs2desKey => offsets::WIRED_CONTROLLER_MS_2DES_KEY,
			Self::MemoryUnitMs2desKey => offsets::MEMORY_UNIT_MS_2DES_KEY,
			Self::OtherXsm3DeviceMs2desKey => offsets::OTHER_XSM3_DEVICE_MS_2DES_KEY,
			Self::WirelessController2desKey1 => offsets::WIRELESS_CONTROLLER_2DES_KEY1,
			Self::WirelessController2desKey2 => offsets::WIRELESS_CONTROLLER_2DES_KEY2,
			Self::WiredWebcam2desKey => offsets::WIRED_WEBCAM_2DES_KEY,
			Self::WiredController2desKey => offsets::WIRED_CONTROLLER_2DES_KEY,
			Self::MemoryUnit2desKey => offsets::MEMORY_UNIT_2DES_KEY,
			Self::OtherXsm3Device2desKey => offsets::OTHER_XSM3_DEVICE_2DES_KEY,
			Self::ConsolePrivateKey => offsets::CONSOLE_PRIVATE_KEY,
			Self::XeikaPrivateKey => offsets::XEIKA_PRIVATE_KEY,
			Self::CardeaPrivateKey => offsets::CARDEA_PRIVATE_KEY,
			Self::ConsoleCertificate => offsets::CONSOLE_CERTIFICATE,
			Self::XeikaCertificate => offsets::XEIKA_CERTIFICATE,
			Self::CardeaCertificate => offsets::CARDEA_CERTIFICATE,
		}
	}
}

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct KeyVault {
	#[cfg_attr(feature = "serde", serde(skip))]
	pub layout: KeyVaultLayout,
	pub header: KeyVaultHeader,
	pub config: KeyVaultConfig,
	pub keys: KeyVaultKeys,
	pub console_certificate: ConsoleCertificate,
	pub xeika_certificate: Vec<u8>,
	pub cardea_certificate: Vec<u8>,
}

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct KeyVaultHeader {
	/// `None` in [`KeyVaultLayout::WithoutDigest`].
	#[cfg_attr(feature = "serde", serde(skip))]
	pub hmac_sha_hash: Option<[u8; DIGEST_SIZE]>,
	#[cfg_attr(feature = "serde", serde(skip))]
	pub confounder: [u8; CONFOUNDER_SIZE],
}

bitflags! {
	/// Controls how `restricted_privileges` is applied by the HV (kv_data+0x02).
	///
	/// Checked by `sub_2e1d0` when restricted_privileges is updated, and by
	/// `sub_75b8` during `HvxKeysInitialize` for the devkit flag.
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub struct PrivilegeRestrictionFlags: u8 {
		/// When set, `sub_2e1d0` zeroes restricted_privileges entirely,
		/// overriding any dynamic updates.
		const CLEAR_ALL       = 0x01;
		/// When set, `sub_2e1d0` ANDs the incoming privilege value with
		/// a stored mask (r2+0x162f0), limiting which bits can be set.
		const MASK_WITH_STORED = 0x02;
		/// Marks the console as a development kit. `sub_75b8` sets
		/// shared page bit 5, causing the entire HV to treat this
		/// console as a devkit for all privilege and security checks.
		const DEVKIT          = 0x04;
	}
}

#[cfg(feature = "serde")]
impl serde::Serialize for PrivilegeRestrictionFlags {
	fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_u8(self.bits())
	}
}

bitflags! {
	/// Console-level privilege restrictions stored in the keyvault config
	/// at kv_data+0x18 (file offset 0x30).
	///
	/// The HV checks these in `sub_35b0`, which:
	/// 1. Returns all-ones (grant all) if the HV flags word bit 15 is clear
	/// 2. Returns the actual restricted_privileges from keyvault if the console
	///    is a devkit (console type bit 5 set)
	/// 3. Returns zero (deny all) otherwise (retail consoles)
	///
	/// `HvxKeysSaveSystemUpdate` calls `sub_35b0(0x1, 0)` to check bit 0.
	/// The field is updated by the HV via `sub_2e800` / `sub_2e1d0`, which
	/// applies a (clear_mask, set_mask) pair to the stored value.
	///
	/// The XEX loader (`sub_8007c4f0`) also checks this value: when
	/// `ImageFlags::FEATURE_CHECK` is set, optional header 0x4004
	/// contains a (mask, expected) u64 pair and the kernel verifies
	/// `(restricted_privileges & mask) == expected`. This allows individual
	/// XEX executables to require arbitrary privilege bit combinations.
	///
	/// Only bit 0 has been identified from HV callers. The remaining bits
	/// are defined per-XEX via header key 0x4004. On retail consoles the
	/// HV returns 0 for all checks (sub_35b0).
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub struct RestrictedPrivileges: u64 {
		const ALLOW_SYSTEM_UPDATE = 0x0000_0000_0000_0001;
	}
}

#[cfg(feature = "serde")]
impl serde::Serialize for RestrictedPrivileges {
	fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_u64(self.bits())
	}
}

bitflags! {
	/// Optical disc drive feature flags at kv_data+0x04 (u16).
	///
	/// Read in `HvxKeysInitialize` as part of keyvault validation.
	/// The HV at 0x77d8 checks the console cert's console_type bit 27
	/// (0x10000000) and uses OddFeatures to determine the ODD auth mode.
	/// At 0x7808-0x7820, bit 2 (0x4) of OddAuthType controls whether
	/// bit 27 of the console cert's type is cleared.
	///
	/// No individual OddFeatures bits were identified by name in the
	/// 17559 HV. The field is compared as a whole (e.g., == 0x0102) to
	/// select ODD authentication behavior.
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub struct OddFeatures: u16 {
		const _ = !0;
	}
}

#[cfg(feature = "serde")]
impl serde::Serialize for OddFeatures {
	fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_u16(self.bits())
	}
}

bitflags! {
	/// Optical disc drive authentication type at kv_data+0x06 (u16).
	///
	/// Stored in the keyvault config area. During `HvxKeysInitialize`, the
	/// HV copies this value to an internal data area (at `r2+0x6A9C`) and
	/// checks specific bits:
	///
	/// - Bit 2 (0x4): Checked in `HvxKeysInitialize` (0x7810). Controls
	///   whether bit 27 of the console cert's ConsoleType (ODD auth type
	///   extension) is cleared during initialization. When OddAuthType
	///   bit 2 is clear AND OddFeatures != 0x0102, the console type's
	///   bit 27 is forced off.
	/// - Bit 15 (0x8000): Checked in `sub_3100` (0x3188). When the MSB
	///   is clear, the HV calls `sub_3040` which configures hardware
	///   registers for ODD authentication (related to AP2.0/2.1 setup).
	///
	/// Note: the HV shared page halfword at offset 6 (read via `lhz rX,
	/// 6(0)` throughout the HV) is a SEPARATE runtime register populated
	/// from multiple sources during initialization. Its bits include a
	/// devkit flag (bit 5, from `restricted_privileges_flags` bit 2),
	/// update eligibility (bits 12-14), and lock status (bit 15). These
	/// are NOT the OddAuthType field itself, even though some older
	/// documentation conflates them.
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub struct OddAuthType: u16 {
		/// ODD auth extension control. When clear (and OddFeatures !=
		/// 0x0102), `HvxKeysInitialize` clears bit 27 of the console
		/// cert's ConsoleType during key initialization.
		const ODD_AUTH_EXT_CONTROL = 0x0004;
		/// Allow remaining bits.
		const _ = !0;
	}
}

#[cfg(feature = "serde")]
impl serde::Serialize for OddAuthType {
	fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_u16(self.bits())
	}
}

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct KeyVaultConfig {
	/// Manufacturing mode byte (kv_data+0x00). Set to 1 during factory
	/// provisioning. The HV checks this in `HvxKeysExCreateKeyVault` and
	/// `HvxKeysExLoadKeyVault` (bit 23 of flags word, mask 0x100).
	pub manufacturing_mode: u8,
	/// Alternate keyvault indicator (kv_data+0x01). Checked by
	/// `HvxKeysInitialize` at kv_ptr+0x19.
	pub alternate_key_vault: u8,
	/// Privilege restriction flags (kv_data+0x02, u8).
	///
	pub restricted_privileges_flags: PrivilegeRestrictionFlags,
	pub reserved_byte4: u8,
	pub odd_features: OddFeatures,
	pub odd_authtype: OddAuthType,
	pub restricted_hvext_loader: u32,
	pub policy_flash_size: u32,
	pub policy_builtin_usbmu_size: u32,
	pub reserved_dword4: u32,
	pub restricted_privileges: RestrictedPrivileges,
	#[cfg_attr(feature = "serde", serde(skip))]
	pub reserved_qword2: u64,
	#[cfg_attr(feature = "serde", serde(skip))]
	pub reserved_qword3: u64,
	#[cfg_attr(feature = "serde", serde(skip))]
	pub reserved_qword4: u64,
	#[cfg_attr(feature = "serde", serde(skip))]
	pub reserved_key1: [u8; 0x10],
	#[cfg_attr(feature = "serde", serde(skip))]
	pub reserved_key2: [u8; 0x10],
	#[cfg_attr(feature = "serde", serde(skip))]
	pub reserved_key3: [u8; 0x10],
	#[cfg_attr(feature = "serde", serde(skip))]
	pub reserved_key4: [u8; 0x10],
	#[cfg_attr(feature = "serde", serde(skip))]
	pub reserved_random_key1: [u8; 0x10],
	#[cfg_attr(feature = "serde", serde(skip))]
	pub reserved_random_key2: [u8; 0x10],
}

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct KeyVaultKeys {
	pub console_serial_number: String,
	pub mobo_serial_number: [u8; 0x0C],
	pub game_region: xenon_types::ConsoleGameRegion,
	pub console_obfuscation_key: [u8; 0x10],
	pub key_obfuscation_key: [u8; 0x10],
	pub roamable_obfuscation_key: [u8; 0x10],
	pub dvd_key: [u8; 0x10],
	pub primary_activation_key: [u8; 0x18],
	pub secondary_activation_key: [u8; 0x10],
	pub global_device_2des_key1: [u8; 0x10],
	pub global_device_2des_key2: [u8; 0x10],
	pub wireless_controller_ms_2des_key1: [u8; 0x10],
	pub wireless_controller_ms_2des_key2: [u8; 0x10],
	pub wired_webcam_ms_2des_key: [u8; 0x10],
	pub wired_controller_ms_2des_key: [u8; 0x10],
	pub memory_unit_ms_2des_key: [u8; 0x10],
	pub other_xsm3_device_ms_2des_key: [u8; 0x10],
	pub wireless_controller_2des_key1: [u8; 0x10],
	pub wireless_controller_2des_key2: [u8; 0x10],
	pub wired_webcam_2des_key: [u8; 0x10],
	pub wired_controller_2des_key: [u8; 0x10],
	pub memory_unit_2des_key: [u8; 0x10],
	pub other_xsm3_device_2des_key: [u8; 0x10],
	pub console_private_key: Vec<u8>,
	pub xeika_private_key: Vec<u8>,
	pub cardea_private_key: Vec<u8>,
}

impl KeyVault {
	pub fn parse(data: impl AsRef<[u8]>) -> Result<Self, KeyVaultError> {
		Self::parse_inner(data.as_ref())
	}

	fn parse_inner(data: &[u8]) -> Result<Self, KeyVaultError> {
		let layout = KeyVaultLayout::detect(data)?;
		let header = KeyVaultHeader::parse(data, layout);
		let kv = &data[layout.data_start()..];
		let config = KeyVaultConfig::parse(kv)?;
		let keys = KeyVaultKeys::parse(kv)?;
		let console_certificate =
			ConsoleCertificate::parse(kv[offsets::CONSOLE_CERTIFICATE].try_into().expect("the range is a certificate"));

		let xeika_end = std::cmp::min(offsets::XEIKA_CERTIFICATE.end, kv.len());
		let xeika_certificate = kv[offsets::XEIKA_CERTIFICATE.start..xeika_end].to_vec();

		let cardea_end = std::cmp::min(offsets::CARDEA_CERTIFICATE.end, kv.len());
		let cardea_certificate = kv[offsets::CARDEA_CERTIFICATE.start..cardea_end].to_vec();

		Ok(KeyVault { layout, header, config, keys, console_certificate, xeika_certificate, cardea_certificate })
	}

	pub fn console_id(&self) -> &xenon_types::ConsoleId {
		&self.console_certificate.console_id
	}

	pub fn console_serial(&self) -> &str {
		&self.keys.console_serial_number
	}

	pub fn dvd_key(&self) -> &[u8; 0x10] {
		&self.keys.dvd_key
	}

	pub fn game_region(&self) -> xenon_types::ConsoleGameRegion {
		self.keys.game_region
	}

	pub fn console_type(&self) -> &ConsoleType {
		&self.console_certificate.console_type
	}

	pub fn is_devkit(&self) -> bool {
		self.console_certificate.console_type.is_devkit()
	}

	pub fn is_retail(&self) -> bool {
		self.console_certificate.console_type.is_retail()
	}

	pub fn revision(&self) -> ConsoleRevision {
		self.console_certificate.revision()
	}
}

/// Zerocopy keyvault view that borrows the underlying data.
///
/// Validates and parses the structure upfront, storing parsed scalars
/// and validated sub-structure references. Variable-length and large
/// fields (keys, certificates) are borrowed from the original buffer.
#[derive(Debug)]
pub struct KeyVaultRef<'a> {
	pub layout: KeyVaultLayout,
	/// `None` in [`KeyVaultLayout::WithoutDigest`].
	pub hmac_sha_hash: Option<&'a [u8; DIGEST_SIZE]>,
	pub confounder: &'a [u8; CONFOUNDER_SIZE],
	pub config: KeyVaultConfig,
	pub keys: KeyVaultKeysRef<'a>,
	pub console_certificate: ConsoleCertificate,
	pub xeika_certificate: &'a [u8],
	pub cardea_certificate: &'a [u8],
}

#[derive(Debug)]
pub struct KeyVaultKeysRef<'a> {
	pub console_serial_number: &'a str,
	pub mobo_serial_number: &'a [u8; 0x0C],
	pub game_region: xenon_types::ConsoleGameRegion,
	pub console_obfuscation_key: &'a [u8; 0x10],
	pub key_obfuscation_key: &'a [u8; 0x10],
	pub roamable_obfuscation_key: &'a [u8; 0x10],
	pub dvd_key: &'a [u8; 0x10],
	pub primary_activation_key: &'a [u8; 0x18],
	pub secondary_activation_key: &'a [u8; 0x10],
	pub global_device_2des_key1: &'a [u8; 0x10],
	pub global_device_2des_key2: &'a [u8; 0x10],
	pub wireless_controller_ms_2des_key1: &'a [u8; 0x10],
	pub wireless_controller_ms_2des_key2: &'a [u8; 0x10],
	pub wired_webcam_ms_2des_key: &'a [u8; 0x10],
	pub wired_controller_ms_2des_key: &'a [u8; 0x10],
	pub memory_unit_ms_2des_key: &'a [u8; 0x10],
	pub other_xsm3_device_ms_2des_key: &'a [u8; 0x10],
	pub wireless_controller_2des_key1: &'a [u8; 0x10],
	pub wireless_controller_2des_key2: &'a [u8; 0x10],
	pub wired_webcam_2des_key: &'a [u8; 0x10],
	pub wired_controller_2des_key: &'a [u8; 0x10],
	pub memory_unit_2des_key: &'a [u8; 0x10],
	pub other_xsm3_device_2des_key: &'a [u8; 0x10],
	pub console_private_key: &'a [u8],
	pub xeika_private_key: &'a [u8],
	pub cardea_private_key: &'a [u8],
}

impl<'a> KeyVaultRef<'a> {
	pub fn parse(data: &'a [u8]) -> Result<Self, KeyVaultError> {
		let layout = KeyVaultLayout::detect(data)?;
		let kv = &data[layout.data_start()..];

		let config = KeyVaultConfig::parse(kv)?;

		let serial_raw = &kv[offsets::CONSOLE_SERIAL];
		let serial_end = serial_raw.iter().position(|b| *b == 0).unwrap_or(serial_raw.len());
		let console_serial_number =
			std::str::from_utf8(&serial_raw[..serial_end]).map_err(|_| KeyVaultError::InvalidSerialNumber)?;

		let keys = KeyVaultKeysRef {
			console_serial_number,
			mobo_serial_number: kv[offsets::MOBO_SERIAL].try_into().unwrap(),
			game_region: xenon_types::ConsoleGameRegion(u16::from_be_bytes(
				kv[offsets::GAME_REGION].try_into().unwrap(),
			)),
			console_obfuscation_key: kv[offsets::CONSOLE_OBFUSCATION_KEY].try_into().unwrap(),
			key_obfuscation_key: kv[offsets::KEY_OBFUSCATION_KEY].try_into().unwrap(),
			roamable_obfuscation_key: kv[offsets::ROAMABLE_OBFUSCATION_KEY].try_into().unwrap(),
			dvd_key: kv[offsets::DVD_KEY].try_into().unwrap(),
			primary_activation_key: kv[offsets::PRIMARY_ACTIVATION_KEY].try_into().unwrap(),
			secondary_activation_key: kv[offsets::SECONDARY_ACTIVATION_KEY].try_into().unwrap(),
			global_device_2des_key1: kv[offsets::GLOBAL_DEVICE_2DES_KEY1].try_into().unwrap(),
			global_device_2des_key2: kv[offsets::GLOBAL_DEVICE_2DES_KEY2].try_into().unwrap(),
			wireless_controller_ms_2des_key1: kv[offsets::WIRELESS_CONTROLLER_MS_2DES_KEY1].try_into().unwrap(),
			wireless_controller_ms_2des_key2: kv[offsets::WIRELESS_CONTROLLER_MS_2DES_KEY2].try_into().unwrap(),
			wired_webcam_ms_2des_key: kv[offsets::WIRED_WEBCAM_MS_2DES_KEY].try_into().unwrap(),
			wired_controller_ms_2des_key: kv[offsets::WIRED_CONTROLLER_MS_2DES_KEY].try_into().unwrap(),
			memory_unit_ms_2des_key: kv[offsets::MEMORY_UNIT_MS_2DES_KEY].try_into().unwrap(),
			other_xsm3_device_ms_2des_key: kv[offsets::OTHER_XSM3_DEVICE_MS_2DES_KEY].try_into().unwrap(),
			wireless_controller_2des_key1: kv[offsets::WIRELESS_CONTROLLER_2DES_KEY1].try_into().unwrap(),
			wireless_controller_2des_key2: kv[offsets::WIRELESS_CONTROLLER_2DES_KEY2].try_into().unwrap(),
			wired_webcam_2des_key: kv[offsets::WIRED_WEBCAM_2DES_KEY].try_into().unwrap(),
			wired_controller_2des_key: kv[offsets::WIRED_CONTROLLER_2DES_KEY].try_into().unwrap(),
			memory_unit_2des_key: kv[offsets::MEMORY_UNIT_2DES_KEY].try_into().unwrap(),
			other_xsm3_device_2des_key: kv[offsets::OTHER_XSM3_DEVICE_2DES_KEY].try_into().unwrap(),
			console_private_key: &kv[offsets::CONSOLE_PRIVATE_KEY],
			xeika_private_key: &kv[offsets::XEIKA_PRIVATE_KEY],
			cardea_private_key: &kv[offsets::CARDEA_PRIVATE_KEY],
		};

		let console_certificate =
			ConsoleCertificate::parse(kv[offsets::CONSOLE_CERTIFICATE].try_into().expect("the range is a certificate"));

		let xeika_end = std::cmp::min(offsets::XEIKA_CERTIFICATE.end, kv.len());
		let cardea_end = std::cmp::min(offsets::CARDEA_CERTIFICATE.end, kv.len());

		let digest = layout.field_range(KeyVaultField::HmacDigest);
		let confounder = layout.field_range(KeyVaultField::Confounder).expect("every layout has a confounder");

		Ok(KeyVaultRef {
			layout,
			hmac_sha_hash: digest.map(|range| data[range].try_into().expect("the range is a digest")),
			confounder: data[confounder].try_into().expect("the range is a confounder"),
			config,
			keys,
			console_certificate,
			xeika_certificate: &kv[offsets::XEIKA_CERTIFICATE.start..xeika_end],
			cardea_certificate: &kv[offsets::CARDEA_CERTIFICATE.start..cardea_end],
		})
	}

	pub fn into_owned(self) -> KeyVault {
		KeyVault {
			layout: self.layout,
			header: KeyVaultHeader { hmac_sha_hash: self.hmac_sha_hash.copied(), confounder: *self.confounder },
			config: self.config,
			keys: KeyVaultKeys {
				console_serial_number: self.keys.console_serial_number.to_owned(),
				mobo_serial_number: *self.keys.mobo_serial_number,
				game_region: self.keys.game_region,
				console_obfuscation_key: *self.keys.console_obfuscation_key,
				key_obfuscation_key: *self.keys.key_obfuscation_key,
				roamable_obfuscation_key: *self.keys.roamable_obfuscation_key,
				dvd_key: *self.keys.dvd_key,
				primary_activation_key: *self.keys.primary_activation_key,
				secondary_activation_key: *self.keys.secondary_activation_key,
				global_device_2des_key1: *self.keys.global_device_2des_key1,
				global_device_2des_key2: *self.keys.global_device_2des_key2,
				wireless_controller_ms_2des_key1: *self.keys.wireless_controller_ms_2des_key1,
				wireless_controller_ms_2des_key2: *self.keys.wireless_controller_ms_2des_key2,
				wired_webcam_ms_2des_key: *self.keys.wired_webcam_ms_2des_key,
				wired_controller_ms_2des_key: *self.keys.wired_controller_ms_2des_key,
				memory_unit_ms_2des_key: *self.keys.memory_unit_ms_2des_key,
				other_xsm3_device_ms_2des_key: *self.keys.other_xsm3_device_ms_2des_key,
				wireless_controller_2des_key1: *self.keys.wireless_controller_2des_key1,
				wireless_controller_2des_key2: *self.keys.wireless_controller_2des_key2,
				wired_webcam_2des_key: *self.keys.wired_webcam_2des_key,
				wired_controller_2des_key: *self.keys.wired_controller_2des_key,
				memory_unit_2des_key: *self.keys.memory_unit_2des_key,
				other_xsm3_device_2des_key: *self.keys.other_xsm3_device_2des_key,
				console_private_key: self.keys.console_private_key.to_vec(),
				xeika_private_key: self.keys.xeika_private_key.to_vec(),
				cardea_private_key: self.keys.cardea_private_key.to_vec(),
			},
			console_certificate: self.console_certificate,
			xeika_certificate: self.xeika_certificate.to_vec(),
			cardea_certificate: self.cardea_certificate.to_vec(),
		}
	}

	pub fn console_id(&self) -> &xenon_types::ConsoleId {
		&self.console_certificate.console_id
	}

	pub fn console_serial(&self) -> &str {
		self.keys.console_serial_number
	}

	pub fn dvd_key(&self) -> &[u8; 0x10] {
		self.keys.dvd_key
	}

	pub fn game_region(&self) -> xenon_types::ConsoleGameRegion {
		self.keys.game_region
	}

	pub fn console_type(&self) -> ConsoleType {
		self.console_certificate.console_type
	}

	pub fn is_devkit(&self) -> bool {
		self.console_certificate.console_type.is_devkit()
	}

	pub fn is_retail(&self) -> bool {
		self.console_certificate.console_type.is_retail()
	}

	pub fn revision(&self) -> ConsoleRevision {
		self.console_certificate.revision()
	}
}

impl KeyVaultHeader {
	fn parse(data: &[u8], layout: KeyVaultLayout) -> Self {
		let digest = layout.field_range(KeyVaultField::HmacDigest);
		let confounder = layout.field_range(KeyVaultField::Confounder).expect("every layout has a confounder");

		KeyVaultHeader {
			hmac_sha_hash: digest.map(|range| data[range].try_into().expect("the range is a digest")),
			confounder: data[confounder].try_into().expect("the range is a confounder"),
		}
	}
}

impl KeyVaultConfig {
	fn parse(data: &[u8]) -> Result<Self, KeyVaultError> {
		let mut c = Cursor::new(data);
		let manufacturing_mode = c.read_u8()?;
		let alternate_key_vault = c.read_u8()?;
		let restricted_privileges_flags = PrivilegeRestrictionFlags::from_bits_retain(c.read_u8()?);
		let reserved_byte4 = c.read_u8()?;
		let odd_features = OddFeatures::from_bits_retain(c.read_u16::<BigEndian>()?);
		let odd_authtype = OddAuthType::from_bits_retain(c.read_u16::<BigEndian>()?);
		let restricted_hvext_loader = c.read_u32::<BigEndian>()?;
		let policy_flash_size = c.read_u32::<BigEndian>()?;
		let policy_builtin_usbmu_size = c.read_u32::<BigEndian>()?;
		let reserved_dword4 = c.read_u32::<BigEndian>()?;
		let restricted_privileges = RestrictedPrivileges::from_bits_retain(c.read_u64::<BigEndian>()?);

		fn read_qword(c: &mut Cursor<&[u8]>) -> Result<u64, std::io::Error> {
			c.read_u64::<BigEndian>()
		}
		fn read_key(c: &mut Cursor<&[u8]>) -> Result<[u8; 0x10], std::io::Error> {
			let mut buf = [0u8; 0x10];
			c.read_exact(&mut buf)?;
			Ok(buf)
		}

		Ok(KeyVaultConfig {
			manufacturing_mode,
			alternate_key_vault,
			restricted_privileges_flags,
			reserved_byte4,
			odd_features,
			odd_authtype,
			restricted_hvext_loader,
			policy_flash_size,
			policy_builtin_usbmu_size,
			reserved_dword4,
			restricted_privileges,
			reserved_qword2: read_qword(&mut c)?,
			reserved_qword3: read_qword(&mut c)?,
			reserved_qword4: read_qword(&mut c)?,
			reserved_key1: read_key(&mut c)?,
			reserved_key2: read_key(&mut c)?,
			reserved_key3: read_key(&mut c)?,
			reserved_key4: read_key(&mut c)?,
			reserved_random_key1: read_key(&mut c)?,
			reserved_random_key2: read_key(&mut c)?,
		})
	}
}

impl KeyVaultKeys {
	fn parse(data: &[u8]) -> Result<Self, KeyVaultError> {
		fn read_range<const N: usize>(data: &[u8], range: Range<usize>) -> [u8; N] {
			let mut buf = [0u8; N];
			buf.copy_from_slice(&data[range]);
			buf
		}

		let serial_raw = &data[offsets::CONSOLE_SERIAL];
		let serial_end = serial_raw.iter().position(|b| *b == 0).unwrap_or(serial_raw.len());
		let console_serial_number = String::from_utf8_lossy(&serial_raw[..serial_end]).into_owned();

		let game_region =
			xenon_types::ConsoleGameRegion(u16::from_be_bytes(data[offsets::GAME_REGION].try_into().unwrap()));

		Ok(KeyVaultKeys {
			console_serial_number,
			mobo_serial_number: read_range(data, offsets::MOBO_SERIAL),
			game_region,
			console_obfuscation_key: read_range(data, offsets::CONSOLE_OBFUSCATION_KEY),
			key_obfuscation_key: read_range(data, offsets::KEY_OBFUSCATION_KEY),
			roamable_obfuscation_key: read_range(data, offsets::ROAMABLE_OBFUSCATION_KEY),
			dvd_key: read_range(data, offsets::DVD_KEY),
			primary_activation_key: read_range(data, offsets::PRIMARY_ACTIVATION_KEY),
			secondary_activation_key: read_range(data, offsets::SECONDARY_ACTIVATION_KEY),
			global_device_2des_key1: read_range(data, offsets::GLOBAL_DEVICE_2DES_KEY1),
			global_device_2des_key2: read_range(data, offsets::GLOBAL_DEVICE_2DES_KEY2),
			wireless_controller_ms_2des_key1: read_range(data, offsets::WIRELESS_CONTROLLER_MS_2DES_KEY1),
			wireless_controller_ms_2des_key2: read_range(data, offsets::WIRELESS_CONTROLLER_MS_2DES_KEY2),
			wired_webcam_ms_2des_key: read_range(data, offsets::WIRED_WEBCAM_MS_2DES_KEY),
			wired_controller_ms_2des_key: read_range(data, offsets::WIRED_CONTROLLER_MS_2DES_KEY),
			memory_unit_ms_2des_key: read_range(data, offsets::MEMORY_UNIT_MS_2DES_KEY),
			other_xsm3_device_ms_2des_key: read_range(data, offsets::OTHER_XSM3_DEVICE_MS_2DES_KEY),
			wireless_controller_2des_key1: read_range(data, offsets::WIRELESS_CONTROLLER_2DES_KEY1),
			wireless_controller_2des_key2: read_range(data, offsets::WIRELESS_CONTROLLER_2DES_KEY2),
			wired_webcam_2des_key: read_range(data, offsets::WIRED_WEBCAM_2DES_KEY),
			wired_controller_2des_key: read_range(data, offsets::WIRED_CONTROLLER_2DES_KEY),
			memory_unit_2des_key: read_range(data, offsets::MEMORY_UNIT_2DES_KEY),
			other_xsm3_device_2des_key: read_range(data, offsets::OTHER_XSM3_DEVICE_2DES_KEY),
			console_private_key: data[offsets::CONSOLE_PRIVATE_KEY].to_vec(),
			xeika_private_key: data[offsets::XEIKA_PRIVATE_KEY].to_vec(),
			cardea_private_key: data[offsets::CARDEA_PRIVATE_KEY].to_vec(),
		})
	}
}

/// The decrypted keyvault in the full layout, the input of [`encrypt`]. A missing digest is
/// zero ([`encrypt`] computes it); the 0x10 bytes a [`KeyVaultLayout::TruncatedTail`] file lost
/// are zero.
pub fn to_full_image(data: &[u8]) -> Result<Box<[u8; KEYVAULT_SIZE_FULL]>, KeyVaultError> {
	let layout = KeyVaultLayout::detect(data)?;

	let mut image = Box::new([0u8; KEYVAULT_SIZE_FULL]);
	let start = KeyVaultLayout::Full.data_start() - layout.data_start();
	image[start..start + data.len()].copy_from_slice(data);

	Ok(image)
}

/// A console's CPU key, the fuse key its keyvault is encrypted with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CpuKey(pub [u8; 0x10]);

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuKeyParseError {
	#[error("a CPU key is 32 hex digits, not {digits}")]
	Length { digits: usize },
	#[error("{digit:?} is not a hex digit")]
	InvalidDigit { digit: char },
}

impl FromStr for CpuKey {
	type Err = CpuKeyParseError;

	/// Parses 32 hex digits; whitespace between them is ignored.
	fn from_str(text: &str) -> Result<Self, Self::Err> {
		let mut key = [0u8; 0x10];
		let mut digits = 0usize;
		for digit in text.chars().filter(|c| !c.is_whitespace()) {
			let value = digit.to_digit(16).ok_or(CpuKeyParseError::InvalidDigit { digit })?;
			if let Some(byte) = key.get_mut(digits / 2) {
				let shift = if digits.is_multiple_of(2) { 4 } else { 0 };
				*byte |= (value as u8) << shift;
			}
			digits += 1;
		}

		if digits != key.len() * 2 {
			return Err(CpuKeyParseError::Length { digits });
		}

		Ok(Self(key))
	}
}

impl std::fmt::Display for CpuKey {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		for byte in self.0 {
			write!(f, "{byte:02X}")?;
		}

		Ok(())
	}
}

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyVaultCryptError {
	#[error("an encrypted keyvault is {expected:#x} bytes, not {got:#x}")]
	InvalidSize { expected: usize, got: usize },
	/// The digest does not match the decrypted data: the CPU key is not the console's, or the
	/// keyvault is corrupt.
	#[error("the keyvault digest does not match: wrong CPU key")]
	WrongCpuKey,
}

/// Decrypts a keyvault as the hypervisor does: RC4 with `HMAC-SHA1(cpu_key, digest)[..16]` over
/// everything after the digest, then the digest must equal `HMAC-SHA1(cpu_key, decrypted ++
/// [0x07, 0x12])[..16]`. The output keeps the digest and is in the [`KeyVaultLayout::Full`]
/// layout.
pub fn decrypt(encrypted: &[u8], cpu_key: &CpuKey) -> Result<Box<[u8; KEYVAULT_SIZE_FULL]>, KeyVaultCryptError> {
	let encrypted: &[u8; KEYVAULT_SIZE_FULL] = encrypted
		.try_into()
		.map_err(|_| KeyVaultCryptError::InvalidSize { expected: KEYVAULT_SIZE_FULL, got: encrypted.len() })?;

	let mut decrypted = Box::new(*encrypted);
	let (digest, body) = decrypted.split_at_mut(DIGEST_SIZE);
	xe_crypt_rc4(&rc4_key(cpu_key, digest), body);

	if digest != keyvault_digest(cpu_key, body) {
		return Err(KeyVaultCryptError::WrongCpuKey);
	}

	Ok(decrypted)
}

/// Encrypts a decrypted full-layout keyvault for the console with `cpu_key`; the inverse of
/// [`decrypt`]. The digest is computed; the input's first 0x10 bytes are ignored.
pub fn encrypt(decrypted: &[u8; KEYVAULT_SIZE_FULL], cpu_key: &CpuKey) -> Box<[u8; KEYVAULT_SIZE_FULL]> {
	let mut encrypted = Box::new(*decrypted);
	let (digest, body) = encrypted.split_at_mut(DIGEST_SIZE);
	digest.copy_from_slice(&keyvault_digest(cpu_key, body));
	xe_crypt_rc4(&rc4_key(cpu_key, digest), body);

	encrypted
}

/// The digest of the decrypted body (the keyvault after its digest).
fn keyvault_digest(cpu_key: &CpuKey, body: &[u8]) -> [u8; DIGEST_SIZE] {
	let mut message = [0u8; KEYVAULT_SIZE_FULL - DIGEST_SIZE + DIGEST_SUFFIX.len()];
	let (head, suffix) = message.split_at_mut(body.len());
	head.copy_from_slice(body);
	suffix.copy_from_slice(&DIGEST_SUFFIX);

	let hmac = xe_crypt_hmac_sha(&cpu_key.0, &message);
	hmac[..DIGEST_SIZE].try_into().expect("the digest is a prefix of the HMAC")
}

fn rc4_key(cpu_key: &CpuKey, digest: &[u8]) -> [u8; 0x10] {
	let hmac = xe_crypt_hmac_sha(&cpu_key.0, digest);
	hmac[..0x10].try_into().expect("the key is a prefix of the HMAC")
}

#[cfg(test)]
mod tests {
	use super::*;

	const CPU_KEY: CpuKey =
		CpuKey([0x8E, 0x41, 0x3B, 0x52, 0x6C, 0x07, 0xD9, 0xA1, 0x15, 0xF0, 0x2B, 0x64, 0xC3, 0x9D, 0x70, 0x2E]);

	fn plaintext() -> Box<[u8; KEYVAULT_SIZE_FULL]> {
		let mut data = Box::new([0u8; KEYVAULT_SIZE_FULL]);
		for (index, byte) in data.iter_mut().enumerate().skip(DIGEST_SIZE) {
			*byte = (index * 7 + index / 0x100) as u8;
		}

		data
	}

	#[test]
	fn encrypt_then_decrypt_round_trips() {
		let plain = plaintext();
		let encrypted = encrypt(&plain, &CPU_KEY);
		assert_ne!(encrypted[DIGEST_SIZE..], plain[DIGEST_SIZE..]);

		let decrypted = decrypt(encrypted.as_slice(), &CPU_KEY).expect("the CPU key is the encrypting key");
		assert_eq!(decrypted[DIGEST_SIZE..], plain[DIGEST_SIZE..]);
		assert_eq!(decrypted[..DIGEST_SIZE], encrypted[..DIGEST_SIZE]);
		assert_eq!(*encrypt(&decrypted, &CPU_KEY), *encrypted);
	}

	#[test]
	fn decrypt_with_another_cpu_key_fails() {
		let encrypted = encrypt(&plaintext(), &CPU_KEY);
		let mut other = CPU_KEY;
		other.0[0] ^= 1;

		assert_eq!(decrypt(encrypted.as_slice(), &other), Err(KeyVaultCryptError::WrongCpuKey));
	}

	#[test]
	fn decrypt_of_corrupt_keyvault_fails() {
		let mut encrypted = encrypt(&plaintext(), &CPU_KEY);
		encrypted[0x2000] ^= 1;

		assert_eq!(decrypt(encrypted.as_slice(), &CPU_KEY), Err(KeyVaultCryptError::WrongCpuKey));
	}

	#[test]
	fn decrypt_rejects_truncated_input() {
		let encrypted = encrypt(&plaintext(), &CPU_KEY);
		let result = decrypt(&encrypted[..KEYVAULT_SIZE_TRUNCATED], &CPU_KEY);

		assert_eq!(
			result,
			Err(KeyVaultCryptError::InvalidSize { expected: KEYVAULT_SIZE_FULL, got: KEYVAULT_SIZE_TRUNCATED })
		);
	}

	#[test]
	fn cpu_key_parses_hex_with_spaces() {
		let key: CpuKey = "8E413B52 6C07D9A1 15f02b64 C39D702E".parse().expect("the text is 32 hex digits");
		assert_eq!(key, CPU_KEY);
		assert_eq!(key.to_string(), "8E413B526C07D9A115F02B64C39D702E");
	}

	#[test]
	fn cpu_key_rejects_bad_text() {
		assert_eq!("8E413B".parse::<CpuKey>(), Err(CpuKeyParseError::Length { digits: 6 }));
		assert_eq!(
			"8E413B526C07D9A115F02B64C39D702E00".parse::<CpuKey>(),
			Err(CpuKeyParseError::Length { digits: 34 })
		);
		assert_eq!(
			"8E413B526C07D9A115F02B64C39D70ZE".parse::<CpuKey>(),
			Err(CpuKeyParseError::InvalidDigit { digit: 'Z' })
		);
	}
}
