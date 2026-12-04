//! Boot loader keys and the decryption of a boot chain and its kernel patch slots.
//!
//! Every loader is RC4-encrypted after a cleartext header. The key of a loader is the first 16
//! bytes of an HMAC-SHA1 over the nonce in its header, keyed by the key of the loader before it:
//!
//! - CB, CB_A and SB: keyed by the 1BL key ([`BOOT_ROM_CB_KEY`]).
//! - CB_B: keyed by the CB_A key over the nonce and the CPU key, or a zero key when the CB_A
//!   flags carry the manufacturing byte; CB_A builds with flag 0x1000 also append the CB_A
//!   header with its flags cleared.
//! - CC, CD, CE: keyed by the key before. On some single-CB chains CD is keyed once more by the
//!   CPU key over that key.
//! - SC: keyed by a zero key; SD and SE chain from it.
//! - CF: keyed by the 1BL key over a nonce at 0x20, encrypted from 0x30.
//! - CG: keyed by 16 bytes at 0x330 of the decrypted CF.
//!
//! The derivations are the ones J-Runner and xeBuild apply.

use std::fmt;
use std::ops::Range;

use xecrypt::keyvault::CpuKey;
use xecrypt::symmetric::BOOT_ROM_CB_KEY;
use xecrypt::symmetric::xe_crypt_hmac_sha;
use xecrypt::symmetric::xe_crypt_rc4;
use xecrypt::symmetric::xe_crypt_rot_sum_sha;

use crate::boot::BootRegion;
use crate::boot::BootStage;
use crate::boot::IMAGE_HEADER_SIZE;
use crate::boot::PatchSlot;
use crate::boot::PatchSlotContents;
use crate::boot::STAGE_ALIGNMENT;
use crate::boot::StageRole;

/// The nonce of every loader but CF.
pub const STAGE_NONCE: Range<usize> = 0x10..0x20;
/// The nonce of CF, which keeps 16 more cleartext bytes before it.
pub const CF_NONCE: Range<usize> = 0x20..0x30;
const STAGE_BODY: usize = 0x20;
const CF_BODY: usize = 0x30;
/// The CG key derives from these bytes of the decrypted CF.
const CG_SECRET: Range<usize> = 0x330..0x340;
/// CB_A flag: the CB_B key also covers the CB_A header.
const CB_B_HEADER_BOUND: u16 = 0x1000;
/// CB_A flags low byte: a manufacturing CB_A keys CB_B with a zero CPU key.
const CB_A_MANUFACTURING_BYTE: usize = 7;
const CB_PAIRING: Range<usize> = 0x20..0x23;
const CB_LDV: usize = 0x3b1;
const CF_PAIRING: Range<usize> = 0x21c..0x21f;
const CF_LDV: usize = 0x21f;
/// The largest lock-down value a fuse row holds.
const MAXIMUM_LDV: u8 = 16;
/// A decrypted CD has a zero word at one of these offsets (the check of RGBuild and J-Runner).
const CD_ZERO_WORDS: [usize; 2] = [0x40, 0x230];

/// The RC4 key of a boot loader.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct StageKey([u8; 16]);

impl StageKey {
	pub const fn new(bytes: [u8; 16]) -> Self {
		Self(bytes)
	}

	pub const fn bytes(&self) -> &[u8; 16] {
		&self.0
	}
}

impl fmt::Display for StageKey {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		for byte in self.0 {
			write!(formatter, "{byte:02X}")?;
		}
		Ok(())
	}
}

impl fmt::Debug for StageKey {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		fmt::Display::fmt(self, formatter)
	}
}

fn derive(secret: &[u8], message: &[u8]) -> StageKey {
	let digest = xe_crypt_hmac_sha(secret, message);
	StageKey(digest[..16].try_into().expect("an HMAC-SHA1 digest holds 16 bytes"))
}

/// The key of a CB, CB_A, SB or CF: keyed by the 1BL key.
pub fn boot_rom_key(nonce: &[u8; 16]) -> StageKey {
	derive(&BOOT_ROM_CB_KEY, nonce)
}

/// The key of a loader that chains from `parent`'s key.
pub fn child_key(parent: &StageKey, nonce: &[u8; 16]) -> StageKey {
	derive(&parent.0, nonce)
}

/// The key of a CD that is bound to the CPU key: `key` is the key it would have otherwise.
pub fn cpu_bound_key(key: &StageKey, cpu_key: &CpuKey) -> StageKey {
	derive(&cpu_key.0, &key.0)
}

/// Whether the CB_B after a CB_A with `cb_a_header` is keyed by the CPU key.
pub fn cb_b_needs_cpu_key(cb_a_header: &[u8; IMAGE_HEADER_SIZE]) -> bool {
	cb_a_header[CB_A_MANUFACTURING_BYTE] == 0
}

/// The key of a CB_B, or `None` when it needs the CPU key and none is given.
pub fn cb_b_key(
	cb_a_key: &StageKey,
	cb_a_header: &[u8; IMAGE_HEADER_SIZE],
	nonce: &[u8; 16],
	cpu_key: Option<&CpuKey>,
) -> Option<StageKey> {
	let cpu = if cb_b_needs_cpu_key(cb_a_header) { cpu_key?.0 } else { [0; 16] };

	let mut message = Vec::with_capacity(48);
	message.extend_from_slice(nonce);
	message.extend_from_slice(&cpu);
	let flags = u16::from_be_bytes([cb_a_header[6], cb_a_header[7]]);
	if flags & CB_B_HEADER_BOUND != 0 {
		let mut header = *cb_a_header;
		header[6..8].fill(0);
		message.extend_from_slice(&header);
	}

	Some(derive(&cb_a_key.0, &message))
}

/// The key of a CG, from the decrypted CF before it, or `None` when the CF is too short.
pub fn cg_key(cf_plaintext: &[u8], nonce: &[u8; 16]) -> Option<StageKey> {
	let secret = cf_plaintext.get(CG_SECRET)?;
	Some(derive(secret, nonce))
}

/// Encrypts or decrypts a loader: the bytes from `body` on pass through RC4 with `key`, the
/// cleartext header before them is kept.
pub fn crypt(stored: &[u8], key: &StageKey, body: usize) -> Vec<u8> {
	let mut bytes = stored.to_vec();
	if let Some(rest) = bytes.get_mut(body..) {
		xe_crypt_rc4(&key.0, rest);
	}
	bytes
}

/// Which loader of the flash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoaderId {
	Boot(StageRole),
	Cf { slot: usize },
	Cg { slot: usize },
}

impl LoaderId {
	/// Offset of the first encrypted byte.
	pub const fn body(self) -> usize {
		match self {
			Self::Cf { .. } => CF_BODY,
			Self::Boot(_) | Self::Cg { .. } => STAGE_BODY,
		}
	}

	/// Where the nonce is.
	pub const fn nonce(self) -> Range<usize> {
		match self {
			Self::Cf { .. } => CF_NONCE,
			Self::Boot(_) | Self::Cg { .. } => STAGE_NONCE,
		}
	}
}

impl fmt::Display for LoaderId {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Boot(role) => formatter.write_str(role.label()),
			Self::Cf { slot } => write!(formatter, "CF{slot}"),
			Self::Cg { slot } => write!(formatter, "CG{slot}"),
		}
	}
}

/// What vouches for a decrypted loader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
	/// Nothing in the image: CB, CB_A, SB and CF are signed with keys the image does not hold.
	Unverified,
	/// The decrypted loader before it holds its XeCryptRotSumSha digest.
	DigestInParent,
	/// A decrypted CD that has the zero word a CD has.
	Plausible,
	/// A decrypted CD without the zero word: the key is wrong.
	Implausible,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decrypted {
	pub key: StageKey,
	/// The loader with its body decrypted; the header and nonce are as stored.
	pub plaintext: Vec<u8>,
	/// Whether the key derives from the CPU key.
	pub cpu_bound: bool,
	pub verification: Verification,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decryption {
	Decrypted(Decrypted),
	/// The key derives from the CPU key, and none is given or it does not decrypt the loader.
	NeedsCpuKey,
	/// The key derives from a loader before it that is not decrypted.
	NeedsParent,
	/// The loader is shorter than its cleartext header.
	Truncated,
}

/// A boot loader or a patch slot loader and its decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loader {
	pub id: LoaderId,
	pub stage: BootStage,
	/// Logical offset in the flash.
	pub offset: u64,
	/// The loader as stored.
	pub encrypted: Vec<u8>,
	pub decryption: Decryption,
}

impl Loader {
	pub fn decrypted(&self) -> Option<&Decrypted> {
		match &self.decryption {
			Decryption::Decrypted(decrypted) => Some(decrypted),
			Decryption::NeedsCpuKey | Decryption::NeedsParent | Decryption::Truncated => None,
		}
	}

	pub fn plaintext(&self) -> Option<&[u8]> {
		self.decrypted().map(|decrypted| decrypted.plaintext.as_slice())
	}

	pub fn key(&self) -> Option<StageKey> {
		self.decrypted().map(|decrypted| decrypted.key)
	}

	fn lock_down_offsets(&self) -> Option<(Range<usize>, usize)> {
		match self.id {
			LoaderId::Boot(StageRole::Cb | StageRole::CbA) => Some((CB_PAIRING, CB_LDV)),
			LoaderId::Cf { .. } => Some((CF_PAIRING, CF_LDV)),
			LoaderId::Boot(_) | LoaderId::Cg { .. } => None,
		}
	}

	/// The lock-down value of a decrypted CB, CB_A or CF: how many fuses of the update row the
	/// loader expects to be blown.
	pub fn lock_down_value(&self) -> Option<u8> {
		let (_, offset) = self.lock_down_offsets()?;
		let value = *self.plaintext()?.get(offset)?;
		(value <= MAXIMUM_LDV).then_some(value)
	}

	/// The pairing data of a decrypted CB, CB_A or CF, as a 24-bit value.
	pub fn pairing_data(&self) -> Option<u32> {
		let (range, _) = self.lock_down_offsets()?;
		let bytes = self.plaintext()?.get(range)?;
		Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]))
	}
}

/// Decrypts the boot chain of `region` and the loaders of the patch slots. `slots` pairs every
/// patch slot with its bytes.
pub fn decrypt_loaders(
	region: &BootRegion<'_>,
	slots: &[(PatchSlot, Vec<u8>)],
	cpu_key: Option<&CpuKey>,
) -> Vec<Loader> {
	let mut loaders: Vec<Loader> = Vec::new();
	for (role, stage) in region.chain().stages() {
		let stored = region.boot_stage_data(&stage);
		let aligned_end = stage.aligned_end().min(region.bytes().len());
		let padded = &region.bytes()[stage.offset().get()..aligned_end];
		let parent = loaders.last();
		let id = LoaderId::Boot(role);
		let decryption = decrypt_boot_stage(role, stored, padded, parent, &loaders, cpu_key);
		loaders.push(Loader { id, stage, offset: stage.offset().get() as u64, encrypted: stored.to_vec(), decryption });
	}

	for (index, (slot, bytes)) in slots.iter().enumerate() {
		let PatchSlotContents::Loaders { cf, cg } = slot.contents() else {
			continue;
		};

		let cf_stored = &bytes[cf.offset().get()..cf.offset().get() + cf.size().get()];
		let cf_id = LoaderId::Cf { slot: index };
		let cf_decryption = match nonce(cf_stored, cf_id) {
			Some(nonce) => {
				let key = boot_rom_key(&nonce);
				let plaintext = crypt(cf_stored, &key, cf_id.body());
				Decryption::Decrypted(Decrypted {
					key,
					plaintext,
					cpu_bound: false,
					verification: Verification::Unverified,
				})
			}
			None => Decryption::Truncated,
		};
		let cf_loader = Loader {
			id: cf_id,
			stage: cf,
			offset: slot.offset().get() as u64 + cf.offset().get() as u64,
			encrypted: cf_stored.to_vec(),
			decryption: cf_decryption,
		};

		let cg_loader = cg.map(|cg| {
			let start = cg.offset().get();
			let cg_stored = &bytes[start..start + cg.size().get()];
			let padded = &bytes[start..(start + cg.size().get().next_multiple_of(STAGE_ALIGNMENT)).min(bytes.len())];
			let cg_id = LoaderId::Cg { slot: index };
			let decryption = match (nonce(cg_stored, cg_id), cf_loader.plaintext()) {
				(None, _) => Decryption::Truncated,
				(Some(_), None) => Decryption::NeedsParent,
				(Some(nonce), Some(cf_plaintext)) => match cg_key(cf_plaintext, &nonce) {
					Some(key) => {
						Decryption::Decrypted(decrypt_verified(cg_stored, padded, key, cg_id, Some(cf_plaintext)))
					}
					None => Decryption::NeedsParent,
				},
			};
			Loader {
				id: cg_id,
				stage: cg,
				offset: slot.offset().get() as u64 + start as u64,
				encrypted: cg_stored.to_vec(),
				decryption,
			}
		});

		loaders.push(cf_loader);
		loaders.extend(cg_loader);
	}

	loaders
}

fn nonce(stored: &[u8], id: LoaderId) -> Option<[u8; 16]> {
	if stored.len() < id.body() {
		return None;
	}
	stored[id.nonce()].try_into().ok()
}

fn decrypt_boot_stage(
	role: StageRole,
	stored: &[u8],
	padded: &[u8],
	parent: Option<&Loader>,
	loaders: &[Loader],
	cpu_key: Option<&CpuKey>,
) -> Decryption {
	let id = LoaderId::Boot(role);
	let Some(nonce) = nonce(stored, id) else {
		return Decryption::Truncated;
	};
	let parent_plaintext = parent.and_then(Loader::plaintext);
	let parent_key = parent.and_then(Loader::key);

	match role {
		StageRole::Sb | StageRole::Cb | StageRole::CbA => {
			let key = boot_rom_key(&nonce);
			Decryption::Decrypted(Decrypted {
				key,
				plaintext: crypt(stored, &key, id.body()),
				cpu_bound: false,
				verification: Verification::Unverified,
			})
		}
		StageRole::Sc => {
			let key = child_key(&StageKey([0; 16]), &nonce);
			Decryption::Decrypted(decrypt_verified(stored, padded, key, id, None))
		}
		StageRole::CbB => {
			let Some(cb_a) = loaders.iter().find(|loader| loader.id == LoaderId::Boot(StageRole::CbA)) else {
				return Decryption::NeedsParent;
			};
			let Some(cb_a_key) = cb_a.key() else {
				return Decryption::NeedsParent;
			};
			let header: [u8; IMAGE_HEADER_SIZE] =
				cb_a.encrypted[..IMAGE_HEADER_SIZE].try_into().expect("a parsed stage holds its header");
			let Some(key) = cb_b_key(&cb_a_key, &header, &nonce, cpu_key) else {
				return Decryption::NeedsCpuKey;
			};
			let mut decrypted = decrypt_verified(stored, padded, key, id, parent_plaintext);
			decrypted.cpu_bound = cb_b_needs_cpu_key(&header);
			Decryption::Decrypted(decrypted)
		}
		StageRole::Cd => {
			let Some(parent_key) = parent_key else {
				return Decryption::NeedsParent;
			};
			let key = child_key(&parent_key, &nonce);
			let decrypted = decrypt_verified(stored, padded, key, id, parent_plaintext);
			if decrypted.verification != Verification::Implausible {
				return Decryption::Decrypted(decrypted);
			}
			let Some(cpu_key) = cpu_key else {
				return Decryption::NeedsCpuKey;
			};

			let mut bound = decrypt_verified(stored, padded, cpu_bound_key(&key, cpu_key), id, parent_plaintext);
			bound.cpu_bound = true;
			if bound.verification == Verification::Implausible {
				return Decryption::NeedsCpuKey;
			}
			Decryption::Decrypted(bound)
		}
		StageRole::Sd | StageRole::Se | StageRole::Cc | StageRole::Ce => {
			let Some(parent_key) = parent_key else {
				return Decryption::NeedsParent;
			};
			let mut decrypted = decrypt_verified(stored, padded, child_key(&parent_key, &nonce), id, parent_plaintext);
			decrypted.cpu_bound = parent.and_then(Loader::decrypted).is_some_and(|parent| parent.cpu_bound);
			Decryption::Decrypted(decrypted)
		}
	}
}

/// Decrypts a loader whose parent may hold its digest. `padded` is the stored loader through its
/// aligned end; some parents digest the padding, some do not.
fn decrypt_verified(stored: &[u8], padded: &[u8], key: StageKey, id: LoaderId, parent: Option<&[u8]>) -> Decrypted {
	let padded_plaintext = crypt(padded, &key, id.body());
	let plaintext = padded_plaintext[..stored.len()].to_vec();
	let header = &plaintext[..IMAGE_HEADER_SIZE];
	let digest_found = parent.is_some_and(|parent| {
		[&plaintext[id.body()..], &padded_plaintext[id.body()..]].into_iter().any(|body| {
			let digest = xe_crypt_rot_sum_sha(header, body);
			parent.windows(digest.len()).any(|window| window == digest)
		})
	});

	let verification = if digest_found {
		Verification::DigestInParent
	} else if id == LoaderId::Boot(StageRole::Cd) {
		let plausible =
			CD_ZERO_WORDS.iter().any(|offset| plaintext.get(*offset..*offset + 4).is_some_and(|word| word == [0; 4]));
		if plausible { Verification::Plausible } else { Verification::Implausible }
	} else {
		Verification::Unverified
	};

	Decrypted { key, plaintext, cpu_bound: false, verification }
}

#[cfg(test)]
mod tests {
	use super::*;

	fn hex<const N: usize>(text: &str) -> [u8; N] {
		let mut bytes = [0u8; N];
		for (index, byte) in bytes.iter_mut().enumerate() {
			*byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap();
		}
		bytes
	}

	/// The devkit chain keys of the shadowboot crate's DeanXbox fixture: SC from a zero key, SD
	/// and SE chained.
	#[test]
	fn chained_keys_match_devkit_stage_keys() {
		let sc = child_key(&StageKey([0; 16]), &hex("5145e4b206bf24db95c9986a700531fe"));
		assert_eq!(sc.bytes(), &hex::<16>("e0fce3a79ae5465dc613750403a8321a"));
		let sd = child_key(&sc, &hex("0d997d744eebd4e0bbee1b37cb0b2244"));
		assert_eq!(sd.bytes(), &hex::<16>("d1fd2c1f84d684cdd63426fabcdaef5d"));
		let se = child_key(&sd, &hex("44678c874924cb86dae7abe047fdf74f"));
		assert_eq!(se.bytes(), &hex::<16>("a47ba40e6c538cc2ebf000cb2f76d6f5"));
	}

	/// Keys computed independently with Python's hmac module.
	#[test]
	fn retail_keys_match_independent_hmac() {
		let nonce: [u8; 16] = std::array::from_fn(|index| index as u8);
		let cb_a = boot_rom_key(&nonce);
		assert_eq!(cb_a.bytes(), &hex::<16>("e98beecb1b3f880c4644f67e6d833700"));

		let cpu_key = CpuKey([0xa5; 16]);
		let cb_b_nonce: [u8; 16] = std::array::from_fn(|index| 0x10 + index as u8);
		let mut header = [0u8; IMAGE_HEADER_SIZE];
		header[..2].copy_from_slice(b"CB");
		header[2..4].copy_from_slice(&9188u16.to_be_bytes());
		header[6..8].copy_from_slice(&0x0800u16.to_be_bytes());
		header[12..16].copy_from_slice(&0x400u32.to_be_bytes());

		assert_eq!(cb_b_key(&cb_a, &header, &cb_b_nonce, None), None);
		let cb_b = cb_b_key(&cb_a, &header, &cb_b_nonce, Some(&cpu_key)).unwrap();
		assert_eq!(cb_b.bytes(), &hex::<16>("58fd68c40ea07526c592e53ae943c47b"));
		assert_eq!(cpu_bound_key(&cb_b, &cpu_key).bytes(), &hex::<16>("8b5e2d529f9474ffe7625c26dfa3dcfa"));

		header[6..8].copy_from_slice(&0x1800u16.to_be_bytes());
		let bound = cb_b_key(&cb_a, &header, &cb_b_nonce, Some(&cpu_key)).unwrap();
		assert_eq!(bound.bytes(), &hex::<16>("4ea9e58aa6de8fd90a6505748d16c2f1"));
	}

	/// A manufacturing CB_A keys CB_B with a zero CPU key, so any CPU key or none gives one key.
	#[test]
	fn manufacturing_cb_b_ignores_the_cpu_key() {
		let cb_a = boot_rom_key(&[0x11; 16]);
		let nonce = [0x22; 16];
		let mut header = [0u8; IMAGE_HEADER_SIZE];
		header[6..8].copy_from_slice(&0x0801u16.to_be_bytes());

		let zero = cb_b_key(&cb_a, &header, &nonce, None).unwrap();
		assert_eq!(Some(zero), cb_b_key(&cb_a, &header, &nonce, Some(&CpuKey([0x01; 16]))));
		assert_eq!(Some(zero), cb_b_key(&cb_a, &[0; IMAGE_HEADER_SIZE], &nonce, Some(&CpuKey([0; 16]))));
	}
}
