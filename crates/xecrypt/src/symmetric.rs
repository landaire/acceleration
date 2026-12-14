//! Xbox 360 symmetric crypto and hash primitives.
//!
//! All functions match the behavior of the `XeCrypt*` routines in the kernel
//! and hypervisor:
//!
//! - [`xe_crypt_sha`] -- standard SHA-1
//! - [`xe_crypt_hmac_sha`] -- HMAC-SHA1
//! - [`xe_crypt_rc4`] -- RC4, the cipher of boot loaders and keyvaults
//! - [`xe_crypt_rot_sum`] -- rolling checksum used as part of RotSumSha
//! - [`xe_crypt_rot_sum_sha`] -- the RotSum+SHA-1 construction used to hash
//!   XEX ImageInfo before RSA signing
//! - [`xe_crypt_aes_cbc_decrypt`] / [`xe_crypt_aes_cbc_encrypt`] -- AES-128-CBC
//! - [`xe_crypt_aes_ecb_decrypt`] / [`xe_crypt_aes_ecb_encrypt`] -- AES-128-ECB
//!   (used for deriving session keys from master keys)

use aes::cipher::BlockModeDecrypt;
use aes::cipher::BlockModeEncrypt;
use aes::cipher::KeyIvInit;
use aes::cipher::block_padding::NoPadding;
use sha1::Digest;
use sha1::Sha1;

type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;

/// The CB key of the boot ROM, known as the 1BL key (`HV_BOOT_ROM_KEYS.CbKey`). The hypervisor
/// reads it from the 1BL mask ROM, not from its own image (`HvpShadowBootVerifyCb`). The CB or SB
/// RC4 key is `HMAC-SHA1(BOOT_ROM_CB_KEY, nonce at 0x10)[..16]`. Established by decrypting the
/// devkit SB build 14352 of a devkit flash and of the RGLoader shadowboot ROM: both give their
/// entry code at 0x3d0, the flash base 0x80000200c8000000 at 0x258, and an embedded public key
/// that verifies the SC signature.
pub const BOOT_ROM_CB_KEY: [u8; 16] =
	[0xdd, 0x88, 0xad, 0x0c, 0x9e, 0xd6, 0x69, 0xe7, 0xb5, 0x67, 0x94, 0xfb, 0x68, 0x56, 0x3e, 0xfa];

pub fn xe_crypt_sha(data: &[u8]) -> [u8; 20] {
	let mut hasher = Sha1::new();
	hasher.update(data);
	hasher.finalize().into()
}

pub fn xe_crypt_hmac_sha(key: &[u8], data: &[u8]) -> [u8; 20] {
	const BLOCK_SIZE: usize = 64;

	let mut key_block = [0u8; BLOCK_SIZE];
	if key.len() > BLOCK_SIZE {
		let digest = Sha1::digest(key);
		key_block[..digest.len()].copy_from_slice(&digest);
	} else {
		key_block[..key.len()].copy_from_slice(key);
	}

	let mut inner_pad = [0x36u8; BLOCK_SIZE];
	let mut outer_pad = [0x5cu8; BLOCK_SIZE];
	for index in 0..BLOCK_SIZE {
		inner_pad[index] ^= key_block[index];
		outer_pad[index] ^= key_block[index];
	}

	let mut inner = Sha1::new();
	inner.update(inner_pad);
	inner.update(data);
	let inner_digest = inner.finalize();

	let mut outer = Sha1::new();
	outer.update(outer_pad);
	outer.update(inner_digest);
	outer.finalize().into()
}

/// Encrypts or decrypts `data` in place; RC4 is its own inverse. An empty key does not compile:
///
/// ```compile_fail
/// xecrypt::symmetric::xe_crypt_rc4(&[0u8; 0], &mut [0u8; 4]);
/// ```
pub fn xe_crypt_rc4<const N: usize>(key: &[u8; N], data: &mut [u8]) {
	Rc4::new(key).apply(data);
}

/// An RC4 keystream that continues from one call to the next, for data encrypted as one stream
/// but processed a piece at a time.
#[derive(Clone)]
pub struct Rc4 {
	state: [u8; 256],
	i: u8,
	j: u8,
}

impl Rc4 {
	pub fn new<const N: usize>(key: &[u8; N]) -> Self {
		const { assert!(N > 0, "an RC4 key has at least one byte") };

		Self::schedule(key)
	}

	/// A keystream for a key whose length is known only at run time; `None` for an empty key.
	pub fn from_slice(key: &[u8]) -> Option<Self> {
		(!key.is_empty()).then(|| Self::schedule(key))
	}

	fn schedule(key: &[u8]) -> Self {
		let mut state: [u8; 256] = core::array::from_fn(|index| index as u8);
		let mut j = 0u8;
		for i in 0..state.len() {
			j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
			state.swap(i, j as usize);
		}

		Self { state, i: 0, j: 0 }
	}

	/// Encrypts or decrypts `data` in place with the next bytes of the keystream.
	pub fn apply(&mut self, data: &mut [u8]) {
		let state = &mut self.state;
		for byte in data {
			self.i = self.i.wrapping_add(1);
			self.j = self.j.wrapping_add(state[self.i as usize]);
			state.swap(self.i as usize, self.j as usize);
			*byte ^= state[state[self.i as usize].wrapping_add(state[self.j as usize]) as usize];
		}
	}
}

pub fn xe_crypt_rot_sum(state: &mut [u64; 4], data: &[u8]) {
	for chunk in data.as_chunks::<8>().0 {
		let qw = u64::from_be_bytes(*chunk);
		let sum = state[1].wrapping_add(qw);
		let carry = if sum < qw { 1u64 } else { 0 };
		state[0] = state[0].wrapping_add(carry);
		state[1] = sum.rotate_left(29);
		let diff = state[3].wrapping_sub(qw);
		// The console compares the difference with the operand, not the
		// minuend; this is not a true borrow.
		let borrow = if diff > qw { 1u64 } else { 0 };
		state[2] = state[2].wrapping_sub(borrow);
		state[3] = diff.rotate_left(31);
	}
}

pub fn xe_crypt_rot_sum_sha(data1: &[u8], data2: &[u8]) -> [u8; 20] {
	let mut rot = [0u64; 4];
	xe_crypt_rot_sum(&mut rot, data1);
	xe_crypt_rot_sum(&mut rot, data2);

	let mut hasher = Sha1::new();

	let rot_bytes: Vec<u8> = rot.iter().flat_map(|q| q.to_be_bytes()).collect();
	hasher.update(&rot_bytes);
	hasher.update(&rot_bytes);
	hasher.update(data1);
	hasher.update(data2);

	let inv_bytes: Vec<u8> = rot.iter().map(|q| !q).flat_map(|q| q.to_be_bytes()).collect();
	hasher.update(&inv_bytes);
	hasher.update(&inv_bytes);

	hasher.finalize().into()
}

pub fn xe_crypt_aes_cbc_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
	let aligned_len = data.len() & !0xF;
	if aligned_len == 0 {
		return;
	}
	Aes128CbcDec::new(key.into(), iv.into())
		.decrypt_padded::<NoPadding>(&mut data[..aligned_len])
		.expect("AES-128-CBC decrypt should not fail on aligned data");
}

pub fn xe_crypt_aes_cbc_encrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
	let aligned_len = data.len() & !0xF;
	if aligned_len == 0 {
		return;
	}
	Aes128CbcEnc::new(key.into(), iv.into())
		.encrypt_padded::<NoPadding>(&mut data[..aligned_len], aligned_len)
		.expect("AES-128-CBC encrypt should not fail on aligned data");
}

pub fn xe_crypt_aes_ecb_decrypt(key: &[u8; 16], block: &mut [u8; 16]) {
	let iv = [0u8; 16];
	xe_crypt_aes_cbc_decrypt(key, &iv, block);
}

pub fn xe_crypt_aes_ecb_encrypt(key: &[u8; 16], block: &mut [u8; 16]) {
	let iv = [0u8; 16];
	xe_crypt_aes_cbc_encrypt(key, &iv, block);
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn rot_sum_sha_matches_console_borrow_rule() {
		let image_info: Vec<u8> = (0u8..0x74).collect();
		let expected = [
			0x21, 0x36, 0x45, 0x35, 0x9a, 0x41, 0xfa, 0x50, 0x2f, 0x80, 0xd5, 0xc3, 0x8f, 0x3a, 0x4a, 0x3c, 0x7c, 0x55,
			0xb0, 0xec,
		];
		assert_eq!(xe_crypt_rot_sum_sha(&image_info, &[]), expected);
	}
}
