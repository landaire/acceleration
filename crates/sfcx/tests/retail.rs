//! A synthetic Trinity flash: a split CB chain, CF and CG in the first patch slot, SMC firmware
//! and a keyvault, each encrypted the way the console stores it.

mod common;

use common::header;
use sfcx::ImageFormat;
use sfcx::StageRole;
use sfcx::raw::RAW_SECTOR_SIZE;
use sfcx::raw::RawKind;
use sfcx::raw::SECTOR_DATA_SIZE;
use sfcx::retail::BlockState;
use sfcx::retail::Decryption;
use sfcx::retail::FlashRegion;
use sfcx::retail::FlashReport;
use sfcx::retail::KeyVaultType;
use sfcx::retail::LoaderId;
use sfcx::retail::Motherboard;
use sfcx::retail::RetailError;
use sfcx::retail::Verification;
use sfcx::retail::add_ecc;
use sfcx::retail::boot_rom_key;
use sfcx::retail::cb_b_key;
use sfcx::retail::cg_key;
use sfcx::retail::child_key;
use sfcx::retail::crypt;
use sfcx::retail::store_ecc;
use xecrypt::keyvault::CpuKey;
use xecrypt::keyvault::KeyVaultCryptError;
use xecrypt::symmetric::xe_crypt_rot_sum_sha;

/// 1024 blocks of 16 KiB: the physical data of a 16 MiB small-block device.
const DEVICE_SIZE: usize = 1024 * 0x4000;
const BOOT_SIZE: usize = 0x7_0000;
const PATCH_SLOTS: usize = 0x7_0000;
const KEY_VAULT: usize = 0x4000;
const SMC: usize = 0x1000;
const SMC_SIZE: usize = 0x3000;
const CPU_KEY: CpuKey = CpuKey([0x3c; 16]);
const CB_A: usize = 0x8000;
const CB_A_SIZE: usize = 0x400;
const CB_B: usize = CB_A + CB_A_SIZE;
const CB_B_SIZE: usize = 0x2000;
const CD: usize = CB_B + CB_B_SIZE;
const CD_SIZE: usize = 0x1000;
const CE: usize = CD + CD_SIZE;
const CE_SIZE: usize = 0x5000;

/// A loader's plaintext: `header` and `nonce`, then a pattern from `seed`, then zeros.
fn plaintext(header: [u8; 16], nonce: [u8; 16], size: usize, seed: u8) -> Vec<u8> {
	let mut bytes = vec![0u8; size];
	bytes[..16].copy_from_slice(&header);
	bytes[16..32].copy_from_slice(&nonce);
	for (index, byte) in bytes[0x100..size / 2].iter_mut().enumerate() {
		*byte = seed.wrapping_add(index as u8);
	}
	bytes
}

fn digest(plaintext: &[u8]) -> [u8; 20] {
	xe_crypt_rot_sum_sha(&plaintext[..16], &plaintext[0x20..])
}

fn smc_firmware(major: u8) -> Vec<u8> {
	let mut firmware: Vec<u8> = (0..SMC_SIZE).map(|index| (index * 7) as u8).collect();
	firmware[0x100..0x103].copy_from_slice(&[0x52, major, 0x03]);
	firmware[SMC_SIZE - 4..].fill(0);
	firmware
}

fn keyvault(serial: &[u8; 12]) -> Box<[u8; 0x4000]> {
	let mut keyvault = Box::new([0u8; 0x4000]);
	keyvault[0x1c..0x1e].copy_from_slice(&0x0120u16.to_be_bytes());
	keyvault[0xb0..0xbc].copy_from_slice(serial);
	keyvault[0xc8..0xca].copy_from_slice(&0x02feu16.to_be_bytes());
	keyvault[0x100..0x110].copy_from_slice(&[0xd7; 16]);
	keyvault[0x9c8..0x9ca].copy_from_slice(&0x01a8u16.to_be_bytes());
	keyvault[0x9ca..0x9cf].copy_from_slice(&[0x01, 0x23, 0x45, 0x67, 0x89]);
	keyvault[0x9e0..0x9e4].copy_from_slice(&2u32.to_be_bytes());
	keyvault[0x9e4..0x9ec].copy_from_slice(b"03-21-11");
	keyvault[0xc92..0xcae].copy_from_slice(b"PLDS    DG-16D4S        9504");
	keyvault
}

struct Plaintexts {
	cb_a: Vec<u8>,
	cb_b: Vec<u8>,
	cd: Vec<u8>,
	ce: Vec<u8>,
	cf: Vec<u8>,
	cg: Vec<u8>,
}

/// The logical device of the synthetic flash and the plaintext of every loader.
fn retail_device() -> (Vec<u8>, Plaintexts) {
	let mut device = vec![0xffu8; DEVICE_SIZE];
	device[..BOOT_SIZE].fill(0);
	device[..16].copy_from_slice(&header(*b"\xff\x4f", 1888, 0, BOOT_SIZE as u32));
	device[8..12].copy_from_slice(&(CB_A as u32).to_be_bytes());
	device[0x10..0x1b].copy_from_slice(b"\xa9 2004-2011");
	let fields =
		[(0x64, PATCH_SLOTS as u32), (0x6c, KEY_VAULT as u32), (0x70, 0), (0x78, SMC_SIZE as u32), (0x7c, SMC as u32)];
	for (offset, value) in fields {
		device[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
	}
	device[0x6a..0x6c].copy_from_slice(&0x0712u16.to_be_bytes());

	let mut smc = smc_firmware(2);
	sfcx::smc::encrypt(&mut smc);
	device[SMC..SMC + SMC_SIZE].copy_from_slice(&smc);
	device[KEY_VAULT..KEY_VAULT + 0x4000]
		.copy_from_slice(xecrypt::keyvault::encrypt(&keyvault(b"012345678901"), &CPU_KEY).as_slice());

	let ce = plaintext(header(*b"CE", 1888, 0, CE_SIZE as u32), [0x44; 16], CE_SIZE, 4);
	let mut cd = plaintext(header(*b"CD", 9188, 0, CD_SIZE as u32), [0x33; 16], CD_SIZE, 3);
	cd[0x40..0x44].fill(0);
	cd[0x600..0x614].copy_from_slice(&digest(&ce));
	let mut cb_b = plaintext(header(*b"CB", 9188, 0, CB_B_SIZE as u32), [0x22; 16], CB_B_SIZE, 2);
	cb_b[0x1800..0x1814].copy_from_slice(&digest(&cd));
	let mut cb_a = plaintext(header(*b"CB", 9188, 0x0800, CB_A_SIZE as u32), [0x11; 16], CB_A_SIZE, 1);
	cb_a[0x20..0x23].copy_from_slice(&[0x56, 0x34, 0x12]);
	cb_a[0x3b1] = 2;

	let cb_a_key = boot_rom_key(&[0x11; 16]);
	let cb_a_header: [u8; 16] = cb_a[..16].try_into().unwrap();
	let cb_b_key = cb_b_key(&cb_a_key, &cb_a_header, &[0x22; 16], Some(&CPU_KEY)).unwrap();
	let cd_key = child_key(&cb_b_key, &[0x33; 16]);
	let ce_key = child_key(&cd_key, &[0x44; 16]);
	device[CB_A..CB_A + CB_A_SIZE].copy_from_slice(&crypt(&cb_a, &cb_a_key, 0x20));
	device[CB_B..CB_B + CB_B_SIZE].copy_from_slice(&crypt(&cb_b, &cb_b_key, 0x20));
	device[CD..CD + CD_SIZE].copy_from_slice(&crypt(&cd, &cd_key, 0x20));
	device[CE..CE + CE_SIZE].copy_from_slice(&crypt(&ce, &ce_key, 0x20));

	let mut cf = vec![0u8; 0x400];
	cf[..16].copy_from_slice(&header(*b"CF", 17559, 0, 0x400));
	cf[0x20..0x30].fill(0x55);
	cf[0x21c..0x220].copy_from_slice(&[0x9a, 0x78, 0x00, 3]);
	cf[0x330..0x340].fill(0x66);
	let mut cg = plaintext(header(*b"CG", 17559, 0, 0x3000), [0x77; 16], 0x3000, 7);
	cg[16..32].fill(0x77);
	let cf_key = boot_rom_key(&[0x55; 16]);
	let cg_key = cg_key(&cf, &[0x77; 16]).unwrap();
	device[PATCH_SLOTS..PATCH_SLOTS + 0x400].copy_from_slice(&crypt(&cf, &cf_key, 0x30));
	device[PATCH_SLOTS + 0x400..PATCH_SLOTS + 0x3400].copy_from_slice(&crypt(&cg, &cg_key, 0x20));

	(device, Plaintexts { cb_a, cb_b, cd, ce, cf, cg })
}

fn plaintext_of(report: &FlashReport, id: LoaderId) -> Vec<u8> {
	report.loader(id).unwrap().plaintext().unwrap().to_vec()
}

#[test]
fn split_chain_decrypts_with_the_cpu_key() {
	let (device, expected) = retail_device();

	let mut report = FlashReport::analyze(&device, None).unwrap();
	assert_eq!(report.image().format(), ImageFormat::Logical);
	assert_eq!(plaintext_of(&report, LoaderId::Boot(StageRole::CbA)), expected.cb_a);
	let cb_a = report.loader(LoaderId::Boot(StageRole::CbA)).unwrap();
	assert_eq!(cb_a.lock_down_value(), Some(2));
	assert_eq!(cb_a.pairing_data(), Some(0x12_3456));
	for role in [StageRole::CbB, StageRole::Cd, StageRole::Ce] {
		assert!(report.loader(LoaderId::Boot(role)).unwrap().plaintext().is_none(), "{role} without the CPU key");
	}
	assert_eq!(report.loader(LoaderId::Boot(StageRole::CbB)).unwrap().decryption, Decryption::NeedsCpuKey);
	assert_eq!(plaintext_of(&report, LoaderId::Cf { slot: 0 }), expected.cf);
	assert_eq!(plaintext_of(&report, LoaderId::Cg { slot: 0 }), expected.cg);
	assert_eq!(report.loader(LoaderId::Cf { slot: 0 }).unwrap().lock_down_value(), Some(3));

	report.set_cpu_key(Some(&CPU_KEY));
	assert_eq!(plaintext_of(&report, LoaderId::Boot(StageRole::CbB)), expected.cb_b);
	assert_eq!(plaintext_of(&report, LoaderId::Boot(StageRole::Cd)), expected.cd);
	assert_eq!(plaintext_of(&report, LoaderId::Boot(StageRole::Ce)), expected.ce);
	let verification = |role| report.loader(LoaderId::Boot(role)).unwrap().decrypted().unwrap().verification;
	assert_eq!(verification(StageRole::Cd), Verification::DigestInParent);
	assert_eq!(verification(StageRole::Ce), Verification::DigestInParent);

	let kernel = report.kernel();
	assert_eq!((kernel.base, kernel.patched), (1888, Some(17559)));
	assert_eq!(report.board().board(), Some(Motherboard::Trinity));
	assert!(!report.board().conflicts());
	let smc = report.smc().unwrap().unwrap();
	assert_eq!(smc.version().unwrap().to_string(), "2.03");
	assert!(smc.has_zero_trailer());
	assert_eq!(report.header().key_vault_version, 0x0712);
	assert_eq!(report.header().copyright, "\u{a9} 2004-2011");
}

#[test]
fn keyvault_decrypts_only_with_the_console_cpu_key() {
	let (device, _) = retail_device();
	let wrong = CpuKey([0x3d; 16]);

	let report = FlashReport::analyze(&device, Some(&CPU_KEY)).unwrap();
	assert!(report.verify_cpu_key(&CPU_KEY).unwrap());
	assert!(!report.verify_cpu_key(&wrong).unwrap());
	let slot = report.key_vault().unwrap().unwrap();
	let decrypted = slot.decrypted.as_ref().unwrap().as_ref().unwrap();
	let details = &decrypted.details;
	assert_eq!(details.keyvault.console_serial(), "012345678901");
	assert_eq!(details.keyvault.console_id().to_string(), "0123456789");
	assert_eq!(details.keyvault.game_region().0, 0x02fe);
	assert_eq!(details.keyvault.console_certificate.manufacturing_date.to_string(), "03-21-11");
	assert_eq!(details.osig, "PLDS    DG-16D4S        9504");
	assert!(details.fcrt_required);
	assert_eq!(details.kind, KeyVaultType::Type1);

	let report = FlashReport::analyze(&device, Some(&wrong)).unwrap();
	let slot = report.key_vault().unwrap().unwrap();
	assert!(matches!(slot.decrypted, Some(Err(RetailError::KeyVaultCrypt(KeyVaultCryptError::WrongCpuKey)))));
	assert!(report.loader(LoaderId::Boot(StageRole::Cd)).unwrap().plaintext().is_none());
}

/// A decrypted keyvault written back is encrypted with the CPU key; an encrypted one is written
/// as is.
#[test]
fn replaced_keyvault_round_trips() {
	let (device, _) = retail_device();
	let report = FlashReport::analyze(&device, Some(&CPU_KEY)).unwrap();

	let replacement = keyvault(b"999999999999");
	let replaced = report.replace_key_vault(&device, replacement.as_slice(), &CPU_KEY).unwrap();
	let reread = FlashReport::analyze(&replaced, Some(&CPU_KEY)).unwrap();
	let slot = reread.key_vault().unwrap().unwrap();
	let decrypted = slot.decrypted.as_ref().unwrap().as_ref().unwrap();
	assert_eq!(decrypted.details.keyvault.console_serial(), "999999999999");
	assert_eq!(decrypted.bytes[0x10..], replacement[0x10..]);

	let encrypted = report.key_vault().unwrap().unwrap().encrypted.to_vec();
	let restored = reread.replace_key_vault(&replaced, &encrypted, &CPU_KEY).unwrap();
	assert_eq!(restored, device);
}

/// Adding spare areas to the stripped device gives a raw image that reads like the device, and
/// stripping them again gives the device back.
#[test]
fn ecc_round_trips() {
	let (device, expected) = retail_device();

	let raw = add_ecc(&device, RawKind::SmallBlock).unwrap();
	assert_eq!(raw.len(), DEVICE_SIZE / SECTOR_DATA_SIZE * RAW_SECTOR_SIZE);
	let report = FlashReport::analyze(&raw, Some(&CPU_KEY)).unwrap();
	assert!(matches!(report.image().format(), ImageFormat::Raw(geometry) if geometry.kind() == RawKind::SmallBlock));
	assert!(report.warnings().is_empty(), "{:?}", report.warnings());
	assert_eq!(plaintext_of(&report, LoaderId::Boot(StageRole::Ce)), expected.ce);

	assert_eq!(report.remove_ecc(&raw).unwrap(), device);

	let blocks = report.block_map(&raw);
	assert_eq!(blocks.len(), 1024);
	assert!(blocks.iter().all(|block| block.ecc_errors == Some(0)));
	assert!(blocks[0].regions.contains(FlashRegion::Header));
	assert!(blocks[0].regions.contains(FlashRegion::Smc));
	assert!(blocks[1].regions.contains(FlashRegion::KeyVault));
	assert!(blocks[2].regions.contains(FlashRegion::BootLoaders));
	assert!(blocks[PATCH_SLOTS / 0x4000].regions.contains(FlashRegion::PatchSlots));
	assert_eq!(blocks[1000].state, BlockState::Erased);
	assert!(blocks[1000].regions.contains(FlashRegion::Spare));
}

#[test]
fn recomputed_ecc_clears_ecc_failures() {
	let (device, _) = retail_device();
	let mut raw = add_ecc(&device, RawKind::SmallBlock).unwrap();
	let kv_sector = KEY_VAULT / SECTOR_DATA_SIZE * RAW_SECTOR_SIZE;
	raw[kv_sector + 0x20] ^= 0x01;

	let report = FlashReport::analyze(&raw, None).unwrap();
	assert_eq!(report.warnings().len(), 1);
	assert_eq!(report.block_map(&raw)[1].ecc_errors, Some(1));

	let fixed = report.recompute_ecc(&raw).unwrap();
	let report = FlashReport::analyze(&fixed, None).unwrap();
	assert!(report.warnings().is_empty());
	assert!(report.block_map(&fixed).iter().all(|block| block.ecc_errors == Some(0)));
}

/// With the keyvault block bad and remapped to the last spare block, a replaced keyvault and SMC
/// land in the blocks the console reads, with valid ECC.
#[test]
fn writes_follow_the_bad_block_map() {
	const SECTORS_PER_BLOCK: usize = 0x4000 / SECTOR_DATA_SIZE;
	const BLOCK_RECORDS: usize = SECTORS_PER_BLOCK * RAW_SECTOR_SIZE;
	const SPARE_BLOCK: usize = 1023;

	let (device, _) = retail_device();
	let mut raw = add_ecc(&device, RawKind::SmallBlock).unwrap();
	let block = |index: usize| index * BLOCK_RECORDS..(index + 1) * BLOCK_RECORDS;
	raw.copy_within(block(1), block(SPARE_BLOCK).start);
	for sector in 0..SECTORS_PER_BLOCK {
		let start = SPARE_BLOCK * BLOCK_RECORDS + sector * RAW_SECTOR_SIZE;
		let (data, spare) = raw[start..start + RAW_SECTOR_SIZE].split_at_mut(SECTOR_DATA_SIZE);
		spare[0..2].copy_from_slice(&1u16.to_le_bytes());
		store_ecc((&*data).try_into().unwrap(), spare.try_into().unwrap());
	}
	raw[block(1)].fill(0);
	raw[block(1).start + SECTOR_DATA_SIZE + 5] = 0;

	let report = FlashReport::analyze(&raw, Some(&CPU_KEY)).unwrap();
	assert!(report.verify_cpu_key(&CPU_KEY).unwrap());
	let blocks = report.block_map(&raw);
	assert_eq!(blocks[1].state, BlockState::Bad);
	assert_eq!(blocks[SPARE_BLOCK].holds, Some(1));
	assert!(blocks[SPARE_BLOCK].regions.contains(FlashRegion::KeyVault));

	let replaced = report.replace_key_vault(&raw, keyvault(b"111111111111").as_slice(), &CPU_KEY).unwrap();
	assert_eq!(replaced[block(1)], raw[block(1)]);
	let replaced =
		FlashReport::analyze(&replaced, Some(&CPU_KEY)).unwrap().replace_smc(&replaced, &smc_firmware(9)).unwrap();

	let reread = FlashReport::analyze(&replaced, Some(&CPU_KEY)).unwrap();
	assert!(reread.warnings().is_empty(), "{:?}", reread.warnings());
	let slot = reread.key_vault().unwrap().unwrap();
	let decrypted = slot.decrypted.as_ref().unwrap().as_ref().unwrap();
	assert_eq!(decrypted.details.keyvault.console_serial(), "111111111111");
	assert_eq!(reread.smc().unwrap().unwrap().version().unwrap().to_string(), "9.03");
}

#[test]
fn smc_replacement_must_be_firmware_of_the_same_size() {
	let (device, _) = retail_device();
	let report = FlashReport::analyze(&device, None).unwrap();

	let mut encrypted = smc_firmware(5);
	sfcx::smc::encrypt(&mut encrypted);
	let replaced = report.replace_smc(&device, &encrypted).unwrap();
	let reread = FlashReport::analyze(&replaced, None).unwrap();
	assert_eq!(reread.smc().unwrap().unwrap().plaintext, smc_firmware(5));

	let short = smc_firmware(5)[0x1000..].to_vec();
	assert!(matches!(
		report.replace_smc(&device, &short),
		Err(RetailError::SmcSize { expected: 0x3000, actual: 0x2000 })
	));
	assert!(matches!(report.replace_smc(&device, &[0x11; 0x3000]), Err(RetailError::NotSmcFirmware)));
	assert!(matches!(report.remove_ecc(&device), Err(RetailError::LogicalImage)));
}

/// Runs against a private retail NAND dump named by `SFCX_RETAIL_IMAGE` with its CPU key in
/// `SFCX_CPU_KEY`. The keyvault decrypts, every boot loader decrypts, CD is confirmed by its
/// parent's digest or its zero word, and the board is known.
#[test]
#[ignore = "requires SFCX_RETAIL_IMAGE and SFCX_CPU_KEY"]
fn retail_dump_decrypts_with_its_cpu_key() {
	let path = std::env::var_os("SFCX_RETAIL_IMAGE").expect("SFCX_RETAIL_IMAGE is set");
	let cpu_key: CpuKey = std::env::var("SFCX_CPU_KEY").expect("SFCX_CPU_KEY is set").parse().unwrap();
	let bytes = std::fs::read(path).unwrap();

	let report = FlashReport::analyze(&bytes, Some(&cpu_key)).unwrap();
	assert!(report.verify_cpu_key(&cpu_key).unwrap());
	for loader in report.loaders() {
		assert!(loader.plaintext().is_some(), "{} is not decrypted: {:?}", loader.id, loader.decryption);
	}
	let cd = report.loader(LoaderId::Boot(StageRole::Cd)).unwrap().decrypted().unwrap();
	assert!(matches!(cd.verification, Verification::DigestInParent | Verification::Plausible));
	assert!(report.board().board().is_some());
}
