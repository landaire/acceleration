"""Tests of `xex2.sfcx` on flash images the tests build: a 60 MiB devkit logical image, whose
file system the reader locates from the observed devkit profile, and the raw big-block NAND
image that holds it."""

from __future__ import annotations

import pathlib

import pytest

import xex2

sfcx = xex2.sfcx

LOGICAL_SIZE = 0x03C0_0000
BOOT_SIZE = 0x7_0000
BUILD = 16547
STAGES = [(b"SB", 0x3400), (b"SC", 0x400), (b"SD", 0x1000), (b"SE", 0x5004)]
SMC_OFFSET = 0x1000
SMC_SIZE = 0x3000
KEY_VAULT_OFFSET = 0x4000
KEY_VAULT_SIZE = 0x4000
DATA_OFFSET = 0x00B8_0000
ROOT_OFFSET = DATA_OFFSET + (0x635 << 14)
CLUSTER = 0x4000

SECTOR = 0x200
SPARE = 0x10
RECORD = SECTOR + SPARE
BLOCK = 0x2_0000
SECTORS_PER_BLOCK = BLOCK // SECTOR
PHYSICAL_BLOCKS = 512
BAD_BLOCK = 2
REPLACEMENT_BLOCK = PHYSICAL_BLOCKS - 1


def pattern(seed: int, length: int) -> bytes:
	return bytes((seed + index // 7) & 0xFF for index in range(length))


def header(magic: bytes, build: int, entry: int, size: int) -> bytes:
	return magic + build.to_bytes(2, "big") + bytes(4) + entry.to_bytes(4, "big") + size.to_bytes(4, "big")


def smc_encrypt(plaintext: bytes) -> bytes:
	"""The SMC cipher of `sfcx::smc`: each byte XORed with the low byte of a key that is rotated
	and fed with the ciphertext."""
	key = 0x0079_004E_0075_0042
	ciphertext = bytearray()
	for byte in plaintext:
		encrypted = byte ^ (key & 0xFF)
		ciphertext.append(encrypted)
		product = encrypted * 0xFB
		rotated = ((key << 48) | (key >> 16)) & 0xFFFF_FFFF_FFFF_FFFF
		key = (rotated + ((product << 8) & 0x00FF_0000) + (product & 0xFF)) & 0xFFFF_FFFF_00FF_00FF
	return bytes(ciphertext)


SMC_PLAINTEXT = pattern(0x20, SMC_SIZE - 4) + bytes(4)
KEY_VAULT = pattern(0x60, KEY_VAULT_SIZE)
XBDM = pattern(0x70, 0x4800)
FLASH_INI = b"[flash]\nlayout=devkit\nversion=1\n\n"


def stage_offsets() -> list[int]:
	offsets = []
	offset = 0x8000
	for _, size in STAGES:
		offsets.append(offset)
		offset += -(-size // 16) * 16
	return offsets


def logical_image() -> bytes:
	"""A devkit flash: the header, the SB to SE chain at 0x8000, the SMC firmware and the
	keyvault, and a root directory at the observed devkit location naming two files and a
	deleted record."""
	image = bytearray(b"\xff" * LOGICAL_SIZE)
	image[:BOOT_SIZE] = bytes(BOOT_SIZE)
	image[:16] = header(b"\xff\x4f", BUILD, 0x8000, BOOT_SIZE)
	for offset, value in [(0x6C, KEY_VAULT_OFFSET), (0x78, SMC_SIZE), (0x7C, SMC_OFFSET)]:
		image[offset : offset + 4] = value.to_bytes(4, "big")
	for (name, size), offset in zip(STAGES, stage_offsets()):
		image[offset : offset + size] = header(name, BUILD, 0x3C0, size) + pattern(name[1], size - 16)
	image[SMC_OFFSET : SMC_OFFSET + SMC_SIZE] = smc_encrypt(SMC_PLAINTEXT)
	image[KEY_VAULT_OFFSET : KEY_VAULT_OFFSET + KEY_VAULT_SIZE] = KEY_VAULT

	root = bytearray(CLUSTER)
	# Even pages hold the allocation table, odd pages the directory records.
	for cluster, link in [(0x10, 0x11), (0x11, 0x1FFF), (0x12, 0x1FFF)]:
		at = cluster // 256 * 0x400 + cluster % 256 * 2
		root[at : at + 2] = link.to_bytes(2, "big")
	records = [(b"xbdm.xex", 0x10, len(XBDM), 0x3D2A_6B10), (b"\x05lash.bak", 0x13, 1, 0), (b"flash.ini", 0x12, len(FLASH_INI), 0)]
	for index, (name, cluster, size, timestamp) in enumerate(records):
		at = 0x200 + index * 0x20
		root[at : at + 0x20] = name.ljust(22, b"\0") + cluster.to_bytes(2, "big") + size.to_bytes(4, "big") + timestamp.to_bytes(4, "big")
	image[ROOT_OFFSET : ROOT_OFFSET + CLUSTER] = root
	for cluster, data in [(0x10, XBDM), (0x12, FLASH_INI)]:
		at = DATA_OFFSET + cluster * CLUSTER
		image[at : at + len(data)] = data

	return bytes(image)


def ecc_table() -> list[int]:
	# The sector ECC is a reflected CRC of the complemented bits with half the polynomial.
	half = 0x0695_4559 >> 1
	table = []
	for index in range(256):
		value = index
		for _ in range(8):
			value = (value >> 1) ^ (half if value & 1 else 0)
		table.append(value)
	return table


ECC_TABLE = ecc_table()


def sector_ecc(data: bytes, spare: bytes) -> int:
	"""The 26-bit ECC over the 512 data bytes and the first 102 bits of the spare area."""
	value = 0
	for byte in data + spare[:12]:
		value = (value >> 8) ^ ECC_TABLE[(value ^ byte ^ 0xFF) & 0xFF]
	for bit in range(6):
		if ((spare[12] >> bit) ^ value) & 1 == 0:
			value ^= 0x0695_4559
		value >>= 1
	return ~value & 0x03FF_FFFF


def raw_image(logical: bytes) -> bytes:
	"""The big-block NAND image of `logical`: each logical block in its own physical block with
	its number in the first spare area, except logical block 2, which is marked bad and held by
	the last spare block."""
	raw = bytearray(b"\xff" * (PHYSICAL_BLOCKS * SECTORS_PER_BLOCK * RECORD))

	def store(physical: int, number: int, data: bytes, bad: bool = False) -> None:
		erased = b"\xff" * SECTOR
		for sector in range(SECTORS_PER_BLOCK):
			sector_data = data[sector * SECTOR : (sector + 1) * SECTOR]
			spare = bytearray(b"\xff" * SPARE)
			if sector == 0:
				spare[1:3] = number.to_bytes(2, "little")
				if bad:
					spare[0] = 0
			elif sector_data == erased:
				continue
			word = int.from_bytes(spare[12:], "little") & 0x3F | sector_ecc(sector_data, spare) << 6
			spare[12:] = word.to_bytes(4, "little")
			at = (physical * SECTORS_PER_BLOCK + sector) * RECORD
			raw[at : at + RECORD] = sector_data + spare

	for block in range(LOGICAL_SIZE // BLOCK):
		data = logical[block * BLOCK : (block + 1) * BLOCK]
		if block == BAD_BLOCK:
			store(block, block, b"\xff" * BLOCK, bad=True)
			store(REPLACEMENT_BLOCK, block, data)
		else:
			store(block, block, data)

	return bytes(raw)


@pytest.fixture(scope="module")
def logical() -> bytes:
	return logical_image()


@pytest.fixture(scope="module")
def raw(logical) -> bytes:
	return raw_image(logical)


@pytest.fixture(scope="module")
def image(logical, tmp_path_factory) -> xex2.sfcx.SfcxImage:
	path = tmp_path_factory.mktemp("flash") / "flash.bin"
	path.write_bytes(logical)
	return sfcx.SfcxImage.open(str(path), sfcx.SfcxFormatSelection.Auto)


def test_logical_image_info(image):
	assert not image.is_raw
	assert image.geometry is None
	assert image.physical_block(0) is None
	assert image.logical_size == LOGICAL_SIZE
	assert len(image.warnings) == 0
	assert (image.build, image.qfe, image.flags) == (BUILD, 0, 0)
	assert image.boot_chain_offset == 0x8000
	assert image.boot_region_size == BOOT_SIZE


def test_boot_chain(image, logical):
	assert image.chain_kind == sfcx.SfcxChainKind.Devkit
	stages = [(stage.role, stage.label, stage.name, stage.build, stage.entry, stage.offset, stage.size) for stage in image.stages]
	assert stages == [
		(sfcx.SfcxStageRole.Sb, "SB", "SB", BUILD, 0x3C0, 0x8000, 0x3400),
		(sfcx.SfcxStageRole.Sc, "SC", "SC", BUILD, 0x3C0, 0xB400, 0x400),
		(sfcx.SfcxStageRole.Sd, "SD", "SD", BUILD, 0x3C0, 0xB800, 0x1000),
		(sfcx.SfcxStageRole.Se, "SE", "SE", BUILD, 0x3C0, 0xC800, 0x5004),
	]
	se = image.stages[3]
	assert bytes(se.data()) == logical[0xC800 : 0xC800 + 0x5004]
	with pytest.raises(IndexError):
		image.stages[4]


def test_smc_and_key_vault(image):
	smc = image.smc()
	assert (smc.offset, smc.size) == (SMC_OFFSET, SMC_SIZE)
	assert bytes(image.read_smc(True)) == SMC_PLAINTEXT
	assert bytes(image.read_smc(False)) == smc_encrypt(SMC_PLAINTEXT)

	key_vault = image.key_vault()
	assert (key_vault.offset, key_vault.size) == (KEY_VAULT_OFFSET, KEY_VAULT_SIZE)
	assert bytes(image.read_key_vault()) == KEY_VAULT


def test_filesystem_lists_and_reads_files(image):
	filesystem = image.filesystem()

	assert (filesystem.root.offset, filesystem.root.size) == (ROOT_OFFSET, CLUSTER)
	assert len(filesystem.warnings) == 0
	entries = [(entry.name, entry.size, entry.start_cluster, entry.timestamp, entry.record_offset) for entry in filesystem.entries]
	assert entries == [
		("xbdm.xex", 0x4800, 0x10, 0x3D2A_6B10, ROOT_OFFSET + 0x200),
		("flash.ini", len(FLASH_INI), 0x12, 0, ROOT_OFFSET + 0x240),
	]
	assert bytes(filesystem.read_file("XBDM.XEX")) == XBDM
	assert bytes(filesystem.read_file("flash.ini")) == FLASH_INI
	assert filesystem.find("Flash.Ini").size == len(FLASH_INI)
	assert filesystem.find("lash.bak") is None
	with pytest.raises(Exception) as raised:
		filesystem.read_file("missing.bin")
	assert isinstance(raised.value.args[0], xex2.Error)
	assert str(raised.value.args[0]) == 'the flash file system has no file named "missing.bin"'


def test_logical_file_system_needs_the_devkit_size(logical):
	image = sfcx.SfcxImage.parse(logical[: 2 * BOOT_SIZE], sfcx.SfcxFormatSelection.Logical)

	assert image.logical_size == 2 * BOOT_SIZE
	with pytest.raises(Exception) as raised:
		image.filesystem()
	assert str(raised.value.args[0]) == "the observed devkit profile requires a 0x3c00000-byte logical device, got 0xe0000"


def test_raw_image_detects_geometry_and_remaps_the_bad_block(raw, logical):
	image = sfcx.SfcxImage.parse(raw, sfcx.SfcxFormatSelection.Auto)

	assert image.is_raw
	geometry = image.geometry
	assert geometry.kind == sfcx.SfcxRawKind.BigBlock
	assert (geometry.block_size, geometry.sectors_per_block) == (BLOCK, SECTORS_PER_BLOCK)
	assert (geometry.physical_block_count, geometry.block_count, geometry.spare_block_count) == (512, 512, 32)
	assert geometry.logical_block_count == 480
	assert image.logical_size == LOGICAL_SIZE
	assert len(image.warnings) == 0
	assert image.physical_block(BAD_BLOCK) == REPLACEMENT_BLOCK
	assert image.physical_block(3) == 3
	assert image.physical_block(480) is None
	assert [(stage.label, stage.offset, stage.size) for stage in image.stages] == [
		("SB", 0x8000, 0x3400),
		("SC", 0xB400, 0x400),
		("SD", 0xB800, 0x1000),
		("SE", 0xC800, 0x5004),
	]
	assert bytes(image.read(0, LOGICAL_SIZE)) == logical


def test_raw_sector_that_fails_its_ecc_is_a_warning(raw, logical):
	corrupted = bytearray(raw)
	sector = 0x8100 // SECTOR
	corrupted[sector * RECORD + 0x100] ^= 0x01

	image = sfcx.SfcxImage.parse(bytes(corrupted), sfcx.SfcxFormatSelection.RawBigBlock)

	[warning] = list(image.warnings)
	assert warning.kind == sfcx.SfcxWarningKind.EccMismatch
	assert warning.sector == sector
	assert warning.stored_ecc != warning.computed_ecc
	assert str(warning).startswith("sector 0x40 (raw offset 0x8400) fails its ECC check")
	with pytest.raises(Exception) as raised:
		image.read(0x8100, 1)
	assert str(raised.value.args[0]).startswith("1 integrity checks failed")
	assert bytes(image.read(0x8100, 1, deny_warnings=False)) == bytes([logical[0x8100] ^ 0x01])
	assert bytes(image.read(0x8200, 1)) == logical[0x8200:0x8201]


def test_unrecognized_image_raises(tmp_path: pathlib.Path):
	path = tmp_path / "blank.bin"
	path.write_bytes(bytes(0x1000))
	with pytest.raises(Exception) as raised:
		sfcx.SfcxImage.open(str(path), sfcx.SfcxFormatSelection.Auto)
	assert "neither a logical image" in str(raised.value.args[0])
