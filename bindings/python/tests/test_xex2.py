"""Tests of the root `xex2` module.

Most tests build an executable from a synthetic PE with `xex2.Xex2Builder`. The retail tests read
the `default.xex` of the Internet Explorer Games on Demand package that the xcontent crate commits
as a fixture: its first data file stores the 794624-byte file contiguously from offset 0x3800
(the length is in the xcontent file listing snapshot).
"""

from __future__ import annotations

import hashlib
import pathlib
import struct

import pytest

import xex2

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parents[3]
GOD_DATA = WORKSPACE_ROOT / "crates" / "xcontent" / "tests" / "fixtures" / "ie_god.data0000"
RETAIL_OFFSET = 0x3800
RETAIL_SIZE = 794624

LOAD_ADDRESS = 0x8200_0000
IMAGE_SIZE = 0x1_0000
EXPORT_TABLE = 0x1000
IMPORT_RECORDS = (0x3000, 0x3010, 0x3020)

CHECKS = (
	xex2.VerificationCheck.FileLayout,
	xex2.VerificationCheck.Headers,
	xex2.VerificationCheck.ImportTable,
	xex2.VerificationCheck.ImageData,
	xex2.VerificationCheck.PageDescriptors,
)


def synthetic_pe() -> bytes:
	"""A 64 KiB image with one executable section over every page, an export table of ordinals
	1 to 3 (2 empty) and three import records: address and thunk of ordinal 5, address of 7."""
	image = bytearray((i * 7 + i // 251) & 0xFF for i in range(IMAGE_SIZE))
	image[:0x200] = bytes(0x200)
	image[:2] = b"MZ"
	struct.pack_into("<I", image, 0x3C, 0x80)
	image[0x80:0x84] = b"PE\0\0"
	struct.pack_into("<HH", image, 0x84, 0x01F2, 1)
	section = 0x80 + 24
	image[section : section + 8] = b".text\0\0\0"
	struct.pack_into("<II", image, section + 8, IMAGE_SIZE, 0)
	struct.pack_into("<I", image, section + 36, 0x6000_0020)

	struct.pack_into(
		">11I", image, EXPORT_TABLE, 0x4800_0000, 0x0048_5645, 0x4800_0000, 0, 0, 0, 0, 0, LOAD_ADDRESS >> 16, 3, 1
	)
	struct.pack_into(">3I", image, EXPORT_TABLE + 44, 0x2000, 0, 0x2010)

	for offset, word in zip(IMPORT_RECORDS, (0x0000_0005, 0x0100_0005, 0x0000_0007)):
		struct.pack_into(">I", image, offset, word)
	return bytes(image)


def version(major: int, minor: int, build: int, revision: int) -> xex2.Version:
	return xex2.Version(major=major, minor=minor, build=build, revision=revision)


def built_xex(pe: bytes) -> bytes:
	builder = xex2.Xex2Builder(pe)
	builder.set_title_id(0x4D53_07E6)
	builder.set_media_id(0x1234_5678)
	builder.set_version(version(2, 0, 1234, 1))
	builder.set_load_address(LOAD_ADDRESS)
	builder.set_entry_point(LOAD_ADDRESS + 0x1100)
	builder.set_export_table(LOAD_ADDRESS + EXPORT_TABLE)
	builder.set_tls_info(xex2.TlsInfo(slot_count=64, raw_data_address=LOAD_ADDRESS + 0x5000, data_size=0x20, raw_data_size=0x10))
	builder.set_bounding_path("\\Device\\Harddisk0\\Partition1")
	builder.add_resource("DATA", LOAD_ADDRESS + 0x4000, 0x100)
	builder.add_import_library(
		"xboxkrnl.exe",
		0x1234_5678,
		version(2, 0, 17559, 0),
		version(2, 0, 1888, 0),
		[LOAD_ADDRESS + offset for offset in IMPORT_RECORDS],
	)
	return bytes(builder.build())


def plain_xex(pe: bytes, revision: int) -> bytes:
	"""A devkit-encrypted, LZX-compressed executable, as delta patches take."""
	builder = xex2.Xex2Builder(pe)
	builder.set_load_address(LOAD_ADDRESS)
	builder.set_entry_point(LOAD_ADDRESS + 0x1100)
	builder.set_version(version(1, 0, 0, revision))
	builder.encrypt(xex2.TargetMachine.Devkit)
	builder.compress(xex2.WindowSize.KB64)
	return bytes(builder.build())


def statuses(report: xex2.VerificationReport) -> list[xex2.CheckStatus]:
	return [report.status(check) for check in CHECKS]


@pytest.fixture(scope="module")
def pe() -> bytes:
	return synthetic_pe()


@pytest.fixture(scope="module")
def built(pe) -> bytes:
	return built_xex(pe)


@pytest.fixture
def xex(built) -> xex2.Xex2:
	return xex2.Xex2.parse(built)


@pytest.fixture(scope="module")
def retail() -> xex2.Xex2:
	return xex2.Xex2.parse(GOD_DATA.read_bytes()[RETAIL_OFFSET : RETAIL_OFFSET + RETAIL_SIZE])


def test_parse_empty_raises():
	with pytest.raises(Exception) as raised:
		xex2.Xex2.parse(b"")
	assert isinstance(raised.value.args[0], xex2.Error)


def test_parse_garbage_raises():
	with pytest.raises(Exception):
		xex2.Xex2.parse(b"not an xex" * 64)


def test_built_header_fields(xex):
	assert xex.load_address == LOAD_ADDRESS
	assert xex.image_size == IMAGE_SIZE
	assert xex.entry_point == LOAD_ADDRESS + 0x1100
	assert xex.title_id == 0x4D53_07E6
	info = xex.execution_info
	assert info.media_id == 0x1234_5678
	assert (info.version.major, info.version.build, info.version.revision) == (2, 1234, 1)
	assert xex.export_table_address == LOAD_ADDRESS + EXPORT_TABLE
	assert xex.bounding_path == "\\Device\\Harddisk0\\Partition1"
	tls = xex.tls_info
	assert (tls.slot_count, tls.raw_data_address, tls.data_size, tls.raw_data_size) == (64, LOAD_ADDRESS + 0x5000, 0x20, 0x10)
	assert [(resource.name, resource.address, resource.size) for resource in xex.resources] == [("DATA", LOAD_ADDRESS + 0x4000, 0x100)]
	assert xex.file_format_info.compression == xex2.CompressionType.Basic
	assert xex.file_format_info.encryption == xex2.EncryptionType.Unencrypted


def test_built_absent_headers_are_none(xex):
	assert xex.static_libraries is None
	assert xex.game_ratings is None
	assert xex.lan_key is None
	assert xex.alternate_title_ids is None
	assert xex.date_range is None
	assert xex.optional_header_data(0x0004_0404) is None


def test_built_import_library(xex):
	[library] = list(xex.imports)
	assert library.name == "xboxkrnl.exe"
	assert library.import_id == 0x1234_5678
	assert library.version.build == 17559
	assert library.version_min.build == 1888
	assert list(library.records) == [LOAD_ADDRESS + offset for offset in IMPORT_RECORDS]
	with pytest.raises(IndexError):
		xex.imports[1]


def test_import_records_read_kind_and_ordinal(xex):
	records = [(record.library_index, record.address, record.kind, record.ordinal) for record in xex.import_records()]
	assert records == [
		(0, LOAD_ADDRESS + 0x3000, xex2.ImportRecordKind.Address, 5),
		(0, LOAD_ADDRESS + 0x3010, xex2.ImportRecordKind.Thunk, 5),
		(0, LOAD_ADDRESS + 0x3020, xex2.ImportRecordKind.Address, 7),
	]


def test_export_table_by_ordinal(xex):
	table = xex.export_table()
	assert table.base_ordinal == 1
	assert table.ordinal_count == 3
	assert [(export.ordinal, export.address) for export in table] == [(1, LOAD_ADDRESS + 0x2000), (3, LOAD_ADDRESS + 0x2010)]
	assert table.address(2) is None
	assert table.address(4) is None


def test_page_descriptors_follow_sections(xex):
	[descriptor] = list(xex.page_descriptors())
	assert (descriptor.address, descriptor.page_count, descriptor.section_type, descriptor.type_value) == (
		LOAD_ADDRESS,
		1,
		xex2.SectionType.Code,
		1,
	)


def test_built_xex_verifies_and_round_trips(xex, pe):
	report = xex.verify()
	assert report.passed
	assert report.machine == xex2.TargetMachine.Devkit
	assert all(report.failure(check) is None for check in CHECKS)
	assert bytes(xex.extract_basefile()) == pe


def test_verify_reports_header_hash_mismatch(built):
	corrupt = bytearray(built)
	# The padding before the image data lies under the header hash, not the signature.
	corrupt[xex2.Xex2.parse(built).data_offset - 1] ^= 0x01
	report = xex2.Xex2.parse(bytes(corrupt)).verify()
	assert not report.passed
	assert report.machine is None
	assert statuses(report) == [
		xex2.CheckStatus.Passed,
		xex2.CheckStatus.Failed,
		xex2.CheckStatus.Passed,
		xex2.CheckStatus.NotRun,
		xex2.CheckStatus.NotRun,
	]
	assert "header hash" in report.failure(xex2.VerificationCheck.Headers)


def test_builder_rejects_unnamed_import_library(pe):
	builder = xex2.Xex2Builder(pe)
	builder.add_import_library("", 0, version(2, 0, 0, 0), version(2, 0, 0, 0), [LOAD_ADDRESS + IMPORT_RECORDS[0]])
	with pytest.raises(Exception) as raised:
		builder.build()
	assert "import library name" in str(raised.value.args[0])


def test_rebuild_converts_and_edits(xex, pe):
	rebuilder = xex.rebuild()
	rebuilder.target_compression(xex2.TargetCompression.Normal)
	rebuilder.target_encryption(xex2.TargetEncryption.Encrypted)
	rebuilder.set_game_regions(0xFF)
	rebuilder.add_resource("MORE", LOAD_ADDRESS + 0x6000, 0x40)
	rebuilder.drop_import("xboxkrnl.exe", 7)
	rebuilt = xex2.Xex2.parse(bytes(rebuilder.build()))

	info = rebuilt.file_format_info
	assert (info.compression, info.encryption, info.window_size) == (
		xex2.CompressionType.Normal,
		xex2.EncryptionType.Normal,
		0x1_0000,
	)
	assert rebuilt.game_regions == 0xFF
	assert [resource.name for resource in rebuilt.resources] == ["DATA", "MORE"]
	assert list(rebuilt.imports[0].records) == [LOAD_ADDRESS + 0x3000, LOAD_ADDRESS + 0x3010]
	assert rebuilt.verify().passed
	assert bytes(rebuilt.extract_basefile()) == pe


def test_rebuild_replaces_pe(xex, pe):
	replacement = bytearray(pe)
	replacement[0x8000:0x8100] = bytes(range(256))
	rebuilder = xex.rebuild()
	rebuilder.replace_pe(bytes(replacement))
	rebuilt = xex2.Xex2.parse(bytes(rebuilder.build()))
	assert rebuilt.verify().passed
	assert bytes(rebuilt.extract_basefile()) == bytes(replacement)
	assert bytes(rebuilt.image_hash) != bytes(xex.image_hash)


def test_rebuild_rejects_bad_arguments(xex):
	rebuilder = xex.rebuild()
	with pytest.raises(Exception):
		rebuilder.set_media_id(bytes(15))
	with pytest.raises(Exception):
		rebuilder.clear_optional_header(0x1234_5678)
	with pytest.raises(Exception):
		rebuilder.page_type(LOAD_ADDRESS, 0x1_0000, xex2.SectionType.Other)


def test_rebuild_drop_of_unknown_import_fails(xex):
	rebuilder = xex.rebuild()
	rebuilder.drop_import("xboxkrnl.exe", 9)
	with pytest.raises(Exception):
		rebuilder.build()


def test_modify_removes_limits(xex):
	limits = xex2.RemoveLimits.all()
	assert limits.media and limits.region and limits.revocation_check
	modified = xex2.Xex2.parse(bytes(xex.modify(limits)))
	assert modified.bounding_path is None
	assert modified.verify().passed


def test_delta_patch_round_trip(pe):
	target_pe = bytearray(pe)
	target_pe[0x6000:0x6800] = bytes((i % 13) ^ 0x5A for i in range(0x800))
	target_pe = bytes(target_pe)
	base = plain_xex(pe, 0)
	target = plain_xex(target_pe, 1)

	created = xex2.DeltaPatch.create(base, target)
	patch = xex2.DeltaPatch.parse(bytes(created.data))
	assert patch.source_version.revision == 0
	assert patch.target_version.revision == 1
	assert bytes(patch.base_signature_digest) == hashlib.sha1(bytes(xex2.Xex2.parse(base).rsa_signature)).digest()

	module = patch.apply(base)
	assert module.machine == xex2.TargetMachine.Devkit
	assert bytes(module.image) == target_pe
	assert bytes(module.headers) == target[: xex2.Xex2.parse(target).data_offset]
	assert module.xex().execution_info.version.revision == 1

	standalone = xex2.Xex2.parse(bytes(module.to_xex(xex2.TargetCompression.Basic)))
	assert standalone.verify().passed
	assert bytes(standalone.extract_basefile()) == target_pe

	again = xex2.PatchedModule.from_parts(bytes(module.headers), bytes(module.image))
	assert bytes(again.image) == target_pe


def test_delta_patch_rejects_other_base(pe):
	base = plain_xex(pe, 0)
	patch = xex2.DeltaPatch.create(base, plain_xex(pe[:0x8000] + bytes(0x8000), 1))
	with pytest.raises(Exception):
		patch.apply(plain_xex(pe, 2))


def test_image_patch_applies_records():
	image = bytes(16)
	records = [(0x9200_0004, b"\x01\x02\x03\x04"), (0x9200_0012, b"\x05\x06")]
	data = b"XEX2PAT\0" + struct.pack(">III", 1, 0x9200_0000, len(image)) + hashlib.sha1(image).digest()
	data += struct.pack(">I", len(records))
	for address, payload in records:
		data += struct.pack(">II", address, len(payload)) + payload

	patch = xex2.ImagePatch.parse(data)
	assert (patch.image_base, patch.image_size, patch.record_count) == (0x9200_0000, 16, 2)
	patched = bytes(patch.apply(image, 0x9200_0000))
	assert patched == bytes(4) + b"\x01\x02\x03\x04" + bytes(10) + b"\x05\x06"
	with pytest.raises(Exception):
		patch.apply(bytes([1]) * 16, 0x9200_0000)


def test_rating_names():
	codes = dict.fromkeys(
		("esrb", "pegi", "pegi_fi", "pegi_pt", "bbfc", "cero", "usk", "oflc_au", "oflc_nz", "kmrb", "brazil", "fpb")
	)
	ratings = xex2.GameRatings(**{**codes, "esrb": 8})
	assert ratings.rating_name(xex2.RatingBoard.Esrb) == "M"
	assert ratings.rating_name(xex2.RatingBoard.Pegi) is None


def test_retail_header_fields(retail):
	assert retail.title_id == 0x5848_0880
	assert retail.load_address == 0x9AB0_0000
	assert retail.entry_point == 0x9AB2_3D68
	assert retail.image_size == 0xC_0000
	assert retail.original_pe_name == "default.exe"
	assert retail.default_stack_size == 0x1_0000
	assert retail.tls_info.slot_count == 64
	assert bytes(retail.lan_key) == bytes(16)
	assert len(retail.xbox_360_logo) == 1732
	assert retail.system_flags is None
	assert list(retail.optional_header_keys) == [
		0x2FF, 0x3FF, 0x10001, 0x10100, 0x10201, 0x103FF, 0x18002, 0x183FF,
		0x200FF, 0x20104, 0x20200, 0x40006, 0x40310, 0x40404, 0x405FF,
	]  # fmt: skip
	assert retail.optional_header_inline(0x20200) == 0x1_0000
	assert bytes(retail.optional_header_data(0x18002)).hex() == "000c9cc8500a3bfc"


def test_retail_static_libraries(retail):
	libraries = [(library.name, library.major, library.minor, library.build, library.qfe, library.approval) for library in retail.static_libraries]
	assert len(libraries) == 12
	assert libraries[:2] == [("LIBCMT", 2, 0, 11886, 0, 0x04), ("XAPILIB", 2, 0, 16083, 0, 0x40)]
	assert libraries[-1] == ("C1", 16, 0, 11886, 0, 0x44)


def test_retail_game_ratings_are_unrated(retail):
	ratings = retail.game_ratings
	assert ratings.esrb is None and ratings.pegi is None and ratings.fpb is None


def test_retail_imports_and_resources(retail):
	assert [(library.name, len(library.records)) for library in retail.imports] == [("xboxkrnl.exe", 252), ("xam.xex", 20)]
	assert [(resource.name, resource.address, resource.size) for resource in retail.resources] == [
		("MEDIA", 0x9ABB_D000, 6495),
		("58480880", 0x9ABB_E980, 5466),
	]
	records = retail.import_records()
	assert len(records) == 272
	first = records[0]
	assert (first.library_index, first.address, first.kind, first.ordinal) == (0, 0x9AB0_042C, xex2.ImportRecordKind.Address, 303)


def test_retail_verifies(retail):
	report = retail.verify()
	assert report.passed
	assert report.machine == xex2.TargetMachine.Retail
	assert hashlib.sha1(bytes(retail.extract_basefile())).hexdigest() == "26dae139c682d28b12b571d4203f640af9096145"
	descriptors = list(retail.page_descriptors())
	assert len(descriptors) == 15
	assert (descriptors[0].address, descriptors[0].page_count, descriptors[0].section_type) == (
		0x9AB0_0000,
		16,
		xex2.SectionType.ReadOnlyData,
	)
	assert retail.export_table() is None


def test_retail_headers_alone_fail_image_check(retail):
	headers = GOD_DATA.read_bytes()[RETAIL_OFFSET : RETAIL_OFFSET + retail.data_offset]
	report = xex2.Xex2.parse(headers).verify()
	assert statuses(report) == [
		xex2.CheckStatus.Passed,
		xex2.CheckStatus.Passed,
		xex2.CheckStatus.Passed,
		xex2.CheckStatus.Failed,
		xex2.CheckStatus.NotRun,
	]
