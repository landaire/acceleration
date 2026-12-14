"""Tests of the root `xex2` module.

The tests that read an executable use `xex_files/afplayer.xex` at the workspace root. That
directory holds console executables that cannot be committed, so they skip without it.
"""

from __future__ import annotations

import pathlib

import pytest

import xex2

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parents[3]
SAMPLE_XEX = WORKSPACE_ROOT / "xex_files" / "afplayer.xex"


def test_parse_empty_raises():
	with pytest.raises(Exception) as raised:
		xex2.Xex2.parse(b"")
	assert isinstance(raised.value.args[0], xex2.Error)


def test_parse_garbage_raises():
	with pytest.raises(Exception):
		xex2.Xex2.parse(b"not an xex" * 64)


def test_remove_limits_all_sets_every_field():
	limits = xex2.RemoveLimits.all()
	assert limits.media and limits.region and limits.revocation_check


@pytest.fixture
def xex():
	if not SAMPLE_XEX.exists():
		pytest.skip("no sample XEX fixture")
	return xex2.Xex2.parse(SAMPLE_XEX.read_bytes())


def test_security_info(xex):
	assert xex.load_address != 0
	assert xex.image_size > 0
	assert xex.header_size > 0
	assert xex.page_descriptor_count > 0


def test_absent_optional_headers_are_none(xex):
	assert xex.default_stack_size is None
	assert xex.default_heap_size is None
	assert xex.default_fs_cache_size is None


def test_entry_point_and_original_base(xex):
	assert xex.entry_point
	assert xex.original_base_address


def test_file_format_info(xex):
	info = xex.file_format_info
	assert info.compression == xex2.CompressionType.Basic
	assert info.encryption in (xex2.EncryptionType.Unencrypted, xex2.EncryptionType.Normal)


def test_fixed_size_fields(xex):
	assert len(bytes(xex.image_hash)) == 20
	assert len(bytes(xex.import_table_hash)) == 20
	assert len(bytes(xex.header_hash)) == 20
	assert len(bytes(xex.media_id)) == 16
	assert len(bytes(xex.file_key)) == 16
	assert len(bytes(xex.rsa_signature)) == 256


def test_imports(xex):
	libraries = list(xex.imports)
	assert len(libraries) == len(xex.imports) > 0
	library = xex.imports[0]
	assert library.name
	assert len(bytes(library.digest)) == 20
	assert library.record(library.record_count) is None
	with pytest.raises(IndexError):
		xex.imports[len(libraries)]


def test_resources(xex):
	for resource in xex.resources:
		assert resource.name
		assert resource.size > 0


def test_extract_basefile_is_a_pe(xex):
	assert bytes(xex.extract_basefile())[:2] == b"MZ"


def test_modify_output_parses(xex):
	patched = xex2.Xex2.parse(bytes(xex.modify(xex2.RemoveLimits.all())))
	assert patched.load_address == xex.load_address
