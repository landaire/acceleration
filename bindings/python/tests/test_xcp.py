"""Tests of `xex2.xcp`.

`internet-explorer.xcp` is the compressed XCP of the xcp crate's tests; its listing is the
`compressed__lists_the_header_and_data_files` snapshot. The cabinet XCPs are built here the way
the crate's `cabinet.rs` test builds them, with stored folders.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import pathlib
import struct

import pytest

import xex2
from xex2 import xcontent
from xex2 import xcp

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parents[3]
SAMPLE = WORKSPACE_ROOT / "crates" / "xcp" / "tests" / "fixtures" / "internet-explorer.xcp"
XCONTENT_FIXTURES = WORKSPACE_ROOT / "crates" / "xcontent" / "tests" / "fixtures"
HEADER_PATH = "58480880/00007000/C8E68A0A5BEA21EBDF994B2E312573F4CB1854BB"
BLOCK = 0x8000
HEADER_RESERVE = 0x158
FOLDER_RESERVE = 0x1C


def checksum(data: bytes, seed: int) -> int:
	"""The cabinet data block checksum."""
	whole = len(data) // 4 * 4
	value = seed
	for (word,) in struct.iter_unpack("<I", data[:whole]):
		value ^= word
	tail = 0
	for byte in data[whole:]:
		tail = (tail << 8) | byte
	return value ^ tail


def rc4(key: bytes, data: bytes) -> bytes:
	state = list(range(256))
	j = 0
	for i in range(256):
		j = (j + state[i] + key[i % len(key)]) & 0xFF
		state[i], state[j] = state[j], state[i]
	i = j = 0
	output = bytearray()
	for byte in data:
		i = (i + 1) & 0xFF
		j = (j + state[i]) & 0xFF
		state[i], state[j] = state[j], state[i]
		output.append(byte ^ state[(state[i] + state[j]) & 0xFF])
	return bytes(output)


def hmac_sha1(key: bytes, data: bytes) -> bytes:
	return hmac.new(key, data, hashlib.sha1).digest()


def region_header(key: bytes, confounder: bytes, plain: bytes) -> bytes:
	"""An RC4_SHA header: a checksum over the confounder and the data, then the confounder."""
	return hmac_sha1(key, confounder + plain) + confounder


def encrypt(key: bytes, header: bytes, data: bytes) -> bytes:
	"""The region's keystream starts by decrypting the confounder."""
	return rc4(hmac_sha1(key, header[:0x14]), header[0x14:] + data)[8:]


def build_cabinet(files: list[tuple[str, bytes]], key: bytes | None = None, sizes: list[int] | None = None) -> bytes:
	"""A cabinet of one stored folder holding `files`, encrypted with `key` when given. The file
	table declares `sizes` when given, and the sizes of the contents otherwise."""
	folder_entry = 8 + (FOLDER_RESERVE if key else 0)
	folders_offset = 36 + 4 + HEADER_RESERVE if key else 36

	file_table = bytearray()
	offset = 0
	for index, (name, data) in enumerate(files):
		size = sizes[index] if sizes else len(data)
		file_table += struct.pack("<IIH", size, offset, 0) + bytes([0x21, 0x5A, 0x00, 0x60, 0x20, 0x00])
		file_table += name.encode() + b"\0"
		offset += len(data)

	contents = b"".join(data for _, data in files)
	blocks = bytearray()
	block_count = 0
	for start in range(0, len(contents), BLOCK):
		chunk = contents[start : start + BLOCK]
		sizes = struct.pack("<HH", len(chunk), len(chunk))
		blocks += struct.pack("<I", checksum(sizes, checksum(chunk, 0))) + sizes + chunk
		block_count += 1

	files_offset = folders_offset + folder_entry
	data_offset = files_offset + len(file_table)
	folder_table = struct.pack("<IHH", data_offset, block_count, 0)
	if key:
		folder_table += region_header(key, bytes([0x10] * 8), bytes(blocks))
	end = data_offset + len(blocks)

	flags = 4 if key else 0
	cabinet = bytearray(b"MSCF" + struct.pack("<IIIII", 0, end, 0, files_offset, 0))
	cabinet += struct.pack("<HHHHHH", 0x0103, 1, len(files), flags, 0x1234, 0)
	if key:
		cabinet += struct.pack("<HBB", HEADER_RESERVE, FOLDER_RESERVE, 0)
		cabinet += bytes(folders_offset - len(cabinet))
	cabinet += folder_table + file_table + blocks
	if not key:
		return bytes(cabinet)

	folders_header = region_header(key, bytes([1] * 8), folder_table)
	files_header = region_header(key, bytes([2] * 8), bytes(file_table))
	cabinet[0x28:0x44] = folders_header
	cabinet[0x44:0x60] = files_header
	header_header = region_header(key, bytes([3] * 8), bytes(cabinet[:0x60]))
	cabinet[0x60:0x7C] = header_header

	cabinet[data_offset:end] = encrypt(key, folder_table[8:], bytes(blocks))
	cabinet[files_offset:data_offset] = encrypt(key, files_header, bytes(file_table))
	cabinet[folders_offset:files_offset] = encrypt(key, folders_header, folder_table)
	cabinet[:0x60] = encrypt(key, header_header, bytes(cabinet[:0x60]))
	return bytes(cabinet)


def split_package() -> tuple[bytes, list[tuple[str, bytes]]]:
	"""A LIVE package split in two cabinet files, its magic cleared as marketplace cabinets
	store it."""
	package = (XCONTENT_FIXTURES / "live_small_a.bin").read_bytes()
	stored = bytes(4) + package[4:]
	return package, [("PACKAGE.000", stored[:0x9000]), ("PACKAGE.001", stored[0x9000:])]


def test_compressed_xcp_lists_the_header_and_data_files():
	archive = xcp.XcpArchive.open(str(SAMPLE), None)

	assert archive.kind == xcp.XcpKind.Compressed
	assert archive.layout == xcp.XcpLayout.Separate
	assert not archive.is_encrypted
	assert [(entry.path, entry.size) for entry in archive.entries] == [
		(HEADER_PATH, 45056),
		(HEADER_PATH + ".data/Data0000", 811008),
	]
	assert archive.total_size == 856064


def test_compressed_xcp_files():
	archive = xcp.XcpArchive.from_bytes(SAMPLE.read_bytes(), None)

	# The data file is that of the installed package; its header is the marketplace's.
	assert bytes(archive.read_entry(1)) == (XCONTENT_FIXTURES / "ie_god.data0000").read_bytes()
	header = bytes(archive.read_entry(0))
	assert len(header) == 45056
	assert header[:4] == b"PIRS"

	with pytest.raises(Exception) as raised:
		archive.read_entry(2)
	assert isinstance(raised.value.args[0], xex2.Error)


def test_compressed_xcp_installs_an_svod_package(tmp_path):
	archive = xcp.XcpArchive.open(str(SAMPLE), None)

	archive.write_entries(str(tmp_path))

	package = xcontent.XContentPackage.open(str(tmp_path / HEADER_PATH))
	assert bytes(package.content_id).hex().upper() == HEADER_PATH.rsplit("/", 1)[1]
	assert package.title_id == 0x58480880
	assert [(entry.path, entry.size) for entry in package.entries()] == [("default.xex", 794624)]
	assert package.verify_hashes().is_intact


def test_compressed_xcp_has_no_single_package():
	archive = xcp.XcpArchive.open(str(SAMPLE), None)

	with pytest.raises(Exception):
		archive.read_package()


def test_cabinet_files_form_the_package_with_its_magic_restored(tmp_path):
	package, files = split_package()
	archive = xcp.XcpArchive.from_bytes(build_cabinet(files), None)

	assert archive.kind == xcp.XcpKind.Cabinet
	assert archive.layout == xcp.XcpLayout.Concatenated
	assert not archive.is_encrypted
	assert [(entry.path, entry.size) for entry in archive.entries] == [("PACKAGE.000", 0x9000), ("PACKAGE.001", 0x5000)]
	assert bytes(archive.read_entry(1)) == files[1][1]
	assert bytes(archive.read_package()) == package

	output = tmp_path / "package"
	archive.write_package(str(output))
	assert output.read_bytes() == package


def test_encrypted_cabinets_need_their_package_key():
	key = bytes(range(0x10))
	package, files = split_package()
	cabinet = build_cabinet(files, key)

	with pytest.raises(Exception) as raised:
		xcp.XcpArchive.from_bytes(cabinet, None)
	assert "key" in str(raised.value)
	with pytest.raises(Exception):
		xcp.XcpArchive.from_bytes(cabinet, bytes(0x10))

	archive = xcp.XcpArchive.from_bytes(cabinet, key)
	assert archive.is_encrypted
	assert bytes(archive.read_package()) == package


def test_declared_sizes_past_what_the_archive_holds_are_refused():
	# 0xFFFF files of almost 4 GiB each, which no allocation holds, in a cabinet with no data.
	cabinet = build_cabinet([(f"f{index}", b"") for index in range(0xFFFF)], sizes=[0xFFFFFFFF] * 0xFFFF)
	archive = xcp.XcpArchive.from_bytes(cabinet, None)
	assert archive.total_size == 0xFFFF * 0xFFFFFFFF

	with pytest.raises(Exception) as raised:
		archive.read_package()
	assert "can decode to" in str(raised.value)


def test_writing_over_the_archive_is_refused(tmp_path):
	_, files = split_package()
	cabinet = build_cabinet(files)
	source = tmp_path / "download.xcp"
	source.write_bytes(cabinet)
	symbolic = tmp_path / "symbolic.xcp"
	symbolic.symlink_to(source)
	hard = tmp_path / "hard.xcp"
	os.link(source, hard)
	archive = xcp.XcpArchive.open(str(source), None)

	for destination in (source, symbolic, hard):
		with pytest.raises(Exception) as raised:
			archive.write_package(str(destination))
		assert "being read" in str(raised.value)
	assert source.read_bytes() == cabinet


def test_a_failed_write_leaves_the_destination(tmp_path):
	_, files = split_package()
	cabinet = bytearray(build_cabinet(files))
	# The last byte of the last data block, which its checksum covers.
	cabinet[-1] ^= 0xFF
	archive = xcp.XcpArchive.from_bytes(bytes(cabinet), None)
	destination = tmp_path / "package"
	destination.write_bytes(b"previous")

	with pytest.raises(Exception):
		archive.write_package(str(destination))

	assert destination.read_bytes() == b"previous"
	assert [path.name for path in tmp_path.iterdir()] == ["package"]


def test_entries_are_not_written_through_symbolic_links(tmp_path):
	archive = xcp.XcpArchive.from_bytes(build_cabinet([("link\\file", b"contents")]), None)
	outside = tmp_path / "outside"
	outside.mkdir()
	output = tmp_path / "output"
	output.mkdir()
	(output / "link").symlink_to(outside, target_is_directory=True)

	with pytest.raises(Exception) as raised:
		archive.write_entries(str(output))

	assert "symbolic link" in str(raised.value)
	assert list(outside.iterdir()) == []
