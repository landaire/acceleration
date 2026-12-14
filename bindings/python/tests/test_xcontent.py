"""Tests of `xex2.xcontent` against the fixtures of the xcontent and stfs crates.

The expected values are those of the crates' snapshots: `parse_xcontent__*` for the headers,
`svod_retail__*` for the Internet Explorer Games on Demand package and
`parse_fixtures__*` for the STFS listings.
"""

from __future__ import annotations

import pathlib
import shutil

import pytest

import xex2
from xex2 import xcontent

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parents[3]
XCONTENT_FIXTURES = WORKSPACE_ROOT / "crates" / "xcontent" / "tests" / "fixtures"
STFS_FIXTURES = WORKSPACE_ROOT / "crates" / "stfs" / "tests" / "fixtures"
KEYVAULT = WORKSPACE_ROOT / "crates" / "xecrypt" / "tests" / "fixtures" / "kv_le_fluffie.bin"

English = xcontent.XContentLocale.English
Russian = xcontent.XContentLocale.Russian


def open_fixture(name: str) -> xcontent.XContentPackage:
	return xcontent.XContentPackage.from_bytes((XCONTENT_FIXTURES / name).read_bytes())


def install_god(directory: pathlib.Path) -> pathlib.Path:
	"""Lays out the Internet Explorer package as a console stores it and returns its header path."""
	header = directory / "C8E68A0A"
	shutil.copy(XCONTENT_FIXTURES / "ie_god.header", header)
	data = directory / "C8E68A0A.data"
	data.mkdir()
	shutil.copy(XCONTENT_FIXTURES / "ie_god.data0000", data / "Data0000")
	return header


def listing(package: xcontent.XContentPackage) -> list[tuple[str, int, bool]]:
	return [(entry.path, entry.size, entry.is_directory) for entry in package.entries()]


def time_of(stamp: xcontent.XContentTimestamp) -> tuple[int, ...]:
	return (stamp.year, stamp.month, stamp.day, stamp.hour, stamp.minute, stamp.second)


def test_con_header():
	package = open_fixture("con_a.bin")

	assert package.signature_kind == xcontent.XContentSignatureKind.Console
	assert package.content_type == xcontent.XContentType.Profile
	assert package.volume_kind == xcontent.XContentVolumeKind.Stfs
	assert package.metadata_version == 2
	assert package.content_size == 0
	assert package.title_id == 0xFFFE07D1
	assert package.creator_xuid == 0xE000021E485D0780
	assert bytes(package.console_id).hex() == "0a35d07802"
	assert bytes(package.device_id).hex() == "20202020202020202020202056353244484c3931"
	assert package.transfer_flags == 64
	assert package.display_name(English) == "E000021E485D0780"
	assert package.description(English) is None
	assert package.title_name is None
	assert package.publisher_name is None
	assert len(bytes(package.thumbnail)) == 878
	assert len(bytes(package.title_thumbnail)) == 878
	assert package.data_file_count == 0


def test_live_header():
	package = open_fixture("live_small_a.bin")

	assert package.signature_kind == xcontent.XContentSignatureKind.Live
	assert package.content_type == xcontent.XContentType.MarketplaceContent
	assert package.title_id == 0x454108A8
	assert package.content_size == 12288
	assert package.display_name(English) == "Assault Shortcut"
	assert package.description(English) == "Lorem ipsum dolor sit amet, consectetur adipiscing elit."
	assert package.title_name == "Battlefield Bad Company 2"
	assert package.transfer_flags == 192
	assert len(bytes(package.thumbnail)) == 13569
	assert listing(package) == [("package.mft", 71, False)]


def test_con_signature_verifies_with_key_3c():
	check = open_fixture("con_a.bin").verify_signature()

	assert check.verified
	assert check.content_id_verified
	assert check.certificate == xcontent.XContentCertificateStatus.Verified
	assert check.certificate_key == xcontent.XContentCertificateKey.Key3C
	assert check.console_signature == xcontent.XContentConsoleSignatureStatus.Verified
	assert check.strong_key_set is None


def test_changed_con_header_fails_the_package_signature():
	data = bytearray((XCONTENT_FIXTURES / "con_a.bin").read_bytes())
	# The first byte of the license table, which the signature covers.
	data[0x22C] ^= 1

	check = xcontent.XContentPackage.from_bytes(bytes(data)).verify_signature()

	assert not check.verified
	assert check.certificate == xcontent.XContentCertificateStatus.Verified
	assert check.console_signature == xcontent.XContentConsoleSignatureStatus.Mismatch


def test_stfs_hashes_report_a_corrupt_data_block():
	data = bytearray((XCONTENT_FIXTURES / "live_small_a.bin").read_bytes())
	assert xcontent.XContentPackage.from_bytes(bytes(data)).verify_hashes().is_intact
	# Data block 1, after the hash table at 0xB000 and the file table in block 0, holds
	# package.mft.
	data[0xD005] ^= 0xFF

	report = xcontent.XContentPackage.from_bytes(bytes(data)).verify_hashes()

	assert not report.is_intact
	assert len(report.mismatches) == 1
	mismatch = report.mismatches[0]
	assert mismatch.block == xcontent.XContentHashedBlock.DataBlock
	assert mismatch.number == 1
	assert mismatch.offset == 0xD000
	assert mismatch.level is None
	assert mismatch.data_file is None
	assert bytes(mismatch.expected) != bytes(mismatch.actual)


def test_stfs_listing_and_time_stamps():
	package = xcontent.XContentPackage.from_bytes((STFS_FIXTURES / "live_120k_a.stfs").read_bytes())

	assert listing(package) == [("asset_V2.bin", 39272, False), ("icon.png", 26848, False)]
	asset = package.entries()[0]
	# The snapshot records 1081053996 and 1066883143.
	assert time_of(asset.created) == (2012, 3, 15, 18, 25, 24)
	assert time_of(asset.modified) == (2011, 12, 23, 11, 2, 14)


def test_stfs_listing_has_directories_before_their_files():
	package = xcontent.XContentPackage.from_bytes((STFS_FIXTURES / "live_532k.stfs").read_bytes())
	entries = listing(package)

	files = sorted((path, size) for path, size, directory in entries if not directory)
	assert files == [
		("de-de/pack2.xus", 760),
		("es-es/pack2.xus", 736),
		("fr-fr/pack2.xus", 822),
		("it-it/pack2.xus", 858),
		("ja-jp/pack2.xus", 542),
		("ko-kr/pack2.xus", 516),
		("marketplace.png", 57517),
		("pack.pak", 369777),
		("pack2.xus", 712),
		("pt-pt/pack2.xus", 848),
		("title.png", 7401),
		("zh-cht/pack2.xus", 466),
	]
	paths = [path for path, _, _ in entries]
	directories = [path for path, _, directory in entries if directory]
	assert "de-de" in directories and "zh-cht" in directories
	for path in paths:
		if "/" in path:
			assert paths.index(path.split("/")[0]) < paths.index(path)


def test_missing_file_raises():
	with pytest.raises(Exception) as raised:
		open_fixture("live_small_a.bin").read_file("default.xex")
	assert isinstance(raised.value.args[0], xex2.Error)
	assert "default.xex" in str(raised.value)


def test_svod_header_bytes_are_not_an_stfs_package():
	with pytest.raises(Exception) as raised:
		open_fixture("ie_god.header")
	assert "Svod" in str(raised.value)


def test_god_package(tmp_path):
	package = xcontent.XContentPackage.open(str(install_god(tmp_path)))

	assert package.signature_kind == xcontent.XContentSignatureKind.Live
	assert package.content_type == xcontent.XContentType.GameOnDemand
	assert package.volume_kind == xcontent.XContentVolumeKind.Svod
	assert package.title_id == 0x58480880
	assert package.data_file_count == 1
	assert package.data_file_combined_size == 811008
	assert package.title_name == "Internet Explorer"
	check = package.verify_signature()
	assert check.verified
	assert check.strong_key_set == xcontent.XContentKeySet.Retail

	entries = list(package.entries())
	assert [(entry.path, entry.size, entry.is_directory) for entry in entries] == [("default.xex", 794624, False)]
	assert entries[0].created is None

	xex = xex2.Xex2.parse(bytes(package.read_file("default.xex")))
	assert xex.execution_info.title_id == 0x58480880

	report = package.verify_hashes()
	assert report.is_intact
	# One top hash block and one group hash block over 196 data blocks.
	assert report.hash_blocks_checked == 2
	assert report.data_blocks_checked == 196


def test_god_package_from_a_data_directory(tmp_path):
	header = install_god(tmp_path)

	package = xcontent.XContentPackage.open_svod(str(header), str(tmp_path / "C8E68A0A.data"))

	assert listing(package) == [("default.xex", 794624, False)]
	assert package.to_bytes() is None


def test_svod_hashes_report_a_corrupt_data_block(tmp_path):
	header = install_god(tmp_path)
	data_file = tmp_path / "C8E68A0A.data" / "Data0000"
	data = bytearray(data_file.read_bytes())
	# The top hash block and the group hash block precede data block 0 at 0x2000.
	data[0x7001] ^= 0xFF
	data_file.write_bytes(bytes(data))

	report = xcontent.XContentPackage.open(str(header)).verify_hashes()

	assert [(m.block, m.number, m.data_file, m.offset) for m in report.mismatches] == [
		(xcontent.XContentHashedBlock.DataBlock, 5, 0, 0x7000)
	]


def test_staged_header_changes_are_signed_by_a_commit():
	package = open_fixture("live_small_a.bin")

	package.set_title_name("Edited title")
	package.set_display_name(Russian, "Russian name")
	assert package.title_name == "Edited title"
	assert package.display_name(Russian) == "Russian name"
	assert not package.verify_signature().content_id_verified

	package.commit(xcontent.XContentSigner.devkit_pirs())

	committed = xcontent.XContentPackage.from_bytes(bytes(package.to_bytes()))
	assert committed.signature_kind == xcontent.XContentSignatureKind.Pirs
	check = committed.verify_signature()
	assert check.verified
	assert check.strong_key_set == xcontent.XContentKeySet.Devkit
	assert committed.title_name == "Edited title"
	assert committed.display_name(Russian) == "Russian name"
	assert committed.display_name(English) == "Assault Shortcut"
	assert bytes(committed.content_id) == bytes(package.content_id)


def test_file_changes_commit_in_place(tmp_path):
	path = tmp_path / "package"
	shutil.copy(XCONTENT_FIXTURES / "live_small_a.bin", path)
	contents = bytes(range(256)) * 40
	package = xcontent.XContentPackage.open(str(path))

	package.set_time_stamp(xcontent.XContentTimestamp(year=2024, month=5, day=6, hour=7, minute=8, second=10))
	package.create_directory("media")
	package.write_file("media/song.bin", contents)
	package.rename("package.mft", "media/package.mft")
	package.commit(xcontent.XContentSigner.devkit_live())

	reopened = xcontent.XContentPackage.open(str(path))
	assert reopened.signature_kind == xcontent.XContentSignatureKind.Live
	assert reopened.verify_signature().verified
	assert reopened.verify_hashes().is_intact
	assert sorted(listing(reopened)) == [
		("media", 0, True),
		("media/package.mft", 71, False),
		("media/song.bin", len(contents), False),
	]
	assert bytes(reopened.read_file("media/song.bin")) == contents
	song = next(entry for entry in reopened.entries() if entry.path == "media/song.bin")
	assert time_of(song.modified) == (2024, 5, 6, 7, 8, 10)
	assert reopened.to_bytes() is None
	assert bytes(reopened.read_file("media/package.mft")) == bytes(open_fixture("live_small_a.bin").read_file("package.mft"))


def test_god_title_name_commit_resigns_as_con(tmp_path):
	header = install_god(tmp_path)
	data_file = tmp_path / "C8E68A0A.data" / "Data0000"
	original_data = data_file.read_bytes()
	package = xcontent.XContentPackage.open(str(header))
	xex = bytes(package.read_file("default.xex"))

	package.set_title_name("Internet Explorer (resigned)")
	package.commit(xcontent.XContentSigner.console(KEYVAULT.read_bytes()))

	reopened = xcontent.XContentPackage.open(str(header))
	assert reopened.signature_kind == xcontent.XContentSignatureKind.Console
	check = reopened.verify_signature()
	assert check.verified
	assert check.console_signature == xcontent.XContentConsoleSignatureStatus.Verified
	assert reopened.title_name == "Internet Explorer (resigned)"
	assert data_file.read_bytes() == original_data
	assert reopened.verify_hashes().is_intact
	assert bytes(reopened.read_file("default.xex")) == xex


def test_signer_kinds():
	assert xcontent.XContentSigner.devkit_live().signature_kind == xcontent.XContentSignatureKind.Live
	assert xcontent.XContentSigner.devkit_pirs().signature_kind == xcontent.XContentSignatureKind.Pirs
	assert (
		xcontent.XContentSigner.console(KEYVAULT.read_bytes()).signature_kind
		== xcontent.XContentSignatureKind.Console
	)


def test_strong_key_of_the_wrong_size_raises():
	with pytest.raises(Exception) as raised:
		xcontent.XContentSigner.pirs(b"\x00" * 16)
	assert "XECRYPT_RSAPRV_2048" in str(raised.value)


def test_header_fields_reject_values_too_long():
	package = open_fixture("con_a.bin")

	with pytest.raises(Exception):
		package.set_title_name("x" * 64)
	with pytest.raises(Exception):
		package.set_console_id(b"\x00" * 4)
	assert package.title_name is None


def test_created_package_holds_its_files():
	package = xcontent.XContentPackage.create(
		xcontent.XContentType.SavedGame, 0x58410001, "Generated package", xcontent.XContentSigner.devkit_pirs()
	)
	contents = bytes(range(256)) * 0x30

	package.write_file("savegame.dat", contents)
	package.commit(xcontent.XContentSigner.devkit_pirs())

	created = xcontent.XContentPackage.from_bytes(bytes(package.to_bytes()))
	assert created.signature_kind == xcontent.XContentSignatureKind.Pirs
	assert created.content_type == xcontent.XContentType.SavedGame
	assert created.title_id == 0x58410001
	assert created.display_name(English) == "Generated package"
	assert created.verify_signature().verified
	assert created.verify_hashes().is_intact
	assert listing(created) == [("savegame.dat", len(contents), False)]
	assert bytes(created.read_file("savegame.dat")) == contents
