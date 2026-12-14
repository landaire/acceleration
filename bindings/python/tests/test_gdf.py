"""Tests of `xex2.gdf` on game disc images the tests build."""

from __future__ import annotations

import pathlib

import pytest

import xex2

SECTOR = 0x800
SIGNATURE = b"MICROSOFT*XBOX*MEDIA"
CREATION_TIME = 0x01C8_0000_0000_0000
XGD3_PARTITION_OFFSET = 0x0208_0000


def upper(name: bytes) -> bytes:
	"""The console's case mapping of the ASCII names these tests use."""
	return name.upper()


class Image:
	"""A GDF volume: sectors 0 to 32 reserved for the volume descriptor, then each table and
	file appended after them, as the `gdf` crate's `TestImage` builds one."""

	def __init__(self):
		self.data = bytearray(33 * SECTOR)

	def append(self, data: bytes, size: int) -> tuple[int, int]:
		sector = len(self.data) // SECTOR
		self.data += data
		self.data += bytes(-len(self.data) % SECTOR)
		return sector, size

	def directory(self, entries: list[tuple[str, bytes | tuple[int, int]]]) -> tuple[int, int]:
		"""Appends the files of `entries` and a table of them, a balanced search tree written in
		preorder. A `bytes` item is a file's contents and a tuple is a directory's extent."""
		records = []
		for name, item in sorted(entries, key=lambda entry: upper(entry[0].encode())):
			if isinstance(item, bytes):
				records.append((name.encode(), 0x00, self.append(item, len(item))))
			else:
				records.append((name.encode(), 0x10, item))

		order = []
		pending = [(0, len(records))]
		while pending:
			low, high = pending.pop()
			if low >= high:
				continue
			middle = (low + high) // 2
			left = (low + middle) // 2 if low < middle else None
			right = (middle + 1 + high) // 2 if middle + 1 < high else None
			order.append((middle, left, right))
			pending.append((middle + 1, high))
			pending.append((low, middle))

		positions = {}
		offset = 0
		for index, _, _ in order:
			length = -(-(0xE + len(records[index][0])) // 4) * 4
			if offset % SECTOR + length > SECTOR:
				offset += -offset % SECTOR
			positions[index] = offset
			offset += length

		size = max(offset + (-offset % SECTOR), SECTOR)
		table = bytearray(b"\xff" * size)
		for index, left, right in order:
			at = positions[index]
			name, attributes, (sector, length) = records[index]
			link = lambda child: 0 if child is None else positions[child] // 4
			table[at : at + 14] = (
				link(left).to_bytes(2, "little")
				+ link(right).to_bytes(2, "little")
				+ sector.to_bytes(4, "little")
				+ length.to_bytes(4, "little")
				+ bytes([attributes, len(name)])
			)
			table[at + 14 : at + 14 + len(name)] = name

		return self.append(bytes(table), size)

	def root(self, entries) -> bytes:
		sector, size = self.directory(entries)
		descriptor = bytearray(SECTOR)
		descriptor[:0x14] = SIGNATURE
		descriptor[0x14:0x24] = sector.to_bytes(4, "little") + size.to_bytes(4, "little") + CREATION_TIME.to_bytes(8, "little")
		descriptor[0x7EC:] = SIGNATURE
		self.data[32 * SECTOR : 33 * SECTOR] = descriptor
		return bytes(self.data)


DEFAULT_XEX = b"XEX2" + bytes(range(256)) * 0x23
INTRO = bytes(index % 251 for index in range(0x1800))
README = b"hi\n"


def sample_volume() -> bytes:
	image = Image()
	music = image.directory([])
	media = image.directory([("intro.bik", INTRO), ("Music", music)])
	return image.root(
		[("default.xex", DEFAULT_XEX), ("media", media), ("Readme.txt", README), ("empty", (0, 0))]
	)


@pytest.fixture
def image(tmp_path: pathlib.Path) -> xex2.gdf.GdfImage:
	path = tmp_path / "game.iso"
	path.write_bytes(sample_volume())
	return xex2.gdf.GdfImage.open(str(path))


def test_volume_info(image):
	assert image.layout == xex2.gdf.GdfDiscLayout.GamePartition
	assert image.partition_offset == 0
	assert image.sector_count == len(sample_volume()) // SECTOR
	assert image.creation_time == CREATION_TIME


def test_walk_lists_each_directory_before_its_entries(image):
	listing = [(entry.path, entry.name, entry.is_directory, entry.size) for entry in image.walk()]
	assert listing == [
		("media", "media", True, 0x800),
		("empty", "empty", True, 0),
		("default.xex", "default.xex", False, len(DEFAULT_XEX)),
		("Readme.txt", "Readme.txt", False, 3),
		("media/Music", "Music", True, 0x800),
		("media/intro.bik", "intro.bik", False, 0x1800),
	]
	entries = image.walk()
	assert len(entries) == 6
	assert entries[1].attributes == 0x10
	assert entries[1].sector == 0
	with pytest.raises(IndexError):
		entries[6]


def test_read_file(image):
	assert bytes(image.read_file("default.xex")) == DEFAULT_XEX
	assert bytes(image.read_file("MEDIA/INTRO.BIK")) == INTRO
	assert bytes(image.read_file("/Readme.txt")) == README


def test_read_file_at_stops_at_the_end_of_the_file(image):
	assert bytes(image.read_file_at("media/intro.bik", 0x17FE, 0x10)) == INTRO[0x17FE:]
	assert bytes(image.read_file_at("default.xex", 4, 3)) == bytes([0, 1, 2])
	assert bytes(image.read_file_at("Readme.txt", 8, 1)) == b""


def test_read_file_refuses_directories_and_missing_paths(image):
	with pytest.raises(Exception) as raised:
		image.read_file("media")
	assert isinstance(raised.value.args[0], xex2.Error)
	assert str(raised.value.args[0]) == '"media" is a directory'
	with pytest.raises(Exception) as raised:
		image.read_file("media/missing.bik")
	assert str(raised.value.args[0]) == '"media/missing.bik" does not exist'


def test_whole_xgd3_disc_finds_the_game_partition(tmp_path):
	volume = sample_volume()
	path = tmp_path / "disc.iso"
	with path.open("wb") as disc:
		disc.seek(XGD3_PARTITION_OFFSET)
		disc.write(volume)

	image = xex2.gdf.GdfImage.open(str(path))

	assert image.layout == xex2.gdf.GdfDiscLayout.Xgd3
	assert image.partition_offset == XGD3_PARTITION_OFFSET
	assert bytes(image.read_file("media/intro.bik")) == INTRO


def test_open_without_a_volume_raises(tmp_path):
	path = tmp_path / "blank.iso"
	path.write_bytes(bytes(64 * SECTOR))
	with pytest.raises(Exception) as raised:
		xex2.gdf.GdfImage.open(str(path))
	assert "no GDF volume descriptor" in str(raised.value.args[0])
