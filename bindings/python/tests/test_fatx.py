"""Tests of `xex2.fatx` on volumes the tests format in temporary files.

The tree, its cluster numbers and the geometry match the `xenon_fatx` write tests and their
snapshots.
"""

from __future__ import annotations

import calendar
import pathlib

import pytest

import xex2

fatx = xex2.fatx

LENGTH = 0x0100_0000
SERIAL = 0x51EC_F2C0
CLUSTER = 0x4000
NOW = calendar.timegm((2026, 11, 1, 12, 34, 56))
MEMORY_UNIT_LENGTH = 0x00C0_0000
MEMORY_UNIT_SYSTEM_LENGTH = 0x007F_F000


def pattern(seed: int, length: int) -> bytes:
	return bytes((seed + index // 7) & 0xFF for index in range(length))


def riff(size: int) -> bytes:
	return b"RIFF" + (size - 8).to_bytes(4, "little") + pattern(0x10, size - 8)


SAVE = pattern(0x31, 0x9000)
WAV = riff(0x5000)


def populate(volume) -> None:
	volume.create_directory("/Content", NOW)
	volume.create_directory("/Content/0000000000000000", NOW)
	volume.write_file("/Content/0000000000000000/save.bin", SAVE, NOW)
	volume.write_file("/name.wav", WAV, NOW)
	volume.write_file("/empty", b"", NOW)


@pytest.fixture
def path(tmp_path: pathlib.Path) -> str:
	path = str(tmp_path / "volume.bin")
	populate(fatx.FatxVolume.format(path, 0, LENGTH, fatx.FatxPartitionKind.Standard, SERIAL, CLUSTER))
	return path


def test_format_geometry(tmp_path):
	path = str(tmp_path / "volume.bin")
	volume = fatx.FatxVolume.format(path, 0, LENGTH, fatx.FatxPartitionKind.Standard, SERIAL, CLUSTER)

	assert pathlib.Path(path).read_bytes()[:16] == b"XTAF" + bytes.fromhex("51ecf2c0 00000020 00000001")
	assert volume.is_writable
	assert (volume.offset, volume.length, volume.partition_length) == (0, LENGTH, LENGTH)
	assert volume.kind == fatx.FatxPartitionKind.Standard
	assert volume.serial_number == SERIAL
	assert volume.bytes_per_cluster == CLUSTER
	assert volume.fat_width == fatx.FatxFatWidth.Fat16
	assert (volume.fat_offset, volume.fat_length, volume.file_area_offset) == (0x1000, 0x1000, 0x2000)
	assert (volume.cluster_count, volume.image_cluster_count, volume.root_cluster) == (1023, 1023, 1)
	assert volume.free_cluster_count == 1022


def test_rejected_format_leaves_the_file_alone(tmp_path):
	absent = tmp_path / "absent.bin"
	with pytest.raises(Exception) as raised:
		fatx.FatxVolume.format(str(absent), 0, 0x10_0000, fatx.FatxPartitionKind.Standard, SERIAL, 1)
	assert str(raised.value.args[0]) == "0x1-byte clusters are not a whole number of sectors"
	assert not absent.exists()

	existing = tmp_path / "existing.bin"
	existing.write_bytes(b"keep")
	with pytest.raises(Exception):
		fatx.FatxVolume.format(str(existing), 0x1000, 0x10_0000, fatx.FatxPartitionKind.Alternate, SERIAL, 0x1000)
	assert existing.read_bytes() == b"keep"


def test_walk_lists_sizes_attributes_and_timestamps(path):
	volume = fatx.FatxVolume.open(path)
	listing = volume.walk()

	assert not volume.is_writable
	assert len(listing.warnings) == 0
	assert [(entry.path, entry.attributes, entry.first_cluster, entry.size) for entry in listing.entries] == [
		("/Content", 0x10, 2, 0),
		("/name.wav", 0x00, 7, 0x5000),
		("/empty", 0x00, None, 0),
		("/Content/0000000000000000", 0x10, 3, 0),
		("/Content/0000000000000000/save.bin", 0x00, 4, 0x9000),
	]
	created = listing.entries[1].created
	assert (created.year, created.month, created.day) == (2026, 11, 1)
	assert (created.hour, created.minute, created.second) == (12, 34, 56)
	assert created.unix_seconds == NOW
	assert listing.entries[1].modified.raw == created.raw
	assert listing.entries[0].is_directory
	assert listing.entries[1].deleted_origin is None
	assert len(listing.deleted) == 0
	assert listing.find("/name.wav").size == 0x5000
	assert listing.find("/missing") is None


def test_read_file_matches_names_without_regard_to_case(path):
	volume = fatx.FatxVolume.open(path)

	assert bytes(volume.read_file("/content/0000000000000000/SAVE.BIN")) == SAVE
	assert bytes(volume.read_file("/name.wav")) == WAV
	assert bytes(volume.read_file("/empty")) == b""
	assert volume.entry("/CONTENT/0000000000000000/Save.Bin").path == "/Content/0000000000000000/save.bin"


def test_lookup_errors(path):
	volume = fatx.FatxVolume.open(path)

	with pytest.raises(Exception) as raised:
		volume.read_file("/Content/missing.bin")
	assert isinstance(raised.value.args[0], xex2.Error)
	assert str(raised.value.args[0]) == "/Content/missing.bin does not exist"
	with pytest.raises(Exception) as raised:
		volume.read_file("/name.wav/inner")
	assert str(raised.value.args[0]) == "/name.wav is not a directory"
	with pytest.raises(Exception) as raised:
		volume.read_file("/Content")
	assert str(raised.value.args[0]) == "entry Content is a directory"


def test_writes_need_a_writable_volume_and_a_representable_time(path):
	with pytest.raises(Exception) as raised:
		fatx.FatxVolume.open(path).remove("/empty")
	assert str(raised.value.args[0]) == "the volume is open read-only"

	volume = fatx.FatxVolume.open(path, writable=True)
	with pytest.raises(Exception) as raised:
		volume.write_file("/old.bin", b"x", 0)
	assert str(raised.value.args[0]) == "Unix time 0 is outside the years 1980 to 2107"


def test_write_rounds_odd_seconds_up_as_the_driver_does(path):
	volume = fatx.FatxVolume.open(path, writable=True)
	volume.write_file("/odd.bin", b"x", NOW + 1)
	volume.append_file("/odd.bin", b"yz", NOW + 1)
	volume.rename("/odd.bin", "/Content/moved.bin")

	entry = volume.entry("/Content/moved.bin")
	assert entry.created.unix_seconds == NOW + 2
	assert bytes(volume.read_file("/Content/moved.bin")) == b"xyz"


def test_deleted_file_is_listed_recovered_and_carved(path):
	volume = fatx.FatxVolume.open(path, writable=True)
	free_before = volume.free_cluster_count
	volume.remove("/NAME.WAV")
	assert volume.free_cluster_count == free_before + 2

	listing = fatx.FatxVolume.open(path).walk()
	assert listing.find("/name.wav") is None
	[deleted] = list(listing.deleted)
	assert deleted.path == "/name.wav"
	assert deleted.deleted_origin == fatx.FatxDeletedOrigin.LiveDirectory
	assert (deleted.first_cluster, deleted.size) == (7, 0x5000)

	recovery = volume.recover(deleted, fatx.FatxRecoveryStrategy.ContiguousFree)
	assert recovery.confidence == fatx.FatxConfidence.High
	assert recovery.is_intact
	assert (recovery.allocated_cluster_count, recovery.missing_cluster_count) == (0, 0)
	assert recovery.detected_kind == fatx.FatxContentKind.Riff
	assert recovery.expected_kind == fatx.FatxContentKind.Riff
	assert recovery.segment_count == 1
	assert recovery.segment_offset(0) == 0
	assert bytes(recovery.segment_data(0)) == WAV
	assert recovery.segment_data(1) is None

	report = volume.scan(listing)
	assert report.scanned_clusters == volume.free_cluster_count
	assert len(report.orphans) == 0
	[carved] = list(report.carved)
	assert carved.cluster == 7
	assert carved.offset == 0x2000 + 6 * CLUSTER
	assert carved.kind == fatx.FatxContentKind.Riff
	assert (carved.exact_size, carved.minimum_size) == (0x5000, None)
	assert carved.is_explained


@pytest.fixture
def memory_unit(tmp_path: pathlib.Path) -> str:
	"""A USB memory unit image with both partitions formatted and a file in the data one."""
	path = str(tmp_path / "mu.bin")
	fatx.FatxVolume.format(path, 0, MEMORY_UNIT_SYSTEM_LENGTH, fatx.FatxPartitionKind.Standard, 1, CLUSTER)
	data_length = MEMORY_UNIT_LENGTH - MEMORY_UNIT_SYSTEM_LENGTH
	data = fatx.FatxVolume.format(path, MEMORY_UNIT_SYSTEM_LENGTH, data_length, fatx.FatxPartitionKind.Standard, 2, CLUSTER)
	data.write_file("/save.bin", SAVE, NOW)
	return path


def test_detect_memory_unit_partitions(memory_unit):
	device = fatx.FatxDevice.detect(memory_unit, fatx.FatxMemoryDumpSize.Standard)

	assert device.kind == fatx.FatxDeviceKind.UsbMemoryUnit
	assert device.length == MEMORY_UNIT_LENGTH
	assert len(device.warnings) == 0
	partitions = [
		(partition.name, partition.offset, partition.length, partition.has_volume_header, partition.is_raw_only)
		for partition in device.partitions
	]
	assert partitions == [
		("Mu0System", 0, MEMORY_UNIT_SYSTEM_LENGTH, True, False),
		("Mu0", MEMORY_UNIT_SYSTEM_LENGTH, MEMORY_UNIT_LENGTH - MEMORY_UNIT_SYSTEM_LENGTH, True, False),
	]
	assert device.partitions[1].kind == fatx.FatxPartitionKind.Standard


def test_open_partition_by_name(memory_unit):
	volume = fatx.FatxVolume.open_partition(memory_unit, "mu0", fatx.FatxMemoryDumpSize.Standard)

	assert (volume.offset, volume.length) == (MEMORY_UNIT_SYSTEM_LENGTH, MEMORY_UNIT_LENGTH - MEMORY_UNIT_SYSTEM_LENGTH)
	assert volume.serial_number == 2
	assert bytes(volume.read_file("/save.bin")) == SAVE

	system = fatx.FatxVolume.open_range(memory_unit, 0, MEMORY_UNIT_SYSTEM_LENGTH, fatx.FatxPartitionKind.Standard)
	assert system.serial_number == 1

	with pytest.raises(Exception) as raised:
		fatx.FatxVolume.open_partition(memory_unit, "Partition1", fatx.FatxMemoryDumpSize.Standard)
	assert str(raised.value.args[0]) == "the USB memory unit has no partition named \"Partition1\"; it has Mu0System, Mu0"
