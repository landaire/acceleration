//! Bridge over the `xenon_fatx` crate: Xbox 360 FATX volumes, and the partition layouts of
//! `xenon_disk` that place them on a disk or memory unit image.

// Diplomat iterators are `next` methods, and `len` backs `__len__` without a Python `is_empty`.
#[allow(clippy::len_without_is_empty, clippy::should_implement_trait)]
#[diplomat::bridge]
#[diplomat::abi_rename = "xex2_fatx_{0}"]
pub mod ffi {
	use std::fmt::Write;
	use std::fs::File;
	use std::sync::Arc;

	use diplomat_runtime::DiplomatOption;
	use diplomat_runtime::DiplomatWrite;
	use fatx::EntryRecord;
	use fatx::Volume;
	use fatx::forensic::orphan::OrphanEntry;
	use fatx::forensic::recover::Recovery;
	use fatx::forensic::scan::CarvedCandidate;
	use fatx::forensic::scan::ForensicReport;
	use fatx::walk::Listing;
	use xenon_io::FileSource;

	use super::PartitionInfo;
	use super::detect;
	use super::listing_entry;
	use super::open_file;
	use super::partition_kind;
	use super::timestamp;
	use crate::common::ffi::Bytes;
	use crate::common::ffi::Error;

	/// The device a volume is mounted from, which constrains its FAT width and cluster size.
	#[diplomat::attr(auto, namespace = "fatx")]
	pub enum FatxPartitionKind {
		/// A disk, memory unit or flash partition, or a volume file of fixed size.
		Standard,
		/// A partition in files that can grow. It has 0x4000-byte clusters and a 32-bit FAT.
		Alternate,
	}

	#[diplomat::attr(auto, namespace = "fatx")]
	pub enum FatxFatWidth {
		Fat16,
		Fat32,
	}

	/// The storage devices whose partitions the console lays out itself.
	#[diplomat::attr(auto, namespace = "fatx")]
	pub enum FatxDeviceKind {
		/// A hard disk with the fixed retail layout.
		RetailHdd,
		/// A development kit hard disk, laid out by the table in sector 0.
		DevkitHdd,
		/// A memory unit on a USB port.
		UsbMemoryUnit,
		/// The memory unit in NAND flash.
		SfcMemoryUnit,
		/// The whole eMMC of a console with the memory unit at 48 MiB.
		MmcMemoryUnit,
		/// The built-in memory unit of a console with USB flash.
		UsbBuiltInMemoryUnit,
		/// The `Xbox360\Data####` files of a USB storage device, joined in order.
		UsbStorage,
		/// A retail hard disk read through the transfer cable.
		TransferCable,
	}

	/// The memory dump length a development kit reserves, which places the partitions after
	/// it on a devkit hard disk.
	#[diplomat::attr(auto, namespace = "fatx")]
	pub enum FatxMemoryDumpSize {
		Standard,
		/// A console with the large memory hardware flag.
		Large,
	}

	/// Where a deleted entry was found.
	#[diplomat::attr(auto, namespace = "fatx")]
	pub enum FatxDeletedOrigin {
		/// A record marked deleted in a live directory.
		LiveDirectory,
		/// A record in the clusters of a deleted directory.
		DeletedDirectory,
	}

	/// How strongly the evidence supports a forensic finding.
	#[diplomat::attr(auto, namespace = "fatx")]
	pub enum FatxConfidence {
		Low,
		Medium,
		High,
	}

	/// Which clusters a recovery reads after the first cluster of a deleted file.
	#[diplomat::attr(auto, namespace = "fatx")]
	pub enum FatxRecoveryStrategy {
		/// The clusters that follow the first one, whether or not the FAT has given them to
		/// another file since.
		Contiguous,
		/// The same clusters, but only those the FAT marks free.
		ContiguousFree,
	}

	/// File types recognized from their first bytes.
	#[diplomat::attr(auto, namespace = "fatx")]
	pub enum FatxContentKind {
		Xex2,
		/// An STFS package signed by the console (`CON `).
		StfsCon,
		/// An STFS package signed by Xbox LIVE (`LIVE`).
		StfsLive,
		/// An STFS package signed by Microsoft (`PIRS`).
		StfsPirs,
		Bink,
		/// A FATX volume.
		Xtaf,
		Png,
		Jpeg,
		Bmp,
		Riff,
		Dds,
		/// An XPR texture bundle.
		Xpr,
		/// An XACT wave bank.
		WaveBank,
		/// An XACT sound bank.
		SoundBank,
		/// An XDBF database, such as a gamer profile.
		Xdbf,
		/// Printable ASCII. Recognized only in recovered files, never when carving.
		Text,
	}

	/// Where an orphaned record was found.
	#[diplomat::attr(auto, namespace = "fatx")]
	pub enum FatxOrphanOrigin {
		/// A cluster the FAT marks free.
		FreeCluster,
		/// After the end marker of a live directory.
		DirectorySlack,
	}

	/// A FATX timestamp: local time in two-second resolution. The volume does not record the
	/// time zone.
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxTimestamp {
		/// The stored 32-bit value.
		pub raw: u32,
		pub year: u16,
		pub month: u8,
		pub day: u8,
		pub hour: u8,
		pub minute: u8,
		pub second: u8,
		/// Seconds since the Unix epoch, reading the local time as UTC; `None` when the fields
		/// do not name a real date and time.
		pub unix_seconds: DiplomatOption<i64>,
	}

	/// The device a disk or memory unit image holds and its partitions.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxDevice {
		pub(crate) kind: xenon_disk::DeviceKind,
		pub(crate) length: u64,
		pub(crate) partitions: Arc<[PartitionInfo]>,
		pub(crate) warnings: Arc<[String]>,
	}

	impl FatxDevice {
		/// Identifies the device the image file at `path` holds from its length, sector 0, the
		/// security sector and the volume headers of the candidate layouts.
		#[diplomat::attr(auto, named_constructor = "detect")]
		pub fn detect(path: &str, memory_dump: FatxMemoryDumpSize) -> Result<Box<FatxDevice>, Box<Error>> {
			let (source, length) = open_file(path, false)?;
			let detection = detect(&source, length, memory_dump)?;
			let (detection, warnings) = detection.into_parts();
			let map = detection.map();
			let partitions = map
				.partitions()
				.iter()
				.map(|partition| PartitionInfo {
					name: partition.name(),
					range: partition.range(),
					raw_only: partition.is_raw_only(),
					kind: partition.volume(),
					has_volume_header: detection.has_volume_header(partition),
				})
				.collect();

			Ok(Box::new(FatxDevice {
				kind: detection.kind(),
				length: map.length().get(),
				partitions,
				warnings: warnings.iter().map(ToString::to_string).collect(),
			}))
		}

		#[diplomat::attr(auto, getter)]
		pub fn kind(&self) -> FatxDeviceKind {
			self.kind.into()
		}

		/// Bytes of the device that its layout covers.
		#[diplomat::attr(auto, getter)]
		pub fn length(&self) -> u64 {
			self.length
		}

		/// The partitions, ordered by start.
		#[diplomat::attr(auto, getter)]
		pub fn partitions(&self) -> Box<FatxPartitions> {
			Box::new(FatxPartitions(Arc::clone(&self.partitions)))
		}

		/// Failed integrity checks of the device metadata, such as a security sector whose
		/// count exceeds the device.
		#[diplomat::attr(auto, getter)]
		pub fn warnings(&self) -> Box<FatxWarnings> {
			Box::new(FatxWarnings(Arc::clone(&self.warnings)))
		}
	}

	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(
			location = "init_block",
			source = "opaque.def(\"__len__\", &xex2::fatx::FatxPartitions::len);"
		)
	)]
	pub struct FatxPartitions(pub(crate) Arc<[PartitionInfo]>);

	impl FatxPartitions {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<FatxPartition>> {
			self.0.get(index).map(|partition| Box::new(FatxPartition(partition.clone())))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<FatxPartitionIter> {
			Box::new(FatxPartitionIter { partitions: Arc::clone(&self.0), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxPartitionIter {
		partitions: Arc<[PartitionInfo]>,
		next: usize,
	}

	impl FatxPartitionIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<FatxPartition>> {
			let partition = self.partitions.get(self.next)?;
			self.next += 1;

			Some(Box::new(FatxPartition(partition.clone())))
		}
	}

	/// A partition device of a disk or memory unit.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxPartition(pub(crate) PartitionInfo);

	impl FatxPartition {
		/// The last component of the kernel device name, such as `Partition1`.
		#[diplomat::attr(auto, getter)]
		pub fn name(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(self.0.name);
		}

		/// Byte offset of the partition in the device.
		#[diplomat::attr(auto, getter)]
		pub fn offset(&self) -> u64 {
			self.0.range.start
		}

		#[diplomat::attr(auto, getter)]
		pub fn length(&self) -> u64 {
			self.0.range.end - self.0.range.start
		}

		/// Whether the device accepts only raw opens, so no file system mounts it.
		#[diplomat::attr(auto, getter)]
		pub fn is_raw_only(&self) -> bool {
			self.0.raw_only
		}

		/// How the FATX driver mounts a volume in the partition.
		#[diplomat::attr(auto, getter)]
		pub fn kind(&self) -> FatxPartitionKind {
			partition_kind(self.0.kind).into()
		}

		/// Whether the image holds a FATX volume header at the start of the partition.
		#[diplomat::attr(auto, getter)]
		pub fn has_volume_header(&self) -> bool {
			self.0.has_volume_header
		}
	}

	/// An opened FATX volume of an image file. The image is read on demand; the FAT is held in
	/// memory.
	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxVolume {
		pub(crate) source: FileSource,
		pub(crate) volume: Volume,
		pub(crate) writable: bool,
	}

	impl FatxVolume {
		/// Opens the image file at `path` as one standard volume. The file is opened for
		/// writing too when `writable` is set.
		#[diplomat::attr(auto, named_constructor = "open")]
		pub fn open(
			path: &str,
			#[diplomat::attr(supports = defaults, default_value = false)] writable: bool,
		) -> Result<Box<FatxVolume>, Box<Error>> {
			let (source, length) = open_file(path, writable)?;

			FatxVolume::mount(source, 0..length, fatx::VolumeOptions::new(), writable)
		}

		/// Opens the volume of `kind` stored in `length` bytes from byte `offset` of the image
		/// file at `path`.
		#[diplomat::attr(auto, named_constructor = "open_range")]
		pub fn open_range(
			path: &str,
			offset: u64,
			length: u64,
			kind: FatxPartitionKind,
			#[diplomat::attr(supports = defaults, default_value = false)] writable: bool,
		) -> Result<Box<FatxVolume>, Box<Error>> {
			let (source, _) = open_file(path, writable)?;
			let end = offset.checked_add(length).ok_or_else(|| Error::boxed("the range ends past 2^64"))?;
			let options = fatx::VolumeOptions::new().with_kind(kind.into());

			FatxVolume::mount(source, offset..end, options, writable)
		}

		/// Opens the volume of the partition named `name` of the disk or memory unit image at
		/// `path`, as [`FatxDevice::detect`] lays the image out. Names match without regard to
		/// case. A partition that the image ends inside is mounted with its full length, as
		/// the console mounts it. Failed checks of the device metadata do not stop the open;
		/// [`FatxDevice::detect`] reports them.
		#[diplomat::attr(auto, named_constructor = "open_partition")]
		pub fn open_partition(
			path: &str,
			name: &str,
			memory_dump: FatxMemoryDumpSize,
			#[diplomat::attr(supports = defaults, default_value = false)] writable: bool,
		) -> Result<Box<FatxVolume>, Box<Error>> {
			let (source, length) = open_file(path, writable)?;
			let detection = detect(&source, length, memory_dump)?.ignore_warnings();
			let map = detection.map();
			let Some(partition) = map.partition(name) else {
				let available: Vec<&str> = map.partitions().iter().map(|partition| partition.name()).collect();
				return Err(Error::boxed(format!(
					"the {} has no partition named {name:?}; it has {}",
					map.device(),
					available.join(", ")
				)));
			};

			let full = partition.range();
			if full.start >= length {
				return Err(Error::boxed(format!(
					"partition {} starts at {:#x}, past the end of the {length:#x}-byte image",
					partition.name(),
					full.start
				)));
			}

			let mut options = fatx::VolumeOptions::new().with_kind(partition_kind(partition.volume()));
			if full.end > length {
				options = options.with_partition_length(full.end - full.start);
			}

			FatxVolume::mount(source, full.start..full.end.min(length), options, writable)
		}

		/// Formats a volume of `kind` with `cluster_size`-byte clusters in `length` bytes from
		/// byte `offset` of the file at `path`, and opens it for writing. The file is created
		/// when it does not exist and extended with zero bytes when it ends before the volume.
		#[diplomat::attr(auto, named_constructor = "format")]
		pub fn format(
			path: &str,
			offset: u64,
			length: u64,
			kind: FatxPartitionKind,
			serial_number: u32,
			cluster_size: u32,
		) -> Result<Box<FatxVolume>, Box<Error>> {
			let end = offset.checked_add(length).ok_or_else(|| Error::boxed("the range ends past 2^64"))?;
			let options = fatx::FormatOptions::new(fatx::SerialNumber::new(serial_number))
				.with_kind(kind.into())
				.with_cluster_size(cluster_size);
			// Building the machine checks the options and the range, so invalid input leaves
			// the file untouched.
			let formatter = Volume::formatter(offset..end, options).map_err(Error::boxed)?;

			let file =
				File::options().read(true).write(true).create(true).truncate(false).open(path).map_err(Error::boxed)?;
			// Reopening the file as a volume sizes the FAT from the file length.
			if file.metadata().map_err(Error::boxed)?.len() < end {
				file.set_len(end).map_err(Error::boxed)?;
			}

			let source = FileSource::new(file);
			let volume = fatx::io::drive_write(formatter, &source).map_err(Error::boxed)?;

			Ok(Box::new(FatxVolume { source, volume, writable: true }))
		}

		/// Byte offset of the volume in the image.
		#[diplomat::attr(auto, getter)]
		pub fn offset(&self) -> u64 {
			self.volume.range().start
		}

		/// Bytes of the volume the image holds.
		#[diplomat::attr(auto, getter)]
		pub fn length(&self) -> u64 {
			let range = self.volume.range();
			range.end - range.start
		}

		/// The partition length the FAT is sized for, which exceeds `length` when the image
		/// ends inside the partition.
		#[diplomat::attr(auto, getter)]
		pub fn partition_length(&self) -> u64 {
			self.volume.geometry().partition_length()
		}

		#[diplomat::attr(auto, getter)]
		pub fn kind(&self) -> FatxPartitionKind {
			self.volume.geometry().kind().into()
		}

		#[diplomat::attr(auto, getter)]
		pub fn serial_number(&self) -> u32 {
			self.volume.geometry().serial_number().get()
		}

		#[diplomat::attr(auto, getter)]
		pub fn bytes_per_cluster(&self) -> u32 {
			self.volume.geometry().bytes_per_cluster()
		}

		/// Data clusters of the partition, numbered from 1.
		#[diplomat::attr(auto, getter)]
		pub fn cluster_count(&self) -> u32 {
			self.volume.geometry().cluster_count()
		}

		/// Data clusters, from cluster 1, whose bytes the image holds.
		#[diplomat::attr(auto, getter)]
		pub fn image_cluster_count(&self) -> u32 {
			self.volume.image_cluster_count()
		}

		/// Data clusters of the image that the FAT marks free.
		#[diplomat::attr(auto, getter)]
		pub fn free_cluster_count(&self) -> u32 {
			let fat = self.volume.fat();
			let free = (1..=self.volume.image_cluster_count())
				.filter_map(fatx::ClusterNumber::new)
				.filter(|cluster| fat.is_free(*cluster))
				.count();

			free as u32
		}

		#[diplomat::attr(auto, getter)]
		pub fn root_cluster(&self) -> u32 {
			self.volume.geometry().root_cluster().get()
		}

		#[diplomat::attr(auto, getter)]
		pub fn fat_width(&self) -> FatxFatWidth {
			self.volume.geometry().fat_width().into()
		}

		/// Offset of the FAT from the start of the volume.
		#[diplomat::attr(auto, getter)]
		pub fn fat_offset(&self) -> u64 {
			self.volume.geometry().fat_offset()
		}

		/// Bytes reserved for the FAT, in whole pages.
		#[diplomat::attr(auto, getter)]
		pub fn fat_length(&self) -> u64 {
			self.volume.geometry().fat_length()
		}

		/// Offset of cluster 1 from the start of the volume.
		#[diplomat::attr(auto, getter)]
		pub fn file_area_offset(&self) -> u64 {
			self.volume.geometry().file_area_offset()
		}

		#[diplomat::attr(auto, getter)]
		pub fn is_writable(&self) -> bool {
			self.writable
		}

		/// Lists the whole directory tree: live entries, deleted entries, and the contents of
		/// deleted directories whose first cluster is still free.
		pub fn walk(&self) -> Result<Box<FatxListing>, Box<Error>> {
			let (listing, warnings) = self.volume.walk(&self.source).map_err(Error::boxed)?.into_parts();

			Ok(Box::new(FatxListing {
				listing: Arc::new(listing),
				warnings: warnings.iter().map(ToString::to_string).collect(),
			}))
		}

		/// The live entry at the absolute `/`-separated `path`. Names match without regard to
		/// case, as the console matches them.
		pub fn entry(&self, path: &str) -> Result<Box<FatxEntry>, Box<Error>> {
			let (path, record) = self.lookup(path)?;

			Ok(Box::new(FatxEntry { path, record, origin: None }))
		}

		/// The contents of the live file at `path`.
		pub fn read_file(&self, path: &str) -> Result<Box<Bytes>, Box<Error>> {
			let (_, record) = self.lookup(path)?;

			self.volume.read_file(&self.source, &record).map(Bytes::boxed).map_err(Error::boxed)
		}

		/// Creates an empty directory stamped `unix_seconds`, read as the volume's local time.
		pub fn create_directory(&mut self, path: &str, unix_seconds: i64) -> Result<(), Box<Error>> {
			let request = fatx::Request::create_directory(path, timestamp(unix_seconds)?).map_err(Error::boxed)?;

			self.update(request)
		}

		/// Replaces the contents of the file at `path` with `data`, creating the file when it
		/// does not exist. `unix_seconds`, read as the volume's local time, stamps the change.
		pub fn write_file(&mut self, path: &str, data: &[u8], unix_seconds: i64) -> Result<(), Box<Error>> {
			let now = timestamp(unix_seconds)?;
			let request = fatx::Request::write_file(path, data, fatx::WriteMode::Replace, now).map_err(Error::boxed)?;

			self.update(request)
		}

		/// Writes `data` after the last byte of the existing file at `path`.
		pub fn append_file(&mut self, path: &str, data: &[u8], unix_seconds: i64) -> Result<(), Box<Error>> {
			let now = timestamp(unix_seconds)?;
			let request = fatx::Request::write_file(path, data, fatx::WriteMode::Append, now).map_err(Error::boxed)?;

			self.update(request)
		}

		/// Deletes the file or empty directory at `path`, as the console deletes it: the record
		/// is marked deleted and its clusters are freed.
		pub fn remove(&mut self, path: &str) -> Result<(), Box<Error>> {
			let request = fatx::Request::remove(path).map_err(Error::boxed)?;

			self.update(request)
		}

		/// Moves the entry at `source_path` to `target_path`.
		pub fn rename(&mut self, source_path: &str, target_path: &str) -> Result<(), Box<Error>> {
			let request = fatx::Request::rename(source_path, target_path).map_err(Error::boxed)?;

			self.update(request)
		}

		/// Recovers the data of a deleted file from its first cluster and size. Deletion frees
		/// the file's chain, so the recovery assumes the file was stored in consecutive
		/// clusters; the result says how well the clusters agree with the record.
		pub fn recover(
			&self,
			entry: &FatxEntry,
			strategy: FatxRecoveryStrategy,
		) -> Result<Box<FatxRecovery>, Box<Error>> {
			let recovery = self.volume.recover(&self.source, &entry.record, strategy.into()).map_err(Error::boxed)?;

			Ok(Box::new(FatxRecovery(recovery)))
		}

		/// Scans the free clusters for orphaned directory records and known file signatures.
		/// `listing` names the clusters its walk already read as deleted directories.
		pub fn scan(&self, listing: &FatxListing) -> Result<Box<FatxForensicReport>, Box<Error>> {
			let options = fatx::forensic::scan::ScanOptions::new();
			let report = self.volume.scan(&self.source, &listing.listing, options).map_err(Error::boxed)?;

			Ok(Box::new(FatxForensicReport(Arc::new(report))))
		}
	}

	/// Everything a walk of the directory tree found.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxListing {
		pub(crate) listing: Arc<Listing>,
		pub(crate) warnings: Arc<[String]>,
	}

	impl FatxListing {
		/// The live files and directories, each directory before its entries.
		#[diplomat::attr(auto, getter)]
		pub fn entries(&self) -> Box<FatxEntries> {
			Box::new(FatxEntries { listing: Arc::clone(&self.listing), deleted: false })
		}

		/// The records marked deleted in live directories and the records of deleted
		/// directories.
		#[diplomat::attr(auto, getter)]
		pub fn deleted(&self) -> Box<FatxEntries> {
			Box::new(FatxEntries { listing: Arc::clone(&self.listing), deleted: true })
		}

		/// Integrity checks the volume failed, such as a record the console would skip or a
		/// broken cluster chain. A failed check never stops the walk.
		#[diplomat::attr(auto, getter)]
		pub fn warnings(&self) -> Box<FatxWarnings> {
			Box::new(FatxWarnings(Arc::clone(&self.warnings)))
		}

		/// The live entry at the absolute `path`, as the walk spelled it.
		pub fn find(&self, path: &str) -> Option<Box<FatxEntry>> {
			let entry = self.listing.find(path)?;

			Some(Box::new(FatxEntry { path: entry.path().to_owned(), record: entry.record().clone(), origin: None }))
		}
	}

	/// The live or the deleted entries of a listing.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(location = "init_block", source = "opaque.def(\"__len__\", &xex2::fatx::FatxEntries::len);")
	)]
	pub struct FatxEntries {
		pub(crate) listing: Arc<Listing>,
		pub(crate) deleted: bool,
	}

	impl FatxEntries {
		pub fn len(&self) -> usize {
			match self.deleted {
				false => self.listing.entries().len(),
				true => self.listing.deleted().len(),
			}
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<FatxEntry>> {
			listing_entry(&self.listing, self.deleted, index).map(Box::new)
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<FatxEntryIter> {
			Box::new(FatxEntryIter { listing: Arc::clone(&self.listing), deleted: self.deleted, next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxEntryIter {
		listing: Arc<Listing>,
		deleted: bool,
		next: usize,
	}

	impl FatxEntryIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<FatxEntry>> {
			let entry = listing_entry(&self.listing, self.deleted, self.next)?;
			self.next += 1;

			Some(Box::new(entry))
		}
	}

	/// A file or directory record and its absolute path.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxEntry {
		pub(crate) path: String,
		pub(crate) record: EntryRecord,
		pub(crate) origin: Option<fatx::DeletedOrigin>,
	}

	impl FatxEntry {
		#[diplomat::attr(auto, getter)]
		pub fn path(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(&self.path);
		}

		/// The name, one character per stored byte. A deleted record's name ends at the first
		/// 0x00 or 0xff byte, as deletion overwrites the stored length.
		#[diplomat::attr(auto, getter)]
		pub fn name(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(self.record.name());
		}

		/// File attribute bits: 0x01 read-only, 0x02 hidden, 0x04 system, 0x10 directory,
		/// 0x20 archive.
		#[diplomat::attr(auto, getter)]
		pub fn attributes(&self) -> u8 {
			self.record.attributes().bits()
		}

		#[diplomat::attr(auto, getter)]
		pub fn is_directory(&self) -> bool {
			self.record.is_directory()
		}

		/// `None` for an empty file.
		#[diplomat::attr(auto, getter)]
		pub fn first_cluster(&self) -> Option<u32> {
			self.record.first_cluster().map(fatx::ClusterNumber::get)
		}

		#[diplomat::attr(auto, getter)]
		pub fn size(&self) -> u32 {
			self.record.size()
		}

		#[diplomat::attr(auto, getter)]
		pub fn created(&self) -> FatxTimestamp {
			self.record.created().into()
		}

		#[diplomat::attr(auto, getter)]
		pub fn modified(&self) -> FatxTimestamp {
			self.record.modified().into()
		}

		#[diplomat::attr(auto, getter)]
		pub fn accessed(&self) -> FatxTimestamp {
			self.record.accessed().into()
		}

		/// The cluster that holds the record.
		#[diplomat::attr(auto, getter)]
		pub fn record_cluster(&self) -> u32 {
			self.record.location().cluster.get()
		}

		/// Byte offset of the record in its cluster.
		#[diplomat::attr(auto, getter)]
		pub fn record_offset(&self) -> u32 {
			self.record.location().offset
		}

		/// Where a deleted entry was found; `None` for a live entry.
		#[diplomat::attr(auto, getter)]
		pub fn deleted_origin(&self) -> Option<FatxDeletedOrigin> {
			self.origin.map(Into::into)
		}
	}

	/// Messages of failed integrity checks.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(
			location = "init_block",
			source = "opaque.def(\"__len__\", &xex2::fatx::FatxWarnings::len);"
		)
	)]
	pub struct FatxWarnings(pub(crate) Arc<[String]>);

	impl FatxWarnings {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<FatxWarning>> {
			self.0.get(index).map(|message| Box::new(FatxWarning(message.clone())))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<FatxWarningIter> {
			Box::new(FatxWarningIter { warnings: Arc::clone(&self.0), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxWarningIter {
		warnings: Arc<[String]>,
		next: usize,
	}

	impl FatxWarningIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<FatxWarning>> {
			let message = self.warnings.get(self.next)?;
			self.next += 1;

			Some(Box::new(FatxWarning(message.clone())))
		}
	}

	/// A failed integrity check. `str()` gives its message.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxWarning(pub(crate) String);

	impl FatxWarning {
		#[diplomat::attr(auto, stringifier)]
		pub fn message(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(&self.0);
		}
	}

	/// The data recovered for a deleted file. The bytes are what the clusters hold now, which
	/// need not be the deleted file's.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxRecovery(pub(crate) Recovery);

	impl FatxRecovery {
		/// The file size the record gives.
		#[diplomat::attr(auto, getter)]
		pub fn size(&self) -> u64 {
			self.0.plan.size
		}

		#[diplomat::attr(auto, getter)]
		pub fn confidence(&self) -> FatxConfidence {
			self.0.confidence.into()
		}

		/// Whether every cluster the size needs is in the image and free.
		#[diplomat::attr(auto, getter)]
		pub fn is_intact(&self) -> bool {
			self.0.plan.is_intact()
		}

		/// Needed clusters the FAT has allocated since the deletion.
		#[diplomat::attr(auto, getter)]
		pub fn allocated_cluster_count(&self) -> usize {
			self.0.plan.allocated.len()
		}

		/// Needed clusters past the end of the volume or the image.
		#[diplomat::attr(auto, getter)]
		pub fn missing_cluster_count(&self) -> u32 {
			self.0.plan.missing
		}

		/// The type the recovered bytes start with, when they start with a known signature.
		#[diplomat::attr(auto, getter)]
		pub fn detected_kind(&self) -> Option<FatxContentKind> {
			self.0.content.detected.as_ref().map(|detected| detected.kind.into())
		}

		/// The type the extension of the record's name implies.
		#[diplomat::attr(auto, getter)]
		pub fn expected_kind(&self) -> Option<FatxContentKind> {
			self.0.content.expected.map(Into::into)
		}

		/// Runs of recovered bytes. A strategy that skips allocated clusters leaves gaps.
		#[diplomat::attr(auto, getter)]
		pub fn segment_count(&self) -> usize {
			self.0.segments.len()
		}

		/// Offset in the file of segment `index`.
		pub fn segment_offset(&self, index: usize) -> Option<u64> {
			self.0.segments.get(index).map(|segment| segment.file_offset)
		}

		pub fn segment_data(&self, index: usize) -> Option<Box<Bytes>> {
			self.0.segments.get(index).map(|segment| Bytes::boxed(segment.bytes.as_slice()))
		}
	}

	/// What a scan of the free clusters found.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxForensicReport(pub(crate) Arc<ForensicReport>);

	impl FatxForensicReport {
		#[diplomat::attr(auto, getter)]
		pub fn scanned_clusters(&self) -> u64 {
			self.0.scanned_clusters
		}

		/// Records in free clusters that pass every check a live record would.
		#[diplomat::attr(auto, getter)]
		pub fn orphans(&self) -> Box<FatxOrphans> {
			Box::new(FatxOrphans(Arc::clone(&self.0)))
		}

		/// Free clusters that start with a known file signature.
		#[diplomat::attr(auto, getter)]
		pub fn carved(&self) -> Box<FatxCarvedFiles> {
			Box::new(FatxCarvedFiles(Arc::clone(&self.0)))
		}
	}

	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(location = "init_block", source = "opaque.def(\"__len__\", &xex2::fatx::FatxOrphans::len);")
	)]
	pub struct FatxOrphans(pub(crate) Arc<ForensicReport>);

	impl FatxOrphans {
		pub fn len(&self) -> usize {
			self.0.orphans.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<FatxOrphan>> {
			self.0.orphans.get(index).map(|orphan| Box::new(FatxOrphan(orphan.clone())))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<FatxOrphanIter> {
			Box::new(FatxOrphanIter { report: Arc::clone(&self.0), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxOrphanIter {
		report: Arc<ForensicReport>,
		next: usize,
	}

	impl FatxOrphanIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<FatxOrphan>> {
			let orphan = self.report.orphans.get(self.next)?;
			self.next += 1;

			Some(Box::new(FatxOrphan(orphan.clone())))
		}
	}

	/// A directory record outside any live directory.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxOrphan(pub(crate) OrphanEntry);

	impl FatxOrphan {
		#[diplomat::attr(auto, getter)]
		pub fn origin(&self) -> FatxOrphanOrigin {
			match self.0.origin {
				fatx::forensic::orphan::OrphanOrigin::FreeCluster => FatxOrphanOrigin::FreeCluster,
				fatx::forensic::orphan::OrphanOrigin::DirectorySlack { .. } => FatxOrphanOrigin::DirectorySlack,
			}
		}

		/// First cluster of the live directory whose slack holds the record.
		#[diplomat::attr(auto, getter)]
		pub fn slack_directory(&self) -> Option<u32> {
			match self.0.origin {
				fatx::forensic::orphan::OrphanOrigin::FreeCluster => None,
				fatx::forensic::orphan::OrphanOrigin::DirectorySlack { directory } => Some(directory.get()),
			}
		}

		/// An entry of the record, its path the name alone.
		#[diplomat::attr(auto, getter)]
		pub fn entry(&self) -> Box<FatxEntry> {
			let record = self.0.record.clone();

			Box::new(FatxEntry { path: record.name().to_owned(), record, origin: None })
		}

		/// Other records in the same cluster that pass the same checks.
		#[diplomat::attr(auto, getter)]
		pub fn neighbors(&self) -> u32 {
			self.0.neighbors
		}

		/// Whether the FAT marks the record's first cluster free; `None` when it has none.
		#[diplomat::attr(auto, getter)]
		pub fn first_cluster_free(&self) -> Option<bool> {
			self.0.first_cluster_free
		}

		#[diplomat::attr(auto, getter)]
		pub fn confidence(&self) -> FatxConfidence {
			self.0.confidence.into()
		}
	}

	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(
			location = "init_block",
			source = "opaque.def(\"__len__\", &xex2::fatx::FatxCarvedFiles::len);"
		)
	)]
	pub struct FatxCarvedFiles(pub(crate) Arc<ForensicReport>);

	impl FatxCarvedFiles {
		pub fn len(&self) -> usize {
			self.0.carved.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<FatxCarvedFile>> {
			self.0.carved.get(index).map(|candidate| Box::new(FatxCarvedFile(candidate.clone())))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<FatxCarvedFileIter> {
			Box::new(FatxCarvedFileIter { report: Arc::clone(&self.0), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxCarvedFileIter {
		report: Arc<ForensicReport>,
		next: usize,
	}

	impl FatxCarvedFileIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<FatxCarvedFile>> {
			let candidate = self.report.carved.get(self.next)?;
			self.next += 1;

			Some(Box::new(FatxCarvedFile(candidate.clone())))
		}
	}

	/// A free cluster that starts with a known file signature.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "fatx")]
	pub struct FatxCarvedFile(pub(crate) CarvedCandidate);

	impl FatxCarvedFile {
		#[diplomat::attr(auto, getter)]
		pub fn cluster(&self) -> u32 {
			self.0.cluster.get()
		}

		/// Byte offset of the cluster in the image.
		#[diplomat::attr(auto, getter)]
		pub fn offset(&self) -> u64 {
			self.0.offset
		}

		#[diplomat::attr(auto, getter)]
		pub fn kind(&self) -> FatxContentKind {
			self.0.content.kind.into()
		}

		/// The file size the header gives, when it gives one exactly.
		#[diplomat::attr(auto, getter)]
		pub fn exact_size(&self) -> Option<u64> {
			match self.0.content.size {
				fatx::forensic::content::DeclaredSize::Exact(size) => Some(size),
				fatx::forensic::content::DeclaredSize::AtLeast(_) | fatx::forensic::content::DeclaredSize::Unknown => {
					None
				}
			}
		}

		/// The length of the header, when the header gives only a lower bound of the size.
		#[diplomat::attr(auto, getter)]
		pub fn minimum_size(&self) -> Option<u64> {
			match self.0.content.size {
				fatx::forensic::content::DeclaredSize::AtLeast(size) => Some(size),
				fatx::forensic::content::DeclaredSize::Exact(_) | fatx::forensic::content::DeclaredSize::Unknown => {
					None
				}
			}
		}

		/// Whether a deleted or orphaned record starts at this cluster.
		#[diplomat::attr(auto, getter)]
		pub fn is_explained(&self) -> bool {
			self.0.explained
		}
	}
}

use std::fs::File;
use std::ops::Range;
use std::sync::Arc;

use fatx::forensic::content::ContentKind;
use fatx::forensic::content::StfsKind;
use xenon_disk::DeviceKind;
use xenon_disk::VolumeKind;
use xenon_io::Checked;
use xenon_io::FileSource;

use crate::common::ffi::Error;

/// A partition of a detected layout, kept after the detection.
#[derive(Debug, Clone)]
pub(crate) struct PartitionInfo {
	name: &'static str,
	range: Range<u64>,
	raw_only: bool,
	kind: VolumeKind,
	has_volume_header: bool,
}

impl ffi::FatxVolume {
	fn mount(
		source: FileSource,
		range: Range<u64>,
		options: fatx::VolumeOptions,
		writable: bool,
	) -> Result<Box<Self>, Box<Error>> {
		let volume = fatx::Volume::open_with(&source, range, options).map_err(Error::boxed)?;

		Ok(Box::new(Self { source, volume, writable }))
	}

	/// The path spelled with the stored names and the record of the live entry at `path`.
	fn lookup(&self, path: &str) -> Result<(String, fatx::EntryRecord), Box<Error>> {
		let parsed = fatx::VolumePath::parse(path).map_err(Error::boxed)?;
		let Some((last, parents)) = parsed.names().split_last() else {
			return Err(Error::boxed(fatx::UpdateError::RootDirectory));
		};

		let mut spelled = String::new();
		let mut directory = self.volume.geometry().root_cluster();
		for name in parents {
			let record = self.child(directory, name, path)?;
			spelled.push('/');
			spelled.push_str(record.name());
			if !record.is_directory() {
				return Err(Error::boxed(fatx::UpdateError::NotADirectory { path: spelled }));
			}

			directory =
				record.first_cluster().ok_or_else(|| Error::boxed(fatx::DirectoryError::MissingFirstCluster))?;
		}

		let record = self.child(directory, last, path)?;
		spelled.push('/');
		spelled.push_str(record.name());

		Ok((spelled, record))
	}

	/// The live record named `name` in the directory that starts at `directory`.
	fn child(
		&self,
		directory: fatx::ClusterNumber,
		name: &fatx::FileName,
		path: &str,
	) -> Result<fatx::EntryRecord, Box<Error>> {
		// The driver skips records that fail its checks, and so does the lookup.
		let listing = self.volume.read_directory(&self.source, directory).map_err(Error::boxed)?.ignore_warnings();
		let found = listing.entries().iter().find(|record| name.matches(&latin1(record.name())));

		found.cloned().ok_or_else(|| Error::boxed(fatx::UpdateError::NotFound { path: path.to_owned() }))
	}

	fn update(&mut self, request: fatx::Request<'_>) -> Result<(), Box<Error>> {
		if !self.writable {
			return Err(Error::boxed("the volume is open read-only"));
		}

		self.volume.update(&self.source, request).map(|_| ()).map_err(Error::boxed)
	}
}

/// Opens the file at `path` and returns it with its length.
fn open_file(path: &str, writable: bool) -> Result<(FileSource, u64), Box<Error>> {
	let file = File::options().read(true).write(writable).open(path).map_err(Error::boxed)?;
	let length = file.metadata().map_err(Error::boxed)?.len();

	Ok((FileSource::new(file), length))
}

fn detect(
	source: &FileSource,
	length: u64,
	memory_dump: ffi::FatxMemoryDumpSize,
) -> Result<Checked<xenon_disk::Detection, xenon_disk::DiskWarning>, Box<Error>> {
	let memory_dump = match memory_dump {
		ffi::FatxMemoryDumpSize::Standard => xenon_disk::MemoryDumpSize::Standard,
		ffi::FatxMemoryDumpSize::Large => xenon_disk::MemoryDumpSize::Large,
	};
	let options = xenon_disk::DetectOptions { memory_dump };

	xenon_disk::detect(source, xenon_disk::ByteCount::new(length), options).map_err(Error::boxed)
}

fn partition_kind(kind: VolumeKind) -> fatx::PartitionKind {
	match kind {
		VolumeKind::Standard => fatx::PartitionKind::Standard,
		VolumeKind::Alternate => fatx::PartitionKind::Alternate,
	}
}

/// The stored bytes of a record name, which holds one character per byte.
fn latin1(name: &str) -> Vec<u8> {
	name.chars().map(|character| character as u8).collect()
}

/// The timestamp the driver stores for `unix_seconds`.
fn timestamp(unix_seconds: i64) -> Result<fatx::Timestamp, Box<Error>> {
	fatx::Timestamp::from_unix(unix_seconds, 0)
		.ok_or_else(|| Error::boxed(format!("Unix time {unix_seconds} is outside the years 1980 to 2107")))
}

fn listing_entry(listing: &Arc<fatx::Listing>, deleted: bool, index: usize) -> Option<ffi::FatxEntry> {
	match deleted {
		false => listing.entries().get(index).map(|entry| ffi::FatxEntry {
			path: entry.path().to_owned(),
			record: entry.record().clone(),
			origin: None,
		}),
		true => listing.deleted().get(index).map(|entry| ffi::FatxEntry {
			path: entry.path(),
			record: entry.record().clone(),
			origin: Some(entry.origin()),
		}),
	}
}

impl From<fatx::PartitionKind> for ffi::FatxPartitionKind {
	fn from(kind: fatx::PartitionKind) -> Self {
		match kind {
			fatx::PartitionKind::Standard => Self::Standard,
			fatx::PartitionKind::Alternate => Self::Alternate,
		}
	}
}

impl From<ffi::FatxPartitionKind> for fatx::PartitionKind {
	fn from(kind: ffi::FatxPartitionKind) -> Self {
		match kind {
			ffi::FatxPartitionKind::Standard => Self::Standard,
			ffi::FatxPartitionKind::Alternate => Self::Alternate,
		}
	}
}

impl From<fatx::FatWidth> for ffi::FatxFatWidth {
	fn from(width: fatx::FatWidth) -> Self {
		match width {
			fatx::FatWidth::Fat16 => Self::Fat16,
			fatx::FatWidth::Fat32 => Self::Fat32,
		}
	}
}

impl From<DeviceKind> for ffi::FatxDeviceKind {
	fn from(kind: DeviceKind) -> Self {
		match kind {
			DeviceKind::RetailHdd => Self::RetailHdd,
			DeviceKind::DevkitHdd => Self::DevkitHdd,
			DeviceKind::UsbMemoryUnit => Self::UsbMemoryUnit,
			DeviceKind::SfcMemoryUnit => Self::SfcMemoryUnit,
			DeviceKind::MmcMemoryUnit => Self::MmcMemoryUnit,
			DeviceKind::UsbBuiltInMemoryUnit => Self::UsbBuiltInMemoryUnit,
			DeviceKind::UsbStorage => Self::UsbStorage,
			DeviceKind::TransferCable => Self::TransferCable,
		}
	}
}

impl From<fatx::DeletedOrigin> for ffi::FatxDeletedOrigin {
	fn from(origin: fatx::DeletedOrigin) -> Self {
		match origin {
			fatx::DeletedOrigin::LiveDirectory => Self::LiveDirectory,
			fatx::DeletedOrigin::DeletedDirectory => Self::DeletedDirectory,
		}
	}
}

impl From<fatx::Confidence> for ffi::FatxConfidence {
	fn from(confidence: fatx::Confidence) -> Self {
		match confidence {
			fatx::Confidence::Low => Self::Low,
			fatx::Confidence::Medium => Self::Medium,
			fatx::Confidence::High => Self::High,
		}
	}
}

impl From<ffi::FatxRecoveryStrategy> for fatx::forensic::recover::RecoveryStrategy {
	fn from(strategy: ffi::FatxRecoveryStrategy) -> Self {
		match strategy {
			ffi::FatxRecoveryStrategy::Contiguous => Self::Contiguous,
			ffi::FatxRecoveryStrategy::ContiguousFree => Self::ContiguousFree,
		}
	}
}

impl From<ContentKind> for ffi::FatxContentKind {
	fn from(kind: ContentKind) -> Self {
		match kind {
			ContentKind::Xex2 => Self::Xex2,
			ContentKind::Stfs(StfsKind::Con) => Self::StfsCon,
			ContentKind::Stfs(StfsKind::Live) => Self::StfsLive,
			ContentKind::Stfs(StfsKind::Pirs) => Self::StfsPirs,
			ContentKind::Bink => Self::Bink,
			ContentKind::Xtaf => Self::Xtaf,
			ContentKind::Png => Self::Png,
			ContentKind::Jpeg => Self::Jpeg,
			ContentKind::Bmp => Self::Bmp,
			ContentKind::Riff => Self::Riff,
			ContentKind::Dds => Self::Dds,
			ContentKind::Xpr => Self::Xpr,
			ContentKind::WaveBank => Self::WaveBank,
			ContentKind::SoundBank => Self::SoundBank,
			ContentKind::Xdbf => Self::Xdbf,
			ContentKind::Text => Self::Text,
		}
	}
}

impl From<fatx::Timestamp> for ffi::FatxTimestamp {
	fn from(timestamp: fatx::Timestamp) -> Self {
		Self {
			raw: timestamp.raw(),
			year: timestamp.year(),
			month: timestamp.month(),
			day: timestamp.day(),
			hour: timestamp.hour(),
			minute: timestamp.minute(),
			second: timestamp.second(),
			unix_seconds: timestamp.unix_seconds().into(),
		}
	}
}
