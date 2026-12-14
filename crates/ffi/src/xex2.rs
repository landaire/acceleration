//! Bridge over the `xex2` crate, in the root namespace.

// Diplomat iterators are `next` methods, and `len` backs `__len__` without a Python `is_empty`.
#[allow(clippy::len_without_is_empty, clippy::should_implement_trait)]
#[diplomat::bridge]
#[diplomat::abi_rename = "xex2_{0}"]
pub mod ffi {
	use crate::common::ffi::Bytes;
	use crate::common::ffi::Error;
	use diplomat_runtime::DiplomatOption;
	use diplomat_runtime::DiplomatWrite;
	use std::fmt::Write;
	use std::sync::Arc;

	/// A four-part version, `major.minor.build.revision`.
	pub struct Version {
		pub major: u16,
		pub minor: u16,
		pub build: u16,
		pub revision: u16,
	}

	/// The `ExecutionInfo` optional header.
	pub struct ExecutionInfo {
		pub media_id: u32,
		pub version: Version,
		pub base_version: Version,
		pub title_id: u32,
		pub platform: u8,
		pub executable_type: u8,
		pub disc_number: u8,
		pub disc_count: u8,
		pub savegame_id: u32,
	}

	/// The variant Rust names `None` is `Uncompressed`, which Python can spell.
	pub enum CompressionType {
		Uncompressed,
		Basic,
		Normal,
		Delta,
	}

	/// The variant Rust names `None` is `Unencrypted`, which Python can spell.
	pub enum EncryptionType {
		Unencrypted,
		Normal,
	}

	/// The `FileFormatInfo` optional header.
	pub struct FileFormatInfo {
		pub encryption: EncryptionType,
		pub compression: CompressionType,
		/// LZX window size, for Normal and Delta compression.
		pub window_size: DiplomatOption<u32>,
	}

	/// The `DateRange` optional header, as FILETIME values.
	pub struct DateRange {
		pub not_before: DiplomatOption<u64>,
		pub not_after: DiplomatOption<u64>,
	}

	/// Restrictions [`Xex2::modify`] removes.
	pub struct RemoveLimits {
		pub media: bool,
		pub region: bool,
		/// Removes the BoundingPath optional header entry.
		pub bounding_path: bool,
		/// Removes the DeviceId optional header entry.
		pub device_id: bool,
		pub console_id: bool,
		pub dates: bool,
		pub keyvault_privileges: bool,
		pub signed_keyvault_only: bool,
		pub library_versions: bool,
		pub zero_media_id: bool,
		/// Clears the image flag `REVOCATION_SALT`, so the signature uses the standard salt and
		/// the revocation check is skipped.
		pub revocation_check: bool,
	}

	impl RemoveLimits {
		/// Every restriction.
		#[diplomat::attr(auto, named_constructor = "all")]
		pub fn all() -> RemoveLimits {
			xex2::writer::RemoveLimits::all().into()
		}
	}

	/// A parsed XEX2 executable. Keeps a copy of the input bytes.
	#[diplomat::opaque]
	pub struct Xex2 {
		pub(crate) parsed: xex2::Xex2,
		pub(crate) bytes: Vec<u8>,
		pub(crate) imports: Arc<[xex2::imports::ImportLibrary]>,
		pub(crate) resources: Arc<[xex2::opt::ResourceEntry]>,
	}

	impl Xex2 {
		#[diplomat::attr(auto, named_constructor = "parse")]
		pub fn parse(bytes: &[u8]) -> Result<Box<Xex2>, Box<Error>> {
			let parsed = xex2::Xex2::parse(bytes).map_err(Error::boxed)?;
			let imports = parsed.header.import_table().map(|table| table.libraries).unwrap_or_default();
			let resources = parsed.header.resource_info().map(|info| info.resources).unwrap_or_default();
			Ok(Box::new(Xex2 { parsed, bytes: bytes.to_vec(), imports: imports.into(), resources: resources.into() }))
		}

		/// Virtual address the PE image loads at.
		#[diplomat::attr(auto, getter)]
		pub fn load_address(&self) -> u32 {
			self.parsed.security_info.image_info.load_address.0
		}

		/// Size of the PE image in memory.
		#[diplomat::attr(auto, getter)]
		pub fn image_size(&self) -> u32 {
			self.parsed.security_info.image_size
		}

		#[diplomat::attr(auto, getter)]
		pub fn header_size(&self) -> u32 {
			self.parsed.security_info.header_size
		}

		#[diplomat::attr(auto, getter)]
		pub fn page_descriptor_count(&self) -> u32 {
			self.parsed.security_info.page_descriptor_count
		}

		#[diplomat::attr(auto, getter)]
		pub fn info_size(&self) -> u32 {
			self.parsed.security_info.image_info.info_size
		}

		/// `ImageFlags` bits.
		#[diplomat::attr(auto, getter)]
		pub fn image_flags(&self) -> u32 {
			self.parsed.security_info.image_info.image_flags.bits()
		}

		#[diplomat::attr(auto, getter)]
		pub fn import_table_count(&self) -> u32 {
			self.parsed.security_info.image_info.import_table_count
		}

		/// Virtual address of the PE export directory, 0 when there is none.
		#[diplomat::attr(auto, getter)]
		pub fn export_table_address(&self) -> u32 {
			self.parsed.security_info.image_info.export_table_address
		}

		/// Region mask.
		#[diplomat::attr(auto, getter)]
		pub fn game_regions(&self) -> u32 {
			self.parsed.security_info.image_info.game_regions
		}

		/// `AllowedMediaTypes` bits.
		#[diplomat::attr(auto, getter)]
		pub fn allowed_media_types(&self) -> u32 {
			self.parsed.security_info.image_info.allowed_media_types.bits()
		}

		/// `ModuleFlags` bits.
		#[diplomat::attr(auto, getter)]
		pub fn module_flags(&self) -> u32 {
			self.parsed.header.module_flags.bits()
		}

		/// File offset of the image data.
		#[diplomat::attr(auto, getter)]
		pub fn data_offset(&self) -> u32 {
			self.parsed.header.data_offset
		}

		/// File offset of the security info.
		#[diplomat::attr(auto, getter)]
		pub fn security_offset(&self) -> u32 {
			self.parsed.header.security_offset
		}

		#[diplomat::attr(auto, getter)]
		pub fn optional_header_count(&self) -> u32 {
			self.parsed.header.optional_header_count
		}

		#[diplomat::attr(auto, getter)]
		pub fn entry_point(&self) -> Option<u32> {
			self.parsed.header.entry_point()
		}

		#[diplomat::attr(auto, getter)]
		pub fn original_base_address(&self) -> Option<u32> {
			self.parsed.header.original_base_address()
		}

		#[diplomat::attr(auto, getter)]
		pub fn default_stack_size(&self) -> Option<u32> {
			self.parsed.header.default_stack_size()
		}

		#[diplomat::attr(auto, getter)]
		pub fn default_heap_size(&self) -> Option<u32> {
			self.parsed.header.get_optional_inline(xex2::header::OptionalHeaderKey::DefaultHeapSize)
		}

		#[diplomat::attr(auto, getter)]
		pub fn default_fs_cache_size(&self) -> Option<u32> {
			self.parsed.header.default_fs_cache_size()
		}

		#[diplomat::attr(auto, getter)]
		pub fn date_range(&self) -> Option<DateRange> {
			self.parsed
				.header
				.date_range()
				.map(|range| DateRange { not_before: range.not_before.into(), not_after: range.not_after.into() })
		}

		#[diplomat::attr(auto, getter)]
		pub fn bounding_path(&self, out: &mut DiplomatWrite) -> Option<()> {
			let path = self.parsed.header.bounding_path()?;
			let _ = out.write_str(&path);
			Some(())
		}

		#[diplomat::attr(auto, getter)]
		pub fn execution_info(&self) -> Option<ExecutionInfo> {
			self.parsed.header.execution_info().map(|info| ExecutionInfo {
				media_id: info.media_id.0,
				version: info.version.into(),
				base_version: info.base_version.into(),
				title_id: info.title_id.0,
				platform: info.platform,
				executable_type: info.executable_table,
				disc_number: info.disc_number,
				disc_count: info.disc_count,
				savegame_id: info.savegame_id,
			})
		}

		/// `None` when the header is absent or malformed.
		#[diplomat::attr(auto, getter)]
		pub fn file_format_info(&self) -> Option<FileFormatInfo> {
			let info = self.parsed.header.file_format_info().ok()?;
			Some(FileFormatInfo {
				encryption: info.encryption_type.into(),
				compression: info.compression_type.into(),
				window_size: info.window_size.into(),
			})
		}

		/// SHA-1 of the PE image.
		#[diplomat::attr(auto, getter)]
		pub fn image_hash(&self) -> Box<Bytes> {
			Bytes::boxed(*self.parsed.security_info.image_info.image_hash)
		}

		/// SHA-1 of the import table.
		#[diplomat::attr(auto, getter)]
		pub fn import_table_hash(&self) -> Box<Bytes> {
			Bytes::boxed(*self.parsed.security_info.image_info.import_table_hash)
		}

		/// SHA-1 of the headers.
		#[diplomat::attr(auto, getter)]
		pub fn header_hash(&self) -> Box<Bytes> {
			Bytes::boxed(*self.parsed.security_info.image_info.header_hash)
		}

		/// The 16-byte media ID of the image info, distinct from the 32-bit one of
		/// [`ExecutionInfo`].
		#[diplomat::attr(auto, getter)]
		pub fn media_id(&self) -> Box<Bytes> {
			Bytes::boxed(self.parsed.security_info.image_info.media_id)
		}

		/// The encrypted AES file key.
		#[diplomat::attr(auto, getter)]
		pub fn file_key(&self) -> Box<Bytes> {
			Bytes::boxed(*self.parsed.security_info.image_info.file_key)
		}

		/// The 256-byte RSA signature of the security info.
		#[diplomat::attr(auto, getter)]
		pub fn rsa_signature(&self) -> Box<Bytes> {
			Bytes::boxed(self.parsed.security_info.rsa_signature)
		}

		/// The decrypted and decompressed PE image.
		pub fn extract_basefile(&self) -> Result<Box<Bytes>, Box<Error>> {
			self.parsed.extract_basefile(&self.bytes).map(Bytes::boxed).map_err(Error::boxed)
		}

		/// A copy without the restrictions in `limits`, signed again.
		pub fn modify(&self, limits: RemoveLimits) -> Result<Box<Bytes>, Box<Error>> {
			// `xex2::Xex2::modify` consumes the parse, so it works on a new one.
			let parsed = xex2::Xex2::parse(&self.bytes).map_err(Error::boxed)?;
			parsed.modify(&self.bytes, &limits.into()).map(Bytes::boxed).map_err(Error::boxed)
		}

		#[diplomat::attr(auto, getter)]
		pub fn imports(&self) -> Box<ImportLibraries> {
			Box::new(ImportLibraries(self.imports.clone()))
		}

		#[diplomat::attr(auto, getter)]
		pub fn resources(&self) -> Box<Resources> {
			Box::new(Resources(self.resources.clone()))
		}
	}

	/// The import libraries of an executable.
	#[diplomat::opaque]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(location = "init_block", source = "opaque.def(\"__len__\", &xex2::ImportLibraries::len);")
	)]
	pub struct ImportLibraries(pub(crate) Arc<[xex2::imports::ImportLibrary]>);

	impl ImportLibraries {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<ImportLibrary>> {
			(index < self.0.len()).then(|| Box::new(ImportLibrary { libraries: self.0.clone(), index }))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<ImportLibraryIter> {
			Box::new(ImportLibraryIter { libraries: self.0.clone(), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	pub struct ImportLibraryIter {
		libraries: Arc<[xex2::imports::ImportLibrary]>,
		next: usize,
	}

	impl ImportLibraryIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<ImportLibrary>> {
			let index = self.next;
			(index < self.libraries.len()).then(|| {
				self.next += 1;
				Box::new(ImportLibrary { libraries: self.libraries.clone(), index })
			})
		}
	}

	#[diplomat::opaque]
	pub struct ImportLibrary {
		pub(crate) libraries: Arc<[xex2::imports::ImportLibrary]>,
		pub(crate) index: usize,
	}

	impl ImportLibrary {
		/// The library name, such as `xboxkrnl.exe`.
		#[diplomat::attr(auto, getter)]
		pub fn name(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(&self.library().name);
		}

		#[diplomat::attr(auto, getter)]
		pub fn import_id(&self) -> u32 {
			self.library().import_id
		}

		#[diplomat::attr(auto, getter)]
		pub fn version(&self) -> Version {
			self.library().version.into()
		}

		/// The oldest compatible version.
		#[diplomat::attr(auto, getter)]
		pub fn version_min(&self) -> Version {
			self.library().version_min.into()
		}

		/// SHA-1 of the library's import records.
		#[diplomat::attr(auto, getter)]
		pub fn digest(&self) -> Box<Bytes> {
			Bytes::boxed(*self.library().digest)
		}

		/// Number of import records: each import has an IAT address and a thunk address.
		#[diplomat::attr(auto, getter)]
		pub fn record_count(&self) -> usize {
			self.library().records.len()
		}

		pub fn record(&self, index: usize) -> Option<u32> {
			self.library().records.get(index).copied()
		}
	}

	/// The resources an executable embeds.
	#[diplomat::opaque]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(location = "init_block", source = "opaque.def(\"__len__\", &xex2::Resources::len);")
	)]
	pub struct Resources(pub(crate) Arc<[xex2::opt::ResourceEntry]>);

	impl Resources {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<Resource>> {
			(index < self.0.len()).then(|| Box::new(Resource { resources: self.0.clone(), index }))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<ResourceIter> {
			Box::new(ResourceIter { resources: self.0.clone(), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	pub struct ResourceIter {
		resources: Arc<[xex2::opt::ResourceEntry]>,
		next: usize,
	}

	impl ResourceIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<Resource>> {
			let index = self.next;
			(index < self.resources.len()).then(|| {
				self.next += 1;
				Box::new(Resource { resources: self.resources.clone(), index })
			})
		}
	}

	#[diplomat::opaque]
	pub struct Resource {
		pub(crate) resources: Arc<[xex2::opt::ResourceEntry]>,
		pub(crate) index: usize,
	}

	impl Resource {
		#[diplomat::attr(auto, getter)]
		pub fn name(&self, out: &mut DiplomatWrite) {
			let _ = write!(out, "{}", self.entry().name);
		}

		/// Virtual address of the resource data.
		#[diplomat::attr(auto, getter)]
		pub fn address(&self) -> u32 {
			self.entry().address.0
		}

		#[diplomat::attr(auto, getter)]
		pub fn size(&self) -> u32 {
			self.entry().size
		}
	}
}

impl ffi::ImportLibrary {
	fn library(&self) -> &xex2::imports::ImportLibrary {
		&self.libraries[self.index]
	}
}

impl ffi::Resource {
	fn entry(&self) -> &xex2::opt::ResourceEntry {
		&self.resources[self.index]
	}
}

impl From<xenon_types::Version> for ffi::Version {
	fn from(version: xenon_types::Version) -> Self {
		Self { major: version.major, minor: version.minor, build: version.build, revision: version.revision }
	}
}

impl From<xex2::header::CompressionType> for ffi::CompressionType {
	fn from(compression: xex2::header::CompressionType) -> Self {
		use xex2::header::CompressionType;
		match compression {
			CompressionType::None => Self::Uncompressed,
			CompressionType::Basic => Self::Basic,
			CompressionType::Normal => Self::Normal,
			CompressionType::Delta => Self::Delta,
		}
	}
}

impl From<xex2::header::EncryptionType> for ffi::EncryptionType {
	fn from(encryption: xex2::header::EncryptionType) -> Self {
		use xex2::header::EncryptionType;
		match encryption {
			EncryptionType::None => Self::Unencrypted,
			EncryptionType::Normal => Self::Normal,
		}
	}
}

impl From<xex2::writer::RemoveLimits> for ffi::RemoveLimits {
	fn from(limits: xex2::writer::RemoveLimits) -> Self {
		let xex2::writer::RemoveLimits {
			media,
			region,
			bounding_path,
			device_id,
			console_id,
			dates,
			keyvault_privileges,
			signed_keyvault_only,
			library_versions,
			zero_media_id,
			revocation_check,
		} = limits;
		Self {
			media,
			region,
			bounding_path,
			device_id,
			console_id,
			dates,
			keyvault_privileges,
			signed_keyvault_only,
			library_versions,
			zero_media_id,
			revocation_check,
		}
	}
}

impl From<ffi::RemoveLimits> for xex2::writer::RemoveLimits {
	fn from(limits: ffi::RemoveLimits) -> Self {
		let ffi::RemoveLimits {
			media,
			region,
			bounding_path,
			device_id,
			console_id,
			dates,
			keyvault_privileges,
			signed_keyvault_only,
			library_versions,
			zero_media_id,
			revocation_check,
		} = limits;
		Self {
			media,
			region,
			bounding_path,
			device_id,
			console_id,
			dates,
			keyvault_privileges,
			signed_keyvault_only,
			library_versions,
			zero_media_id,
			revocation_check,
		}
	}
}
