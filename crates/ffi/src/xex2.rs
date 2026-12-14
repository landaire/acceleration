//! Bridge over the `xex2` crate, in the root namespace.

use crate::common::ffi::Error;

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
	use std::sync::OnceLock;
	use xenon_types::VirtualAddress;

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

	/// The `TlsInfo` optional header.
	pub struct TlsInfo {
		pub slot_count: u32,
		pub raw_data_address: u32,
		pub data_size: u32,
		pub raw_data_size: u32,
	}

	/// The `PageHeapSizeAndFlags` optional header.
	pub struct PageHeapOptions {
		pub size: u32,
		pub flags: u32,
	}

	/// A rating board of the `GameRatings` optional header.
	pub enum RatingBoard {
		Esrb,
		Pegi,
		/// Finland.
		PegiFi,
		/// Portugal.
		PegiPt,
		Bbfc,
		Cero,
		Usk,
		OflcAu,
		OflcNz,
	}

	/// The `GameRatings` optional header. Each field is the rating code of one board, `None`
	/// when the board did not rate the executable. The codes are board-specific.
	pub struct GameRatings {
		pub esrb: DiplomatOption<u8>,
		pub pegi: DiplomatOption<u8>,
		pub pegi_fi: DiplomatOption<u8>,
		pub pegi_pt: DiplomatOption<u8>,
		pub bbfc: DiplomatOption<u8>,
		pub cero: DiplomatOption<u8>,
		pub usk: DiplomatOption<u8>,
		pub oflc_au: DiplomatOption<u8>,
		pub oflc_nz: DiplomatOption<u8>,
		pub kmrb: DiplomatOption<u8>,
		pub brazil: DiplomatOption<u8>,
		pub fpb: DiplomatOption<u8>,
	}

	impl GameRatings {
		/// The name of the rating from `board`, such as `M` from the ESRB. `None` when the
		/// board did not rate the executable; a code without a known name gives `Unknown(0xNN)`.
		pub fn rating_name(self, board: RatingBoard, out: &mut DiplomatWrite) -> Option<()> {
			use xex2::opt::Rating;

			let code = match board {
				RatingBoard::Esrb => self.esrb,
				RatingBoard::Pegi => self.pegi,
				RatingBoard::PegiFi => self.pegi_fi,
				RatingBoard::PegiPt => self.pegi_pt,
				RatingBoard::Bbfc => self.bbfc,
				RatingBoard::Cero => self.cero,
				RatingBoard::Usk => self.usk,
				RatingBoard::OflcAu => self.oflc_au,
				RatingBoard::OflcNz => self.oflc_nz,
			}
			.into_option()?;
			let _ = match board {
				RatingBoard::Esrb => write!(out, "{}", Rating::<xex2::opt::EsrbRating>::from(code)),
				RatingBoard::Pegi | RatingBoard::PegiPt => {
					write!(out, "{}", Rating::<xex2::opt::PegiRating>::from(code))
				}
				RatingBoard::PegiFi => write!(out, "{}", Rating::<xex2::opt::PegiFiRating>::from(code)),
				RatingBoard::Bbfc => write!(out, "{}", Rating::<xex2::opt::BbfcRating>::from(code)),
				RatingBoard::Cero => write!(out, "{}", Rating::<xex2::opt::CeroRating>::from(code)),
				RatingBoard::Usk => write!(out, "{}", Rating::<xex2::opt::UskRating>::from(code)),
				RatingBoard::OflcAu => write!(out, "{}", Rating::<xex2::opt::OflcAuRating>::from(code)),
				RatingBoard::OflcNz => write!(out, "{}", Rating::<xex2::opt::OflcNzRating>::from(code)),
			};

			Some(())
		}
	}

	/// Restrictions [`Xex2::modify`] and [`Rebuilder::remove_limits`] remove.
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

	/// The console type whose keys sign an executable and wrap its file key.
	pub enum TargetMachine {
		Devkit,
		Retail,
	}

	pub enum TargetEncryption {
		Encrypted,
		Decrypted,
	}

	pub enum TargetCompression {
		Uncompressed,
		Basic,
		Normal,
	}

	/// LZX window sizes an executable can use.
	pub enum WindowSize {
		KB32,
		KB64,
		KB128,
		KB256,
		KB512,
		MB1,
		MB2,
	}

	/// The section type of a page descriptor, which sets the memory protection of its pages.
	pub enum SectionType {
		/// Executable, mapped read-only.
		Code,
		/// Read/write.
		Data,
		/// Read-only, not executable.
		ReadOnlyData,
		/// Any other value. `PageDescriptor.type_value` holds it.
		Other,
	}

	/// A parsed XEX2 executable. Keeps a copy of the input bytes.
	#[diplomat::opaque]
	pub struct Xex2 {
		pub(crate) parsed: xex2::Xex2,
		pub(crate) bytes: Arc<[u8]>,
		pub(crate) imports: Arc<[xex2::imports::ImportLibrary]>,
		pub(crate) resources: Arc<[xex2::opt::ResourceEntry]>,
		pub(crate) basefile: OnceLock<Vec<u8>>,
	}

	impl Xex2 {
		#[diplomat::attr(auto, named_constructor = "parse")]
		pub fn parse(bytes: &[u8]) -> Result<Box<Xex2>, Box<Error>> {
			Xex2::from_bytes(bytes.into())
		}

		/// Read and parse the file at `path`.
		#[diplomat::attr(auto, named_constructor = "open")]
		pub fn open(path: &str) -> Result<Box<Xex2>, Box<Error>> {
			let bytes = std::fs::read(path).map_err(|error| Error::boxed(format!("{path}: {error}")))?;

			Xex2::from_bytes(bytes.into())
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

		/// Virtual address of the export table, 0 when there is none.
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

		/// The keys of the optional headers, in ascending order.
		#[diplomat::attr(auto, getter)]
		pub fn optional_header_keys(&self) -> Box<U32List> {
			Box::new(U32List(self.parsed.header.optional_headers.keys().copied().collect()))
		}

		/// The value of the inline optional header `key`. `None` when the header is absent or
		/// stores data.
		pub fn optional_header_inline(&self, key: u32) -> Option<u32> {
			match self.parsed.header.optional_headers.get(&key)? {
				xex2::header::OptionalHeaderValue::Inline(value) => Some(*value),
				xex2::header::OptionalHeaderValue::Data(_) => None,
			}
		}

		/// The data of the optional header `key`, from its size word where it has one. `None`
		/// when the header is absent or inline.
		pub fn optional_header_data(&self, key: u32) -> Option<Box<Bytes>> {
			match self.parsed.header.optional_headers.get(&key)? {
				xex2::header::OptionalHeaderValue::Inline(_) => None,
				xex2::header::OptionalHeaderValue::Data(data) => Some(Bytes::boxed(data.as_slice())),
			}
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
			self.parsed.header.default_heap_size()
		}

		#[diplomat::attr(auto, getter)]
		pub fn default_fs_cache_size(&self) -> Option<u32> {
			self.parsed.header.default_fs_cache_size()
		}

		#[diplomat::attr(auto, getter)]
		pub fn title_workspace_size(&self) -> Option<u32> {
			self.parsed.header.title_workspace_size()
		}

		#[diplomat::attr(auto, getter)]
		pub fn additional_title_memory(&self) -> Option<u32> {
			self.parsed.header.additional_title_memory()
		}

		#[diplomat::attr(auto, getter)]
		pub fn page_heap_options(&self) -> Option<PageHeapOptions> {
			let options = self.parsed.header.page_heap_options()?;

			Some(PageHeapOptions { size: options.size, flags: options.flags })
		}

		/// `SystemFlags` bits, privileges 0 to 31.
		#[diplomat::attr(auto, getter)]
		pub fn system_flags(&self) -> Option<u32> {
			self.parsed.header.system_flags().map(|flags| flags.bits())
		}

		/// `Privileges` bits, privileges 32 to 63.
		#[diplomat::attr(auto, getter)]
		pub fn privileges(&self) -> Option<u32> {
			self.parsed.header.privileges().map(|flags| flags.bits())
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

		/// File name of the PE the executable was built from.
		#[diplomat::attr(auto, getter)]
		pub fn original_pe_name(&self, out: &mut DiplomatWrite) -> Option<()> {
			let name = self.parsed.header.original_pe_name()?;
			let _ = out.write_str(&name);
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

		/// The title ID of the execution info.
		#[diplomat::attr(auto, getter)]
		pub fn title_id(&self) -> Option<u32> {
			self.parsed.header.execution_info().map(|info| info.title_id.0)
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

		#[diplomat::attr(auto, getter)]
		pub fn tls_info(&self) -> Option<TlsInfo> {
			self.parsed.header.tls_info().map(Into::into)
		}

		#[diplomat::attr(auto, getter)]
		pub fn game_ratings(&self) -> Option<GameRatings> {
			let data = self.parsed.header.get_optional_data(xex2::header::OptionalHeaderKey::GameRatings)?;
			// `xex2::opt::GameRatings` keeps the codes of the nine named boards only as ratings.
			let codes = data.first_chunk::<12>()?.map(|code| DiplomatOption::from((code != 0xFF).then_some(code)));
			let [esrb, pegi, pegi_fi, pegi_pt, bbfc, cero, usk, oflc_au, oflc_nz, kmrb, brazil, fpb] = codes;

			Some(GameRatings { esrb, pegi, pegi_fi, pegi_pt, bbfc, cero, usk, oflc_au, oflc_nz, kmrb, brazil, fpb })
		}

		/// The 16-byte key of system link play.
		#[diplomat::attr(auto, getter)]
		pub fn lan_key(&self) -> Option<Box<Bytes>> {
			self.parsed.header.lan_key().map(Bytes::boxed)
		}

		/// The 20-byte ID of the storage device the executable is bound to.
		#[diplomat::attr(auto, getter)]
		pub fn device_id(&self) -> Option<Box<Bytes>> {
			self.parsed.header.device_id().map(|id| Bytes::boxed(id.0))
		}

		/// The image of the `Xbox360Logo` optional header.
		#[diplomat::attr(auto, getter)]
		pub fn xbox_360_logo(&self) -> Option<Box<Bytes>> {
			self.parsed.header.xbox_360_logo().map(Bytes::boxed)
		}

		/// Title IDs that share the executable's content.
		#[diplomat::attr(auto, getter)]
		pub fn alternate_title_ids(&self) -> Option<Box<U32List>> {
			self.parsed.header.alternate_title_ids().map(|ids| Box::new(U32List(ids.into())))
		}

		/// Media IDs of the discs of a multiple-disc title.
		#[diplomat::attr(auto, getter)]
		pub fn multidisc_media_ids(&self) -> Option<Box<U32List>> {
			let ids = self.parsed.header.multidisc_media_ids()?;

			Some(Box::new(U32List(ids.into_iter().map(u32::from_be_bytes).collect())))
		}

		#[diplomat::attr(auto, getter)]
		pub fn static_libraries(&self) -> Option<Box<StaticLibraries>> {
			self.parsed.header.static_libraries().map(|libraries| Box::new(StaticLibraries(libraries.into())))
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

		/// The decrypted and decompressed PE image, with the checks the console makes. The
		/// image is kept for the calls that read it.
		pub fn extract_basefile(&self) -> Result<Box<Bytes>, Box<Error>> {
			self.basefile().map(Bytes::boxed)
		}

		/// Each import record of each library, with the kind and ordinal the image stores at
		/// its address. Extracts the basefile.
		pub fn import_records(&self) -> Result<Box<ImportRecords>, Box<Error>> {
			let image = self.basefile()?;
			let load_address = self.load_address();
			let mut records = Vec::new();
			for (library_index, library) in self.imports.iter().enumerate() {
				for &address in &library.records {
					let record =
						xex2::imports::read_import_record(image, load_address, address).map_err(Error::report)?;
					records.push((library_index, record));
				}
			}

			Ok(Box::new(ImportRecords(records.into())))
		}

		/// The export table. `None` when ImageInfo records none. Extracts the basefile.
		pub fn export_table(&self) -> Result<Option<Box<ExportTable>>, Box<Error>> {
			let table = self.parsed.export_table(self.basefile()?).map_err(Error::report)?;

			Ok(table.map(|table| Box::new(ExportTable(Arc::new(table)))))
		}

		/// The page descriptors of the security info, with the address of each one's first page.
		pub fn page_descriptors(&self) -> Result<Box<PageDescriptors>, Box<Error>> {
			let security_info = &self.parsed.security_info;
			let slots = xex2::page_descriptors::descriptor_slots(
				&self.bytes,
				self.parsed.header.security_offset,
				security_info.page_descriptor_count,
			)
			.map_err(Error::report)?;
			let page_size: u32 = if security_info.image_info.image_flags.contains(xex2::opt::ImageFlags::SMALL_PAGES) {
				0x1000
			} else {
				0x1_0000
			};
			let mut address = security_info.image_info.load_address.0;
			let mut descriptors = Vec::with_capacity(slots.len());
			for slot in slots {
				descriptors.push((address, slot));
				address = address.wrapping_add(slot.page_count.wrapping_mul(page_size));
			}

			Ok(Box::new(PageDescriptors(descriptors.into())))
		}

		/// Run the checks the console makes before it loads the executable and report each
		/// result.
		pub fn verify(&self) -> Box<VerificationReport> {
			Box::new(VerificationReport::run(&self.parsed, &self.bytes))
		}

		/// A copy without the restrictions in `limits`, signed again.
		pub fn modify(&self, limits: RemoveLimits) -> Result<Box<Bytes>, Box<Error>> {
			// `xex2::Xex2::modify` consumes the parse, so it works on a new one.
			let parsed = xex2::Xex2::parse(&*self.bytes).map_err(Error::report)?;
			parsed.modify(&*self.bytes, &limits.into()).map(Bytes::boxed).map_err(Error::report)
		}

		/// Start a rebuild of this executable.
		pub fn rebuild(&self) -> Box<Rebuilder> {
			Box::new(Rebuilder { source: self.bytes.clone(), edits: Vec::new() })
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

	/// A list of 32-bit values.
	#[diplomat::opaque]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(location = "init_block", source = "opaque.def(\"__len__\", &xex2::U32List::len);")
	)]
	pub struct U32List(pub(crate) Arc<[u32]>);

	impl U32List {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<u32> {
			self.0.get(index).copied()
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<U32ListIter> {
			Box::new(U32ListIter { values: self.0.clone(), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	pub struct U32ListIter {
		values: Arc<[u32]>,
		next: usize,
	}

	impl U32ListIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<u32> {
			let value = self.values.get(self.next).copied()?;
			self.next += 1;
			Some(value)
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

		/// SHA-1 of the next library's entry, which chains the import table hash.
		#[diplomat::attr(auto, getter)]
		pub fn digest(&self) -> Box<Bytes> {
			Bytes::boxed(*self.library().digest)
		}

		/// The addresses of the import records: import address words and thunks.
		/// [`Xex2::import_records`] reads what each one imports.
		#[diplomat::attr(auto, getter)]
		pub fn records(&self) -> Box<U32List> {
			Box::new(U32List(self.library().records.as_slice().into()))
		}
	}

	/// What the image word at an import record holds.
	pub enum ImportRecordKind {
		/// An import address, which the loader replaces with the address of the export.
		Address,
		/// The first word of an import thunk.
		Thunk,
	}

	/// An import record read from the image.
	pub struct ImportRecord {
		/// Index of the library in [`Xex2::imports`].
		pub library_index: usize,
		pub address: u32,
		pub kind: ImportRecordKind,
		pub ordinal: u16,
	}

	#[diplomat::opaque]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(location = "init_block", source = "opaque.def(\"__len__\", &xex2::ImportRecords::len);")
	)]
	pub struct ImportRecords(pub(crate) Arc<[(usize, xex2::imports::ImportRecord)]>);

	impl ImportRecords {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<ImportRecord> {
			self.0.get(index).map(|&(library_index, record)| ImportRecord::new(library_index, record))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<ImportRecordIter> {
			Box::new(ImportRecordIter { records: self.0.clone(), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	pub struct ImportRecordIter {
		records: Arc<[(usize, xex2::imports::ImportRecord)]>,
		next: usize,
	}

	impl ImportRecordIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<ImportRecord> {
			let &(library_index, record) = self.records.get(self.next)?;
			self.next += 1;
			Some(ImportRecord::new(library_index, record))
		}
	}

	/// An export of the export table.
	pub struct Export {
		pub ordinal: u32,
		pub address: u32,
	}

	/// The export table of an image: the address of each export by ordinal.
	#[diplomat::opaque]
	pub struct ExportTable(pub(crate) Arc<xex2::exports::ExportTable>);

	impl ExportTable {
		/// The first ordinal of the table.
		#[diplomat::attr(auto, getter)]
		pub fn base_ordinal(&self) -> u32 {
			self.0.base_ordinal
		}

		/// The number of ordinals the table covers, including those without an export.
		#[diplomat::attr(auto, getter)]
		pub fn ordinal_count(&self) -> usize {
			self.0.addresses.len()
		}

		/// Address of the export of `ordinal`. `None` when the table has no export of it.
		pub fn address(&self, ordinal: u32) -> Option<u32> {
			self.0.address(ordinal).map(|address| address.0)
		}

		/// The exports, by ascending ordinal.
		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<ExportIter> {
			Box::new(ExportIter { table: self.0.clone(), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	pub struct ExportIter {
		table: Arc<xex2::exports::ExportTable>,
		next: usize,
	}

	impl ExportIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Export> {
			loop {
				let index = self.next;
				let address = *self.table.addresses.get(index)?;
				self.next += 1;
				if let Some(address) = address {
					// `ExportTable::parse` rejects tables whose ordinals pass `u32::MAX`.
					return Some(Export { ordinal: self.table.base_ordinal + index as u32, address: address.0 });
				}
			}
		}
	}

	/// A page descriptor of the security info.
	pub struct PageDescriptor {
		/// Virtual address of the first page.
		pub address: u32,
		pub page_count: u32,
		pub section_type: SectionType,
		/// The four-bit section type as stored.
		pub type_value: u8,
	}

	#[diplomat::opaque]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(location = "init_block", source = "opaque.def(\"__len__\", &xex2::PageDescriptors::len);")
	)]
	pub struct PageDescriptors(pub(crate) Arc<[(u32, xex2::page_descriptors::DescriptorSlot)]>);

	impl PageDescriptors {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<PageDescriptor> {
			self.0.get(index).map(|&(address, slot)| PageDescriptor::new(address, slot))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<PageDescriptorIter> {
			Box::new(PageDescriptorIter { descriptors: self.0.clone(), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	pub struct PageDescriptorIter {
		descriptors: Arc<[(u32, xex2::page_descriptors::DescriptorSlot)]>,
		next: usize,
	}

	impl PageDescriptorIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<PageDescriptor> {
			let &(address, slot) = self.descriptors.get(self.next)?;
			self.next += 1;
			Some(PageDescriptor::new(address, slot))
		}
	}

	/// The libraries of the `StaticLibraries` optional header.
	#[diplomat::opaque]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(location = "init_block", source = "opaque.def(\"__len__\", &xex2::StaticLibraries::len);")
	)]
	pub struct StaticLibraries(pub(crate) Arc<[xex2::opt::StaticLibrary]>);

	impl StaticLibraries {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<StaticLibrary>> {
			self.0.get(index).map(|library| Box::new(StaticLibrary(library.clone())))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<StaticLibraryIter> {
			Box::new(StaticLibraryIter { libraries: self.0.clone(), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	pub struct StaticLibraryIter {
		libraries: Arc<[xex2::opt::StaticLibrary]>,
		next: usize,
	}

	impl StaticLibraryIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<StaticLibrary>> {
			let library = self.libraries.get(self.next)?;
			self.next += 1;
			Some(Box::new(StaticLibrary(library.clone())))
		}
	}

	/// A library the executable was linked with.
	#[diplomat::opaque]
	pub struct StaticLibrary(pub(crate) xex2::opt::StaticLibrary);

	impl StaticLibrary {
		#[diplomat::attr(auto, getter)]
		pub fn name(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(&self.0.name);
		}

		#[diplomat::attr(auto, getter)]
		pub fn major(&self) -> u16 {
			self.0.major
		}

		#[diplomat::attr(auto, getter)]
		pub fn minor(&self) -> u16 {
			self.0.minor
		}

		#[diplomat::attr(auto, getter)]
		pub fn build(&self) -> u16 {
			self.0.build
		}

		#[diplomat::attr(auto, getter)]
		pub fn qfe(&self) -> u8 {
			self.0.qfe
		}

		/// Approval flags the linker records, as stored.
		#[diplomat::attr(auto, getter)]
		pub fn approval(&self) -> u8 {
			self.0.approval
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

	/// A check of [`Xex2::verify`].
	pub enum VerificationCheck {
		/// The header size is a 0x800-byte multiple from 0x800 to 0x10000 and the reserved
		/// header word is zero.
		FileLayout,
		/// The security info bounds, the RSA signature, the header hash, the image size
		/// alignment and the load address.
		Headers,
		/// The digest chain of the import libraries and the import table hash.
		ImportTable,
		/// The image data decrypts and decompresses, with the SHA-1 of every data block.
		ImageData,
		/// The page descriptor hash chain over the image.
		PageDescriptors,
	}

	pub enum CheckStatus {
		Passed,
		Failed,
		/// A check it depends on failed.
		NotRun,
	}

	/// The result of each check of [`Xex2::verify`].
	#[diplomat::opaque]
	pub struct VerificationReport {
		pub(crate) machine: Option<xex2::writer::TargetMachine>,
		pub(crate) results: [super::CheckResult; 5],
	}

	impl VerificationReport {
		/// The console type whose executable key verifies the signature. `None` when the
		/// header check failed.
		#[diplomat::attr(auto, getter)]
		pub fn machine(&self) -> Option<TargetMachine> {
			self.machine.map(Into::into)
		}

		/// True when every check passed.
		#[diplomat::attr(auto, getter)]
		pub fn passed(&self) -> bool {
			self.results.iter().all(|result| matches!(result, super::CheckResult::Passed))
		}

		pub fn status(&self, check: VerificationCheck) -> CheckStatus {
			match self.results[check as usize] {
				super::CheckResult::Passed => CheckStatus::Passed,
				super::CheckResult::Failed(_) => CheckStatus::Failed,
				super::CheckResult::NotRun => CheckStatus::NotRun,
			}
		}

		/// Why `check` failed. `None` unless it failed.
		pub fn failure(&self, check: VerificationCheck, out: &mut DiplomatWrite) -> Option<()> {
			let super::CheckResult::Failed(message) = &self.results[check as usize] else {
				return None;
			};
			let _ = out.write_str(message);
			Some(())
		}
	}

	/// Builds an executable around a PE image, signed with the development key. Without
	/// [`Xex2Builder::compress`] the image is stored in the Basic format.
	#[diplomat::opaque_mut]
	pub struct Xex2Builder {
		pub(crate) pe: Vec<u8>,
		pub(crate) edits: Vec<super::BuilderEdit>,
		pub(crate) imports: Vec<xex2::imports::ImportLibrary>,
		pub(crate) resources: Vec<xex2::opt::ResourceEntry>,
	}

	impl Xex2Builder {
		#[diplomat::attr(auto, constructor)]
		pub fn new(pe: &[u8]) -> Box<Xex2Builder> {
			Box::new(Xex2Builder { pe: pe.to_vec(), edits: Vec::new(), imports: Vec::new(), resources: Vec::new() })
		}

		pub fn set_title_id(&mut self, title_id: u32) {
			self.edits.push(Box::new(move |builder| builder.title_id(xenon_types::TitleId(title_id))));
		}

		/// The 32-bit media ID of the execution info.
		pub fn set_media_id(&mut self, media_id: u32) {
			self.edits.push(Box::new(move |builder| builder.media_id(xenon_types::MediaId(media_id))));
		}

		pub fn set_version(&mut self, version: Version) {
			let version = version.into();
			self.edits.push(Box::new(move |builder| builder.version(version)));
		}

		pub fn set_base_version(&mut self, version: Version) {
			let version = version.into();
			self.edits.push(Box::new(move |builder| builder.base_version(version)));
		}

		/// 0x82000000 unless set.
		pub fn set_load_address(&mut self, address: u32) {
			self.edits.push(Box::new(move |builder| builder.load_address(VirtualAddress(address))));
		}

		pub fn set_entry_point(&mut self, address: u32) {
			self.edits.push(Box::new(move |builder| builder.entry_point(VirtualAddress(address))));
		}

		/// `ModuleFlags` bits, `TITLE` unless set.
		pub fn set_module_flags(&mut self, flags: u32) {
			let flags = xex2::opt::ModuleFlags::from_bits_retain(flags);
			self.edits.push(Box::new(move |builder| builder.module_flags(flags)));
		}

		/// `ImageFlags` bits.
		pub fn set_image_flags(&mut self, flags: u32) {
			let flags = xex2::opt::ImageFlags::from_bits_retain(flags);
			self.edits.push(Box::new(move |builder| builder.image_flags(flags)));
		}

		/// Record the address of the export table, which must lie in code pages of the image.
		pub fn set_export_table(&mut self, address: u32) {
			self.edits.push(Box::new(move |builder| builder.export_table(VirtualAddress(address))));
		}

		pub fn set_tls_info(&mut self, tls: TlsInfo) {
			let tls = tls.into();
			self.edits.push(Box::new(move |builder| builder.tls_info(tls)));
		}

		/// Fails unless `path` is printable ASCII.
		pub fn set_bounding_path(&mut self, path: &str) -> Result<(), Box<Error>> {
			let path = xex2::builder::BoundingPath::new(path).map_err(Error::report)?;
			self.edits.push(Box::new(move |builder| builder.bounding_path(path.clone())));
			Ok(())
		}

		/// Name the `size` bytes of the image at `address`. Fails unless `name` is 1 to 8
		/// bytes without NUL.
		pub fn add_resource(&mut self, name: &str, address: u32, size: u32) -> Result<(), Box<Error>> {
			self.resources.push(super::resource_entry(name, address, size)?);
			Ok(())
		}

		/// Add an import library whose import records are at the addresses `records`. The
		/// builder computes the digests. [`Xex2Builder::build`] fails for an empty name, a name
		/// with NUL, or more than 65535 records.
		pub fn add_import_library(
			&mut self,
			name: &str,
			import_id: u32,
			version: Version,
			version_min: Version,
			records: &[u32],
		) {
			self.imports.push(xex2::imports::ImportLibrary {
				name: name.to_owned(),
				digest: xenon_types::Sha1Hash::ZERO,
				import_id,
				version: version.into(),
				version_min: version_min.into(),
				records: records.to_vec(),
			});
		}

		/// Store the image LZX-compressed (the Normal format).
		pub fn compress(&mut self, window: WindowSize) {
			let window = window.into();
			self.edits.push(Box::new(move |builder| builder.compress_with(window)));
		}

		/// Encrypt the image data with a file key wrapped for `machine`. The executable is
		/// signed with the development key for either machine.
		pub fn encrypt(&mut self, machine: TargetMachine) {
			let target = machine.into();
			self.edits.push(Box::new(move |builder| builder.encrypt(target)));
		}

		/// The executable.
		pub fn build(&self) -> Result<Box<Bytes>, Box<Error>> {
			let imports = self.imports.iter().map(super::copy_import_library).collect();
			let builder =
				xex2::builder::Xex2Builder::new(self.pe.clone()).imports(imports).resources(self.resources.clone());

			self.edits
				.iter()
				.fold(builder, |builder, edit| edit(builder))
				.build()
				.map(Bytes::boxed)
				.map_err(Error::report)
		}
	}

	/// Edits an executable. Calls are applied in order by [`Rebuilder::build`], so a later
	/// setting of a field replaces an earlier one.
	#[diplomat::opaque_mut]
	pub struct Rebuilder {
		pub(crate) source: Arc<[u8]>,
		pub(crate) edits: Vec<super::RebuildEdit>,
	}

	impl Rebuilder {
		pub fn target_encryption(&mut self, target: TargetEncryption) {
			let target = target.into();
			self.edits.push(Box::new(move |rebuilder| rebuilder.target_encryption(target)));
		}

		pub fn target_compression(&mut self, target: TargetCompression) {
			let target = target.into();
			self.edits.push(Box::new(move |rebuilder| rebuilder.target_compression(target)));
		}

		/// Wrap the file key for `target`. The executable is signed again with the development
		/// key for either machine.
		pub fn target_machine(&mut self, target: TargetMachine) {
			let target = target.into();
			self.edits.push(Box::new(move |rebuilder| rebuilder.target_machine(target)));
		}

		/// Replace the PE image. Regenerates the page descriptors and the image hash.
		pub fn replace_pe(&mut self, pe: &[u8]) {
			let pe = pe.to_vec();
			self.edits.push(Box::new(move |rebuilder| rebuilder.replace_pe(pe.clone())));
		}

		pub fn remove_limits(&mut self, limits: RemoveLimits) {
			let limits: xex2::writer::RemoveLimits = limits.into();
			self.edits.push(Box::new(move |rebuilder| rebuilder.remove_limits(limits.clone())));
		}

		/// `ModuleFlags` bits.
		pub fn set_module_flags(&mut self, flags: u32) {
			let flags = xex2::opt::ModuleFlags::from_bits_retain(flags);
			self.edits.push(Box::new(move |rebuilder| rebuilder.set_module_flags(flags)));
		}

		/// `ImageFlags` bits.
		pub fn set_image_flags(&mut self, flags: u32) {
			let flags = xex2::opt::ImageFlags::from_bits_retain(flags);
			self.edits.push(Box::new(move |rebuilder| rebuilder.set_image_flags(flags)));
		}

		/// Region mask.
		pub fn set_game_regions(&mut self, regions: u32) {
			self.edits.push(Box::new(move |rebuilder| rebuilder.set_game_regions(regions)));
		}

		/// `AllowedMediaTypes` bits.
		pub fn set_allowed_media(&mut self, media: u32) {
			let media = xex2::opt::AllowedMediaTypes::from_bits_retain(media);
			self.edits.push(Box::new(move |rebuilder| rebuilder.set_allowed_media(media)));
		}

		/// The 16-byte media ID of the image info.
		pub fn set_media_id(&mut self, media_id: &[u8]) -> Result<(), Box<Error>> {
			let media_id = super::fixed_bytes::<16>("media ID", media_id)?;
			self.edits.push(Box::new(move |rebuilder| rebuilder.set_media_id(media_id)));
			Ok(())
		}

		/// The 16-byte encrypted file key.
		pub fn set_file_key(&mut self, key: &[u8]) -> Result<(), Box<Error>> {
			let key = xenon_types::AesKey(super::fixed_bytes::<16>("file key", key)?);
			self.edits.push(Box::new(move |rebuilder| rebuilder.set_file_key(key)));
			Ok(())
		}

		pub fn set_load_address(&mut self, address: u32) {
			self.edits.push(Box::new(move |rebuilder| rebuilder.set_load_address(VirtualAddress(address))));
		}

		/// The validity window as FILETIME values.
		pub fn set_date_range(&mut self, not_before: u64, not_after: u64) {
			let range = xex2::writer::DateRangeEdit::from_filetimes(not_before, not_after);
			self.edits.push(Box::new(move |rebuilder| rebuilder.set_date_range(range)));
		}

		/// Fails unless `path` is printable ASCII.
		pub fn set_bounding_path(&mut self, path: &str) -> Result<(), Box<Error>> {
			let path = xex2::builder::BoundingPath::new(path).map_err(Error::report)?;
			self.edits.push(Box::new(move |rebuilder| rebuilder.set_bounding_path(path.clone())));
			Ok(())
		}

		/// Fails unless `name` is 1 to 8 bytes without NUL.
		pub fn add_resource(&mut self, name: &str, address: u32, size: u32) -> Result<(), Box<Error>> {
			let resource = super::resource_entry(name, address, size)?;
			self.edits.push(Box::new(move |rebuilder| rebuilder.add_resource(resource)));
			Ok(())
		}

		/// Repoint the resource `name` to `size` bytes at `address`.
		pub fn replace_resource(&mut self, name: &str, address: u32, size: u32) -> Result<(), Box<Error>> {
			let resource = super::resource_entry(name, address, size)?;
			self.edits.push(Box::new(move |rebuilder| rebuilder.replace_resource(resource)));
			Ok(())
		}

		/// Give the pages [`Rebuilder::replace_pe`] appends in `length` bytes from `address` the
		/// section type `section_type`: code, data or read-only data.
		pub fn page_type(&mut self, address: u32, length: u32, section_type: SectionType) -> Result<(), Box<Error>> {
			let section_type = match section_type {
				SectionType::Code => xex2::page_descriptors::SectionType::Code,
				SectionType::Data => xex2::page_descriptors::SectionType::Data,
				SectionType::ReadOnlyData => xex2::page_descriptors::SectionType::ReadOnlyData,
				SectionType::Other => {
					return Err(Error::boxed("a page type range is code, data or read-only data"));
				}
			};
			let range =
				xex2::page_descriptors::PageTypeRange { address: VirtualAddress(address), length, section_type };
			self.edits.push(Box::new(move |rebuilder| rebuilder.page_type(range)));
			Ok(())
		}

		/// Remove the optional header `key`.
		pub fn clear_optional_header(&mut self, key: u32) -> Result<(), Box<Error>> {
			let key = xex2::header::OptionalHeaderKey::from_u32(key)
				.ok_or_else(|| Error::boxed(format!("{key:#010x} is not an optional header key")))?;
			self.edits.push(Box::new(move |rebuilder| rebuilder.clear_optional_header(key)));
			Ok(())
		}

		/// Remove every import record of `ordinal` from the library `library`.
		pub fn drop_import(&mut self, library: &str, ordinal: u16) {
			let import = xex2::imports::ImportOrdinal { library: library.to_owned(), ordinal };
			self.edits.push(Box::new(move |rebuilder| rebuilder.drop_import(import.clone())));
		}

		/// The rebuilt executable.
		pub fn build(&self) -> Result<Box<Bytes>, Box<Error>> {
			let xex = xex2::Xex2::parse(&*self.source).map_err(Error::report)?;
			let rebuilder = self.edits.iter().fold(xex.rebuild(&self.source), |rebuilder, edit| edit(rebuilder));
			let mut out = Vec::new();
			rebuilder.write_to(&mut out).map_err(Error::report)?;

			Ok(Bytes::boxed(out))
		}
	}

	/// A byte range of a buffer.
	pub struct Span {
		pub offset: u32,
		pub size: u32,
	}

	/// A delta patch (XEXP file), which updates a base executable to a new version.
	#[diplomat::opaque]
	pub struct DeltaPatch {
		pub(crate) bytes: Vec<u8>,
		pub(crate) descriptor: xex2::delta::DeltaPatchDescriptor,
	}

	impl DeltaPatch {
		#[diplomat::attr(auto, named_constructor = "parse")]
		pub fn parse(bytes: &[u8]) -> Result<Box<DeltaPatch>, Box<Error>> {
			DeltaPatch::from_bytes(bytes.to_vec())
		}

		/// A development-signed patch that updates `base` to `target`.
		#[diplomat::attr(auto, named_constructor = "create")]
		pub fn create(base: &[u8], target: &[u8]) -> Result<Box<DeltaPatch>, Box<Error>> {
			DeltaPatch::from_bytes(xex2::delta::create_delta_patch(base, target).map_err(Error::report)?)
		}

		/// The patch file.
		#[diplomat::attr(auto, getter)]
		pub fn data(&self) -> Box<Bytes> {
			Bytes::boxed(self.bytes.as_slice())
		}

		/// Version of the patched module.
		#[diplomat::attr(auto, getter)]
		pub fn target_version(&self) -> Version {
			self.descriptor.target_version.into()
		}

		/// Version of the base module.
		#[diplomat::attr(auto, getter)]
		pub fn source_version(&self) -> Version {
			self.descriptor.source_version.into()
		}

		/// SHA-1 of the RSA signature of the base executable.
		#[diplomat::attr(auto, getter)]
		pub fn base_signature_digest(&self) -> Box<Bytes> {
			Bytes::boxed(*self.descriptor.base_signature_digest)
		}

		/// Session key of the base image data, encrypted with the patched module's.
		#[diplomat::attr(auto, getter)]
		pub fn base_image_key(&self) -> Box<Bytes> {
			Bytes::boxed(*self.descriptor.base_image_key)
		}

		/// Size of the patched headers.
		#[diplomat::attr(auto, getter)]
		pub fn target_header_size(&self) -> u32 {
			self.descriptor.target_header_size
		}

		/// Bytes of the base headers copied into the patched headers.
		#[diplomat::attr(auto, getter)]
		pub fn header_source(&self) -> Span {
			self.descriptor.header_source.into()
		}

		#[diplomat::attr(auto, getter)]
		pub fn header_target_offset(&self) -> u32 {
			self.descriptor.header_target_offset
		}

		/// Bytes of the base image loaded into the patched image.
		#[diplomat::attr(auto, getter)]
		pub fn image_source(&self) -> Span {
			self.descriptor.image_source.into()
		}

		#[diplomat::attr(auto, getter)]
		pub fn image_target_offset(&self) -> u32 {
			self.descriptor.image_target_offset
		}

		/// Apply the patch to the base executable `base` with the checks the console makes.
		pub fn apply(&self, base: &[u8]) -> Result<Box<PatchedModule>, Box<Error>> {
			let module = xex2::delta::apply_delta_patch(base, &self.bytes, xex2::delta::FILE_HEADER_LIMIT)
				.map_err(Error::report)?;

			Ok(Box::new(PatchedModule(module)))
		}
	}

	/// A module rebuilt from a base executable and a delta patch.
	#[diplomat::opaque]
	pub struct PatchedModule(pub(crate) xex2::delta::PatchedModule);

	impl PatchedModule {
		/// A patched module produced earlier, checked as [`DeltaPatch::apply`] checks its
		/// result.
		#[diplomat::attr(auto, named_constructor = "from_parts")]
		pub fn from_parts(headers: &[u8], image: &[u8]) -> Result<Box<PatchedModule>, Box<Error>> {
			let module =
				xex2::delta::PatchedModule::from_parts(headers.to_vec(), image.to_vec()).map_err(Error::report)?;

			Ok(Box::new(PatchedModule(module)))
		}

		/// The patched headers, signed by the patch author.
		#[diplomat::attr(auto, getter)]
		pub fn headers(&self) -> Box<Bytes> {
			Bytes::boxed(self.0.headers.as_slice())
		}

		/// The patched PE image (basefile).
		#[diplomat::attr(auto, getter)]
		pub fn image(&self) -> Box<Bytes> {
			Bytes::boxed(self.0.image.as_slice())
		}

		/// The console type whose keys sign and decrypt the patched module.
		#[diplomat::attr(auto, getter)]
		pub fn machine(&self) -> TargetMachine {
			self.0.machine.into()
		}

		/// The patched headers, parsed.
		pub fn xex(&self) -> Result<Box<Xex2>, Box<Error>> {
			Xex2::from_bytes(self.0.headers.as_slice().into())
		}

		/// A standalone executable of the patched module, its image stored under
		/// `compression` and signed with the development key.
		pub fn to_xex(&self, compression: TargetCompression) -> Result<Box<Bytes>, Box<Error>> {
			let module = xex2::delta::PatchedModule {
				headers: self.0.headers.clone(),
				image: self.0.image.clone(),
				machine: self.0.machine,
			};

			module.into_xex(compression.into()).map(Bytes::boxed).map_err(Error::report)
		}
	}

	/// A verified patch of an extracted image (`XEX2PAT` file).
	#[diplomat::opaque]
	pub struct ImagePatch(pub(crate) Vec<u8>);

	impl ImagePatch {
		#[diplomat::attr(auto, named_constructor = "parse")]
		pub fn parse(bytes: &[u8]) -> Result<Box<ImagePatch>, Box<Error>> {
			xex2::image_patch::ImagePatch::parse(bytes).map_err(Error::report)?;

			Ok(Box::new(ImagePatch(bytes.to_vec())))
		}

		/// Load address of the image the patch applies to.
		#[diplomat::attr(auto, getter)]
		pub fn image_base(&self) -> u32 {
			self.patch().image_base.0
		}

		/// Size of the image the patch applies to.
		#[diplomat::attr(auto, getter)]
		pub fn image_size(&self) -> u32 {
			self.patch().image_size
		}

		/// SHA-1 of the image the patch applies to.
		#[diplomat::attr(auto, getter)]
		pub fn source_hash(&self) -> Box<Bytes> {
			Bytes::boxed(*self.patch().source_hash)
		}

		#[diplomat::attr(auto, getter)]
		pub fn record_count(&self) -> usize {
			self.patch().records.len()
		}

		/// `image`, loaded at `load_address`, with the patch applied. Fails unless the image
		/// matches the base, size and SHA-1 of the patch.
		pub fn apply(&self, image: &[u8], load_address: u32) -> Result<Box<Bytes>, Box<Error>> {
			let mut image = image.to_vec();
			self.patch().apply(&mut image, VirtualAddress(load_address)).map_err(Error::report)?;

			Ok(Bytes::boxed(image))
		}
	}
}

type BuilderEdit = Box<dyn Fn(xex2::builder::Xex2Builder) -> xex2::builder::Xex2Builder>;

type RebuildEdit = Box<dyn for<'a> Fn(xex2::rebuild::Rebuilder<'a>) -> xex2::rebuild::Rebuilder<'a>>;

/// The outcome of one check of a [`ffi::VerificationReport`].
pub(crate) enum CheckResult {
	Passed,
	Failed(String),
	NotRun,
}

impl CheckResult {
	/// The message of the error itself, without the locations the report records.
	fn failed(error: &xex2::error::Report) -> Self {
		Self::Failed(error.current_context().to_string())
	}
}

impl From<xex2::error::Result<()>> for CheckResult {
	fn from(result: xex2::error::Result<()>) -> Self {
		match result {
			Ok(()) => Self::Passed,
			Err(error) => Self::failed(&error),
		}
	}
}

impl ffi::VerificationReport {
	fn run(xex: &xex2::Xex2, source: &[u8]) -> Self {
		let file_layout = xex2::hashes::check_file_layout(source, xex).into();
		let (machine, headers) = match xex2::hashes::verify_headers(source, xex) {
			Ok(machine) => (Some(machine), CheckResult::Passed),
			Err(error) => (None, CheckResult::failed(&error)),
		};
		let import_table = xex2::hashes::verify_import_table(xex).into();

		// The image key is wrapped with the master key of the machine the signature names.
		let (image_data, page_descriptors) = match machine {
			None => (CheckResult::NotRun, CheckResult::NotRun),
			Some(machine) => match xex.extract_basefile_unchecked(source, machine) {
				Err(error) => (CheckResult::failed(&error), CheckResult::NotRun),
				Ok(image) => (
					CheckResult::Passed,
					xex2::page_descriptors::verify_chain(&image, &xex.header, &xex.security_info, source).into(),
				),
			},
		};

		Self { machine, results: [file_layout, headers, import_table, image_data, page_descriptors] }
	}
}

impl ffi::Xex2 {
	fn from_bytes(bytes: std::sync::Arc<[u8]>) -> Result<Box<Self>, Box<Error>> {
		let parsed = xex2::Xex2::parse(&*bytes).map_err(Error::report)?;
		let imports = parsed.header.import_table().map(|table| table.libraries).unwrap_or_default();
		let resources = parsed.header.resource_info().map(|info| info.resources).unwrap_or_default();

		Ok(Box::new(Self {
			parsed,
			bytes,
			imports: imports.into(),
			resources: resources.into(),
			basefile: std::sync::OnceLock::new(),
		}))
	}

	fn basefile(&self) -> Result<&[u8], Box<Error>> {
		if let Some(image) = self.basefile.get() {
			return Ok(image);
		}

		let image = self.parsed.extract_basefile(&*self.bytes).map_err(Error::report)?;

		Ok(self.basefile.get_or_init(|| image))
	}
}

impl ffi::ImportLibrary {
	fn library(&self) -> &xex2::imports::ImportLibrary {
		&self.libraries[self.index]
	}
}

impl ffi::ImportRecord {
	fn new(library_index: usize, record: xex2::imports::ImportRecord) -> Self {
		let kind = match record.kind {
			xex2::imports::ImportRecordKind::Address => ffi::ImportRecordKind::Address,
			xex2::imports::ImportRecordKind::Thunk => ffi::ImportRecordKind::Thunk,
		};

		Self { library_index, address: record.address, kind, ordinal: record.ordinal }
	}
}

impl ffi::PageDescriptor {
	fn new(address: u32, slot: xex2::page_descriptors::DescriptorSlot) -> Self {
		use xex2::page_descriptors::SectionType;

		let section_type = match slot.section_type {
			SectionType::Code => ffi::SectionType::Code,
			SectionType::Data => ffi::SectionType::Data,
			SectionType::ReadOnlyData => ffi::SectionType::ReadOnlyData,
			SectionType::Other(_) => ffi::SectionType::Other,
		};

		Self { address, page_count: slot.page_count, section_type, type_value: slot.section_type.nibble() as u8 }
	}
}

impl ffi::Resource {
	fn entry(&self) -> &xex2::opt::ResourceEntry {
		&self.resources[self.index]
	}
}

impl ffi::DeltaPatch {
	fn from_bytes(bytes: Vec<u8>) -> Result<Box<Self>, Box<Error>> {
		use xex2::header::OptionalHeaderKey;

		let xex = xex2::Xex2::parse(&bytes).map_err(Error::report)?;
		let data = xex.header.get_optional_data(OptionalHeaderKey::DeltaPatchDescriptor).ok_or_else(|| {
			Error::boxed(xex2::error::Xex2Error::MissingOptionalHeader(OptionalHeaderKey::DeltaPatchDescriptor as u32))
		})?;
		let descriptor = xex2::delta::DeltaPatchDescriptor::parse(data).map_err(Error::report)?;

		Ok(Box::new(Self { bytes, descriptor }))
	}
}

impl ffi::ImagePatch {
	fn patch(&self) -> xex2::image_patch::ImagePatch<'_> {
		xex2::image_patch::ImagePatch::parse(&self.0).expect("the constructor parsed the patch")
	}
}

/// `bytes` as an array of `N` bytes, or an error naming `field`.
fn fixed_bytes<const N: usize>(field: &str, bytes: &[u8]) -> Result<[u8; N], Box<Error>> {
	bytes.try_into().map_err(|_| Error::boxed(format!("the {field} is {N} bytes, not {}", bytes.len())))
}

fn resource_entry(name: &str, address: u32, size: u32) -> Result<xex2::opt::ResourceEntry, Box<Error>> {
	let name = xex2::opt::ResourceName::new(name).map_err(Error::report)?;

	Ok(xex2::opt::ResourceEntry { name, address: xenon_types::VirtualAddress(address), size })
}

/// `xex2::imports::ImportLibrary` is not `Clone`.
fn copy_import_library(library: &xex2::imports::ImportLibrary) -> xex2::imports::ImportLibrary {
	xex2::imports::ImportLibrary {
		name: library.name.clone(),
		digest: library.digest,
		import_id: library.import_id,
		version: library.version,
		version_min: library.version_min,
		records: library.records.clone(),
	}
}

impl From<xenon_types::Version> for ffi::Version {
	fn from(version: xenon_types::Version) -> Self {
		Self { major: version.major, minor: version.minor, build: version.build, revision: version.revision }
	}
}

impl From<ffi::Version> for xenon_types::Version {
	fn from(version: ffi::Version) -> Self {
		Self { major: version.major, minor: version.minor, build: version.build, revision: version.revision }
	}
}

impl From<xex2::opt::TlsInfo> for ffi::TlsInfo {
	fn from(tls: xex2::opt::TlsInfo) -> Self {
		let xex2::opt::TlsInfo { slot_count, raw_data_address, data_size, raw_data_size } = tls;
		Self { slot_count, raw_data_address, data_size, raw_data_size }
	}
}

impl From<ffi::TlsInfo> for xex2::opt::TlsInfo {
	fn from(tls: ffi::TlsInfo) -> Self {
		let ffi::TlsInfo { slot_count, raw_data_address, data_size, raw_data_size } = tls;
		Self { slot_count, raw_data_address, data_size, raw_data_size }
	}
}

impl From<xex2::delta::Span> for ffi::Span {
	fn from(span: xex2::delta::Span) -> Self {
		Self { offset: span.offset, size: span.size }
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

impl From<xex2::writer::TargetMachine> for ffi::TargetMachine {
	fn from(machine: xex2::writer::TargetMachine) -> Self {
		match machine {
			xex2::writer::TargetMachine::Devkit => Self::Devkit,
			xex2::writer::TargetMachine::Retail => Self::Retail,
		}
	}
}

impl From<ffi::TargetMachine> for xex2::writer::TargetMachine {
	fn from(machine: ffi::TargetMachine) -> Self {
		match machine {
			ffi::TargetMachine::Devkit => Self::Devkit,
			ffi::TargetMachine::Retail => Self::Retail,
		}
	}
}

impl From<ffi::TargetMachine> for xex2::builder::EncryptionTarget {
	fn from(machine: ffi::TargetMachine) -> Self {
		match machine {
			ffi::TargetMachine::Devkit => Self::Devkit,
			ffi::TargetMachine::Retail => Self::Retail,
		}
	}
}

impl From<ffi::TargetEncryption> for xex2::writer::TargetEncryption {
	fn from(encryption: ffi::TargetEncryption) -> Self {
		match encryption {
			ffi::TargetEncryption::Encrypted => Self::Encrypted,
			ffi::TargetEncryption::Decrypted => Self::Decrypted,
		}
	}
}

impl From<ffi::TargetCompression> for xex2::writer::TargetCompression {
	fn from(compression: ffi::TargetCompression) -> Self {
		match compression {
			ffi::TargetCompression::Uncompressed => Self::Uncompressed,
			ffi::TargetCompression::Basic => Self::Basic,
			ffi::TargetCompression::Normal => Self::Normal,
		}
	}
}

impl From<ffi::WindowSize> for lzxc::WindowSize {
	fn from(window: ffi::WindowSize) -> Self {
		match window {
			ffi::WindowSize::KB32 => Self::KB32,
			ffi::WindowSize::KB64 => Self::KB64,
			ffi::WindowSize::KB128 => Self::KB128,
			ffi::WindowSize::KB256 => Self::KB256,
			ffi::WindowSize::KB512 => Self::KB512,
			ffi::WindowSize::MB1 => Self::MB1,
			ffi::WindowSize::MB2 => Self::MB2,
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
