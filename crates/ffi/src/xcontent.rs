//! Bridge over the `xcontent`, `stfs` and `svod` crates, in the `xcontent` namespace: XContent
//! packages (CON, LIVE, PIRS) with an STFS volume, and SVOD packages such as Games on Demand.

// Diplomat iterators are `next` methods, and `len` backs `__len__` without a Python `is_empty`.
#[allow(clippy::len_without_is_empty, clippy::should_implement_trait)]
#[diplomat::bridge]
#[diplomat::abi_rename = "xex2_xcontent_{0}"]
pub mod ffi {
	use crate::common::ffi::Bytes;
	use crate::common::ffi::Error;
	use crate::xex2::ffi::Version;
	use diplomat_runtime::DiplomatOption;
	use diplomat_runtime::DiplomatWrite;
	use std::fmt::Write;
	use std::sync::Arc;

	/// The kind of signature a package carries, from its magic.
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub enum XContentSignatureKind {
		/// `CON `: signed with the key of a console, which its certificate names.
		Console,
		/// `LIVE`: signed by Microsoft for Xbox Live content.
		Live,
		/// `PIRS`: signed by Microsoft for content delivered offline.
		Pirs,
	}

	/// The content type of a package. The values are those the header stores.
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub enum XContentType {
		ArcadeGame = 0xD0000,
		AvatarAssetPack = 0x8000,
		AvatarItem = 0x9000,
		CacheFile = 0x40000,
		CommunityGame = 0x2000000,
		GameDemo = 0x80000,
		GameOnDemand = 0x7000,
		GamerPicture = 0x20000,
		GamerTitle = 0xA0000,
		GameTrailer = 0xC0000,
		GameVideo = 0x400000,
		InstalledGame = 0x4000,
		Installer = 0xB0000,
		IPTVPauseBuffer = 0x2000,
		LicenseStore = 0xF0000,
		MarketplaceContent = 2,
		Movie = 0x100000,
		MusicVideo = 0x300000,
		PodcastVideo = 0x500000,
		Profile = 0x10000,
		Publisher = 3,
		SavedGame = 1,
		StorageDownload = 0x50000,
		Theme = 0x30000,
		Video = 0x200000,
		ViralVideo = 0x600000,
		XboxDownload = 0x70000,
		XboxOriginalGame = 0x5000,
		XboxSavedGame = 0x60000,
		Xbox360Title = 0x1000,
		XNA = 0xE0000,
	}

	/// The file system a package stores.
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub enum XContentVolumeKind {
		Stfs,
		Svod,
		Fatx,
	}

	/// The languages of the display names and descriptions, in header order. The last three
	/// exist from metadata version 2 on.
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub enum XContentLocale {
		English,
		Japanese,
		German,
		French,
		Spanish,
		Italian,
		Korean,
		TraditionalChinese,
		Portuguese,
		SimplifiedChinese,
		Polish,
		Russian,
	}

	/// A time stamp of an STFS entry: local time, in two-second units.
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub struct XContentTimestamp {
		pub year: u16,
		pub month: u8,
		pub day: u8,
		pub hour: u8,
		pub minute: u8,
		pub second: u8,
	}

	/// The key set that verifies a LIVE or PIRS signature.
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub enum XContentKeySet {
		Devkit,
		Retail,
	}

	/// The check of a console certificate against the hypervisor key that signs it.
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub enum XContentCertificateStatus {
		Verified,
		Invalid,
	}

	/// The hypervisor key that signs a console certificate.
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub enum XContentCertificateKey {
		/// For recovery-generated certificates, which only devkits accept.
		Key3A,
		Key3C,
	}

	/// The check of a CON package signature against the key of its certificate.
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub enum XContentConsoleSignatureStatus {
		Verified,
		/// The signature does not match the signed bytes.
		Mismatch,
		/// The certificate's public key is not a usable RSA key.
		InvalidPublicKey,
	}

	/// What checking the header found. A LIVE or PIRS signature sets `strong_key_set`; a CON
	/// signature sets the certificate and console signature fields.
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub struct XContentSignatureCheck {
		/// The signature and the content ID verified.
		pub verified: bool,
		/// The content ID is the SHA-1 of the metadata. The signature covers the content ID, not
		/// the metadata.
		pub content_id_verified: bool,
		/// The key set that verifies a LIVE or PIRS signature; `None` when no key verifies it.
		pub strong_key_set: DiplomatOption<XContentKeySet>,
		pub certificate: DiplomatOption<XContentCertificateStatus>,
		pub certificate_key: DiplomatOption<XContentCertificateKey>,
		pub console_signature: DiplomatOption<XContentConsoleSignatureStatus>,
	}

	/// A block of the hash tree of a volume.
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub enum XContentHashedBlock {
		DataBlock,
		/// An STFS hash table.
		HashTable,
		/// The hash block at the start of an SVOD data file, over its group hash blocks.
		TopHashBlock,
		/// The hash block of an SVOD group of data blocks.
		GroupHashBlock,
	}

	/// The key that signs the packages a commit writes, which also selects their kind.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub struct XContentSigner(pub(crate) xcontent::PackageSigner);

	impl XContentSigner {
		/// Signs CON packages with the console private key and certificate of a decrypted
		/// keyvault.
		#[diplomat::attr(auto, named_constructor = "console")]
		pub fn console(keyvault: &[u8]) -> Result<Box<XContentSigner>, Box<Error>> {
			use xcontent::xecrypt::ConsoleSigningKey;
			use xcontent::xecrypt::keyvault::KeyVault;

			let keyvault = KeyVault::parse(keyvault).map_err(super::failure)?;
			let key = ConsoleSigningKey::from_keyvault(&keyvault).map_err(super::failure)?;

			Ok(Box::new(XContentSigner(xcontent::PackageSigner::Console(Box::new(key)))))
		}

		/// Signs LIVE packages with the devkit LIVE key.
		#[diplomat::attr(auto, named_constructor = "devkit_live")]
		pub fn devkit_live() -> Box<XContentSigner> {
			Box::new(XContentSigner(xcontent::PackageSigner::Live(super::devkit_key())))
		}

		/// Signs PIRS packages with the devkit PIRS key.
		#[diplomat::attr(auto, named_constructor = "devkit_pirs")]
		pub fn devkit_pirs() -> Box<XContentSigner> {
			Box::new(XContentSigner(xcontent::PackageSigner::Pirs(super::devkit_key())))
		}

		/// Signs LIVE packages with `private_key`, an `XECRYPT_RSAPRV_2048` key.
		#[diplomat::attr(auto, named_constructor = "live")]
		pub fn live(private_key: &[u8]) -> Result<Box<XContentSigner>, Box<Error>> {
			let key = super::strong_key(private_key)?;

			Ok(Box::new(XContentSigner(xcontent::PackageSigner::Live(key))))
		}

		/// Signs PIRS packages with `private_key`, an `XECRYPT_RSAPRV_2048` key.
		#[diplomat::attr(auto, named_constructor = "pirs")]
		pub fn pirs(private_key: &[u8]) -> Result<Box<XContentSigner>, Box<Error>> {
			let key = super::strong_key(private_key)?;

			Ok(Box::new(XContentSigner(xcontent::PackageSigner::Pirs(key))))
		}

		#[diplomat::attr(auto, getter)]
		pub fn signature_kind(&self) -> XContentSignatureKind {
			self.0.signature_type().into()
		}
	}

	/// An XContent package: its header, and the files of its STFS or SVOD volume.
	///
	/// Changes to the header and the files are staged until [`XContentPackage::commit`] writes
	/// them. Header properties, listings and reads show the staged changes.
	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub struct XContentPackage {
		pub(crate) volume: super::Volume,
		/// The header, with staged changes.
		pub(crate) header: xcontent::XContentHeader,
	}

	impl XContentPackage {
		/// Opens the STFS package `bytes`. Commits change a copy, which `to_bytes` returns.
		#[diplomat::attr(auto, named_constructor = "from_bytes")]
		pub fn from_bytes(bytes: &[u8]) -> Result<Box<XContentPackage>, Box<Error>> {
			let storage = super::Storage::Memory(bytes.to_vec());
			let package = xcontent::Package::open_stfs(&storage).map_err(super::failure)?;

			Self::boxed(super::Volume::Stfs { package: package.into_writable(), storage })
		}

		/// Opens the package at `path`. An SVOD package reads its data files from the
		/// `<path>.data` directory, where a console keeps them. Commits write the package in
		/// place.
		#[diplomat::attr(auto, named_constructor = "open")]
		pub fn open(path: &str) -> Result<Box<XContentPackage>, Box<Error>> {
			Self::boxed(super::Volume::open(path)?)
		}

		/// Opens the SVOD package whose header file is `header_path` and whose data files,
		/// `Data0000`, `Data0001` and so on, are in `data_directory`. Commits write the package
		/// in place.
		#[diplomat::attr(auto, named_constructor = "open_svod")]
		pub fn open_svod(header_path: &str, data_directory: &str) -> Result<Box<XContentPackage>, Box<Error>> {
			Self::boxed(super::Volume::open_svod(
				std::path::Path::new(header_path),
				std::path::Path::new(data_directory),
			)?)
		}

		/// A new STFS package with no files, signed by `signer`, whose header holds the content
		/// type, the title ID and the English display name. Commits change it in memory, and
		/// `to_bytes` returns it.
		#[diplomat::attr(auto, named_constructor = "create")]
		pub fn create(
			content_type: XContentType,
			title_id: u32,
			display_name: &str,
			signer: &XContentSigner,
		) -> Result<Box<XContentPackage>, Box<Error>> {
			let required = xcontent::RequiredMetadata {
				content_type: content_type.into(),
				title_id: xenon_types::TitleId(title_id),
				display_name: display_name.to_owned(),
			};
			let package = xcontent::Package::new(&required).map_err(super::failure)?;
			// A new header has no magic, so it parses only once a commit signs it.
			let mut volume = super::Volume::Stfs { package, storage: super::Storage::Memory(Vec::new()) };
			volume.commit(&signer.0)?;

			Self::boxed(volume)
		}

		#[diplomat::attr(auto, getter)]
		pub fn signature_kind(&self) -> XContentSignatureKind {
			self.header.signature_type.into()
		}

		/// SHA-1 of the metadata, which names the package on a console.
		#[diplomat::attr(auto, getter)]
		pub fn content_id(&self) -> Box<Bytes> {
			Bytes::boxed(self.header.content_id.0)
		}

		/// Bytes of the header; the volume of an STFS package starts at the next 0x1000-byte
		/// boundary.
		#[diplomat::attr(auto, getter)]
		pub fn header_size(&self) -> u32 {
			self.header.header_size
		}

		#[diplomat::attr(auto, getter)]
		pub fn content_type(&self) -> XContentType {
			self.header.metadata.content_type.into()
		}

		#[diplomat::attr(auto, getter)]
		pub fn metadata_version(&self) -> u32 {
			self.header.metadata.metadata_version
		}

		/// Bytes of content the header records after itself.
		#[diplomat::attr(auto, getter)]
		pub fn content_size(&self) -> u64 {
			self.header.metadata.content_size
		}

		#[diplomat::attr(auto, getter)]
		pub fn media_id(&self) -> u32 {
			self.header.metadata.media_id.0
		}

		#[diplomat::attr(auto, getter)]
		pub fn version(&self) -> Version {
			self.header.metadata.version.into()
		}

		#[diplomat::attr(auto, getter)]
		pub fn base_version(&self) -> Version {
			self.header.metadata.base_version.into()
		}

		#[diplomat::attr(auto, getter)]
		pub fn title_id(&self) -> u32 {
			self.header.metadata.title_id.0
		}

		#[diplomat::attr(auto, getter)]
		pub fn platform(&self) -> u8 {
			self.header.metadata.platform
		}

		#[diplomat::attr(auto, getter)]
		pub fn executable_type(&self) -> u8 {
			self.header.metadata.executable_type
		}

		#[diplomat::attr(auto, getter)]
		pub fn disc_number(&self) -> u8 {
			self.header.metadata.disc_number
		}

		#[diplomat::attr(auto, getter)]
		pub fn disc_count(&self) -> u8 {
			self.header.metadata.disc_in_set
		}

		#[diplomat::attr(auto, getter)]
		pub fn savegame_id(&self) -> u32 {
			self.header.metadata.savegame_id.0
		}

		/// The 5-byte ID of the console that created the content.
		#[diplomat::attr(auto, getter)]
		pub fn console_id(&self) -> Box<Bytes> {
			Bytes::boxed(self.header.metadata.console_id.0)
		}

		/// XUID of the profile that created the content.
		#[diplomat::attr(auto, getter)]
		pub fn creator_xuid(&self) -> u64 {
			self.header.metadata.creator_xuid
		}

		/// The 20-byte ID of the storage device the content belongs to.
		#[diplomat::attr(auto, getter)]
		pub fn device_id(&self) -> Box<Bytes> {
			Bytes::boxed(self.header.metadata.device_id.0)
		}

		#[diplomat::attr(auto, getter)]
		pub fn transfer_flags(&self) -> u8 {
			self.header.metadata.transfer_flags
		}

		/// Data files of an SVOD package.
		#[diplomat::attr(auto, getter)]
		pub fn data_file_count(&self) -> u32 {
			self.header.metadata.data_file_count
		}

		/// Bytes of all data files of an SVOD package.
		#[diplomat::attr(auto, getter)]
		pub fn data_file_combined_size(&self) -> u64 {
			self.header.metadata.data_file_combined_size
		}

		#[diplomat::attr(auto, getter)]
		pub fn volume_kind(&self) -> XContentVolumeKind {
			self.header.metadata.volume_kind.into()
		}

		/// The display name in `locale`, `None` when the header has none.
		pub fn display_name(&self, locale: XContentLocale, out: &mut DiplomatWrite) -> Option<()> {
			super::write_present(&self.header.metadata.display_name[locale as usize], out)
		}

		/// The description in `locale`, `None` when the header has none.
		pub fn description(&self, locale: XContentLocale, out: &mut DiplomatWrite) -> Option<()> {
			super::write_present(&self.header.metadata.display_description[locale as usize], out)
		}

		#[diplomat::attr(auto, getter)]
		pub fn publisher_name(&self, out: &mut DiplomatWrite) -> Option<()> {
			super::write_present(&self.header.metadata.publisher_name, out)
		}

		#[diplomat::attr(auto, getter)]
		pub fn title_name(&self, out: &mut DiplomatWrite) -> Option<()> {
			super::write_present(&self.header.metadata.title_name, out)
		}

		/// The content's thumbnail, a PNG image.
		#[diplomat::attr(auto, getter)]
		pub fn thumbnail(&self) -> Option<Box<Bytes>> {
			let image = &self.header.metadata.thumbnail_image;
			(!image.is_empty()).then(|| Bytes::boxed(image.as_slice()))
		}

		/// The title's thumbnail, a PNG image.
		#[diplomat::attr(auto, getter)]
		pub fn title_thumbnail(&self) -> Option<Box<Bytes>> {
			let image = &self.header.metadata.title_image;
			(!image.is_empty()).then(|| Bytes::boxed(image.as_slice()))
		}

		/// Checks the header signature and content ID. Staged header changes leave the content
		/// ID unverified until a commit signs them.
		pub fn verify_signature(&self) -> Result<XContentSignatureCheck, Box<Error>> {
			use xcontent::xecrypt::XContentSignatureType;
			use xcontent::xecrypt::XContentVerification;

			let header = &self.header;
			let image = self.volume.header_image().as_bytes();
			let content_id_verified =
				svod::Sha1Digest::of(&image[header.end_of_header_offset..]).0 == header.content_id.0;
			let mut check = XContentSignatureCheck {
				verified: false,
				content_id_verified,
				strong_key_set: None.into(),
				certificate: None.into(),
				certificate_key: None.into(),
				console_signature: None.into(),
			};

			let digest = header.header_hash(image);
			match xcontent::xecrypt::verify_xcontent_signature(header.signature_type, &header.key_material, &digest) {
				Ok(XContentVerification::Strong(key_set)) => {
					check.verified = content_id_verified;
					check.strong_key_set = Some(XContentKeySet::from(key_set)).into();
				}
				Ok(XContentVerification::Console(console)) => {
					let (certificate, certificate_key) = super::certificate(console.certificate);
					check.verified = content_id_verified && console.is_verified();
					check.certificate = Some(certificate).into();
					check.certificate_key = Some(certificate_key).into();
					check.console_signature = Some(super::console_signature(console.signature)).into();
				}
				// No key verifies a LIVE or PIRS signature.
				Err(_) if header.signature_type != XContentSignatureType::Console => {}
				Err(error) => return Err(super::failure(error)),
			}

			Ok(check)
		}

		/// Checks the committed volume against its hash tree. A mismatch does not stop the check.
		pub fn verify_hashes(&self) -> Result<Box<XContentHashReport>, Box<Error>> {
			let report = match &self.volume {
				super::Volume::Stfs { package, storage } => super::check_stfs(&package.filesystem(), storage)?,
				super::Volume::Svod { package, data, .. } => super::check_svod(package.filesystem().layout(), data)?,
			};

			Ok(Box::new(report))
		}

		/// Every file and directory, each directory before its entries, with paths joined by
		/// `/`.
		pub fn entries(&self) -> Result<Box<XContentEntries>, Box<Error>> {
			let entries = match &self.volume {
				super::Volume::Stfs { package, .. } => super::stfs_entries(&package.filesystem())?,
				super::Volume::Svod { package, .. } => super::svod_entries(&package.filesystem()),
			};

			Ok(Box::new(XContentEntries(entries.into())))
		}

		/// The bytes of the file at `path`.
		pub fn read_file(&self, path: &str) -> Result<Box<Bytes>, Box<Error>> {
			let contents = match &self.volume {
				super::Volume::Stfs { package, storage } => {
					package.filesystem().read_file(storage, path).map_err(super::failure)?
				}
				super::Volume::Svod { package, data, .. } => {
					let mut contents = Vec::new();
					package.filesystem().read_file(data, path, &mut contents).map_err(super::failure)?;
					contents
				}
			};

			Ok(Bytes::boxed(contents))
		}

		/// Stages `contents` as the file at `path`, created or replaced.
		pub fn write_file(&mut self, path: &str, contents: &[u8]) -> Result<(), Box<Error>> {
			let contents = xenon_io::SharedBytes::from(contents.to_vec());
			match &mut self.volume {
				super::Volume::Stfs { package, .. } => {
					package.filesystem_mut().write_file(path, contents).map_err(super::failure)
				}
				super::Volume::Svod { package, .. } => {
					package.filesystem_mut().write_file(path, contents).map_err(super::failure)
				}
			}
		}

		/// Stages an empty directory at `path`, whose parent must exist.
		pub fn create_directory(&mut self, path: &str) -> Result<(), Box<Error>> {
			match &mut self.volume {
				super::Volume::Stfs { package, .. } => {
					package.filesystem_mut().create_dir(path).map_err(super::failure)
				}
				super::Volume::Svod { package, .. } => {
					package.filesystem_mut().create_dir(path).map_err(super::failure)
				}
			}
		}

		/// Stages the move of the file or directory at `from` to `to`.
		pub fn rename(&mut self, from: &str, to: &str) -> Result<(), Box<Error>> {
			match &mut self.volume {
				super::Volume::Stfs { package, .. } => {
					package.filesystem_mut().rename(from, to).map_err(super::failure)
				}
				super::Volume::Svod { package, .. } => {
					package.filesystem_mut().rename(from, to).map_err(super::failure)
				}
			}
		}

		/// Stages the removal of the file or empty directory at `path`.
		pub fn remove(&mut self, path: &str) -> Result<(), Box<Error>> {
			match &mut self.volume {
				super::Volume::Stfs { package, .. } => package.filesystem_mut().remove(path).map_err(super::failure),
				super::Volume::Svod { package, .. } => package.filesystem_mut().remove(path).map_err(super::failure),
			}
		}

		/// The time stamp of STFS entries that changes create or change. SVOD entries have no
		/// time stamps.
		pub fn set_time_stamp(&mut self, time: XContentTimestamp) -> Result<(), Box<Error>> {
			let super::Volume::Stfs { package, .. } = &mut self.volume else {
				return Err(Error::boxed("SVOD entries have no time stamps"));
			};
			let XContentTimestamp { year, month, day, hour, minute, second } = time;
			let Some(stamp) = stfs::StfsTimestamp::new(year, month, day, hour, minute, second) else {
				return Err(Error::boxed(format!(
					"{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} is not an STFS time stamp of 1980 to 2107"
				)));
			};
			package.filesystem_mut().set_time_stamp(Some(stamp));

			Ok(())
		}

		pub fn set_content_type(&mut self, content_type: XContentType) -> Result<(), Box<Error>> {
			self.edit_header(|header| {
				header.set_content_type(content_type.into());
				Ok(())
			})
		}

		pub fn set_title_id(&mut self, title_id: u32) -> Result<(), Box<Error>> {
			self.edit_header(|header| {
				header.set_title_id(xenon_types::TitleId(title_id));
				Ok(())
			})
		}

		pub fn set_media_id(&mut self, media_id: u32) -> Result<(), Box<Error>> {
			self.edit_header(|header| {
				header.set_media_id(xenon_types::MediaId(media_id));
				Ok(())
			})
		}

		pub fn set_version(&mut self, version: Version) -> Result<(), Box<Error>> {
			self.edit_header(|header| {
				header.set_version(super::version(version));
				Ok(())
			})
		}

		pub fn set_base_version(&mut self, version: Version) -> Result<(), Box<Error>> {
			self.edit_header(|header| {
				header.set_base_version(super::version(version));
				Ok(())
			})
		}

		pub fn set_savegame_id(&mut self, savegame_id: u32) -> Result<(), Box<Error>> {
			self.edit_header(|header| {
				header.set_savegame_id(xenon_types::SavegameId(savegame_id));
				Ok(())
			})
		}

		/// Sets the 5-byte console ID.
		pub fn set_console_id(&mut self, console_id: &[u8]) -> Result<(), Box<Error>> {
			let console_id = super::fixed("console ID", console_id)?;
			self.edit_header(|header| {
				header.set_console_id(xenon_types::ConsoleId(console_id));
				Ok(())
			})
		}

		pub fn set_creator_xuid(&mut self, xuid: u64) -> Result<(), Box<Error>> {
			self.edit_header(|header| {
				header.set_creator(xenon_types::ProfileId(xuid.to_be_bytes()));
				Ok(())
			})
		}

		/// Sets the 20-byte device ID.
		pub fn set_device_id(&mut self, device_id: &[u8]) -> Result<(), Box<Error>> {
			let device_id = super::fixed("device ID", device_id)?;
			self.edit_header(|header| {
				header.set_device_id(xenon_types::DeviceId(device_id));
				Ok(())
			})
		}

		pub fn set_transfer_flags(&mut self, flags: u8) -> Result<(), Box<Error>> {
			self.edit_header(|header| {
				header.set_transfer_flags(flags);
				Ok(())
			})
		}

		/// Sets the fields that name the disc a title runs from.
		pub fn set_disc(
			&mut self,
			platform: u8,
			executable_type: u8,
			disc_number: u8,
			disc_count: u8,
		) -> Result<(), Box<Error>> {
			self.edit_header(|header| {
				header.set_disc(xcontent::DiscInfo { platform, executable_type, disc_number, disc_count });
				Ok(())
			})
		}

		pub fn set_display_name(&mut self, locale: XContentLocale, name: &str) -> Result<(), Box<Error>> {
			self.edit_header(|header| header.set_display_name(locale.into(), name))
		}

		pub fn set_description(&mut self, locale: XContentLocale, description: &str) -> Result<(), Box<Error>> {
			self.edit_header(|header| header.set_description(locale.into(), description))
		}

		pub fn set_publisher_name(&mut self, name: &str) -> Result<(), Box<Error>> {
			self.edit_header(|header| header.set_publisher_name(name))
		}

		pub fn set_title_name(&mut self, name: &str) -> Result<(), Box<Error>> {
			self.edit_header(|header| header.set_title_name(name))
		}

		/// Sets the content's thumbnail, a PNG image.
		pub fn set_thumbnail(&mut self, image: &[u8]) -> Result<(), Box<Error>> {
			self.edit_header(|header| header.set_thumbnail(image))
		}

		/// Sets the title's thumbnail, a PNG image.
		pub fn set_title_thumbnail(&mut self, image: &[u8]) -> Result<(), Box<Error>> {
			self.edit_header(|header| header.set_title_thumbnail(image))
		}

		/// Writes the staged changes, rehashed, and the header signed by `signer`. A package
		/// opened from a path is written in place; only the bytes that change are written. An
		/// STFS volume takes the format of the signer: read-write for CON, read-only for LIVE
		/// and PIRS. An SVOD package must have one data file. A failed commit can leave the
		/// package partly written.
		pub fn commit(&mut self, signer: &XContentSigner) -> Result<(), Box<Error>> {
			self.volume.commit(&signer.0)?;
			self.header = self.volume.header_image().header().map_err(super::failure)?;

			Ok(())
		}

		/// The bytes of a package opened with `from_bytes`, with its commits; `None` for a
		/// package opened from a path.
		pub fn to_bytes(&self) -> Option<Box<Bytes>> {
			match &self.volume {
				super::Volume::Stfs { storage: super::Storage::Memory(bytes), .. } => {
					Some(Bytes::boxed(bytes.as_slice()))
				}
				super::Volume::Stfs { storage: super::Storage::File { .. }, .. } | super::Volume::Svod { .. } => None,
			}
		}
	}

	/// What checking a volume against its hash tree found.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub struct XContentHashReport {
		pub(crate) hash_blocks: u64,
		pub(crate) data_blocks: u64,
		pub(crate) mismatches: Arc<[super::Mismatch]>,
	}

	impl XContentHashReport {
		/// Hash tables or hash blocks checked.
		#[diplomat::attr(auto, getter)]
		pub fn hash_blocks_checked(&self) -> u64 {
			self.hash_blocks
		}

		/// Data blocks checked. Free STFS blocks have no recorded hash and are not checked.
		#[diplomat::attr(auto, getter)]
		pub fn data_blocks_checked(&self) -> u64 {
			self.data_blocks
		}

		/// No block mismatched.
		#[diplomat::attr(auto, getter)]
		pub fn is_intact(&self) -> bool {
			self.mismatches.is_empty()
		}

		/// The mismatched blocks, in the order found.
		#[diplomat::attr(auto, getter)]
		pub fn mismatches(&self) -> Box<XContentHashMismatches> {
			Box::new(XContentHashMismatches(self.mismatches.clone()))
		}
	}

	/// The mismatched blocks of a hash check.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xcontent")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(
			location = "init_block",
			source = "opaque.def(\"__len__\", &xex2::xcontent::XContentHashMismatches::len);"
		)
	)]
	pub struct XContentHashMismatches(pub(crate) Arc<[super::Mismatch]>);

	impl XContentHashMismatches {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<XContentHashMismatch>> {
			(index < self.0.len()).then(|| Box::new(XContentHashMismatch { mismatches: self.0.clone(), index }))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<XContentHashMismatchIter> {
			Box::new(XContentHashMismatchIter { mismatches: self.0.clone(), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub struct XContentHashMismatchIter {
		mismatches: Arc<[super::Mismatch]>,
		next: usize,
	}

	impl XContentHashMismatchIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<XContentHashMismatch>> {
			let index = self.next;
			(index < self.mismatches.len()).then(|| {
				self.next += 1;
				Box::new(XContentHashMismatch { mismatches: self.mismatches.clone(), index })
			})
		}
	}

	/// A block whose hash differs from the hash the hash tree records for it.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub struct XContentHashMismatch {
		pub(crate) mismatches: Arc<[super::Mismatch]>,
		pub(crate) index: usize,
	}

	impl XContentHashMismatch {
		#[diplomat::attr(auto, getter)]
		pub fn block(&self) -> XContentHashedBlock {
			self.mismatch().block
		}

		/// The number of the block: a data block number, an STFS hash table index counted
		/// across its level, an SVOD group number, or the data file of an SVOD top hash block.
		#[diplomat::attr(auto, getter)]
		pub fn number(&self) -> u64 {
			self.mismatch().number
		}

		/// The level of an STFS hash table, 0 for the tables over data blocks.
		#[diplomat::attr(auto, getter)]
		pub fn level(&self) -> Option<u8> {
			self.mismatch().level
		}

		/// The SVOD data file that holds the block.
		#[diplomat::attr(auto, getter)]
		pub fn data_file(&self) -> Option<u32> {
			self.mismatch().data_file
		}

		/// Offset of the block in the package, or in its SVOD data file.
		#[diplomat::attr(auto, getter)]
		pub fn offset(&self) -> u64 {
			self.mismatch().offset
		}

		/// The SHA-1 the hash tree records.
		#[diplomat::attr(auto, getter)]
		pub fn expected(&self) -> Box<Bytes> {
			Bytes::boxed(self.mismatch().expected)
		}

		/// The SHA-1 of the block.
		#[diplomat::attr(auto, getter)]
		pub fn actual(&self) -> Box<Bytes> {
			Bytes::boxed(self.mismatch().actual)
		}
	}

	/// The files and directories of a package.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xcontent")]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(
			location = "init_block",
			source = "opaque.def(\"__len__\", &xex2::xcontent::XContentEntries::len);"
		)
	)]
	pub struct XContentEntries(pub(crate) Arc<[super::EntryInfo]>);

	impl XContentEntries {
		pub fn len(&self) -> usize {
			self.0.len()
		}

		#[diplomat::attr(auto, indexer)]
		pub fn get(&self, index: usize) -> Option<Box<XContentEntry>> {
			(index < self.0.len()).then(|| Box::new(XContentEntry { entries: self.0.clone(), index }))
		}

		#[diplomat::attr(auto, iterable)]
		pub fn iter(&self) -> Box<XContentEntryIter> {
			Box::new(XContentEntryIter { entries: self.0.clone(), next: 0 })
		}
	}

	#[diplomat::opaque_mut]
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub struct XContentEntryIter {
		entries: Arc<[super::EntryInfo]>,
		next: usize,
	}

	impl XContentEntryIter {
		#[diplomat::attr(auto, iterator)]
		pub fn next(&mut self) -> Option<Box<XContentEntry>> {
			let index = self.next;
			(index < self.entries.len()).then(|| {
				self.next += 1;
				Box::new(XContentEntry { entries: self.entries.clone(), index })
			})
		}
	}

	/// A file or directory of a package.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xcontent")]
	pub struct XContentEntry {
		pub(crate) entries: Arc<[super::EntryInfo]>,
		pub(crate) index: usize,
	}

	impl XContentEntry {
		/// Path from the root, joined by `/`.
		#[diplomat::attr(auto, getter)]
		pub fn path(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(&self.entry().path);
		}

		/// Bytes of a file; 0 for a directory.
		#[diplomat::attr(auto, getter)]
		pub fn size(&self) -> u64 {
			self.entry().size
		}

		#[diplomat::attr(auto, getter)]
		pub fn is_directory(&self) -> bool {
			self.entry().directory
		}

		/// `None` for an SVOD entry, and for an STFS entry that records no time.
		#[diplomat::attr(auto, getter)]
		pub fn created(&self) -> Option<XContentTimestamp> {
			self.entry().created.and_then(super::timestamp)
		}

		/// `None` for an SVOD entry, and for an STFS entry that records no time.
		#[diplomat::attr(auto, getter)]
		pub fn modified(&self) -> Option<XContentTimestamp> {
			self.entry().modified.and_then(super::timestamp)
		}
	}
}

use std::borrow::Cow;
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::ops::Range;
use std::path::Path;
use std::path::PathBuf;

use stfs::StfsFileSystem;
use stfs::StfsTimestamp;
use svod::DataFileIndex;
use svod::HashTable;
use svod::Sha1Digest;
use svod::SingleDataFile;
use svod::SvodError;
use svod::SvodFileSystem;
use svod::SvodLayout;
use svod::layout::DataRun;
use xcontent::FileSystemKind;
use xcontent::HeaderImage;
use xcontent::Package;
use xcontent::ReadHeader;
use xcontent::Stfs;
use xcontent::Svod;
use xcontent::XContentError;
use xcontent::XboxFilesystem;
use xcontent::xecrypt;
use xenon_io::FileSource;
use xenon_io::MemorySource;
use xenon_io::ReadAt;
use xenon_io::access::ReadWrite;

use crate::common::ffi::Error;

/// Bytes of a package or archive, held in memory or read from a file.
pub(crate) enum Storage {
	Memory(Vec<u8>),
	File { path: PathBuf, source: FileSource },
}

impl Storage {
	pub(crate) fn open(path: &Path) -> Result<Self, Box<Error>> {
		let file = File::open(path).map_err(|error| io_failure(path, error))?;

		Ok(Self::File { path: path.to_owned(), source: FileSource::new(file) })
	}

	pub(crate) fn len(&self) -> Result<u64, Box<Error>> {
		match self {
			Self::Memory(bytes) => Ok(bytes.len() as u64),
			Self::File { path, source } => Ok(source.file().metadata().map_err(|error| io_failure(path, error))?.len()),
		}
	}
}

impl ReadAt for Storage {
	fn read_at(&self, _context: &(), range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		match self {
			Self::Memory(bytes) => {
				let start = usize::try_from(range.start).ok();
				let end = usize::try_from(range.end).ok();
				let Some(slice) = start.zip(end).and_then(|(start, end)| bytes.get(start..end)) else {
					return Err(io::Error::new(
						io::ErrorKind::UnexpectedEof,
						format!("range {range:#x?} exceeds the {:#x} bytes", bytes.len()),
					));
				};

				Ok(Cow::Borrowed(slice))
			}
			Self::File { source, .. } => Ok(Cow::Owned(source.read_range(range)?)),
		}
	}
}

/// The data files of an SVOD package, in index order.
pub(crate) struct DataFiles(Vec<FileSource>);

impl DataFiles {
	fn read_range(&self, file: DataFileIndex, range: Range<u64>) -> io::Result<Vec<u8>> {
		let Some(source) = usize::try_from(file.0).ok().and_then(|index| self.0.get(index)) else {
			return Err(io::Error::new(io::ErrorKind::NotFound, format!("data file {file} is not present")));
		};

		source.read_range(range)
	}
}

impl ReadAt<DataFileIndex> for DataFiles {
	fn read_at(&self, file: &DataFileIndex, range: Range<u64>) -> io::Result<impl AsRef<[u8]>> {
		self.read_range(*file, range)
	}
}

pub(crate) enum Volume {
	Stfs { package: Package<Stfs, ReadWrite>, storage: Storage },
	Svod { package: Package<Svod, ReadWrite>, header_path: PathBuf, data_directory: PathBuf, data: DataFiles },
}

impl Volume {
	fn open(path: &str) -> Result<Self, Box<Error>> {
		let path = Path::new(path);
		let storage = Storage::open(path)?;
		let image = xenon_io::drive(ReadHeader::new(), &storage).map_err(failure)?;

		match image.header().map_err(failure)?.metadata.volume_kind {
			FileSystemKind::Stfs => {
				let package = Package::open_stfs(&storage).map_err(failure)?;
				Ok(Self::Stfs { package: package.into_writable(), storage })
			}
			FileSystemKind::Svod => {
				let mut data_directory = path.as_os_str().to_owned();
				data_directory.push(".data");
				Self::open_svod(path, Path::new(&data_directory))
			}
			FileSystemKind::Fatx => Err(failure(XContentError::UnsupportedFilesystem { kind: FileSystemKind::Fatx })),
		}
	}

	fn open_svod(header_path: &Path, data_directory: &Path) -> Result<Self, Box<Error>> {
		let header = Storage::open(header_path)?;
		let image = xenon_io::drive(ReadHeader::new(), &header).map_err(failure)?;
		let parsed = xcontent::XContentPackage::parse(image.as_bytes()).map_err(failure)?;
		let XboxFilesystem::Svod(volume) = parsed.inner_file_system else {
			return Err(failure(XContentError::WrongVolume {
				expected: FileSystemKind::Svod,
				found: parsed.header.metadata.volume_kind,
			}));
		};
		let layout = SvodLayout::new(volume).map_err(failure)?;

		let mut files = Vec::new();
		for index in layout.data_files() {
			let path = data_directory.join(index.file_name());
			let file = File::open(&path).map_err(|error| io_failure(&path, error))?;
			let len = file.metadata().map_err(|error| io_failure(&path, error))?.len();
			if !layout.accepts_data_file_len(index, len) {
				return Err(failure(SvodError::DataFileLength {
					file: index,
					expected: layout.data_file_len(index),
					actual: len,
				}));
			}
			files.push(FileSource::new(file));
		}
		let data = DataFiles(files);
		let package = Package::open_svod(&header, &data).map_err(failure)?;

		Ok(Self::Svod {
			package: package.into_writable(),
			header_path: header_path.to_owned(),
			data_directory: data_directory.to_owned(),
			data,
		})
	}

	fn header_image(&self) -> &HeaderImage {
		match self {
			Self::Stfs { package, .. } => package.header(),
			Self::Svod { package, .. } => package.header(),
		}
	}

	fn header_image_mut(&mut self) -> &mut HeaderImage {
		match self {
			Self::Stfs { package, .. } => package.header_mut(),
			Self::Svod { package, .. } => package.header_mut(),
		}
	}

	fn commit(&mut self, signer: &xcontent::PackageSigner) -> Result<(), Box<Error>> {
		match self {
			Self::Stfs { package, storage: Storage::Memory(bytes) } => {
				let source = MemorySource::growable(std::mem::take(bytes));
				let committed = package.commit(&source, signer);
				*bytes = source.into_inner();
				committed.map_err(failure)?;
			}
			Self::Stfs { package, storage: Storage::File { path, .. } } => {
				let source = FileSource::new(open_read_write(path)?);
				package.commit(&source, signer).map_err(failure)?;
			}
			Self::Svod { package, header_path, data_directory, .. } => {
				let header = FileSource::new(open_read_write(header_path)?);
				let data_path = data_directory.join(DataFileIndex(0).file_name());
				let data = SingleDataFile(FileSource::new(open_read_write(&data_path)?));
				package.commit(&header, &data, signer).map_err(failure)?;
			}
		}

		Ok(())
	}
}

impl ffi::XContentPackage {
	fn boxed(volume: Volume) -> Result<Box<Self>, Box<Error>> {
		let header = volume.header_image().header().map_err(failure)?;

		Ok(Box::new(Self { volume, header }))
	}

	fn edit_header(
		&mut self,
		edit: impl FnOnce(&mut HeaderImage) -> Result<(), XContentError>,
	) -> Result<(), Box<Error>> {
		let image = self.volume.header_image_mut();
		edit(image).map_err(failure)?;
		self.header = image.header().map_err(failure)?;

		Ok(())
	}
}

impl ffi::XContentHashMismatch {
	fn mismatch(&self) -> &Mismatch {
		&self.mismatches[self.index]
	}
}

impl ffi::XContentEntry {
	fn entry(&self) -> &EntryInfo {
		&self.entries[self.index]
	}
}

/// A file or directory as a listing reports it.
pub(crate) struct EntryInfo {
	path: String,
	size: u64,
	directory: bool,
	created: Option<StfsTimestamp>,
	modified: Option<StfsTimestamp>,
}

pub(crate) struct Mismatch {
	block: ffi::XContentHashedBlock,
	number: u64,
	level: Option<u8>,
	data_file: Option<u32>,
	offset: u64,
	expected: [u8; 20],
	actual: [u8; 20],
}

/// The message of `error` followed by those of its sources.
pub(crate) fn failure(error: impl std::error::Error) -> Box<Error> {
	let mut message = error.to_string();
	let mut source = error.source();
	while let Some(cause) = source {
		let text = cause.to_string();
		// Some errors print their source in their own message.
		if !message.ends_with(&text) {
			message.push_str(": ");
			message.push_str(&text);
		}
		source = cause.source();
	}

	Error::boxed(message)
}

pub(crate) fn io_failure(path: &Path, error: io::Error) -> Box<Error> {
	Error::boxed(format!("{}: {error}", path.display()))
}

fn open_read_write(path: &Path) -> Result<File, Box<Error>> {
	OpenOptions::new().read(true).write(true).open(path).map_err(|error| io_failure(path, error))
}

fn devkit_key() -> xecrypt::StrongSigningKey {
	xecrypt::StrongSigningKey::builtin(xecrypt::ConsoleKind::Devkit)
}

fn strong_key(private_key: &[u8]) -> Result<xecrypt::StrongSigningKey, Box<Error>> {
	let Ok(bytes) = private_key.try_into() else {
		return Err(Error::boxed(format!(
			"{:#x} bytes is not an XECRYPT_RSAPRV_2048 key of {:#x} bytes",
			private_key.len(),
			xecrypt::signing::XECRYPT_RSAPRV_2048_SIZE
		)));
	};

	xecrypt::StrongSigningKey::from_xecrypt(bytes).map_err(failure)
}

/// `bytes` as the `N`-byte field `field`.
fn fixed<const N: usize>(field: &str, bytes: &[u8]) -> Result<[u8; N], Box<Error>> {
	bytes.try_into().map_err(|_| Error::boxed(format!("a {field} is {N} bytes, not {}", bytes.len())))
}

/// Writes `text`, or gives `None` for an empty string, which the header stores for an absent
/// one.
fn write_present(text: &str, out: &mut diplomat_runtime::DiplomatWrite) -> Option<()> {
	use std::fmt::Write;

	if text.is_empty() {
		return None;
	}
	let _ = out.write_str(text);

	Some(())
}

/// The fields of a FAT time stamp; `None` for zero, which records no time.
fn timestamp(stamp: StfsTimestamp) -> Option<ffi::XContentTimestamp> {
	let packed = stamp.0;
	if packed == 0 {
		return None;
	}

	Some(ffi::XContentTimestamp {
		year: 1980 + (packed >> 25) as u16,
		month: (packed >> 21 & 0xF) as u8,
		day: (packed >> 16 & 0x1F) as u8,
		hour: (packed >> 11 & 0x1F) as u8,
		minute: (packed >> 5 & 0x3F) as u8,
		second: (packed & 0x1F) as u8 * 2,
	})
}

fn version(version: crate::xex2::ffi::Version) -> xenon_types::Version {
	let crate::xex2::ffi::Version { major, minor, build, revision } = version;

	xenon_types::Version { major, minor, build, revision }
}

fn certificate(status: xecrypt::CertificateStatus) -> (ffi::XContentCertificateStatus, ffi::XContentCertificateKey) {
	let (status, key) = match status {
		xecrypt::CertificateStatus::Verified { key } => (ffi::XContentCertificateStatus::Verified, key),
		xecrypt::CertificateStatus::Invalid { key } => (ffi::XContentCertificateStatus::Invalid, key),
	};
	let key = match key {
		xecrypt::console::CertificateKey::Key3A => ffi::XContentCertificateKey::Key3A,
		xecrypt::console::CertificateKey::Key3C => ffi::XContentCertificateKey::Key3C,
	};

	(status, key)
}

fn console_signature(signature: Result<(), xecrypt::ConsoleSignatureError>) -> ffi::XContentConsoleSignatureStatus {
	match signature {
		Ok(()) => ffi::XContentConsoleSignatureStatus::Verified,
		Err(xecrypt::ConsoleSignatureError::Mismatch) => ffi::XContentConsoleSignatureStatus::Mismatch,
		Err(xecrypt::ConsoleSignatureError::InvalidPublicKey { .. }) => {
			ffi::XContentConsoleSignatureStatus::InvalidPublicKey
		}
	}
}

/// Every entry of an STFS volume, each directory before its entries.
fn stfs_entries(filesystem: &StfsFileSystem<ReadWrite>) -> Result<Vec<EntryInfo>, Box<Error>> {
	let mut entries = Vec::new();
	let mut pending = vec![String::new()];
	while let Some(directory) = pending.pop() {
		for name in filesystem.read_dir(&directory).map_err(failure)? {
			let path = match directory.is_empty() {
				true => name,
				false => format!("{directory}/{name}"),
			};
			let metadata = filesystem.metadata(&path).map_err(failure)?;
			let is_directory = metadata.kind == stfs::EntryKind::Directory;
			if is_directory {
				pending.push(path.clone());
			}
			entries.push(EntryInfo {
				path,
				size: metadata.len,
				directory: is_directory,
				created: Some(metadata.created),
				modified: Some(metadata.modified),
			});
		}
	}

	Ok(entries)
}

fn svod_entries(filesystem: &SvodFileSystem<ReadWrite>) -> Vec<EntryInfo> {
	filesystem
		.entries()
		.into_iter()
		.map(|entry| EntryInfo {
			directory: entry.is_directory(),
			path: entry.path,
			size: entry.len,
			created: None,
			modified: None,
		})
		.collect()
}

fn check_stfs(
	filesystem: &StfsFileSystem<ReadWrite>,
	storage: &Storage,
) -> Result<ffi::XContentHashReport, Box<Error>> {
	let (summary, mismatches) = filesystem.scan(storage).map_err(failure)?.into_parts();
	let mismatches = mismatches
		.into_iter()
		.map(|mismatch| {
			let (block, number, level) = match mismatch.hashed {
				stfs::HashedBlock::Data { block } => (ffi::XContentHashedBlock::DataBlock, block as u64, None),
				stfs::HashedBlock::Table { level, index } => {
					(ffi::XContentHashedBlock::HashTable, index as u64, Some(level as u8))
				}
			};
			Mismatch {
				block,
				number,
				level,
				data_file: None,
				offset: mismatch.address as u64,
				expected: mismatch.expected.0,
				actual: mismatch.actual.0,
			}
		})
		.collect();

	Ok(ffi::XContentHashReport {
		hash_blocks: summary.tables as u64,
		data_blocks: summary.data_blocks as u64,
		mismatches,
	})
}

/// Checks every block of an SVOD hash tree: the top hash block of each data file against the
/// root hash or the previous top hash block, each group hash block against its top hash block,
/// and each data block against its group hash block. A mismatched hash block is still used to
/// check the blocks below it, as a console would read them.
fn check_svod(layout: &SvodLayout, data: &DataFiles) -> Result<ffi::XContentHashReport, Box<Error>> {
	use svod::god::GROUP_SIZE;
	use svod::layout::BLOCK_SIZE;
	use svod::layout::HASHES_PER_BLOCK;
	use svod::layout::TOP_HASHES;

	let mut report = SvodCheck::default();

	let mut group_digests = Vec::with_capacity(layout.group_count() as usize);
	let mut expected = layout.root_hash();
	for file in layout.data_files() {
		let run = layout.top_hash_block_of(file);
		let top = read_run(data, &run)?;
		report.check(svod::HashedBlock::Top { file }, &run, expected, &top);

		let table = HashTable::parse(&top);
		let first = u64::from(file.0) * TOP_HASHES;
		let groups = (layout.group_count() - first).min(TOP_HASHES);
		group_digests.extend((0..groups).map(|group| table.entry(group)));
		expected = table.entry(TOP_HASHES);
	}

	for (group, expected) in (0..layout.group_count()).zip(group_digests) {
		let run = layout.group_hash_block(group);
		let hash_block = read_run(data, &run)?;
		report.check(svod::HashedBlock::Group { group }, &run, expected, &hash_block);

		let table = HashTable::parse(&hash_block);
		let start = group * GROUP_SIZE;
		let data_run = layout.run(start, GROUP_SIZE.min(layout.data_len() - start)).map_err(failure)?;
		let blocks = read_run(data, &data_run)?;
		for (index, block) in (0..).zip(blocks.chunks(BLOCK_SIZE as usize)) {
			let data_block = group * HASHES_PER_BLOCK + index;
			let run = layout.data_block_run(data_block);
			report.check(svod::HashedBlock::Data { data_block }, &run, table.entry(index), block);
		}
	}

	Ok(ffi::XContentHashReport {
		hash_blocks: report.hash_blocks,
		data_blocks: report.data_blocks,
		mismatches: report.mismatches.into(),
	})
}

#[derive(Default)]
struct SvodCheck {
	hash_blocks: u64,
	data_blocks: u64,
	mismatches: Vec<Mismatch>,
}

impl SvodCheck {
	fn check(&mut self, hashed: svod::HashedBlock, run: &DataRun, expected: Sha1Digest, bytes: &[u8]) {
		let (block, number) = match hashed {
			svod::HashedBlock::Top { file } => (ffi::XContentHashedBlock::TopHashBlock, u64::from(file.0)),
			svod::HashedBlock::Group { group } => (ffi::XContentHashedBlock::GroupHashBlock, group),
			svod::HashedBlock::Data { data_block } => (ffi::XContentHashedBlock::DataBlock, data_block),
		};
		match block {
			ffi::XContentHashedBlock::DataBlock => self.data_blocks += 1,
			_ => self.hash_blocks += 1,
		}

		let actual = Sha1Digest::of(bytes);
		if actual != expected {
			self.mismatches.push(Mismatch {
				block,
				number,
				level: None,
				data_file: Some(run.file.0),
				offset: run.range.start,
				expected: expected.0,
				actual: actual.0,
			});
		}
	}
}

fn read_run(data: &DataFiles, run: &DataRun) -> Result<Vec<u8>, Box<Error>> {
	data.read_range(run.file, run.range.clone())
		.map_err(|source| failure(SvodError::Read { file: run.file, range: run.range.clone(), source }))
}

impl From<xecrypt::XContentSignatureType> for ffi::XContentSignatureKind {
	fn from(kind: xecrypt::XContentSignatureType) -> Self {
		match kind {
			xecrypt::XContentSignatureType::Console => Self::Console,
			xecrypt::XContentSignatureType::Live => Self::Live,
			xecrypt::XContentSignatureType::Pirs => Self::Pirs,
		}
	}
}

impl From<xecrypt::ConsoleKind> for ffi::XContentKeySet {
	fn from(kind: xecrypt::ConsoleKind) -> Self {
		match kind {
			xecrypt::ConsoleKind::Devkit => Self::Devkit,
			xecrypt::ConsoleKind::Retail => Self::Retail,
		}
	}
}

impl From<FileSystemKind> for ffi::XContentVolumeKind {
	fn from(kind: FileSystemKind) -> Self {
		match kind {
			FileSystemKind::Stfs => Self::Stfs,
			FileSystemKind::Svod => Self::Svod,
			FileSystemKind::Fatx => Self::Fatx,
		}
	}
}

impl From<ffi::XContentLocale> for xcontent::Locale {
	fn from(locale: ffi::XContentLocale) -> Self {
		use ffi::XContentLocale;

		match locale {
			XContentLocale::English => Self::English,
			XContentLocale::Japanese => Self::Japanese,
			XContentLocale::German => Self::German,
			XContentLocale::French => Self::French,
			XContentLocale::Spanish => Self::Spanish,
			XContentLocale::Italian => Self::Italian,
			XContentLocale::Korean => Self::Korean,
			XContentLocale::TraditionalChinese => Self::TraditionalChinese,
			XContentLocale::Portuguese => Self::Portuguese,
			XContentLocale::SimplifiedChinese => Self::SimplifiedChinese,
			XContentLocale::Polish => Self::Polish,
			XContentLocale::Russian => Self::Russian,
		}
	}
}

/// Conversions between the content types of the bridge and of the crate, which share their
/// variant names.
macro_rules! content_types {
	($($name:ident),* $(,)?) => {
		impl From<xcontent::ContentType> for ffi::XContentType {
			fn from(content_type: xcontent::ContentType) -> Self {
				match content_type {
					$(xcontent::ContentType::$name => Self::$name,)*
				}
			}
		}

		impl From<ffi::XContentType> for xcontent::ContentType {
			fn from(content_type: ffi::XContentType) -> Self {
				match content_type {
					$(ffi::XContentType::$name => Self::$name,)*
				}
			}
		}
	};
}

content_types!(
	ArcadeGame,
	AvatarAssetPack,
	AvatarItem,
	CacheFile,
	CommunityGame,
	GameDemo,
	GameOnDemand,
	GamerPicture,
	GamerTitle,
	GameTrailer,
	GameVideo,
	InstalledGame,
	Installer,
	IPTVPauseBuffer,
	LicenseStore,
	MarketplaceContent,
	Movie,
	MusicVideo,
	PodcastVideo,
	Profile,
	Publisher,
	SavedGame,
	StorageDownload,
	Theme,
	Video,
	ViralVideo,
	XboxDownload,
	XboxOriginalGame,
	XboxSavedGame,
	Xbox360Title,
	XNA,
);
