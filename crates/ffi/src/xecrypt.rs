//! Bridge over the `xecrypt` crate, in the `xecrypt` namespace.

#[diplomat::bridge]
#[diplomat::abi_rename = "xex2_xecrypt_{0}"]
pub mod ffi {
	use crate::common::ffi::Bytes;
	use crate::common::ffi::Error;
	use diplomat_runtime::DiplomatOption;
	use diplomat_runtime::DiplomatWrite;
	use std::fmt::Write;

	use super::array;
	use super::console_kind;
	use super::console_revision;

	/// The console kind of a key set or a console certificate.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub enum ConsoleKind {
		Devkit,
		Retail,
	}

	/// The hardware revision a console certificate's part number names.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub enum ConsoleRevision {
		Xenon,
		Zephyr,
		Falcon,
		Jasper,
		Trinity,
		Corona,
		Winchester,
	}

	/// The hypervisor public key that signs a console certificate.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub enum CertificateKey {
		/// `XEKEYS_KEY_PUBLIC_KEY_3A`, for recovery-generated certificates; only devkits hold it.
		Key3A,
		Key3C,
	}

	/// What checking a certificate's own signature with its authority key found.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub struct CertificateStatus {
		pub key: CertificateKey,
		pub verified: bool,
	}

	/// What checking a console signature with the certificate's public key found.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub enum ConsoleSignatureStatus {
		Verified,
		/// The certificate's public key is not a usable RSA key.
		InvalidPublicKey,
		/// The signature does not match the signed bytes.
		Mismatch,
	}

	/// The checks of `XeKeysConsoleSignatureVerification` that need no console state. The console
	/// type comparison with the verifying console's certificate and the revocation list are not
	/// made.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub struct ConsoleSignatureVerification {
		pub certificate: CertificateStatus,
		pub signature: ConsoleSignatureStatus,
		/// Whether both the certificate and the signature verified.
		pub verified: bool,
	}

	/// The signature types of an XContent header.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub enum XContentSignatureType {
		/// `CON `: signed by the console's private key.
		Console,
		/// `LIVE`: signed by Microsoft's content servers.
		Live,
		/// `PIRS`: signed by Microsoft's build tools.
		Pirs,
	}

	/// The XContent signature types made with an RSA-2048 strong key.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub enum StrongSignatureKind {
		Live,
		Pirs,
	}

	/// What verifying an XContent header signature found.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub struct XContentVerification {
		/// Whether every check verified.
		pub verified: bool,
		/// The key set that verified a LIVE or PIRS signature; `None` for a CON signature.
		pub console_kind: DiplomatOption<ConsoleKind>,
		/// The checks of a CON signature; `None` for LIVE and PIRS.
		pub console: DiplomatOption<ConsoleSignatureVerification>,
	}

	/// The Xbox 360 RSA keys.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub enum RsaKeyKind {
		Executable,
		Pirs,
		Live,
		Console,
		Dashboard,
		Manufacturing,
		Dvdx2,
		Xsm3,
		XMacs,
	}

	/// A built-in Xbox 360 RSA key: one kind of key from the key set of a console kind.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub struct RsaKey {
		kind: xecrypt::RsaKeyKind,
		console_kind: xecrypt::ConsoleKind,
	}

	impl RsaKey {
		/// Raises when the public key of `kind` in the key set of `console_kind` is not known.
		#[diplomat::attr(auto, named_constructor = "builtin")]
		pub fn builtin(kind: RsaKeyKind, console_kind: ConsoleKind) -> Result<Box<RsaKey>, Box<Error>> {
			let (kind, console_kind) = (kind.into(), console_kind.into());
			xecrypt::RsaKeyKind::public_key(&kind, console_kind).map_err(Error::boxed)?;
			Ok(Box::new(RsaKey { kind, console_kind }))
		}

		/// Whether `signature`, stored least significant byte first, is a PKCS #1 v1.5 SHA-1
		/// signature of `digest`.
		pub fn verify(&self, signature: &[u8], digest: &[u8]) -> bool {
			self.kind.verify_signature(self.console_kind, signature, digest).is_ok()
		}

		/// Signs `digest` as XeCrypt stores signatures: PKCS #1 v1.5 with a SHA-1 DigestInfo,
		/// least significant byte first. Only the devkit Executable, PIRS and LIVE keys sign.
		pub fn sign(&self, digest: &[u8]) -> Result<Box<Bytes>, Box<Error>> {
			self.kind.sign(self.console_kind, digest).map(Bytes::boxed).map_err(Error::boxed)
		}

		/// The public key as a big-endian `XECRYPT_RSAPUB_2048`, the form XEX signature
		/// verification takes. Raises when the key is not 2048 bits.
		pub fn public_key_xecrypt(&self) -> Result<Box<Bytes>, Box<Error>> {
			let key = self.kind.public_key(self.console_kind).map_err(Error::boxed)?;
			xecrypt::xex_sig::xecrypt_public_key_bytes(&key)
				.map(Bytes::boxed)
				.ok_or_else(|| Error::boxed("the key is not an RSA-2048 key with a 32-bit exponent"))
		}
	}

	/// The salt of an XEX-style signature.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub enum XexSignatureSalt {
		/// `XBOX360XEX`, for a normal XEX header.
		Xex,
		/// `XBOXREVXEX`, for an XEX with image flag `0x80000000`.
		XexRevocation,
		/// `XBOX_ROM_4`, for the build 16547 development SD boot stage.
		ShadowbootSd,
		/// `XBOX360EXP`, for a hypervisor expansion package.
		Expansion,
	}

	/// A console's CPU key, the fuse key its keyvault is encrypted with.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub struct CpuKey(pub(crate) xecrypt::keyvault::CpuKey);

	impl CpuKey {
		/// Parses 32 hex digits; whitespace between them is ignored.
		#[diplomat::attr(auto, named_constructor = "parse")]
		pub fn parse(text: &str) -> Result<Box<CpuKey>, Box<Error>> {
			text.parse().map(|key| Box::new(CpuKey(key))).map_err(Error::boxed)
		}

		#[diplomat::attr(auto, named_constructor = "from_bytes")]
		pub fn from_bytes(bytes: &[u8]) -> Result<Box<CpuKey>, Box<Error>> {
			Ok(Box::new(CpuKey(xecrypt::keyvault::CpuKey(*array(bytes, "a CPU key")?))))
		}

		#[diplomat::attr(auto, getter)]
		pub fn bytes(&self) -> Box<Bytes> {
			Bytes::boxed(self.0.0)
		}

		/// The key as 32 uppercase hex digits.
		#[diplomat::attr(auto, stringifier)]
		pub fn hex(&self, out: &mut DiplomatWrite) {
			let _ = write!(out, "{}", self.0);
		}
	}

	/// How a decrypted keyvault file is laid out.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub enum KeyVaultLayout {
		/// The 0x4000 bytes the console stores: digest, confounder, data.
		Full,
		/// 0x3ff0 bytes: the full layout without its last 0x10 bytes.
		TruncatedTail,
		/// 0x3ff0 bytes: the full layout without the leading digest, as most tools dump it.
		WithoutDigest,
	}

	/// A field of the keyvault, for [`KeyVault::field`].
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub enum KeyVaultField {
		HmacDigest,
		Confounder,
		ManufacturingMode,
		AlternateKeyVault,
		RestrictedPrivilegesFlags,
		OddFeatures,
		OddAuthType,
		RestrictedHvextLoader,
		PolicyFlashSize,
		PolicyBuiltinUsbmuSize,
		RestrictedPrivileges,
		ConsoleSerialNumber,
		MoboSerialNumber,
		GameRegion,
		ConsoleObfuscationKey,
		KeyObfuscationKey,
		RoamableObfuscationKey,
		DvdKey,
		PrimaryActivationKey,
		SecondaryActivationKey,
		GlobalDevice2desKey1,
		GlobalDevice2desKey2,
		WirelessControllerMs2desKey1,
		WirelessControllerMs2desKey2,
		WiredWebcamMs2desKey,
		WiredControllerMs2desKey,
		MemoryUnitMs2desKey,
		OtherXsm3DeviceMs2desKey,
		WirelessController2desKey1,
		WirelessController2desKey2,
		WiredWebcam2desKey,
		WiredController2desKey,
		MemoryUnit2desKey,
		OtherXsm3Device2desKey,
		ConsolePrivateKey,
		XeikaPrivateKey,
		CardeaPrivateKey,
		ConsoleCertificate,
		XeikaCertificate,
		CardeaCertificate,
	}

	/// The configuration that starts the keyvault data.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub struct KeyVaultConfig {
		pub manufacturing_mode: u8,
		pub alternate_key_vault: u8,
		/// `PrivilegeRestrictionFlags` bits; 0x04 marks a development kit.
		pub restricted_privileges_flags: u8,
		pub odd_features: u16,
		pub odd_auth_type: u16,
		pub restricted_hvext_loader: u32,
		pub policy_flash_size: u32,
		pub policy_builtin_usbmu_size: u32,
		pub restricted_privileges: u64,
	}

	/// A decrypted keyvault. Keeps a copy of the input bytes.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub struct KeyVault {
		pub(crate) parsed: xecrypt::keyvault::KeyVault,
		pub(crate) data: Vec<u8>,
	}

	impl KeyVault {
		/// Parses a decrypted keyvault in any [`KeyVaultLayout`].
		#[diplomat::attr(auto, named_constructor = "parse")]
		pub fn parse(bytes: &[u8]) -> Result<Box<KeyVault>, Box<Error>> {
			let parsed = xecrypt::keyvault::KeyVault::parse(bytes).map_err(Error::boxed)?;
			Ok(Box::new(KeyVault { parsed, data: bytes.to_vec() }))
		}

		/// Decrypts the 0x4000-byte keyvault the console stores and parses it.
		#[diplomat::attr(auto, named_constructor = "decrypt")]
		pub fn decrypt(encrypted: &[u8], cpu_key: &CpuKey) -> Result<Box<KeyVault>, Box<Error>> {
			let data = xecrypt::keyvault::decrypt(encrypted, &cpu_key.0).map_err(Error::boxed)?;
			let parsed = xecrypt::keyvault::KeyVault::parse(data.as_slice()).map_err(Error::boxed)?;
			Ok(Box::new(KeyVault { parsed, data: data.to_vec() }))
		}

		#[diplomat::attr(auto, getter)]
		pub fn layout(&self) -> KeyVaultLayout {
			self.parsed.layout.into()
		}

		/// The decrypted keyvault in the full layout. A missing digest is zero, and so are the
		/// 0x10 bytes a truncated file lost.
		pub fn full_image(&self) -> Box<Bytes> {
			let image = xecrypt::keyvault::to_full_image(&self.data).expect("a parsed keyvault has a layout");
			Bytes::boxed(image.as_slice())
		}

		/// The keyvault encrypted for the console with `cpu_key`, digest included.
		pub fn encrypt(&self, cpu_key: &CpuKey) -> Box<Bytes> {
			let image = xecrypt::keyvault::to_full_image(&self.data).expect("a parsed keyvault has a layout");
			Bytes::boxed(xecrypt::keyvault::encrypt(&image, &cpu_key.0).as_slice())
		}

		/// The bytes of `field`; `None` when the layout lacks it. A field the truncated layout
		/// cuts short is clipped.
		pub fn field(&self, field: KeyVaultField) -> Option<Box<Bytes>> {
			let range = self.parsed.layout.field_range(field.into())?;
			Some(Bytes::boxed(&self.data[range]))
		}

		/// The HMAC-SHA1 digest that starts the full layout; `None` in the layout without it.
		#[diplomat::attr(auto, getter)]
		pub fn hmac_digest(&self) -> Option<Box<Bytes>> {
			self.parsed.header.hmac_sha_hash.map(Bytes::boxed)
		}

		#[diplomat::attr(auto, getter)]
		pub fn confounder(&self) -> Box<Bytes> {
			Bytes::boxed(self.parsed.header.confounder)
		}

		#[diplomat::attr(auto, getter)]
		pub fn config(&self) -> KeyVaultConfig {
			let config = &self.parsed.config;
			KeyVaultConfig {
				manufacturing_mode: config.manufacturing_mode,
				alternate_key_vault: config.alternate_key_vault,
				restricted_privileges_flags: config.restricted_privileges_flags.bits(),
				odd_features: config.odd_features.bits(),
				odd_auth_type: config.odd_authtype.bits(),
				restricted_hvext_loader: config.restricted_hvext_loader,
				policy_flash_size: config.policy_flash_size,
				policy_builtin_usbmu_size: config.policy_builtin_usbmu_size,
				restricted_privileges: config.restricted_privileges.bits(),
			}
		}

		#[diplomat::attr(auto, getter)]
		pub fn console_serial(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(self.parsed.console_serial());
		}

		#[diplomat::attr(auto, getter)]
		pub fn motherboard_serial(&self) -> Box<Bytes> {
			Bytes::boxed(self.parsed.keys.mobo_serial_number)
		}

		/// The area in the high byte and the sub-region bits in the low byte.
		#[diplomat::attr(auto, getter)]
		pub fn game_region(&self) -> u16 {
			self.parsed.game_region().0
		}

		/// The 5-byte console ID of the console certificate.
		#[diplomat::attr(auto, getter)]
		pub fn console_id(&self) -> Box<Bytes> {
			Bytes::boxed(self.parsed.console_id().0)
		}

		#[diplomat::attr(auto, getter)]
		pub fn dvd_key(&self) -> Box<Bytes> {
			Bytes::boxed(*self.parsed.dvd_key())
		}

		/// `None` when the certificate's console type names neither kind.
		#[diplomat::attr(auto, getter)]
		pub fn console_kind(&self) -> Option<ConsoleKind> {
			console_kind(self.parsed.console_type().kind())
		}

		/// `None` when the part number names no known revision.
		#[diplomat::attr(auto, getter)]
		pub fn revision(&self) -> Option<ConsoleRevision> {
			console_revision(self.parsed.revision())
		}

		#[diplomat::attr(auto, getter)]
		pub fn console_certificate(&self) -> Box<ConsoleCertificate> {
			Box::new(ConsoleCertificate(self.parsed.console_certificate.clone()))
		}

		/// The console private key paired with the console certificate, which signs CON headers.
		pub fn console_signing_key(&self) -> Result<Box<ConsoleSigningKey>, Box<Error>> {
			xecrypt::ConsoleSigningKey::from_keyvault(&self.parsed)
				.map(|key| Box::new(ConsoleSigningKey(key)))
				.map_err(Error::boxed)
		}
	}

	/// `XE_CONSOLE_CERTIFICATE`: a console's identity and RSA-1024 public key, signed by a
	/// hypervisor key.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub struct ConsoleCertificate(pub(crate) xecrypt::ConsoleCertificate);

	impl ConsoleCertificate {
		/// Parses the 0x1a8 bytes of a certificate.
		#[diplomat::attr(auto, named_constructor = "parse")]
		pub fn parse(bytes: &[u8]) -> Result<Box<ConsoleCertificate>, Box<Error>> {
			Ok(Box::new(ConsoleCertificate(xecrypt::ConsoleCertificate::parse(array(bytes, "a console certificate")?))))
		}

		/// The certificate as stored.
		pub fn to_bytes(&self) -> Box<Bytes> {
			Bytes::boxed(self.0.to_bytes())
		}

		/// The bytes the certificate's own signature covers.
		pub fn signed_bytes(&self) -> Box<Bytes> {
			Bytes::boxed(self.0.signed_bytes())
		}

		/// The size field, 0x1a8 in a well-formed certificate.
		#[diplomat::attr(auto, getter)]
		pub fn size(&self) -> u16 {
			self.0.cert_size
		}

		#[diplomat::attr(auto, getter)]
		pub fn console_id(&self) -> Box<Bytes> {
			Bytes::boxed(self.0.console_id.0)
		}

		/// The part number, padding trimmed and bytes that are not printable ASCII escaped.
		#[diplomat::attr(auto, getter)]
		pub fn part_number(&self, out: &mut DiplomatWrite) {
			let _ = write!(out, "{}", self.0.console_part_number);
		}

		/// The manufacturing date as stored, such as `12-13-05`.
		#[diplomat::attr(auto, getter)]
		pub fn manufacturing_date(&self, out: &mut DiplomatWrite) {
			let _ = write!(out, "{}", self.0.manufacturing_date);
		}

		#[diplomat::attr(auto, getter)]
		pub fn privileges(&self) -> u16 {
			self.0.privileges.bits()
		}

		/// The `ConsoleType` bits: the kind in bits 0-1, testkit in bit 30, recovery-generated in
		/// bit 31.
		#[diplomat::attr(auto, getter)]
		pub fn console_type(&self) -> u32 {
			self.0.console_type.0
		}

		/// `None` when the console type names neither kind.
		#[diplomat::attr(auto, getter)]
		pub fn console_kind(&self) -> Option<ConsoleKind> {
			console_kind(self.0.console_type.kind())
		}

		#[diplomat::attr(auto, getter)]
		pub fn is_testkit(&self) -> bool {
			self.0.console_type.is_testkit()
		}

		#[diplomat::attr(auto, getter)]
		pub fn is_recovery_generated(&self) -> bool {
			self.0.console_type.is_recovery_generated()
		}

		/// The hypervisor key the console type selects to sign the certificate.
		#[diplomat::attr(auto, getter)]
		pub fn certificate_key(&self) -> CertificateKey {
			self.0.console_type.certificate_key().into()
		}

		/// `None` when the part number names no known revision.
		#[diplomat::attr(auto, getter)]
		pub fn revision(&self) -> Option<ConsoleRevision> {
			console_revision(self.0.revision())
		}

		#[diplomat::attr(auto, getter)]
		pub fn public_exponent(&self) -> u32 {
			self.0.public_exponent
		}

		/// The modulus as XeCrypt stores it: 64-bit big-endian words, least significant first.
		#[diplomat::attr(auto, getter)]
		pub fn public_modulus(&self) -> Box<Bytes> {
			Bytes::boxed(self.0.public_modulus)
		}

		/// The RSA-2048 signature over [`ConsoleCertificate::signed_bytes`].
		#[diplomat::attr(auto, getter)]
		pub fn signature(&self) -> Box<Bytes> {
			Bytes::boxed(self.0.signature)
		}

		/// Checks the certificate's signature with the authority key its console type selects.
		pub fn verify(&self) -> CertificateStatus {
			self.0.verify().into()
		}

		/// A copy signed with the authority key its console type selects, as recovery does. Only
		/// recovery-generated certificates (key 0x3a, a devkit key) can be signed.
		pub fn signed(&self) -> Result<Box<ConsoleCertificate>, Box<Error>> {
			let mut certificate = self.0.clone();
			certificate.sign().map_err(Error::boxed)?;
			Ok(Box::new(ConsoleCertificate(certificate)))
		}
	}

	/// `XE_CONSOLE_SIGNATURE`: a console certificate and an RSA-1024 signature by the private
	/// key of the console it names.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub struct ConsoleSignature(pub(crate) xecrypt::ConsoleSignature);

	impl ConsoleSignature {
		/// Parses the 0x228 bytes of a console signature.
		#[diplomat::attr(auto, named_constructor = "parse")]
		pub fn parse(bytes: &[u8]) -> Result<Box<ConsoleSignature>, Box<Error>> {
			Ok(Box::new(ConsoleSignature(xecrypt::ConsoleSignature::parse(array(bytes, "a console signature")?))))
		}

		/// The console signature as stored.
		pub fn to_bytes(&self) -> Box<Bytes> {
			Bytes::boxed(self.0.to_bytes())
		}

		#[diplomat::attr(auto, getter)]
		pub fn certificate(&self) -> Box<ConsoleCertificate> {
			Box::new(ConsoleCertificate(self.0.certificate.clone()))
		}

		/// The 0x80-byte signature, least significant byte first.
		#[diplomat::attr(auto, getter)]
		pub fn signature(&self) -> Box<Bytes> {
			Bytes::boxed(self.0.signature)
		}

		/// Checks the certificate with its authority key and the signature over the SHA-1
		/// `digest` with the certificate's public key.
		pub fn verify(&self, digest: &[u8]) -> Result<ConsoleSignatureVerification, Box<Error>> {
			Ok(self.0.verify(array(digest, "a SHA-1 digest")?).into())
		}
	}

	/// A console's RSA-1024 private key with the certificate of its public key; signs CON
	/// headers.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub struct ConsoleSigningKey(pub(crate) xecrypt::ConsoleSigningKey);

	impl ConsoleSigningKey {
		#[diplomat::attr(auto, getter)]
		pub fn certificate(&self) -> Box<ConsoleCertificate> {
			Box::new(ConsoleCertificate(self.0.certificate().clone()))
		}

		/// Signs a SHA-1 header digest as `XeKeysConsolePrivateKeySign` does.
		pub fn sign(&self, digest: &[u8]) -> Result<Box<ConsoleSignature>, Box<Error>> {
			let signature = self.0.sign(array(digest, "a SHA-1 digest")?).map_err(Error::boxed)?;
			Ok(Box::new(ConsoleSignature(signature)))
		}
	}

	/// An RSA-2048 key that signs LIVE and PIRS headers.
	#[diplomat::opaque]
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub struct StrongSigningKey(pub(crate) xecrypt::StrongSigningKey);

	impl StrongSigningKey {
		/// The LIVE and PIRS keys of a console kind. Only the devkit keys are known, so the
		/// retail ones raise when they sign.
		#[diplomat::attr(auto, named_constructor = "builtin")]
		pub fn builtin(console_kind: ConsoleKind) -> Box<StrongSigningKey> {
			Box::new(StrongSigningKey(xecrypt::StrongSigningKey::builtin(console_kind.into())))
		}

		/// A key that signs both kinds from a 0x390-byte `XECRYPT_RSAPRV_2048`.
		#[diplomat::attr(auto, named_constructor = "from_xecrypt")]
		pub fn from_xecrypt(bytes: &[u8]) -> Result<Box<StrongSigningKey>, Box<Error>> {
			let key = xecrypt::StrongSigningKey::from_xecrypt(array(bytes, "an XECRYPT_RSAPRV_2048")?)
				.map_err(Error::boxed)?;
			Ok(Box::new(StrongSigningKey(key)))
		}

		/// Signs a SHA-1 header digest; the 0x100-byte signature is least significant byte first.
		pub fn sign(&self, kind: StrongSignatureKind, digest: &[u8]) -> Result<Box<Bytes>, Box<Error>> {
			let digest = array(digest, "a SHA-1 digest")?;
			self.0.sign(kind.into(), digest).map(Bytes::boxed).map_err(Error::boxed)
		}
	}

	/// SHA-1 of `data`.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn sha(data: &[u8]) -> Box<Bytes> {
		Bytes::boxed(xecrypt::symmetric::xe_crypt_sha(data))
	}

	/// HMAC-SHA1 of `data` with `key`.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn hmac_sha(key: &[u8], data: &[u8]) -> Box<Bytes> {
		Bytes::boxed(xecrypt::symmetric::xe_crypt_hmac_sha(key, data))
	}

	/// `data` encrypted or decrypted with RC4, which is its own inverse.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn rc4(key: &[u8], data: &[u8]) -> Result<Box<Bytes>, Box<Error>> {
		let mut stream =
			xecrypt::symmetric::Rc4::from_slice(key).ok_or_else(|| Error::boxed("an RC4 key has at least one byte"))?;
		let mut data = data.to_vec();
		stream.apply(&mut data);
		Ok(Bytes::boxed(data))
	}

	/// `XeCryptRotSumSha` of `data1` followed by `data2`, the digest XEX headers sign.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn rot_sum_sha(data1: &[u8], data2: &[u8]) -> Box<Bytes> {
		Bytes::boxed(xecrypt::symmetric::xe_crypt_rot_sum_sha(data1, data2))
	}

	/// AES-128-CBC encryption. Bytes after the last whole 16-byte block are not encrypted.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn aes_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Box<Bytes>, Box<Error>> {
		let (key, iv) = (array(key, "an AES-128 key")?, array(iv, "an AES IV")?);
		let mut data = data.to_vec();
		xecrypt::symmetric::xe_crypt_aes_cbc_encrypt(key, iv, &mut data);
		Ok(Bytes::boxed(data))
	}

	/// AES-128-CBC decryption. Bytes after the last whole 16-byte block are not decrypted.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Box<Bytes>, Box<Error>> {
		let (key, iv) = (array(key, "an AES-128 key")?, array(iv, "an AES IV")?);
		let mut data = data.to_vec();
		xecrypt::symmetric::xe_crypt_aes_cbc_decrypt(key, iv, &mut data);
		Ok(Bytes::boxed(data))
	}

	/// AES-128-ECB encryption of each 16-byte block. Bytes after the last whole block are not
	/// encrypted.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn aes_ecb_encrypt(key: &[u8], data: &[u8]) -> Result<Box<Bytes>, Box<Error>> {
		let key = array(key, "an AES-128 key")?;
		let mut data = data.to_vec();
		for block in data.as_chunks_mut::<16>().0 {
			xecrypt::symmetric::xe_crypt_aes_ecb_encrypt(key, block);
		}
		Ok(Bytes::boxed(data))
	}

	/// AES-128-ECB decryption of each 16-byte block. Bytes after the last whole block are not
	/// decrypted.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn aes_ecb_decrypt(key: &[u8], data: &[u8]) -> Result<Box<Bytes>, Box<Error>> {
		let key = array(key, "an AES-128 key")?;
		let mut data = data.to_vec();
		for block in data.as_chunks_mut::<16>().0 {
			xecrypt::symmetric::xe_crypt_aes_ecb_decrypt(key, block);
		}
		Ok(Bytes::boxed(data))
	}

	/// The 1BL key of the boot ROM. The CB or SB RC4 key is `hmac_sha(boot_rom_cb_key(),
	/// nonce)[:16]` with the 16-byte nonce at offset 0x10 of the boot loader.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn boot_rom_cb_key() -> Box<Bytes> {
		Bytes::boxed(xecrypt::symmetric::BOOT_ROM_CB_KEY)
	}

	/// Decrypts the 0x4000-byte keyvault the console stores. Raises when the digest shows the
	/// CPU key is not the console's. The result is in the full layout.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn decrypt_keyvault(encrypted: &[u8], cpu_key: &CpuKey) -> Result<Box<Bytes>, Box<Error>> {
		xecrypt::keyvault::decrypt(encrypted, &cpu_key.0)
			.map(|data| Bytes::boxed(data.as_slice()))
			.map_err(Error::boxed)
	}

	/// Encrypts a decrypted keyvault in any layout for the console with `cpu_key`, computing
	/// the digest.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn encrypt_keyvault(decrypted: &[u8], cpu_key: &CpuKey) -> Result<Box<Bytes>, Box<Error>> {
		let image = xecrypt::keyvault::to_full_image(decrypted).map_err(Error::boxed)?;
		Ok(Bytes::boxed(xecrypt::keyvault::encrypt(&image, &cpu_key.0).as_slice()))
	}

	/// The signature type of an XContent header magic: `CON `, `LIVE` or `PIRS`.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn xcontent_signature_type(magic: &[u8]) -> Option<XContentSignatureType> {
		xecrypt::XContentSignatureType::parse(magic.try_into().ok()?).map(Into::into)
	}

	/// The key set whose key verifies a 0x100-byte LIVE or PIRS header signature over the SHA-1
	/// `digest`; `None` when neither does.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn verify_xcontent_strong_signature(
		kind: StrongSignatureKind,
		signature: &[u8],
		digest: &[u8],
	) -> Result<DiplomatOption<ConsoleKind>, Box<Error>> {
		let signature: &[u8; xecrypt::RSA_2048_SIGNATURE_SIZE] = array(signature, "a strong signature")?;
		let digest: &[u8; xecrypt::SHA1_DIGEST_SIZE] = array(digest, "a SHA-1 digest")?;
		let kind = xecrypt::StrongSignatureKind::from(kind).into();
		Ok(xecrypt::verify_xcontent_strong_signature(kind, signature, digest).ok().map(ConsoleKind::from).into())
	}

	/// Verifies an XContent header signature from its 0x228 bytes of key material and the SHA-1
	/// `digest` of the signed bytes. Raises when no key verifies a LIVE or PIRS signature; a CON
	/// signature reports each check instead.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn verify_xcontent_signature(
		signature_type: XContentSignatureType,
		key_material: &[u8],
		digest: &[u8],
	) -> Result<XContentVerification, Box<Error>> {
		let key_material: &[u8; xecrypt::XCONTENT_KEY_MATERIAL_SIZE] = array(key_material, "XContent key material")?;
		let digest: &[u8; xecrypt::SHA1_DIGEST_SIZE] = array(digest, "a SHA-1 digest")?;
		let signature_type = signature_type.into();
		let mut cursor = std::io::Cursor::new(key_material.as_slice());
		let material = xecrypt::XContentKeyMaterial::parse(&mut cursor, signature_type).map_err(Error::boxed)?;
		let verification =
			xecrypt::verify_xcontent_signature(signature_type, &material, digest).map_err(Error::boxed)?;
		Ok(match verification {
			xecrypt::XContentVerification::Strong(console_kind) => XContentVerification {
				verified: true,
				console_kind: Some(ConsoleKind::from(console_kind)).into(),
				console: None.into(),
			},
			xecrypt::XContentVerification::Console(checks) => XContentVerification {
				verified: checks.is_verified(),
				console_kind: None.into(),
				console: Some(ConsoleSignatureVerification::from(checks)).into(),
			},
		})
	}

	/// Whether `signature`, a 0x100-byte XEX-style signature as `SecurityInfo` stores it, signs
	/// the RotSumSha `digest` with `salt` under `public_key`, a big-endian
	/// `XECRYPT_RSAPUB_2048`.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn verify_xex_signature(
		signature: &[u8],
		digest: &[u8],
		salt: XexSignatureSalt,
		public_key: &[u8],
	) -> Result<bool, Box<Error>> {
		let key = xecrypt::xex_sig::xecrypt_public_key(array(public_key, "an XECRYPT_RSAPUB_2048")?)
			.ok_or_else(super::invalid_public_key)?;
		Ok(xecrypt::xex_sig::verify(
			array(signature, "an XEX signature")?,
			array(digest, "a SHA-1 digest")?,
			salt.salt(),
			&key,
		))
	}

	/// [`verify_xex_signature`] as the console computes it, in the Montgomery domain
	/// (`XeCryptBnQwBeSigVerify`).
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn verify_xex_signature_as_console(
		signature: &[u8],
		digest: &[u8],
		salt: XexSignatureSalt,
		public_key: &[u8],
	) -> Result<bool, Box<Error>> {
		let key = xecrypt::xex_sig::xecrypt_public_key(array(public_key, "an XECRYPT_RSAPUB_2048")?)
			.ok_or_else(super::invalid_public_key)?;
		Ok(xecrypt::xex_sig::console_verify(
			array(signature, "an XEX signature")?,
			array(digest, "a SHA-1 digest")?,
			salt.salt(),
			&key,
		))
	}

	/// Whether `signature` signs a normal XEX `digest` with the devkit executable key.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn verify_xex_signature_devkit(signature: &[u8], digest: &[u8]) -> Result<bool, Box<Error>> {
		xecrypt::xex_sig::verify_devkit(array(signature, "an XEX signature")?, array(digest, "a SHA-1 digest")?)
			.map_err(Error::boxed)
	}

	/// Signs a RotSumSha `digest` with `salt` and the exponent-3 key of the big-endian primes
	/// `p` and `q`, as `SecurityInfo` stores the signature.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn sign_xex_signature(
		digest: &[u8],
		salt: XexSignatureSalt,
		p: &[u8],
		q: &[u8],
	) -> Result<Box<Bytes>, Box<Error>> {
		let key = xecrypt::xex_sig::private_key_from_pq(p, q)
			.ok_or_else(|| Error::boxed("the primes do not form an RSA key with exponent 3"))?;
		Ok(Bytes::boxed(xecrypt::xex_sig::sign(array(digest, "a SHA-1 digest")?, salt.salt(), &key)))
	}

	/// Signs a normal XEX `digest` with the devkit executable key.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn sign_xex_signature_devkit(digest: &[u8]) -> Result<Box<Bytes>, Box<Error>> {
		xecrypt::xex_sig::sign_devkit(array(digest, "a SHA-1 digest")?).map(Bytes::boxed).map_err(Error::boxed)
	}

	/// Signs a build 16547 development SD boot-stage `digest`.
	#[diplomat::attr(auto, namespace = "xecrypt")]
	pub fn sign_shadowboot_sd(digest: &[u8]) -> Result<Box<Bytes>, Box<Error>> {
		xecrypt::xex_sig::sign_shadowboot_sd(array(digest, "a SHA-1 digest")?).map(Bytes::boxed).map_err(Error::boxed)
	}
}

use crate::common::ffi::Error;

/// `bytes` as an array of `N`, or an error naming `what`.
fn array<'a, const N: usize>(bytes: &'a [u8], what: &str) -> Result<&'a [u8; N], Box<Error>> {
	bytes.try_into().map_err(|_| Error::boxed(format!("{what} is {N} bytes, not {}", bytes.len())))
}

fn invalid_public_key() -> Box<Error> {
	Error::boxed("the key is not an XECRYPT_RSAPUB_2048 with 32 words and exponent 3 or 65537")
}

fn console_kind(kind: xecrypt::console::ConsoleKind) -> Option<ffi::ConsoleKind> {
	match kind {
		xecrypt::console::ConsoleKind::Devkit => Some(ffi::ConsoleKind::Devkit),
		xecrypt::console::ConsoleKind::Retail => Some(ffi::ConsoleKind::Retail),
		xecrypt::console::ConsoleKind::Unknown => None,
	}
}

fn console_revision(revision: xecrypt::console::ConsoleRevision) -> Option<ffi::ConsoleRevision> {
	use xecrypt::console::ConsoleRevision as Revision;
	Some(match revision {
		Revision::Xenon => ffi::ConsoleRevision::Xenon,
		Revision::Zephyr => ffi::ConsoleRevision::Zephyr,
		Revision::Falcon => ffi::ConsoleRevision::Falcon,
		Revision::Jasper => ffi::ConsoleRevision::Jasper,
		Revision::Trinity => ffi::ConsoleRevision::Trinity,
		Revision::Corona => ffi::ConsoleRevision::Corona,
		Revision::Winchester => ffi::ConsoleRevision::Winchester,
		Revision::Unknown => return None,
	})
}

impl ffi::XexSignatureSalt {
	fn salt(self) -> &'static [u8; 10] {
		use xecrypt::xex_sig::*;
		match self {
			Self::Xex => SALT_XEX,
			Self::XexRevocation => SALT_XEX_REVOCATION,
			Self::ShadowbootSd => SALT_SHADOWBOOT_SD,
			Self::Expansion => SALT_EXPANSION,
		}
	}
}

impl From<ffi::ConsoleKind> for xecrypt::ConsoleKind {
	fn from(kind: ffi::ConsoleKind) -> Self {
		match kind {
			ffi::ConsoleKind::Devkit => Self::Devkit,
			ffi::ConsoleKind::Retail => Self::Retail,
		}
	}
}

impl From<xecrypt::ConsoleKind> for ffi::ConsoleKind {
	fn from(kind: xecrypt::ConsoleKind) -> Self {
		match kind {
			xecrypt::ConsoleKind::Devkit => Self::Devkit,
			xecrypt::ConsoleKind::Retail => Self::Retail,
		}
	}
}

impl From<xecrypt::console::CertificateKey> for ffi::CertificateKey {
	fn from(key: xecrypt::console::CertificateKey) -> Self {
		match key {
			xecrypt::console::CertificateKey::Key3A => Self::Key3A,
			xecrypt::console::CertificateKey::Key3C => Self::Key3C,
		}
	}
}

impl From<xecrypt::CertificateStatus> for ffi::CertificateStatus {
	fn from(status: xecrypt::CertificateStatus) -> Self {
		match status {
			xecrypt::CertificateStatus::Verified { key } => Self { key: key.into(), verified: true },
			xecrypt::CertificateStatus::Invalid { key } => Self { key: key.into(), verified: false },
		}
	}
}

impl From<xecrypt::ConsoleSignatureVerification> for ffi::ConsoleSignatureVerification {
	fn from(checks: xecrypt::ConsoleSignatureVerification) -> Self {
		let signature = match checks.signature {
			Ok(()) => ffi::ConsoleSignatureStatus::Verified,
			Err(xecrypt::ConsoleSignatureError::InvalidPublicKey { .. }) => {
				ffi::ConsoleSignatureStatus::InvalidPublicKey
			}
			Err(xecrypt::ConsoleSignatureError::Mismatch) => ffi::ConsoleSignatureStatus::Mismatch,
		};
		Self { certificate: checks.certificate.into(), signature, verified: checks.is_verified() }
	}
}

impl From<ffi::XContentSignatureType> for xecrypt::XContentSignatureType {
	fn from(kind: ffi::XContentSignatureType) -> Self {
		match kind {
			ffi::XContentSignatureType::Console => Self::Console,
			ffi::XContentSignatureType::Live => Self::Live,
			ffi::XContentSignatureType::Pirs => Self::Pirs,
		}
	}
}

impl From<xecrypt::XContentSignatureType> for ffi::XContentSignatureType {
	fn from(kind: xecrypt::XContentSignatureType) -> Self {
		match kind {
			xecrypt::XContentSignatureType::Console => Self::Console,
			xecrypt::XContentSignatureType::Live => Self::Live,
			xecrypt::XContentSignatureType::Pirs => Self::Pirs,
		}
	}
}

impl From<ffi::StrongSignatureKind> for xecrypt::StrongSignatureKind {
	fn from(kind: ffi::StrongSignatureKind) -> Self {
		match kind {
			ffi::StrongSignatureKind::Live => Self::Live,
			ffi::StrongSignatureKind::Pirs => Self::Pirs,
		}
	}
}

impl From<ffi::RsaKeyKind> for xecrypt::RsaKeyKind {
	fn from(kind: ffi::RsaKeyKind) -> Self {
		match kind {
			ffi::RsaKeyKind::Executable => Self::Executable,
			ffi::RsaKeyKind::Pirs => Self::Pirs,
			ffi::RsaKeyKind::Live => Self::Live,
			ffi::RsaKeyKind::Console => Self::Console,
			ffi::RsaKeyKind::Dashboard => Self::Dashboard,
			ffi::RsaKeyKind::Manufacturing => Self::Manufacturing,
			ffi::RsaKeyKind::Dvdx2 => Self::Dvdx2,
			ffi::RsaKeyKind::Xsm3 => Self::Xsm3,
			ffi::RsaKeyKind::XMacs => Self::XMacs,
		}
	}
}

impl From<xecrypt::keyvault::KeyVaultLayout> for ffi::KeyVaultLayout {
	fn from(layout: xecrypt::keyvault::KeyVaultLayout) -> Self {
		use xecrypt::keyvault::KeyVaultLayout;
		match layout {
			KeyVaultLayout::Full => Self::Full,
			KeyVaultLayout::TruncatedTail => Self::TruncatedTail,
			KeyVaultLayout::WithoutDigest => Self::WithoutDigest,
		}
	}
}

impl From<ffi::KeyVaultField> for xecrypt::keyvault::KeyVaultField {
	fn from(field: ffi::KeyVaultField) -> Self {
		use ffi::KeyVaultField as F;
		match field {
			F::HmacDigest => Self::HmacDigest,
			F::Confounder => Self::Confounder,
			F::ManufacturingMode => Self::ManufacturingMode,
			F::AlternateKeyVault => Self::AlternateKeyVault,
			F::RestrictedPrivilegesFlags => Self::RestrictedPrivilegesFlags,
			F::OddFeatures => Self::OddFeatures,
			F::OddAuthType => Self::OddAuthType,
			F::RestrictedHvextLoader => Self::RestrictedHvextLoader,
			F::PolicyFlashSize => Self::PolicyFlashSize,
			F::PolicyBuiltinUsbmuSize => Self::PolicyBuiltinUsbmuSize,
			F::RestrictedPrivileges => Self::RestrictedPrivileges,
			F::ConsoleSerialNumber => Self::ConsoleSerialNumber,
			F::MoboSerialNumber => Self::MoboSerialNumber,
			F::GameRegion => Self::GameRegion,
			F::ConsoleObfuscationKey => Self::ConsoleObfuscationKey,
			F::KeyObfuscationKey => Self::KeyObfuscationKey,
			F::RoamableObfuscationKey => Self::RoamableObfuscationKey,
			F::DvdKey => Self::DvdKey,
			F::PrimaryActivationKey => Self::PrimaryActivationKey,
			F::SecondaryActivationKey => Self::SecondaryActivationKey,
			F::GlobalDevice2desKey1 => Self::GlobalDevice2desKey1,
			F::GlobalDevice2desKey2 => Self::GlobalDevice2desKey2,
			F::WirelessControllerMs2desKey1 => Self::WirelessControllerMs2desKey1,
			F::WirelessControllerMs2desKey2 => Self::WirelessControllerMs2desKey2,
			F::WiredWebcamMs2desKey => Self::WiredWebcamMs2desKey,
			F::WiredControllerMs2desKey => Self::WiredControllerMs2desKey,
			F::MemoryUnitMs2desKey => Self::MemoryUnitMs2desKey,
			F::OtherXsm3DeviceMs2desKey => Self::OtherXsm3DeviceMs2desKey,
			F::WirelessController2desKey1 => Self::WirelessController2desKey1,
			F::WirelessController2desKey2 => Self::WirelessController2desKey2,
			F::WiredWebcam2desKey => Self::WiredWebcam2desKey,
			F::WiredController2desKey => Self::WiredController2desKey,
			F::MemoryUnit2desKey => Self::MemoryUnit2desKey,
			F::OtherXsm3Device2desKey => Self::OtherXsm3Device2desKey,
			F::ConsolePrivateKey => Self::ConsolePrivateKey,
			F::XeikaPrivateKey => Self::XeikaPrivateKey,
			F::CardeaPrivateKey => Self::CardeaPrivateKey,
			F::ConsoleCertificate => Self::ConsoleCertificate,
			F::XeikaCertificate => Self::XeikaCertificate,
			F::CardeaCertificate => Self::CardeaCertificate,
		}
	}
}
