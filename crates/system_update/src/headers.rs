use rootcause::Report;
use xex2::Xex2;
use xex2::error::Xex2Error;
use xex2::header::Xex2Header;
use xex2::writer::TargetMachine;

/// A module's XEX headers, the bytes they were parsed from, and the console
/// type whose executable key verifies their signature. The signature covers
/// ImageInfo, whose header hash covers the optional headers, so every field
/// is the signer's.
pub struct SignedHeaders<'a> {
	xex: Xex2,
	machine: TargetMachine,
	bytes: &'a [u8],
}

impl<'a> SignedHeaders<'a> {
	pub(crate) fn new(xex: Xex2, machine: TargetMachine, bytes: &'a [u8]) -> Self {
		Self { xex, machine, bytes }
	}

	/// Parse a XEX file's headers and verify their signature and hash, as the
	/// console does before it loads the module. Only the headers, the first
	/// `data_offset` bytes, are read: the signature and header hash cover
	/// them and nothing after them, so an optional header whose data lies
	/// past them is rejected. The image is not read.
	pub fn from_xex_file(data: &'a [u8]) -> Result<Self, Report<Xex2Error>> {
		let header_size = Xex2Header::header_size(data)? as usize;
		let headers = &data[..header_size];

		let xex = Xex2::parse(headers)?;
		let machine = xex2::hashes::verify_headers(headers, &xex)?;

		Ok(Self { xex, machine, bytes: headers })
	}

	pub fn xex(&self) -> &Xex2 {
		&self.xex
	}

	pub fn machine(&self) -> TargetMachine {
		self.machine
	}

	/// The header bytes, the first `data_offset` bytes of the module.
	pub fn bytes(&self) -> &'a [u8] {
		self.bytes
	}
}

#[cfg(test)]
mod tests {
	use xex2::builder::BoundingPath;
	use xex2::builder::EncryptionTarget;
	use xex2::builder::Xex2Builder;
	use xex2::header::OptionalHeaderKey;
	use xex2::header::VirtualAddress;

	use super::*;

	const OPTIONAL_HEADER_COUNT_OFFSET: usize = 0x14;
	const OPTIONAL_HEADERS_OFFSET: usize = 0x18;
	const SIGNATURE_OFFSET: usize = 0x08;
	const IMAGE_INFO_OFFSET: usize = 0x108;
	const IMAGE_INFO_SIGNED_SIZE: usize = 0x74;
	const HEADER_HASH_OFFSET: usize = 0x5C;

	fn word(data: &[u8], offset: usize) -> u32 {
		u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap())
	}

	/// A devkit-signed XEX whose signed BoundingPath entry points past the
	/// headers, at a path written over the start of the image data.
	fn bounding_path_in_payload() -> Vec<u8> {
		let mut image = vec![0u8; 0x1_0000];
		image[..2].copy_from_slice(b"MZ");
		let mut data = Xex2Builder::new(image)
			.load_address(VirtualAddress(0x8200_0000))
			.bounding_path(BoundingPath::new(r"\Device\Flash\dash.xex").unwrap())
			.encrypt(EncryptionTarget::Devkit)
			.build()
			.unwrap();
		let data_offset = word(&data, 0x08) as usize;
		let security_offset = word(&data, 0x10) as usize;

		let entry = (0..word(&data, OPTIONAL_HEADER_COUNT_OFFSET) as usize)
			.map(|index| OPTIONAL_HEADERS_OFFSET + index * 8)
			.find(|&entry| word(&data, entry) == OptionalHeaderKey::BoundingPath as u32)
			.unwrap();
		data[entry + 4..entry + 8].copy_from_slice(&(data_offset as u32).to_be_bytes());
		let path = b"\x00\x00\x00\x10\\Payload\\x\0\0";
		data[data_offset..data_offset + path.len()].copy_from_slice(path);

		let xex = Xex2::parse(&data).unwrap();
		let header_hash = xex2::hashes::compute_header_hash(&data, &xex.header, &xex.security_info).unwrap();
		let image_info = security_offset + IMAGE_INFO_OFFSET;
		data[image_info + HEADER_HASH_OFFSET..image_info + HEADER_HASH_OFFSET + 20].copy_from_slice(&*header_hash);
		let digest =
			xecrypt::symmetric::xe_crypt_rot_sum_sha(&data[image_info..image_info + IMAGE_INFO_SIGNED_SIZE], &[]);
		let signature = xecrypt::xex_sig::sign_devkit(&digest).unwrap();
		data[security_offset + SIGNATURE_OFFSET..security_offset + IMAGE_INFO_OFFSET].copy_from_slice(&signature);

		data
	}

	#[test]
	fn optional_header_data_past_the_headers_is_rejected() {
		let data = bounding_path_in_payload();

		// Read from the whole file, the redirected header verifies.
		let whole = Xex2::parse(&data).unwrap();
		assert_eq!(whole.header.bounding_path().as_deref(), Some(r"\Payload\x"));
		assert_eq!(xex2::hashes::verify_headers(&data, &whole).unwrap(), TargetMachine::Devkit);

		let Err(error) = SignedHeaders::from_xex_file(&data) else {
			panic!("optional header data outside the signed headers was accepted");
		};
		assert!(matches!(error.current_context(), Xex2Error::OptionalHeaderDataOutOfBounds { .. }));
	}
}
