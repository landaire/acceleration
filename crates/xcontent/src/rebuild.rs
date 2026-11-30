//! Rebuilding a CON, LIVE or PIRS package with replaced files as a devkit-signed PIRS package.

use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::ops::Range;
use std::path::Path;

use sha1::Digest;
use sha1::Sha1;
use stfs::SliceReader;
use stfs::StfsFileEntry;
use stfs::StfsPackage;
use stfs::rebuild::StfsRebuilder;
use stfs::rebuild::TOP_HASH_TABLE_HASH_OFFSET;
use xecrypt::ConsoleKind;
use xecrypt::RSA_2048_SIGNATURE_SIZE;
use xecrypt::RsaKeyKind;
use xecrypt::XCONTENT_KEY_MATERIAL_SIZE;
use xecrypt::XContentSignatureType;
use xenon_types::ContentId;

use crate::error::XContentError;
use crate::parse::FileSystemKind;
use crate::parse::XContentHeader;
use crate::parse::XContentPackage;
use crate::parse::XboxFilesystem;

const PIRS_MAGIC: &[u8; 4] = b"PIRS";
/// The strong signature follows the magic.
const SIGNATURE_OFFSET: usize = 4;
/// The bytes after a strong signature, up to the license table, which LIVE and PIRS packages
/// leave zero.
const STRONG_SIGNATURE_RESERVED: [u8; XCONTENT_KEY_MATERIAL_SIZE - RSA_2048_SIGNATURE_SIZE] =
	[0; XCONTENT_KEY_MATERIAL_SIZE - RSA_2048_SIGNATURE_SIZE];
const SHA1_DIGEST_SIZE: usize = 0x14;
/// The content ID is followed by the header size, which ends the signed header.
const CONTENT_ID_END_FROM_HEADER_END: usize = 4;

/// A file of the package and the bytes to store in it instead.
pub struct FileReplacement<'a> {
	/// Path of the file in the package, with components separated by `/`. Names compare ignoring
	/// ASCII case.
	pub path: &'a str,
	/// How many bytes `contents` yields, which must be exactly the length of the file.
	pub len: u64,
	/// The new contents, read once while the package is written.
	pub contents: Box<dyn Read + 'a>,
}

/// The integrity values a rebuild wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebuiltPackage {
	/// The SHA-1 of the metadata, which names the package in the content directory.
	pub content_id: ContentId,
	pub top_hash_table_hash: stfs::Sha1Digest,
}

/// A copy of a CON, LIVE or PIRS package with replaced files, rehashed and signed as a PIRS
/// package with the devkit PIRS key.
///
/// The copy keeps every byte of the package except the magic, the signature, the content ID, the
/// replaced data, and the hashes in the STFS hash tree and volume descriptor that cover it. The
/// console certificate and signature of a CON package give way to the strong signature and its
/// zeroed reserved bytes. Replacements keep the size of the files they replace, so no block is
/// allocated or freed.
pub struct DevkitPirsRebuild<'a> {
	input: &'a [u8],
	header: XContentHeader,
	stfs: StfsPackage,
	replacements: Vec<(StfsFileEntry, Box<dyn Read + 'a>)>,
}

impl<'a> DevkitPirsRebuild<'a> {
	/// Parses `input`, a complete package, finds the file of each replacement, and checks the whole
	/// STFS hash tree and every allocated data block of `input`, so that a package a console would
	/// reject is never signed.
	pub fn new(input: &'a [u8], replacements: Vec<FileReplacement<'a>>) -> Result<Self, XContentError> {
		let XContentPackage { header, inner_file_system } = XContentPackage::parse(input)?;
		let stfs = match inner_file_system {
			XboxFilesystem::Stfs(stfs) => *stfs,
			XboxFilesystem::Svod(_) => {
				return Err(XContentError::UnsupportedFilesystem { kind: FileSystemKind::Svod });
			}
		};

		let mut resolved: Vec<(StfsFileEntry, Box<dyn Read + 'a>)> = Vec::with_capacity(replacements.len());
		for replacement in replacements {
			let path = || replacement.path.to_owned();
			let entry =
				stfs.file_table.find(replacement.path).ok_or_else(|| XContentError::FileNotFound { path: path() })?;
			if entry.is_directory() {
				return Err(XContentError::NotAFile { path: path() });
			}
			if resolved.iter().any(|(resolved, _)| resolved.index == entry.index) {
				return Err(XContentError::DuplicateReplacement { path: path() });
			}
			let expected = entry.file_size as u64;
			if replacement.len != expected {
				return Err(XContentError::ReplacementSize { path: path(), expected, actual: replacement.len });
			}
			resolved.push((entry.clone(), replacement.contents));
		}

		stfs.verify_hash_tree(&SliceReader(input)).map_err(XContentError::CorruptPackage)?;

		Ok(Self { input, header, stfs, replacements: resolved })
	}

	/// Writes the rebuilt package to `output` from offset 0, reading each replacement's contents.
	pub fn write_to<W: Write + Seek>(mut self, output: &mut W) -> Result<RebuiltPackage, XContentError> {
		output.seek(SeekFrom::Start(0))?;
		output.write_all(self.input)?;

		let source = SliceReader(self.input);
		let mut rebuilder = StfsRebuilder::new(&self.stfs, &source);
		for (entry, mut contents) in std::mem::take(&mut self.replacements) {
			rebuilder.replace_file(output, &entry, &mut *contents).map_err(XContentError::Rebuild)?;
		}
		let top_hash_table_hash = rebuilder.finish(output).map_err(XContentError::Rebuild)?;

		// The content ID covers the metadata, and the signature covers the content ID.
		let metadata = self.header.end_of_header_offset..self.header.data_start_offset();
		let content_id =
			ContentId(self.digest(metadata, TOP_HASH_TABLE_HASH_OFFSET, top_hash_table_hash.as_bytes())?);
		let content_id_offset = self.header.end_of_header_offset - CONTENT_ID_END_FROM_HEADER_END - SHA1_DIGEST_SIZE;
		let signed = self.header.license_data_offset..self.header.end_of_header_offset;
		let signed_digest = self.digest(signed, content_id_offset, &content_id.0)?;
		let signature = RsaKeyKind::Pirs.sign(ConsoleKind::Devkit, &signed_digest)?;

		let mut writes =
			vec![(0, &PIRS_MAGIC[..]), (SIGNATURE_OFFSET, &signature[..]), (content_id_offset, &content_id.0[..])];
		if self.header.signature_type == XContentSignatureType::Console {
			// The console certificate and signature span the whole key material.
			writes.push((SIGNATURE_OFFSET + RSA_2048_SIGNATURE_SIZE, &STRONG_SIGNATURE_RESERVED[..]));
		}
		for (offset, bytes) in writes {
			output.seek(SeekFrom::Start(offset as u64))?;
			output.write_all(bytes)?;
		}
		output.flush()?;

		Ok(RebuiltPackage { content_id, top_hash_table_hash })
	}

	/// Writes the rebuilt package to a new file at `path`, refusing to replace an existing file. The
	/// file is removed if writing it fails.
	pub fn create(self, path: &Path) -> Result<RebuiltPackage, XContentError> {
		let mut file = OpenOptions::new().write(true).create_new(true).open(path).map_err(|source| {
			if source.kind() == ErrorKind::AlreadyExists {
				XContentError::OutputExists { path: path.to_owned() }
			} else {
				XContentError::CreateOutput { path: path.to_owned(), source }
			}
		})?;

		let result = self.write_to(&mut file);
		if result.is_err() {
			drop(file);
			// Best effort: the file is incomplete, and the write error is returned.
			let _ = std::fs::remove_file(path);
		}
		result
	}

	/// SHA-1 of `range` of the input with the bytes at `patch_offset` replaced by `patch`.
	fn digest(
		&self,
		range: Range<usize>,
		patch_offset: usize,
		patch: &[u8],
	) -> Result<[u8; SHA1_DIGEST_SIZE], XContentError> {
		let patch_end = patch_offset + patch.len();
		if range.start > patch_offset || patch_end > range.end || range.end > self.input.len() {
			return Err(XContentError::InvalidHeader);
		}

		let mut hasher = Sha1::new();
		hasher.update(&self.input[range.start..patch_offset]);
		hasher.update(patch);
		hasher.update(&self.input[patch_end..range.end]);
		Ok(hasher.finalize().into())
	}
}
