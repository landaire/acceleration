//! Reader for XCP files, the Xbox Live Marketplace download format of Xbox 360 content.
//!
//! An XCP is one of two things:
//!
//! - A Microsoft cabinet. Marketplace cabinets are RC4 encrypted with the content's package
//!   key, which comes with its license: the cabinet header, the folder and file tables, and
//!   each folder's data blocks are encrypted regions keyed by an RC4_SHA header (see
//!   [`PackageKey`]). Folders are stored, MSZIP or LZX compressed. The files, concatenated, are
//!   an STFS package.
//! - A run of zlib streams that decompress to an SVOD package: its header file, then its data
//!   files. Games on Demand titles, trials and apps are delivered this way, unencrypted.
//!
//! [`Xcp::open`] reads the structure. Extraction streams: an [`Extraction`] is a sans-io
//! machine that names the byte ranges it needs and hands out the chosen files' bytes in
//! archive order, holding one read and one decoded block at a time.
//!
//! ```no_run
//! use xcp::Xcp;
//! use xenon_io::FileSource;
//!
//! let file = std::fs::File::open("download.xcp")?;
//! let len = file.metadata()?.len();
//! let source = FileSource::new(file);
//! let xcp = Xcp::open(&source, len, None)?;
//! for entry in xcp.entries() {
//!     println!("{} {}", entry.path(), entry.len());
//! }
//! xcp.read_entries(&source, [xcp::EntryIndex(0)], |chunk| {
//!     println!("{:#x} bytes at {:#x}", chunk.data.len(), chunk.offset);
//! })?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod archive;
mod cabinet;
mod error;
mod extract;
mod inflate;
mod input;
mod key;

pub use archive::Entry;
pub use archive::EntryIndex;
pub use archive::EntrySource;
pub use archive::FULL_DATA_FILE_LEN;
pub use archive::Layout;
pub use archive::OpenXcp;
pub use archive::Xcp;
pub use archive::XcpKind;
pub use cabinet::Compression;
pub use cabinet::Folder;
pub use cabinet::FolderIndex;
pub use error::KeyError;
pub use error::XcpError;
pub use extract::Chunk;
pub use extract::ExtractStep;
pub use extract::Extraction;
pub use key::PackageKey;

/// Whether `head`, the first bytes of a file, can only be an XCP: a cabinet signature. An
/// encrypted XCP has no signature and a compressed one starts like any zlib stream, so those
/// are recognized by their `.xcp` name.
pub fn has_cabinet_signature(head: &[u8]) -> bool {
	head.starts_with(cabinet::SIGNATURE)
}

/// Gives a package assembled from a cabinet's files the `LIVE` magic when it starts with
/// anything but an XContent magic, as the reference unpacker does with every package it
/// assembles. `head` is the package's first bytes.
pub fn restore_magic(head: &mut [u8]) {
	let Some(magic) = head.first_chunk_mut::<4>() else {
		return;
	};

	if !matches!(&*magic, b"CON " | b"LIVE" | b"PIRS") {
		*magic = *b"LIVE";
	}
}
