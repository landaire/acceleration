use std::fmt;

use serde::Serialize;
use sha1::Digest;
use sha1::Sha1;

use crate::layout::HASHES_PER_BLOCK;

const DIGEST_SIZE: usize = 20;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Sha1Digest(pub [u8; DIGEST_SIZE]);

impl Sha1Digest {
	pub fn of(bytes: &[u8]) -> Self {
		Self(Sha1::digest(bytes).into())
	}
}

impl fmt::Debug for Sha1Digest {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "Sha1Digest({self})")
	}
}

impl fmt::Display for Sha1Digest {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		for byte in self.0 {
			write!(f, "{byte:02x}")?;
		}

		Ok(())
	}
}

/// Whether reads check data against the package hash tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub enum Verification {
	/// Every block a read touches is checked against its hash, up to the descriptor root hash.
	#[default]
	Checked,
	/// Blocks are returned without checking their hashes.
	Unchecked,
}

/// A block of a data file covered by the hash tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum HashedBlock {
	/// The hash block over the group hash blocks, covered by the descriptor root hash.
	Top,
	/// The hash block of a group, covered by the top hash block.
	Group { group: u64 },
	/// A data block, covered by the hash block of its group.
	Data { data_block: u64 },
}

/// The digests stored in one hash block.
#[derive(Debug, Clone)]
pub(crate) struct HashTable(Box<[Sha1Digest]>);

impl HashTable {
	/// Parses the digests of a full hash block.
	pub(crate) fn parse(block: &[u8]) -> Self {
		let digests = block
			.as_chunks::<DIGEST_SIZE>()
			.0
			.iter()
			.take(HASHES_PER_BLOCK as usize)
			.copied()
			.map(Sha1Digest)
			.collect();

		Self(digests)
	}

	/// Digest at `index`, which is below [`HASHES_PER_BLOCK`].
	pub(crate) fn entry(&self, index: u64) -> Sha1Digest {
		self.0[index as usize]
	}
}
