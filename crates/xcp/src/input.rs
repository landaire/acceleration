//! Sequential reads of the archive in large pieces, decrypted as they arrive.

use std::ops::Range;

use xenon_io::expect_len;

use crate::error::XcpError;
use crate::key::RegionCipher;

/// Bytes requested per read.
const READ_SIZE: u64 = 0x10_0000;

pub(crate) struct Input {
	/// Archive offset of the byte after the buffer.
	next: u64,
	end: u64,
	buffer: Vec<u8>,
	position: usize,
	cipher: Option<RegionCipher>,
	requested: Option<Range<u64>>,
}

impl Input {
	/// Reads from `start` to `end`, decrypting with `cipher` from `start` on.
	pub(crate) fn new(start: u64, end: u64, cipher: Option<RegionCipher>) -> Self {
		Self { next: start, end, buffer: Vec::new(), position: 0, cipher, requested: None }
	}

	pub(crate) fn available(&self) -> &[u8] {
		&self.buffer[self.position..]
	}

	pub(crate) fn consume(&mut self, count: usize) {
		self.position += count;
	}

	/// Archive offset of the first available byte.
	pub(crate) fn offset(&self) -> u64 {
		self.next - self.available().len() as u64
	}

	pub(crate) fn at_end(&self) -> bool {
		self.next == self.end
	}

	/// The read that makes at least `needed` bytes available, or `None` when they are.
	pub(crate) fn need(&mut self, needed: usize) -> Result<Option<Range<u64>>, XcpError> {
		let available = self.available().len();
		if available >= needed {
			return Ok(None);
		}

		let missing = (needed - available) as u64;
		if self.end - self.next < missing {
			return Err(XcpError::Truncated { offset: self.next, needed: missing, len: self.end });
		}

		Ok(Some(self.request(missing)))
	}

	/// The read of the next bytes, for a consumer that takes any amount; `None` at the end.
	pub(crate) fn more(&mut self) -> Option<Range<u64>> {
		(!self.at_end()).then(|| self.request(1))
	}

	fn request(&mut self, at_least: u64) -> Range<u64> {
		let len = at_least.max(READ_SIZE).min(self.end - self.next);
		let range = self.next..self.next + len;
		self.requested = Some(range.clone());

		range
	}

	pub(crate) fn feed(&mut self, bytes: &[u8]) -> Result<(), XcpError> {
		let range = self.requested.take().expect("bytes are fed only after a read was requested");
		expect_len(&range, bytes)?;

		self.buffer.drain(..self.position);
		self.position = 0;
		let start = self.buffer.len();
		self.buffer.extend_from_slice(bytes);
		if let Some(cipher) = &mut self.cipher {
			cipher.apply(&mut self.buffer[start..]);
		}
		self.next = range.end;

		Ok(())
	}
}
