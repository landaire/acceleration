//! Deflate decoding over a 32 KiB history window that outlives each stream, as MSZIP folders
//! need: every block is its own deflate stream, but it copies from the blocks before it.

use std::ops::Range;

use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::DecompressorOxide;
use miniz_oxide::inflate::core::decompress_with_limit;
use miniz_oxide::inflate::core::inflate_flags;

const WINDOW_SIZE: usize = 0x8000;

/// A deflate stream wrapped in a zlib header and Adler-32 checksum, with more input to come.
pub(crate) const ZLIB: u32 = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
	| inflate_flags::TINFL_FLAG_COMPUTE_ADLER32
	| inflate_flags::TINFL_FLAG_HAS_MORE_INPUT;
/// A raw deflate stream whose input is given whole.
pub(crate) const RAW_WHOLE: u32 = 0;

/// Why a call to [`Inflater::inflate`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
	/// The stream ended.
	Ended,
	/// The input was consumed and the stream goes on.
	NeedsInput,
	/// The output reached the end of the window or the limit; call again for more.
	WindowFull,
	/// Input given whole ran out before the stream's last block.
	InputEnded,
}

pub(crate) struct Inflated {
	pub(crate) consumed: usize,
	/// The bytes produced, in the window.
	pub(crate) output: Range<usize>,
	pub(crate) status: Status,
}

/// The stream is corrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Corrupt;

pub(crate) struct Inflater {
	decompressor: Box<DecompressorOxide>,
	window: Box<[u8; WINDOW_SIZE]>,
	position: usize,
}

impl Inflater {
	pub(crate) fn new() -> Self {
		Self { decompressor: Box::default(), window: Box::new([0; WINDOW_SIZE]), position: 0 }
	}

	/// Starts the next stream; the window keeps the history of the streams before it.
	pub(crate) fn restart(&mut self) {
		self.decompressor.init();
	}

	/// Decodes from `input` into the window, at most `limit` bytes. The produced bytes stay
	/// readable through [`Inflater::window`] until the next call.
	pub(crate) fn inflate(&mut self, input: &[u8], flags: u32, limit: usize) -> Result<Inflated, Corrupt> {
		let start = self.position;
		let window = &mut self.window[..];
		let (status, consumed, written) =
			decompress_with_limit(&mut self.decompressor, input, window, start, limit, flags);
		let status = match status {
			TINFLStatus::Done => Status::Ended,
			TINFLStatus::NeedsMoreInput => Status::NeedsInput,
			// The window's end or the limit was reached.
			TINFLStatus::HasMoreOutput => Status::WindowFull,
			TINFLStatus::FailedCannotMakeProgress => Status::InputEnded,
			_ => return Err(Corrupt),
		};
		self.position = (start + written) % WINDOW_SIZE;

		Ok(Inflated { consumed, output: start..start + written, status })
	}

	pub(crate) fn window(&self, range: Range<usize>) -> &[u8] {
		&self.window[range]
	}
}
