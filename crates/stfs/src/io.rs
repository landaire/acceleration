use std::ops::Range;

pub use xenon_io::ReadAt;
pub use xenon_io::SliceSource;

use crate::error::StfsError;

/// Reads `range` of the package and checks that the source returned all of it.
pub(crate) fn read_range<R>(source: &R, range: Range<usize>) -> Result<impl AsRef<[u8]>, StfsError>
where
	R: ReadAt,
{
	let requested = range.start as u64..range.end as u64;
	let bytes = ReadAt::read_at(source, &(), requested).map_err(|source| StfsError::Read {
		start: range.start,
		end: range.end,
		source,
	})?;

	let actual = bytes.as_ref().len();
	if actual != range.len() {
		return Err(StfsError::ShortRead { start: range.start, end: range.end, actual });
	}

	Ok(bytes)
}
