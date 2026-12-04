//! Reads files out of a package inside a task, letting the browser render a frame every few
//! milliseconds while many files are read. On the desktop tasks have their own threads and
//! nothing yields.

use xenon_io::Machine;
use xenon_io::ReadAt;
use xenon_io::ReadError;
use xenon_io::ReadErrorKind;
use xenon_io::Step;

use crate::tasks::Progress;

/// Yields to the browser once enough time has passed since the last yield.
pub struct Pacer {
	#[cfg(target_arch = "wasm32")]
	last: f64,
}

impl Pacer {
	/// Longest stretch of work between two frames, in milliseconds.
	#[cfg(target_arch = "wasm32")]
	const SLICE: f64 = 12.0;

	pub fn new() -> Self {
		Self {
			#[cfg(target_arch = "wasm32")]
			last: js_sys::Date::now(),
		}
	}

	pub async fn tick(&mut self) {
		#[cfg(target_arch = "wasm32")]
		if js_sys::Date::now() - self.last >= Self::SLICE {
			crate::tasks::yield_now().await;
			self.last = js_sys::Date::now();
		}
	}
}

/// Runs `machine` to completion against `source`, advancing `progress` by the bytes read.
pub async fn run<M, S>(
	mut machine: M,
	source: &S,
	progress: &Progress,
	pacer: &mut Pacer,
) -> Result<M::Output, M::Error>
where
	M: Machine,
	S: ReadAt,
{
	loop {
		let range = match machine.step()? {
			Step::Done(output) => return Ok(output),
			Step::Read(range) => range,
		};
		let data = ReadAt::read_at(source, &(), range.clone())
			.map_err(|error| ReadError { range: range.clone(), kind: ReadErrorKind::Io(error) })?;
		machine.feed(data.as_ref())?;
		progress.advance(range.end - range.start);
		pacer.tick().await;
	}
}
