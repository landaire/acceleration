//! Background work whose result the UI polls once per frame.
//!
//! Native builds run each task on its own thread. The web build runs tasks on the page's event
//! loop, which suits I/O; CPU-bound work goes through [`offload`], which runs it on a Web Worker.

use std::sync::Arc;

use parking_lot::Mutex;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// `Send` on native targets, where tasks move to other threads. Nothing on the web, where
/// browser handles are not `Send` and everything runs on one thread.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T> MaybeSend for T where T: Send {}

#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T> MaybeSend for T {}

/// A running task. Dropping it detaches the work; the result is discarded.
pub struct Task<T> {
	slot: Arc<Mutex<Option<T>>>,
	progress: Progress,
}

impl<T> Task<T>
where
	T: MaybeSend + 'static,
{
	pub fn spawn<F>(ctx: &egui::Context, future: F) -> Self
	where
		F: Future<Output = T> + MaybeSend + 'static,
	{
		Self::spawn_with_progress(ctx, Progress::new(), |_| future)
	}

	/// Runs `make(progress)`, giving the work a handle to report how far it is.
	pub fn spawn_with_progress<F, M>(ctx: &egui::Context, progress: Progress, make: M) -> Self
	where
		F: Future<Output = T> + MaybeSend + 'static,
		M: FnOnce(Progress) -> F,
	{
		let slot = Arc::new(Mutex::new(None));
		let future = make(progress.clone());
		let ctx = ctx.clone();
		let result_slot = Arc::clone(&slot);
		let job = async move {
			let value = future.await;
			*result_slot.lock() = Some(value);
			ctx.request_repaint();
		};

		#[cfg(not(target_arch = "wasm32"))]
		std::thread::spawn(move || futures::executor::block_on(job));

		#[cfg(target_arch = "wasm32")]
		wasm_bindgen_futures::spawn_local(job);

		Self { slot, progress }
	}

	/// Runs CPU-bound work on its own thread. The browser has no threads to spare; use
	/// [`offload`] there.
	#[cfg(not(target_arch = "wasm32"))]
	pub fn blocking<F>(ctx: &egui::Context, work: F) -> Self
	where
		F: FnOnce() -> T + MaybeSend + 'static,
	{
		Self::spawn(ctx, async move { work() })
	}

	/// Takes the result once the task has finished.
	pub fn take(&mut self) -> Option<T> {
		self.slot.lock().take()
	}

	pub fn progress(&self) -> &Progress {
		&self.progress
	}
}

/// A slot for at most one task of a kind, such as the load of a tab's document.
pub struct TaskSlot<T> {
	task: Option<Task<T>>,
}

impl<T> TaskSlot<T>
where
	T: MaybeSend + 'static,
{
	pub const fn new() -> Self {
		Self { task: None }
	}

	pub fn set(&mut self, task: Task<T>) {
		self.task = Some(task);
	}

	pub fn is_running(&self) -> bool {
		self.task.is_some()
	}

	pub fn progress(&self) -> Option<&Progress> {
		self.task.as_ref().map(Task::progress)
	}

	/// The result, once, when the task finishes.
	pub fn poll(&mut self) -> Option<T> {
		let task = self.task.as_mut()?;
		let value = task.take()?;
		self.task = None;

		Some(value)
	}
}

impl<T> Default for TaskSlot<T>
where
	T: MaybeSend + 'static,
{
	fn default() -> Self {
		Self::new()
	}
}

/// Why offloaded work produced no result. Offloaded work cannot fail on the desktop.
#[derive(Debug, Clone, thiserror::Error)]
pub enum OffloadError {
	#[cfg(target_arch = "wasm32")]
	#[error(transparent)]
	Worker(#[from] crate::worker::WorkerError),
	#[cfg(target_arch = "wasm32")]
	#[error("cannot encode the work's input: {message}")]
	Encode { message: String },
	#[cfg(target_arch = "wasm32")]
	#[error("cannot decode the work's result: {message}")]
	Decode { message: String },
}

/// Runs CPU-bound `work(input)` off the UI thread: on its own thread on the desktop, and on a
/// Web Worker in the browser, where the input and the result cross as postcard bytes. `work` is a
/// plain function, not a closure, so the worker can call it by its function table index.
pub fn offload<I, O>(ctx: &egui::Context, input: I, work: fn(I) -> O) -> Task<Result<O, OffloadError>>
where
	I: Serialize + DeserializeOwned + MaybeSend + 'static,
	O: Serialize + DeserializeOwned + MaybeSend + 'static,
{
	#[cfg(not(target_arch = "wasm32"))]
	return Task::blocking(ctx, move || Ok(work(input)));

	#[cfg(target_arch = "wasm32")]
	return Task::spawn(ctx, offloaded(input, work));
}

/// Runs `work(input)` as [`offload`] does, awaited inside a task that does I/O around it. On the
/// desktop the task already runs on its own thread, so the work runs there.
pub async fn offloaded<I, O>(input: I, work: fn(I) -> O) -> Result<O, OffloadError>
where
	I: Serialize + DeserializeOwned,
	O: Serialize + DeserializeOwned,
{
	#[cfg(not(target_arch = "wasm32"))]
	return Ok(work(input));

	#[cfg(target_arch = "wasm32")]
	{
		let encoded =
			postcard::to_allocvec(&input).map_err(|error| OffloadError::Encode { message: error.to_string() })?;
		let output = crate::worker::run(trampoline::<I, O>, work as usize, encoded).await?;

		postcard::from_bytes(&output).map_err(|error| OffloadError::Decode { message: error.to_string() })
	}
}

/// Decodes the input, runs the work function and encodes its result, in a worker.
#[cfg(target_arch = "wasm32")]
fn trampoline<I, O>(work: usize, input: Vec<u8>) -> Result<Vec<u8>, String>
where
	I: DeserializeOwned,
	O: Serialize,
{
	// SAFETY: `offload` passes `work` as a `fn(I) -> O` of an instance of this same module, with
	// this trampoline instantiated for the same `I` and `O`. Function pointers are indices into the
	// function table, which every instance of the module shares.
	let work = unsafe { std::mem::transmute::<usize, fn(I) -> O>(work) };
	let input = postcard::from_bytes(&input).map_err(|error| format!("cannot decode the input: {error}"))?;

	postcard::to_allocvec(&work(input)).map_err(|error| format!("cannot encode the result: {error}"))
}

/// Runs one offloaded job inside a worker. `trampoline` and `work` come from [`offload`] in the
/// page's instance of this module.
#[cfg(target_arch = "wasm32")]
pub fn run_offloaded(trampoline: usize, work: usize, input: Vec<u8>) -> Result<Vec<u8>, String> {
	// SAFETY: `trampoline` is a `crate::worker::Trampoline` cast to an integer by `worker::run`, in
	// an instance of this same module.
	let trampoline = unsafe { std::mem::transmute::<usize, crate::worker::Trampoline>(trampoline) };

	trampoline(work, input)
}

/// Lets the browser render a frame inside a long loop of awaited I/O, such as a scan that reads
/// thousands of small records. CPU-bound work goes through [`offload`] instead. Returns at once
/// on the desktop, where tasks run on their own threads.
pub async fn yield_now() {
	#[cfg(target_arch = "wasm32")]
	{
		let promise = js_sys::Promise::new(&mut |resolve, _reject| {
			let Some(window) = web_sys::window() else {
				let _ = resolve.call0(&wasm_bindgen::JsValue::UNDEFINED);
				return;
			};
			let _ = window.set_timeout_with_callback(&resolve);
		});
		let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
	}
}

/// Shared progress of a task: a fraction and a short status line.
#[derive(Clone, Default)]
pub struct Progress {
	state: Arc<Mutex<ProgressState>>,
}

#[derive(Default, Clone)]
struct ProgressState {
	done: u64,
	total: Option<u64>,
	status: String,
}

impl Progress {
	pub fn new() -> Self {
		Self::default()
	}

	pub fn set_total(&self, total: u64) {
		self.state.lock().total = Some(total);
	}

	pub fn set_done(&self, done: u64) {
		self.state.lock().done = done;
	}

	pub fn advance(&self, amount: u64) {
		self.state.lock().done += amount;
	}

	pub fn set_status(&self, status: impl Into<String>) {
		self.state.lock().status = status.into();
	}

	/// Completed fraction, when the total is known.
	pub fn fraction(&self) -> Option<f32> {
		let state = self.state.lock();
		let total = state.total.filter(|total| *total > 0)?;

		Some((state.done as f64 / total as f64).clamp(0.0, 1.0) as f32)
	}

	/// Units done and the total, when known, for rates and time left.
	pub fn counts(&self) -> (u64, Option<u64>) {
		let state = self.state.lock();

		(state.done, state.total)
	}

	pub fn status(&self) -> String {
		self.state.lock().status.clone()
	}
}
