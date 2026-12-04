//! A pool of Web Workers for CPU-bound work in the browser.
//!
//! Each worker runs a second instance of this wasm module (`assets/worker.js`). A job is a pair of
//! function pointers, a monomorphized trampoline and the work function, plus postcard-encoded
//! input. Function pointers are indices into the module's function table, which is the same in
//! every instance of the module, so they stay valid across instances.

use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::rc::Rc;

use futures::channel::oneshot;
use js_sys::Uint8Array;
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::prelude::wasm_bindgen;

#[wasm_bindgen]
extern "C" {
	/// The URL of this build's JS glue: `import.meta.url` evaluated inside the glue module.
	#[wasm_bindgen(thread_local_v2, js_namespace = ["import", "meta"], js_name = url)]
	static GLUE_URL: String;
}

/// The signature every trampoline has: the work function's pointer and encoded input in, encoded
/// output or an error message out.
pub type Trampoline = fn(usize, Vec<u8>) -> Result<Vec<u8>, String>;

/// Why a job did not produce output.
#[derive(Debug, Clone, thiserror::Error)]
pub enum WorkerError {
	#[error("cannot start a worker: {message}")]
	Start { message: String },
	#[error("the worker failed: {message}")]
	Failed { message: String },
}

struct Job {
	id: u32,
	trampoline: usize,
	work: usize,
	input: Vec<u8>,
}

struct Slot {
	worker: web_sys::Worker,
	busy: Option<u32>,
	// Kept alive for as long as the worker; dropping them detaches the handlers.
	_on_message: Closure<dyn FnMut(web_sys::MessageEvent)>,
	_on_error: Closure<dyn FnMut(web_sys::ErrorEvent)>,
}

#[derive(Default)]
struct Pool {
	slots: Vec<Slot>,
	queue: VecDeque<Job>,
	waiting: HashMap<u32, oneshot::Sender<Result<Vec<u8>, WorkerError>>>,
	next_id: u32,
}

thread_local! {
	static POOL: Rc<RefCell<Pool>> = Rc::new(RefCell::new(Pool::default()));
}

/// Runs `trampoline(work, input)` on a worker.
pub async fn run(trampoline: Trampoline, work: usize, input: Vec<u8>) -> Result<Vec<u8>, WorkerError> {
	let (sender, receiver) = oneshot::channel();
	POOL.with(|pool| {
		let mut state = pool.borrow_mut();
		let id = state.next_id;
		state.next_id = state.next_id.wrapping_add(1);
		state.waiting.insert(id, sender);
		state.queue.push_back(Job { id, trampoline: trampoline as usize, work, input });
	});
	POOL.with(|pool| dispatch(pool));

	match receiver.await {
		Ok(result) => result,
		Err(oneshot::Canceled) => Err(WorkerError::Failed { message: "the job was dropped".to_owned() }),
	}
}

/// Workers to keep: half the logical processors, at least one and at most four.
fn pool_size() -> usize {
	let processors = web_sys::window().map(|window| window.navigator().hardware_concurrency()).unwrap_or(2.0);

	((processors / 2.0) as usize).clamp(1, 4)
}

/// Starts queued jobs on idle workers, starting workers up to the pool size.
fn dispatch(pool: &Rc<RefCell<Pool>>) {
	loop {
		let idle = {
			let state = pool.borrow();
			if state.queue.is_empty() {
				return;
			}
			match state.slots.iter().position(|slot| slot.busy.is_none()) {
				Some(index) => Some(index),
				None if state.slots.len() < pool_size() => None,
				None => return,
			}
		};

		let index = match idle {
			Some(index) => index,
			None => match start_worker(pool) {
				Ok(slot) => {
					let mut state = pool.borrow_mut();
					state.slots.push(slot);
					state.slots.len() - 1
				}
				Err(error) => {
					fail_queue(pool, &error);
					return;
				}
			},
		};

		let failure = {
			let mut state = pool.borrow_mut();
			let Some(job) = state.queue.pop_front() else {
				return;
			};
			let message = js_sys::Object::new();
			let input = Uint8Array::from(job.input.as_slice());
			let _ = js_sys::Reflect::set(&message, &"id".into(), &JsValue::from(job.id));
			let _ = js_sys::Reflect::set(&message, &"trampoline".into(), &JsValue::from(job.trampoline as u32));
			let _ = js_sys::Reflect::set(&message, &"work".into(), &JsValue::from(job.work as u32));
			let _ = js_sys::Reflect::set(&message, &"input".into(), &input);
			let transfer = js_sys::Array::of1(&input.buffer());

			match state.slots[index].worker.post_message_with_transfer(&message, &transfer) {
				Ok(()) => {
					state.slots[index].busy = Some(job.id);
					None
				}
				Err(error) => state.waiting.remove(&job.id).map(|sender| (sender, crate::io::js_message(&error))),
			}
		};

		if let Some((sender, message)) = failure {
			let _ = sender.send(Err(WorkerError::Failed { message }));
		}
	}
}

fn fail_queue(pool: &Rc<RefCell<Pool>>, error: &WorkerError) {
	let mut state = pool.borrow_mut();
	let jobs: Vec<Job> = state.queue.drain(..).collect();
	for job in jobs {
		if let Some(sender) = state.waiting.remove(&job.id) {
			let _ = sender.send(Err(error.clone()));
		}
	}
}

fn start_worker(pool: &Rc<RefCell<Pool>>) -> Result<Slot, WorkerError> {
	let options = web_sys::WorkerOptions::new();
	options.set_type(web_sys::WorkerType::Module);
	let worker = web_sys::Worker::new_with_options("worker.js", &options)
		.map_err(|error| WorkerError::Start { message: crate::io::js_message(&error) })?;

	let message_pool = Rc::clone(pool);
	let message_worker = worker.clone();
	let on_message = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |event: web_sys::MessageEvent| {
		finish(&message_pool, &message_worker, &event.data());
	});
	worker.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

	let error_pool = Rc::clone(pool);
	let error_worker = worker.clone();
	let on_error = Closure::<dyn FnMut(web_sys::ErrorEvent)>::new(move |event: web_sys::ErrorEvent| {
		replace_failed(&error_pool, &error_worker, event.message());
	});
	worker.set_onerror(Some(on_error.as_ref().unchecked_ref()));

	// The worker loads the page's own glue and compiled module, not whatever build the server
	// has now, so function table indices match between the two instances.
	let init = js_sys::Object::new();
	let _ = js_sys::Reflect::set(&init, &"module".into(), &wasm_bindgen::module());
	let _ = js_sys::Reflect::set(&init, &"glue".into(), &GLUE_URL.with(|url| JsValue::from_str(url)));
	worker.post_message(&init).map_err(|error| WorkerError::Start { message: crate::io::js_message(&error) })?;

	Ok(Slot { worker, busy: None, _on_message: on_message, _on_error: on_error })
}

/// Delivers a worker's reply and hands it the next job.
fn finish(pool: &Rc<RefCell<Pool>>, worker: &web_sys::Worker, data: &JsValue) {
	// The glue is fetched again by the worker; a failed fetch (offline after the cache was
	// cleared) or a failed instantiation leaves the pool unusable until the page reloads.
	if let Some(message) = js_sys::Reflect::get(data, &"startError".into()).ok().and_then(|error| error.as_string()) {
		let error = WorkerError::Start { message: format!("{message}. Reload the page") };
		let busy = pool.borrow().slots.iter().find(|slot| slot.worker == *worker).and_then(|slot| slot.busy);
		if let Some(sender) = busy.and_then(|id| pool.borrow_mut().waiting.remove(&id)) {
			let _ = sender.send(Err(error.clone()));
		}
		remove_worker(pool, worker);
		fail_queue(pool, &error);
		return;
	}

	let id = js_sys::Reflect::get(data, &"id".into()).ok().and_then(|id| id.as_f64()).map(|id| id as u32);
	let error = js_sys::Reflect::get(data, &"error".into()).ok().and_then(|error| error.as_string());
	let output = js_sys::Reflect::get(data, &"output".into()).ok().filter(|output| !output.is_undefined());
	let failed = error.is_some();
	{
		let mut state = pool.borrow_mut();
		let Some(id) = id else {
			return;
		};
		if let Some(slot) = state.slots.iter_mut().find(|slot| slot.worker == *worker) {
			slot.busy = None;
		}
		if let Some(sender) = state.waiting.remove(&id) {
			let result = match (error, output) {
				(Some(message), _) => Err(WorkerError::Failed { message }),
				(None, Some(output)) => Ok(Uint8Array::new(&output).to_vec()),
				(None, None) => Err(WorkerError::Failed { message: "the worker sent no output".to_owned() }),
			};
			let _ = sender.send(result);
		}
	}

	// A trap leaves the instance in an unknown state, so a failed worker is replaced.
	if failed {
		remove_worker(pool, worker);
	}
	dispatch(pool);
}

/// Fails the job of a worker that raised an error outside a job, and replaces the worker.
fn replace_failed(pool: &Rc<RefCell<Pool>>, worker: &web_sys::Worker, message: String) {
	let busy = {
		let state = pool.borrow();
		state.slots.iter().find(|slot| slot.worker == *worker).and_then(|slot| slot.busy)
	};
	if let Some(id) = busy {
		let sender = pool.borrow_mut().waiting.remove(&id);
		if let Some(sender) = sender {
			let _ = sender.send(Err(WorkerError::Failed { message }));
		}
	}

	remove_worker(pool, worker);
	dispatch(pool);
}

fn remove_worker(pool: &Rc<RefCell<Pool>>, worker: &web_sys::Worker) {
	let mut state = pool.borrow_mut();
	if let Some(index) = state.slots.iter().position(|slot| slot.worker == *worker) {
		let slot = state.slots.swap_remove(index);
		slot.worker.terminate();
	}
}
