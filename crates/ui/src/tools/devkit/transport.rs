//! The byte stream to a console: TCP to port 730, through Tokio on the desktop and through the
//! Direct Sockets API (`TCPSocket`) in the browser, where the Devkit tool exists only when the
//! browser offers it.

use crate::tasks::MaybeSend;

#[cfg(not(target_arch = "wasm32"))]
pub type Stream = openxbdm_client::transport::tokio::TokioTransport;
#[cfg(target_arch = "wasm32")]
pub type Stream = web::TcpStream;

/// How long opening a connection may take.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Where to reach a console.
#[derive(Debug, Clone)]
pub struct Endpoint {
	/// The console's host name or IP address, with an optional port.
	pub address: String,
}

/// Whether this build can open TCP connections: always on the desktop, and in a browser that
/// offers the Direct Sockets API.
pub fn sockets_available() -> bool {
	#[cfg(not(target_arch = "wasm32"))]
	return true;

	#[cfg(target_arch = "wasm32")]
	{
		static AVAILABLE: std::sync::LazyLock<bool> =
			std::sync::LazyLock::new(|| js_sys::Reflect::has(&js_sys::global(), &"TCPSocket".into()).unwrap_or(false));
		*AVAILABLE
	}
}

/// Opens a stream to the console's debug monitor.
#[cfg(not(target_arch = "wasm32"))]
pub async fn connect(endpoint: &Endpoint) -> Result<Stream, String> {
	use openxbdm_client::XBDM_PORT;
	use openxbdm_client::transport::tokio::Target;

	let target = Target::parse(endpoint.address.trim(), XBDM_PORT);
	openxbdm_client::transport::tokio::connect_target_timeout(&target, CONNECT_TIMEOUT).await.map_err(|report| {
		let reason = match report.current_context() {
			// The client's I/O variant displays without its cause.
			openxbdm_client::Error::Io(io) => io.to_string(),
			other => other.to_string(),
		};
		format!("Cannot connect to {target}: {reason}")
	})
}

/// Opens a stream to the console's debug monitor with a Direct Sockets `TCPSocket`.
#[cfg(target_arch = "wasm32")]
pub async fn connect(endpoint: &Endpoint) -> Result<Stream, String> {
	use futures::future::Either;

	let address = endpoint.address.trim();
	let Some((host, port)) = super::protocol::parse_address(address, openxbdm_client::XBDM_PORT) else {
		return Err(format!("{address} is not a host name or address"));
	};

	let opening = std::pin::pin!(web::TcpStream::connect(&host, port));
	let timer = std::pin::pin!(sleep(CONNECT_TIMEOUT));
	match futures::future::select(opening, timer).await {
		Either::Left((Ok(stream), _)) => Ok(stream),
		Either::Left((Err(error), _)) => Err(format!("Cannot connect to {host}:{port}: {error}")),
		Either::Right(_) => Err(format!("Cannot connect to {host}:{port}: no answer")),
	}
}

/// Runs `future` to completion off the UI thread: on its own thread with a Tokio runtime on the
/// desktop, on the browser event loop on the web. `failed` hears why it could not start.
pub fn detach<F>(future: F, failed: impl FnOnce(String) + MaybeSend + 'static)
where
	F: Future<Output = ()> + MaybeSend + 'static,
{
	#[cfg(not(target_arch = "wasm32"))]
	detach_with(|run| std::thread::Builder::new().name("xbdm".to_owned()).spawn(run).map(drop), future, failed);

	#[cfg(target_arch = "wasm32")]
	{
		let _ = failed;
		wasm_bindgen_futures::spawn_local(future);
	}
}

/// [`detach`] with the thread spawner given, so a failure to spawn reaches `failed` too.
#[cfg(not(target_arch = "wasm32"))]
fn detach_with<F, S>(spawn: S, future: F, failed: impl FnOnce(String) + Send + 'static)
where
	F: Future<Output = ()> + Send + 'static,
	S: FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
{
	use std::sync::Arc;

	// Whichever side fails first takes the callback: the thread when its runtime cannot start,
	// or this function when the thread cannot.
	let failed = Arc::new(parking_lot::Mutex::new(Some(failed)));
	let in_thread = Arc::clone(&failed);
	let run = Box::new(move || match runtime() {
		Ok(runtime) => runtime.block_on(future),
		Err(error) => {
			if let Some(failed) = in_thread.lock().take() {
				failed(format!("Cannot start the connection: {error}"));
			}
		}
	});
	if let Err(error) = spawn(run)
		&& let Some(failed) = failed.lock().take()
	{
		failed(format!("Cannot start the connection thread: {error}"));
	}
}

/// A single-threaded Tokio runtime for blocking threads that drive Tokio sockets.
#[cfg(not(target_arch = "wasm32"))]
pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
	tokio::runtime::Builder::new_current_thread().enable_all().build()
}

/// Waits `duration` on the connection's executor: Tokio on the desktop, a browser timer on the web.
pub async fn sleep(duration: std::time::Duration) {
	#[cfg(not(target_arch = "wasm32"))]
	tokio::time::sleep(duration).await;

	#[cfg(target_arch = "wasm32")]
	{
		use wasm_bindgen::JsCast;

		let milliseconds = i32::try_from(duration.as_millis()).unwrap_or(i32::MAX);
		let promise = js_sys::Promise::new(&mut |resolve, _reject| {
			let Some(window) = web_sys::window() else {
				let _ = resolve.call0(&wasm_bindgen::JsValue::UNDEFINED);
				return;
			};
			let _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(resolve.unchecked_ref(), milliseconds);
		});
		let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
	}
}

#[cfg(target_arch = "wasm32")]
mod web {
	use std::io;
	use std::pin::Pin;
	use std::task::Context;
	use std::task::Poll;

	use futures::io::AsyncRead;
	use futures::io::AsyncWrite;
	use js_sys::Array;
	use js_sys::Function;
	use js_sys::Promise;
	use js_sys::Reflect;
	use js_sys::Uint8Array;
	use wasm_bindgen::JsCast;
	use wasm_bindgen::JsValue;
	use wasm_bindgen_futures::JsFuture;
	use web_sys::ReadableStream;
	use web_sys::ReadableStreamDefaultReader;
	use web_sys::WritableStream;
	use web_sys::WritableStreamDefaultWriter;

	/// A Direct Sockets `TCPSocket` as a byte stream: its readable side read chunk by chunk, its
	/// writable side written with the stream's backpressure.
	pub struct TcpStream {
		socket: JsValue,
		reader: ReadableStreamDefaultReader,
		writer: WritableStreamDefaultWriter,
		/// The read in flight.
		reading: Option<JsFuture>,
		/// The front chunk and how much of it was read.
		chunk: Vec<u8>,
		consumed: usize,
		ended: bool,
		/// The writer's `ready` while the stream's queue is full.
		draining: Option<JsFuture>,
		/// The last write; the stream fails every later write once one fails.
		writing: Option<JsFuture>,
		closing: Option<JsFuture>,
	}

	impl TcpStream {
		pub async fn connect(host: &str, port: u16) -> io::Result<Self> {
			let constructor = Reflect::get(&js_sys::global(), &"TCPSocket".into())
				.ok()
				.and_then(|value| value.dyn_into::<Function>().ok())
				.ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "this browser has no TCPSocket"))?;
			let arguments = Array::of2(&host.into(), &JsValue::from(port));
			let socket = Reflect::construct(&constructor, &arguments).map_err(js_error)?;
			let opened: Promise =
				Reflect::get(&socket, &"opened".into()).map_err(js_error)?.dyn_into().map_err(js_error)?;
			let info = JsFuture::from(opened).await.map_err(js_error)?;

			let readable: ReadableStream =
				Reflect::get(&info, &"readable".into()).map_err(js_error)?.dyn_into().map_err(js_error)?;
			let writable: WritableStream =
				Reflect::get(&info, &"writable".into()).map_err(js_error)?.dyn_into().map_err(js_error)?;
			let reader: ReadableStreamDefaultReader = readable.get_reader().unchecked_into();
			let writer = writable.get_writer().map_err(js_error)?;

			Ok(Self {
				socket,
				reader,
				writer,
				reading: None,
				chunk: Vec::new(),
				consumed: 0,
				ended: false,
				draining: None,
				writing: None,
				closing: None,
			})
		}

		/// Polls the last write, failing when it failed.
		fn poll_last_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
			let Some(writing) = self.writing.as_mut() else {
				return Poll::Ready(Ok(()));
			};
			let result = std::task::ready!(Pin::new(writing).poll(cx));
			self.writing = None;

			Poll::Ready(result.map(drop).map_err(js_error))
		}
	}

	impl Drop for TcpStream {
		fn drop(&mut self) {
			// Cancelling both sides closes the connection; `close` itself needs them unlocked.
			ignore(self.reader.cancel());
			ignore(self.writer.abort());
			self.reader.release_lock();
			self.writer.release_lock();
			if let Ok(close) =
				Reflect::get(&self.socket, &"close".into()).and_then(|close| close.dyn_into::<Function>())
				&& let Ok(promise) = close.call0(&self.socket)
				&& let Ok(promise) = promise.dyn_into::<Promise>()
			{
				ignore(promise);
			}
		}
	}

	impl AsyncRead for TcpStream {
		fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
			loop {
				if self.consumed < self.chunk.len() {
					let available = &self.chunk[self.consumed..];
					let take = available.len().min(buf.len());
					buf[..take].copy_from_slice(&available[..take]);
					self.consumed += take;
					return Poll::Ready(Ok(take));
				}
				if self.ended {
					return Poll::Ready(Ok(0));
				}

				let this = &mut *self;
				let reading = this.reading.get_or_insert_with(|| JsFuture::from(this.reader.read()));
				let result = std::task::ready!(Pin::new(reading).poll(cx));
				this.reading = None;
				let result = result.map_err(js_error)?;

				let done = Reflect::get(&result, &"done".into()).map_err(js_error)?.as_bool().unwrap_or(true);
				if done {
					this.ended = true;
					continue;
				}
				let value = Reflect::get(&result, &"value".into()).map_err(js_error)?;
				this.chunk = value.dyn_into::<Uint8Array>().map_err(js_error)?.to_vec();
				this.consumed = 0;
			}
		}
	}

	impl AsyncWrite for TcpStream {
		fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
			let this = &mut *self;
			loop {
				if let Some(draining) = this.draining.as_mut() {
					let result = std::task::ready!(Pin::new(draining).poll(cx));
					this.draining = None;
					result.map_err(js_error)?;
				}

				// A failed earlier write fails this one too; report it now.
				if let Poll::Ready(Err(error)) = this.poll_last_write(cx) {
					return Poll::Ready(Err(error));
				}

				match this.writer.desired_size().map_err(js_error)? {
					Some(room) if room <= 0.0 => this.draining = Some(JsFuture::from(this.writer.ready())),
					_ => break,
				}
			}

			// The stream copies the chunk, so `buf` can be reused at once.
			let chunk = Uint8Array::from(buf);
			this.writing = Some(JsFuture::from(this.writer.write_with_chunk(&chunk)));

			Poll::Ready(Ok(buf.len()))
		}

		fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
			self.poll_last_write(cx)
		}

		fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
			std::task::ready!(self.poll_last_write(cx))?;
			let this = &mut *self;
			let closing = this.closing.get_or_insert_with(|| JsFuture::from(this.writer.close()));
			let result = std::task::ready!(Pin::new(closing).poll(cx));

			Poll::Ready(result.map(drop).map_err(js_error))
		}
	}

	/// Runs `promise` to its end and drops the outcome, so a rejection is not reported as unhandled.
	fn ignore(promise: Promise) {
		wasm_bindgen_futures::spawn_local(async move {
			let _ = JsFuture::from(promise).await;
		});
	}

	fn js_error(value: JsValue) -> io::Error {
		let message = value
			.dyn_ref::<js_sys::Error>()
			.map(|error| String::from(error.message()))
			.or_else(|| value.as_string())
			.unwrap_or_else(|| format!("{value:?}"));

		io::Error::other(message)
	}
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
	use std::sync::Arc;

	use super::*;

	#[test]
	fn a_thread_that_cannot_start_reports_why() {
		let heard = Arc::new(parking_lot::Mutex::new(None));
		let sink = Arc::clone(&heard);

		detach_with(
			|_run| Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "no threads left")),
			async {},
			move |reason| *sink.lock() = Some(reason),
		);

		let heard = heard.lock().clone();
		assert!(heard.is_some_and(|reason| reason.contains("no threads left")));
	}
}
