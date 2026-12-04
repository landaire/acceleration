//! Browser files through the File API, and the File System Access API where the browser has it.
//!
//! Browser handles are not `Send`, but the page runs on one thread, so wrapping them to satisfy
//! the `Send` bounds of the storage traits is sound here.

// `Local` and `LocalFuture` rely on the page having one thread.
#[cfg(target_feature = "atomics")]
compile_error!("the web build assumes a single-threaded wasm target");

use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;

use futures::lock::Mutex;
use js_sys::Uint8Array;
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use crate::io::FileFilter;
use crate::io::FileHandle;
use crate::io::FolderAccess;
use crate::io::LinkedFile;
use crate::io::OutputFile;
use crate::io::SaveOutcome;
use crate::io::output_components;
use crate::io::zip_files;
use crate::tasks::Task;

#[wasm_bindgen(inline_js = r#"
function aborted(error) {
	return error && error.name === "AbortError";
}

export function has_open_picker() {
	return typeof window.showOpenFilePicker === "function";
}

// Pickers need transient user activation: a click within the last few seconds. Saves that start
// after long work have lost it, so they download instead of failing with a SecurityError.
function activated() {
	return !navigator.userActivation || navigator.userActivation.isActive;
}

export function has_directory_picker() {
	return typeof window.showDirectoryPicker === "function";
}

export function can_pick_output_folder() {
	return typeof window.showDirectoryPicker === "function" && activated();
}

export function has_save_picker() {
	return typeof window.showSaveFilePicker === "function";
}

// `types` narrows the default view; the "All files" choice stays, because many console files
// have no extension.
export async function open_picker(multiple, types) {
	try {
		return await window.showOpenFilePicker({ multiple, types, excludeAcceptAllOption: false });
	} catch (error) {
		if (aborted(error)) return [];
		throw error;
	}
}

export async function directory_picker(write) {
	try {
		return await window.showDirectoryPicker({ mode: write ? "readwrite" : "read" });
	} catch (error) {
		if (aborted(error)) return null;
		throw error;
	}
}

// Resolves to false when there is no usable save picker (missing API or expired activation), null
// when the user cancels. An undefined resolution arrives in Rust as null, so it cannot mark the
// missing picker.
export async function save_picker(name) {
	if (typeof window.showSaveFilePicker !== "function" || !activated()) return false;
	try {
		return await window.showSaveFilePicker({ suggestedName: name });
	} catch (error) {
		if (aborted(error)) return null;
		throw error;
	}
}

export async function handle_file(handle) {
	return await handle.getFile();
}

export async function directory_entries(directory) {
	const entries = [];
	for await (const [name, handle] of directory.entries()) {
		entries.push([name, handle.kind === "directory"]);
	}
	return entries;
}

export async function directory_file(directory, name, create) {
	return await directory.getFileHandle(name, { create });
}

export async function directory_child(directory, name, create) {
	return await directory.getDirectoryHandle(name, { create });
}

export async function write_whole(handle, bytes) {
	const stream = await handle.createWritable();
	await stream.write(bytes);
	await stream.close();
}

export async function open_writable(handle) {
	return await handle.createWritable({ keepExistingData: true });
}

export async function writable_write(stream, position, bytes) {
	await stream.write({ type: "write", position, data: bytes });
}

export async function writable_truncate(stream, size) {
	await stream.truncate(size);
}

export async function writable_close(stream) {
	await stream.close();
}

export async function blob_range(blob, start, end) {
	return new Uint8Array(await blob.slice(start, end).arrayBuffer());
}

export function download(name, bytes) {
	const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
	const anchor = document.createElement("a");
	anchor.href = url;
	anchor.download = name;
	document.body.appendChild(anchor);
	anchor.click();
	anchor.remove();
	setTimeout(() => URL.revokeObjectURL(url), 30000);
}

let unloadGuarded = false;
let unloadListener = false;

export function set_unload_guard(active) {
	unloadGuarded = active;
	if (unloadListener || !active) {
		return;
	}
	unloadListener = true;
	window.addEventListener("beforeunload", (event) => {
		if (unloadGuarded) {
			event.preventDefault();
			event.returnValue = "";
		}
	});
}

// The browser sends no pointer events during a file drag, so egui's pointer position is stale
// until the drop; the drag events carry the position instead.
let dragPosition = null;
let dragListener = false;

export function drag_position() {
	if (!dragListener) {
		dragListener = true;
		const track = (event) => {
			dragPosition = [event.clientX, event.clientY];
		};
		window.addEventListener("dragover", track, { capture: true });
		window.addEventListener("drop", track, { capture: true });
	}
	return dragPosition;
}
"#)]
extern "C" {
	fn has_open_picker() -> bool;
	fn has_directory_picker() -> bool;
	fn can_pick_output_folder() -> bool;
	fn has_save_picker() -> bool;
	fn set_unload_guard(active: bool);
	fn drag_position() -> Option<Vec<f64>>;
	#[wasm_bindgen(catch)]
	async fn open_picker(multiple: bool, types: &JsValue) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn directory_picker(write: bool) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn save_picker(name: &str) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn handle_file(handle: &JsValue) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn directory_entries(directory: &JsValue) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn directory_file(directory: &JsValue, name: &str, create: bool) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn directory_child(directory: &JsValue, name: &str, create: bool) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn write_whole(handle: &JsValue, bytes: &Uint8Array) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn open_writable(handle: &JsValue) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn writable_write(stream: &JsValue, position: f64, bytes: &Uint8Array) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn writable_truncate(stream: &JsValue, size: f64) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn writable_close(stream: &JsValue) -> Result<JsValue, JsValue>;
	#[wasm_bindgen(catch)]
	async fn blob_range(blob: &JsValue, start: f64, end: f64) -> Result<JsValue, JsValue>;
	fn download(name: &str, bytes: &Uint8Array);
}

/// A browser value made `Send` and `Sync`. Sound because the page has one thread.
#[derive(Clone, Debug)]
pub(crate) struct Local<T>(pub T);

unsafe impl<T> Send for Local<T> {}
unsafe impl<T> Sync for Local<T> {}

/// A future made `Send`, for the same reason as [`Local`].
pub(crate) struct LocalFuture<F>(pub F);

unsafe impl<F> Send for LocalFuture<F> {}

impl<F> Future for LocalFuture<F>
where
	F: Future,
{
	type Output = F::Output;

	fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
		// SAFETY: the inner future is never moved out of the pinned wrapper.
		let inner = unsafe { self.map_unchecked_mut(|wrapper| &mut wrapper.0) };
		inner.poll(context)
	}
}

/// Makes the browser ask before leaving the page while `active` holds.
pub(crate) fn guard_unload(active: bool) {
	set_unload_guard(active);
}

/// Where the pointer was at the last drag event, in egui points.
pub(crate) fn drag_pointer(ctx: &egui::Context) -> Option<egui::Pos2> {
	let position = drag_position()?;
	let [x, y] = position[..] else {
		return None;
	};
	let zoom = ctx.zoom_factor();
	Some(egui::pos2(x as f32 / zoom, y as f32 / zoom))
}

/// The message of a thrown JS value.
pub(crate) fn js_message(value: &JsValue) -> String {
	value
		.dyn_ref::<js_sys::Error>()
		.map(|error| String::from(error.message()))
		.or_else(|| value.as_string())
		.unwrap_or_else(|| format!("{value:?}"))
}

pub(crate) fn js_error(value: JsValue) -> io::Error {
	io::Error::other(js_message(&value))
}

fn bytes_array(bytes: &[u8]) -> Uint8Array {
	let array = Uint8Array::new_with_length(bytes.len() as u32);
	array.copy_from(bytes);

	array
}

/// A browser file, with its File System Access handle when the browser gave one.
#[derive(Clone)]
pub struct WebFile {
	file: Local<web_sys::File>,
	handle: Option<Local<JsValue>>,
}

impl WebFile {
	fn new(file: web_sys::File, handle: Option<JsValue>) -> Self {
		Self { file: Local(file), handle: handle.map(Local) }
	}

	/// A file without write access, such as one dropped on the page.
	pub fn from_file(file: web_sys::File) -> Self {
		Self::new(file, None)
	}

	async fn from_handle(handle: JsValue) -> io::Result<Self> {
		let file = handle_file(&handle).await.map_err(js_error)?;
		let file = file.dyn_into::<web_sys::File>().map_err(js_error)?;

		Ok(Self::new(file, Some(handle)))
	}

	pub fn name(&self) -> String {
		self.file.0.name()
	}

	pub fn len(&self) -> u64 {
		self.file.0.size() as u64
	}

	pub fn is_writable(&self) -> bool {
		self.handle.is_some()
	}

	pub async fn read_range(&self, range: Range<u64>) -> io::Result<Vec<u8>> {
		let end = range.end.min(self.len());
		let start = range.start.min(end);
		let array = blob_range(&self.file.0, start as f64, end as f64).await.map_err(js_error)?;

		Ok(Uint8Array::new(&array).to_vec())
	}

	pub async fn overwrite(&self, bytes: &[u8]) -> io::Result<()> {
		let Some(handle) = &self.handle else {
			return Err(io::Error::new(io::ErrorKind::Unsupported, "the browser did not grant write access"));
		};
		write_whole(&handle.0, &bytes_array(bytes)).await.map_err(js_error)?;

		Ok(())
	}

	/// The file read again through its handle; a file without one comes back as it is.
	pub async fn reopen(&self) -> io::Result<Self> {
		match &self.handle {
			Some(handle) => Self::from_handle(handle.0.clone()).await,
			None => Ok(self.clone()),
		}
	}
}

/// Positional reads from a browser file or from memory.
pub enum FileReader {
	Web(WebFile),
	Memory(Arc<[u8]>),
	Linked(LinkedFile),
}

impl FileReader {
	pub(super) fn from_web(file: &WebFile) -> Self {
		Self::Web(file.clone())
	}

	pub(super) fn from_memory(bytes: Arc<[u8]>) -> Self {
		Self::Memory(bytes)
	}

	pub(super) fn from_linked(file: LinkedFile) -> Self {
		Self::Linked(file)
	}
}

impl xenon_io::AsyncReadAt for FileReader {
	fn read_at(&self, _context: &(), range: Range<u64>) -> impl Future<Output = io::Result<impl AsRef<[u8]>>> + Send {
		LocalFuture(async move {
			match self {
				Self::Web(file) => {
					let len = range.end - range.start;
					let bytes = file.read_range(range).await?;
					if (bytes.len() as u64) < len {
						return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "read past the end of the file"));
					}
					Ok(bytes)
				}
				Self::Memory(bytes) => {
					let Some(slice) = bytes.get(range.start as usize..range.end as usize) else {
						return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "read past the end of the file"));
					};
					Ok(slice.to_vec())
				}
				Self::Linked(file) => {
					let len = range.end - range.start;
					let bytes = file.read_range(range).await?;
					if (bytes.len() as u64) < len {
						return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "read past the end of the device"));
					}
					Ok(bytes)
				}
			}
		})
	}
}

/// Positional writes through a File System Access writable stream. The browser applies the
/// writes when the stream closes, which [`xenon_io::AsyncWriteAt::flush`] does.
pub struct FileWriter {
	file: WebFile,
	handle: Local<JsValue>,
	stream: Mutex<Option<Local<JsValue>>>,
}

impl FileWriter {
	pub(super) fn open(file: &WebFile) -> io::Result<Self> {
		let Some(handle) = file.handle.clone() else {
			return Err(io::Error::new(io::ErrorKind::Unsupported, "the browser did not grant write access"));
		};

		Ok(Self { file: file.clone(), handle, stream: Mutex::new(None) })
	}

	async fn with_stream<F, Fut>(&self, operation: F) -> io::Result<()>
	where
		F: FnOnce(JsValue) -> Fut,
		Fut: Future<Output = Result<JsValue, JsValue>>,
	{
		let mut stream = self.stream.lock().await;
		if stream.is_none() {
			let opened = open_writable(&self.handle.0).await.map_err(js_error)?;
			*stream = Some(Local(opened));
		}
		let Some(current) = stream.as_ref() else {
			unreachable!("the stream was opened above");
		};
		operation(current.0.clone()).await.map_err(js_error)?;

		Ok(())
	}
}

impl xenon_io::AsyncReadAt for FileWriter {
	fn read_at(&self, _context: &(), range: Range<u64>) -> impl Future<Output = io::Result<impl AsRef<[u8]>>> + Send {
		LocalFuture(async move { self.file.read_range(range).await })
	}
}

impl xenon_io::AsyncWriteAt for FileWriter {
	fn write_at(&self, offset: u64, data: &[u8]) -> impl Future<Output = io::Result<()>> + Send {
		let array = Local(bytes_array(data));
		LocalFuture(async move {
			self.with_stream(|stream| async move { writable_write(&stream, offset as f64, &array.0).await }).await
		})
	}

	fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
		LocalFuture(async move {
			let mut stream = self.stream.lock().await;
			if let Some(current) = stream.take() {
				writable_close(&current.0).await.map_err(js_error)?;
			}
			Ok(())
		})
	}

	fn set_len(&self, len: u64) -> impl Future<Output = io::Result<()>> + Send {
		LocalFuture(async move {
			self.with_stream(|stream| async move { writable_truncate(&stream, len as f64).await }).await
		})
	}
}

/// A folder the user granted through the directory picker.
#[derive(Clone)]
pub struct FolderHandle {
	handle: Local<JsValue>,
	name: String,
}

/// One entry of a folder listing.
#[derive(Debug, Clone)]
pub struct FolderEntry {
	pub name: String,
	pub is_dir: bool,
}

impl FolderHandle {
	fn new(handle: JsValue) -> Self {
		let name = js_sys::Reflect::get(&handle, &JsValue::from_str("name"))
			.ok()
			.and_then(|name| name.as_string())
			.unwrap_or_default();

		Self { handle: Local(handle), name }
	}

	pub fn name(&self) -> String {
		self.name.clone()
	}

	pub async fn entries(&self) -> io::Result<Vec<FolderEntry>> {
		let list = directory_entries(&self.handle.0).await.map_err(js_error)?;
		let list = js_sys::Array::from(&list);
		let mut entries = Vec::with_capacity(list.length() as usize);
		for item in list.iter() {
			let pair = js_sys::Array::from(&item);
			let name = pair.get(0).as_string().unwrap_or_default();
			let is_dir = pair.get(1).as_bool().unwrap_or(false);
			entries.push(FolderEntry { name, is_dir });
		}

		Ok(entries)
	}

	pub async fn file(&self, name: &str) -> io::Result<FileHandle> {
		let handle = directory_file(&self.handle.0, name, false).await.map_err(js_error)?;

		Ok(FileHandle::Web(WebFile::from_handle(handle).await?))
	}

	pub async fn folder(&self, name: &str) -> io::Result<FolderHandle> {
		let handle = directory_child(&self.handle.0, name, false).await.map_err(js_error)?;

		Ok(FolderHandle::new(handle))
	}

	/// Creates the file at `path`, `/`-separated under this folder, with the folders leading to
	/// it, replacing a file of that name. Write it through [`FileHandle::writer`], for output too
	/// large to hold in memory.
	pub async fn create_file(&self, path: &str) -> io::Result<FileHandle> {
		let (folders, name) = output_components(path)?;
		let mut directory = self.handle.0.clone();
		for folder in folders {
			directory = directory_child(&directory, folder, true).await.map_err(js_error)?;
		}
		let handle = directory_file(&directory, name, true).await.map_err(js_error)?;
		// Writers keep the existing data of the file they write, so empty it first.
		write_whole(&handle, &Uint8Array::new_with_length(0)).await.map_err(js_error)?;

		Ok(FileHandle::Web(WebFile::from_handle(handle).await?))
	}

	/// The folder at `path`, `/`-separated under this folder, created with the folders leading
	/// to it when missing.
	pub async fn create_folder(&self, path: &str) -> io::Result<FolderHandle> {
		let (folders, name) = output_components(path)?;
		let mut directory = self.handle.0.clone();
		for folder in folders.into_iter().chain([name]) {
			directory = directory_child(&directory, folder, true).await.map_err(js_error)?;
		}

		Ok(FolderHandle::new(directory))
	}
}

/// File System Access picker types for `filters`.
fn picker_types(filters: &[FileFilter]) -> JsValue {
	let types = js_sys::Array::new();
	for filter in filters {
		let extensions = js_sys::Array::new();
		for extension in filter.extensions {
			extensions.push(&JsValue::from_str(&format!(".{extension}")));
		}
		let accept = js_sys::Object::new();
		let _ = js_sys::Reflect::set(&accept, &JsValue::from_str("application/octet-stream"), &extensions);
		let entry = js_sys::Object::new();
		let _ = js_sys::Reflect::set(&entry, &JsValue::from_str("description"), &JsValue::from_str(filter.name));
		let _ = js_sys::Reflect::set(&entry, &JsValue::from_str("accept"), &accept);
		types.push(&entry);
	}

	types.into()
}

async fn pick_with_handles(multiple: bool, filters: &[FileFilter]) -> io::Result<Vec<FileHandle>> {
	let handles = open_picker(multiple, &picker_types(filters)).await.map_err(js_error)?;
	let mut files = Vec::new();
	for handle in js_sys::Array::from(&handles).iter() {
		files.push(FileHandle::Web(WebFile::from_handle(handle).await?));
	}

	Ok(files)
}

/// Picks with the input element fallback. Filters are not applied: many console files have no
/// extension, and an `accept` list would hide them.
async fn pick_with_input(multiple: bool) -> Vec<FileHandle> {
	let dialog = rfd::AsyncFileDialog::new();
	let picked = if multiple {
		dialog.pick_files().await.unwrap_or_default()
	} else {
		dialog.pick_file().await.into_iter().collect()
	};

	picked.into_iter().map(|file| FileHandle::Web(WebFile::new(file.inner().clone(), None))).collect()
}

async fn pick(multiple: bool, filters: &[FileFilter]) -> Vec<FileHandle> {
	if has_open_picker() {
		match pick_with_handles(multiple, filters).await {
			Ok(files) => return files,
			Err(error) => tracing::warn!("file picker failed, using the input element: {error}"),
		}
	}

	pick_with_input(multiple).await
}

pub fn pick_file(ctx: &egui::Context, filters: &'static [FileFilter]) -> Task<Option<FileHandle>> {
	Task::spawn(ctx, async move { pick(false, filters).await.into_iter().next() })
}

pub fn pick_files(ctx: &egui::Context, filters: &'static [FileFilter]) -> Task<Vec<FileHandle>> {
	Task::spawn(ctx, async move { pick(true, filters).await })
}

pub fn pick_folder(ctx: &egui::Context, access: FolderAccess) -> Task<io::Result<Option<FolderHandle>>> {
	Task::spawn(ctx, async move {
		if !has_directory_picker() {
			return Err(io::Error::new(
				io::ErrorKind::Unsupported,
				"this browser cannot open folders; use Chrome or Edge",
			));
		}
		let handle = directory_picker(access == FolderAccess::ReadWrite).await.map_err(js_error)?;
		if handle.is_null() {
			return Ok(None);
		}

		Ok(Some(FolderHandle::new(handle)))
	})
}

pub fn save_file(ctx: &egui::Context, name: String, bytes: Vec<u8>) -> Task<io::Result<SaveOutcome>> {
	Task::spawn(ctx, async move {
		let handle = save_picker(&name).await.map_err(js_error)?;
		if handle.as_bool() == Some(false) {
			download(&name, &bytes_array(&bytes));
			return Ok(SaveOutcome::Saved(name));
		}
		if handle.is_null() {
			return Ok(SaveOutcome::Cancelled);
		}
		write_whole(&handle, &bytes_array(&bytes)).await.map_err(js_error)?;

		Ok(SaveOutcome::Saved(name))
	})
}

pub fn create_file(ctx: &egui::Context, name: String) -> Task<io::Result<Option<FileHandle>>> {
	Task::spawn(ctx, async move {
		if !has_save_picker() {
			return Err(io::Error::new(
				io::ErrorKind::Unsupported,
				"this browser cannot write files in place (no File System Access API); use Chrome or Edge",
			));
		}
		let handle = save_picker(&name).await.map_err(js_error)?;
		if handle.as_bool() == Some(false) {
			return Err(io::Error::new(
				io::ErrorKind::PermissionDenied,
				"the browser needs a fresh click to choose where to write; try again",
			));
		}
		if handle.is_null() {
			return Ok(None);
		}

		Ok(Some(FileHandle::Web(WebFile::from_handle(handle).await?)))
	})
}

pub fn save_files(ctx: &egui::Context, archive_name: String, files: Vec<OutputFile>) -> Task<io::Result<SaveOutcome>> {
	Task::spawn(ctx, async move {
		if !can_pick_output_folder() {
			let archive = zip_files(&files)?;
			let name = format!("{archive_name}.zip");
			download(&name, &bytes_array(&archive));
			return Ok(SaveOutcome::Saved(name));
		}

		let root = directory_picker(true).await.map_err(js_error)?;
		if root.is_null() {
			return Ok(SaveOutcome::Cancelled);
		}
		for file in &files {
			let (folders, name) = output_components(&file.path)?;
			let mut directory = root.clone();
			for folder in folders {
				directory = directory_child(&directory, folder, true).await.map_err(js_error)?;
			}
			let handle = directory_file(&directory, name, true).await.map_err(js_error)?;
			write_whole(&handle, &bytes_array(&file.bytes)).await.map_err(js_error)?;
		}

		Ok(SaveOutcome::Saved(FolderHandle::new(root).name()))
	})
}
