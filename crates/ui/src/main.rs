#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(target_arch = "wasm32"))]
fn main() -> eframe::Result {
	tracing_subscriber::fmt()
		.with_env_filter(
			tracing_subscriber::EnvFilter::try_from_default_env()
				.unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
		)
		.init();

	let icon =
		eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon-256.png")).expect("the bundled icon is a PNG");
	let options = eframe::NativeOptions {
		viewport: egui::ViewportBuilder::default()
			.with_title(acceleration_ui::window_title())
			.with_app_id(acceleration_ui::APP_ID)
			.with_inner_size([1280.0, 800.0])
			.with_min_inner_size([640.0, 420.0])
			.with_icon(icon)
			.with_drag_and_drop(true),
		..Default::default()
	};

	// Removing gigabytes of leftovers must not delay the window.
	std::thread::spawn(|| {
		if let Err(error) = acceleration_ui::remove_stale_scratch() {
			tracing::warn!("cannot remove the files earlier runs unpacked: {error}");
		}
	});

	let result = eframe::run_native(
		acceleration_ui::APP_NAME,
		options,
		Box::new(|cc| Ok(Box::new(acceleration_ui::App::new(cc)))),
	);
	if let Err(error) = acceleration_ui::remove_scratch() {
		tracing::warn!("cannot remove the files this run unpacked: {error}");
	}

	result
}

/// The message of the last panic in a worker, read by `assets/worker.js` after a job traps.
#[cfg(target_arch = "wasm32")]
static WORKER_PANIC: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Runs an offloaded job in a worker (`assets/worker.js`).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn run_offloaded(trampoline: u32, work: u32, input: Vec<u8>) -> Result<Vec<u8>, wasm_bindgen::JsValue> {
	acceleration_ui::run_offloaded(trampoline as usize, work as usize, input)
		.map_err(|message| wasm_bindgen::JsValue::from_str(&message))
}

/// The panic message of a job that trapped, once.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn take_panic_message() -> Option<String> {
	WORKER_PANIC.lock().ok()?.take()
}

#[cfg(target_arch = "wasm32")]
fn main() {
	use eframe::wasm_bindgen::JsCast;
	use tracing_subscriber::layer::SubscriberExt;
	use tracing_subscriber::util::SubscriberInitExt;

	// Workers instantiate this module too, to run offloaded jobs; they have no window and no UI.
	// A panic there traps, so its message is kept for the worker script to report.
	if web_sys::window().is_none() {
		std::panic::set_hook(Box::new(|info| {
			if let Ok(mut slot) = WORKER_PANIC.lock() {
				*slot = Some(info.to_string());
			}
			console_error_panic_hook::hook(info);
		}));
		return;
	}

	console_error_panic_hook::set_once();

	tracing_subscriber::registry()
		.with(
			tracing_subscriber::fmt::layer()
				.with_ansi(false)
				.without_time()
				.with_writer(tracing_web::MakeConsoleWriter),
		)
		.init();

	wasm_bindgen_futures::spawn_local(async {
		let document = web_sys::window().expect("the page has a window").document().expect("the window has a document");
		let canvas = document
			.get_element_by_id("app")
			.expect("index.html has the app canvas")
			.dyn_into::<web_sys::HtmlCanvasElement>()
			.expect("the app element is a canvas");

		let started = eframe::WebRunner::new()
			.start(canvas, eframe::WebOptions::default(), Box::new(|cc| Ok(Box::new(acceleration_ui::App::new(cc)))))
			.await;

		let Some(loading) = document.get_element_by_id("loading") else {
			return;
		};
		match started {
			Ok(()) => loading.remove(),
			Err(error) => {
				loading.set_text_content(Some("The app failed to start. The browser console has details."));
				tracing::error!("failed to start: {error:?}");
			}
		}
	});
}
