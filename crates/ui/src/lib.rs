mod app;
mod detect;
mod io;
mod keys;
mod notify;
mod settings;
mod tasks;
mod theme;
mod tools;
mod views;
mod widgets;
#[cfg(target_arch = "wasm32")]
mod worker;

pub use app::App;
#[cfg(target_arch = "wasm32")]
pub use tasks::run_offloaded;
#[cfg(not(target_arch = "wasm32"))]
pub use tools::xcp::scratch::remove as remove_scratch;
#[cfg(not(target_arch = "wasm32"))]
pub use tools::xcp::scratch::remove_stale as remove_stale_scratch;

pub const APP_NAME: &str = "Acceleration";

/// The identifier the desktop packages register: the Flatpak app ID, the Wayland app ID and the
/// macOS bundle identifier.
pub const APP_ID: &str = "io.github.landaire.Acceleration";

/// The window title: the app name, then the build date and revision when the release build
/// recorded them (Buck2 config `acceleration.build_date` and `acceleration.revision`, or the
/// environment variables `ACCELERATION_BUILD_DATE` and `ACCELERATION_REVISION` for Cargo builds).
pub fn window_title() -> String {
	let recorded = |value: Option<&'static str>| value.filter(|value| !value.is_empty());
	let date = recorded(option_env!("ACCELERATION_BUILD_DATE"));
	let revision = recorded(option_env!("ACCELERATION_REVISION"));
	match (date, revision) {
		(Some(date), Some(revision)) => format!("{APP_NAME} ({date}, {revision})"),
		(Some(only), None) | (None, Some(only)) => format!("{APP_NAME} ({only})"),
		(None, None) => APP_NAME.to_owned(),
	}
}
