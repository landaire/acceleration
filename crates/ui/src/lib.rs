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
