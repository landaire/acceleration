use std::time::Duration;

use egui::Color32;
use egui_phosphor::regular as icons;

/// Short messages shown in the corner of the window. The level icons are icon-font glyphs; the
/// library's defaults are emoji.
pub struct Notifier {
	toasts: egui_notify::Toasts,
}

impl Notifier {
	// Mid tones that read on both the dark and the light toast background.
	const INFO: Color32 = Color32::from_rgb(0x6A, 0x93, 0xC0);
	const SUCCESS: Color32 = Color32::from_rgb(0x3F, 0xA6, 0x5E);
	const WARNING: Color32 = Color32::from_rgb(0xD0, 0x8A, 0x2E);
	const ERROR: Color32 = Color32::from_rgb(0xD9, 0x50, 0x5A);

	pub fn new() -> Self {
		Self { toasts: egui_notify::Toasts::default().with_anchor(egui_notify::Anchor::BottomRight) }
	}

	fn push(&mut self, message: String, icon: &str, color: Color32, seconds: u64) {
		self.toasts.custom(message, icon.to_owned(), color).duration(Some(Duration::from_secs(seconds)));
	}

	pub fn info(&mut self, message: impl Into<String>) {
		self.push(message.into(), icons::INFO, Self::INFO, 4);
	}

	pub fn success(&mut self, message: impl Into<String>) {
		self.push(message.into(), icons::CHECK_CIRCLE, Self::SUCCESS, 4);
	}

	pub fn warning(&mut self, message: impl Into<String>) {
		self.push(message.into(), icons::WARNING, Self::WARNING, 8);
	}

	pub fn error(&mut self, message: impl std::fmt::Display) {
		self.push(message.to_string(), icons::WARNING_CIRCLE, Self::ERROR, 10);
	}

	pub fn show(&mut self, ctx: &egui::Context) {
		self.toasts.show(ctx);
	}
}

impl Default for Notifier {
	fn default() -> Self {
		Self::new()
	}
}
