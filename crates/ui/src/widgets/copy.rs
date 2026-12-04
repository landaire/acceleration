//! Context menus for copying what a widget shows: values, hex bytes and images.

use egui::Response;
use egui::Ui;
use egui_phosphor::regular as icons;

use crate::theme;
use crate::widgets::common::hex_string;

/// A menu item with an icon.
pub fn menu_item(ui: &mut Ui, icon: &str, label: &str) -> bool {
	ui.button(format!("{icon}  {label}")).clicked()
}

/// Adds "Copy" (and "Copy with label" when `label` is given) to `response`'s context menu.
pub fn value_menu(response: &Response, label: Option<&str>, value: &str) {
	response.context_menu(|ui| {
		if menu_item(ui, icons::COPY, "Copy") {
			ui.ctx().copy_text(value.to_owned());
		}
		if let Some(label) = label
			&& menu_item(ui, icons::COPY_SIMPLE, "Copy with label")
		{
			ui.ctx().copy_text(format!("{label}: {value}"));
		}
	});
}

/// The copy formats offered for bytes.
pub fn bytes_menu_items(ui: &mut Ui, bytes: &[u8]) {
	if menu_item(ui, icons::COPY, "Copy as hex") {
		ui.ctx().copy_text(hex_string(bytes));
	}
	if menu_item(ui, icons::BRACKETS_CURLY, "Copy as C array") {
		ui.ctx().copy_text(c_array(bytes));
	}
	if menu_item(ui, icons::TEXT_AA, "Copy as text") {
		ui.ctx().copy_text(
			bytes
				.iter()
				.map(|&byte| if byte.is_ascii_graphic() || byte == b' ' { byte as char } else { '.' })
				.collect(),
		);
	}
}

/// Formats bytes as a C initializer, sixteen per line.
pub fn c_array(bytes: &[u8]) -> String {
	use std::fmt::Write;

	let mut text = format!("unsigned char data[{}] = {{\n", bytes.len());
	for line in bytes.chunks(16) {
		text.push('\t');
		for byte in line {
			let _ = write!(text, "0x{byte:02X}, ");
		}
		text.pop();
		text.push('\n');
	}
	text.push_str("};\n");

	text
}

/// What the user chose in an image's context menu, for actions the caller carries out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageAction {
	/// Save the image as a PNG file.
	Save,
	/// Replace the image with a file the user picks. An image offering this also takes a file
	/// dropped on it; the caller handles the drop.
	Replace,
}

impl ImageAction {
	fn menu_entry(self) -> (&'static str, &'static str) {
		match self {
			Self::Save => (icons::DOWNLOAD_SIMPLE, "Save as PNG"),
			Self::Replace => (icons::IMAGE_SQUARE, "Replace..."),
		}
	}
}

/// Shows an image with a context menu to copy it, plus the actions the caller offers. Copying
/// puts the pixels on the clipboard.
pub fn image(
	ui: &mut Ui,
	source: egui::ImageSource<'_>,
	pixels: Option<&egui::ColorImage>,
	size: egui::Vec2,
	offers: &[ImageAction],
) -> Option<ImageAction> {
	let response = ui.add(egui::Image::new(source).fit_to_exact_size(size).sense(egui::Sense::click()));

	image_menu(ui, &response, pixels, offers)
}

/// Gives `response`, an image or an empty slot for one, the image menu, opened by either click:
/// "Copy image" when there are `pixels`, then `offers`. Its rect lights up on hover with the
/// pointer cursor so the menu can be found, and in the accent color while files are dragged over
/// an image that offers [`ImageAction::Replace`].
pub fn image_menu(
	ui: &Ui,
	response: &Response,
	pixels: Option<&egui::ColorImage>,
	offers: &[ImageAction],
) -> Option<ImageAction> {
	if pixels.is_none() && offers.is_empty() {
		return None;
	}

	let colors = theme::colors(ui);
	let takes_drop = offers.contains(&ImageAction::Replace);
	let dragging_files = takes_drop && ui.ctx().input(|input| !input.raw.hovered_files.is_empty());
	let highlight = if dragging_files && response.contains_pointer() {
		Some(colors.accent)
	} else if response.hovered() || response.context_menu_opened() {
		Some(colors.dim)
	} else {
		None
	};
	if let Some(color) = highlight {
		ui.painter().rect_stroke(response.rect, 4.0, egui::Stroke::new(1.5, color), egui::StrokeKind::Inside);
	}
	if response.hovered() {
		ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
	}

	let mut chosen = None;
	let open = (response.clicked() || response.secondary_clicked()).then_some(egui::SetOpenCommand::Bool(true));
	egui::Popup::context_menu(response).open_memory(open).show(|ui| {
		if let Some(pixels) = pixels
			&& menu_item(ui, icons::COPY, "Copy image")
		{
			ui.ctx().copy_image(pixels.clone());
		}
		for offer in offers {
			let (icon, label) = offer.menu_entry();
			if menu_item(ui, icon, label) {
				chosen = Some(*offer);
			}
		}
	});

	chosen
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn c_arrays_wrap_at_sixteen_bytes() {
		let bytes: Vec<u8> = (0..18).collect();
		let text = c_array(&bytes);

		assert_eq!(
			text,
			"unsigned char data[18] = {\n\t0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,\n\t0x10, 0x11,\n};\n"
		);
	}
}
