use egui::Align;
use egui::Layout;
use egui::Margin;
use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;

use crate::tasks::Progress;
use crate::theme;

/// Inner margin of a tab page.
pub const PAGE_MARGIN: Margin = Margin::symmetric(14, 10);

/// Lays out a tab page with the standard margin.
pub fn page<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
	egui::Frame::new().inner_margin(PAGE_MARGIN).show(ui, add_contents).inner
}

/// A titled group of content. It has no frame: the title and spacing set it apart, so a page
/// of groups reads as one surface.
pub fn card<R>(ui: &mut Ui, title: Option<&str>, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
	let colors = theme::colors(ui);
	egui::Frame::new()
		.inner_margin(Margin { left: 2, right: 2, top: 4, bottom: 10 })
		.show(ui, |ui| {
			ui.set_width(ui.available_width());
			if let Some(title) = title {
				ui.label(RichText::new(title).small().strong().color(colors.dim));
				ui.add_space(6.0);
			}
			add_contents(ui)
		})
		.inner
}

/// A row of controls above a view, separated from it by a line.
pub fn toolbar<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
	let inner = egui::Frame::new()
		.inner_margin(Margin::symmetric(10, 6))
		.show(ui, |ui| ui.horizontal(|ui| add_contents(ui)).inner)
		.inner;
	ui.separator();

	inner
}

/// A secondary action: an icon and a label without a frame, shown as a button on hover.
pub fn quiet_button(ui: &mut Ui, icon: &str, label: &str) -> egui::Response {
	ui.add(egui::Button::new(format!("{icon}  {label}")).frame_when_inactive(false))
}

/// The "More" menu of a toolbar: a frameless three-dot button holding rarely used actions.
pub fn overflow_menu<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> Option<R> {
	let button = egui::Button::new(RichText::new(icons::DOTS_THREE).size(16.0)).frame_when_inactive(false);
	let (response, inner) = egui::containers::menu::MenuButton::from_button(button).ui(ui, add_contents);
	response.on_hover_text("More");

	inner.map(|inner| inner.inner)
}

/// Height of a [`view_bar`].
const VIEW_BAR_HEIGHT: f32 = 34.0;

/// A tab strip switching between the views of a tool, with `actions` to its right. The active
/// tab is underlined where the strip meets the view. Returns what `actions` returns.
pub fn view_bar<T, R>(ui: &mut Ui, current: &mut T, views: &[(T, &str)], actions: impl FnOnce(&mut Ui) -> R) -> R
where
	T: Copy + PartialEq,
{
	let colors = theme::colors(ui);
	let inner = egui::Frame::new().inner_margin(Margin { left: 6, right: 10, top: 0, bottom: 0 }).show(ui, |ui| {
		ui.horizontal(|ui| {
			ui.set_height(VIEW_BAR_HEIGHT);
			ui.spacing_mut().item_spacing.x = 0.0;
			for (value, label) in views {
				if view_tab(ui, colors, label, *current == *value).clicked() {
					*current = *value;
				}
			}
			ui.spacing_mut().item_spacing.x = 8.0;
			ui.add_space(12.0);
			actions(ui)
		})
		.inner
	});

	// The border spans the whole view, however little of it the tabs and actions fill.
	let bottom = inner.response.rect.bottom();
	ui.painter().hline(ui.max_rect().x_range(), bottom, egui::Stroke::new(1.0, colors.border));

	inner.inner
}

fn view_tab(ui: &mut Ui, colors: &theme::Colors, label: &str, active: bool) -> egui::Response {
	const PADDING_X: f32 = 12.0;
	const UNDERLINE: f32 = 2.0;

	let font = egui::TextStyle::Button.resolve(ui.style());
	let galley = ui.painter().layout_no_wrap(label.to_owned(), font, colors.strong);
	let size = egui::vec2(galley.size().x + PADDING_X * 2.0, VIEW_BAR_HEIGHT);
	let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());

	let text_color = if active || response.hovered() { colors.strong } else { colors.dim };
	let text_pos = egui::pos2(rect.left() + PADDING_X, rect.center().y - galley.size().y / 2.0);
	ui.painter().galley_with_override_text_color(text_pos, galley, text_color);
	if active {
		let underline = egui::Rect::from_min_max(
			egui::pos2(rect.left() + 4.0, rect.bottom() - UNDERLINE),
			egui::pos2(rect.right() - 4.0, rect.bottom()),
		);
		ui.painter().rect_filled(underline, 1.0, colors.accent);
	}

	response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A toolbar button: an icon and a short label.
pub fn tool_button(ui: &mut Ui, icon: &str, label: &str) -> egui::Response {
	ui.button(format!("{icon}  {label}"))
}

/// A toolbar button with only an icon and a hover text.
pub fn icon_button(ui: &mut Ui, icon: &str, hover: &str) -> egui::Response {
	ui.add(egui::Button::new(RichText::new(icon).size(16.0)).frame(false)).on_hover_text(hover)
}

/// The view of a tab with nothing open: an icon, a title, a hint and actions.
pub fn empty_state(ui: &mut Ui, icon: &str, title: &str, hint: &str, actions: impl FnOnce(&mut Ui)) {
	let colors = theme::colors(ui);
	ui.with_layout(Layout::top_down(Align::Center), |ui| {
		ui.add_space((ui.available_height() * 0.28).max(24.0));
		ui.label(RichText::new(icon).size(44.0).color(colors.dim));
		ui.add_space(8.0);
		ui.label(RichText::new(title).size(18.0).color(colors.strong));
		ui.add_space(2.0);
		ui.label(RichText::new(hint).color(colors.dim));
		ui.add_space(14.0);
		// egui cannot center a row of unknown width, so the row is offset by last frame's width.
		let width_id = ui.scope_id().with("empty state actions");
		let previous_width = ui.ctx().data(|data| data.get_temp::<f32>(width_id)).unwrap_or(0.0);
		let available = ui.available_width();
		ui.horizontal(|ui| {
			ui.add_space(((available - previous_width) / 2.0).max(0.0));
			let start = ui.cursor().min.x;
			actions(ui);
			let width = ui.min_rect().max.x - start;
			if (width - previous_width).abs() > 0.5 {
				ui.ctx().data_mut(|data| data.insert_temp(width_id, width));
				ui.ctx().request_repaint();
			}
		});
	});
}

/// A spinner with a status line and a bar when the progress has a total.
pub fn progress_view(ui: &mut Ui, title: &str, progress: Option<&Progress>) {
	let colors = theme::colors(ui);
	ui.with_layout(Layout::top_down(Align::Center), |ui| {
		ui.add_space((ui.available_height() * 0.3).max(24.0));
		ui.spinner();
		ui.add_space(8.0);
		ui.label(RichText::new(title).color(colors.strong));
		let Some(progress) = progress else {
			return;
		};
		let status = progress.status();
		if !status.is_empty() {
			ui.label(RichText::new(status).color(colors.dim));
		}
		if let Some(fraction) = progress.fraction() {
			ui.add(egui::ProgressBar::new(fraction).desired_width(280.0).show_percentage());
		}
	});
}

/// An error banner with the message, which the user can dismiss.
pub fn error_banner(ui: &mut Ui, message: &str) -> bool {
	let colors = theme::colors(ui);
	let mut dismissed = false;
	egui::Frame::new()
		.fill(colors.error.gamma_multiply(0.12))
		.stroke(egui::Stroke::new(1.0, colors.error.gamma_multiply(0.5)))
		.corner_radius(4)
		.inner_margin(Margin::symmetric(10, 6))
		.show(ui, |ui| {
			ui.horizontal_top(|ui| {
				ui.label(RichText::new(icons::WARNING_CIRCLE).color(colors.error));
				// Leaves room for the close button so long messages wrap instead of running under it.
				let text_width = (ui.available_width() - 24.0).max(40.0);
				ui.allocate_ui(egui::vec2(text_width, 0.0), |ui| {
					ui.add(egui::Label::new(RichText::new(message).color(colors.error)).wrap());
				});
				if ui.add(egui::Button::new(icons::X).frame(false)).clicked() {
					dismissed = true;
				}
			});
		});

	dismissed
}

/// Formats a byte count with binary units.
pub fn format_size(bytes: u64) -> String {
	const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];

	if bytes < 1024 {
		return format!("{bytes} B");
	}

	let mut value = bytes as f64;
	let mut unit = 0;
	while value >= 1024.0 && unit < UNITS.len() - 1 {
		value /= 1024.0;
		unit += 1;
	}

	format!("{value:.1} {}", UNITS[unit])
}

/// Formats bytes as uppercase hex without separators.
pub fn hex_string(bytes: &[u8]) -> String {
	use std::fmt::Write;

	let mut text = String::with_capacity(bytes.len() * 2);
	for byte in bytes {
		let _ = write!(text, "{byte:02X}");
	}

	text
}

/// Parses hex digits, ignoring spaces, into exactly `N` bytes.
pub fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
	let digits: Vec<u8> = text.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
	if digits.len() != N * 2 {
		return None;
	}

	let mut out = [0u8; N];
	for (index, pair) in digits.as_chunks::<2>().0.iter().enumerate() {
		let text = std::str::from_utf8(pair).ok()?;
		out[index] = u8::from_str_radix(text, 16).ok()?;
	}

	Some(out)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn sizes_use_binary_units() {
		assert_eq!(format_size(512), "512 B");
		assert_eq!(format_size(1536), "1.5 KiB");
		assert_eq!(format_size(3 * 1024 * 1024 * 1024), "3.0 GiB");
	}

	#[test]
	fn hex_round_trips() {
		assert_eq!(parse_hex::<4>("de ad BE ef"), Some([0xDE, 0xAD, 0xBE, 0xEF]));
		assert_eq!(parse_hex::<4>("deadbe"), None);
		assert_eq!(hex_string(&[0x0A, 0xFF]), "0AFF");
	}
}
