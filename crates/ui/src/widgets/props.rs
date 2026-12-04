use egui::RichText;
use egui::Ui;
use egui_phosphor::regular as icons;

use crate::theme;
use crate::widgets::copy::value_menu;

/// A two-column grid of labeled values. Every value has a copy context menu, and monospace values
/// also copy on click.
pub struct PropertyGrid<'u> {
	ui: &'u mut Ui,
}

impl PropertyGrid<'_> {
	/// Shows a grid with `id_salt`, filled by `add_rows`.
	pub fn show(
		ui: &mut Ui,
		id_salt: impl std::hash::Hash + std::fmt::Debug,
		add_rows: impl FnOnce(&mut PropertyGrid<'_>),
	) {
		egui::Grid::new(id_salt)
			.num_columns(2)
			// Headings take a row of their own, which would shift alternating stripes.
			.striped(false)
			.spacing([18.0, 6.0])
			.min_col_width(110.0)
			.show(ui, |ui| {
				let mut grid = PropertyGrid { ui };
				add_rows(&mut grid);
			});
	}

	fn label(&mut self, label: &str) {
		let colors = theme::colors(self.ui);
		self.ui.label(RichText::new(label).color(colors.dim));
	}

	/// A plain text value.
	pub fn text(&mut self, label: &str, value: impl Into<String>) {
		self.label(label);
		let value = value.into();
		let response = self.ui.add(egui::Label::new(&value).selectable(true));
		value_menu(&response, Some(label), &value);
		self.ui.end_row();
	}

	/// A monospace value such as an ID or a hash. Clicking it copies it.
	pub fn mono(&mut self, label: &str, value: impl Into<String>) {
		self.label(label);
		let value = value.into();
		let response = self
			.ui
			.add(egui::Label::new(RichText::new(&value).monospace()).sense(egui::Sense::click()))
			.on_hover_cursor(egui::CursorIcon::Copy)
			.on_hover_text(format!("{}  Click to copy", icons::COPY));
		if response.clicked() {
			self.ui.ctx().copy_text(value.clone());
		}
		value_menu(&response, Some(label), &value);
		self.ui.end_row();
	}

	/// A value that is present or absent, shown dimmed when absent.
	pub fn optional(&mut self, label: &str, value: Option<impl Into<String>>) {
		match value {
			Some(value) => self.text(label, value),
			None => {
				self.label(label);
				let colors = theme::colors(self.ui);
				self.ui.label(RichText::new("None").color(colors.dim));
				self.ui.end_row();
			}
		}
	}

	/// A pass or fail status with a short explanation.
	pub fn status(&mut self, label: &str, ok: bool, text: impl Into<String>) {
		self.label(label);
		let colors = theme::colors(self.ui);
		let (icon, color) = if ok { (icons::CHECK_CIRCLE, colors.ok) } else { (icons::X_CIRCLE, colors.error) };
		let text = text.into();
		let response = self.ui.label(RichText::new(format!("{icon}  {text}")).color(color));
		value_menu(&response, Some(label), &text);
		self.ui.end_row();
	}

	/// A row whose value is any widget, such as an editor.
	pub fn row<R>(&mut self, label: &str, add_value: impl FnOnce(&mut Ui) -> R) -> R {
		self.label(label);
		let inner = add_value(self.ui);
		self.ui.end_row();

		inner
	}

	/// A group heading spanning both columns.
	pub fn heading(&mut self, title: &str) {
		let colors = theme::colors(self.ui);
		self.ui.label(RichText::new(title).strong().color(colors.strong));
		self.ui.end_row();
	}
}
