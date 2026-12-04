use egui::Align;
use egui::Layout;
use egui::RichText;
use egui::Sense;
use egui::Ui;
use egui_phosphor::regular as icons;

use crate::theme;
use crate::tools::ToolKind;

pub enum StartAction {
	New(ToolKind),
	Open,
}

/// The start page: a card per tool and a way to open a file.
pub fn show(ui: &mut Ui, on_action: &mut dyn FnMut(StartAction)) {
	const CARD_WIDTH: f32 = 290.0;
	const CARD_HEIGHT: f32 = 76.0;

	let colors = theme::colors(ui);
	egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
		ui.add_space(36.0);
		let columns = ((ui.available_width() - 48.0) / (CARD_WIDTH + 12.0)).floor().clamp(1.0, 3.0) as usize;
		let grid_width = columns as f32 * (CARD_WIDTH + 12.0) - 12.0;
		let margin = ((ui.available_width() - grid_width) / 2.0).max(24.0);

		ui.horizontal(|ui| {
			ui.add_space(margin);
			ui.vertical(|ui| {
				ui.set_width(grid_width);
				ui.horizontal(|ui| {
					ui.label(RichText::new("Open a file or start a tool").size(20.0).color(colors.strong));
					ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
						if ui.button(format!("{}  Open file", icons::FOLDER_OPEN)).clicked() {
							on_action(StartAction::Open);
						}
					});
				});
				ui.label(
					RichText::new("Files dropped anywhere in the window open in the matching tool.").color(colors.dim),
				);
				ui.add_space(18.0);

				let kinds: Vec<ToolKind> = ToolKind::available().collect();
				for row in kinds.chunks(columns) {
					ui.horizontal(|ui| {
						for kind in row {
							if tool_card(ui, *kind, egui::vec2(CARD_WIDTH, CARD_HEIGHT)).clicked() {
								on_action(StartAction::New(*kind));
							}
							ui.add_space(4.0);
						}
					});
					ui.add_space(8.0);
				}
			});
		});
	});
}

fn tool_card(ui: &mut Ui, kind: ToolKind, size: egui::Vec2) -> egui::Response {
	let colors = theme::colors(ui);
	let (rect, response) = ui.allocate_exact_size(size, Sense::click());
	let hovered = response.hovered();
	let fill = if hovered { ui.visuals().widgets.hovered.bg_fill } else { colors.card };
	let stroke = if hovered { ui.visuals().widgets.hovered.bg_stroke } else { egui::Stroke::new(1.0, colors.border) };
	let painter = ui.painter_at(rect);
	painter.rect(rect, 8.0, fill, stroke, egui::StrokeKind::Inside);

	let icon_center = egui::pos2(rect.left() + 34.0, rect.center().y);
	painter.text(
		icon_center,
		egui::Align2::CENTER_CENTER,
		kind.icon(),
		egui::FontId::proportional(26.0),
		colors.accent,
	);
	let text_left = rect.left() + 62.0;
	painter.text(
		egui::pos2(text_left, rect.center().y - 10.0),
		egui::Align2::LEFT_CENTER,
		kind.name(),
		egui::FontId::proportional(15.0),
		colors.strong,
	);
	painter.text(
		egui::pos2(text_left, rect.center().y + 11.0),
		egui::Align2::LEFT_CENTER,
		kind.summary(),
		egui::FontId::proportional(12.0),
		colors.dim,
	);

	response.on_hover_cursor(egui::CursorIcon::PointingHand)
}
