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

/// The start page: a way to open a file and a tile per tool.
pub fn show(ui: &mut Ui, on_action: &mut dyn FnMut(StartAction)) {
	const TILE_WIDTH: f32 = 290.0;
	const TILE_HEIGHT: f32 = 60.0;
	const TILE_GAP: f32 = 8.0;

	let colors = theme::colors(ui);
	egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
		ui.add_space(48.0);
		let columns = ((ui.available_width() - 48.0) / (TILE_WIDTH + TILE_GAP)).floor().clamp(1.0, 3.0) as usize;
		let grid_width = columns as f32 * (TILE_WIDTH + TILE_GAP) - TILE_GAP;
		let margin = ((ui.available_width() - grid_width) / 2.0).max(24.0);

		ui.horizontal(|ui| {
			ui.add_space(margin);
			ui.vertical(|ui| {
				ui.set_width(grid_width);
				ui.horizontal(|ui| {
					ui.add_space(6.0);
					if ui.button(format!("{}  Open file", icons::FOLDER_OPEN)).clicked() {
						on_action(StartAction::Open);
					}
					ui.label(RichText::new("or drop one anywhere").color(colors.dim));
				});
				ui.add_space(28.0);
				ui.horizontal(|ui| {
					ui.add_space(6.0);
					ui.label(RichText::new("New").small().strong().color(colors.dim));
				});
				ui.add_space(4.0);

				let kinds: Vec<ToolKind> = ToolKind::available().collect();
				for row in kinds.chunks(columns) {
					ui.horizontal(|ui| {
						ui.spacing_mut().item_spacing.x = TILE_GAP;
						for kind in row {
							if tool_tile(ui, *kind, egui::vec2(TILE_WIDTH, TILE_HEIGHT)).clicked() {
								on_action(StartAction::New(*kind));
							}
						}
					});
					ui.add_space(2.0);
				}
			});
		});
	});
}

/// A tool's icon, name and summary; framed only while hovered.
fn tool_tile(ui: &mut Ui, kind: ToolKind, size: egui::Vec2) -> egui::Response {
	let colors = theme::colors(ui);
	let (rect, response) = ui.allocate_exact_size(size, Sense::click());
	let painter = ui.painter_at(rect);
	if response.hovered() {
		let visuals = &ui.visuals().widgets.hovered;
		painter.rect(rect, 6.0, visuals.weak_bg_fill, egui::Stroke::NONE, egui::StrokeKind::Inside);
	}

	let icon_center = egui::pos2(rect.left() + 24.0, rect.center().y);
	painter.text(
		icon_center,
		egui::Align2::CENTER_CENTER,
		kind.icon(),
		egui::FontId::proportional(24.0),
		colors.accent,
	);
	let text_left = rect.left() + 50.0;
	painter.text(
		egui::pos2(text_left, rect.center().y - 9.0),
		egui::Align2::LEFT_CENTER,
		kind.name(),
		egui::FontId::proportional(14.5),
		colors.strong,
	);
	painter.text(
		egui::pos2(text_left, rect.center().y + 10.0),
		egui::Align2::LEFT_CENTER,
		kind.summary(),
		egui::FontId::proportional(12.0),
		colors.dim,
	);

	response.on_hover_cursor(egui::CursorIcon::PointingHand)
}
