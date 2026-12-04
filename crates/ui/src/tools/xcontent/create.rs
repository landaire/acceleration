//! The fields a new package starts from. The package then opens in the tab to take files,
//! images and the other header fields before its first save.

use egui::Align;
use egui::Layout;
use egui::TextStyle;
use egui::Ui;
use egui_phosphor::regular as icons;
use xcontent::ContentType;
use xcontent::RequiredMetadata;
use xenon_types::TitleId;

use crate::theme;
use crate::tools::xcontent::header::CONTENT_TYPES;
use crate::tools::xcontent::header::content_type_label;
use crate::tools::xcontent::signing::SignatureChoice;
use crate::widgets::common::page;
use crate::widgets::common::parse_hex;
use crate::widgets::common::quiet_button;
use crate::widgets::common::view_bar;
use crate::widgets::props::PropertyGrid;

pub enum CreateAction {
	Create { required: RequiredMetadata, signature: SignatureChoice },
	Cancel,
}

pub struct CreateForm {
	content_type: ContentType,
	title_id: String,
	display_name: String,
	signature: SignatureChoice,
}

impl CreateForm {
	pub fn new() -> Self {
		Self {
			content_type: ContentType::SavedGame,
			title_id: "FFFE07D1".to_owned(),
			display_name: String::new(),
			signature: SignatureChoice::Con,
		}
	}

	fn required(&self) -> Option<RequiredMetadata> {
		let title_id = u32::from_be_bytes(parse_hex::<4>(&self.title_id)?);
		let display_name = self.display_name.trim();
		if display_name.is_empty() {
			return None;
		}

		Some(RequiredMetadata {
			content_type: self.content_type,
			title_id: TitleId(title_id),
			display_name: display_name.to_owned(),
		})
	}

	pub fn show(&mut self, ui: &mut Ui) -> Option<CreateAction> {
		let colors = theme::colors(ui);
		let required = self.required();
		let mut create = false;
		let mut cancel = false;
		let mut view = ();
		view_bar(ui, &mut view, &[((), "New package")], |ui| {
			ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
				create =
					ui.add_enabled(required.is_some(), egui::Button::new(format!("{}  Create", icons::PLUS))).clicked();
				cancel = quiet_button(ui, icons::X, "Cancel").clicked();
			});
		});

		egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
			page(ui, |ui| {
				ui.set_max_width(640.0);
				PropertyGrid::show(ui, "xcontent_create", |grid| {
					grid.row("Content type", |ui| {
						egui::ComboBox::from_id_salt("xcontent_create_type")
							.width(260.0)
							.selected_text(content_type_label(self.content_type))
							.show_ui(ui, |ui| {
								for (content_type, label) in CONTENT_TYPES {
									ui.selectable_value(
										&mut self.content_type,
										content_type,
										format!("{label} ({:08X})", content_type as u32),
									);
								}
							});
					});
					grid.row("Title ID", |ui| {
						let valid = parse_hex::<4>(&self.title_id).is_some();
						let mut edit = egui::TextEdit::singleline(&mut self.title_id)
							.font(TextStyle::Monospace)
							.char_limit(8)
							.desired_width(90.0);
						if !valid {
							edit = edit.text_color(colors.error);
						}
						ui.add(edit)
					});
					let name = grid.row("Display name", |ui| {
						ui.add(egui::TextEdit::singleline(&mut self.display_name).char_limit(127).desired_width(320.0))
					});
					create |= name.lost_focus() && name.ctx.input(|input| input.key_pressed(egui::Key::Enter));
					grid.row("Sign as", |ui| {
						egui::ComboBox::from_id_salt("xcontent_create_signature")
							.width(64.0)
							.selected_text(self.signature.label())
							.show_ui(ui, |ui| {
								for choice in SignatureChoice::ALL {
									ui.selectable_value(&mut self.signature, choice, choice.label());
								}
							});
					});
				});
			});
		});

		if cancel {
			return Some(CreateAction::Cancel);
		}
		let required = required.filter(|_| create)?;

		Some(CreateAction::Create { required, signature: self.signature })
	}
}
