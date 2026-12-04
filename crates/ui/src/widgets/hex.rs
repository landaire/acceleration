use std::ops::Range;
use std::sync::Arc;

use egui::Color32;
use egui::Ui;
use hxy_core::ByteOffset;
use hxy_core::HexSource;
use hxy_core::MemorySource;
use hxy_core::Selection;
use hxy_view::ByteStyle;
use hxy_view::HexView;
use hxy_view::HexViewResponse;
use hxy_view::HighlightPalette;
use hxy_view::ValueHighlight;

/// A byte range painted with a background tint.
#[derive(Debug, Clone)]
pub struct Highlight {
	pub range: Range<u64>,
	pub color: Color32,
}

/// A read-only hex view with highlighted ranges, built on the hxy hex view.
pub struct HexPanel {
	source: Arc<dyn HexSource>,
	selection: Option<Selection>,
	highlights: Vec<Highlight>,
	pending_scroll: Option<u64>,
	id_salt: egui::Id,
}

impl HexPanel {
	pub fn new(id_salt: impl std::hash::Hash + std::fmt::Debug, bytes: impl Into<Arc<[u8]>>) -> Self {
		Self::from_source(id_salt, Arc::new(MemorySource::new(bytes)))
	}

	pub fn from_source(id_salt: impl std::hash::Hash + std::fmt::Debug, source: Arc<dyn HexSource>) -> Self {
		Self {
			source,
			selection: None,
			highlights: Vec::new(),
			pending_scroll: None,
			id_salt: egui::Id::unique(id_salt),
		}
	}

	/// Replaces the highlighted ranges. Later ranges paint over earlier ones.
	pub fn set_highlights(&mut self, highlights: Vec<Highlight>) {
		self.highlights = highlights;
	}

	/// Selects `range` and scrolls it into view.
	pub fn select(&mut self, range: Range<u64>) {
		let end = range.end.max(range.start + 1) - 1;
		self.selection = Some(Selection { anchor: ByteOffset(range.start), cursor: ByteOffset(end) });
		self.pending_scroll = Some(range.start);
	}

	pub fn show(&mut self, ui: &mut Ui) -> HexViewResponse {
		// Copies are capped so a whole-image selection cannot stall the frame.
		const COPY_LIMIT: u64 = 16 * 1024 * 1024;

		let highlights = &self.highlights;
		let selected = self.selection.map(|selection| selection.range());
		let source = self.source.as_ref();
		// Bytes are tinted by class (null, printable, control, ...) in the theme's palette, as hxy
		// does by default. Explicit highlights replace the tint on their bytes, which then show
		// their class in the glyph color instead: a gray field tint would otherwise read as nulls.
		let mut view = HexView::new(source, &mut self.selection)
			.id_salt(self.id_salt)
			.value_highlight(Some(ValueHighlight::Background))
			.minimap(true);
		if !highlights.is_empty() {
			let glyphs = HighlightPalette::for_theme_and_mode(ui.visuals().dark_mode, ValueHighlight::Text);
			view = view.byte_styler(move |byte, offset| {
				let position = offset.get();
				let color = highlights
					.iter()
					.rev()
					.find(|highlight| highlight.range.contains(&position))
					.map(|highlight| highlight.color);
				ByteStyle { bg: color, fg: color.map(|_| glyphs.color_for(byte)) }
			});
		}
		if let Some(offset) = self.pending_scroll.take() {
			view = view.scroll_to_byte(ByteOffset(offset));
		}
		view = view.context_menu(move |ui| {
			let Some(range) = selected else {
				ui.label("Select bytes to copy them");
				return;
			};
			let start = range.start().get();
			if crate::widgets::copy::menu_item(ui, egui_phosphor::regular::HASH, &format!("Copy offset 0x{start:X}")) {
				ui.ctx().copy_text(format!("0x{start:X}"));
			}
			if range.len().0 > COPY_LIMIT {
				ui.label(format!(
					"Selections over {} cannot be copied",
					crate::widgets::common::format_size(COPY_LIMIT)
				));
				return;
			}
			match source.read(range) {
				Ok(bytes) => crate::widgets::copy::bytes_menu_items(ui, &bytes),
				Err(error) => {
					ui.label(error.to_string());
				}
			}
		});

		view.show(ui)
	}
}
