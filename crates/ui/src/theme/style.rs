use egui::Color32;
use egui::CornerRadius;
use egui::FontFamily;
use egui::FontId;
use egui::Margin;
use egui::Stroke;
use egui::Style;
use egui::TextStyle;
use egui::Vec2;
use egui::Visuals;
use egui::epaint::Shadow;
use egui::style::Interaction;
use egui::style::ScrollStyle;
use egui::style::Selection;
use egui::style::Spacing;
use egui::style::TextCursorStyle;
use egui::style::WidgetVisuals;
use egui::style::Widgets;

use crate::theme::palette;

/// The colors of one theme that `Visuals` does not carry.
struct Tones {
	surface: Color32,
	panel: Color32,
	card: Color32,
	widget: Color32,
	widget_hot: Color32,
	extreme: Color32,
	border: Color32,
	border_bright: Color32,
	faint: Color32,
	selection: Color32,
	accent: Color32,
	text: Color32,
	text_dim: Color32,
	text_bright: Color32,
	warn: Color32,
	error: Color32,
	link: Color32,
}

const DARK: Tones = Tones {
	surface: palette::dark::SURFACE,
	panel: palette::dark::PANEL,
	card: palette::dark::CARD,
	widget: palette::dark::WIDGET,
	widget_hot: palette::dark::WIDGET_HOT,
	extreme: palette::dark::EXTREME,
	border: palette::dark::BORDER,
	border_bright: palette::dark::BORDER_BRIGHT,
	faint: palette::dark::FAINT,
	selection: palette::dark::SELECTION,
	accent: palette::dark::ACCENT,
	text: palette::dark::TEXT,
	text_dim: palette::dark::TEXT_DIM,
	text_bright: palette::dark::TEXT_BRIGHT,
	warn: palette::dark::WARN,
	error: palette::dark::ERROR,
	link: palette::dark::LINK,
};

const LIGHT: Tones = Tones {
	surface: palette::light::SURFACE,
	panel: palette::light::PANEL,
	card: palette::light::CARD,
	widget: palette::light::WIDGET,
	widget_hot: palette::light::WIDGET_HOT,
	extreme: palette::light::EXTREME,
	border: palette::light::BORDER,
	border_bright: palette::light::BORDER_BRIGHT,
	faint: palette::light::FAINT,
	selection: palette::light::SELECTION,
	accent: palette::light::ACCENT,
	text: palette::light::TEXT,
	text_dim: palette::light::TEXT_DIM,
	text_bright: palette::light::TEXT_BRIGHT,
	warn: palette::light::WARN,
	error: palette::light::ERROR,
	link: palette::light::LINK,
};

pub fn dark_style() -> Style {
	base_style(visuals(&DARK, Visuals::dark(), 140))
}

pub fn light_style() -> Style {
	base_style(visuals(&LIGHT, Visuals::light(), 50))
}

fn base_style(visuals: Visuals) -> Style {
	let text_styles = [
		(TextStyle::Small, FontId::new(11.0, FontFamily::Proportional)),
		(TextStyle::Body, FontId::new(13.5, FontFamily::Proportional)),
		(TextStyle::Button, FontId::new(13.5, FontFamily::Proportional)),
		(TextStyle::Heading, FontId::new(18.0, FontFamily::Proportional)),
		(TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace)),
	]
	.into();

	Style {
		text_styles,
		spacing: Spacing {
			item_spacing: Vec2 { x: 8.0, y: 6.0 },
			window_margin: Margin::same(10),
			button_padding: Vec2 { x: 10.0, y: 4.0 },
			menu_margin: Margin::same(6),
			indent: 18.0,
			interact_size: Vec2 { x: 42.0, y: 24.0 },
			slider_width: 140.0,
			combo_width: 140.0,
			text_edit_width: 280.0,
			icon_width: 16.0,
			icon_width_inner: 9.0,
			icon_spacing: 6.0,
			tooltip_width: 520.0,
			indent_ends_with_horizontal_line: false,
			combo_height: 260.0,
			scroll: ScrollStyle {
				bar_width: 10.0,
				handle_min_length: 18.0,
				bar_inner_margin: 3.0,
				bar_outer_margin: 1.0,
				..ScrollStyle::floating()
			},
			..Default::default()
		},
		interaction: Interaction {
			resize_grab_radius_side: 6.0,
			resize_grab_radius_corner: 12.0,
			show_tooltips_only_when_still: true,
			// A selectable label takes clicks and drags itself, so rows of labels in a clickable
			// table or list never see them. Values are copied through their context menus.
			selectable_labels: false,
			..Default::default()
		},
		visuals,
		animation_time: 1.0 / 12.0,
		explanation_tooltips: false,
		..Default::default()
	}
}

fn widget(fill: Color32, stroke: Color32, text: Color32, expansion: f32) -> WidgetVisuals {
	WidgetVisuals {
		bg_fill: fill,
		weak_bg_fill: fill,
		bg_stroke: Stroke { width: 1.0, color: stroke },
		corner_radius: CornerRadius::same(4),
		fg_stroke: Stroke { width: 1.0, color: text },
		expansion,
	}
}

fn visuals(tones: &Tones, base: Visuals, shadow_alpha: u8) -> Visuals {
	Visuals {
		override_text_color: None,
		widgets: Widgets {
			noninteractive: widget(tones.card, tones.border, tones.text_dim, 0.0),
			inactive: widget(tones.widget, tones.border, tones.text, 0.0),
			hovered: widget(tones.widget_hot, tones.border_bright, tones.text_bright, 1.0),
			active: widget(tones.widget_hot, tones.accent, tones.text_bright, 1.0),
			open: widget(tones.widget_hot, tones.border_bright, tones.text, 0.0),
		},
		selection: Selection { bg_fill: tones.selection, stroke: Stroke { width: 1.0, color: tones.text_bright } },
		hyperlink_color: tones.link,
		faint_bg_color: tones.faint,
		extreme_bg_color: tones.extreme,
		code_bg_color: tones.surface,
		warn_fg_color: tones.warn,
		error_fg_color: tones.error,
		window_corner_radius: CornerRadius::same(8),
		window_shadow: Shadow {
			spread: 0,
			color: Color32::from_rgba_premultiplied(0, 0, 0, shadow_alpha),
			blur: 24,
			offset: [0, 16],
		},
		window_fill: tones.panel,
		window_stroke: Stroke { width: 1.0, color: tones.border },
		menu_corner_radius: CornerRadius::same(6),
		panel_fill: tones.panel,
		popup_shadow: Shadow {
			spread: 0,
			color: Color32::from_rgba_premultiplied(0, 0, 0, shadow_alpha.saturating_sub(20)),
			blur: 16,
			offset: [0, 8],
		},
		resize_corner_size: 12.0,
		text_cursor: TextCursorStyle {
			stroke: Stroke { width: 2.0, color: tones.accent },
			preview: false,
			..Default::default()
		},
		button_frame: true,
		collapsing_header_frame: false,
		indent_has_left_vline: true,
		striped: true,
		slider_trailing_fill: true,
		..base
	}
}

/// Tab strip styling, matching `view_bar`: tabs are labels on the page's surface, dim until
/// hovered or active. The app underlines the active tab with the accent.
pub fn dock_style(egui_style: &Style) -> egui_dock::Style {
	let tones = if egui_style.visuals.dark_mode { &DARK } else { &LIGHT };

	let mut style = egui_dock::Style::from_egui(egui_style);
	style.tab_bar.bg_fill = tones.panel;
	style.tab_bar.hline_color = tones.border;
	style.tab_bar.corner_radius = CornerRadius::ZERO;
	style.tab_bar.height = 34.0;

	style.tab.active.bg_fill = tones.panel;
	style.tab.active.text_color = tones.text_bright;
	style.tab.active.outline_color = Color32::TRANSPARENT;
	style.tab.active.corner_radius = CornerRadius { nw: 4, ne: 4, sw: 0, se: 0 };
	style.tab.focused = style.tab.active.clone();
	style.tab.inactive = style.tab.active.clone();
	style.tab.inactive.text_color = tones.text_dim;
	style.tab.hovered = style.tab.active.clone();
	style.tab.hovered.bg_fill = tones.widget;
	style.tab.active_with_kb_focus = style.tab.active.clone();
	style.tab.focused_with_kb_focus = style.tab.focused.clone();
	style.tab.inactive_with_kb_focus = style.tab.inactive.clone();
	style.tab.inactive_with_kb_focus.outline_color = tones.accent;
	style.tab.hline_below_active_tab_name = true;
	style.tab.tab_body.stroke = Stroke::NONE;
	style.tab.tab_body.bg_fill = tones.panel;
	style.tab.tab_body.inner_margin = Margin::same(0);

	style.buttons.add_tab_align = egui_dock::TabAddAlign::Left;
	style.buttons.add_tab_bg_fill = tones.widget;
	style.buttons.add_tab_border_color = Color32::TRANSPARENT;

	style.separator.color_dragged = tones.accent;
	style.overlay.selection_color =
		Color32::from_rgba_unmultiplied(tones.accent.r(), tones.accent.g(), tones.accent.b(), 96);
	style
}
