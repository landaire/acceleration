mod palette;
mod style;

use egui::Color32;

pub use style::dock_style;

/// The user's theme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum ThemeChoice {
	#[default]
	System,
	Dark,
	Light,
}

impl ThemeChoice {
	pub const ALL: [Self; 3] = [Self::System, Self::Dark, Self::Light];

	pub fn label(self) -> &'static str {
		match self {
			Self::System => "System",
			Self::Dark => "Dark",
			Self::Light => "Light",
		}
	}
}

/// Colors with a meaning, resolved for the current theme.
pub struct Colors {
	pub ok: Color32,
	pub warn: Color32,
	pub error: Color32,
	pub dim: Color32,
	pub strong: Color32,
	pub accent: Color32,
	pub folder: Color32,
	pub border: Color32,
	pub card: Color32,
}

const DARK: Colors = Colors {
	ok: palette::dark::OK,
	warn: palette::dark::WARN,
	error: palette::dark::ERROR,
	dim: palette::dark::TEXT_DIM,
	strong: palette::dark::TEXT_BRIGHT,
	accent: palette::dark::ACCENT,
	folder: palette::dark::FOLDER,
	border: palette::dark::BORDER,
	card: palette::dark::CARD,
};

const LIGHT: Colors = Colors {
	ok: palette::light::OK,
	warn: palette::light::WARN,
	error: palette::light::ERROR,
	dim: palette::light::TEXT_DIM,
	strong: palette::light::TEXT_BRIGHT,
	accent: palette::light::ACCENT,
	folder: palette::light::FOLDER,
	border: palette::light::BORDER,
	card: palette::light::CARD,
};

/// Registers both themes and the icon font. Call once before the first frame.
pub fn install(ctx: &egui::Context) {
	let mut fonts = egui::FontDefinitions::default();
	egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
	// Icons appear in monospace labels too, such as paths; the library only adds them to
	// proportional text.
	if let Some(monospace) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
		monospace.push("phosphor".to_owned());
	}
	ctx.set_fonts(fonts);

	ctx.set_style_of(egui::Theme::Dark, style::dark_style());
	ctx.set_style_of(egui::Theme::Light, style::light_style());
	egui_extras::install_image_loaders(ctx);
}

pub fn apply(ctx: &egui::Context, choice: ThemeChoice) {
	let preference = match choice {
		ThemeChoice::System => egui::ThemePreference::System,
		ThemeChoice::Dark => egui::ThemePreference::Dark,
		ThemeChoice::Light => egui::ThemePreference::Light,
	};
	ctx.set_theme(preference);
}

pub fn colors(ui: &egui::Ui) -> &'static Colors {
	if ui.visuals().dark_mode { &DARK } else { &LIGHT }
}
