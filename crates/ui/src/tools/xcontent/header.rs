//! The package header: what it records, the editable fields, and the thumbnails.

use egui::RichText;
use egui::TextStyle;
use egui::Ui;
use egui_phosphor::regular as icons;
use xcontent::ContentType;
use xcontent::HeaderImage;
use xcontent::LicenseEntry;
use xcontent::Locale;
use xcontent::RequiredMetadata;
use xcontent::XContentError;
use xcontent::XContentHeader;
use xcontent::xecrypt::ConsoleCertificate;
use xcontent::xecrypt::XContentKeyMaterial;
use xcontent::xecrypt::console::ConsoleKind as CertificateConsoleKind;
use xenon_types::ConsoleId;
use xenon_types::DeviceId;
use xenon_types::MediaId;
use xenon_types::ProfileId;
use xenon_types::SavegameId;
use xenon_types::TitleId;
use xenon_types::Version;

use crate::theme;
use crate::tools::xcontent::IdSet;
use crate::tools::xcontent::XContentSettings;
use crate::tools::xcontent::jobs::SignatureCheck;
use crate::widgets::common::card;
use crate::widgets::common::format_size;
use crate::widgets::common::hex_string;
use crate::widgets::common::parse_hex;
use crate::widgets::common::quiet_button;
use crate::widgets::copy::ImageAction;
use crate::widgets::copy::image_menu;
use crate::widgets::copy::menu_item;
use crate::widgets::props::InfoGrid;
use crate::widgets::props::InfoSections;
use crate::widgets::props::PropertyGrid;

/// Thumbnails are 64 by 64 pixels.
const THUMBNAIL_SIDE: u32 = 64;

pub const CONTENT_TYPES: [(ContentType, &str); 31] = [
	(ContentType::SavedGame, "Saved game"),
	(ContentType::MarketplaceContent, "Marketplace content"),
	(ContentType::Publisher, "Publisher"),
	(ContentType::Xbox360Title, "Xbox 360 title"),
	(ContentType::IPTVPauseBuffer, "IPTV pause buffer"),
	(ContentType::InstalledGame, "Installed game"),
	(ContentType::XboxOriginalGame, "Xbox original game"),
	(ContentType::GameOnDemand, "Game on Demand"),
	(ContentType::AvatarAssetPack, "Avatar asset pack"),
	(ContentType::AvatarItem, "Avatar item"),
	(ContentType::Profile, "Profile"),
	(ContentType::GamerPicture, "Gamer picture"),
	(ContentType::Theme, "Theme"),
	(ContentType::CacheFile, "Cache file"),
	(ContentType::StorageDownload, "Storage download"),
	(ContentType::XboxSavedGame, "Xbox saved game"),
	(ContentType::XboxDownload, "Xbox download"),
	(ContentType::GameDemo, "Game demo"),
	(ContentType::GamerTitle, "Gamer title"),
	(ContentType::Installer, "Installer"),
	(ContentType::GameTrailer, "Game trailer"),
	(ContentType::ArcadeGame, "Arcade game"),
	(ContentType::XNA, "XNA"),
	(ContentType::LicenseStore, "License store"),
	(ContentType::Movie, "Movie"),
	(ContentType::Video, "Video"),
	(ContentType::MusicVideo, "Music video"),
	(ContentType::PodcastVideo, "Podcast video"),
	(ContentType::GameVideo, "Game video"),
	(ContentType::ViralVideo, "Viral video"),
	(ContentType::CommunityGame, "Community game"),
];

pub fn content_type_label(content_type: ContentType) -> String {
	let name = CONTENT_TYPES.iter().find(|(ty, _)| *ty == content_type).map_or("", |(_, label)| label);

	format!("{name} ({:08X})", content_type as u32)
}

pub fn locale_label(locale: Locale) -> &'static str {
	match locale {
		Locale::English => "English",
		Locale::Japanese => "Japanese",
		Locale::German => "German",
		Locale::French => "French",
		Locale::Spanish => "Spanish",
		Locale::Italian => "Italian",
		Locale::Korean => "Korean",
		Locale::TraditionalChinese => "Chinese (Traditional)",
		Locale::Portuguese => "Portuguese",
		Locale::SimplifiedChinese => "Chinese (Simplified)",
		Locale::Polish => "Polish",
		Locale::Russian => "Russian",
	}
}

/// The header of a committed package, and the checks of its hashes and signature once the
/// analysis job has made them.
pub struct HeaderInfo {
	pub header: XContentHeader,
	/// `None` while the analysis job runs.
	pub checks: Option<Result<HeaderChecks, String>>,
}

pub struct HeaderChecks {
	pub signature: SignatureCheck,
	/// The content ID is the hash of the metadata.
	pub content_id_valid: bool,
	/// The hash the signature covers.
	pub header_hash: [u8; 20],
}

impl HeaderInfo {
	pub fn new(image: &HeaderImage) -> Result<Self, XContentError> {
		Ok(Self { header: image.header()?, checks: None })
	}

	pub fn console_certificate(&self) -> Option<&ConsoleCertificate> {
		match &self.header.key_material {
			XContentKeyMaterial::ConsoleSignature(signature) => Some(&signature.certificate),
			XContentKeyMaterial::Signature(..) => None,
		}
	}
}

/// The editable header fields, as text where the user types hex or versions.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct HeaderForm {
	pub metadata_version: u32,
	pub display_names: [String; 12],
	pub descriptions: [String; 12],
	pub title_name: String,
	pub publisher_name: String,
	#[serde(with = "content_type_code")]
	pub content_type: ContentType,
	pub title_id: String,
	pub media_id: String,
	pub savegame_id: String,
	pub version: String,
	pub base_version: String,
	pub transfer_flags: String,
	pub profile_id: String,
	pub device_id: String,
	pub console_id: String,
	/// PNG images.
	pub thumbnail: Vec<u8>,
	pub title_thumbnail: Vec<u8>,
}

/// A content type as its code, for serde.
mod content_type_code {
	use serde::Deserialize;
	use serde::Deserializer;
	use serde::Serializer;
	use xcontent::ContentType;

	pub fn serialize<S: Serializer>(content_type: &ContentType, serializer: S) -> Result<S::Ok, S::Error> {
		serializer.serialize_u32(*content_type as u32)
	}

	pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ContentType, D::Error> {
		let code = u32::deserialize(deserializer)?;
		ContentType::try_from(code).map_err(|_| serde::de::Error::custom(format!("{code:08X} is not a content type")))
	}
}

#[derive(Debug, thiserror::Error)]
pub enum FormError {
	#[error("{field} is not valid")]
	Invalid { field: &'static str },
	#[error(transparent)]
	Header(#[from] XContentError),
}

impl HeaderForm {
	pub fn from_header(header: &XContentHeader) -> Self {
		let metadata = &header.metadata;
		Self {
			metadata_version: metadata.metadata_version,
			display_names: metadata.display_name.each_ref().map(|name| name.to_string()),
			descriptions: metadata.display_description.each_ref().map(|description| description.to_string()),
			title_name: metadata.title_name.clone(),
			publisher_name: metadata.publisher_name.clone(),
			content_type: metadata.content_type,
			title_id: format!("{:08X}", metadata.title_id.0),
			media_id: format!("{:08X}", metadata.media_id.0),
			savegame_id: format!("{:08X}", metadata.savegame_id.0),
			version: metadata.version.to_string(),
			base_version: metadata.base_version.to_string(),
			transfer_flags: format!("{:02X}", metadata.transfer_flags),
			profile_id: format!("{:016X}", metadata.creator_xuid),
			device_id: hex_string(&metadata.device_id.0),
			console_id: hex_string(&metadata.console_id.0),
			thumbnail: metadata.thumbnail_image.clone(),
			title_thumbnail: metadata.title_image.clone(),
		}
	}

	/// The fields of the header [`HeaderImage::new`] writes for `required`.
	pub fn new_package(required: &RequiredMetadata) -> Self {
		let mut display_names: [String; 12] = Default::default();
		display_names[Locale::English as usize] = required.display_name.clone();
		Self {
			metadata_version: 2,
			display_names,
			descriptions: Default::default(),
			title_name: String::new(),
			publisher_name: String::new(),
			content_type: required.content_type,
			title_id: format!("{:08X}", required.title_id.0),
			media_id: format!("{:08X}", 0),
			savegame_id: format!("{:08X}", 0),
			version: Version::from(0).to_string(),
			base_version: Version::from(0).to_string(),
			transfer_flags: format!("{:02X}", 0),
			profile_id: hex_string(&[0; 8]),
			device_id: hex_string(&[0; 0x14]),
			console_id: hex_string(&[0; 5]),
			thumbnail: Vec::new(),
			title_thumbnail: Vec::new(),
		}
	}

	/// The fields a new package starts from: its content type, title ID and English display
	/// name.
	pub fn required(&self) -> Option<RequiredMetadata> {
		let title_id = TitleId(parse_u32(&self.title_id)?);
		let display_name = self.display_names[Locale::English as usize].clone();

		Some(RequiredMetadata { content_type: self.content_type, title_id, display_name })
	}

	pub fn locales(&self) -> &'static [Locale] {
		if self.metadata_version >= 2 { &Locale::ALL } else { &Locale::ALL[..9] }
	}

	pub fn profile(&self) -> Option<ProfileId> {
		parse_hex::<8>(&self.profile_id).map(ProfileId)
	}

	pub fn device(&self) -> Option<DeviceId> {
		parse_hex::<0x14>(&self.device_id).map(DeviceId)
	}

	pub fn console(&self) -> Option<ConsoleId> {
		parse_hex::<5>(&self.console_id).map(ConsoleId)
	}

	pub fn set_ids(&mut self, profile: ProfileId, device: DeviceId, console: ConsoleId) {
		self.profile_id = hex_string(&profile.0);
		self.device_id = hex_string(&device.0);
		self.console_id = hex_string(&console.0);
	}

	pub fn apply_id_set(&mut self, set: &IdSet) {
		self.set_ids(set.profile_id, set.device_id, set.console_id);
	}

	/// Zeroes the profile, device and console IDs, so that any profile and console may use the
	/// content.
	pub fn null_ids(&mut self) {
		self.set_ids(ProfileId::default(), DeviceId::default(), ConsoleId::default());
	}

	/// The first field that does not parse.
	pub fn invalid_field(&self) -> Option<&'static str> {
		let checks: [(&'static str, bool); 10] = [
			("Title ID", parse_u32(&self.title_id).is_some()),
			("Media ID", parse_u32(&self.media_id).is_some()),
			("Savegame ID", parse_u32(&self.savegame_id).is_some()),
			("Version", parse_version(&self.version).is_some()),
			("Base version", parse_version(&self.base_version).is_some()),
			("Transfer flags", parse_hex::<1>(&self.transfer_flags).is_some()),
			("Profile ID", self.profile().is_some()),
			("Device ID", self.device().is_some()),
			("Console ID", self.console().is_some()),
			("Title name", self.title_name.encode_utf16().count() < 0x40),
		];

		checks.into_iter().find(|(_, valid)| !valid).map(|(field, _)| field)
	}

	/// Writes the fields that differ from `base` to `image`.
	pub fn apply(&self, base: &Self, image: &mut HeaderImage) -> Result<(), FormError> {
		if let Some(field) = self.invalid_field() {
			return Err(FormError::Invalid { field });
		}

		for locale in self.locales() {
			let slot = *locale as usize;
			if self.display_names[slot] != base.display_names[slot] {
				image.set_display_name(*locale, &self.display_names[slot])?;
			}
			if self.descriptions[slot] != base.descriptions[slot] {
				image.set_description(*locale, &self.descriptions[slot])?;
			}
		}
		if self.title_name != base.title_name {
			image.set_title_name(&self.title_name)?;
		}
		if self.publisher_name != base.publisher_name {
			image.set_publisher_name(&self.publisher_name)?;
		}
		if self.content_type != base.content_type {
			image.set_content_type(self.content_type);
		}
		if let (true, Some(id)) = (self.title_id != base.title_id, parse_u32(&self.title_id)) {
			image.set_title_id(TitleId(id));
		}
		if let (true, Some(id)) = (self.media_id != base.media_id, parse_u32(&self.media_id)) {
			image.set_media_id(MediaId(id));
		}
		if let (true, Some(id)) = (self.savegame_id != base.savegame_id, parse_u32(&self.savegame_id)) {
			image.set_savegame_id(SavegameId(id));
		}
		if let (true, Some(version)) = (self.version != base.version, parse_version(&self.version)) {
			image.set_version(version);
		}
		if let (true, Some(version)) = (self.base_version != base.base_version, parse_version(&self.base_version)) {
			image.set_base_version(version);
		}
		if let (true, Some([flags])) =
			(self.transfer_flags != base.transfer_flags, parse_hex::<1>(&self.transfer_flags))
		{
			image.set_transfer_flags(flags);
		}
		if let (true, Some(profile)) = (self.profile_id != base.profile_id, self.profile()) {
			image.set_creator(profile);
		}
		if let (true, Some(device)) = (self.device_id != base.device_id, self.device()) {
			image.set_device_id(device);
		}
		if let (true, Some(console)) = (self.console_id != base.console_id, self.console()) {
			image.set_console_id(console);
		}
		if self.thumbnail != base.thumbnail {
			image.set_thumbnail(&self.thumbnail)?;
		}
		if self.title_thumbnail != base.title_thumbnail {
			image.set_title_thumbnail(&self.title_thumbnail)?;
		}

		Ok(())
	}

	/// The changed fields, as `field: old -> new` lines.
	pub fn changes(&self, base: &Self) -> Vec<String> {
		let mut lines = Vec::new();
		let mut compare = |label: &str, old: &str, new: &str| {
			if old != new {
				lines.push(format!("{label}: {} -> {}", shown(old), shown(new)));
			}
		};

		for locale in self.locales() {
			let slot = *locale as usize;
			let language = locale_label(*locale);
			compare(&format!("Display name ({language})"), &base.display_names[slot], &self.display_names[slot]);
			compare(&format!("Description ({language})"), &base.descriptions[slot], &self.descriptions[slot]);
		}
		compare("Title name", &base.title_name, &self.title_name);
		compare("Publisher", &base.publisher_name, &self.publisher_name);
		compare("Content type", &content_type_label(base.content_type), &content_type_label(self.content_type));
		compare("Title ID", &base.title_id, &self.title_id);
		compare("Media ID", &base.media_id, &self.media_id);
		compare("Savegame ID", &base.savegame_id, &self.savegame_id);
		compare("Version", &base.version, &self.version);
		compare("Base version", &base.base_version, &self.base_version);
		compare("Transfer flags", &base.transfer_flags, &self.transfer_flags);
		compare("Profile ID", &base.profile_id, &self.profile_id);
		compare("Device ID", &base.device_id, &self.device_id);
		compare("Console ID", &base.console_id, &self.console_id);
		if self.thumbnail != base.thumbnail {
			lines.push("Package image replaced".to_owned());
		}
		if self.title_thumbnail != base.title_thumbnail {
			lines.push("Title image replaced".to_owned());
		}

		lines
	}
}

fn shown(value: &str) -> &str {
	if value.is_empty() { "(empty)" } else { value }
}

/// A 32-bit hex number of up to eight digits, with or without `0x`.
fn parse_u32(text: &str) -> Option<u32> {
	let text = text.trim();
	let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
	if digits.is_empty() || digits.len() > 8 {
		return None;
	}

	u32::from_str_radix(digits, 16).ok()
}

/// A version written as `major.minor.build.revision`.
fn parse_version(text: &str) -> Option<Version> {
	let mut parts = text.trim().split('.').map(|part| part.parse::<u32>().ok());
	let (Some(Some(major)), Some(Some(minor)), Some(Some(build)), Some(Some(revision)), None) =
		(parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
	else {
		return None;
	};
	if major > 0xF || minor > 0xF || build > 0xFFFF || revision > 0xFF {
		return None;
	}

	Some(Version { major: major as u16, minor: minor as u16, build: build as u16, revision: revision as u16 })
}

/// Which header image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
	Package,
	Title,
}

impl ImageKind {
	pub fn label(self) -> &'static str {
		match self {
			Self::Package => "Package image",
			Self::Title => "Title image",
		}
	}

	pub fn file_name(self) -> &'static str {
		match self {
			Self::Package => "thumbnail.png",
			Self::Title => "title_thumbnail.png",
		}
	}
}

#[derive(Debug, thiserror::Error)]
pub enum ImageError {
	#[error("not an image: {0}")]
	Decode(#[from] image::ImageError),
}

/// `bytes` as a header image: kept as they are when they are a 64 by 64 PNG, otherwise
/// scaled to 64 by 64 and encoded as PNG.
pub fn prepare_image(bytes: &[u8]) -> Result<Vec<u8>, ImageError> {
	let format = image::guess_format(bytes)?;
	let decoded = image::load_from_memory(bytes)?;
	if format == image::ImageFormat::Png && decoded.width() == THUMBNAIL_SIDE && decoded.height() == THUMBNAIL_SIDE {
		return Ok(bytes.to_vec());
	}

	let scaled = decoded.resize_exact(THUMBNAIL_SIDE, THUMBNAIL_SIDE, image::imageops::FilterType::Lanczos3);
	let mut encoded = std::io::Cursor::new(Vec::new());
	scaled.to_rgba8().write_to(&mut encoded, image::ImageFormat::Png)?;

	Ok(encoded.into_inner())
}

/// A header image shown as a texture, decoded once per change.
#[derive(Default)]
struct ImageView {
	/// The bytes the texture shows.
	shown: Vec<u8>,
	texture: Option<Result<(egui::TextureHandle, egui::ColorImage), String>>,
}

impl ImageView {
	fn texture(
		&mut self,
		ctx: &egui::Context,
		name: &str,
		bytes: &[u8],
	) -> Option<&Result<(egui::TextureHandle, egui::ColorImage), String>> {
		if bytes.is_empty() {
			return None;
		}
		if self.shown != bytes {
			self.shown = bytes.to_vec();
			self.texture = None;
		}

		let texture = self.texture.get_or_insert_with(|| {
			let decoded = image::load_from_memory(bytes).map_err(|error| error.to_string())?;
			let rgba = decoded.to_rgba8();
			let size = [rgba.width() as usize, rgba.height() as usize];
			let color = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
			Ok((ctx.load_texture(name, color.clone(), egui::TextureOptions::LINEAR), color))
		});

		Some(texture)
	}
}

/// What the user asked of the header view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderAction {
	ReplaceImage(ImageKind),
	ExtractImage(ImageKind),
}

/// The header fields being edited, against the committed header.
pub struct HeaderEditor {
	pub form: HeaderForm,
	pub base: HeaderForm,
	locale: Locale,
	set_name: String,
	thumbnail: ImageView,
	title_thumbnail: ImageView,
	/// Where the image slots were drawn last frame, to drop images on them.
	slots: Vec<(ImageKind, egui::Rect)>,
}

impl HeaderEditor {
	pub fn new(form: HeaderForm) -> Self {
		Self {
			base: form.clone(),
			form,
			locale: Locale::English,
			set_name: String::new(),
			thumbnail: ImageView::default(),
			title_thumbnail: ImageView::default(),
			slots: Vec::new(),
		}
	}

	/// Takes the committed header as the base, keeping nothing staged.
	pub fn reset(&mut self, form: HeaderForm) {
		self.base = form.clone();
		self.form = form;
	}

	pub fn image(&self, kind: ImageKind) -> &[u8] {
		match kind {
			ImageKind::Package => &self.form.thumbnail,
			ImageKind::Title => &self.form.title_thumbnail,
		}
	}

	/// The image slot under `pos`.
	pub fn image_at(&self, pos: egui::Pos2) -> Option<ImageKind> {
		self.slots.iter().find(|(_, rect)| rect.contains(pos)).map(|(kind, _)| *kind)
	}

	pub fn set_image(&mut self, kind: ImageKind, bytes: Vec<u8>) {
		match kind {
			ImageKind::Package => self.form.thumbnail = bytes,
			ImageKind::Title => self.form.title_thumbnail = bytes,
		}
	}

	/// The editable fields: names, IDs and images.
	pub fn edit(&mut self, ui: &mut Ui, settings: &mut XContentSettings) -> Vec<HeaderAction> {
		let mut actions = Vec::new();

		card(ui, Some("Content"), |ui| {
			ui.horizontal_top(|ui| {
				ui.vertical(|ui| {
					self.image_slot(ui, ImageKind::Package, &mut actions);
					ui.add_space(8.0);
					self.image_slot(ui, ImageKind::Title, &mut actions);
				});
				ui.add_space(16.0);
				ui.vertical(|ui| self.content_fields(ui));
			});
		});
		ui.add_space(10.0);
		card(ui, Some("IDs"), |ui| self.id_fields(ui, settings));

		actions
	}

	/// What the committed header records, as sections of an info view: signature, metadata and
	/// licenses.
	pub fn info_sections(view: &mut InfoSections<'_>, info: &HeaderInfo) {
		view.section("Signature", |grid| signature_info(grid, info));
		view.section("Metadata", |grid| metadata_info(grid, info));
		view.section("Licenses", |grid| licenses(grid, &info.header.license_data));
	}

	fn image_slot(&mut self, ui: &mut Ui, kind: ImageKind, actions: &mut Vec<HeaderAction>) {
		const SIDE: f32 = 96.0;

		let colors = theme::colors(ui);
		ui.label(RichText::new(kind.label()).color(colors.dim));
		let (view, bytes) = match kind {
			ImageKind::Package => (&mut self.thumbnail, &self.form.thumbnail),
			ImageKind::Title => (&mut self.title_thumbnail, &self.form.title_thumbnail),
		};
		let (rect, response) = ui.allocate_exact_size(egui::vec2(SIDE, SIDE), egui::Sense::click());
		self.slots.retain(|(slot, _)| *slot != kind);
		self.slots.push((kind, rect));
		ui.painter().rect_stroke(rect, 4.0, egui::Stroke::new(1.0, colors.border), egui::StrokeKind::Inside);
		let texture = view.texture(ui.ctx(), kind.file_name(), bytes);
		match texture {
			Some(Ok((texture, _))) => {
				let image = egui::Image::new((texture.id(), egui::vec2(SIDE, SIDE)));
				image.paint_at(ui, rect.shrink(1.0));
			}
			Some(Err(_)) => {
				ui.painter().text(
					rect.center(),
					egui::Align2::CENTER_CENTER,
					"Invalid PNG",
					egui::FontId::proportional(12.0),
					colors.error,
				);
			}
			None => {
				ui.painter().text(
					rect.center(),
					egui::Align2::CENTER_CENTER,
					icons::IMAGE,
					egui::FontId::proportional(28.0),
					colors.dim,
				);
			}
		}

		let pixels = match texture {
			Some(Ok((_, pixels))) => Some(pixels),
			_ => None,
		};
		let offers: &[ImageAction] =
			if bytes.is_empty() { &[ImageAction::Replace] } else { &[ImageAction::Replace, ImageAction::Save] };
		match image_menu(ui, &response, pixels, offers) {
			Some(ImageAction::Replace) => actions.push(HeaderAction::ReplaceImage(kind)),
			Some(ImageAction::Save) => actions.push(HeaderAction::ExtractImage(kind)),
			None => {}
		}
	}

	fn content_fields(&mut self, ui: &mut Ui) {
		let locales = self.form.locales();
		if !locales.contains(&self.locale) {
			self.locale = Locale::English;
		}
		let slot = self.locale as usize;
		let form = &mut self.form;

		PropertyGrid::show(ui, "xcontent_content", |grid| {
			grid.row("Language", |ui| {
				ui.horizontal(|ui| {
					egui::ComboBox::from_id_salt("xcontent_locale").selected_text(locale_label(self.locale)).show_ui(
						ui,
						|ui| {
							for locale in locales {
								ui.selectable_value(&mut self.locale, *locale, locale_label(*locale));
							}
						},
					);
					if quiet_button(ui, icons::COPY, "Copy to all")
						.on_hover_text("Use this name and description for every language")
						.clicked()
					{
						let name = form.display_names[slot].clone();
						let description = form.descriptions[slot].clone();
						for locale in locales {
							form.display_names[*locale as usize] = name.clone();
							form.descriptions[*locale as usize] = description.clone();
						}
					}
				});
			});
			grid.row("Display name", |ui| {
				let field = &mut form.display_names[self.locale as usize];
				ui.add(egui::TextEdit::singleline(field).char_limit(127).desired_width(360.0));
			});
			grid.row("Description", |ui| {
				let field = &mut form.descriptions[self.locale as usize];
				ui.add(egui::TextEdit::multiline(field).char_limit(127).desired_rows(2).desired_width(360.0));
			});
			grid.row("Title name", |ui| {
				ui.add(egui::TextEdit::singleline(&mut form.title_name).char_limit(63).desired_width(360.0))
			});
			grid.row("Publisher", |ui| {
				ui.add(egui::TextEdit::singleline(&mut form.publisher_name).char_limit(63).desired_width(360.0))
			});
			grid.row("Content type", |ui| {
				egui::ComboBox::from_id_salt("xcontent_content_type")
					.width(240.0)
					.selected_text(content_type_label(form.content_type))
					.show_ui(ui, |ui| {
						for (content_type, label) in CONTENT_TYPES {
							ui.selectable_value(
								&mut form.content_type,
								content_type,
								format!("{label} ({:08X})", content_type as u32),
							);
						}
					});
			});
			grid.row("Title ID", |ui| {
				let valid = parse_u32(&form.title_id).is_some();
				hex_field(ui, &mut form.title_id, 8, valid)
			});
			grid.row("Media ID", |ui| {
				let valid = parse_u32(&form.media_id).is_some();
				hex_field(ui, &mut form.media_id, 8, valid)
			});
			grid.row("Savegame ID", |ui| {
				let valid = parse_u32(&form.savegame_id).is_some();
				hex_field(ui, &mut form.savegame_id, 8, valid)
			});
			grid.row("Version", |ui| {
				let valid = parse_version(&form.version).is_some();
				text_field(ui, &mut form.version, 18, valid)
			});
			grid.row("Base version", |ui| {
				let valid = parse_version(&form.base_version).is_some();
				text_field(ui, &mut form.base_version, 18, valid)
			});
			grid.row("Transfer flags", |ui| {
				let valid = parse_hex::<1>(&form.transfer_flags).is_some();
				hex_field(ui, &mut form.transfer_flags, 2, valid)
			});
		});
	}

	fn id_fields(&mut self, ui: &mut Ui, settings: &mut XContentSettings) {
		let form = &mut self.form;
		PropertyGrid::show(ui, "xcontent_ids", |grid| {
			grid.row("Profile ID", |ui| {
				let valid = form.profile().is_some();
				hex_field(ui, &mut form.profile_id, 16, valid)
			});
			grid.row("Device ID", |ui| {
				let valid = form.device().is_some();
				hex_field(ui, &mut form.device_id, 40, valid)
			});
			grid.row("Console ID", |ui| {
				let valid = form.console().is_some();
				hex_field(ui, &mut form.console_id, 10, valid)
			});
		});

		ui.add_space(4.0);
		ui.horizontal(|ui| self.id_set_menu(ui, settings));
	}

	/// The saved ID sets, to apply, delete or add the current IDs to, and Null IDs, behind one
	/// quiet menu button under the IDs.
	fn id_set_menu(&mut self, ui: &mut Ui, settings: &mut XContentSettings) {
		let form = &mut self.form;
		let ids = form.profile().zip(form.device()).zip(form.console());
		let current = ids.map(|((profile_id, device_id), console_id)| (profile_id, device_id, console_id));
		let button = egui::Button::new(format!("{}  ID sets", icons::IDENTIFICATION_CARD)).frame_when_inactive(false);
		// Stays open on clicks inside, so the name field can be typed in.
		let config =
			egui::containers::menu::MenuConfig::new().close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
		egui::containers::menu::MenuButton::from_button(button).config(config).ui(ui, |ui| {
			// A fixed width: the right-aligned delete buttons would otherwise widen it every frame.
			ui.set_width(220.0);
			let mut removed = None;
			for (index, set) in settings.id_sets.iter().enumerate() {
				ui.horizontal(|ui| {
					let matches = current == Some((set.profile_id, set.device_id, set.console_id));
					if ui.selectable_label(matches, &set.name).on_hover_text("Apply").clicked() {
						form.apply_id_set(set);
						settings.active_id_set = Some(index);
						ui.close();
					}
					ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
						if ui.add(egui::Button::new(icons::TRASH).frame(false)).on_hover_text("Delete").clicked() {
							removed = Some(index);
						}
					});
				});
			}
			if let Some(index) = removed {
				settings.id_sets.remove(index);
				settings.active_id_set = match settings.active_id_set {
					Some(active) if active == index => None,
					Some(active) if active > index => Some(active - 1),
					active => active,
				};
			}
			if !settings.id_sets.is_empty() {
				ui.separator();
			}

			ui.horizontal(|ui| {
				let response =
					ui.add(egui::TextEdit::singleline(&mut self.set_name).hint_text("Name").desired_width(140.0));
				let can_save = current.is_some() && !self.set_name.trim().is_empty();
				let entered = response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
				let save = ui
					.add_enabled(can_save, egui::Button::new("Save"))
					.on_hover_text("Save the IDs above as a set")
					.clicked();
				if (save || entered)
					&& can_save
					&& let Some((profile_id, device_id, console_id)) = current
				{
					let name = self.set_name.trim().to_owned();
					let set = IdSet { name: name.clone(), profile_id, device_id, console_id };
					match settings.id_sets.iter().position(|existing| existing.name == name) {
						Some(index) => {
							settings.id_sets[index] = set;
							settings.active_id_set = Some(index);
						}
						None => {
							settings.id_sets.push(set);
							settings.active_id_set = Some(settings.id_sets.len() - 1);
						}
					}
					self.set_name.clear();
				}
			});
			ui.separator();
			if menu_item(ui, icons::PROHIBIT, "Null IDs") {
				form.null_ids();
				ui.close();
			}
		});
	}
}

fn hex_field(ui: &mut Ui, text: &mut String, digits: usize, valid: bool) -> egui::Response {
	text_field(ui, text, digits, valid)
}

fn text_field(ui: &mut Ui, text: &mut String, chars: usize, valid: bool) -> egui::Response {
	let colors = theme::colors(ui);
	let width = chars as f32 * 8.0 + 24.0;
	let mut edit = egui::TextEdit::singleline(text).font(TextStyle::Monospace).desired_width(width);
	if !valid {
		edit = edit.text_color(colors.error);
	}

	ui.add(edit)
}

fn signature_info(grid: &mut InfoGrid<'_>, info: &HeaderInfo) {
	let header = &info.header;
	grid.text("Signature type", header.signature_type.to_string());
	match &info.checks {
		None => {
			grid.row("Signature", |ui| {
				ui.horizontal(|ui| {
					ui.spinner();
					ui.label("Checking");
				});
			});
		}
		Some(Err(error)) => grid.status("Signature", false, format!("Not checked: {error}")),
		Some(Ok(checks)) => {
			match &checks.signature {
				SignatureCheck::Strong { retail } => {
					let key = if *retail { "retail" } else { "devkit" };
					grid.status("Signature", true, format!("Valid, {key} key"));
				}
				SignatureCheck::Console { certificate, certificate_valid, signature } => {
					grid.status("Certificate", *certificate_valid, certificate.clone());
					match signature {
						Ok(()) => grid.status("Signature", true, "Valid"),
						Err(error) => grid.status("Signature", false, error.clone()),
					}
				}
				SignatureCheck::Invalid(error) => grid.status("Signature", false, error.clone()),
			}
			let valid = checks.content_id_valid;
			grid.status(
				"Content hash",
				valid,
				if valid { "Matches the metadata" } else { "Does not match the metadata" },
			);
			grid.mono("Header hash", hex_string(&checks.header_hash));
		}
	}
	grid.mono("Content ID", header.content_id.to_string());

	if let Some(certificate) = info.console_certificate() {
		grid.heading("Console certificate");
		grid.mono("Console ID", hex_string(&certificate.console_id.0));
		grid.text("Part number", certificate.console_part_number.to_string());
		let kind = match certificate.console_type.kind() {
			CertificateConsoleKind::Devkit => "Devkit",
			CertificateConsoleKind::Retail => "Retail",
			CertificateConsoleKind::Unknown => "Unknown",
		};
		let testkit = if certificate.console_type.is_testkit() { ", testkit" } else { "" };
		grid.text("Console type", format!("{kind}{testkit} ({:08X})", certificate.console_type.0));
		grid.text("Revision", format!("{:?}", certificate.revision()));
		grid.text("Manufactured", certificate.manufacturing_date.to_string());
		grid.mono("Privileges", format!("{:04X}", certificate.privileges.bits()));
		grid.mono("Public exponent", format!("{:08X}", certificate.public_exponent));
	}
}

fn metadata_info(grid: &mut InfoGrid<'_>, info: &HeaderInfo) {
	let metadata = &info.header.metadata;
	grid.text("Metadata version", metadata.metadata_version.to_string());
	grid.text("Header size", format!("{:#X}", info.header.header_size));
	grid.text("Content size", format!("{} ({:#X})", format_size(metadata.content_size), metadata.content_size));
	let volume = match metadata.volume_kind {
		xcontent::FileSystemKind::Stfs => "STFS",
		xcontent::FileSystemKind::Svod => "SVOD",
		xcontent::FileSystemKind::Fatx => "FATX",
	};
	grid.text("Volume", volume);
	// Xbox 360 executables and the packages the console and Xbox LIVE create record 0. Format
	// references name 2 for Xbox 360 and 4 for PC.
	let platform = match metadata.platform {
		0 | 2 => "Xbox 360",
		4 => "PC",
		_ => "Unknown",
	};
	grid.text("Platform", format!("{platform} ({})", metadata.platform));
	grid.text("Executable type", metadata.executable_type.to_string());
	grid.text("Disc", format!("{} of {}", metadata.disc_number, metadata.disc_in_set));
	grid.text("Data files", metadata.data_file_count.to_string());
	grid.text(
		"Data file size",
		format!("{} ({:#X})", format_size(metadata.data_file_combined_size), metadata.data_file_combined_size),
	);
	let installer = metadata.installer_type.map(|installer| match installer {
		xcontent::InstallerType::None => "None",
		xcontent::InstallerType::SystemUpdate => "System update",
		xcontent::InstallerType::TitleUpdate => "Title update",
		xcontent::InstallerType::SystemUpdateProgressCache => "System update, partial",
		xcontent::InstallerType::TitleUpdateProgressCache => "Title update, partial",
		xcontent::InstallerType::TitleContentProgressCache => "Title content, partial",
	});
	grid.optional("Installer type", installer);

	let path = format!(
		"Content/{:016X}/{:08X}/{:08X}/{}",
		metadata.creator_xuid, metadata.title_id.0, metadata.content_type as u32, info.header.content_id
	);
	// Wrapped: the path is wider than the column. The filter matches its label only.
	grid.row("Storage path", |ui| {
		let response = ui.add(egui::Label::new(RichText::new(&path).monospace()).wrap());
		crate::widgets::copy::value_menu(&response, Some("Storage path"), &path);
	});
}

fn licenses(grid: &mut InfoGrid<'_>, entries: &[LicenseEntry]) {
	let mut used = entries.iter().enumerate().filter(|(_, entry)| entry.ty_raw != 0).peekable();
	if used.peek().is_none() {
		grid.optional("Entries", None::<String>);
		return;
	}

	for (index, entry) in used {
		grid.heading(&format!("License {index}"));
		grid.text("Type", format!("{} ({:04X})", license_type(entry.ty_raw), entry.ty_raw));
		grid.mono("Data", hex_string(&entry.data));
		grid.mono("Bits", format!("{:08X}", entry.bits));
		grid.mono("Flags", format!("{:08X}", entry.flags));
	}
}

fn license_type(raw: u16) -> &'static str {
	match raw {
		0xFFFF => "Unrestricted",
		0x0009 => "Console profile",
		0x0003 => "Windows profile",
		0xF000 => "Console",
		0xE000 => "Media flags",
		0xD000 => "Keyvault privileges",
		0xC000 => "Hypervisor flags",
		0xB000 => "User privileges",
		_ => "Unknown",
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn versions_round_trip_through_text() {
		let version = Version { major: 2, minor: 0, build: 9328, revision: 1 };
		assert_eq!(parse_version(&version.to_string()), Some(version));
		assert_eq!(parse_version("16.0.0.0"), None);
		assert_eq!(parse_version("1.2.3"), None);
	}
}
