use std::ops::Range;

use egui::Color32;
use egui::RichText;
use egui::Sense;
use egui::TextFormat;
use egui::Ui;
use egui::WidgetText;
use egui_phosphor::regular as icons;

use crate::theme;
use crate::widgets::copy::value_menu;
use crate::widgets::filter::FilterQuery;
use crate::widgets::filter::mark_color;
use crate::widgets::filter::marked_with;

/// Byte ranges of a text to draw marked.
type Marks = Vec<Range<usize>>;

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
		grid(ui, id_salt, 0.0, |ui| {
			let mut grid = PropertyGrid { ui };
			add_rows(&mut grid);
		});
	}

	/// A plain text value.
	pub fn text(&mut self, label: &str, value: impl Into<String>) {
		text_row(self.ui, label, &value.into(), &[], &[]);
	}

	/// A monospace value such as an ID or a hash. Clicking it copies it.
	pub fn mono(&mut self, label: &str, value: impl Into<String>) {
		mono_row(self.ui, label, &value.into(), &[], &[]);
	}

	/// A value that is present or absent, shown dimmed when absent.
	pub fn optional(&mut self, label: &str, value: Option<impl Into<String>>) {
		match value {
			Some(value) => self.text(label, value),
			None => {
				none_row(self.ui, label, &[]);
			}
		}
	}

	/// A pass or fail status with a short explanation.
	pub fn status(&mut self, label: &str, ok: bool, text: impl Into<String>) {
		status_row(self.ui, label, ok, &text.into(), &[], &[]);
	}

	/// A row whose value is any widget, such as an editor.
	pub fn row<R>(&mut self, label: &str, add_value: impl FnOnce(&mut Ui) -> R) -> R {
		label_cell(self.ui, label, &[]);
		let inner = add_value(self.ui);
		self.ui.end_row();

		inner
	}
}

/// A sectioned, filterable info view: a filter field with a section scope above sections with
/// collapsible headers, each a [`PropertyGrid`]-style grid.
///
/// Rows whose label or value matches the filter are kept with the matched letters marked; a
/// section or group heading that matches keeps every row under it. While filtering, sections
/// without matches are hidden and the others shown open; each section's own open state is kept
/// per section title and restored when the filter is cleared.
///
/// The `add_sections` closure runs twice in a frame while a filter is typed (once to find the
/// matches, once to draw), so it should only describe rows.
pub struct InfoView {
	id: egui::Id,
}

/// The filter field's state, kept per view in egui's temporary memory.
#[derive(Clone, Default)]
struct FilterState {
	text: String,
	/// The title of the only section shown, or `None` for all.
	scope: Option<String>,
	/// The section titles of the last frame, offered as scopes.
	titles: Vec<String>,
	/// The widest label drawn in the last frame, so every section's values line up.
	label_width: f32,
}

/// What the matching pass found in a section.
#[derive(Default)]
struct SectionProbe {
	found: bool,
	/// Whether each group heading in the section matched or has a kept row under it.
	headings: Vec<bool>,
}

/// The sections of an [`InfoView`].
pub struct InfoSections<'a> {
	ui: &'a mut Ui,
	view: egui::Id,
	query: &'a FilterQuery,
	scope: Option<&'a str>,
	pass: SectionPass<'a>,
}

enum SectionPass<'a> {
	Probe(&'a mut Vec<SectionProbe>),
	Draw {
		probes: &'a [SectionProbe],
		next: usize,
		shown: &'a mut usize,
		titles: &'a mut Vec<String>,
		label_width: f32,
		widest: &'a mut f32,
	},
}

/// The rows of one [`InfoView`] section. The same rows as [`PropertyGrid`], filtered.
pub struct InfoGrid<'a> {
	ui: &'a mut Ui,
	query: &'a FilterQuery,
	/// The section heading matched, so every row is kept.
	section_match: bool,
	/// The group heading the rows are under matched.
	heading_match: bool,
	pass: GridPass<'a>,
}

enum GridPass<'a> {
	Probe(&'a mut SectionProbe),
	Draw { headings: &'a [bool], next: usize, widest: &'a mut f32 },
}

impl InfoView {
	/// A view whose section open states are kept under `id_salt`. The filter is kept per place
	/// the view is shown, so two tabs filter apart.
	pub fn new(id_salt: impl std::hash::Hash + std::fmt::Debug) -> Self {
		Self { id: egui::Id::unique(("info-view", id_salt)) }
	}

	pub fn show(self, ui: &mut Ui, mut add_sections: impl FnMut(&mut InfoSections<'_>)) {
		let state_id = ui.make_persistent_id(self.id);
		let mut state = ui.data_mut(|data| std::mem::take(data.get_temp_mut_or_default::<FilterState>(state_id)));

		filter_bar(ui, state_id, &mut state);
		ui.add_space(6.0);

		let query = FilterQuery::new(&state.text);
		let scope = state.scope.as_deref();
		let mut probes = Vec::new();
		if query.is_active() {
			let mut sections =
				InfoSections { ui, view: self.id, query: &query, scope, pass: SectionPass::Probe(&mut probes) };
			add_sections(&mut sections);
		}

		let mut shown = 0;
		let mut titles = Vec::new();
		let mut widest: f32 = 0.0;
		let pass = SectionPass::Draw {
			probes: &probes,
			next: 0,
			shown: &mut shown,
			titles: &mut titles,
			label_width: state.label_width,
			widest: &mut widest,
		};
		let mut sections = InfoSections { ui, view: self.id, query: &query, scope, pass };
		add_sections(&mut sections);

		// Filtering hides rows; the column keeps its width rather than jumping on each keystroke.
		let label_width = if query.is_active() { widest.max(state.label_width) } else { widest };
		if label_width != state.label_width {
			state.label_width = label_width;
			ui.ctx().request_repaint();
		}

		if query.is_active() && shown == 0 {
			let colors = theme::colors(ui);
			ui.label(RichText::new("No matches").color(colors.dim));
		}

		if state.scope.as_ref().is_some_and(|scope| !titles.contains(scope)) {
			state.scope = None;
		}
		state.titles = titles;
		ui.data_mut(|data| data.insert_temp(state_id, state));
	}
}

fn filter_bar(ui: &mut Ui, state_id: egui::Id, state: &mut FilterState) {
	ui.horizontal(|ui| {
		let response = ui.add(
			egui::TextEdit::singleline(&mut state.text)
				.hint_text(format!("{}  Filter", icons::MAGNIFYING_GLASS))
				.desired_width(220.0),
		);
		// The field gives up focus on Escape in the same frame.
		if response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Escape)) {
			state.text.clear();
		}
		if !state.text.is_empty()
			&& ui.add(egui::Button::new(icons::X).frame(false)).on_hover_text("Clear filter").clicked()
		{
			state.text.clear();
		}

		if state.titles.len() > 1 {
			let selected = state.scope.as_deref().unwrap_or("All").to_owned();
			egui::ComboBox::from_id_salt(state_id.with("scope")).selected_text(selected).show_ui(ui, |ui| {
				ui.selectable_value(&mut state.scope, None, "All");
				for title in &state.titles {
					ui.selectable_value(&mut state.scope, Some(title.clone()), title);
				}
			});
		}
	});
}

impl InfoSections<'_> {
	/// A section shown open until the user collapses it. `title` also keys its open state.
	pub fn section(&mut self, title: &str, add_rows: impl FnOnce(&mut InfoGrid<'_>)) {
		self.add(title, true, add_rows);
	}

	/// A section shown collapsed until the user opens it, for rarely needed details.
	pub fn collapsed_section(&mut self, title: &str, add_rows: impl FnOnce(&mut InfoGrid<'_>)) {
		self.add(title, false, add_rows);
	}

	fn add(&mut self, title: &str, default_open: bool, add_rows: impl FnOnce(&mut InfoGrid<'_>)) {
		let Self { ui, view, query, scope, pass } = self;
		let in_scope = scope.is_none_or(|scope| scope == title);
		match pass {
			SectionPass::Probe(probes) => {
				let mut probe = SectionProbe::default();
				if in_scope {
					let section_match = query.keeps(title);
					probe.found = section_match;
					let mut grid =
						InfoGrid { ui, query, section_match, heading_match: false, pass: GridPass::Probe(&mut probe) };
					add_rows(&mut grid);
				}
				probes.push(probe);
			}
			SectionPass::Draw { probes, next, shown, titles, label_width, widest } => {
				titles.push(title.to_owned());
				let probe = probes.get(*next);
				*next += 1;
				let filtering = query.is_active();
				if !in_scope || (filtering && !probe.is_some_and(|probe| probe.found)) {
					return;
				}

				if **shown > 0 {
					ui.add_space(4.0);
				}
				**shown += 1;

				let open_id = view.with(title);
				let mut open = ui.data_mut(|data| *data.get_persisted_mut_or(open_id, default_open));
				let title_marks = query.ranges(title);
				let section_match = filtering && title_marks.is_some();
				// An unmatched title is drawn unmarked: its section is shown for its rows.
				let title_marks = title_marks.unwrap_or_default();
				let response = section_header(ui, title, &title_marks, open || filtering, !filtering);
				if response.clicked() && !filtering {
					open = !open;
					ui.data_mut(|data| data.insert_persisted(open_id, open));
				}
				if !(open || filtering) {
					return;
				}

				let headings = probe.map_or(&[][..], |probe| probe.headings.as_slice());
				egui::Frame::new().inner_margin(egui::Margin { left: 20, right: 0, top: 2, bottom: 6 }).show(
					ui,
					|ui| {
						grid(ui, open_id.with("grid"), *label_width, |ui| {
							let mut grid = InfoGrid {
								ui,
								query,
								section_match,
								heading_match: false,
								pass: GridPass::Draw { headings, next: 0, widest },
							};
							add_rows(&mut grid);
						});
					},
				);
			}
		}
	}
}

impl InfoGrid<'_> {
	/// A plain text value.
	pub fn text(&mut self, label: &str, value: impl Into<String>) {
		let value = value.into();
		if let Some((label_marks, value_marks)) = self.keep(label, Some(&value)) {
			let width = text_row(self.ui, label, &value, &label_marks, &value_marks);
			self.note_label(width);
		}
	}

	/// A monospace value such as an ID or a hash. Clicking it copies it.
	pub fn mono(&mut self, label: &str, value: impl Into<String>) {
		let value = value.into();
		if let Some((label_marks, value_marks)) = self.keep(label, Some(&value)) {
			let width = mono_row(self.ui, label, &value, &label_marks, &value_marks);
			self.note_label(width);
		}
	}

	/// A value that is present or absent, shown dimmed when absent.
	pub fn optional(&mut self, label: &str, value: Option<impl Into<String>>) {
		match value {
			Some(value) => self.text(label, value),
			None => {
				if let Some((label_marks, _)) = self.keep(label, None) {
					let width = none_row(self.ui, label, &label_marks);
					self.note_label(width);
				}
			}
		}
	}

	/// A pass or fail status with a short explanation.
	pub fn status(&mut self, label: &str, ok: bool, text: impl Into<String>) {
		let text = text.into();
		if let Some((label_marks, text_marks)) = self.keep(label, Some(&text)) {
			let width = status_row(self.ui, label, ok, &text, &label_marks, &text_marks);
			self.note_label(width);
		}
	}

	/// A row whose value is any widget, such as an editor. The filter matches its label only.
	/// `None` when the row is filtered out.
	pub fn row<R>(&mut self, label: &str, add_value: impl FnOnce(&mut Ui) -> R) -> Option<R> {
		let (label_marks, _) = self.keep(label, None)?;
		let width = label_cell(self.ui, label, &label_marks);
		self.note_label(width);
		let inner = add_value(self.ui);
		self.ui.end_row();

		Some(inner)
	}

	/// A row whose value is a custom widget showing `value`. The filter matches the label or
	/// `value`, and `add_value` gets the byte ranges of `value` to mark (empty when only the label
	/// or a heading matched), for drawing with [`crate::widgets::filter::marked`]. `None` when the
	/// row is filtered out.
	pub fn value_row<R>(
		&mut self,
		label: &str,
		value: &str,
		add_value: impl FnOnce(&mut Ui, &[Range<usize>]) -> R,
	) -> Option<R> {
		let (label_marks, value_marks) = self.keep(label, Some(value))?;
		let width = label_cell(self.ui, label, &label_marks);
		self.note_label(width);
		let inner = add_value(self.ui, &value_marks);
		self.ui.end_row();

		Some(inner)
	}

	/// A group heading spanning both columns. A heading that matches keeps the rows under it, up
	/// to the next heading.
	pub fn heading(&mut self, title: &str) {
		match &mut self.pass {
			GridPass::Probe(probe) => {
				let matched = self.query.keeps(title);
				self.heading_match = matched;
				probe.found |= matched;
				probe.headings.push(matched || self.section_match);
			}
			GridPass::Draw { headings, next, .. } => {
				let shown = headings.get(*next).copied().unwrap_or(true);
				*next += 1;
				let marks = self.query.ranges(title);
				self.heading_match = self.query.is_active() && marks.is_some();
				if shown {
					// An unmatched heading is drawn unmarked: it is shown for its rows.
					heading_row(self.ui, title, &marks.unwrap_or_default());
				}
			}
		}
	}

	/// The marks of a row's label and value when the row is drawn, `None` when it is filtered out
	/// or this is the matching pass.
	fn keep(&mut self, label: &str, value: Option<&str>) -> Option<(Marks, Marks)> {
		let kept_by_heading = self.section_match || self.heading_match;
		match &mut self.pass {
			GridPass::Probe(probe) => {
				let kept =
					kept_by_heading || self.query.keeps(label) || value.is_some_and(|value| self.query.keeps(value));
				if kept {
					probe.found = true;
					if let Some(heading) = probe.headings.last_mut() {
						*heading = true;
					}
				}
				None
			}
			GridPass::Draw { .. } => {
				let label_marks = self.query.ranges(label);
				let value_marks = value.and_then(|value| self.query.ranges(value));
				let kept = kept_by_heading || label_marks.is_some() || value_marks.is_some();
				// A side that did not match is drawn unmarked; the row is kept for the other side or
				// its heading.
				kept.then(|| (label_marks.unwrap_or_default(), value_marks.unwrap_or_default()))
			}
		}
	}

	/// Records the width of a drawn label, for lining up the next frame's sections.
	fn note_label(&mut self, width: f32) {
		if let GridPass::Draw { widest, .. } = &mut self.pass {
			**widest = widest.max(width);
		}
	}
}

fn grid(
	ui: &mut Ui,
	id_salt: impl std::hash::Hash + std::fmt::Debug,
	label_width: f32,
	add_rows: impl FnOnce(&mut Ui),
) {
	egui::Grid::new(id_salt)
		.num_columns(2)
		// Headings take a row of their own, which would shift alternating stripes.
		.striped(false)
		.spacing([18.0, 6.0])
		.min_col_width(label_width.max(110.0))
		.show(ui, add_rows);
}

/// A collapsible section's header: a chevron and the title, brightening on hover.
fn section_header(ui: &mut Ui, title: &str, marks: &[Range<usize>], open: bool, interactive: bool) -> egui::Response {
	let colors = theme::colors(ui);
	let font = egui::TextStyle::Body.resolve(ui.style());
	let height = ui.fonts_mut(|fonts| fonts.row_height(&font)) + 6.0;
	let sense = if interactive { Sense::click() } else { Sense::hover() };
	let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), height), sense);
	let hovered = interactive && response.hovered();
	let color = if hovered { colors.strong } else { ui.visuals().text_color() };

	let chevron = if open { icons::CARET_DOWN } else { icons::CARET_RIGHT };
	let painter = ui.painter();
	painter.text(
		egui::pos2(rect.left() + 2.0, rect.center().y),
		egui::Align2::LEFT_CENTER,
		chevron,
		font.clone(),
		if hovered { colors.strong } else { colors.dim },
	);
	let job = marked_with(title, marks, TextFormat::simple(font, color), mark_color(ui));
	let galley = painter.layout_job(job);
	let position = egui::pos2(rect.left() + 20.0, rect.center().y - galley.size().y / 2.0);
	painter.galley(position, galley, color);

	if interactive { response.on_hover_cursor(egui::CursorIcon::PointingHand) } else { response }
}

/// How a cell's text is drawn.
#[derive(Clone, Copy)]
struct CellStyle {
	color: Option<Color32>,
	monospace: bool,
}

/// `text` as a widget text in `style`, with `marks` on the mark color.
fn cell_text(ui: &Ui, text: &str, marks: &[Range<usize>], style: CellStyle) -> WidgetText {
	if marks.is_empty() {
		let mut rich = RichText::new(text);
		if let Some(color) = style.color {
			rich = rich.color(color);
		}
		if style.monospace {
			rich = rich.monospace();
		}
		return rich.into();
	}

	let text_style = if style.monospace { egui::TextStyle::Monospace } else { egui::TextStyle::Body };
	let color = style.color.unwrap_or_else(|| ui.visuals().text_color());
	let format = TextFormat::simple(text_style.resolve(ui.style()), color);

	marked_with(text, marks, format, mark_color(ui)).into()
}

/// Draws a label cell and returns its width.
fn label_cell(ui: &mut Ui, label: &str, marks: &[Range<usize>]) -> f32 {
	let colors = theme::colors(ui);
	ui.label(cell_text(ui, label, marks, CellStyle { color: Some(colors.dim), monospace: false })).rect.width()
}

/// The row helpers return the width of their label cell.
fn text_row(ui: &mut Ui, label: &str, value: &str, label_marks: &[Range<usize>], value_marks: &[Range<usize>]) -> f32 {
	let label_width = label_cell(ui, label, label_marks);
	let text = cell_text(ui, value, value_marks, CellStyle { color: None, monospace: false });
	// Labels are not selectable app-wide; the value is copied from its context menu.
	let response = ui.add(egui::Label::new(text).sense(Sense::click()));
	value_menu(&response, Some(label), value);
	ui.end_row();

	label_width
}

fn mono_row(ui: &mut Ui, label: &str, value: &str, label_marks: &[Range<usize>], value_marks: &[Range<usize>]) -> f32 {
	let label_width = label_cell(ui, label, label_marks);
	let text = cell_text(ui, value, value_marks, CellStyle { color: None, monospace: true });
	let response = ui
		.add(egui::Label::new(text).sense(Sense::click()))
		.on_hover_cursor(egui::CursorIcon::Copy)
		.on_hover_text(format!("{}  Click to copy", icons::COPY));
	if response.clicked() {
		ui.ctx().copy_text(value.to_owned());
	}
	value_menu(&response, Some(label), value);
	ui.end_row();

	label_width
}

fn none_row(ui: &mut Ui, label: &str, label_marks: &[Range<usize>]) -> f32 {
	let label_width = label_cell(ui, label, label_marks);
	let colors = theme::colors(ui);
	ui.label(RichText::new("None").color(colors.dim));
	ui.end_row();

	label_width
}

fn status_row(
	ui: &mut Ui,
	label: &str,
	ok: bool,
	text: &str,
	label_marks: &[Range<usize>],
	text_marks: &[Range<usize>],
) -> f32 {
	let label_width = label_cell(ui, label, label_marks);
	let colors = theme::colors(ui);
	let (icon, color) = if ok { (icons::CHECK_CIRCLE, colors.ok) } else { (icons::X_CIRCLE, colors.error) };
	let shown = format!("{icon}  {text}");
	let offset = shown.len() - text.len();
	let marks: Vec<Range<usize>> = text_marks.iter().map(|range| range.start + offset..range.end + offset).collect();
	let text_widget = cell_text(ui, &shown, &marks, CellStyle { color: Some(color), monospace: false });
	let response = ui.add(egui::Label::new(text_widget).sense(Sense::click()));
	value_menu(&response, Some(label), text);
	ui.end_row();

	label_width
}

/// A heading row. It takes no column width: a long heading runs over the empty value cell
/// instead of widening the label column.
fn heading_row(ui: &mut Ui, title: &str, marks: &[Range<usize>]) {
	let colors = theme::colors(ui);
	let format = TextFormat::simple(egui::TextStyle::Body.resolve(ui.style()), colors.strong);
	let galley = ui.painter().layout_job(marked_with(title, marks, format, mark_color(ui)));
	let (rect, _) = ui.allocate_exact_size(egui::vec2(0.0, galley.size().y), Sense::hover());
	ui.painter().galley(rect.left_top(), galley, colors.strong);
	ui.end_row();
}
