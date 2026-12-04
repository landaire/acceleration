//! A virtualized tree table of a file system: only the rows on screen are laid out.
//!
//! The explorer owns presentation state (expansion, selection, sort, filter). The tab that shows
//! it owns the listing in a [`DirCache`] and applies the [`ExplorerAction`]s the explorer returns.

use std::collections::HashMap;
use std::collections::HashSet;
use std::hash::Hash;
use std::hash::Hasher;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use egui::Align;
use egui::Layout;
use egui::Pos2;
use egui::Rect;
use egui::RichText;
use egui::Sense;
use egui::Ui;
use egui::WidgetText;
use egui_extras::Column;
use egui_extras::TableBuilder;
use egui_phosphor::regular as icons;

use crate::theme;
use crate::widgets::common::format_size;
use crate::widgets::common::overflow_menu;
use crate::widgets::common::quiet_button;
use crate::widgets::copy::menu_item;
use crate::widgets::filter::FilterKeyTable;
use crate::widgets::filter::FilterQuery;
use crate::widgets::filter::marked;

/// One file or folder. `path` is `/`-separated from the root, without a leading slash.
#[derive(Debug, Clone)]
pub struct ExplorerEntry {
	pub path: String,
	pub name: String,
	pub is_dir: bool,
	pub size: Option<u64>,
	pub modified: Option<jiff::Timestamp>,
	/// Text for the optional extra column, such as a start block.
	pub detail: Option<String>,
}

impl ExplorerEntry {
	/// The folder that holds this entry; the root is `""`.
	pub fn parent(&self) -> &str {
		parent_of(&self.path)
	}
}

/// The listing of one folder.
#[derive(Debug, Clone)]
pub enum DirState {
	Loading,
	Ready(Vec<ExplorerEntry>),
	Failed(String),
}

/// Listings by folder path. The root folder is `""`.
#[derive(Debug, Default)]
pub struct DirCache {
	dirs: HashMap<String, DirState>,
	/// The version of each folder's listing, changed when the folder is set. Versions and the
	/// generation come from one counter across caches, so a new cache never looks like an old one.
	versions: HashMap<String, u64>,
	/// Changes with every change to the cache.
	generation: u64,
}

impl DirCache {
	pub fn new() -> Self {
		Self::default()
	}

	/// A cache holding a whole in-memory file system. Folders that hold nothing get an empty
	/// listing so they do not show as loading.
	pub fn from_entries(entries: impl IntoIterator<Item = ExplorerEntry>) -> Self {
		let mut dirs: HashMap<String, Vec<ExplorerEntry>> = HashMap::new();
		dirs.insert(String::new(), Vec::new());
		for entry in entries {
			if entry.is_dir {
				dirs.entry(entry.path.clone()).or_default();
			}
			dirs.entry(entry.parent().to_owned()).or_default().push(entry);
		}

		let versions = dirs.keys().map(|dir| (dir.clone(), next_generation())).collect();
		Self {
			dirs: dirs.into_iter().map(|(dir, entries)| (dir, DirState::Ready(entries))).collect(),
			versions,
			generation: next_generation(),
		}
	}

	pub fn get(&self, dir: &str) -> Option<&DirState> {
		self.dirs.get(dir)
	}

	pub fn set(&mut self, dir: impl Into<String>, state: DirState) {
		let dir = dir.into();
		self.versions.insert(dir.clone(), next_generation());
		self.dirs.insert(dir, state);
		self.generation = next_generation();
	}

	pub fn clear(&mut self) {
		self.dirs.clear();
		self.versions.clear();
		self.generation = next_generation();
	}

	/// The entry at `path`, when its folder is loaded.
	pub fn entry(&self, path: &str) -> Option<&ExplorerEntry> {
		let Some(DirState::Ready(entries)) = self.dirs.get(parent_of(path)) else {
			return None;
		};

		entries.iter().find(|entry| entry.path == path)
	}

	fn generation(&self) -> u64 {
		self.generation
	}
}

fn next_generation() -> u64 {
	static NEXT: AtomicU64 = AtomicU64::new(1);

	NEXT.fetch_add(1, Ordering::Relaxed)
}

/// What the tab lets the user do in the explorer.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExplorerConfig {
	pub can_import: bool,
	pub can_delete: bool,
	pub can_rename: bool,
	pub can_create_dir: bool,
	pub can_extract: bool,
	pub show_modified: bool,
	/// Title of the extra column, shown when set.
	pub detail_column: Option<&'static str>,
	/// Tool-specific context menu items, shown above the common ones, such as "Launch" for an
	/// executable on a console.
	pub menu: &'static [ExplorerMenuItem],
}

/// A context menu item a tool adds to its explorer. Choosing it returns
/// [`ExplorerAction::Custom`] with the item's `id`.
#[derive(Debug, Clone, Copy)]
pub struct ExplorerMenuItem {
	pub id: &'static str,
	pub icon: &'static str,
	pub label: &'static str,
	/// Whether the item applies to an entry, such as only to `.xex` files.
	pub applies: fn(&ExplorerEntry) -> bool,
}

/// A request from the explorer for the tab to carry out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplorerAction {
	/// List a folder and store it in the cache.
	Load(String),
	/// Open a file, usually by double click.
	Open(String),
	Extract(Vec<String>),
	Delete(Vec<String>),
	Rename {
		path: String,
		name: String,
	},
	CreateDir {
		parent: String,
		name: String,
	},
	/// Ask the user for files to add to a folder.
	Import {
		dir: String,
	},
	/// The selection changed; holds the most recently selected path.
	Selected(Option<String>),
	/// A tool-specific menu item was chosen for the entry at `path`.
	Custom {
		id: &'static str,
		path: String,
	},
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SortColumn {
	Name,
	Size,
	Modified,
	Detail,
}

#[derive(Debug, Clone)]
enum RowKind {
	Entry { dir: String, index: usize },
	Loading,
	Failed(String),
}

#[derive(Debug, Clone)]
struct Row {
	kind: RowKind,
	depth: usize,
	/// A folder row shown with its contents under it.
	open: bool,
	/// A folder shown while filtering only because matches are inside it.
	dim: bool,
}

impl Row {
	/// A loading or failed row.
	fn status(kind: RowKind, depth: usize) -> Self {
		Self { kind, depth, open: false, dim: false }
	}
}

/// The names of every loaded entry folded for the filter, kept per folder and refolded only for
/// a folder whose listing changed.
#[derive(Debug, Default)]
struct FilterKeys {
	dirs: HashMap<String, DirKeys>,
	/// The folders folded, in order, for tests to see what was refolded.
	#[cfg(test)]
	folded: Vec<String>,
}

/// One folder's folded names, a table row per entry in listing order.
#[derive(Debug, Default)]
struct DirKeys {
	version: u64,
	table: FilterKeyTable,
	/// Whether each entry matches the current query.
	matched: Vec<bool>,
}

impl FilterKeys {
	/// Folds the folders whose listing changed since the last call and drops the ones no longer
	/// listed.
	fn sync(&mut self, cache: &DirCache) {
		self.dirs.retain(|dir, _| matches!(cache.dirs.get(dir), Some(DirState::Ready(_))));
		for (dir, state) in &cache.dirs {
			let DirState::Ready(entries) = state else {
				continue;
			};
			let Some(&version) = cache.versions.get(dir) else {
				continue;
			};
			if self.dirs.get(dir).is_some_and(|keys| keys.version == version) {
				continue;
			}

			let keys = self.dirs.entry(dir.clone()).or_default();
			keys.version = version;
			keys.table.clear();
			for entry in entries {
				keys.table.push(&entry.name);
			}
			#[cfg(test)]
			self.folded.push(dir.clone());
		}
	}

	fn matched(&self, dir: &str, index: usize) -> bool {
		self.dirs.get(dir).is_some_and(|keys| keys.matched[index])
	}
}

/// Presentation state of one explorer.
pub struct Explorer {
	id: egui::Id,
	expanded: HashSet<String>,
	expanded_version: u64,
	selection: HashSet<String>,
	/// The entry a shift-click extends from. Kept by path: rows reorder on sort, filter and
	/// expansion.
	anchor: Option<String>,
	sort: SortColumn,
	ascending: bool,
	filter: String,
	/// `filter` folded, and the text it was folded from.
	query: FilterQuery,
	query_text: String,
	filter_keys: FilterKeys,
	/// Folders holding matches of the filter, shown open while filtering.
	filter_ancestors: HashSet<String>,
	/// Folders holding matches that the user closed while filtering; cleared when the filter
	/// changes.
	filter_collapsed: HashSet<String>,
	rename: Option<(String, String)>,
	new_folder: Option<(String, String)>,
	/// Set when an inline editor opens, so it takes focus once and can lose it later.
	focus_pending: bool,
	rows: Vec<Row>,
	rows_key: Option<u64>,
	row_rects: Vec<(Rect, usize)>,
	body_rect: Option<Rect>,
	requested: HashSet<String>,
	active: bool,
}

impl Explorer {
	pub fn new(id_salt: impl Hash + std::fmt::Debug) -> Self {
		Self {
			id: egui::Id::unique(id_salt),
			expanded: HashSet::new(),
			expanded_version: 0,
			selection: HashSet::new(),
			anchor: None,
			sort: SortColumn::Name,
			ascending: true,
			filter: String::new(),
			query: FilterQuery::default(),
			query_text: String::new(),
			filter_keys: FilterKeys::default(),
			filter_ancestors: HashSet::new(),
			filter_collapsed: HashSet::new(),
			rename: None,
			new_folder: None,
			focus_pending: false,
			rows: Vec::new(),
			rows_key: None,
			row_rects: Vec::new(),
			body_rect: None,
			requested: HashSet::new(),
			active: false,
		}
	}

	/// Clears selection, expansion and pending loads, for a newly opened file system.
	pub fn reset(&mut self) {
		self.expanded.clear();
		self.expanded_version += 1;
		self.selection.clear();
		self.anchor = None;
		self.rename = None;
		self.new_folder = None;
		self.rows_key = None;
		self.requested.clear();
	}

	pub fn selection(&self) -> Vec<String> {
		let mut paths: Vec<String> = self.selection.iter().cloned().collect();
		paths.sort();

		paths
	}

	/// Expands the folders leading to `path` and selects it.
	pub fn reveal(&mut self, path: &str) {
		let mut dir = parent_of(path);
		while !dir.is_empty() {
			self.expanded.insert(dir.to_owned());
			self.filter_collapsed.remove(dir);
			dir = parent_of(dir);
		}
		self.expanded_version += 1;
		self.selection.clear();
		self.selection.insert(path.to_owned());
	}

	/// The folder a drop at `pos` lands in: the folder under the pointer, the folder of the file
	/// under it, or the root inside the empty part of the list. `None` outside the explorer.
	pub fn drop_target(&self, cache: &DirCache, pos: Option<Pos2>) -> Option<String> {
		let pos = pos?;
		let body = self.body_rect?;
		if !body.contains(pos) {
			return None;
		}

		let Some((_, row_index)) = self.row_rects.iter().find(|(rect, _)| rect.contains(pos)) else {
			return Some(String::new());
		};
		let RowKind::Entry { dir, index } = &self.rows.get(*row_index)?.kind else {
			return Some(String::new());
		};
		let Some(DirState::Ready(entries)) = cache.get(dir) else {
			return Some(dir.clone());
		};
		let entry = entries.get(*index)?;

		Some(if entry.is_dir { entry.path.clone() } else { dir.clone() })
	}

	/// Shows the explorer and returns the actions the user took this frame.
	pub fn show(&mut self, ui: &mut Ui, cache: &DirCache, config: &ExplorerConfig) -> Vec<ExplorerAction> {
		let mut actions = Vec::new();

		if cache.get("").is_none() && self.requested.insert(String::new()) {
			actions.push(ExplorerAction::Load(String::new()));
		}

		self.toolbar(ui, cache, config, &mut actions);
		ui.separator();
		self.rebuild_rows(cache);
		self.request_missing(cache, &mut actions);

		let status_height = 22.0;
		let table_height = (ui.available_height() - status_height).max(60.0);
		ui.allocate_ui(egui::vec2(ui.available_width(), table_height), |ui| {
			self.table(ui, cache, config, &mut actions);
		});
		self.status_line(ui, cache);
		self.keyboard(ui, cache, config, &mut actions);

		actions
	}

	fn toolbar(&mut self, ui: &mut Ui, cache: &DirCache, config: &ExplorerConfig, actions: &mut Vec<ExplorerAction>) {
		let target_dir = self.target_dir_for_new(cache);
		let selection = self.selection();
		// Wraps onto a second line in a narrow tab instead of drawing buttons over the filter.
		ui.horizontal_wrapped(|ui| {
			ui.add(
				egui::TextEdit::singleline(&mut self.filter)
					.hint_text(format!("{}  Filter", icons::MAGNIFYING_GLASS))
					.desired_width(220.0),
			);
			if !self.filter.is_empty()
				&& ui.add(egui::Button::new(icons::X).frame(false)).on_hover_text("Clear filter").clicked()
			{
				self.filter.clear();
			}
			ui.add_space(8.0);

			// The row context menu and the keyboard carry every action; the bar keeps the common
			// ones quiet and the rest in an overflow menu.
			if config.can_import && quiet_button(ui, icons::UPLOAD_SIMPLE, "Add files").clicked() {
				actions.push(ExplorerAction::Import { dir: target_dir.clone() });
			}
			if config.can_extract
				&& ui
					.add_enabled(
						!selection.is_empty(),
						egui::Button::new(format!("{}  Extract", icons::DOWNLOAD_SIMPLE)).frame_when_inactive(false),
					)
					.clicked()
			{
				actions.push(ExplorerAction::Extract(selection.clone()));
			}
			if config.can_create_dir || config.can_delete {
				overflow_menu(ui, |ui| {
					if config.can_create_dir && menu_item(ui, icons::FOLDER_PLUS, "New folder") {
						self.new_folder = Some((target_dir.clone(), String::new()));
						self.focus_pending = true;
					}
					if config.can_delete
						&& ui
							.add_enabled(
								!selection.is_empty(),
								egui::Button::new(format!("{}  Delete", icons::TRASH)).shortcut_text("Del"),
							)
							.clicked()
					{
						actions.push(ExplorerAction::Delete(selection.clone()));
					}
				});
			}
		});

		if let Some((parent, name)) = &mut self.new_folder {
			let mut done = None;
			ui.horizontal(|ui| {
				let shown_parent = if parent.is_empty() { "/".to_owned() } else { format!("/{parent}/") };
				ui.label(RichText::new(format!("{}  {shown_parent}", icons::FOLDER_PLUS)).monospace());
				let response = ui.add(egui::TextEdit::singleline(name).hint_text("Folder name").desired_width(200.0));
				if std::mem::take(&mut self.focus_pending) {
					response.request_focus();
				}
				if ui.input(|input| input.key_pressed(egui::Key::Escape)) {
					done = Some(false);
				}
				if (response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)))
					|| ui.button("Create").clicked()
				{
					done = Some(!name.trim().is_empty());
				}
				if ui.add(egui::Button::new("Cancel").frame_when_inactive(false)).clicked() {
					done = Some(false);
				}
			});
			if let Some(create) = done {
				if create {
					actions.push(ExplorerAction::CreateDir { parent: parent.clone(), name: name.trim().to_owned() });
					if !parent.is_empty() {
						self.expanded.insert(parent.clone());
						self.expanded_version += 1;
					}
				}
				self.new_folder = None;
			}
		}
	}

	/// The folder new items go in: the selected folder, the folder of the selected file, or the root.
	fn target_dir_for_new(&self, cache: &DirCache) -> String {
		if self.selection.len() != 1 {
			return String::new();
		}
		let Some(path) = self.selection.iter().next() else {
			return String::new();
		};
		if cache.entry(path).is_some_and(|entry| entry.is_dir) {
			return path.clone();
		}

		parent_of(path).to_owned()
	}

	fn rebuild_rows(&mut self, cache: &DirCache) {
		if self.query_text != self.filter {
			self.query = FilterQuery::new(&self.filter);
			self.query_text.clone_from(&self.filter);
			self.filter_collapsed.clear();
		}

		let mut hasher = std::collections::hash_map::DefaultHasher::new();
		cache.generation().hash(&mut hasher);
		self.expanded_version.hash(&mut hasher);
		self.sort.hash(&mut hasher);
		self.ascending.hash(&mut hasher);
		self.filter.hash(&mut hasher);
		let key = hasher.finish();
		if self.rows_key == Some(key) {
			return;
		}
		self.rows_key = Some(key);

		// Entries deleted or renamed away leave the selection; entries of folders not listed
		// right now stay selected.
		self.selection.retain(|path| {
			!matches!(cache.get(parent_of(path)), Some(DirState::Ready(_))) || cache.entry(path).is_some()
		});

		if self.query.is_active() {
			self.match_filter(cache);
		}
		self.rows = self.collect_rows(cache);
	}

	/// Marks the loaded entries the filter matches and collects the folders holding them.
	fn match_filter(&mut self, cache: &DirCache) {
		self.filter_keys.sync(cache);

		self.filter_ancestors.clear();
		for (dir, keys) in &mut self.filter_keys.dirs {
			keys.matched.clear();
			let mut any = false;
			for index in 0..keys.table.len() {
				let matched = self.query.score_at(&keys.table, index).is_some();
				any |= matched;
				keys.matched.push(matched);
			}
			if !any {
				continue;
			}

			// The folder holds a match, so it and every folder above it lead to one.
			let mut ancestor = dir.as_str();
			while !ancestor.is_empty() && !self.filter_ancestors.contains(ancestor) {
				self.filter_ancestors.insert(ancestor.to_owned());
				ancestor = parent_of(ancestor);
			}
		}
	}

	/// The rows of the root folder, each open folder's rows following its own row.
	///
	/// While filtering, a folder lists only its matches and the folders holding matches, which
	/// are shown open. A matching folder holding no matches opens as the user chooses and then
	/// lists everything in it.
	fn collect_rows(&self, cache: &DirCache) -> Vec<Row> {
		// One frame per open folder: its sorted entries and the next one to emit.
		struct Frame {
			dir: String,
			depth: usize,
			order: Vec<usize>,
			next: usize,
			filtered: bool,
		}

		let filtering = self.query.is_active();
		let mut rows = Vec::new();
		let mut frames: Vec<Frame> = Vec::new();
		match cache.get("") {
			Some(DirState::Ready(entries)) => frames.push(Frame {
				order: self.frame_order("", entries, filtering),
				dir: String::new(),
				depth: 0,
				next: 0,
				filtered: filtering,
			}),
			Some(DirState::Failed(message)) => rows.push(Row::status(RowKind::Failed(message.clone()), 0)),
			None | Some(DirState::Loading) => rows.push(Row::status(RowKind::Loading, 0)),
		}

		while let Some(frame) = frames.last_mut() {
			let Some(&index) = frame.order.get(frame.next) else {
				frames.pop();
				continue;
			};
			frame.next += 1;
			let dir = frame.dir.clone();
			let depth = frame.depth;
			let in_filtered = frame.filtered;
			let Some(DirState::Ready(entries)) = cache.get(&dir) else {
				frames.pop();
				continue;
			};
			let entry = &entries[index];
			let holds_matches = in_filtered && entry.is_dir && self.filter_ancestors.contains(&entry.path);
			let open = if holds_matches {
				!self.filter_collapsed.contains(&entry.path)
			} else {
				entry.is_dir && self.expanded.contains(&entry.path)
			};
			let dim = in_filtered && !self.filter_keys.matched(&dir, index);
			rows.push(Row { kind: RowKind::Entry { dir, index }, depth, open, dim });
			if !open {
				continue;
			}

			match cache.get(&entry.path) {
				Some(DirState::Ready(children)) => frames.push(Frame {
					order: self.frame_order(&entry.path, children, holds_matches),
					dir: entry.path.clone(),
					depth: depth + 1,
					next: 0,
					filtered: holds_matches,
				}),
				Some(DirState::Failed(message)) => rows.push(Row::status(RowKind::Failed(message.clone()), depth + 1)),
				None | Some(DirState::Loading) => rows.push(Row::status(RowKind::Loading, depth + 1)),
			}
		}

		rows
	}

	/// The order `entries` of folder `dir` are listed in; when `filtered`, only its matches and
	/// the folders holding matches.
	fn frame_order(&self, dir: &str, entries: &[ExplorerEntry], filtered: bool) -> Vec<usize> {
		let mut order: Vec<usize> = if filtered {
			(0..entries.len())
				.filter(|&index| {
					let entry = &entries[index];
					self.filter_keys.matched(dir, index)
						|| (entry.is_dir && self.filter_ancestors.contains(&entry.path))
				})
				.collect()
		} else {
			(0..entries.len()).collect()
		};

		order.sort_by(|&left, &right| {
			let left = &entries[left];
			let right = &entries[right];
			let by_column = match self.sort {
				SortColumn::Name => natural_cmp(&left.name, &right.name),
				SortColumn::Size => left.size.cmp(&right.size),
				SortColumn::Modified => left.modified.cmp(&right.modified),
				SortColumn::Detail => left.detail.cmp(&right.detail),
			};
			let by_column = if self.ascending { by_column } else { by_column.reverse() };
			// Folders first regardless of direction.
			right.is_dir.cmp(&left.is_dir).then(by_column)
		});

		order
	}

	fn request_missing(&mut self, cache: &DirCache, actions: &mut Vec<ExplorerAction>) {
		for dir in &self.expanded {
			if cache.get(dir).is_none() && self.requested.insert(dir.clone()) {
				actions.push(ExplorerAction::Load(dir.clone()));
			}
		}
		// A folder whose listing was invalidated may be requested again.
		self.requested.retain(|dir| cache.get(dir).is_none());
	}

	fn table(&mut self, ui: &mut Ui, cache: &DirCache, config: &ExplorerConfig, actions: &mut Vec<ExplorerAction>) {
		let colors = theme::colors(ui);
		let row_height = 24.0;
		let mut table = TableBuilder::new(ui)
			.id_salt(self.id)
			.striped(false)
			.resizable(true)
			.sense(Sense::click())
			.cell_layout(Layout::left_to_right(Align::Center))
			.column(Column::remainder().at_least(200.0).clip(true))
			.column(Column::initial(90.0).at_least(60.0));
		if config.show_modified {
			table = table.column(Column::initial(150.0).at_least(80.0));
		}
		if config.detail_column.is_some() {
			table = table.column(Column::initial(110.0).at_least(60.0));
		}

		let mut clicked: Option<(usize, egui::Modifiers, bool)> = None;
		let mut toggled: Option<String> = None;
		let mut row_rects = Vec::new();
		let mut context_actions = Vec::new();
		let mut start_rename: Option<String> = None;
		let mut finish_rename: Option<bool> = None;

		let table = table.header(24.0, |mut header| {
			let mut sort_header = |ui: &mut Ui, title: &str, column: SortColumn| {
				let arrow = match (self.sort == column, self.ascending) {
					(true, true) => icons::CARET_UP,
					(true, false) => icons::CARET_DOWN,
					(false, _) => "",
				};
				let text = RichText::new(format!("{title} {arrow}")).color(colors.dim);
				if ui.add(egui::Label::new(text).sense(Sense::click())).clicked() {
					if self.sort == column {
						self.ascending = !self.ascending;
					} else {
						self.sort = column;
						self.ascending = true;
					}
				}
			};
			header.col(|ui| sort_header(ui, "Name", SortColumn::Name));
			header.col(|ui| sort_header(ui, "Size", SortColumn::Size));
			if config.show_modified {
				header.col(|ui| sort_header(ui, "Modified", SortColumn::Modified));
			}
			if let Some(title) = config.detail_column {
				header.col(|ui| sort_header(ui, title, SortColumn::Detail));
			}
		});

		table.body(|body| {
			body.rows(row_height, self.rows.len(), |mut table_row| {
				let row_index = table_row.index();
				let row = &self.rows[row_index];
				let entry = match &row.kind {
					RowKind::Entry { dir, index } => cache_entry(cache, dir, *index),
					_ => None,
				};
				let selected = entry.is_some_and(|entry| self.selection.contains(&entry.path));
				table_row.set_selected(selected);

				table_row.col(|ui| {
					ui.add_space(row.depth as f32 * 16.0 + 4.0);
					match (&row.kind, entry) {
						(RowKind::Loading, _) => {
							ui.add_space(18.0);
							ui.spinner();
							ui.label(RichText::new("Loading").color(colors.dim));
						}
						(RowKind::Failed(message), _) => {
							ui.add_space(18.0);
							ui.label(RichText::new(format!("{}  {message}", icons::WARNING)).color(colors.error));
						}
						(RowKind::Entry { .. }, Some(entry)) => {
							if entry.is_dir {
								let expanded = row.open;
								let chevron = if expanded { icons::CARET_DOWN } else { icons::CARET_RIGHT };
								if ui
									.add(
										egui::Button::new(RichText::new(chevron).color(colors.dim))
											.frame(false)
											.min_size(egui::vec2(16.0, 16.0)),
									)
									.clicked()
								{
									toggled = Some(entry.path.clone());
								}
								let icon = if expanded { icons::FOLDER_OPEN } else { icons::FOLDER };
								ui.label(RichText::new(icon).color(colors.folder));
							} else {
								ui.add_space(20.0);
								ui.label(RichText::new(file_icon(&entry.name)).color(colors.dim));
							}

							let renaming = self.rename.as_ref().is_some_and(|(path, _)| *path == entry.path);
							if renaming {
								if let Some((_, buffer)) = &mut self.rename {
									let response =
										ui.add(egui::TextEdit::singleline(buffer).desired_width(f32::INFINITY));
									if std::mem::take(&mut self.focus_pending) {
										response.request_focus();
									}
									// Enter or clicking elsewhere commits, Escape cancels.
									if ui.input(|input| input.key_pressed(egui::Key::Escape)) {
										finish_rename = Some(false);
									} else if response.lost_focus() {
										finish_rename = Some(true);
									}
								}
							} else {
								let name: WidgetText = if row.dim {
									RichText::new(&entry.name).color(colors.dim).into()
								} else {
									match self.query.ranges(&entry.name) {
										Some(marks) if !marks.is_empty() => marked(ui, &entry.name, &marks).into(),
										_ => entry.name.as_str().into(),
									}
								};
								ui.add(egui::Label::new(name).truncate().selectable(false));
							}
						}
						(RowKind::Entry { .. }, None) => {}
					}
				});
				table_row.col(|ui| {
					if let Some(size) = entry.filter(|entry| !entry.is_dir).and_then(|entry| entry.size) {
						ui.label(RichText::new(format_size(size)).color(colors.dim));
					}
				});
				if config.show_modified {
					table_row.col(|ui| {
						if let Some(modified) = entry.and_then(|entry| entry.modified) {
							ui.label(RichText::new(format_timestamp(modified)).color(colors.dim));
						}
					});
				}
				if config.detail_column.is_some() {
					table_row.col(|ui| {
						if let Some(detail) = entry.and_then(|entry| entry.detail.as_deref()) {
							ui.label(RichText::new(detail).monospace().color(colors.dim));
						}
					});
				}

				let response = table_row.response();
				row_rects.push((response.rect, row_index));
				let Some(entry) = entry else {
					return;
				};
				if response.clicked() {
					clicked = Some((row_index, response.ctx.input(|input| input.modifiers), false));
				}
				if response.double_clicked() {
					clicked = Some((row_index, egui::Modifiers::NONE, true));
				}
				if response.secondary_clicked() && !self.selection.contains(&entry.path) {
					clicked = Some((row_index, egui::Modifiers::NONE, false));
				}
				response.context_menu(|ui| {
					let targets =
						if self.selection.contains(&entry.path) { self.selection() } else { vec![entry.path.clone()] };
					let mut custom = config.menu.iter().filter(|item| (item.applies)(entry)).peekable();
					let has_custom = custom.peek().is_some();
					for item in custom {
						if ui.button(format!("{}  {}", item.icon, item.label)).clicked() {
							context_actions.push(ExplorerAction::Custom { id: item.id, path: entry.path.clone() });
						}
					}
					if has_custom {
						ui.separator();
					}
					if !entry.is_dir && ui.button(format!("{}  Open", icons::ARROW_SQUARE_OUT)).clicked() {
						context_actions.push(ExplorerAction::Open(entry.path.clone()));
					}
					if config.can_extract && ui.button(format!("{}  Extract", icons::DOWNLOAD_SIMPLE)).clicked() {
						context_actions.push(ExplorerAction::Extract(targets.clone()));
					}
					if config.can_import {
						let dir = if entry.is_dir { entry.path.clone() } else { entry.parent().to_owned() };
						if ui.button(format!("{}  Add files here", icons::UPLOAD_SIMPLE)).clicked() {
							context_actions.push(ExplorerAction::Import { dir });
						}
					}
					if config.can_create_dir
						&& entry.is_dir
						&& ui.button(format!("{}  New folder", icons::FOLDER_PLUS)).clicked()
					{
						self.new_folder = Some((entry.path.clone(), String::new()));
						self.focus_pending = true;
					}
					if config.can_rename
						&& targets.len() == 1
						&& ui.button(format!("{}  Rename", icons::PENCIL_SIMPLE)).clicked()
					{
						start_rename = Some(entry.path.clone());
					}
					if ui.button(format!("{}  Copy name", icons::COPY)).clicked() {
						ui.ctx().copy_text(entry.name.clone());
					}
					if ui.button(format!("{}  Copy path", icons::COPY_SIMPLE)).clicked() {
						ui.ctx().copy_text(entry.path.clone());
					}
					if config.can_delete {
						ui.separator();
						if ui.button(RichText::new(format!("{}  Delete", icons::TRASH)).color(colors.error)).clicked() {
							context_actions.push(ExplorerAction::Delete(targets));
						}
					}
				});
			});
		});

		let body_rect = ui.min_rect();
		self.body_rect = Some(body_rect);
		self.row_rects = row_rects;
		actions.append(&mut context_actions);

		if ui.input(|input| input.pointer.any_pressed()) {
			let pointer = ui.input(|input| input.pointer.interact_pos());
			self.active = pointer.is_some_and(|pos| body_rect.contains(pos));
		}

		if let Some(path) = toggled {
			self.toggle(&path);
		}
		if let Some(path) = start_rename {
			let name = cache.entry(&path).map(|entry| entry.name.clone()).unwrap_or_default();
			self.rename = Some((path, name));
			self.focus_pending = true;
		}
		if let Some(commit) = finish_rename
			&& let Some((path, name)) = self.rename.take()
		{
			let unchanged = cache.entry(&path).is_some_and(|entry| entry.name == name);
			if commit && !name.trim().is_empty() && !unchanged {
				actions.push(ExplorerAction::Rename { path, name: name.trim().to_owned() });
			}
		}
		if let Some((row_index, modifiers, double)) = clicked {
			self.click(cache, row_index, modifiers, double, actions);
		}
	}

	fn toggle(&mut self, path: &str) {
		let set = if self.query.is_active() && self.filter_ancestors.contains(path) {
			&mut self.filter_collapsed
		} else {
			&mut self.expanded
		};
		if !set.remove(path) {
			set.insert(path.to_owned());
		}
		self.expanded_version += 1;
	}

	fn row_path<'c>(&self, cache: &'c DirCache, row_index: usize) -> Option<&'c ExplorerEntry> {
		let RowKind::Entry { dir, index } = &self.rows.get(row_index)?.kind else {
			return None;
		};

		cache_entry(cache, dir, *index)
	}

	fn click(
		&mut self,
		cache: &DirCache,
		row_index: usize,
		modifiers: egui::Modifiers,
		double: bool,
		actions: &mut Vec<ExplorerAction>,
	) {
		let Some(entry) = self.row_path(cache, row_index) else {
			return;
		};
		let path = entry.path.clone();
		let is_dir = entry.is_dir;

		if double {
			if is_dir {
				self.toggle(&path);
			} else {
				actions.push(ExplorerAction::Open(path));
			}
			return;
		}

		if modifiers.shift {
			let anchor_row = self.anchor.as_deref().and_then(|anchor| self.row_of(cache, anchor)).unwrap_or(row_index);
			let (start, end) = if anchor_row <= row_index { (anchor_row, row_index) } else { (row_index, anchor_row) };
			if !modifiers.command {
				self.selection.clear();
			}
			for index in start..=end {
				if let Some(entry) = self.row_path(cache, index) {
					self.selection.insert(entry.path.clone());
				}
			}
		} else if modifiers.command {
			if !self.selection.remove(&path) {
				self.selection.insert(path.clone());
			}
			self.anchor = Some(path.clone());
		} else {
			self.selection.clear();
			self.selection.insert(path.clone());
			self.anchor = Some(path.clone());
		}

		// A command-click can deselect the clicked entry; report what is selected now.
		let selected = if self.selection.contains(&path) { Some(path) } else { self.selection.iter().next().cloned() };
		actions.push(ExplorerAction::Selected(selected));
	}

	/// The row currently showing `path`.
	fn row_of(&self, cache: &DirCache, path: &str) -> Option<usize> {
		(0..self.rows.len()).find(|&index| self.row_path(cache, index).is_some_and(|entry| entry.path == path))
	}

	fn status_line(&self, ui: &mut Ui, cache: &DirCache) {
		let colors = theme::colors(ui);
		let mut total = 0u64;
		for path in &self.selection {
			if let Some(size) = cache.entry(path).and_then(|entry| entry.size) {
				total += size;
			}
		}
		let item_count = self.rows.iter().filter(|row| matches!(row.kind, RowKind::Entry { .. })).count();
		let items = if item_count == 1 { "1 item".to_owned() } else { format!("{item_count} items") };
		let text = if self.selection.is_empty() {
			items
		} else {
			format!("{items}, {} selected, {}", self.selection.len(), format_size(total))
		};
		ui.horizontal(|ui| {
			ui.add_space(6.0);
			ui.label(RichText::new(text).small().color(colors.dim));
		});
	}

	fn keyboard(&mut self, ui: &mut Ui, cache: &DirCache, config: &ExplorerConfig, actions: &mut Vec<ExplorerAction>) {
		// Only a text field that owns the keyboard (filter, rename) should keep these keys.
		let typing = ui.ctx().egui_wants_keyboard_input();
		if !self.active || typing || self.rename.is_some() {
			return;
		}

		let (delete, rename, select_all, open) = ui.input(|input| {
			(
				input.key_pressed(egui::Key::Delete),
				input.key_pressed(egui::Key::F2),
				input.modifiers.command && input.key_pressed(egui::Key::A),
				input.key_pressed(egui::Key::Enter),
			)
		});

		if delete && config.can_delete && !self.selection.is_empty() {
			actions.push(ExplorerAction::Delete(self.selection()));
		}
		if rename
			&& config.can_rename
			&& self.selection.len() == 1
			&& let Some(path) = self.selection.iter().next().cloned()
		{
			let name = cache.entry(&path).map(|entry| entry.name.clone()).unwrap_or_default();
			self.rename = Some((path, name));
			self.focus_pending = true;
		}
		if select_all {
			for row_index in 0..self.rows.len() {
				if let Some(entry) = self.row_path(cache, row_index) {
					self.selection.insert(entry.path.clone());
				}
			}
		}
		if open
			&& self.selection.len() == 1
			&& let Some(entry) = self.selection.iter().next().and_then(|path| cache.entry(path))
		{
			if entry.is_dir {
				let path = entry.path.clone();
				self.toggle(&path);
			} else {
				actions.push(ExplorerAction::Open(entry.path.clone()));
			}
		}
	}
}

fn cache_entry<'c>(cache: &'c DirCache, dir: &str, index: usize) -> Option<&'c ExplorerEntry> {
	let Some(DirState::Ready(entries)) = cache.get(dir) else {
		return None;
	};

	entries.get(index)
}

/// The folder part of a `/`-separated path; the root is `""`.
pub fn parent_of(path: &str) -> &str {
	path.rfind('/').map_or("", |index| &path[..index])
}

/// Joins a folder and a name into a path.
pub fn join_path(dir: &str, name: &str) -> String {
	if dir.is_empty() { name.to_owned() } else { format!("{dir}/{name}") }
}

fn format_timestamp(timestamp: jiff::Timestamp) -> String {
	timestamp.strftime("%Y-%m-%d %H:%M").to_string()
}

fn file_icon(name: &str) -> &'static str {
	let extension = name.rsplit_once('.').map(|(_, extension)| extension.to_ascii_lowercase());
	match extension.as_deref() {
		Some("xex" | "xexp" | "exe" | "dll") => icons::GEAR_SIX,
		Some("png" | "jpg" | "jpeg" | "bmp" | "dds") => icons::IMAGE,
		Some("txt" | "ini" | "xml" | "cfg" | "log") => icons::FILE_TEXT,
		Some("bin" | "dat" | "img") => icons::FILE_CODE,
		Some("zip" | "cab" | "xzp") => icons::FILE_ARCHIVE,
		_ => icons::FILE,
	}
}

/// Orders names with embedded numbers by value, case-insensitively.
fn natural_cmp(left: &str, right: &str) -> std::cmp::Ordering {
	let mut left_chars = left.chars().peekable();
	let mut right_chars = right.chars().peekable();
	loop {
		match (left_chars.peek().copied(), right_chars.peek().copied()) {
			(None, None) => return std::cmp::Ordering::Equal,
			(None, Some(_)) => return std::cmp::Ordering::Less,
			(Some(_), None) => return std::cmp::Ordering::Greater,
			(Some(l), Some(r)) if l.is_ascii_digit() && r.is_ascii_digit() => {
				let left_number = take_number(&mut left_chars);
				let right_number = take_number(&mut right_chars);
				let ordering = left_number.cmp(&right_number);
				if ordering != std::cmp::Ordering::Equal {
					return ordering;
				}
			}
			(Some(l), Some(r)) => {
				let ordering = l.to_ascii_lowercase().cmp(&r.to_ascii_lowercase());
				if ordering != std::cmp::Ordering::Equal {
					return ordering;
				}
				left_chars.next();
				right_chars.next();
			}
		}
	}
}

fn take_number(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> u128 {
	let mut value: u128 = 0;
	while let Some(digit) = chars.peek().and_then(|c| c.to_digit(10)) {
		value = value.saturating_mul(10).saturating_add(u128::from(digit));
		chars.next();
	}

	value
}

#[cfg(test)]
mod tests {
	use super::*;

	fn entry(path: &str, is_dir: bool) -> ExplorerEntry {
		ExplorerEntry {
			path: path.to_owned(),
			name: path.rsplit('/').next().unwrap_or(path).to_owned(),
			is_dir,
			size: None,
			modified: None,
			detail: None,
		}
	}

	fn visible_paths(explorer: &Explorer, cache: &DirCache) -> Vec<String> {
		(0..explorer.rows.len())
			.filter_map(|index| explorer.row_path(cache, index).map(|entry| entry.path.clone()))
			.collect()
	}

	#[test]
	fn expanded_folders_list_children_under_their_row() {
		let cache = DirCache::from_entries([
			entry("b", true),
			entry("a", true),
			entry("a/file2", false),
			entry("a/file10", false),
			entry("a/inner", true),
			entry("a/inner/deep", false),
			entry("top", false),
		]);
		let mut explorer = Explorer::new("test");
		explorer.expanded.insert("a".to_owned());
		explorer.expanded.insert("a/inner".to_owned());
		explorer.rebuild_rows(&cache);

		assert_eq!(
			visible_paths(&explorer, &cache),
			["a", "a/inner", "a/inner/deep", "a/file2", "a/file10", "b", "top"]
		);
	}

	#[test]
	fn filter_keeps_the_folders_leading_to_matches_open() {
		let cache = DirCache::from_entries([
			entry("a", true),
			entry("a/inner", true),
			entry("a/inner/Default.xex", false),
			entry("a/other.txt", false),
			entry("b", true),
			entry("b/notes.txt", false),
			entry("default_save.bin", false),
			entry("other", false),
		]);
		let mut explorer = Explorer::new("test");
		explorer.filter = "DEFAULT".to_owned();
		explorer.rebuild_rows(&cache);

		assert_eq!(visible_paths(&explorer, &cache), ["a", "a/inner", "a/inner/Default.xex", "default_save.bin"]);
		let dimmed: Vec<bool> = explorer.rows.iter().map(|row| row.dim).collect();
		assert_eq!(dimmed, [true, true, false, false]);

		explorer.toggle("a/inner");
		explorer.rebuild_rows(&cache);
		assert_eq!(visible_paths(&explorer, &cache), ["a", "a/inner", "default_save.bin"]);

		explorer.filter.clear();
		explorer.rebuild_rows(&cache);
		assert_eq!(visible_paths(&explorer, &cache), ["a", "b", "default_save.bin", "other"]);
	}

	#[test]
	fn filter_matches_word_initials_and_a_matching_folder_opens_to_all_its_entries() {
		let cache = DirCache::from_entries([
			entry("Content", true),
			entry("Content/0000000000000000", true),
			entry("Content/0000000000000000/save.dat", false),
			entry("Content/readme.txt", false),
			entry("system_update.bin", false),
		]);
		let mut explorer = Explorer::new("test");
		explorer.filter = "sys up".to_owned();
		explorer.rebuild_rows(&cache);
		assert_eq!(visible_paths(&explorer, &cache), ["system_update.bin"]);

		explorer.filter = "content".to_owned();
		explorer.rebuild_rows(&cache);
		assert_eq!(visible_paths(&explorer, &cache), ["Content"]);

		explorer.toggle("Content");
		explorer.rebuild_rows(&cache);
		assert_eq!(visible_paths(&explorer, &cache), ["Content", "Content/0000000000000000", "Content/readme.txt"]);
	}

	#[test]
	fn loading_a_folder_while_filtering_folds_only_that_folder() {
		let listing = || vec![entry("a", true), entry("save.bin", false)];
		let mut cache = DirCache::new();
		cache.set("", DirState::Ready(listing()));
		let mut explorer = Explorer::new("test");
		explorer.filter = "save".to_owned();
		explorer.rebuild_rows(&cache);
		assert_eq!(explorer.filter_keys.folded, [""]);

		cache.set("a", DirState::Ready(vec![entry("a/save.dat", false)]));
		explorer.rebuild_rows(&cache);
		assert_eq!(explorer.filter_keys.folded, ["", "a"]);
		assert_eq!(visible_paths(&explorer, &cache), ["a", "a/save.dat", "save.bin"]);

		// A new cache with the same folders is folded afresh.
		let mut reopened = DirCache::new();
		reopened.set("", DirState::Ready(listing()));
		explorer.rebuild_rows(&reopened);
		assert_eq!(explorer.filter_keys.folded, ["", "a", ""]);
		assert_eq!(visible_paths(&explorer, &reopened), ["save.bin"]);
	}

	#[test]
	fn parent_and_join_are_inverse() {
		assert_eq!(parent_of("a/b/c"), "a/b");
		assert_eq!(parent_of("c"), "");
		assert_eq!(join_path("", "c"), "c");
		assert_eq!(join_path("a/b", "c"), "a/b/c");
	}
}
