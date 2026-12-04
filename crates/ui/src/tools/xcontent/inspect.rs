//! The volume as stored: the STFS descriptor, hash tables and blocks, or the SVOD data file
//! layout and hash tree, with where each block lies in the file.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

use egui::Align;
use egui::Color32;
use egui::Layout;
use egui::RichText;
use egui::Sense;
use egui::Ui;
use egui_extras::Column;
use egui_extras::TableBuilder;
use stfs::BLOCK_SIZE;
use stfs::BlockNumber;
use stfs::BlockState;
use stfs::EntryInfo;
use stfs::HashEntry;
use stfs::HashTable;
use stfs::HashTableLevel;
use stfs::Sha1Digest;
use stfs::SliceSource;
use stfs::StfsError;
use stfs::StfsFileSystem;
use stfs::StfsFormat;
use stfs::StfsVolumeDescriptor;
use stfs::TableCopy;
use stfs::TableId;
use svod::SvodFileSystem;
use svod::SvodLayout;
use xenon_io::ReadAt;
use xenon_io::access::Access;

use crate::theme;
use crate::tools::xcontent::volume::BlockOwner;
use crate::tools::xcontent::volume::DataReader;
use crate::tools::xcontent::volume::DataSource;
use crate::tools::xcontent::volume::StfsMap;
use crate::tools::xcontent::volume::SvodMap;
use crate::widgets::common::format_size;
use crate::widgets::common::hex_string;
use crate::widgets::common::quiet_button;
use crate::widgets::common::view_bar;
use crate::widgets::hex::HexPanel;
use crate::widgets::hex::Highlight;
use crate::widgets::props::PropertyGrid;

const ROW_HEIGHT: f32 = 22.0;
const HASH_ENTRY_SIZE: usize = 0x18;
const HASHES_PER_TABLE: usize = stfs::HASHES_PER_HASH_TABLE;
const LEVELS: [HashTableLevel; 3] = [HashTableLevel::First, HashTableLevel::Second, HashTableLevel::Third];

fn level_number(level: HashTableLevel) -> usize {
	level as usize
}

fn level_below(level: HashTableLevel) -> Option<HashTableLevel> {
	level_number(level).checked_sub(1).map(|below| LEVELS[below])
}

fn check_label(ui: &mut Ui, check: Option<bool>) {
	let colors = theme::colors(ui);
	match check {
		Some(true) => ui.label(RichText::new("OK").color(colors.ok)),
		Some(false) => ui.label(RichText::new("Mismatch").color(colors.error)),
		None => ui.label(RichText::new("-").color(colors.dim)),
	};
}

fn mono(ui: &mut Ui, text: impl Into<String>) {
	ui.add(egui::Label::new(RichText::new(text.into()).monospace()).truncate());
}

/// A table row's context menu: each item copies one of its values.
fn copy_menu(response: &egui::Response, items: &[(&str, String)]) {
	response.context_menu(|ui| {
		for (label, value) in items {
			if crate::widgets::copy::menu_item(ui, egui_phosphor::regular::COPY, label) {
				ui.ctx().copy_text(value.clone());
			}
		}
	});
}

fn header_cell(ui: &mut Ui, title: &str) {
	let colors = theme::colors(ui);
	ui.label(RichText::new(title).color(colors.dim));
}

fn block_state_label(state: BlockState) -> &'static str {
	match state {
		BlockState::Free => "Free",
		BlockState::FreePending => "Free (pending)",
		BlockState::Allocated => "Allocated",
		BlockState::AllocatedWriteable => "Allocated (txn)",
	}
}

/// Joins ranges that touch, so that a long chain is a few highlights.
fn merge_ranges(mut ranges: Vec<Range<u64>>) -> Vec<Range<u64>> {
	ranges.sort_by_key(|range| range.start);
	let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
	for range in ranges {
		match merged.last_mut() {
			Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
			_ => merged.push(range),
		}
	}

	merged
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StfsTab {
	Blocks,
	Tables,
	Files,
}

/// What the file list selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileRef {
	FileTable,
	File(usize),
}

/// A hash table at its active copy.
struct ActiveTable {
	copy: TableCopy,
	address: usize,
	/// The hash the entry above records, or the descriptor for the top table; `None` when the
	/// table above could not be read.
	expected: Option<Sha1Digest>,
	table: Result<HashTable, StfsError>,
}

impl ActiveTable {
	fn check(&self) -> Option<bool> {
		let table = self.table.as_ref().ok()?;

		Some(Some(table.hash()) == self.expected)
	}

	fn entry(&self, slot: usize) -> Option<HashEntry> {
		self.table.as_ref().ok()?.entry(slot)
	}
}

/// The STFS view: the descriptor, the blocks, the hash tables and the files' chains, over a hex
/// view of the package.
pub struct StfsInspector {
	bytes: Arc<[u8]>,
	hex: HexPanel,
	tables: HashMap<TableId, ActiveTable>,
	block_checks: HashMap<usize, Option<bool>>,
	tab: StfsTab,
	selected_block: Option<usize>,
	selected_table: Option<TableId>,
	/// The entry selected in the selected table.
	selected_slot: Option<usize>,
	selected_file: Option<FileRef>,
	scroll_to_block: Option<usize>,
}

impl StfsInspector {
	pub fn new(bytes: Arc<[u8]>) -> Self {
		Self {
			hex: HexPanel::new("xcontent_stfs_hex", Arc::clone(&bytes)),
			bytes,
			tables: HashMap::new(),
			block_checks: HashMap::new(),
			tab: StfsTab::Blocks,
			selected_block: None,
			selected_table: None,
			selected_slot: None,
			selected_file: None,
			scroll_to_block: None,
		}
	}

	pub fn show<A: Access>(&mut self, ui: &mut Ui, filesystem: &StfsFileSystem<A>, map: &StfsMap) {
		egui::CollapsingHeader::new("Volume descriptor").default_open(true).show(ui, |ui| {
			self.descriptor(ui, filesystem, map);
		});
		ui.add_space(6.0);

		let hex_width = (ui.available_width() * 0.5).clamp(320.0, 600.0);
		egui::Panel::right("xcontent_stfs_hex_panel").resizable(true).default_size(hex_width).min_size(320.0).show(
			ui,
			|ui| {
				self.hex.show(ui);
			},
		);
		egui::CentralPanel::no_frame().show(ui, |ui| {
			view_bar(
				ui,
				&mut self.tab,
				&[(StfsTab::Blocks, "Blocks"), (StfsTab::Tables, "Hash tables"), (StfsTab::Files, "Files")],
				|_| {},
			);
			ui.add_space(4.0);
			let detail_height = 150.0;
			let list_height = (ui.available_height() - detail_height).max(120.0);
			match self.tab {
				StfsTab::Blocks => {
					ui.allocate_ui(egui::vec2(ui.available_width(), list_height), |ui| {
						self.blocks(ui, filesystem, map)
					});
					ui.separator();
					self.block_detail(ui, filesystem, map);
				}
				StfsTab::Tables => {
					let half = (ui.available_height() / 2.0).max(120.0);
					ui.allocate_ui(egui::vec2(ui.available_width(), half), |ui| self.table_list(ui, filesystem));
					ui.separator();
					self.table_entries(ui, filesystem, map);
				}
				StfsTab::Files => {
					let half = (ui.available_height() / 2.0).max(120.0);
					ui.allocate_ui(egui::vec2(ui.available_width(), half), |ui| self.file_list(ui, filesystem, map));
					ui.separator();
					self.chain(ui, filesystem, map);
				}
			}
		});
	}

	fn descriptor<A: Access>(&mut self, ui: &mut Ui, filesystem: &StfsFileSystem<A>, map: &StfsMap) {
		let descriptor = filesystem.descriptor().clone();
		let top = filesystem.top_table();
		let top_check = top.and_then(|top| self.resolve(filesystem, top).check());

		ui.columns(2, |columns| {
			PropertyGrid::show(&mut columns[0], "xcontent_stfs_descriptor", |grid| {
				grid.mono("Size", format!("{:#04X}", descriptor.size));
				let mut flags = Vec::new();
				for (bit, name) in [
					(StfsVolumeDescriptor::READ_ONLY_FORMAT, "read-only format"),
					(StfsVolumeDescriptor::ROOT_ACTIVE_INDEX, "root active index"),
					(StfsVolumeDescriptor::DIRECTORY_OVERALLOCATED, "directory overallocated"),
					(StfsVolumeDescriptor::DIRECTORY_INDEX_BOUNDS_VALID, "index bounds valid"),
				] {
					if descriptor.block_separation & bit != 0 {
						flags.push(name);
					}
				}
				grid.text("Block separation", format!("{:#04X}  {}", descriptor.block_separation, flags.join(", ")));
				let shift = match filesystem.format() {
					StfsFormat::ReadOnly => 0,
					StfsFormat::ReadWrite => 1,
				};
				grid.text("Table size shift", format!("{shift} ({} block per table)", 1 << shift));
				grid.text(
					"Format",
					match filesystem.format() {
						StfsFormat::ReadOnly => "Read-only",
						StfsFormat::ReadWrite => "Read-write",
					},
				);
				grid.mono("File table block", format!("{:06X}", descriptor.file_table_block_num.0));
				grid.text("File table blocks", descriptor.file_table_block_count.to_string());
				grid.text(
					"Allocated blocks",
					format!("{} ({:#X})", descriptor.allocated_block_count, descriptor.allocated_block_count),
				);
				grid.text(
					"Unallocated blocks",
					format!("{} ({:#X})", descriptor.unallocated_block_count, descriptor.unallocated_block_count),
				);
			});
			PropertyGrid::show(&mut columns[1], "xcontent_stfs_tree", |grid| {
				grid.mono("Root hash", hex_string(descriptor.top_hash_table_hash.as_bytes()));
				if let Some(top) = top {
					grid.status(
						"Top table",
						top_check == Some(true),
						match top_check {
							Some(true) => format!("Level {} matches the root hash", level_number(top.level)),
							Some(false) => format!("Level {} does not match the root hash", level_number(top.level)),
							None => format!("Level {} cannot be read", level_number(top.level)),
						},
					);
				}
				grid.mono("First table at", format!("{:#X}", filesystem.first_table_address()));
				let counts: Vec<String> = LEVELS
					.iter()
					.map(|level| filesystem.table_count(*level))
					.enumerate()
					.filter(|(_, count)| *count > 0)
					.map(|(level, count)| format!("L{level}: {count}"))
					.collect();
				grid.text("Hash tables", counts.join("  "));
				grid.text(
					"Volume length",
					format!("{} ({:#X})", format_size(filesystem.volume_len()), filesystem.volume_len()),
				);
				match &map.scan {
					Ok(scan) => {
						grid.status(
							"Hash tree",
							scan.mismatches.is_empty(),
							format!(
								"Checked: {} hash tables, {} data blocks; mismatches: {}",
								scan.tables,
								scan.data_blocks,
								scan.mismatches.len()
							),
						);
						for mismatch in scan.mismatches.iter().take(8) {
							grid.text("", format!("{} at {:#X}", mismatch.block, mismatch.address));
						}
					}
					Err(error) => grid.status("Hash tree", false, error.clone()),
				}
			});
		});
	}

	/// The table at its active copy, read with the tables above it.
	fn resolve<A: Access>(&mut self, filesystem: &StfsFileSystem<A>, table: TableId) -> &ActiveTable {
		if !self.tables.contains_key(&table) {
			let mut path = vec![table];
			while let Some((parent, _)) = path.last().and_then(|table| table.parent()) {
				if parent.index >= filesystem.table_count(parent.level) {
					break;
				}
				path.push(parent);
			}

			let source = SliceSource(&self.bytes[..]);
			for current in path.into_iter().rev() {
				if self.tables.contains_key(&current) {
					continue;
				}
				let (copy, expected) = if Some(current) == filesystem.top_table() {
					(filesystem.top_table_copy(), Some(filesystem.descriptor().top_hash_table_hash))
				} else {
					let entry = current
						.parent()
						.and_then(|(parent, slot)| self.tables.get(&parent).and_then(|parent| parent.entry(slot)));
					let copy = match (filesystem.format(), entry.map(|entry| entry.info)) {
						(StfsFormat::ReadWrite, Some(EntryInfo::Table { active_copy, .. })) => active_copy,
						_ => TableCopy::First,
					};
					(copy, entry.map(|entry| entry.hash))
				};
				let table = filesystem.read_table(&source, current, copy);
				let address = filesystem.table_address(current, copy);
				self.tables.insert(current, ActiveTable { copy, address, expected, table });
			}
		}

		&self.tables[&table]
	}

	fn data_entry<A: Access>(&mut self, filesystem: &StfsFileSystem<A>, block: usize) -> (Option<HashEntry>, usize) {
		let table = self.resolve(filesystem, TableId::covering(HashTableLevel::First, BlockNumber(block)));
		let slot = block % HASHES_PER_TABLE;

		(table.entry(slot), table.address + slot * HASH_ENTRY_SIZE)
	}

	fn block_range<A: Access>(filesystem: &StfsFileSystem<A>, block: usize) -> Range<u64> {
		let start = filesystem.data_block_address(BlockNumber(block)) as u64;

		start..start + BLOCK_SIZE as u64
	}

	/// Whether the data block hashes to its level-0 entry; `None` for a free block or one that
	/// cannot be read.
	fn block_check<A: Access>(&mut self, filesystem: &StfsFileSystem<A>, block: usize) -> Option<bool> {
		if let Some(check) = self.block_checks.get(&block) {
			return *check;
		}

		let (entry, _) = self.data_entry(filesystem, block);
		let range = Self::block_range(filesystem, block);
		let check = entry.and_then(|entry| {
			let EntryInfo::Data { state, .. } = entry.info else {
				return None;
			};
			if state.is_free() {
				return None;
			}
			let bytes = self.bytes.get(range.start as usize..range.end as usize)?;
			Some(stfs::hash_block(bytes) == entry.hash)
		});
		self.block_checks.insert(block, check);

		check
	}

	fn owner_label(map: &StfsMap, block: usize) -> String {
		match map.owners.get(block).copied().flatten() {
			Some(BlockOwner::FileTable) => "(file table)".to_owned(),
			Some(BlockOwner::File(index)) => map.files[index].path.clone(),
			None => String::new(),
		}
	}

	fn blocks<A: Access>(&mut self, ui: &mut Ui, filesystem: &StfsFileSystem<A>, map: &StfsMap) {
		let count = filesystem.block_count();
		let mut clicked = None;
		let mut table = TableBuilder::new(ui)
			.id_salt("xcontent_stfs_blocks")
			.striped(true)
			.resizable(true)
			.sense(Sense::click())
			.cell_layout(Layout::left_to_right(Align::Center))
			.column(Column::initial(70.0))
			.column(Column::initial(90.0))
			.column(Column::initial(110.0))
			.column(Column::initial(70.0))
			.column(Column::initial(70.0))
			.column(Column::remainder().at_least(120.0).clip(true));
		if let Some(block) = self.scroll_to_block.take() {
			table = table.scroll_to_row(block, Some(Align::Center));
		}
		table
			.header(ROW_HEIGHT, |mut header| {
				for title in ["Block", "Offset", "State", "Next", "Check", "Owner"] {
					header.col(|ui| header_cell(ui, title));
				}
			})
			.body(|body| {
				body.rows(ROW_HEIGHT, count, |mut row| {
					let block = row.index();
					row.set_selected(self.selected_block == Some(block));
					let (entry, _) = self.data_entry(filesystem, block);
					let check = self.block_check(filesystem, block);
					row.col(|ui| mono(ui, format!("{block:06X}")));
					row.col(|ui| mono(ui, format!("{:X}", filesystem.data_block_address(BlockNumber(block)))));
					match entry.map(|entry| entry.info) {
						Some(EntryInfo::Data { state, next }) => {
							row.col(|ui| {
								ui.label(block_state_label(state));
							});
							row.col(|ui| {
								mono(ui, next.map_or_else(|| "end".to_owned(), |next| format!("{:06X}", next.0)))
							});
						}
						_ => {
							row.col(|ui| {
								ui.label("Unreadable");
							});
							row.col(|_| {});
						}
					}
					row.col(|ui| check_label(ui, check));
					row.col(|ui| {
						ui.add(egui::Label::new(Self::owner_label(map, block)).truncate());
					});
					let offset = filesystem.data_block_address(BlockNumber(block));
					copy_menu(
						&row.response(),
						&[("Copy block", format!("{block:06X}")), ("Copy offset", format!("{offset:X}"))],
					);
					if row.response().clicked() {
						clicked = Some(block);
					}
				});
			});

		if let Some(block) = clicked {
			self.select_block(filesystem, block);
		}
	}

	fn select_block<A: Access>(&mut self, filesystem: &StfsFileSystem<A>, block: usize) {
		self.selected_block = Some(block);
		let range = Self::block_range(filesystem, block);
		let (_, entry_address) = self.data_entry(filesystem, block);
		let colors = highlight_colors();
		self.hex.set_highlights(vec![
			Highlight { range: range.clone(), color: colors.data },
			Highlight { range: entry_address as u64..(entry_address + HASH_ENTRY_SIZE) as u64, color: colors.entry },
		]);
		self.hex.select(range);
	}

	fn block_detail<A: Access>(&mut self, ui: &mut Ui, filesystem: &StfsFileSystem<A>, map: &StfsMap) {
		let colors = theme::colors(ui);
		let Some(block) = self.selected_block else {
			ui.label(RichText::new("Select a block").color(colors.dim));
			return;
		};

		let (entry, entry_address) = self.data_entry(filesystem, block);
		let range = Self::block_range(filesystem, block);
		let actual = self.bytes.get(range.start as usize..range.end as usize).map(stfs::hash_block);
		let owner = map.owners.get(block).copied().flatten();
		egui::ScrollArea::vertical().id_salt("xcontent_stfs_block_detail").show(ui, |ui| {
			PropertyGrid::show(ui, "xcontent_stfs_block", |grid| {
				grid.mono("Block", format!("{block:06X}"));
				grid.mono("Data", format!("{:X}..{:X}", range.start, range.end));
				grid.mono("Hash entry", format!("{:X}", entry_address));
				grid.text(
					"Owner",
					match owner {
						Some(BlockOwner::FileTable) => "File table".to_owned(),
						Some(BlockOwner::File(index)) => map.files[index].path.clone(),
						None => "None".to_owned(),
					},
				);
				if let Some(entry) = entry {
					grid.mono("Recorded hash", hex_string(entry.hash.as_bytes()));
				}
				if let Some(actual) = actual {
					grid.mono("Block hash", hex_string(actual.as_bytes()));
				}
			});
			if let Some(BlockOwner::File(index)) = owner
				&& quiet_button(ui, egui_phosphor::regular::LINK_SIMPLE, "Show chain").clicked()
			{
				self.tab = StfsTab::Files;
				self.select_file(filesystem, map, FileRef::File(index));
			}
		});
	}

	fn table_at(filesystem: &StfsFileSystem<impl Access>, mut row: usize) -> Option<TableId> {
		for level in LEVELS.iter().rev() {
			let count = filesystem.table_count(*level);
			if row < count {
				return Some(TableId { level: *level, index: row });
			}
			row -= count;
		}

		None
	}

	fn table_list<A: Access>(&mut self, ui: &mut Ui, filesystem: &StfsFileSystem<A>) {
		let count: usize = LEVELS.iter().map(|level| filesystem.table_count(*level)).sum();
		let mut clicked = None;
		TableBuilder::new(ui)
			.id_salt("xcontent_stfs_tables")
			.striped(true)
			.resizable(true)
			.sense(Sense::click())
			.cell_layout(Layout::left_to_right(Align::Center))
			.column(Column::initial(50.0))
			.column(Column::initial(70.0))
			.column(Column::initial(60.0))
			.column(Column::initial(90.0))
			.column(Column::initial(130.0))
			.column(Column::remainder().at_least(70.0))
			.header(ROW_HEIGHT, |mut header| {
				for title in ["Level", "Index", "Copy", "Offset", "Covers blocks", "Check"] {
					header.col(|ui| header_cell(ui, title));
				}
			})
			.body(|body| {
				body.rows(ROW_HEIGHT, count, |mut row| {
					let Some(id) = Self::table_at(filesystem, row.index()) else {
						return;
					};
					row.set_selected(self.selected_table == Some(id));
					let first = id.first_block().0;
					let span = stfs::DATA_BLOCKS_PER_HASH_TREE_LEVEL[level_number(id.level)] * HASHES_PER_TABLE;
					let last = (first + span).min(filesystem.block_count()).saturating_sub(1);
					let table = self.resolve(filesystem, id);
					let (copy, address, check) = (table.copy, table.address, table.check());
					row.col(|ui| mono(ui, format!("L{}", level_number(id.level))));
					row.col(|ui| mono(ui, format!("{:X}", id.index)));
					row.col(|ui| {
						ui.label(format!("{copy:?}"));
					});
					row.col(|ui| mono(ui, format!("{address:X}")));
					row.col(|ui| mono(ui, format!("{first:06X}-{last:06X}")));
					row.col(|ui| check_label(ui, check));
					copy_menu(
						&row.response(),
						&[("Copy offset", format!("{address:X}")), ("Copy blocks", format!("{first:06X}-{last:06X}"))],
					);
					if row.response().clicked() {
						clicked = Some(id);
					}
				});
			});

		if let Some(id) = clicked {
			self.select_table(filesystem, id);
		}
	}

	fn select_table<A: Access>(&mut self, filesystem: &StfsFileSystem<A>, id: TableId) {
		self.selected_table = Some(id);
		self.selected_slot = None;
		let address = self.resolve(filesystem, id).address as u64;
		let colors = highlight_colors();
		let mut highlights = vec![Highlight { range: address..address + BLOCK_SIZE as u64, color: colors.table }];
		if let Some((parent, slot)) = id.parent()
			&& parent.index < filesystem.table_count(parent.level)
		{
			let parent_address = self.resolve(filesystem, parent).address + slot * HASH_ENTRY_SIZE;
			highlights.push(Highlight {
				range: parent_address as u64..(parent_address + HASH_ENTRY_SIZE) as u64,
				color: colors.entry,
			});
		}
		self.hex.set_highlights(highlights);
		self.hex.select(address..address + BLOCK_SIZE as u64);
	}

	fn table_entries<A: Access>(&mut self, ui: &mut Ui, filesystem: &StfsFileSystem<A>, map: &StfsMap) {
		let colors = theme::colors(ui);
		let Some(id) = self.selected_table else {
			ui.label(RichText::new("Select a table").color(colors.dim));
			return;
		};

		let below = level_below(id.level);
		let used = match below {
			None => filesystem.block_count().saturating_sub(id.first_block().0).min(HASHES_PER_TABLE),
			Some(level) => {
				filesystem.table_count(level).saturating_sub(id.index * HASHES_PER_TABLE).min(HASHES_PER_TABLE)
			}
		};
		let mut clicked = None;
		let mut opened = None;
		TableBuilder::new(ui)
			.id_salt("xcontent_stfs_entries")
			.striped(true)
			.resizable(true)
			.sense(Sense::click())
			.cell_layout(Layout::left_to_right(Align::Center))
			.column(Column::initial(40.0))
			.column(Column::initial(80.0))
			.column(Column::initial(200.0))
			.column(Column::initial(70.0))
			.column(Column::remainder().at_least(120.0).clip(true))
			.header(ROW_HEIGHT, |mut header| {
				for title in ["Slot", "Covers", "Info", "Check", "Hash"] {
					header.col(|ui| header_cell(ui, title));
				}
			})
			.body(|body| {
				body.rows(ROW_HEIGHT, used, |mut row| {
					let slot = row.index();
					row.set_selected(self.selected_slot == Some(slot));
					let entry = self.resolve(filesystem, id).entry(slot);
					let (covers, check, info) = match below {
						None => {
							let block = id.first_block().0 + slot;
							let info = match entry.map(|entry| entry.info) {
								Some(EntryInfo::Data { state, next }) => {
									let next = next.map_or_else(|| "end".to_owned(), |next| format!("{:06X}", next.0));
									format!(
										"{}  next {next}  {}",
										block_state_label(state),
										Self::owner_label(map, block)
									)
								}
								_ => String::new(),
							};
							(format!("block {block:06X}"), self.block_check(filesystem, block), info)
						}
						Some(level) => {
							let child = TableId { level, index: id.index * HASHES_PER_TABLE + slot };
							let info = match entry.map(|entry| entry.info) {
								Some(EntryInfo::Table { writeable, active_copy, free, free_pending }) => format!(
									"{active_copy:?}{}  free {free}  pending {free_pending}",
									if writeable { "  writeable" } else { "" }
								),
								_ => String::new(),
							};
							(
								format!("L{} {:X}", level_number(level), child.index),
								self.resolve(filesystem, child).check(),
								info,
							)
						}
					};
					row.col(|ui| mono(ui, format!("{slot:02X}")));
					row.col(|ui| mono(ui, covers));
					row.col(|ui| {
						ui.add(egui::Label::new(info).truncate());
					});
					row.col(|ui| check_label(ui, check));
					row.col(|ui| mono(ui, entry.map(|entry| hex_string(entry.hash.as_bytes())).unwrap_or_default()));
					if row.response().double_clicked() {
						opened = Some(slot);
					} else if row.response().clicked() {
						clicked = Some(slot);
					}
				});
			});

		if let Some(slot) = clicked {
			self.select_slot(filesystem, id, slot);
		}
		// A double click goes to what the entry covers.
		if let Some(slot) = opened {
			match below {
				None => {
					let block = id.first_block().0 + slot;
					self.tab = StfsTab::Blocks;
					self.scroll_to_block = Some(block);
					self.select_block(filesystem, block);
				}
				Some(level) => {
					self.select_table(filesystem, TableId { level, index: id.index * HASHES_PER_TABLE + slot })
				}
			}
		}
	}

	/// Selects entry `slot` of table `id` and shows it in the table's bytes.
	fn select_slot<A: Access>(&mut self, filesystem: &StfsFileSystem<A>, id: TableId, slot: usize) {
		self.selected_slot = Some(slot);
		let address = self.resolve(filesystem, id).address as u64;
		let entry = address + (slot * HASH_ENTRY_SIZE) as u64;
		let colors = highlight_colors();
		self.hex.set_highlights(vec![
			Highlight { range: address..address + BLOCK_SIZE as u64, color: colors.table },
			Highlight { range: entry..entry + HASH_ENTRY_SIZE as u64, color: colors.entry },
		]);
		self.hex.select(entry..entry + HASH_ENTRY_SIZE as u64);
	}

	fn file_list<A: Access>(&mut self, ui: &mut Ui, filesystem: &StfsFileSystem<A>, map: &StfsMap) {
		let count = map.files.len() + 1;
		let mut clicked = None;
		TableBuilder::new(ui)
			.id_salt("xcontent_stfs_files")
			.striped(true)
			.resizable(true)
			.sense(Sense::click())
			.cell_layout(Layout::left_to_right(Align::Center))
			.column(Column::remainder().at_least(160.0).clip(true))
			.column(Column::initial(90.0))
			.column(Column::initial(70.0))
			.column(Column::initial(80.0))
			.header(ROW_HEIGHT, |mut header| {
				for title in ["Path", "Size", "Blocks", "First"] {
					header.col(|ui| header_cell(ui, title));
				}
			})
			.body(|body| {
				body.rows(ROW_HEIGHT, count, |mut row| {
					let reference = match row.index() {
						0 => FileRef::FileTable,
						index => FileRef::File(index - 1),
					};
					row.set_selected(self.selected_file == Some(reference));
					match reference {
						FileRef::FileTable => {
							let blocks = filesystem.file_table_blocks();
							row.col(|ui| {
								ui.label("(file table)");
							});
							row.col(|_| {});
							row.col(|ui| mono(ui, blocks.len().to_string()));
							row.col(|ui| {
								mono(ui, blocks.first().map(|block| format!("{:06X}", block.0)).unwrap_or_default())
							});
						}
						FileRef::File(index) => {
							let file = &map.files[index];
							row.col(|ui| {
								ui.add(egui::Label::new(&file.path).truncate());
							});
							row.col(|ui| {
								ui.label(format_size(file.len));
							});
							match &file.blocks {
								Ok(blocks) => {
									row.col(|ui| mono(ui, blocks.len().to_string()));
									row.col(|ui| {
										mono(
											ui,
											blocks.first().map(|block| format!("{:06X}", block.0)).unwrap_or_default(),
										)
									});
								}
								Err(_) => {
									row.col(|ui| {
										ui.label(RichText::new("Broken").color(theme::colors(ui).error));
									});
									row.col(|_| {});
								}
							}
						}
					}
					if row.response().clicked() {
						clicked = Some(reference);
					}
				});
			});

		if let Some(reference) = clicked {
			self.select_file(filesystem, map, reference);
		}
	}

	fn chain_blocks<'m>(
		filesystem: &'m StfsFileSystem<impl Access>,
		map: &'m StfsMap,
		reference: FileRef,
	) -> Result<&'m [BlockNumber], &'m String> {
		match reference {
			FileRef::FileTable => Ok(filesystem.file_table_blocks()),
			FileRef::File(index) => map.files[index].blocks.as_deref(),
		}
	}

	fn select_file<A: Access>(&mut self, filesystem: &StfsFileSystem<A>, map: &StfsMap, reference: FileRef) {
		self.selected_file = Some(reference);
		let Ok(blocks) = Self::chain_blocks(filesystem, map, reference) else {
			self.hex.set_highlights(Vec::new());
			return;
		};

		let mut data = Vec::with_capacity(blocks.len());
		let mut entries = Vec::with_capacity(blocks.len());
		for block in blocks {
			data.push(Self::block_range(filesystem, block.0));
			let (_, address) = self.data_entry(filesystem, block.0);
			entries.push(address as u64..(address + HASH_ENTRY_SIZE) as u64);
		}
		let colors = highlight_colors();
		let mut highlights: Vec<Highlight> =
			merge_ranges(data).into_iter().map(|range| Highlight { range, color: colors.data }).collect();
		highlights.extend(merge_ranges(entries).into_iter().map(|range| Highlight { range, color: colors.entry }));
		self.hex.set_highlights(highlights);
		if let Some(first) = blocks.first() {
			self.hex.select(Self::block_range(filesystem, first.0));
		}
	}

	fn chain<A: Access>(&mut self, ui: &mut Ui, filesystem: &StfsFileSystem<A>, map: &StfsMap) {
		let colors = theme::colors(ui);
		let Some(reference) = self.selected_file else {
			ui.label(RichText::new("Select a file to show its block chain").color(colors.dim));
			return;
		};
		let blocks = match Self::chain_blocks(filesystem, map, reference) {
			Ok(blocks) => blocks.to_vec(),
			Err(error) => {
				ui.label(RichText::new(error.to_string()).color(colors.error));
				return;
			}
		};

		let mut clicked = None;
		TableBuilder::new(ui)
			.id_salt("xcontent_stfs_chain")
			.striped(true)
			.sense(Sense::click())
			.cell_layout(Layout::left_to_right(Align::Center))
			.column(Column::initial(50.0))
			.column(Column::initial(80.0))
			.column(Column::initial(110.0))
			.column(Column::initial(110.0))
			.column(Column::remainder().at_least(70.0))
			.header(ROW_HEIGHT, |mut header| {
				for title in ["#", "Block", "Data", "Hash entry", "Check"] {
					header.col(|ui| header_cell(ui, title));
				}
			})
			.body(|body| {
				body.rows(ROW_HEIGHT, blocks.len(), |mut row| {
					let position = row.index();
					let block = blocks[position].0;
					row.set_selected(self.selected_block == Some(block));
					let (_, entry_address) = self.data_entry(filesystem, block);
					let check = self.block_check(filesystem, block);
					row.col(|ui| mono(ui, position.to_string()));
					row.col(|ui| mono(ui, format!("{block:06X}")));
					row.col(|ui| mono(ui, format!("{:X}", filesystem.data_block_address(BlockNumber(block)))));
					row.col(|ui| mono(ui, format!("{entry_address:X}")));
					row.col(|ui| check_label(ui, check));
					let offset = filesystem.data_block_address(BlockNumber(block));
					copy_menu(
						&row.response(),
						&[("Copy block", format!("{block:06X}")), ("Copy offset", format!("{offset:X}"))],
					);
					if row.response().clicked() {
						clicked = Some(block);
					}
				});
			});

		if let Some(block) = clicked {
			self.selected_block = Some(block);
			self.hex.select(Self::block_range(filesystem, block));
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SvodTab {
	Groups,
	Files,
}

/// A group hash block as read.
struct GroupBlock {
	bytes: Vec<u8>,
	table: svod::HashTable,
}

/// The SVOD view: the data file layout, the hash tree, and the data blocks of each file.
pub struct SvodInspector {
	reader: Result<DataReader, String>,
	top: Result<GroupBlock, String>,
	groups: HashMap<u64, Result<GroupBlock, String>>,
	block_checks: HashMap<u64, Option<bool>>,
	tab: SvodTab,
	selected_group: Option<u64>,
	selected_block: Option<u64>,
	selected_file: Option<usize>,
	/// The block shown in hex, and what it is.
	hex: Option<(String, HexPanel)>,
}

impl SvodInspector {
	pub fn new(data: &DataSource, layout: &SvodLayout) -> Self {
		let reader = data.reader().map_err(|error| error.to_string());
		let top = match &reader {
			Ok(reader) => read_block(reader, layout.top_hash_block().range),
			Err(error) => Err(error.clone()),
		};

		Self {
			reader,
			top,
			groups: HashMap::new(),
			block_checks: HashMap::new(),
			tab: SvodTab::Groups,
			selected_group: None,
			selected_block: None,
			selected_file: None,
			hex: None,
		}
	}

	pub fn show<A: Access>(&mut self, ui: &mut Ui, filesystem: &SvodFileSystem<A>, data: &DataSource, map: &SvodMap) {
		let layout = *filesystem.layout();
		egui::CollapsingHeader::new("Data file").default_open(true).show(ui, |ui| self.volume(ui, &layout, data));
		ui.add_space(6.0);

		let hex_width = (ui.available_width() * 0.5).clamp(320.0, 600.0);
		egui::Panel::right("xcontent_svod_hex_panel").resizable(true).default_size(hex_width).min_size(320.0).show(
			ui,
			|ui| match &mut self.hex {
				Some((title, hex)) => {
					ui.label(RichText::new(title.as_str()).monospace());
					hex.show(ui);
				}
				None => {
					ui.label(RichText::new("Select a hash block or data block").color(theme::colors(ui).dim));
				}
			},
		);
		egui::CentralPanel::no_frame().show(ui, |ui| {
			view_bar(ui, &mut self.tab, &[(SvodTab::Groups, "Hash tree"), (SvodTab::Files, "Files")], |_| {});
			ui.add_space(4.0);
			let half = (ui.available_height() / 2.0).max(120.0);
			match self.tab {
				SvodTab::Groups => {
					ui.allocate_ui(egui::vec2(ui.available_width(), half), |ui| self.group_list(ui, &layout));
					ui.separator();
					self.group_entries(ui, &layout, map);
				}
				SvodTab::Files => {
					ui.allocate_ui(egui::vec2(ui.available_width(), half), |ui| self.file_list(ui, &layout, map));
					ui.separator();
					self.file_blocks(ui, &layout, map);
				}
			}
		});
	}

	fn volume(&mut self, ui: &mut Ui, layout: &SvodLayout, data: &DataSource) {
		let root_check = self.top.as_ref().ok().map(|top| svod::Sha1Digest::of(&top.bytes) == layout.root_hash());
		ui.columns(2, |columns| {
			PropertyGrid::show(&mut columns[0], "xcontent_svod_volume", |grid| {
				grid.text("Data file", data.name());
				let expected = layout.data_file_len(svod::DataFileIndex(0));
				match data.len() {
					Ok(len) => grid.status("Length", len == expected, format!("{len:#X} (layout needs {expected:#X})")),
					Err(error) => grid.status("Length", false, error.to_string()),
				}
				grid.text(
					"Data blocks",
					format!(
						"{} ({:#X}), descriptor block included",
						layout.data_block_total(),
						layout.data_block_total()
					),
				);
				grid.mono("Image block offset", format!("{:#X}", layout.data_block_offset()));
				grid.text(
					"Groups",
					format!("{} of {} data blocks each", layout.group_count(), svod::layout::HASHES_PER_BLOCK),
				);
			});
			PropertyGrid::show(&mut columns[1], "xcontent_svod_tree", |grid| {
				grid.mono("Root hash", layout.root_hash().to_string());
				match (&self.top, root_check) {
					(Ok(_), Some(valid)) => grid.status(
						"Top hash block",
						valid,
						if valid { "Matches the root hash" } else { "Does not match the root hash" },
					),
					(Err(error), _) => grid.status("Top hash block", false, error.clone()),
					_ => {}
				}
				grid.mono("Top hash block at", format!("{:#X}", layout.top_hash_block().range.start));
			});
		});
	}

	fn group(&mut self, layout: &SvodLayout, group: u64) -> &Result<GroupBlock, String> {
		self.groups.entry(group).or_insert_with(|| match &self.reader {
			Ok(reader) => read_block(reader, layout.group_hash_block(group).range),
			Err(error) => Err(error.clone()),
		})
	}

	fn group_check(&mut self, layout: &SvodLayout, group: u64) -> Option<bool> {
		let recorded = self.top.as_ref().ok()?.table.entry(group);
		let block = self.group(layout, group).as_ref().ok()?;

		Some(svod::Sha1Digest::of(&block.bytes) == recorded)
	}

	fn block_check(&mut self, layout: &SvodLayout, data_block: u64) -> Option<bool> {
		if let Some(check) = self.block_checks.get(&data_block) {
			return *check;
		}

		let group = data_block / svod::layout::HASHES_PER_BLOCK;
		let slot = data_block % svod::layout::HASHES_PER_BLOCK;
		let recorded = self.group(layout, group).as_ref().ok().map(|block| block.table.entry(slot));
		let check = match (&self.reader, recorded) {
			(Ok(reader), Some(recorded)) => read_block(reader, layout.data_block_run(data_block).range)
				.ok()
				.map(|block| svod::Sha1Digest::of(&block.bytes) == recorded),
			_ => None,
		};
		self.block_checks.insert(data_block, check);

		check
	}

	fn group_list(&mut self, ui: &mut Ui, layout: &SvodLayout) {
		let mut clicked = None;
		TableBuilder::new(ui)
			.id_salt("xcontent_svod_groups")
			.striped(true)
			.resizable(true)
			.sense(Sense::click())
			.cell_layout(Layout::left_to_right(Align::Center))
			.column(Column::initial(60.0))
			.column(Column::initial(110.0))
			.column(Column::initial(150.0))
			.column(Column::remainder().at_least(70.0))
			.header(ROW_HEIGHT, |mut header| {
				for title in ["Group", "Hash block", "Data blocks", "Check"] {
					header.col(|ui| header_cell(ui, title));
				}
			})
			.body(|body| {
				body.rows(ROW_HEIGHT, layout.group_count() as usize, |mut row| {
					let group = row.index() as u64;
					row.set_selected(self.selected_group == Some(group));
					let first = group * svod::layout::HASHES_PER_BLOCK;
					let last = (first + svod::layout::HASHES_PER_BLOCK).min(layout.data_block_total()) - 1;
					let check = self.group_check(layout, group);
					row.col(|ui| mono(ui, format!("{group:X}")));
					row.col(|ui| mono(ui, format!("{:X}", layout.group_hash_block(group).range.start)));
					row.col(|ui| mono(ui, format!("{first:X}-{last:X}")));
					row.col(|ui| check_label(ui, check));
					let offset = layout.group_hash_block(group).range.start;
					copy_menu(
						&row.response(),
						&[("Copy offset", format!("{offset:X}")), ("Copy blocks", format!("{first:X}-{last:X}"))],
					);
					if row.response().clicked() {
						clicked = Some(group);
					}
				});
			});

		if let Some(group) = clicked {
			self.selected_group = Some(group);
			self.selected_block = None;
			let range = layout.group_hash_block(group).range;
			self.show_block(format!("Group {group:X} hash block @ {:X}", range.start), range);
		}
	}

	fn group_entries(&mut self, ui: &mut Ui, layout: &SvodLayout, map: &SvodMap) {
		let colors = theme::colors(ui);
		let Some(group) = self.selected_group else {
			ui.label(RichText::new("Select a group").color(colors.dim));
			return;
		};

		let first = group * svod::layout::HASHES_PER_BLOCK;
		let count = (layout.data_block_total() - first).min(svod::layout::HASHES_PER_BLOCK) as usize;
		let mut clicked = None;
		TableBuilder::new(ui)
			.id_salt("xcontent_svod_entries")
			.striped(true)
			.resizable(true)
			.sense(Sense::click())
			.cell_layout(Layout::left_to_right(Align::Center))
			.column(Column::initial(70.0))
			.column(Column::initial(100.0))
			.column(Column::initial(70.0))
			.column(Column::initial(160.0).clip(true))
			.column(Column::remainder().at_least(120.0).clip(true))
			.header(ROW_HEIGHT, |mut header| {
				for title in ["Block", "Offset", "Check", "Owner", "Hash"] {
					header.col(|ui| header_cell(ui, title));
				}
			})
			.body(|body| {
				body.rows(ROW_HEIGHT, count, |mut row| {
					let slot = row.index() as u64;
					let data_block = first + slot;
					row.set_selected(self.selected_block == Some(data_block));
					let hash = self.group(layout, group).as_ref().ok().map(|block| block.table.entry(slot));
					let check = self.block_check(layout, data_block);
					let owner = if data_block == 0 {
						"(GDF volume descriptor)".to_owned()
					} else {
						map.owner(data_block).map(|extent| extent.path.clone()).unwrap_or_default()
					};
					row.col(|ui| mono(ui, format!("{data_block:X}")));
					row.col(|ui| mono(ui, format!("{:X}", layout.data_block_run(data_block).range.start)));
					row.col(|ui| check_label(ui, check));
					row.col(|ui| {
						ui.add(egui::Label::new(owner).truncate());
					});
					row.col(|ui| mono(ui, hash.map(|hash| hash.to_string()).unwrap_or_default()));
					let offset = layout.data_block_run(data_block).range.start;
					let mut items =
						vec![("Copy block", format!("{data_block:X}")), ("Copy offset", format!("{offset:X}"))];
					if let Some(hash) = hash {
						items.push(("Copy hash", hash.to_string()));
					}
					copy_menu(&row.response(), &items);
					if row.response().clicked() {
						clicked = Some(data_block);
					}
				});
			});

		if let Some(data_block) = clicked {
			self.select_block(layout, data_block);
		}
	}

	fn select_block(&mut self, layout: &SvodLayout, data_block: u64) {
		self.selected_block = Some(data_block);
		let range = layout.data_block_run(data_block).range;
		self.show_block(format!("Data block {data_block:X} @ {:X}", range.start), range);
	}

	fn show_block(&mut self, title: String, range: Range<u64>) {
		let Ok(reader) = &self.reader else {
			return;
		};
		self.hex = Some(match read_block(reader, range) {
			Ok(block) => (title, HexPanel::new("xcontent_svod_hex", block.bytes)),
			Err(error) => (format!("{title}: {error}"), HexPanel::new("xcontent_svod_hex", Vec::new())),
		});
	}

	fn file_list(&mut self, ui: &mut Ui, layout: &SvodLayout, map: &SvodMap) {
		let mut clicked = None;
		TableBuilder::new(ui)
			.id_salt("xcontent_svod_files")
			.striped(true)
			.resizable(true)
			.sense(Sense::click())
			.cell_layout(Layout::left_to_right(Align::Center))
			.column(Column::remainder().at_least(160.0).clip(true))
			.column(Column::initial(90.0))
			.column(Column::initial(140.0))
			.header(ROW_HEIGHT, |mut header| {
				for title in ["Path", "Size", "Data blocks"] {
					header.col(|ui| header_cell(ui, title));
				}
			})
			.body(|body| {
				body.rows(ROW_HEIGHT, map.extents.len(), |mut row| {
					let index = row.index();
					let extent = &map.extents[index];
					row.set_selected(self.selected_file == Some(index));
					row.col(|ui| {
						let shown = if extent.is_dir { format!("{}/", extent.path) } else { extent.path.clone() };
						ui.add(egui::Label::new(shown).truncate());
					});
					row.col(|ui| {
						ui.label(format_size(extent.len));
					});
					row.col(|ui| {
						let text = match extent.blocks.end.checked_sub(1) {
							Some(last) if !extent.blocks.is_empty() => format!("{:X}-{last:X}", extent.blocks.start),
							_ => "-".to_owned(),
						};
						mono(ui, text);
					});
					if row.response().clicked() {
						clicked = Some(index);
					}
				});
			});

		if let Some(index) = clicked {
			self.selected_file = Some(index);
			let start = map.extents[index].blocks.start;
			if !map.extents[index].blocks.is_empty() {
				self.select_block(layout, start);
			}
		}
	}

	fn file_blocks(&mut self, ui: &mut Ui, layout: &SvodLayout, map: &SvodMap) {
		let colors = theme::colors(ui);
		let Some(extent) = self.selected_file.and_then(|index| map.extents.get(index)) else {
			ui.label(RichText::new("Select a file to show where its data blocks lie").color(colors.dim));
			return;
		};

		let blocks = extent.blocks.clone();
		let mut clicked = None;
		TableBuilder::new(ui)
			.id_salt("xcontent_svod_file_blocks")
			.striped(true)
			.sense(Sense::click())
			.cell_layout(Layout::left_to_right(Align::Center))
			.column(Column::initial(80.0))
			.column(Column::initial(70.0))
			.column(Column::initial(110.0))
			.column(Column::remainder().at_least(70.0))
			.header(ROW_HEIGHT, |mut header| {
				for title in ["Block", "Group", "Offset", "Check"] {
					header.col(|ui| header_cell(ui, title));
				}
			})
			.body(|body| {
				body.rows(ROW_HEIGHT, (blocks.end - blocks.start) as usize, |mut row| {
					let data_block = blocks.start + row.index() as u64;
					row.set_selected(self.selected_block == Some(data_block));
					let check = self.block_check(layout, data_block);
					row.col(|ui| mono(ui, format!("{data_block:X}")));
					row.col(|ui| mono(ui, format!("{:X}", data_block / svod::layout::HASHES_PER_BLOCK)));
					row.col(|ui| mono(ui, format!("{:X}", layout.data_block_run(data_block).range.start)));
					row.col(|ui| check_label(ui, check));
					let offset = layout.data_block_run(data_block).range.start;
					copy_menu(
						&row.response(),
						&[("Copy block", format!("{data_block:X}")), ("Copy offset", format!("{offset:X}"))],
					);
					if row.response().clicked() {
						clicked = Some(data_block);
					}
				});
			});

		if let Some(data_block) = clicked {
			self.select_block(layout, data_block);
		}
	}
}

fn read_block(reader: &DataReader, range: Range<u64>) -> Result<GroupBlock, String> {
	let bytes = ReadAt::read_at(reader, &(), range).map_err(|error| error.to_string())?.as_ref().to_vec();
	let table = svod::HashTable::parse(&bytes);

	Ok(GroupBlock { bytes, table })
}

/// Highlight colors that read on either theme.
struct HighlightColors {
	data: Color32,
	entry: Color32,
	table: Color32,
}

fn highlight_colors() -> HighlightColors {
	HighlightColors {
		data: Color32::from_rgba_unmultiplied(0x7F, 0xB4, 0xE8, 0x50),
		entry: Color32::from_rgba_unmultiplied(0xE8, 0xA5, 0x4A, 0x90),
		table: Color32::from_rgba_unmultiplied(0x6F, 0xD9, 0x8A, 0x50),
	}
}
