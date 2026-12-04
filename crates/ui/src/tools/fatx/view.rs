//! The device page, the partition list and the table of recoverable files.

use std::collections::HashSet;

use egui::Align;
use egui::Layout;
use egui::RichText;
use egui::Ui;
use egui_extras::Column;
use egui_extras::TableBuilder;
use egui_phosphor::regular as icons;
use fatx::FatWidth;
use fatx::forensic::Confidence;
use xenon_disk::DeviceKind;
use xenon_disk::MemoryDumpSize;

use crate::theme;
use crate::tools::fatx::capitalized;
use crate::tools::fatx::disk::Check;
use crate::tools::fatx::disk::DeviceInfo;
use crate::tools::fatx::disk::FoundIn;
use crate::tools::fatx::disk::PartitionInfo;
use crate::tools::fatx::disk::ScanReport;
use crate::tools::fatx::disk::VolumeState;
use crate::tools::fatx::format_timestamp;
use crate::widgets::common::format_size;
use crate::widgets::common::page;
use crate::widgets::copy::menu_item;
use crate::widgets::props::InfoView;

/// What the user asked for on the device page.
pub enum DeviceAction {
	Browse(usize),
	Check(usize),
	MemoryDump(MemoryDumpSize),
}

pub fn device_page(ui: &mut Ui, info: &DeviceInfo) -> Option<DeviceAction> {
	let colors = theme::colors(ui);
	let mut action = None;

	egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
		page(ui, |ui| {
			InfoView::new("fatx device").show(ui, |view| {
				view.section("Device", |grid| {
					let kind =
						info.kind.map_or_else(|| "FATX volume".to_owned(), |kind| capitalized(kind.description()));
					grid.text("Device", kind);
					if !info.alternatives.is_empty() {
						let names: Vec<&str> = info.alternatives.iter().map(|kind| kind.description()).collect();
						grid.text("Also matches", names.join(", "));
					}
					grid.text("Size", format!("{} ({:#x} bytes)", format_size(info.length), info.length));
					grid.mono("Location", &info.location);
					match info.read_only {
						None => grid.text("Access", "Read and write"),
						Some(reason) => grid.text("Access", format!("Read-only: {reason}")),
					}
					if !info.evidence.is_empty() {
						grid.text("Evidence", info.evidence.join("\n"));
					}
					if !info.warnings.is_empty() {
						grid.row("Warnings", |ui| {
							ui.vertical(|ui| {
								for warning in &info.warnings {
									ui.label(RichText::new(warning.to_string()).color(colors.warn));
								}
							});
						});
					}
					if info.kind == Some(DeviceKind::DevkitHdd) {
						grid.row("Memory", |ui| {
							let mut large = info.options.memory_dump == MemoryDumpSize::Large;
							if ui
								.checkbox(&mut large, "Large memory devkit")
								.on_hover_text("Lays out a 0x40e30000-byte DumpPartition")
								.changed()
							{
								action = Some(DeviceAction::MemoryDump(if large {
									MemoryDumpSize::Large
								} else {
									MemoryDumpSize::Standard
								}));
							}
						});
					}
				});
				if let Some(security) = &info.security {
					view.section("Security sector", |grid| {
						grid.mono("Serial", &security.serial);
						grid.text("Model", &security.model);
						grid.text("Firmware", &security.firmware);
						grid.text("Sectors", format!("{:#x}", security.sectors));
					});
				}
			});

			section(ui, "Partitions");
			if let Some(chosen) = partition_table(ui, &info.partitions) {
				action = Some(chosen);
			}

			if let Some(rows) = &info.devkit_table {
				section(ui, "Devkit partition table");
				egui::Grid::new("fatx devkit table").num_columns(5).spacing([18.0, 4.0]).striped(true).show(ui, |ui| {
					for title in ["Entry", "Partition", "Start sector", "Sectors", "Offset"] {
						ui.label(RichText::new(title).color(colors.dim));
					}
					ui.end_row();
					for row in rows {
						ui.label(RichText::new(row.index.to_string()).monospace());
						ui.label(row.slot.unwrap_or("Unused by the kernel"));
						ui.label(RichText::new(format!("{:#x}", row.start)).monospace());
						ui.label(RichText::new(format!("{:#x}", row.count)).monospace());
						ui.label(
							RichText::new(format!("{:#x}", u64::from(row.start) * xenon_disk::SECTOR_SIZE)).monospace(),
						);
						ui.end_row();
					}
				});
			}
		});
	});

	action
}

fn section(ui: &mut Ui, title: &str) {
	let colors = theme::colors(ui);
	ui.add_space(14.0);
	ui.label(RichText::new(title).strong().color(colors.strong));
	ui.add_space(4.0);
}

fn partition_table(ui: &mut Ui, partitions: &[PartitionInfo]) -> Option<DeviceAction> {
	// A narrow window scrolls the columns instead of squeezing the status.
	egui::ScrollArea::horizontal()
		.id_salt("fatx partitions scroll")
		.show(ui, |ui| partition_columns(ui, partitions))
		.inner
}

fn partition_columns(ui: &mut Ui, partitions: &[PartitionInfo]) -> Option<DeviceAction> {
	let colors = theme::colors(ui);
	let mut action = None;

	TableBuilder::new(ui)
		.id_salt("fatx partitions")
		.vscroll(false)
		.striped(true)
		.sense(egui::Sense::click())
		.cell_layout(Layout::left_to_right(Align::Center))
		.column(Column::initial(150.0).at_least(100.0).clip(true))
		.column(Column::initial(100.0))
		.column(Column::initial(80.0))
		.column(Column::initial(64.0))
		.column(Column::initial(54.0))
		.column(Column::initial(80.0))
		.column(Column::initial(76.0))
		.column(Column::remainder().at_least(120.0).clip(true))
		.header(22.0, |mut header| {
			for title in ["Partition", "Offset", "Size", "Cluster", "FAT", "Free", "Serial", "Status"] {
				header.col(|ui| {
					ui.label(RichText::new(title).color(colors.dim));
				});
			}
		})
		.body(|body| {
			body.rows(24.0, partitions.len(), |mut row| {
				let index = row.index();
				let partition = &partitions[index];
				let summary = partition.summary();
				row.col(|ui| {
					let name = if partition.alternate {
						format!("{} (alternate)", partition.name)
					} else {
						partition.name.clone()
					};
					ui.label(name);
				});
				row.col(|ui| {
					ui.label(RichText::new(format!("{:#x}", partition.start)).monospace());
				});
				row.col(|ui| {
					let size = format_size(partition.length);
					if partition.held < partition.length {
						ui.label(size).on_hover_text(format!("The image holds {}", format_size(partition.held)));
					} else {
						ui.label(size);
					}
				});
				row.col(|ui| {
					if let Some(summary) = summary {
						ui.label(format_size(u64::from(summary.cluster_size)));
					}
				});
				row.col(|ui| {
					if let Some(summary) = summary {
						ui.label(fat_width(summary.fat_width));
					}
				});
				row.col(|ui| {
					if let Some(summary) = summary {
						ui.label(format_size(summary.free_bytes()));
					}
				});
				row.col(|ui| {
					if let Some(summary) = summary {
						ui.label(RichText::new(summary.serial.to_string()).monospace());
					}
				});
				row.col(|ui| {
					state_label(ui, partition);
				});
				let response = row.response();
				if summary.is_some() && response.double_clicked() {
					action = Some(DeviceAction::Browse(index));
				}
				response.context_menu(|ui| {
					if summary.is_some() {
						if menu_item(ui, icons::TREE_STRUCTURE, "Browse") {
							action = Some(DeviceAction::Browse(index));
						}
						if menu_item(ui, icons::SHIELD_CHECK, "Check volume") {
							action = Some(DeviceAction::Check(index));
						}
						ui.separator();
					}
					if menu_item(ui, icons::COPY, "Copy offset") {
						ui.ctx().copy_text(format!("{:#x}", partition.start));
					}
					if let Some(summary) = summary
						&& menu_item(ui, icons::COPY, "Copy serial")
					{
						ui.ctx().copy_text(summary.serial.to_string());
					}
				});
			});
		});

	action
}

fn state_label(ui: &mut Ui, partition: &PartitionInfo) {
	let colors = theme::colors(ui);
	match &partition.state {
		VolumeState::Raw => {
			ui.label(RichText::new("Raw").color(colors.dim));
		}
		VolumeState::PastEnd => {
			ui.label(RichText::new("Past the end of the image").color(colors.dim));
		}
		VolumeState::NoVolume => {
			ui.label(RichText::new("No volume").color(colors.dim));
		}
		VolumeState::Failed(message) => {
			ui.add(egui::Label::new(RichText::new(message).color(colors.error)).truncate()).on_hover_text(message);
		}
		VolumeState::Mounted(summary) => check_label(ui, &summary.check),
	}
}

/// The result of a volume's integrity check, with the failed checks on hover.
pub fn check_label(ui: &mut Ui, check: &Check) {
	let colors = theme::colors(ui);
	match check {
		Check::Unchecked => {
			ui.label(RichText::new("Not checked").color(colors.dim));
		}
		Check::Clean => {
			ui.label(RichText::new(format!("{}  Clean", icons::CHECK_CIRCLE)).color(colors.ok));
		}
		Check::Warnings(warnings) => {
			let response =
				ui.label(RichText::new(format!("{}  {} warnings", icons::WARNING, warnings.len())).color(colors.warn));
			response.on_hover_ui(|ui| {
				for warning in warnings.iter().take(20) {
					ui.label(warning);
				}
				if warnings.len() > 20 {
					ui.label(format!("{} more", warnings.len() - 20));
				}
			});
		}
		Check::Failed(message) => {
			ui.add(
				egui::Label::new(RichText::new(format!("{}  {message}", icons::X_CIRCLE)).color(colors.error))
					.truncate(),
			)
			.on_hover_text(message);
		}
	}
}

/// The partitions with a volume, for choosing one to browse.
pub fn partition_list(ui: &mut Ui, partitions: &[PartitionInfo], selected: Option<usize>) -> Option<usize> {
	let colors = theme::colors(ui);
	let mut chosen = None;

	for (index, partition) in partitions.iter().enumerate() {
		let Some(summary) = partition.summary() else {
			continue;
		};

		let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 50.0), egui::Sense::click());
		let painter = ui.painter_at(rect);
		let visuals = ui.visuals();
		if selected == Some(index) {
			painter.rect_filled(rect, 4.0, visuals.selection.bg_fill);
		} else if response.hovered() {
			painter.rect_filled(rect, 4.0, visuals.widgets.hovered.weak_bg_fill);
		}

		let left = rect.left() + 10.0;
		let width = rect.width() - 20.0;
		painter.text(
			egui::pos2(left, rect.top() + 8.0),
			egui::Align2::LEFT_TOP,
			&partition.name,
			egui::FontId::proportional(14.0),
			colors.strong,
		);
		let free = format!("{} free of {}", format_size(summary.free_bytes()), format_size(summary.held_bytes()));
		painter.text(
			egui::pos2(left, rect.top() + 26.0),
			egui::Align2::LEFT_TOP,
			free,
			egui::FontId::proportional(12.0),
			colors.dim,
		);

		let used = summary.held_bytes().saturating_sub(summary.free_bytes());
		let fraction = if summary.held_bytes() == 0 { 0.0 } else { used as f32 / summary.held_bytes() as f32 };
		let bar = egui::Rect::from_min_size(egui::pos2(left, rect.bottom() - 7.0), egui::vec2(width, 3.0));
		painter.rect_filled(bar, 1.5, colors.border);
		painter.rect_filled(egui::Rect::from_min_size(bar.min, egui::vec2(width * fraction, 3.0)), 1.5, colors.accent);

		if response.on_hover_text(format!("{} used", format_size(used))).clicked() {
			chosen = Some(index);
		}
	}

	let unmounted = partitions
		.iter()
		.filter(|partition| partition.summary().is_none() && !matches!(partition.state, VolumeState::Raw))
		.count();
	if unmounted > 0 {
		ui.add_space(6.0);
		let text = if unmounted == 1 {
			"1 partition without a volume".to_owned()
		} else {
			format!("{unmounted} partitions without a volume")
		};
		ui.horizontal(|ui| {
			ui.add_space(10.0);
			ui.label(RichText::new(text).small().color(colors.dim));
		});
	}

	chosen
}

/// The recoverable files of a scan, with a check box each. Returns the row whose context menu
/// asked to recover it.
pub fn found_table(ui: &mut Ui, report: &ScanReport, selected: &mut HashSet<usize>) -> Option<usize> {
	// A narrow window scrolls the columns instead of cutting off the last ones.
	egui::ScrollArea::horizontal().id_salt("fatx found scroll").show(ui, |ui| found_columns(ui, report, selected)).inner
}

fn found_columns(ui: &mut Ui, report: &ScanReport, selected: &mut HashSet<usize>) -> Option<usize> {
	let colors = theme::colors(ui);
	let mut recover = None;

	TableBuilder::new(ui)
		.id_salt("fatx found")
		.striped(true)
		.resizable(true)
		.sense(egui::Sense::click())
		.cell_layout(Layout::left_to_right(Align::Center))
		.column(Column::exact(26.0))
		.column(Column::remainder().at_least(140.0).clip(true))
		.column(Column::initial(70.0))
		.column(Column::initial(120.0))
		.column(Column::initial(110.0))
		.column(Column::initial(130.0).clip(true))
		.column(Column::initial(90.0).clip(true))
		.column(Column::initial(76.0))
		.header(22.0, |mut header| {
			header.col(|ui| {
				let all = !report.found.is_empty() && selected.len() == report.found.len();
				let mut checked = all;
				let response = ui
					.add(egui::Checkbox::without_text(&mut checked).indeterminate(!all && !selected.is_empty()))
					.on_hover_text(if all { "Select none" } else { "Select all" });
				if response.changed() {
					*selected = if all { HashSet::new() } else { (0..report.found.len()).collect() };
				}
			});
			for title in ["Name", "Size", "Modified", "Found in", "Clusters", "Content", "Confidence"] {
				header.col(|ui| {
					ui.label(RichText::new(title).color(colors.dim));
				});
			}
		})
		.body(|body| {
			body.rows(24.0, report.found.len(), |mut row| {
				let index = row.index();
				let found = &report.found[index];
				row.col(|ui| {
					let mut checked = selected.contains(&index);
					if ui.checkbox(&mut checked, "").changed() {
						if checked {
							selected.insert(index);
						} else {
							selected.remove(&index);
						}
					}
				});
				row.col(|ui| {
					ui.add(egui::Label::new(&found.path).truncate());
				});
				row.col(|ui| {
					ui.label(RichText::new(format_size(u64::from(found.record.size()))).color(colors.dim));
				});
				row.col(|ui| {
					if let Some(modified) = format_timestamp(found.record.modified()) {
						ui.label(RichText::new(modified).color(colors.dim));
					}
				});
				row.col(|ui| {
					ui.label(RichText::new(found_in(found.found_in)).color(colors.dim));
				});
				row.col(|ui| {
					ui.add(egui::Label::new(RichText::new(&found.clusters).monospace().color(colors.dim)).truncate());
				});
				row.col(|ui| {
					ui.add(egui::Label::new(RichText::new(&found.content).color(colors.dim)).truncate());
				});
				row.col(|ui| {
					let (text, color) = match found.confidence {
						Confidence::High => ("High", colors.ok),
						Confidence::Medium => ("Medium", colors.warn),
						Confidence::Low => ("Low", colors.error),
					};
					ui.label(RichText::new(text).color(color));
				});
				row.response().context_menu(|ui| {
					if menu_item(ui, icons::DOWNLOAD_SIMPLE, "Recover") {
						recover = Some(index);
					}
					ui.separator();
					if menu_item(ui, icons::COPY, "Copy name") {
						ui.ctx().copy_text(found.path.clone());
					}
					if menu_item(ui, icons::COPY, "Copy clusters") {
						ui.ctx().copy_text(found.clusters.clone());
					}
				});
			});
		});

	recover
}

fn found_in(found_in: FoundIn) -> &'static str {
	match found_in {
		FoundIn::LiveDirectory => "Directory",
		FoundIn::DeletedDirectory => "Deleted directory",
		FoundIn::FreeCluster => "Free cluster",
		FoundIn::DirectorySlack => "Directory slack",
	}
}

pub fn fat_width(width: FatWidth) -> &'static str {
	match width {
		FatWidth::Fat16 => "FAT16",
		FatWidth::Fat32 => "FAT32",
	}
}
