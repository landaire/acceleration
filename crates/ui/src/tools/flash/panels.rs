//! The panels of an open flash image.

use std::sync::Arc;

use egui::Align;
use egui::Layout;
use egui::RichText;
use egui::Sense;
use egui::Ui;
use egui_extras::Column;
use egui_extras::TableBuilder;
use egui_phosphor::regular as icons;
use sfcx::ImageFormat;
use sfcx::StageRole;
use sfcx::raw::RAW_SECTOR_SIZE;
use sfcx::retail::BlockState;
use sfcx::retail::Decryption;
use sfcx::retail::KeyVaultType;
use sfcx::retail::LOGICAL_BLOCK_SIZE;
use sfcx::retail::Loader;
use sfcx::retail::LoaderId;
use sfcx::retail::Verification;
use sfcx::retail::region_name;
use xecrypt::console::ConsoleKind;

use crate::theme;
use crate::tools::flash::Action;
use crate::tools::flash::Document;
use crate::tools::flash::KeyStatus;
use crate::tools::flash::StatusTone;
use crate::tools::flash::loader_status;
use crate::widgets::common::format_size;
use crate::widgets::common::hex_string;
use crate::widgets::common::page;
use crate::widgets::copy::menu_item;
use crate::widgets::hex::HexPanel;
use crate::widgets::hex::Highlight;
use crate::widgets::props::InfoGrid;
use crate::widgets::props::InfoView;
use crate::widgets::props::PropertyGrid;

/// CB flag: a CB_B follows.
const SPLIT_FLAG: u16 = 0x0800;
/// CB_A flag: the CB_B key also covers the CB_A header.
const HEADER_BOUND_FLAG: u16 = 0x1000;

fn hex32(value: u64) -> String {
	format!("{value:#x}")
}

fn kernel_label(build: u16) -> String {
	format!("2.0.{build}.0")
}

pub fn overview(ui: &mut Ui, document: &mut Document) {
	egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
		page(ui, |ui| {
			InfoView::new("flash_overview").show(ui, |view| {
				view.section("Console", |grid| console_rows(grid, document));
				view.section("Image", |grid| image_rows(grid, document));
				view.section("Flash header", |grid| header_rows(grid, document));
			});
		});
	});
}

fn console_rows(grid: &mut InfoGrid<'_>, document: &Document) {
	let report = &document.report;
	let board = report.board();
	let source = match (board.from_smc, board.from_cb) {
		(Some(_), _) => "SMC",
		(None, Some(_)) => "CB",
		(None, None) => "",
	};
	match board.board() {
		Some(motherboard) => grid.text("Motherboard", format!("{motherboard}  ({source})")),
		None => grid.optional("Motherboard", None::<String>),
	}
	if board.conflicts()
		&& let (Some(smc), Some(cb)) = (board.from_smc, board.from_cb)
	{
		grid.status("Board check", false, format!("SMC says {smc}, CB says {cb}"));
	}
	if let Some(storage) = board.storage {
		grid.text("Storage", storage.to_string());
	}

	let kernel = report.kernel();
	grid.text("Kernel", kernel_label(kernel.current()));
	grid.text("Base kernel", kernel_label(kernel.base));

	grid.heading("Loaders");
	for loader in report.loaders() {
		grid.text(&loader.id.to_string(), loader.stage.build().get().to_string());
	}
	let lock_down =
		report.loaders().iter().filter_map(|loader| loader.lock_down_value().map(|value| (loader.id, value)));
	for (id, value) in lock_down {
		grid.text(&format!("{id} LDV"), value.to_string());
	}

	grid.heading("SMC");
	match report.smc() {
		Ok(Some(smc)) => {
			grid.optional("Version", smc.version().map(|version| version.to_string()));
			grid.optional("Type", smc.board().map(|board| board.to_string()));
		}
		Ok(None) => grid.optional("Firmware", None::<String>),
		Err(error) => grid.status("Firmware", false, error.to_string()),
	}
}

fn image_rows(grid: &mut InfoGrid<'_>, document: &Document) {
	let report = &document.report;
	grid.text("File", document.name.clone());
	grid.text("Size", format!("{}  ({:#x})", format_size(document.bytes.len() as u64), document.bytes.len()));
	match report.image().format() {
		ImageFormat::Logical => {
			grid.text("Format", "Logical, no spare areas");
		}
		ImageFormat::Raw(geometry) => {
			grid.text("Format", format!("Raw, {}", geometry.kind()));
			grid.mono("Block size", hex32(geometry.block_size() as u64));
			grid.text(
				"Blocks",
				format!(
					"{} ({} configured, {} spare)",
					geometry.physical_block_count(),
					geometry.block_count(),
					geometry.spare_block_count()
				),
			);
			let bad = document.bad_blocks();
			grid.status("Bad blocks", bad == 0, bad.to_string());
			let ecc = document.ecc_errors();
			grid.status("ECC errors", ecc == 0, ecc.to_string());
		}
	}
	grid.mono("Logical size", hex32(report.image().logical_size()));
	let warnings = report.warnings().len();
	if warnings > 0 {
		grid.status("Read warnings", false, warnings.to_string());
	}
}

fn header_rows(grid: &mut InfoGrid<'_>, document: &Document) {
	let header = document.report.header();
	grid.mono("Magic", hex_string(&header.magic));
	grid.text("Build", format!("{}  QFE {}", header.build, header.qfe));
	grid.mono("Flags", format!("{:04X}", header.flags));
	grid.mono("Entry", hex32(header.entry.into()));
	grid.mono("Boot size", hex32(header.boot_size.into()));
	grid.text("Copyright", header.copyright.clone());
	grid.heading("Keyvault");
	grid.mono("Keyvault offset", hex32(header.key_vault_offset.into()));
	grid.mono("Keyvault size", hex32(header.key_vault_size.into()));
	grid.mono("Keyvault version", format!("{:04X}", header.key_vault_version));
	grid.heading("Patch slots");
	grid.mono("Patch slots", hex32(header.patch_slot_offset.into()));
	grid.mono("Patch slot size", hex32(header.patch_slot_size.into()));
	grid.text("Patch slot count", header.patch_slot_count.to_string());
	grid.heading("SMC");
	grid.mono("SMC offset", hex32(header.smc_offset.into()));
	grid.mono("SMC size", hex32(header.smc_size.into()));
	grid.mono("SMC config", hex32(header.smc_config_offset.into()));
}

pub fn loaders(ui: &mut Ui, document: &mut Document) -> Vec<Action> {
	let mut actions = Vec::new();
	let colors = theme::colors(ui);
	let count = document.report.loaders().len();
	if count == 0 {
		return actions;
	}
	document.loader = document.loader.min(count - 1);

	egui::Panel::top(ui.scope_id().with("flash_loader_table"))
		.resizable(true)
		.default_size(200.0)
		.min_size(120.0)
		.show(ui, |ui| {
			let mut clicked = None;
			TableBuilder::new(ui)
				.id_salt("flash_loaders")
				.striped(true)
				.sense(Sense::click())
				.cell_layout(Layout::left_to_right(Align::Center))
				.column(Column::initial(70.0))
				.column(Column::initial(60.0))
				.column(Column::initial(50.0))
				.column(Column::initial(60.0))
				.column(Column::initial(90.0))
				.column(Column::initial(90.0))
				.column(Column::initial(80.0))
				.column(Column::remainder().at_least(100.0))
				.header(22.0, |mut header| {
					for title in ["Loader", "Build", "QFE", "Flags", "Entry", "Offset", "Size", "Status"] {
						header.col(|ui| {
							ui.label(RichText::new(title).color(colors.dim));
						});
					}
				})
				.body(|body| {
					body.rows(22.0, count, |mut row| {
						let index = row.index();
						let loader = &document.report.loaders()[index];
						row.set_selected(index == document.loader);
						row.col(|ui| {
							ui.label(RichText::new(loader.id.to_string()).monospace().strong());
						});
						row.col(|ui| {
							ui.label(loader.stage.build().get().to_string());
						});
						row.col(|ui| {
							ui.label(loader.stage.qfe().to_string());
						});
						row.col(|ui| {
							ui.monospace(format!("{:04X}", loader.stage.flags()));
						});
						row.col(|ui| {
							ui.monospace(format!("{:08X}", loader.stage.entry()));
						});
						row.col(|ui| {
							ui.monospace(format!("{:08X}", loader.offset));
						});
						row.col(|ui| {
							ui.monospace(format!("{:X}", loader.stage.size().get()));
						});
						row.col(|ui| {
							let (tone, text) = loader_status(loader, &document.key_status);
							ui.label(RichText::new(format!("{}  {text}", tone.icon())).color(tone.color(ui)));
						});
						let response = row.response();
						if response.clicked() {
							clicked = Some(index);
						}
						response.context_menu(|ui| {
							let extract = ui
								.add_enabled(
									loader.plaintext().is_some(),
									egui::Button::new(format!("{}  Extract", icons::LOCK_OPEN)),
								)
								.on_disabled_hover_text("Not decrypted");
							if extract.clicked() {
								actions.push(Action::ExtractLoader { index, decrypted: true });
							}
							if menu_item(ui, icons::LOCK, "Extract encrypted") {
								actions.push(Action::ExtractLoader { index, decrypted: false });
							}
							if menu_item(ui, icons::DOWNLOAD_SIMPLE, "Extract all loaders") {
								actions.push(Action::ExtractLoaders);
							}
							ui.separator();
							if menu_item(ui, icons::COPY, "Copy offset") {
								ui.ctx().copy_text(hex32(loader.offset));
							}
						});
					});
				});
			if let Some(index) = clicked {
				document.loader = index;
			}
		});

	let index = document.loader;
	egui::Panel::left(ui.scope_id().with("flash_loader_detail"))
		.resizable(true)
		.default_size(360.0)
		.min_size(260.0)
		.show(ui, |ui| {
			egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
				page(ui, |ui| {
					let loader = &document.report.loaders()[index];
					loader_grid(ui, loader, &document.key_status);
				});
			});
		});

	egui::CentralPanel::default().show(ui, |ui| {
		if document.loader_hex.as_ref().is_none_or(|(shown, _)| *shown != index) {
			let loader = &document.report.loaders()[index];
			let bytes: Arc<[u8]> = loader.plaintext().unwrap_or(&loader.encrypted).into();
			let mut hex = HexPanel::new(("flash_loader_hex", index), bytes);
			hex.set_highlights(vec![
				Highlight { range: 0..0x10, color: colors.accent.gamma_multiply(0.25) },
				Highlight {
					range: loader.id.nonce().start as u64..loader.id.nonce().end as u64,
					color: colors.warn.gamma_multiply(0.25),
				},
			]);
			document.loader_hex = Some((index, hex));
		}
		if let Some((_, hex)) = &mut document.loader_hex {
			hex.show(ui);
		}
	});

	actions
}

fn loader_grid(ui: &mut Ui, loader: &Loader, key_status: &KeyStatus) {
	PropertyGrid::show(ui, "flash_loader", |grid| {
		grid.text("Loader", loader.id.to_string());
		grid.mono("Magic", String::from_utf8_lossy(&loader.stage.name().bytes()).into_owned());
		grid.text("Build", loader.stage.build().get().to_string());
		grid.text("QFE", loader.stage.qfe().to_string());
		grid.mono("Flags", flags_label(loader));
		grid.mono("Entry", hex32(loader.stage.entry().into()));
		grid.mono("Offset", hex32(loader.offset));
		grid.mono("Size", hex32(loader.stage.size().get() as u64));
		if let Some(nonce) = loader.encrypted.get(loader.id.nonce()) {
			grid.mono("Nonce", hex_string(nonce));
		}

		let (tone, text) = loader_status(loader, key_status);
		grid.status("Status", tone == StatusTone::Ok, text);
		if let Decryption::Decrypted(decrypted) = &loader.decryption {
			grid.mono("RC4 key", decrypted.key.to_string());
			grid.text("CPU key bound", if decrypted.cpu_bound { "Yes" } else { "No" });
			let verification = match decrypted.verification {
				Verification::Unverified => "Signed, not checkable",
				Verification::DigestInParent => "Digest found in parent",
				Verification::Plausible => "Zero word present",
				Verification::Implausible => "Zero word missing",
			};
			grid.text("Check", verification);
		}
		if let Some(value) = loader.lock_down_value() {
			grid.text("LDV", value.to_string());
		}
		if let Some(pairing) = loader.pairing_data() {
			grid.mono("Pairing data", format!("{pairing:06X}"));
		}
	});
}

fn flags_label(loader: &Loader) -> String {
	let flags = loader.stage.flags();
	let mut names = Vec::new();
	if matches!(loader.id, LoaderId::Boot(StageRole::Cb | StageRole::CbA)) {
		if flags & SPLIT_FLAG != 0 {
			names.push("split");
		}
		if flags & HEADER_BOUND_FLAG != 0 {
			names.push("CB_B binds header");
		}
	}
	if names.is_empty() { format!("{flags:04X}") } else { format!("{flags:04X}  {}", names.join(", ")) }
}

pub fn key_vault(ui: &mut Ui, document: &mut Document) {
	let colors = theme::colors(ui);
	let slot = match document.report.key_vault() {
		Ok(Some(slot)) => slot,
		Ok(None) => {
			page(ui, |ui| ui.label(RichText::new("The flash header locates no keyvault.").color(colors.dim)));
			return;
		}
		Err(error) => {
			page(ui, |ui| ui.label(RichText::new(error.to_string()).color(colors.error)));
			return;
		}
	};

	let decrypted = match &slot.decrypted {
		Some(Ok(decrypted)) => Some(decrypted),
		Some(Err(_)) | None => None,
	};
	egui::Panel::left(ui.scope_id().with("flash_kv_detail")).resizable(true).default_size(420.0).min_size(300.0).show(
		ui,
		|ui| {
			egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
				page(ui, |ui| {
					PropertyGrid::show(ui, "flash_kv", |grid| {
						grid.mono("Offset", hex32(slot.offset));
						match &slot.decrypted {
							None => grid.status("Status", false, "Encrypted, no CPU key"),
							Some(Err(error)) => grid.status("Status", false, error.to_string()),
							Some(Ok(_)) => grid.status("Status", true, "Decrypted, digest matches"),
						}
						let Some(decrypted) = decrypted else {
							return;
						};
						let details = &decrypted.details;
						let keyvault = &details.keyvault;
						grid.mono("Serial", keyvault.console_serial().to_owned());
						grid.mono("Console ID", keyvault.console_id().to_string());
						grid.text("Part number", keyvault.console_certificate.console_part_number.to_string());
						grid.text("MFR date", keyvault.console_certificate.manufacturing_date.to_string());
						let region = keyvault.game_region().0;
						let region = match region_name(region) {
							Some(name) => format!("{region:04X}  {name}"),
							None => format!("{region:04X}"),
						};
						grid.text("Region", region);
						grid.mono("DVD key", hex_string(keyvault.dvd_key()));
						let console_type = keyvault.console_type();
						let kind = match console_type.kind() {
							ConsoleKind::Retail => "Retail",
							ConsoleKind::Devkit => "Devkit",
							ConsoleKind::Unknown => "Unknown",
						};
						grid.text("Console type", format!("{kind}  ({:08X})", console_type.0));
						grid.mono("OSIG", details.osig.clone());
						grid.text("FCRT", if details.fcrt_required { "Required" } else { "Not required" });
						grid.text(
							"Type",
							match details.kind {
								KeyVaultType::Type1 => "1",
								KeyVaultType::Type2 => "2",
							},
						);
						grid.mono("Motherboard serial", hex_string(&keyvault.keys.mobo_serial_number));
					});
				});
			});
		},
	);

	egui::CentralPanel::default().show(ui, |ui| {
		if document.key_vault_hex.is_none() {
			let bytes: Arc<[u8]> = match decrypted {
				Some(decrypted) => decrypted.bytes.to_vec().into(),
				None => slot.encrypted.to_vec().into(),
			};
			document.key_vault_hex = Some(HexPanel::new("flash_kv_hex", bytes));
		}
		if let Some(hex) = &mut document.key_vault_hex {
			hex.show(ui);
		}
	});
}

pub fn smc(ui: &mut Ui, document: &mut Document) {
	let colors = theme::colors(ui);
	let smc = match document.report.smc() {
		Ok(Some(smc)) => smc,
		Ok(None) => {
			page(ui, |ui| ui.label(RichText::new("The flash header locates no SMC firmware.").color(colors.dim)));
			return;
		}
		Err(error) => {
			page(ui, |ui| ui.label(RichText::new(error.to_string()).color(colors.error)));
			return;
		}
	};

	egui::Panel::left(ui.scope_id().with("flash_smc_detail")).resizable(true).default_size(380.0).min_size(260.0).show(
		ui,
		|ui| {
			page(ui, |ui| {
				PropertyGrid::show(ui, "flash_smc", |grid| {
					grid.mono("Offset", hex32(smc.offset));
					grid.mono("Size", hex32(smc.encrypted.len() as u64));
					grid.optional("Version", smc.version().map(|version| version.to_string()));
					match smc.version() {
						Some(version) => match smc.board() {
							Some(board) => grid.text("Type", format!("{board}  ({})", version.board_type)),
							None => grid.text("Type", format!("Unknown  ({})", version.board_type)),
						},
						None => grid.optional("Type", None::<String>),
					}
					grid.status(
						"Zero trailer",
						smc.has_zero_trailer(),
						if smc.has_zero_trailer() { "Present" } else { "Missing" },
					);
				});
			});
		},
	);

	egui::CentralPanel::default().show(ui, |ui| {
		if document.smc_hex.is_none() {
			let mut hex = HexPanel::new("flash_smc_hex", smc.plaintext.clone());
			hex.set_highlights(vec![Highlight { range: 0x100..0x103, color: colors.accent.gamma_multiply(0.3) }]);
			document.smc_hex = Some(hex);
		}
		if let Some(hex) = &mut document.smc_hex {
			hex.show(ui);
		}
	});
}

pub fn blocks(ui: &mut Ui, document: &mut Document) {
	let colors = theme::colors(ui);
	let raw_block_bytes = match document.report.image().format() {
		ImageFormat::Raw(geometry) => Some((geometry.sectors_per_block() * RAW_SECTOR_SIZE) as u64),
		ImageFormat::Logical => None,
	};

	ui.add_space(4.0);
	ui.horizontal(|ui| {
		ui.add_space(10.0);
		let total = document.blocks.len();
		let erased = document.blocks.iter().filter(|block| block.state == BlockState::Erased).count();
		ui.label(RichText::new(format!("{total} blocks, {erased} erased")).color(colors.dim));
		if raw_block_bytes.is_some() {
			let ecc = document.ecc_errors();
			let errors = if ecc == 1 { "error" } else { "errors" };
			ui.label(RichText::new(format!("{} bad, {ecc} ECC {errors}", document.bad_blocks())).color(colors.dim));
		} else {
			ui.label(RichText::new(format!("Logical image, {LOGICAL_BLOCK_SIZE:#x}-byte blocks")).color(colors.dim));
		}
		ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
			ui.checkbox(&mut document.problems_only, "Problems only");
		});
	});
	ui.separator();

	let rows: Vec<usize> = document
		.blocks
		.iter()
		.filter(|block| {
			!document.problems_only
				|| block.state == BlockState::Bad
				|| block.ecc_errors.is_some_and(|errors| errors > 0)
		})
		.map(|block| block.index)
		.collect();

	TableBuilder::new(ui)
		.id_salt("flash_blocks")
		.striped(true)
		.cell_layout(Layout::left_to_right(Align::Center))
		.column(Column::initial(70.0))
		.column(Column::initial(80.0))
		.column(Column::initial(60.0))
		.column(Column::initial(70.0))
		.column(Column::initial(100.0))
		.column(Column::remainder().at_least(160.0))
		.header(22.0, |mut header| {
			for title in ["Block", "State", "ECC", "Holds", "Offset", "Regions"] {
				header.col(|ui| {
					ui.label(RichText::new(title).color(colors.dim));
				});
			}
		})
		.body(|body| {
			body.rows(20.0, rows.len(), |mut row| {
				let block = &document.blocks[rows[row.index()]];
				row.col(|ui| {
					ui.monospace(format!("{:03X}", block.index));
				});
				row.col(|ui| {
					let (text, color) = match block.state {
						BlockState::Good => ("Good", colors.ok),
						BlockState::Erased => ("Erased", colors.dim),
						BlockState::Bad => ("Bad", colors.error),
					};
					ui.label(RichText::new(text).color(color));
				});
				row.col(|ui| match block.ecc_errors {
					Some(0) => {
						ui.label(RichText::new("0").color(colors.dim));
					}
					Some(errors) => {
						ui.label(RichText::new(errors.to_string()).color(colors.error));
					}
					None => {}
				});
				row.col(|ui| {
					if let Some(logical) = block.holds
						&& logical != block.index
					{
						ui.monospace(format!("{logical:03X}"));
					}
				});
				row.col(|ui| {
					let offset = match raw_block_bytes {
						Some(size) => block.index as u64 * size,
						None => (block.index * LOGICAL_BLOCK_SIZE) as u64,
					};
					ui.monospace(format!("{offset:08X}"));
				});
				row.col(|ui| {
					let names: Vec<&str> = block.regions.iter().map(|region| region.name()).collect();
					ui.label(names.join(", "));
				});
			});
		});
}
