use std::fmt;

use crate::format::ImageFormat;
use crate::raw::RawKind;

/// The motherboard family of a console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Motherboard {
	Xenon,
	Zephyr,
	/// Falcon, and Opus, the Falcon-based board that replaced Xenon boards in repairs; their
	/// flash images do not tell them apart.
	Falcon,
	Jasper,
	Trinity,
	Corona,
	Winchester,
}

impl Motherboard {
	pub const fn name(self) -> &'static str {
		match self {
			Self::Xenon => "Xenon",
			Self::Zephyr => "Zephyr",
			Self::Falcon => "Falcon/Opus",
			Self::Jasper => "Jasper",
			Self::Trinity => "Trinity",
			Self::Corona => "Corona",
			Self::Winchester => "Winchester",
		}
	}

	/// The board an SMC firmware is built for: the high nibble of its byte at 0x100.
	pub const fn from_smc_type(board_type: u8) -> Option<Self> {
		match board_type {
			1 => Some(Self::Xenon),
			2 => Some(Self::Zephyr),
			3 => Some(Self::Falcon),
			4 => Some(Self::Jasper),
			5 => Some(Self::Trinity),
			6 => Some(Self::Corona),
			7 => Some(Self::Winchester),
			_ => None,
		}
	}

	/// The board a CB (or CB_A) build ships on. A Falcon CB_A paired with a CB_B of the Xenon
	/// 7373 to 7378 builds is the Xenon flash that later updates install.
	pub const fn from_cb_build(cb: u16, cb_b: Option<u16>) -> Option<Self> {
		let xenon_cb_b = matches!(cb_b, Some(7373..=7378));
		match cb {
			1888..=1960 | 7373..=7378 | 8192 => Some(Self::Xenon),
			4558..=4590 => Some(Self::Zephyr),
			5761..=5780 if xenon_cb_b => Some(Self::Xenon),
			5761..=5780 => Some(Self::Falcon),
			6712..=6780 => Some(Self::Jasper),
			9188..=9250 => Some(Self::Trinity),
			13121..=13200 => Some(Self::Corona),
			16000.. => Some(Self::Winchester),
			_ => None,
		}
	}

	/// Whether the board boots from eMMC when its flash image has no spare areas.
	const fn has_emmc_variant(self) -> bool {
		matches!(self, Self::Corona | Self::Winchester)
	}
}

impl fmt::Display for Motherboard {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		formatter.write_str(self.name())
	}
}

/// The storage a flash image comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashStorage {
	/// A NAND device of `size` bytes, spare areas excluded.
	Nand { kind: RawKind, size: u64 },
	/// The 48 MiB system area of the 4 GB eMMC of a Corona or Winchester.
	Emmc,
}

impl fmt::Display for FlashStorage {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Nand { kind, size } => write!(formatter, "{} MiB NAND, {kind}", size >> 20),
			Self::Emmc => formatter.write_str("4 GB eMMC"),
		}
	}
}

/// The size of the eMMC system area image.
pub const EMMC_IMAGE_SIZE: u64 = 0x300_0000;

/// What the SMC firmware and the CB build say about the board.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardDetection {
	pub from_smc: Option<Motherboard>,
	pub from_cb: Option<Motherboard>,
	pub storage: Option<FlashStorage>,
}

impl BoardDetection {
	pub fn new(
		smc_type: Option<u8>,
		cb_build: Option<u16>,
		cb_b_build: Option<u16>,
		format: ImageFormat,
		image_size: u64,
	) -> Self {
		let from_smc = smc_type.and_then(Motherboard::from_smc_type);
		let from_cb = cb_build.and_then(|cb| Motherboard::from_cb_build(cb, cb_b_build));
		let board = from_smc.or(from_cb);
		let storage = match format {
			ImageFormat::Raw(geometry) => Some(FlashStorage::Nand {
				kind: geometry.kind(),
				size: (geometry.physical_block_count() as u64) << geometry.block_shift(),
			}),
			ImageFormat::Logical
				if image_size == EMMC_IMAGE_SIZE && board.is_some_and(Motherboard::has_emmc_variant) =>
			{
				Some(FlashStorage::Emmc)
			}
			ImageFormat::Logical => None,
		};

		Self { from_smc, from_cb, storage }
	}

	/// The board: the SMC firmware's, which only runs on its board, else the CB build's.
	pub const fn board(&self) -> Option<Motherboard> {
		match self.from_smc {
			Some(board) => Some(board),
			None => self.from_cb,
		}
	}

	/// Whether both sources name a board and the boards differ.
	pub fn conflicts(&self) -> bool {
		matches!((self.from_smc, self.from_cb), (Some(smc), Some(cb)) if smc != cb)
	}
}

/// The raw geometry a stripped image of `size` bytes most likely had on `board`, following the
/// layouts xeBuild and J-Runner write: 16 MiB small-block devices on the early boards,
/// big-on-small-block from Jasper on, and big blocks beyond 16 MiB on the later boards.
pub fn default_raw_kind(board: Option<Motherboard>, size: u64) -> RawKind {
	const SMALL_DEVICE: u64 = 0x100_0000;

	let late = matches!(
		board,
		Some(Motherboard::Jasper | Motherboard::Trinity | Motherboard::Corona | Motherboard::Winchester)
	);
	match (late, size <= SMALL_DEVICE) {
		(true, true) => RawKind::BigOnSmallBlock,
		(true, false) => RawKind::BigBlock,
		(false, _) => RawKind::SmallBlock,
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn cb_builds_name_their_boards() {
		let table = [
			(1888, None, Some(Motherboard::Xenon)),
			(1940, None, Some(Motherboard::Xenon)),
			(7378, None, Some(Motherboard::Xenon)),
			(4578, None, Some(Motherboard::Zephyr)),
			(5771, None, Some(Motherboard::Falcon)),
			(5772, Some(7378), Some(Motherboard::Xenon)),
			(6750, None, Some(Motherboard::Jasper)),
			(9188, Some(9188), Some(Motherboard::Trinity)),
			(13121, Some(13182), Some(Motherboard::Corona)),
			(16301, None, Some(Motherboard::Winchester)),
			(3000, None, None),
		];
		for (cb, cb_b, board) in table {
			assert_eq!(Motherboard::from_cb_build(cb, cb_b), board, "CB {cb}");
		}
	}

	#[test]
	fn smc_firmware_outranks_the_cb_build() {
		let xenon_on_falcon_flash = BoardDetection::new(Some(1), Some(5771), None, ImageFormat::Logical, 0x100_0000);
		assert_eq!(xenon_on_falcon_flash.board(), Some(Motherboard::Xenon));
		assert!(xenon_on_falcon_flash.conflicts());

		let corona = BoardDetection::new(None, Some(13121), Some(13182), ImageFormat::Logical, EMMC_IMAGE_SIZE);
		assert_eq!(corona.board(), Some(Motherboard::Corona));
		assert_eq!(corona.storage, Some(FlashStorage::Emmc));
		assert!(!corona.conflicts());

		assert_eq!(Motherboard::from_smc_type(0), None);
		assert_eq!(Motherboard::from_smc_type(8), None);
	}
}
