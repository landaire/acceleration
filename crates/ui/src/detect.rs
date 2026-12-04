//! Recognizes console files from their name, length and first bytes.

use crate::io::FileHandle;
use crate::tools::ToolKind;

/// What a file is, as far as choosing a tool goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
	/// A CON, LIVE or PIRS package.
	XContent,
	/// An XEX2 executable or delta patch.
	Xex,
	/// A FATX volume, hard disk or memory unit image, USB storage data file or `xlaunch.fdf`.
	Fatx,
	/// A NAND flash image.
	Flash,
	/// A shadowboot ROM (`xboxromw2d.bin`, `xboxrom_*.bin`): a flash image named for shadowbooting.
	Shadowboot,
	/// A keyvault, encrypted or decrypted.
	KeyVault,
	/// An Xbox or Xbox 360 game disc image: a GDF volume, alone or at the game partition of a
	/// whole disc.
	Disc,
	/// An XCP, an Xbox Live Marketplace download: a cabinet, encrypted or plain, or a compressed
	/// package.
	Xcp,
	Unknown,
}

impl FileKind {
	/// The tool that opens this kind of file.
	pub fn tool(self) -> Option<ToolKind> {
		match self {
			Self::XContent => Some(ToolKind::XContent),
			Self::Xex => Some(ToolKind::Xex),
			Self::Fatx => Some(ToolKind::Fatx),
			Self::Flash => Some(ToolKind::Flash),
			Self::Shadowboot => Some(ToolKind::Shadowboot),
			Self::KeyVault => Some(ToolKind::KeyVault),
			Self::Disc => Some(ToolKind::Disc),
			Self::Xcp => Some(ToolKind::Xcp),
			Self::Unknown => None,
		}
	}

	/// Identifies a file from its name, length and leading bytes.
	pub fn identify(name: &str, len: u64, head: &[u8]) -> Self {
		const KEYVAULT_LENGTHS: [u64; 2] = [0x4000, 0x3FF0];

		let lower = name.to_ascii_lowercase();
		let magic = head.get(..4);

		if matches!(magic, Some(b"CON " | b"LIVE" | b"PIRS")) {
			return Self::XContent;
		}
		if matches!(magic, Some(b"XEX2" | b"XEX1" | b"XEX%" | b"XEX-")) {
			return Self::Xex;
		}
		// An encrypted or compressed XCP has no magic of its own; the name tells it apart.
		if xcp::has_cabinet_signature(head) || lower.ends_with(".xcp") {
			return Self::Xcp;
		}
		if matches!(magic, Some(b"XTAF" | b"FATX")) || lower == "xlaunch.fdf" || is_usb_data_file(&lower) {
			return Self::Fatx;
		}
		// A devkit hard disk starts with its partition table in sector 0.
		if let Some(sector) = head.first_chunk::<{ xenon_disk::devkit::DEVKIT_TABLE_SIZE }>()
			&& xenon_disk::devkit::DevkitTable::parse(sector).is_ok()
		{
			return Self::Fatx;
		}
		// The flash header magic: 0xFF4F on retail consoles, 0x0F4F on devkits.
		if matches!(head.get(..2), Some([0xFF | 0x0F, 0x4F])) {
			return if lower.starts_with("xboxrom") { Self::Shadowboot } else { Self::Flash };
		}
		if KEYVAULT_LENGTHS.contains(&len) {
			return Self::KeyVault;
		}
		// Hard disk images are too large to be anything else this tool opens.
		if len >= 0x1_0000_0000 {
			return Self::Fatx;
		}

		Self::Unknown
	}

	/// Reads the start of `file` and identifies it.
	pub async fn detect(file: &FileHandle) -> Self {
		let len = file.len().unwrap_or(0);
		let head = file.read_range(0..0x1000).await.unwrap_or_default();
		let kind = Self::identify(&file.name(), len, &head);

		// A disc image has no magic in its first page: its volume descriptor lies at sector 32 of
		// the game partition. A large one would otherwise pass for a hard disk image.
		if matches!(kind, Self::Unknown | Self::Fatx) && crate::tools::disc::is_disc_image(file, len).await {
			return Self::Disc;
		}

		kind
	}
}

/// `Data0000`, `Data0001`, ... in the `Xbox360` folder of a USB drive.
fn is_usb_data_file(lower: &str) -> bool {
	lower
		.strip_prefix("data")
		.is_some_and(|digits| digits.len() == 4 && digits.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn identifies_by_magic_name_and_length() {
		assert_eq!(FileKind::identify("save", 0x1000, b"CON \0\0"), FileKind::XContent);
		assert_eq!(FileKind::identify("default.xex", 0x1000, b"XEX2"), FileKind::Xex);
		assert_eq!(FileKind::identify("xlaunch.fdf", 0x1000, &[0; 4]), FileKind::Fatx);
		assert_eq!(FileKind::identify("Data0002", 0x1000, &[0; 4]), FileKind::Fatx);
		assert_eq!(FileKind::identify("Data02", 0x1000, &[0; 4]), FileKind::Unknown);
		assert_eq!(FileKind::identify("nand.bin", 0x100_0000, &[0xFF, 0x4F, 0x07, 0x60]), FileKind::Flash);
		assert_eq!(FileKind::identify("xboxromw2d.bin", 0x40_0000, &[0x0F, 0x4F, 0x07, 0x60]), FileKind::Shadowboot);
		assert_eq!(FileKind::identify("kv.bin", 0x4000, &[0x12; 4]), FileKind::KeyVault);
		assert_eq!(FileKind::identify("notes.txt", 12, b"text"), FileKind::Unknown);
	}

	#[test]
	fn xcp_downloads_are_recognized_by_signature_or_name() {
		assert_eq!(FileKind::identify("download.cab", 0x1000, b"MSCF\0\0\0\0"), FileKind::Xcp);
		assert_eq!(FileKind::identify("00009F3FC80DF9B3.XCP", 0x11582, &[0x3E, 0xF8, 0xFC, 0x03]), FileKind::Xcp);
		assert_eq!(FileKind::identify("archive.bin", 0x1000, &[0x78, 0x9C, 0, 0]), FileKind::Unknown);
	}

	#[test]
	fn devkit_disks_are_recognized_by_their_partition_table() {
		let table =
			xenon_disk::DevkitTable::new(xenon_disk::devkit::DEVKIT_TABLE_MINIMUM).expect("the minimum is accepted");
		let mut head = table.to_bytes().to_vec();
		head.resize(0x1000, 0);

		assert_eq!(FileKind::identify("devkit.img", 0x8000_0000, &head), FileKind::Fatx);
	}
}
