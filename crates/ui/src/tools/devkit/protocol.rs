//! Pure glue between XBDM replies and the views: console paths, addresses, `systeminfo`,
//! notification lines and page protection flags.

use openxbdm_client::FileTime;
use openxbdm_client::commands::ExecutionState;
use openxbdm_client::commands::PixelFormat;
use openxbdm_client::commands::Screenshot;
use openxbdm_client::commands::ScreenshotMetadata;
use openxbdm_client::commands::parse_kv_line;

/// Seconds between the FILETIME epoch (1601-01-01) and the Unix epoch.
const FILETIME_UNIX_OFFSET: i64 = 11_644_473_600;
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;

/// The console path of an explorer path. The explorer's first component is a drive with its
/// colon (`HDD:`), the rest is `/`-separated: `HDD:/Content/0000` is `HDD:\Content\0000`.
pub fn console_path(path: &str) -> String {
	match path.split_once('/') {
		Some((drive, rest)) => format!("{drive}\\{}", rest.replace('/', "\\")),
		None => format!("{path}\\"),
	}
}

/// The explorer name of a drive from `drivelist`, which reports drives without the colon.
pub fn drive_entry_name(drive: &str) -> String {
	format!("{drive}:")
}

/// A file time as a timestamp; `None` for the zero time the console reports for unset times.
pub fn file_time_timestamp(time: FileTime) -> Option<jiff::Timestamp> {
	let ticks = time.as_raw();
	if ticks == 0 {
		return None;
	}

	let seconds = (ticks / FILETIME_TICKS_PER_SECOND) as i64 - FILETIME_UNIX_OFFSET;
	let nanoseconds = ((ticks % FILETIME_TICKS_PER_SECOND) * 100) as i32;

	jiff::Timestamp::new(seconds, nanoseconds).ok()
}

/// The host and port of a console address: `host`, `host:port`, `[v6]`, `[v6]:port` or a bare
/// IPv6 address. `None` for an empty host or a port that is not a number.
#[cfg(any(target_arch = "wasm32", test))]
pub fn parse_address(address: &str, default_port: u16) -> Option<(String, u16)> {
	let address = address.trim();
	let (host, port) = if let Some(rest) = address.strip_prefix('[') {
		let (host, rest) = rest.split_once(']')?;
		match rest {
			"" => (host, None),
			_ => (host, Some(rest.strip_prefix(':')?)),
		}
	} else {
		match address.split_once(':') {
			// More than one colon is an IPv6 address without a port.
			Some((host, port)) if !port.contains(':') => (host, Some(port)),
			_ => (address, None),
		}
	};
	if host.is_empty() {
		return None;
	}
	let port = match port {
		Some(port) => port.parse().ok()?,
		None => default_port,
	};

	Some((host.to_owned(), port))
}

/// The `systeminfo` reply: one `KEY=VALUE` group per line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemInfo {
	pub hdd: Option<String>,
	pub console_type: Option<String>,
	pub platform: Option<String>,
	pub system: Option<String>,
	pub base_kernel: Option<String>,
	pub kernel: Option<String>,
	pub xdk: Option<String>,
}

impl SystemInfo {
	pub fn parse<'l>(lines: impl IntoIterator<Item = &'l str>) -> Self {
		let mut info = Self::default();
		for line in lines {
			for (key, value) in parse_kv_line(line).pairs() {
				let slot = match key.to_ascii_lowercase().as_str() {
					"hdd" => &mut info.hdd,
					"type" => &mut info.console_type,
					"platform" => &mut info.platform,
					"system" => &mut info.system,
					"basekrnl" => &mut info.base_kernel,
					"krnl" => &mut info.kernel,
					"xdk" => &mut info.xdk,
					_ => continue,
				};
				*slot = Some(value.as_str().to_owned());
			}
		}

		info
	}
}

/// A line from the notification channel, classified for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notification {
	/// `debugstr ... string=<text>`: debug output from a title.
	DebugString(String),
	/// `execution <state>`.
	Execution(ExecutionState),
	/// Anything else, such as `modload` or `exception` lines.
	Other(String),
}

impl Notification {
	pub fn parse(line: &str) -> Self {
		if let Ok(state) = ExecutionState::parse_line(line) {
			return Self::Execution(state);
		}

		if let Some(rest) = line.strip_prefix("debugstr ")
			&& let Some((_, text)) = rest.split_once("string=")
		{
			return Self::DebugString(text.to_owned());
		}

		Self::Other(line.to_owned())
	}
}

/// `PAGE_*` protection of a virtual memory region as `RWX`-style access plus modifiers.
pub fn protection_label(protect: u32) -> String {
	const MODIFIERS: [(u32, &str); 3] = [(0x100, "guard"), (0x200, "nocache"), (0x400, "writecombine")];

	let access = match protect & 0xFF {
		0x01 => "---",
		0x02 => "R--",
		0x04 => "RW-",
		0x08 => "RC-",
		0x10 => "--X",
		0x20 => "R-X",
		0x40 => "RWX",
		0x80 => "RCX",
		_ => "?",
	};

	let mut label = access.to_owned();
	for (bit, name) in MODIFIERS {
		if protect & bit != 0 {
			label.push(' ');
			label.push_str(name);
		}
	}
	let unknown = protect & !0x7FF;
	if unknown != 0 {
		label.push_str(&format!(" {unknown:#x}"));
	}

	label
}

/// A framebuffer as the console sent it, tiled, for decoding off the UI thread.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScreenshotFrame {
	pub pitch: u32,
	pub width: u32,
	pub height: u32,
	/// The raw `format` value, without the endianness bit.
	pub format: u32,
	pub offset_x: u32,
	pub offset_y: u32,
	pub framebuffer_size: u32,
	pub shown_width: u32,
	pub shown_height: u32,
	pub colorspace: u32,
	pub data: Vec<u8>,
}

impl ScreenshotFrame {
	pub fn new(shot: Screenshot) -> Self {
		let metadata = shot.metadata;
		Self {
			pitch: metadata.pitch,
			width: metadata.width,
			height: metadata.height,
			format: metadata.format.raw(),
			offset_x: metadata.offset_x,
			offset_y: metadata.offset_y,
			framebuffer_size: metadata.framebuffer_size,
			shown_width: metadata.shown_width,
			shown_height: metadata.shown_height,
			colorspace: metadata.colorspace,
			data: shot.data,
		}
	}

	fn into_screenshot(self) -> Screenshot {
		let format = [PixelFormat::LeX8R8G8B8, PixelFormat::LeX8R8G8B8Gamma]
			.into_iter()
			.find(|format| format.raw() == self.format)
			.unwrap_or(PixelFormat::Unknown(self.format));
		let metadata = ScreenshotMetadata {
			pitch: self.pitch,
			width: self.width,
			height: self.height,
			format,
			offset_x: self.offset_x,
			offset_y: self.offset_y,
			framebuffer_size: self.framebuffer_size,
			shown_width: self.shown_width,
			shown_height: self.shown_height,
			colorspace: self.colorspace,
		};

		Screenshot { metadata, data: self.data }
	}
}

/// A screenshot ready to show and save.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DecodedScreenshot {
	pub width: u32,
	pub height: u32,
	pub rgba: Vec<u8>,
	pub png: Vec<u8>,
}

#[derive(Debug, Clone, thiserror::Error, serde::Serialize, serde::Deserialize)]
pub enum ScreenshotError {
	#[error("cannot decode the framebuffer: {reason}")]
	Decode { reason: String },
	#[error("cannot encode the PNG: {reason}")]
	Encode { reason: String },
}

/// Detiles a framebuffer and encodes it as PNG. CPU-bound: run it through `tasks::offload`.
pub fn decode_screenshot(frame: ScreenshotFrame) -> Result<DecodedScreenshot, ScreenshotError> {
	let (width, height) = (frame.width, frame.height);
	let rgba =
		frame.into_screenshot().to_rgba8().map_err(|error| ScreenshotError::Decode { reason: error.to_string() })?;

	let mut png = Vec::new();
	let encoder = image::codecs::png::PngEncoder::new(&mut png);
	image::ImageEncoder::write_image(encoder, &rgba, width, height, image::ExtendedColorType::Rgba8)
		.map_err(|error| ScreenshotError::Encode { reason: error.to_string() })?;

	Ok(DecodedScreenshot { width, height, rgba, png })
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn explorer_paths_map_to_console_paths() {
		assert_eq!(console_path("HDD:"), "HDD:\\");
		assert_eq!(console_path("HDD:/Content/0000000000000000"), "HDD:\\Content\\0000000000000000");
		assert_eq!(
			console_path(&crate::widgets::explorer::join_path("DEVKIT:", "default.xex")),
			"DEVKIT:\\default.xex"
		);
	}

	#[test]
	fn addresses_split_into_host_and_port() {
		assert_eq!(parse_address("192.168.1.50", 730), Some(("192.168.1.50".to_owned(), 730)));
		assert_eq!(parse_address(" devkit:7300 ", 730), Some(("devkit".to_owned(), 7300)));
		assert_eq!(parse_address("fe80::1", 730), Some(("fe80::1".to_owned(), 730)));
		assert_eq!(parse_address("[fe80::1]:731", 730), Some(("fe80::1".to_owned(), 731)));
		assert_eq!(parse_address("[fe80::1]", 730), Some(("fe80::1".to_owned(), 730)));
		assert_eq!(parse_address("devkit:port", 730), None);
		assert_eq!(parse_address(":730", 730), None);
		assert_eq!(parse_address("", 730), None);
	}

	#[test]
	fn system_info_reads_every_line() {
		let lines = [
			"HDD=Enabled",
			"Type=DevKit",
			"Platform=Xenon System=2.0.17559.0",
			"BaseKrnl=2.0.17489.0 Krnl=2.0.17559.0 XDK=2.0.21256.18",
		];
		let info = SystemInfo::parse(lines);

		assert_eq!(
			info,
			SystemInfo {
				hdd: Some("Enabled".to_owned()),
				console_type: Some("DevKit".to_owned()),
				platform: Some("Xenon".to_owned()),
				system: Some("2.0.17559.0".to_owned()),
				base_kernel: Some("2.0.17489.0".to_owned()),
				kernel: Some("2.0.17559.0".to_owned()),
				xdk: Some("2.0.21256.18".to_owned()),
			}
		);
	}

	#[test]
	fn notifications_are_classified() {
		assert_eq!(
			Notification::parse("debugstr thread=0xfb000018 lf string=Loading level 3"),
			Notification::DebugString("Loading level 3".to_owned())
		);
		assert_eq!(Notification::parse("execution rebooting"), Notification::Execution(ExecutionState::Rebooting));
		assert_eq!(
			Notification::parse(r#"modload name="xam.xex" base=0x81a00000"#),
			Notification::Other(r#"modload name="xam.xex" base=0x81a00000"#.to_owned())
		);
	}

	#[test]
	fn file_times_convert_to_utc() {
		assert_eq!(file_time_timestamp(FileTime::from_raw(0)), None);
		let unix_epoch = FileTime::from_raw(FILETIME_UNIX_OFFSET as u64 * FILETIME_TICKS_PER_SECOND);
		assert_eq!(file_time_timestamp(unix_epoch), Some(jiff::Timestamp::UNIX_EPOCH));
	}

	#[test]
	fn protection_shows_access_and_modifiers() {
		assert_eq!(protection_label(0x04), "RW-");
		assert_eq!(protection_label(0x20), "R-X");
		assert_eq!(protection_label(0x204), "RW- nocache");
		assert_eq!(protection_label(0x2000_0002), "R-- 0x20000000");
	}

	fn frame(format: u32) -> ScreenshotFrame {
		// One 32x32 tile of 32-bit pixels, every pixel blue 0x11, green 0x22, red 0x33.
		let data = [0x11, 0x22, 0x33, 0x00].repeat(32 * 32);
		ScreenshotFrame {
			pitch: 32 * 4,
			width: 32,
			height: 32,
			format,
			offset_x: 0,
			offset_y: 0,
			framebuffer_size: data.len() as u32,
			shown_width: 32,
			shown_height: 32,
			colorspace: 0,
			data,
		}
	}

	#[test]
	fn screenshot_decodes_to_png() {
		let decoded = decode_screenshot(frame(PixelFormat::LeX8R8G8B8.raw())).unwrap();
		let image = image::load_from_memory(&decoded.png).unwrap().to_rgba8();

		assert_eq!(image.dimensions(), (32, 32));
		assert!(image.pixels().all(|pixel| pixel.0 == [0x33, 0x22, 0x11, 0xFF]));
		assert_eq!(decoded.rgba, image.into_raw());
	}

	#[test]
	fn screenshot_rejects_unknown_formats() {
		assert!(matches!(decode_screenshot(frame(0x1234)), Err(ScreenshotError::Decode { .. })));
	}
}
