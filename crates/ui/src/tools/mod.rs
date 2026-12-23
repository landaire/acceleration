//! The tools. Each tab shows one instance of a tool, and a tool can have any number of tabs.

pub mod devkit;
pub mod disc;
pub mod fatx;
pub mod flash;
pub mod keyvault;
pub mod shadowboot;
pub mod title_update;
pub mod xcontent;
pub mod xcp;
pub mod xex;

use egui_phosphor::regular as icons;

use crate::detect::FileKind;
use crate::io::FileFilter;
use crate::io::FileHandle;
use crate::io::FolderHandle;
use crate::notify::Notifier;
use crate::settings::Settings;

/// The kinds of tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum ToolKind {
	XContent,
	Xcp,
	Xex,
	TitleUpdate,
	Devkit,
	Fatx,
	Disc,
	Flash,
	Shadowboot,
	KeyVault,
}

impl ToolKind {
	pub const ALL: [Self; 10] = [
		Self::XContent,
		Self::Xcp,
		Self::Xex,
		Self::TitleUpdate,
		Self::Devkit,
		Self::Fatx,
		Self::Disc,
		Self::Flash,
		Self::Shadowboot,
		Self::KeyVault,
	];

	/// Whether this build can run the tool. The browser reaches consoles only through the Direct
	/// Sockets API, so there the Devkit tool needs it.
	pub fn is_available(self) -> bool {
		available(self, devkit::sockets_available())
	}

	/// The tools this build can run, in [`ToolKind::ALL`] order.
	pub fn available() -> impl Iterator<Item = Self> {
		Self::ALL.into_iter().filter(|kind| kind.is_available())
	}

	pub fn name(self) -> &'static str {
		match self {
			Self::XContent => "Package",
			Self::Xcp => "XCP",
			Self::Xex => "Executable",
			Self::TitleUpdate => "Title update",
			Self::Devkit => "Devkit",
			Self::Fatx => "FATX",
			Self::Disc => "Disc",
			Self::Flash => "Flash",
			Self::Shadowboot => "Shadowboot",
			Self::KeyVault => "Keyvault",
		}
	}

	pub fn icon(self) -> &'static str {
		match self {
			Self::XContent => icons::PACKAGE,
			Self::Xcp => icons::ARCHIVE,
			Self::Xex => icons::GEAR_SIX,
			Self::TitleUpdate => icons::ARROW_FAT_LINES_UP,
			Self::Devkit => icons::DESKTOP_TOWER,
			Self::Fatx => icons::HARD_DRIVES,
			Self::Disc => icons::DISC,
			Self::Flash => icons::CPU,
			Self::Shadowboot => icons::STACK,
			Self::KeyVault => icons::KEY,
		}
	}

	/// One line saying what the tool opens or does.
	pub fn summary(self) -> &'static str {
		match self {
			Self::XContent => "CON, LIVE and PIRS packages",
			Self::Xcp => "Marketplace downloads",
			Self::Xex => "XEX executables and patches",
			Self::TitleUpdate => "Build an update from two XEX files",
			Self::Devkit => "Development consoles over XBDM",
			Self::Fatx => "Hard disks, USB drives and xlaunch.fdf",
			Self::Disc => "Game disc images",
			Self::Flash => "NAND flash images",
			Self::Shadowboot => "Build shadowboot images",
			Self::KeyVault => "Console keyvaults",
		}
	}

	/// What starting the tool from the start page or a "New" menu does.
	pub fn start(self) -> ToolStart {
		match self {
			Self::Xcp => ToolStart::PickFile(xcp::FILTERS),
			Self::Disc => ToolStart::PickFile(disc::DISC_FILTERS),
			Self::Flash | Self::KeyVault => ToolStart::PickFile(&[]),
			Self::XContent | Self::Xex | Self::TitleUpdate | Self::Devkit | Self::Fatx | Self::Shadowboot => {
				ToolStart::EmptyTab
			}
		}
	}

	/// A new, empty instance of the tool.
	pub fn create(self) -> Box<dyn Tool> {
		match self {
			Self::XContent => Box::new(xcontent::XContentTool::new()),
			Self::Xcp => Box::new(xcp::XcpTool::new()),
			Self::Xex => Box::new(xex::XexTool::new()),
			Self::TitleUpdate => Box::new(title_update::TitleUpdateTool::new()),
			Self::Devkit => Box::new(devkit::DevkitTool::new()),
			Self::Fatx => Box::new(fatx::FatxTool::new()),
			Self::Disc => Box::new(disc::DiscTool::new()),
			Self::Flash => Box::new(flash::FlashTool::new()),
			Self::Shadowboot => Box::new(shadowboot::ShadowbootTool::new()),
			Self::KeyVault => Box::new(keyvault::KeyVaultTool::new()),
		}
	}

	/// Commands that open a new tab of this tool and run a command in it, listed in the
	/// command palette, such as "Connect to console".
	pub fn launch_commands(self) -> &'static [Command] {
		match self {
			Self::XContent => xcontent::LAUNCH_COMMANDS,
			Self::Xcp => xcp::LAUNCH_COMMANDS,
			Self::Xex => xex::LAUNCH_COMMANDS,
			Self::TitleUpdate => title_update::LAUNCH_COMMANDS,
			Self::Devkit => devkit::LAUNCH_COMMANDS,
			Self::Fatx => fatx::LAUNCH_COMMANDS,
			Self::Disc => disc::LAUNCH_COMMANDS,
			Self::Flash => flash::LAUNCH_COMMANDS,
			Self::Shadowboot => shadowboot::LAUNCH_COMMANDS,
			Self::KeyVault => keyvault::LAUNCH_COMMANDS,
		}
	}
}

fn available(kind: ToolKind, sockets: bool) -> bool {
	kind != ToolKind::Devkit || sockets
}

/// How a tool starts in a new tab.
#[derive(Debug, Clone, Copy)]
pub enum ToolStart {
	/// The empty tab offers nothing but opening a file, so the file is asked for first and the
	/// tab opens only once one is picked.
	PickFile(&'static [FileFilter]),
	/// The empty tab has actions of its own, such as creating a document or connecting.
	EmptyTab,
}

/// A command a tool offers in the command palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Command {
	/// Identifies the command to [`Tool::run_command`].
	pub id: &'static str,
	pub title: &'static str,
}

/// Something dropped on the window.
pub enum Dropped {
	File {
		file: FileHandle,
		kind: FileKind,
	},
	/// A folder, such as the `Xbox360` folder of a USB drive. Desktop only: browsers do not give
	/// the page dropped folders.
	#[cfg_attr(target_arch = "wasm32", expect(dead_code, reason = "browsers do not drop folders"))]
	Folder(FolderHandle),
}

/// What a tab can reach while it runs.
pub struct ToolContext<'a> {
	pub settings: &'a mut Settings,
	pub notify: &'a mut Notifier,
	pub(crate) requests: &'a mut Vec<AppRequest>,
}

impl ToolContext<'_> {
	/// Opens `file` in a new tab of the tool that handles its kind.
	pub fn open_file(&mut self, file: FileHandle) {
		self.requests.push(AppRequest::OpenFile(file));
	}

	/// Opens `file` in a new tab of `kind`, without detecting what the file is. Does nothing for
	/// a tool this build cannot run.
	pub fn open_file_in(&mut self, kind: ToolKind, file: FileHandle) {
		if kind.is_available() {
			self.requests.push(AppRequest::OpenFileIn(kind, file));
		}
	}

	/// Opens `tool` in a new tab, for a document a tab prepared itself, such as a package with
	/// its data files.
	pub fn open_tool(&mut self, tool: Box<dyn Tool>) {
		self.requests.push(AppRequest::OpenTool(tool));
	}
}

/// Requests from tabs that the app carries out after the frame.
#[expect(clippy::enum_variant_names, reason = "every request opens something; the variants name what")]
pub enum AppRequest {
	OpenFile(FileHandle),
	OpenFileIn(ToolKind, FileHandle),
	OpenTool(Box<dyn Tool>),
}

/// One instance of a tool, shown in one tab.
pub trait Tool {
	fn kind(&self) -> ToolKind;

	/// The tab title: usually the name of the open file, or the tool name.
	fn title(&self) -> String;

	fn ui(&mut self, ui: &mut egui::Ui, cx: &mut ToolContext<'_>);

	/// Whether the tab shows a document. An empty tab takes the next file of its kind.
	fn has_document(&self) -> bool;

	/// Whether closing the tab would lose changes, such as staged package edits. The app asks
	/// before closing such a tab.
	fn has_unsaved_changes(&self) -> bool {
		false
	}

	/// Opens `file` in this tab, replacing what it shows. Only called with a file of a kind
	/// this tool handles.
	fn open(&mut self, file: FileHandle, cx: &mut ToolContext<'_>);

	/// Offers files dropped on this tab; returns those the tab does not take, which open in new
	/// tabs. `pointer` is where the drop happened, for tabs that add files to a folder view.
	///
	/// By default an empty tab opens the first file of its kind.
	fn drop_files(
		&mut self,
		dropped: Vec<Dropped>,
		pointer: Option<egui::Pos2>,
		cx: &mut ToolContext<'_>,
	) -> Vec<Dropped> {
		let _ = pointer;
		if self.has_document() {
			return dropped;
		}

		let mut rest = Vec::with_capacity(dropped.len());
		let mut taken = false;
		for item in dropped {
			match item {
				Dropped::File { file, kind } if !taken && kind.tool() == Some(self.kind()) => {
					self.open(file, cx);
					taken = true;
				}
				other => rest.push(other),
			}
		}

		rest
	}

	/// Commands for the palette while this tab is focused.
	fn commands(&self) -> Vec<Command> {
		Vec::new()
	}

	fn run_command(&mut self, id: &str, cx: &mut ToolContext<'_>) {
		let _ = (id, cx);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn only_the_devkit_tool_needs_sockets() {
		for kind in ToolKind::ALL {
			assert!(available(kind, true), "{kind:?} with sockets");
			assert_eq!(available(kind, false), kind != ToolKind::Devkit, "{kind:?} without sockets");
		}
	}
}
