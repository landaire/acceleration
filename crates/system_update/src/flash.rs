use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;

use rootcause::IntoReport;
use rootcause::Report;
use xex2::Xex2;
use xex2::delta::FILE_HEADER_LIMIT;
use xex2::delta::PatchedModule;
use xex2::opt::ResourceName;
use xex2::writer::TargetMachine;

use crate::error::SystemUpdateError;
use crate::headers::SignedHeaders;
use crate::package::UpdatePackage;

/// Suffix of a delta patch. The patch for `<name>.xex` is `<name>.xexp`:
/// every patch of the 6717 update carries the signature digest of the 1888
/// module of that name. The kernel checks the digest when it applies a patch.
const PATCH_SUFFIX: &str = ".xexp";

/// Name of a file on the system flash volume. Lookups ignore ASCII case: the
/// dashboard opens `XenonCLatin.xtt` while the 1888 flash image stores
/// `xenonclatin.xtt`.
#[derive(Debug, Clone)]
pub struct FlashName(String);

impl FlashName {
	pub fn new(name: impl Into<String>) -> Self {
		Self(name.into())
	}

	pub fn as_str(&self) -> &str {
		&self.0
	}
}

impl PartialEq for FlashName {
	fn eq(&self, other: &Self) -> bool {
		self.0.eq_ignore_ascii_case(&other.0)
	}
}

impl Eq for FlashName {}

impl PartialOrd for FlashName {
	fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
		Some(self.cmp(other))
	}
}

impl Ord for FlashName {
	fn cmp(&self, other: &Self) -> Ordering {
		let lower = |name: &str| name.bytes().map(|byte| byte.to_ascii_lowercase()).collect::<Vec<u8>>();
		lower(&self.0).cmp(&lower(&other.0))
	}
}

/// Contents of one flash file.
#[derive(Debug)]
pub enum FlashFile<'a> {
	/// A file supplied by the caller: a base file the update does not
	/// replace, or an already patched file.
	Supplied(&'a [u8]),
	/// A file copied from the update package.
	Update(Vec<u8>),
	/// A module rebuilt from its base XEX and a delta patch. The console
	/// builds it in memory when it loads the module; no XEX file of it
	/// exists. The base XEX file stays on the volume, and a later update's
	/// patch applies to it again.
	Patched {
		/// The base XEX file: borrowed from the caller or moved from an
		/// update, never copied.
		base: Cow<'a, [u8]>,
		module: PatchedModule,
	},
	/// A patched module of a file set made by [`FlashFiles::headers_only`]:
	/// its loaded image was verified when it was built, then dropped. The
	/// base XEX file and the rebuilt headers remain.
	PatchedHeaders {
		base: Cow<'a, [u8]>,
		/// The rebuilt headers, the first `data_offset` bytes of the module.
		headers: Vec<u8>,
		/// The console type whose keys sign and decrypt the module.
		machine: TargetMachine,
	},
}

impl FlashFile<'_> {
	/// The file's bytes, or `None` for a patched module.
	pub fn bytes(&self) -> Option<&[u8]> {
		match self {
			FlashFile::Supplied(bytes) => Some(bytes),
			FlashFile::Update(bytes) => Some(bytes),
			FlashFile::Patched { .. } | FlashFile::PatchedHeaders { .. } => None,
		}
	}

	/// Whether the file is a XEX module: a patched module, or a file that
	/// starts with the XEX2 magic. The name is not consulted.
	pub fn is_xex(&self) -> bool {
		const XEX2_MAGIC: &[u8] = b"XEX2";

		match self {
			FlashFile::Patched { .. } | FlashFile::PatchedHeaders { .. } => true,
			FlashFile::Supplied(bytes) => bytes.starts_with(XEX2_MAGIC),
			FlashFile::Update(bytes) => bytes.starts_with(XEX2_MAGIC),
		}
	}

	/// The bytes stored on the volume under the file's name: for a patched
	/// module, its base XEX file.
	fn stored_bytes(&self) -> &[u8] {
		match self {
			FlashFile::Supplied(bytes) => bytes,
			FlashFile::Update(bytes) => bytes,
			FlashFile::Patched { base, .. } | FlashFile::PatchedHeaders { base, .. } => base,
		}
	}
}

/// The result of [`FlashFiles::apply_update`] and [`FlashFiles::install`].
#[derive(Debug, Default)]
pub struct AppliedUpdate {
	/// Every file the update added or replaced: full files, then patched
	/// modules, then patches without a base.
	pub installed: Vec<FlashName>,
	/// Delta patches whose base module is not in the file set. Each stays in
	/// the set under its own name.
	pub patches_without_base: Vec<FlashName>,
	/// Files the update removed: delta patches an earlier update stored
	/// without a base, replaced by a patch of the same name that this update
	/// applied.
	pub removed: Vec<FlashName>,
}

/// The files of a system flash volume, by name.
#[derive(Debug)]
pub struct FlashFiles<'a> {
	files: BTreeMap<FlashName, FlashFile<'a>>,
	/// Whether patched modules keep their loaded images.
	keep_images: bool,
}

impl Default for FlashFiles<'_> {
	fn default() -> Self {
		Self::new()
	}
}

impl<'a> FlashFiles<'a> {
	pub fn new() -> Self {
		Self { files: BTreeMap::new(), keep_images: true }
	}

	/// A file set whose patched modules keep only their headers: each loaded
	/// image is dropped as soon as it is built and verified, so
	/// [`Self::module`] cannot load them.
	pub fn headers_only() -> Self {
		Self { files: BTreeMap::new(), keep_images: false }
	}

	/// Add or replace a file.
	pub fn insert(&mut self, name: impl Into<String>, file: FlashFile<'a>) {
		let name = FlashName::new(name);
		self.files.remove(&name);
		self.files.insert(name, file);
	}

	pub fn get(&self, name: &str) -> Option<&FlashFile<'a>> {
		self.files.get(&FlashName::new(name))
	}

	pub fn iter(&self) -> impl Iterator<Item = (&FlashName, &FlashFile<'a>)> {
		self.files.iter()
	}

	/// Install a system update: each `$flash_` file of the package is
	/// installed under its name without the prefix, as [`Self::install`]
	/// installs it.
	pub fn apply_update(&mut self, package: &UpdatePackage<'_>) -> Result<AppliedUpdate, Report<SystemUpdateError>> {
		let mut files = Vec::new();
		for file in package.files() {
			let Some(name) = file.flash_name() else {
				continue;
			};

			files.push((name.to_string(), package.read(&file)?));
		}

		self.install(files)
	}

	/// Install flash files: each full file replaces or adds the file of its
	/// name, and each delta patch (`.xexp`) is applied to the base XEX file
	/// of its module, which becomes a patched module. A module patched by an
	/// earlier update is patched again from its base file, and a patch an
	/// earlier update stored without a base is removed once a patch of its
	/// name applies. Patches apply after the full files. Nothing changes
	/// when a patch fails to apply.
	pub fn install(
		&mut self,
		files: impl IntoIterator<Item = (String, Vec<u8>)>,
	) -> Result<AppliedUpdate, Report<SystemUpdateError>> {
		let mut full_files = Vec::new();
		let mut patches = Vec::new();
		for (name, contents) in files {
			if has_patch_suffix(&name) {
				patches.push((name, contents));
			} else {
				full_files.push((FlashName::new(name), contents));
			}
		}

		// Rebuild every module before changing the set. A base installed by
		// this update wins over the one in the set; the last file of a name
		// wins, as it does when the files are inserted.
		let mut rebuilt = Vec::new();
		let mut patches_without_base = Vec::new();
		for (patch_name, patch) in patches {
			let base_name = FlashName::new(&patch_name[..patch_name.len() - 1]);
			let base = match full_files.iter().rev().find(|(name, _)| *name == base_name) {
				Some((_, contents)) => Some(contents.as_slice()),
				None => self.files.get(&base_name).map(FlashFile::stored_bytes),
			};
			let Some(base) = base else {
				patches_without_base.push((patch_name, patch));
				continue;
			};

			let module = xex2::delta::apply_delta_patch(base, &patch, FILE_HEADER_LIMIT).map_err(|report| {
				report.context(SystemUpdateError::DeltaPatch {
					patch: patch_name.clone(),
					base: base_name.as_str().to_string(),
				})
			})?;
			let module = if self.keep_images {
				Rebuilt::Module(module)
			} else {
				Rebuilt::Headers { headers: module.headers, machine: module.machine }
			};
			rebuilt.push((base_name, FlashName::new(patch_name), module));
		}

		let mut applied = AppliedUpdate::default();
		for (name, contents) in full_files {
			applied.installed.push(name.clone());
			self.files.remove(&name);
			self.files.insert(name, FlashFile::Update(contents));
		}

		for (name, patch_name, module) in rebuilt {
			let base = match self.files.remove(&name) {
				Some(FlashFile::Supplied(bytes)) => Cow::Borrowed(bytes),
				Some(FlashFile::Update(bytes)) => Cow::Owned(bytes),
				Some(FlashFile::Patched { base, .. } | FlashFile::PatchedHeaders { base, .. }) => base,
				None => unreachable!("the base of a rebuilt module was found in the set or the update"),
			};
			let file = match module {
				Rebuilt::Module(module) => FlashFile::Patched { base, module },
				Rebuilt::Headers { headers, machine } => FlashFile::PatchedHeaders { base, headers, machine },
			};
			applied.installed.push(name.clone());
			self.files.insert(name, file);

			if self.files.remove(&patch_name).is_some() {
				applied.removed.push(patch_name);
			}
		}

		for (name, patch) in patches_without_base {
			let name = FlashName::new(name);
			applied.patches_without_base.push(name.clone());
			applied.installed.push(name.clone());
			self.files.remove(&name);
			self.files.insert(name, FlashFile::Update(patch));
		}

		Ok(applied)
	}

	/// The verified headers of a module, without loading its image: a XEX
	/// file's headers are verified as the console verifies them before it
	/// loads the module, a patched module's were verified when it was built.
	pub fn signed_headers(&self, name: &str) -> Result<SignedHeaders<'_>, Report<SystemUpdateError>> {
		let module_error = |report: Report<xex2::error::Xex2Error>| {
			report.context(SystemUpdateError::Module { name: name.to_string() })
		};
		let Some(file) = self.get(name) else {
			return Err(SystemUpdateError::MissingFile { name: name.to_string() }.into_report());
		};

		match file {
			FlashFile::Patched { module, .. } => {
				let xex = module.xex().map_err(module_error)?;
				Ok(SignedHeaders::new(xex, module.machine, &module.headers))
			}
			FlashFile::PatchedHeaders { headers, machine, .. } => {
				let xex = Xex2::parse(headers).map_err(module_error)?;
				Ok(SignedHeaders::new(xex, *machine, headers))
			}
			FlashFile::Supplied(bytes) => SignedHeaders::from_xex_file(bytes).map_err(module_error),
			FlashFile::Update(bytes) => SignedHeaders::from_xex_file(bytes).map_err(module_error),
		}
	}

	/// The headers and loaded image of a module, with the console's checks:
	/// a XEX file is verified and loaded, a patched module was verified when
	/// it was built. Fails for a patched module of a [`Self::headers_only`]
	/// file set, which has no image.
	pub fn module(&self, name: &str) -> Result<Module<'_>, Report<SystemUpdateError>> {
		let module_error = |report: Report<xex2::error::Xex2Error>| {
			report.context(SystemUpdateError::Module { name: name.to_string() })
		};
		let Some(file) = self.get(name) else {
			return Err(SystemUpdateError::MissingFile { name: name.to_string() }.into_report());
		};

		let bytes = match file {
			FlashFile::Patched { module, .. } => {
				let xex = module.xex().map_err(module_error)?;
				return Ok(Module { name: name.to_string(), xex, image: Cow::Borrowed(&module.image) });
			}
			FlashFile::PatchedHeaders { .. } => {
				return Err(SystemUpdateError::ImageDropped { name: name.to_string() }.into_report());
			}
			FlashFile::Supplied(bytes) => *bytes,
			FlashFile::Update(bytes) => bytes.as_slice(),
		};

		let xex = Xex2::parse(bytes).map_err(module_error)?;
		let image = xex.extract_basefile(bytes).map_err(module_error)?;

		Ok(Module { name: name.to_string(), xex, image: Cow::Owned(image) })
	}
}

fn has_patch_suffix(name: &str) -> bool {
	name.len() > PATCH_SUFFIX.len() && name[name.len() - PATCH_SUFFIX.len()..].eq_ignore_ascii_case(PATCH_SUFFIX)
}

/// A module rebuilt by [`FlashFiles::install`], before it joins the set.
enum Rebuilt {
	Module(PatchedModule),
	Headers { headers: Vec<u8>, machine: TargetMachine },
}

/// A module's parsed headers and loaded image.
pub struct Module<'s> {
	name: String,
	xex: Xex2,
	image: Cow<'s, [u8]>,
}

impl Module<'_> {
	pub fn xex(&self) -> &Xex2 {
		&self.xex
	}

	/// The loaded image (basefile).
	pub fn image(&self) -> &[u8] {
		&self.image
	}

	/// The resources named in the ResourceInfo header, in header order, with
	/// their bytes in the image.
	pub fn resources(&self) -> Result<Vec<(ResourceName, &[u8])>, Report<SystemUpdateError>> {
		let Some(info) = self.xex.header.resource_info() else {
			return Ok(Vec::new());
		};

		info.resources.iter().map(|entry| Ok((entry.name, self.resource_bytes(entry)?))).collect()
	}

	/// The first resource whose name equals `name` byte for byte, as
	/// `XexGetModuleSection` finds it (kernel 21256 `0x800a4290`).
	pub fn resource(&self, name: &str) -> Result<Option<&[u8]>, Report<SystemUpdateError>> {
		let Some(info) = self.xex.header.resource_info() else {
			return Ok(None);
		};

		match info.resources.iter().find(|entry| entry.name.as_bytes() == name.as_bytes()) {
			Some(entry) => Ok(Some(self.resource_bytes(entry)?)),
			None => Ok(None),
		}
	}

	fn resource_bytes(&self, entry: &xex2::opt::ResourceEntry) -> Result<&[u8], Report<SystemUpdateError>> {
		let load_address = self.xex.security_info.image_info.load_address.0;
		let range = entry
			.address
			.0
			.checked_sub(load_address)
			.map(|offset| offset as usize..offset as usize + entry.size as usize)
			.filter(|range| range.end <= self.image.len());
		let Some(range) = range else {
			return Err(SystemUpdateError::ResourceOutsideImage {
				module: self.name.clone(),
				resource: entry.name.to_string(),
				address: entry.address.0,
				size: entry.size,
			}
			.into_report());
		};

		Ok(&self.image[range])
	}
}

#[cfg(test)]
mod tests {
	use xex2::builder::Xex2Builder;
	use xex2::header::VirtualAddress;
	use xex2::opt::ResourceEntry;

	use super::*;

	const LOAD_ADDRESS: u32 = 0x8200_0000;

	fn module_with_resource() -> Vec<u8> {
		let mut image = vec![0u8; 0x1_0000];
		image[..2].copy_from_slice(b"MZ");
		image[0x2000..0x2010].copy_from_slice(b"shared resources");

		let resource = ResourceEntry {
			name: ResourceName::new("shrdres").unwrap(),
			address: VirtualAddress(LOAD_ADDRESS + 0x2000),
			size: 0x10,
		};
		Xex2Builder::new(image)
			.entry_point(VirtualAddress(LOAD_ADDRESS + 0x1000))
			.load_address(VirtualAddress(LOAD_ADDRESS))
			.resources(vec![resource])
			.build()
			.unwrap()
	}

	#[test]
	fn lookups_ignore_ascii_case() {
		let mut files = FlashFiles::new();
		files.insert("xenonclatin.xtt", FlashFile::Supplied(b"font"));

		assert_eq!(files.get("XenonCLatin.xtt").and_then(FlashFile::bytes), Some(&b"font"[..]));

		files.insert("XENONCLATIN.XTT", FlashFile::Update(b"new font".to_vec()));
		assert_eq!(files.iter().count(), 1);
		assert_eq!(files.get("xenonclatin.xtt").and_then(FlashFile::bytes), Some(&b"new font"[..]));
	}

	#[test]
	fn module_resources_are_read_from_the_loaded_image() {
		let xex = module_with_resource();
		let mut files = FlashFiles::new();
		files.insert("xam.xex", FlashFile::Supplied(&xex));

		let module = files.module("XAM.XEX").unwrap();

		assert_eq!(module.resource("shrdres").unwrap(), Some(&b"shared resources"[..]));
		assert_eq!(module.resource("SHRDRES").unwrap(), None);
		let names: Vec<String> = module.resources().unwrap().iter().map(|(name, _)| name.to_string()).collect();
		assert_eq!(names, ["shrdres"]);
	}

	#[test]
	fn patch_suffix_ignores_case_and_needs_a_stem() {
		assert!(has_patch_suffix("xam.XEXP"));
		assert!(!has_patch_suffix(".xexp"));
		assert!(!has_patch_suffix("XenonCLatin.xttp"));
	}

	fn module_with_image_flags(image_flags: xex2::opt::ImageFlags) -> Vec<u8> {
		let mut image = vec![0u8; 0x1_0000];
		image[..2].copy_from_slice(b"MZ");
		Xex2Builder::new(image)
			.entry_point(VirtualAddress(LOAD_ADDRESS + 0x1000))
			.load_address(VirtualAddress(LOAD_ADDRESS))
			.image_flags(image_flags)
			.encrypt(xex2::builder::EncryptionTarget::Devkit)
			.compress()
			.build()
			.unwrap()
	}

	#[test]
	fn installed_patch_headers_are_read_without_the_image() {
		use xex2::opt::ImageFlags;
		use xex2::writer::TargetMachine;

		let base = module_with_image_flags(ImageFlags::empty());
		let target = module_with_image_flags(ImageFlags::IMAGE_SLOT_8);
		let patch = xex2::delta::create_delta_patch(&base, &target).unwrap();
		let mut files = FlashFiles::new();
		files.insert("dash.xex", FlashFile::Supplied(&base));
		files.insert("xenonclatin.xtt", FlashFile::Supplied(b"font"));

		let applied = files.install([("DASH.xexp".to_string(), patch)]).unwrap();

		assert_eq!(applied.installed, [FlashName::new("dash.xex")]);
		assert!(applied.patches_without_base.is_empty());
		assert!(matches!(files.get("dash.xex"), Some(FlashFile::Patched { .. })));
		assert!(files.get("dash.xex").unwrap().is_xex());
		assert!(!files.get("xenonclatin.xtt").unwrap().is_xex());
		let headers = files.signed_headers("dash.xex").unwrap();
		assert_eq!(headers.machine(), TargetMachine::Devkit);
		assert_eq!(headers.xex().security_info.image_info.image_flags, ImageFlags::IMAGE_SLOT_8);
	}

	/// Cumulative updates each carry a patch from the same base module: the
	/// second patch applies to the preserved base, not to the first result.
	#[test]
	fn a_later_patch_replaces_an_earlier_one_from_the_same_base() {
		use xex2::opt::ImageFlags;

		let base = module_with_image_flags(ImageFlags::empty());
		let first = module_with_image_flags(ImageFlags::IMAGE_SLOT_8);
		let second = module_with_image_flags(ImageFlags::IMAGE_SLOT_9);
		let first_patch = xex2::delta::create_delta_patch(&base, &first).unwrap();
		let second_patch = xex2::delta::create_delta_patch(&base, &second).unwrap();
		let mut files = FlashFiles::new();
		files.insert("dash.xex", FlashFile::Supplied(&base));
		files.insert("xenonclatin.xtt", FlashFile::Supplied(b"font"));
		let image_flags = |files: &FlashFiles<'_>| {
			files.signed_headers("dash.xex").unwrap().xex().security_info.image_info.image_flags
		};

		files.install([("dash.xexp".to_string(), first_patch)]).unwrap();
		assert_eq!(image_flags(&files), ImageFlags::IMAGE_SLOT_8);
		files.install([("dash.xexp".to_string(), second_patch)]).unwrap();

		assert_eq!(image_flags(&files), ImageFlags::IMAGE_SLOT_9);
		let Some(FlashFile::Patched { base: Cow::Borrowed(kept), module }) = files.get("dash.xex") else {
			panic!("dash.xex is not a patched module over the borrowed base");
		};
		assert_eq!(kept.as_ptr(), base.as_ptr());
		let second_xex = Xex2::parse(&second).unwrap();
		assert_eq!(module.headers, second[..second_xex.header.data_offset as usize]);

		// A patch that fails to apply leaves every file as it was.
		let error = files
			.install([("xenonclatin.xtt".to_string(), b"new font".to_vec()), ("dash.xexp".to_string(), vec![0; 16])])
			.unwrap_err();
		assert!(matches!(error.current_context(), SystemUpdateError::DeltaPatch { .. }));
		assert_eq!(files.get("xenonclatin.xtt").and_then(FlashFile::bytes), Some(&b"font"[..]));
		assert_eq!(image_flags(&files), ImageFlags::IMAGE_SLOT_9);
	}
}
