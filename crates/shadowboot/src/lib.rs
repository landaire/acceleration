mod copyright;
mod layer;
mod limits;
mod loader;
mod retail;
mod sb;
mod se;

use std::fmt;
use std::ops::Range;

use sfcx::BootChain;
use sfcx::BootRegion;
use sfcx::BootStage;
use sfcx::ChainKind;
use sfcx::StageName;
use sfcx::StageRole;
use thiserror::Error;

pub use copyright::Copyright;
pub use copyright::CopyrightError;
pub use layer::BootInput;
pub use layer::Build;
pub use layer::BuildOptions;
pub use layer::LayerInputs;
pub use layer::check_input;
pub use limits::SB_SIZE_LIMIT;
pub use loader::LoaderSizeLimit;
pub use loader::LoaderSizeLimitError;
pub use se::Payload;
pub use se::SE_ALIGNMENT;

/// Why a retail chain cannot be a base: shadowboot needs an SB that loads SC and SD from the
/// image in RAM, and an SC and SD signed for it.
const RETAIL_EXPLANATION: &str = "A retail boot chain does not know how to shadowboot. A devkit boot chain is \
	required: a devkit SB, with an SC and SD signed for it. You can use whatever hypervisor/kernel you want.";

/// A package that grows past its base's boot region ends at its chain's end rounded up to this:
/// the largest sector size of the media that the devkit kernel reads a package from. It opens the
/// file without intermediate buffering (`ExpTryToBootMediaKernel`), and NtReadFile then rejects a
/// length that is not a whole number of the device's sectors (`IopReadWriteFile`): 0x200 on the
/// hard disk and the flash, 0x800 on the CD-ROM. The kernel debugger's host files have no sectors.
pub const PACKAGE_ALIGNMENT: usize = 0x800;

/// The boot region size field of the flash header. Nothing on the shadowboot path reads it; a
/// header that declares a size declares the package's, so the package parses as a base.
const BOOT_SIZE_FIELD: Range<usize> = 0x0c..0x10;

#[derive(Debug, Clone, Copy, Default)]
pub struct BootLayer<'a> {
	/// Complete encrypted stages, by the role of the base stage each replaces.
	pub stages: &'a [(StageRole, &'a [u8])],
	pub hypervisor: Option<&'a [u8]>,
	pub kernel: Option<&'a [u8]>,
	/// Recompress the base SE payload even when no component bytes change.
	pub rebuild_se: bool,
	/// Keep the console binding of the written SB, so the image boots only on the console that
	/// bound it. Otherwise the binding is cleared.
	pub bind: bool,
	/// Replace the copyright text of the flash header.
	pub copyright: Option<&'a Copyright>,
	/// Accept a retail base with a warning, for the changes that need no stage keys: whole-stage
	/// replacements and the copyright text.
	pub ignore_retail_checks: bool,
	/// The largest package that the loading kernel reads.
	pub loader_size_limit: LoaderSizeLimit,
}

impl<'a> BootLayer<'a> {
	pub fn stage(&self, role: StageRole) -> Option<&'a [u8]> {
		self.stages.iter().find_map(|(candidate, bytes)| (*candidate == role).then_some(*bytes))
	}
}

/// What happened to the console binding of the first stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
	/// The SB had a binding, which was cleared.
	Cleared,
	/// The SB had no binding, or `bind` kept it.
	Unchanged,
	/// The base is a retail chain: the binding of a retail CB is not an SB binding, and it is
	/// left as it is.
	RetailCb,
}

impl fmt::Display for Binding {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		formatter.write_str(match self {
			Self::Cleared => "cleared",
			Self::Unchanged => "unchanged",
			Self::RetailCb => "not applicable to a retail CB",
		})
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildReport {
	pub replaced_boot_stages: usize,
	pub rebuilt_se: bool,
	/// The base SD was written with a signed digest of the new SE.
	pub updated_sd_signature: bool,
	pub binding: Binding,
	pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractReport {
	pub payload: Payload,
	pub warnings: Vec<Warning>,
}

/// A failed integrity check. The image is still written: a console that does not enforce the
/// check, or that trusts another SD key, can boot it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Warning {
	/// The base SD keeps an SE digest that does not match the base SE.
	BaseSdDigest { stored: [u8; 20], computed: [u8; 20] },
	/// The base SD signature does not verify with the public key in the base SD.
	BaseSdSignature { digest: [u8; 20] },
	/// The base SD is too short to keep an SE digest or a signature where a devkit SD does.
	BaseSdTooShort { size: usize },
	/// The layer SD keeps an SE digest that does not match the written SE. The layer SD is
	/// written as supplied.
	SdDigest { stored: [u8; 20], computed: [u8; 20] },
	/// The written SD signature does not verify with the public key in the base SD.
	SdSignature { digest: [u8; 20] },
	/// The base is a retail chain, accepted because retail checks are ignored.
	RetailBase { offset: usize, name: StageName },
}

impl fmt::Display for Warning {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::BaseSdDigest { stored, computed } => write!(
				formatter,
				"base \"SD\" keeps \"SE\" digest {stored:02x?}, but the base \"SE\" has {computed:02x?}"
			),
			Self::BaseSdSignature { digest } => {
				write!(formatter, "base \"SD\" signature does not authenticate digest {digest:02x?}")
			}
			Self::BaseSdTooShort { size } => write!(
				formatter,
				"base \"SD\" of {size:#x} bytes is too short to keep an \"SE\" digest at 0x24c or a signature"
			),
			Self::SdDigest { stored, computed } => write!(
				formatter,
				"layer \"SD\" keeps \"SE\" digest {stored:02x?}, but the written \"SE\" has {computed:02x?}"
			),
			Self::SdSignature { digest } => write!(
				formatter,
				"written \"SD\" signature does not authenticate digest {digest:02x?} with the base \"SD\" key"
			),
			Self::RetailBase { offset, name } => {
				write!(formatter, "base image has retail boot stage {name} at {offset:#x}.\n{RETAIL_EXPLANATION}")
			}
		}
	}
}

/// A change that decrypts or re-encrypts the devkit key chain, which a retail chain does not
/// have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevkitOperation {
	ReplaceHypervisor,
	ReplaceKernel,
	RebuildSe,
	Extract,
}

impl fmt::Display for DevkitOperation {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		formatter.write_str(match self {
			Self::ReplaceHypervisor => "replacing the hypervisor",
			Self::ReplaceKernel => "replacing the kernel",
			Self::RebuildSe => "rebuilding \"SE\"",
			Self::Extract => "extracting the hypervisor and kernel",
		})
	}
}

#[derive(Debug, Error)]
pub enum Error {
	#[error(transparent)]
	Se(#[from] se::Error),
	#[error(transparent)]
	Sb(#[from] sb::Error),
	#[error("the package is {size:#x} bytes; the loading kernel reads at most {limit} bytes: {origin}", origin = limit.origin())]
	LoaderSizeLimit { size: usize, limit: LoaderSizeLimit },
	#[error(
		"boot stage \"SB\" is {size:#x} bytes; the 16547 and 17489 devkit hypervisors start a shadowboot only with an SB of at most {limit:#x} bytes (HvpShadowBootVerifyCb)"
	)]
	SbTooLarge { size: usize, limit: usize },
	#[error(
		"boot stages \"SB\" and \"SC\" take {size:#x} bytes of SRAM; on a shadowboot SB 14352 holds at most {limit:#x} bytes of both, from SRAM 0x11000 to 0x1c000 (SbLoadSc, POST 0xa6 and 0xa7)"
	)]
	ScPastSram { size: usize, limit: usize },
	#[error(
		"boot stage \"SD\" is {size:#x} bytes; SB 14352 loads at most {limit:#x} bytes of it (SbLoadSd, POST 0xab)"
	)]
	SdTooLarge { size: usize, limit: usize },
	#[error(
		"boot stage \"SE\" is {size:#x} bytes; SD {build} loads at most {limit:#x} bytes of it into its SE buffer at 0x280000 (SdLoadSe)"
	)]
	SeTooLarge { size: usize, limit: usize, build: u16 },
	#[error(
		"boot stage \"SE\" decompresses to {start:#x}..{end:#x}; SD {build} decompresses it from its SE buffer at {buffer:#x}, so the payload must end there (SdDecompressSe)"
	)]
	SePayloadPastBuffer { start: u64, end: u64, buffer: u64, build: u16 },
	#[error(
		"base image has retail boot stage {name} at {offset:#x}.\n{explanation}\n\nPass --ignore-retail-checks if you really want to use the retail image.",
		explanation = RETAIL_EXPLANATION
	)]
	RetailBase { offset: usize, name: StageName },
	#[error("{operation} requires a devkit boot chain, and the base has a retail one")]
	RequiresDevkitChain { operation: DevkitOperation },
	#[error("boot layer supplies boot stage {stage}, which the {kind} base chain does not have")]
	LayerStageNotInChain { stage: StageRole, kind: ChainKind },
	#[error("boot layer supplies \"SE\" together with a hypervisor or kernel replacement")]
	SeReplacementConflict,
	#[error("boot layer supplies \"SE\" and also requests rebuilding \"SE\"")]
	SeRebuildConflict,
	#[error("boot stage {stage} changes the downstream key state, so boot stage {required} must also be supplied")]
	BootStageDependency { stage: StageName, required: StageName },
	#[error("boot stage {stage} is unchanged even though {upstream} changes its body key")]
	StaleBootStage { stage: StageName, upstream: StageName },
	#[error("{component} input has size {actual:#x}; expected {expected:#x}")]
	ComponentSize { component: &'static str, expected: usize, actual: usize },
	#[error("replacement hypervisor declares size {declared:#x}; expected {expected:#x}")]
	HypervisorDeclaredSize { declared: usize, expected: usize },
	#[error("boot stage {expected} input is named {actual}")]
	BootStageMagic { expected: StageName, actual: StageName },
	#[error("boot stage {stage} is shorter than its 0x10-byte image header")]
	BootStageHeaderTruncated { stage: StageName },
	#[error("boot stage {stage} declares size {declared:#x}, but its input has size {actual:#x}")]
	BootStageSize { stage: StageName, declared: usize, actual: usize },
	#[error("boot stage sizes overflow the host address space")]
	BootChainSizeOverflow,
	#[error(
		"base boot stage {stage} ends at {end:#x} rounded up to 0x10, past the end {limit:#x} of the base boot region"
	)]
	BaseStagePastRegion { stage: StageName, end: usize, limit: usize },
	#[error(
		"replacement boot stage {stage} is {size:#x} bytes; the next stage starts at its end rounded up to 0x10, so it must end on that boundary"
	)]
	UnalignedBootStage { stage: StageName, size: usize },
	#[error(
		"replacement boot stage {actual} has another console key letter than the base's {expected}, so the chain would become another kind"
	)]
	FirstStageKindChanged { expected: StageName, actual: StageName },
	#[error(
		"replacement boot stage {stage} changes the split flag 0x0800 of the base stage, which decides whether a CB_B follows"
	)]
	SplitFlagChanged { stage: StageName },
	#[error("the compiled image does not parse as a boot chain")]
	OutputChainUnparsable {
		#[source]
		source: sfcx::ParseError,
	},
	#[error("the compiled image's boot chain is not the one the compiler placed: expected {expected}; got {actual}")]
	OutputChainMismatch { expected: ChainLayout, actual: ChainLayout },
	#[error(
		"the changed \"SE\" needs a new digest in \"SD\", but the base \"SD\" does not keep the digest of the base \"SE\" at 0x24c; supply sd.bin"
	)]
	SdKeepsNoSeDigest,
	#[error("the flash header entry point {entry:#x} is not inside the {size:#x}-byte image")]
	EntryPastImage { entry: u64, size: u64 },
	#[error("boot stage \"SB\" enters at {entry:#x}, not before the end of the {size:#x}-byte image")]
	SbEntryPastImage { entry: u64, size: u64 },
	#[error("boot stage \"SB\" ends at {end:#x}, not before the end of the {size:#x}-byte image")]
	SbEndPastImage { end: u64, size: u64 },
	#[error("the boot chain starts at {entry:#x}, inside the copyright text of the flash header")]
	CopyrightOverlapsChain { entry: usize },
	#[error(
		"boot stage \"SE\" (build {build}) has a zero nonce and is not an encrypted hypervisor and kernel payload; it is likely stored unencrypted, as XeLL stores its loader"
	)]
	UnencryptedSe {
		build: u16,
		#[source]
		source: se::Error,
	},
}

/// Compiles `region` with `layer` into a package. The package is the base's boot region with the
/// chain of the layer written over the base chain. A chain that ends past the boot region grows
/// the package to its end rounded up to [`PACKAGE_ALIGNMENT`], and a flash header that declares
/// the boot region's size declares the package's. The package must stay within what the
/// code that loads and starts it accepts: the loading kernel's [`LoaderSizeLimit`], the
/// hypervisor's checks of the image and SB, and the stage limits of SB and SD.
pub fn compile(region: &BootRegion<'_>, layer: &BootLayer<'_>) -> Result<Build, Error> {
	let (mut image, report, layout) = match region.chain() {
		BootChain::Devkit { .. } => apply_boot_layer(region, *layer)?,
		BootChain::Retail { .. } if layer.ignore_retail_checks => retail::apply_layer(region, layer)?,
		BootChain::Retail { .. } => return Err(retail_base(region)),
	};
	if let Some(copyright) = layer.copyright {
		let entry = region.boot_chain_offset().get();
		if entry < sfcx::boot::FLASH_HEADER_SIZE {
			return Err(Error::CopyrightOverlapsChain { entry });
		}
		copyright.write(&mut image);
	}
	let limit = layer.loader_size_limit;
	if image.len() > limit.get() {
		return Err(Error::LoaderSizeLimit { size: image.len(), limit });
	}
	if region.header().declared_boot_size().is_some() {
		let size = u32::try_from(image.len()).map_err(|_| Error::BootChainSizeOverflow)?;
		image[BOOT_SIZE_FIELD].copy_from_slice(&size.to_be_bytes());
	}
	check_loadable(&image)?;

	verify_chain(&image, &layout)?;

	Ok(Build { image, report, layout })
}

/// The package of `region` with `pieces`, each stage followed by the bytes up to the next, written
/// from the chain offset over the base chain, which ends at `base_end`. Bytes of the base chain
/// past the new chain become zero. A chain that ends past the boot region grows the package to its
/// end rounded up to [`PACKAGE_ALIGNMENT`].
fn write_chain(region: &BootRegion<'_>, base_end: usize, pieces: &[&[u8]]) -> Result<Vec<u8>, Error> {
	let chain_offset = region.boot_chain_offset().get();
	let end = pieces
		.iter()
		.try_fold(chain_offset, |offset, piece| offset.checked_add(piece.len()))
		.ok_or(Error::BootChainSizeOverflow)?;
	let base = region.bytes();
	let size = if end <= base.len() { base.len() } else { end.next_multiple_of(PACKAGE_ALIGNMENT) };
	let mut image = Vec::with_capacity(size);
	image.extend_from_slice(base);
	image.resize(size, 0);
	image[chain_offset..base_end.max(end)].fill(0);
	let mut offset = chain_offset;
	for piece in pieces {
		image[offset..offset + piece.len()].copy_from_slice(piece);
		offset += piece.len();
	}

	Ok(image)
}

/// The finished image must parse to the chain the compiler placed, so that no stage is
/// dispatched under another role than intended.
fn verify_chain(output: &[u8], planned: &ChainLayout) -> Result<(), Error> {
	let compiled = BootRegion::parse(output).map_err(|source| Error::OutputChainUnparsable { source })?;
	let actual = ChainLayout::of(&compiled);
	if actual != *planned {
		return Err(Error::OutputChainMismatch { expected: planned.clone(), actual });
	}

	Ok(())
}

/// Where a stage of a chain lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageLayout {
	pub role: StageRole,
	pub offset: usize,
	pub size: usize,
}

/// The stages of a chain in flash order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLayout(pub Vec<StageLayout>);

impl ChainLayout {
	/// The layout of the chain of `region`.
	pub fn of(region: &BootRegion<'_>) -> Self {
		let stages = region.chain().stages();
		Self(
			stages
				.map(|(role, stage)| StageLayout { role, offset: stage.offset().get(), size: stage.size().get() })
				.collect(),
		)
	}

	/// The layout of `pieces` written from `chain_offset`: each stage of `roles` followed by
	/// the bytes up to the next stage.
	fn planned(chain_offset: usize, roles: &[StageRole], pieces: &[&[u8]]) -> Self {
		let mut offset = chain_offset;
		let mut stages = Vec::with_capacity(roles.len());
		for (role, pair) in roles.iter().zip(pieces.chunks(2)) {
			stages.push(StageLayout { role: *role, offset, size: pair[0].len() });
			offset += pair.iter().map(|piece| piece.len()).sum::<usize>();
		}

		Self(stages)
	}
}

impl fmt::Display for ChainLayout {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		for (index, stage) in self.0.iter().enumerate() {
			let separator = if index == 0 { "" } else { ", " };
			write!(formatter, "{separator}{} at {:#x} ({:#x} bytes)", stage.role, stage.offset, stage.size)?;
		}

		Ok(())
	}
}

/// Checks what `HvpShadowBootStart` checks before it verifies SB (openxbox
/// hv/src/shadowboot/shadowboot.s, around lines 168-184): the entry point lies inside the
/// image, and SB's entry point and end lie strictly before the image end. The size it checks
/// against is the file size that the kernel passes (kernel/src/init/init.c, around line 392);
/// the header's boot size field is never read on this path.
fn check_loadable(image: &[u8]) -> Result<(), Error> {
	let word = |at: usize| u32::from_be_bytes(image[at..at + 4].try_into().expect("a u32 field")) as u64;
	let size = image.len() as u64;
	let entry = word(0x08);
	if entry >= size {
		return Err(Error::EntryPastImage { entry, size });
	}
	let sb = entry as usize;
	let sb_entry = entry + word(sb + 0x08);
	if sb_entry >= size {
		return Err(Error::SbEntryPastImage { entry: sb_entry, size });
	}
	let sb_end = entry + word(sb + 0x0c);
	if sb_end >= size {
		return Err(Error::SbEndPastImage { end: sb_end, size });
	}

	Ok(())
}

/// Whether the encrypted SB stage `sb` carries a console binding, so that it boots only on the
/// console that bound it.
pub fn sb_is_bound(sb: &[u8]) -> Result<bool, Error> {
	Ok(sb::is_bound(sb)?)
}

/// The decompressed SE payload of `region`. A retail chain has none that can be extracted: it is
/// rejected, or with `ignore_retail_checks` reported as needing a devkit chain.
pub fn payload(region: &BootRegion<'_>, ignore_retail_checks: bool) -> Result<ExtractReport, Error> {
	if ignore_retail_checks && region.chain().kind() == ChainKind::Retail {
		return Err(Error::RequiresDevkitChain { operation: DevkitOperation::Extract });
	}
	let [_, sc_stage, sd_stage, se_stage] = devkit_stages(region)?;
	let sc = region.boot_stage_data(&sc_stage);
	let sd = region.boot_stage_data(&sd_stage);
	let se = region.boot_stage_data(&se_stage);
	let base = check_base_sd(region, &se_stage, sc, sd, se)?;
	let payload = se::decode(sc, sd, se).map_err(|source| {
		// XeLL stores SE unencrypted, with a zero nonce, as code rather than a payload.
		let nonce = &se[se::NONCE_OFFSET..se::NONCE_OFFSET + se::NONCE_SIZE];
		if nonce.iter().all(|byte| *byte == 0) {
			Error::UnencryptedSe { build: se_stage.build().get(), source }
		} else {
			Error::Se(source)
		}
	})?;

	Ok(ExtractReport { payload, warnings: base.warnings })
}

/// The SB, SC, SD and SE stages of a devkit base. A retail chain cannot be a base.
fn devkit_stages(region: &BootRegion<'_>) -> Result<[BootStage; 4], Error> {
	match *region.chain() {
		BootChain::Devkit { sb, sc, sd, se } => Ok([sb, sc, sd, se]),
		BootChain::Retail { .. } => Err(retail_base(region)),
	}
}

/// The error for a retail base, naming its first stage.
fn retail_base(region: &BootRegion<'_>) -> Error {
	let (_, first) = region.chain().stages().next().expect("a chain has stages");
	Error::RetailBase { offset: first.offset().get(), name: first.name() }
}

/// The bytes of `region` that follow `stage` up to its end rounded up to 16 bytes, where the
/// next stage starts. After SE they are the SE padding.
fn base_padding<'a>(region: &BootRegion<'a>, stage: &BootStage) -> Result<&'a [u8], Error> {
	let end = stage.offset().get() + stage.size().get();
	let aligned = stage.aligned_end();

	region.bytes().get(end..aligned).ok_or(Error::BaseStagePastRegion {
		stage: stage.name(),
		end: aligned,
		limit: region.bytes().len(),
	})
}

/// What the base SD keeps of the base SE.
struct BaseSd {
	warnings: Vec<Warning>,
	/// The base SD keeps the digest of the base SE at the offset where the compiler writes it.
	keeps_digest: bool,
}

/// Compares the SE digest that the base SD keeps with the base SE and checks the base SD
/// signature. A custom SD that is too short to keep the digest is reported, not rejected.
fn check_base_sd(
	region: &BootRegion<'_>,
	se_stage: &BootStage,
	sc: &[u8],
	sd: &[u8],
	se: &[u8],
) -> Result<BaseSd, Error> {
	let computed = se::digest(sc, sd, se, base_padding(region, se_stage)?)?;
	let stored = match se::sd_se_digest(sc, sd) {
		Ok(stored) => stored,
		Err(se::Error::SdTooShort { size }) => {
			return Ok(BaseSd { warnings: vec![Warning::BaseSdTooShort { size }], keeps_digest: false });
		}
		Err(error) => return Err(error.into()),
	};
	let mut warnings = Vec::new();
	if stored != computed {
		warnings.push(Warning::BaseSdDigest { stored, computed });
	}
	if !se::sd_signature_verifies(sc, sd, sc, sd)? {
		warnings.push(Warning::BaseSdSignature { digest: se::sd_signature_digest(sc, sd)? });
	}

	Ok(BaseSd { warnings, keeps_digest: stored == computed })
}

/// Applies `layer` to the devkit chain of `region`: the package, what was done, and where the
/// stages lie.
fn apply_boot_layer(
	region: &BootRegion<'_>,
	layer: BootLayer<'_>,
) -> Result<(Vec<u8>, BuildReport, ChainLayout), Error> {
	let base_stages = devkit_stages(region)?;
	let base_sb = region.boot_stage_data(&base_stages[0]);
	let base_sc = region.boot_stage_data(&base_stages[1]);
	let base_sd = region.boot_stage_data(&base_stages[2]);
	let base_se = region.boot_stage_data(&base_stages[3]);
	let chain_offset = region.boot_chain_offset().get();
	for (role, _) in layer.stages {
		if !matches!(role, StageRole::Sb | StageRole::Sc | StageRole::Sd | StageRole::Se) {
			return Err(Error::LayerStageNotInChain { stage: *role, kind: ChainKind::Devkit });
		}
	}
	let layer_se = layer.stage(StageRole::Se);

	if layer_se.is_some() && (layer.hypervisor.is_some() || layer.kernel.is_some()) {
		return Err(Error::SeReplacementConflict);
	}
	if layer_se.is_some() && layer.rebuild_se {
		return Err(Error::SeRebuildConflict);
	}

	let sb = layer.stage(StageRole::Sb).unwrap_or(base_sb);
	let sc = layer.stage(StageRole::Sc).unwrap_or(base_sc);
	let layer_sd = layer.stage(StageRole::Sd);
	let sd = layer_sd.unwrap_or(base_sd);
	for (stage, base) in [sb, sc, sd].iter().zip(&base_stages) {
		validate_boot_stage(base.name(), stage)?;
	}
	limits::check_loaders(sb, sc, sd)?;
	if let Some(se) = layer_se {
		validate_boot_stage(base_stages[3].name(), se)?;
		limits::check_se(sd, se)?;
	}

	// Each stage starts at the end of the one before it rounded up to 16 bytes, and the
	// hypervisor authenticates SB over that rounded length. A stage the layer leaves alone keeps
	// the base bytes up to there; a replaced stage must end on the boundary itself.
	let mut paddings: [&[u8]; 3] = [&[]; 3];
	for (index, (stage, base)) in [sb, sc, sd].into_iter().zip([base_sb, base_sc, base_sd]).enumerate() {
		paddings[index] = if stage == base {
			base_padding(region, &base_stages[index])?
		} else if stage.len().is_multiple_of(SE_ALIGNMENT) {
			&[]
		} else {
			return Err(Error::UnalignedBootStage { stage: base_stages[index].name(), size: stage.len() });
		};
	}

	// A bound SB halts on every console but the one that bound it.
	let unbound_sb = if !layer.bind && sb::is_bound(sb)? { Some(sb::unbound(sb)?) } else { None };
	let sb = unbound_sb.as_deref().unwrap_or(sb);
	let base_sd_check = check_base_sd(region, &base_stages[3], base_sc, base_sd, base_se)?;
	let mut warnings = base_sd_check.warnings;

	let base_sc_state = se::sc_key_state(base_sc)?;
	let sc_state = se::sc_key_state(sc)?;
	if sc_state != base_sc_state {
		if layer_sd.is_none() {
			return Err(Error::BootStageDependency { stage: StageName::SC, required: StageName::SD });
		}
		if sd == base_sd {
			return Err(Error::StaleBootStage { stage: StageName::SD, upstream: StageName::SC });
		}
	}
	let se_key_changed = se::sd_key_state(sc, sd)? != se::sd_key_state(base_sc, base_sd)?;

	let mut rebuilt_se = None;
	let se = if let Some(se) = layer_se {
		drop(se::decode(sc, sd, se)?);
		se
	} else if layer.hypervisor.is_some() || layer.kernel.is_some() || se_key_changed || layer.rebuild_se {
		let base_payload = se::decode(base_sc, base_sd, base_se)?;
		if let Some(hypervisor) = layer.hypervisor {
			validate_component_size("hypervisor", base_payload.hypervisor().len(), hypervisor.len())?;
		}
		if let Some(kernel) = layer.kernel {
			validate_component_size("kernel", base_payload.kernel().len(), kernel.len())?;
		}
		let payload_changed = layer.hypervisor.is_some_and(|hypervisor| hypervisor != base_payload.hypervisor())
			|| layer.kernel.is_some_and(|kernel| kernel != base_payload.kernel());

		if payload_changed || se_key_changed || layer.rebuild_se {
			let hypervisor_size = base_payload.hypervisor().len();
			let mut bytes = base_payload.into_bytes();
			if let Some(hypervisor) = layer.hypervisor {
				bytes[..hypervisor_size].copy_from_slice(hypervisor);
			}
			if let Some(kernel) = layer.kernel {
				bytes[hypervisor_size..].copy_from_slice(kernel);
			}
			let payload = Payload::parse(bytes)?;
			if payload.hypervisor().len() != hypervisor_size {
				return Err(Error::HypervisorDeclaredSize {
					declared: payload.hypervisor().len(),
					expected: hypervisor_size,
				});
			}
			rebuilt_se = Some(se::encode(sc, sd, base_se, &payload)?);
			rebuilt_se.as_deref().expect("rebuilt SE assigned")
		} else {
			base_se
		}
	} else {
		base_se
	};
	validate_boot_stage(base_stages[3].name(), se)?;
	limits::check_se(sd, se)?;
	if se != base_se {
		limits::check_payload(sd, se::output_range(sc, sd, se)?)?;
	}

	// Flash holds SE up to its aligned end; the base keeps its own bytes there.
	let padding = if se == base_se && !se_key_changed {
		base_padding(region, &base_stages[3])?.to_vec()
	} else {
		se::padding(sc, sd, se)?
	};

	// SD authenticates the SE digest. A layer SD must already authenticate it. A changed SE
	// updates and signs the base SD, which must keep the digest of the base SE; an unchanged SE
	// leaves the base SD as it is.
	let se_changed = se != base_se || se_key_changed;
	let mut updated_sd = None;
	if layer_sd.is_some() {
		let digest = se::digest(sc, sd, se, &padding)?;
		let stored = se::sd_se_digest(sc, sd)?;
		if stored != digest {
			warnings.push(Warning::SdDigest { stored, computed: digest });
		}
	} else if se_changed {
		if !base_sd_check.keeps_digest {
			return Err(Error::SdKeepsNoSeDigest);
		}
		let digest = se::digest(sc, sd, se, &padding)?;
		updated_sd = Some(se::with_authenticated_sd_se_digest(sc, sd, &digest)?);
	}
	let sd = updated_sd.as_deref().unwrap_or(sd);
	// An unchanged SD was checked with the base.
	if sd != base_sd && !se::sd_signature_verifies(sc, sd, base_sc, base_sd)? {
		warnings.push(Warning::SdSignature { digest: se::sd_signature_digest(sc, sd)? });
	}

	let pieces = [sb, paddings[0], sc, paddings[1], sd, paddings[2], se, padding.as_slice()];
	let replaced = layer.stages.len() + usize::from(rebuilt_se.is_some());
	let image = if replaced != 0 || updated_sd.is_some() {
		write_chain(region, base_stages[3].aligned_end(), &pieces)?
	} else {
		let mut image = region.bytes().to_vec();
		if unbound_sb.is_some() {
			// Only the binding changes; every other byte stays where it is.
			let binding = chain_offset + sb::BINDING.start..chain_offset + sb::BINDING.end;
			image[binding].copy_from_slice(&sb[sb::BINDING]);
		}
		image
	};

	let roles = [StageRole::Sb, StageRole::Sc, StageRole::Sd, StageRole::Se];
	let report = BuildReport {
		replaced_boot_stages: replaced,
		rebuilt_se: rebuilt_se.is_some(),
		updated_sd_signature: updated_sd.is_some(),
		binding: if unbound_sb.is_some() { Binding::Cleared } else { Binding::Unchanged },
		warnings,
	};

	Ok((image, report, ChainLayout::planned(chain_offset, &roles, &pieces)))
}

/// Checks a stage input against the base stage it replaces, named `stage`: the same name, and a
/// declared size that is the input's size. Names are never rewritten, since the next stage's
/// digest and the signatures cover them.
fn validate_boot_stage(stage: StageName, bytes: &[u8]) -> Result<(), Error> {
	if bytes.len() < 0x10 {
		return Err(Error::BootStageHeaderTruncated { stage });
	}
	let actual = StageName::new([bytes[0], bytes[1]]);
	if actual != stage {
		return Err(Error::BootStageMagic { expected: stage, actual });
	}
	let declared = u32::from_be_bytes(bytes[0x0c..0x10].try_into().expect("fixed stage size field")) as usize;
	if declared != bytes.len() {
		return Err(Error::BootStageSize { stage, declared, actual: bytes.len() });
	}
	Ok(())
}

fn validate_component_size(component: &'static str, expected: usize, actual: usize) -> Result<(), Error> {
	if expected != actual {
		return Err(Error::ComponentSize { component, expected, actual });
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use std::fs::File;

	use memmap2::Mmap;
	use sfcx::FlashImage;
	use sfcx::FormatSelection;
	use sfcx::IntegrityPolicy;
	use sfcx::io::SliceSource;

	use super::*;

	/// A retail base, whose chain starts with "CB", is rejected before anything is compiled, and
	/// its payload cannot be extracted.
	#[test]
	fn retail_base_is_rejected() {
		let base = retail_region();
		let region = BootRegion::parse(&base).unwrap();
		let error = compile(&region, &BootLayer::default()).unwrap_err();
		insta::assert_snapshot!(error.to_string());
		assert!(matches!(payload(&region, false), Err(Error::RetailBase { offset: 0x8000, name: StageName::CB })));
		assert!(matches!(
			payload(&region, true),
			Err(Error::RequiresDevkitChain { operation: DevkitOperation::Extract })
		));
	}

	/// With retail checks ignored, a retail base is copied with a warning, whole stages of its
	/// own roles replace those of the base in place, and the copyright text applies. The CB
	/// binding is left alone.
	#[test]
	fn ignored_retail_checks_allow_whole_stage_replacements() {
		let base = retail_region();
		let region = BootRegion::parse(&base).unwrap();
		let empty = BootLayer { ignore_retail_checks: true, ..BootLayer::default() };
		let Build { image: output, report, .. } = compile(&region, &empty).unwrap();
		assert!(output == base);
		assert_eq!(report.binding, Binding::RetailCb);
		assert_eq!(report.warnings, [Warning::RetailBase { offset: 0x8000, name: StageName::CB }]);
		insta::assert_snapshot!(report.warnings[0].to_string());

		let cd = region.chain().stage(StageRole::Cd).unwrap();
		let mut new_cd = region.boot_stage_data(&cd).to_vec();
		new_cd[0x100..].fill(0x77);
		let copyright: Copyright = "retail".parse().unwrap();
		let stages = [(StageRole::Cd, new_cd.as_slice())];
		let layer = BootLayer { stages: &stages, copyright: Some(&copyright), ..empty };
		let Build { image: output, report, .. } = compile(&region, &layer).unwrap();
		assert_eq!(report.replaced_boot_stages, 1);
		let cd_range = cd.offset().get()..cd.offset().get() + cd.size().get();
		assert!(output[cd_range.clone()] == new_cd[..]);
		assert!(output[0x80..cd_range.start] == base[0x80..cd_range.start]);
		assert!(output[cd_range.end..] == base[cd_range.end..]);
		assert_eq!(&output[0x10..0x17], b"retail\0");
	}

	/// With retail checks ignored, whatever needs the devkit key chain, a stage of another
	/// role, a stage of the wrong loader, and an unaligned replacement are still rejected.
	#[test]
	fn ignored_retail_checks_reject_devkit_changes() {
		let base = retail_region();
		let region = BootRegion::parse(&base).unwrap();
		let retail = BootLayer { ignore_retail_checks: true, ..BootLayer::default() };
		let compile_with = |layer: BootLayer<'_>| compile(&region, &layer).unwrap_err();

		let hypervisor = [0u8; 0x10];
		let errors = [
			compile_with(BootLayer { hypervisor: Some(&hypervisor), ..retail }),
			compile_with(BootLayer { kernel: Some(&hypervisor), ..retail }),
			compile_with(BootLayer { rebuild_se: true, ..retail }),
		];
		let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
		insta::assert_snapshot!(messages.join("\n"));

		let sd = stage(*b"SD", 0, 0x400);
		let error = compile_with(BootLayer { stages: &[(StageRole::Sd, &sd)], ..retail });
		assert!(matches!(error, Error::LayerStageNotInChain { stage: StageRole::Sd, kind: ChainKind::Retail }));
		let wrong = stage(*b"CD", 0, 0x400);
		let error = compile_with(BootLayer { stages: &[(StageRole::CbB, &wrong)], ..retail });
		assert!(matches!(error, Error::BootStageMagic { expected: StageName::CB, actual: StageName::CD }));
		let ce = stage(*b"CE", 0, 0x408);
		let error = compile_with(BootLayer { stages: &[(StageRole::Ce, &ce)], ..retail });
		assert!(matches!(error, Error::UnalignedBootStage { stage: StageName::CE, size: 0x408 }));
	}

	/// A replacement CB_A must keep the retail console key letter and the base's split flag;
	/// either change would make the later stages parse under other roles.
	#[test]
	fn ignored_retail_checks_keep_the_chain_shape() {
		let base = retail_region();
		let region = BootRegion::parse(&base).unwrap();
		let cb_a = region.boot_stage_data(&region.chain().stage(StageRole::CbA).unwrap());
		let retail = BootLayer { ignore_retail_checks: true, ..BootLayer::default() };

		let mut unsplit = cb_a.to_vec();
		unsplit[6..8].copy_from_slice(&0u16.to_be_bytes());
		let error = compile(&region, &BootLayer { stages: &[(StageRole::CbA, &unsplit)], ..retail });
		assert!(matches!(error, Err(Error::SplitFlagChanged { stage: StageName::CB })));

		let mut devkit = cb_a.to_vec();
		devkit[0] = b'S';
		let error = compile(&region, &BootLayer { stages: &[(StageRole::CbA, &devkit)], ..retail });
		assert!(matches!(error, Err(Error::FirstStageKindChanged { expected: StageName::CB, actual: StageName::SB })));

		let mut same_shape = cb_a.to_vec();
		same_shape[0x200] ^= 0xff;
		let output = compile(&region, &BootLayer { stages: &[(StageRole::CbA, &same_shape)], ..retail }).unwrap().image;
		let compiled = BootRegion::parse(&output).unwrap();
		assert_eq!(ChainLayout::of(&compiled), ChainLayout::of(&region));
	}

	/// The compiled image is reparsed: a chain other than the planned one, or no chain at all,
	/// is an error.
	#[test]
	fn compiled_chain_must_match_the_plan() {
		let base = retail_region();
		let region = BootRegion::parse(&base).unwrap();
		let planned = ChainLayout::of(&region);
		assert!(verify_chain(&base, &planned).is_ok());

		let mut other = planned.clone();
		other.0[1].role = StageRole::Cd;
		let error = verify_chain(&base, &other).unwrap_err();
		insta::assert_snapshot!(error.to_string());

		let mut broken = base.clone();
		broken[0x8000] = b'X';
		assert!(matches!(verify_chain(&broken, &planned), Err(Error::OutputChainUnparsable { .. })));
	}

	/// A retail flash header and a chain of CB_A, CB_B, CD and CE from 0x8000. CE is not a whole
	/// number of 16-byte blocks; the bytes after it are 0xee.
	fn retail_region() -> Vec<u8> {
		let mut base = vec![0u8; 0xa000];
		base[..2].copy_from_slice(&[0xff, 0x4f]);
		base[8..12].copy_from_slice(&0x8000u32.to_be_bytes());
		base[12..16].copy_from_slice(&0xa000u32.to_be_bytes());
		let stages =
			[stage(*b"CB", 0x0800, 0x400), stage(*b"CB", 0, 0x400), stage(*b"CD", 0, 0x400), stage(*b"CE", 0, 0x404)];
		let mut offset = 0x8000;
		for stage in stages {
			base[offset..offset + stage.len()].copy_from_slice(&stage);
			let end = offset + stage.len();
			offset = end.next_multiple_of(16);
			base[end..offset].fill(0xee);
		}
		base
	}

	/// A stage named `name` with `flags`, `size` bytes long, filled with a pattern, entered at
	/// 0x20.
	fn stage(name: [u8; 2], flags: u16, size: usize) -> Vec<u8> {
		let mut stage: Vec<u8> = (0..size).map(|index| index as u8).collect();
		stage[..2].copy_from_slice(&name);
		stage[6..8].copy_from_slice(&flags.to_be_bytes());
		stage[0x08..0x0c].copy_from_slice(&0x20u32.to_be_bytes());
		stage[0x0c..0x10].copy_from_slice(&(size as u32).to_be_bytes());
		stage
	}

	/// A compact ROM: the chain right after the 0x80-byte flash header, no SMC, and no declared
	/// boot size, so the boot region is the whole image. Its SD does not keep the SE digest:
	/// an empty layer reproduces the image with a warning, and a changed SE cannot be placed.
	#[test]
	fn compact_rom_with_custom_sd_compiles_unchanged() {
		let rom = compact_rom();
		let region = BootRegion::parse(&rom).unwrap();
		assert_eq!(region.bytes().len(), rom.len());
		assert_eq!(region.smc(), Ok(None));
		let Build { image: output, report, .. } = compile(&region, &BootLayer::default()).unwrap();
		assert!(output == rom);
		assert!(
			report.binding == Binding::Unchanged && !report.updated_sd_signature && report.replaced_boot_stages == 0
		);
		assert!(matches!(report.warnings.as_slice(), [Warning::BaseSdDigest { .. }, Warning::BaseSdSignature { .. }]));
		assert!(payload(&region, false).is_ok());

		// The encoder reproduces the base SE, so only a changed kernel changes SE.
		let rebuild = BootLayer { rebuild_se: true, ..BootLayer::default() };
		assert!(!compile(&region, &rebuild).unwrap().report.updated_sd_signature);
		let kernel = vec![0x5a; 0x7000];
		let changed = BootLayer { kernel: Some(&kernel), ..BootLayer::default() };
		let error = compile(&region, &changed).unwrap_err();
		assert!(matches!(error, Error::SdKeepsNoSeDigest));
	}

	/// Inputs collected in memory under their layer file names compile through the base opened
	/// as the CLI opens it to the image the CLI writes for the same layer directory and options.
	/// A file supplied again replaces the first.
	#[test]
	fn layer_inputs_compile_like_the_cli() {
		let rom = rom([0x100, 0x100, 0x300], true);
		let image = FlashImage::open(&SliceSource(&rom), rom.len() as u64, FormatSelection::Auto).unwrap();
		let image = image.resolve(IntegrityPolicy::Deny).unwrap();
		let region = image.boot_region();
		let stages = devkit_stages(&region).unwrap();
		let sc = region.boot_stage_data(&stages[1]).to_vec();
		let copyright: Copyright = "layer".parse().unwrap();

		let cli_stages = [(StageRole::Sc, sc.as_slice())];
		let cli_layer = BootLayer { stages: &cli_stages, copyright: Some(&copyright), ..BootLayer::default() };
		let expected = compile(&region, &cli_layer).unwrap();

		let mut inputs = LayerInputs::new();
		let sc_file = BootInput::from_file_name("sc.bin").unwrap();
		inputs.insert(sc_file, vec![0u8; 0x100]);
		assert!(inputs.insert(sc_file, sc).is_some());
		let options = BuildOptions { copyright: Some(copyright), ..BuildOptions::default() };
		let build = inputs.build(&region, &options).unwrap();
		assert!(build.image == expected.image);
		assert_eq!(build.report, expected.report);
		assert_eq!(build.report.binding, Binding::Cleared);
		assert_eq!(build.layout, ChainLayout::of(&BootRegion::parse(&expected.image).unwrap()));
	}

	#[test]
	fn layer_file_names_name_their_inputs() {
		let names = [
			("sb.bin", Some(BootInput::Stage(StageRole::Sb))),
			("se.bin", Some(BootInput::Stage(StageRole::Se))),
			("cb_a.bin", Some(BootInput::Stage(StageRole::CbA))),
			("hypervisor.bin", Some(BootInput::Hypervisor)),
			("xboxkrnl.exe", Some(BootInput::Kernel)),
			("SB.bin", None),
			("sb", None),
			("kernel.bin", None),
		];
		for (name, input) in names {
			assert_eq!(BootInput::from_file_name(name), input, "{name}");
		}
		assert_eq!(BootInput::Stage(StageRole::CbB).file_name(), "cb_b.bin");
	}

	/// Each input is checked on its own against the base as the compiler checks it.
	#[test]
	fn inputs_are_checked_against_the_base() {
		let rom = compact_rom();
		let region = BootRegion::parse(&rom).unwrap();
		let report = payload(&region, false).unwrap();
		let sc = region.boot_stage_data(&devkit_stages(&region).unwrap()[1]);
		let check = |input: BootInput, bytes: &[u8]| check_input(&region, Some(&report.payload), input, bytes);

		assert!(check(BootInput::Stage(StageRole::Sc), sc).is_ok());
		assert!(matches!(
			check(BootInput::Stage(StageRole::Sb), sc),
			Err(Error::BootStageMagic { expected: StageName::SB, actual: StageName::SC })
		));
		assert!(matches!(
			check(BootInput::Stage(StageRole::Sc), &stage(*b"SC", 0, 0x108)),
			Err(Error::UnalignedBootStage { stage: StageName::SC, size: 0x108 })
		));
		assert!(matches!(
			check(BootInput::Stage(StageRole::Cd), sc),
			Err(Error::LayerStageNotInChain { stage: StageRole::Cd, kind: ChainKind::Devkit })
		));
		assert!(check(BootInput::Kernel, report.payload.kernel()).is_ok());
		assert!(matches!(check(BootInput::Kernel, &[0; 0x10]), Err(Error::ComponentSize { component: "kernel", .. })));
		let mut hypervisor = report.payload.hypervisor().to_vec();
		hypervisor[0x0c..0x10].copy_from_slice(&0x800u32.to_be_bytes());
		assert!(matches!(
			check(BootInput::Hypervisor, &hypervisor),
			Err(Error::HypervisorDeclaredSize { declared: 0x800, expected: 0x1000 })
		));

		let retail = retail_region();
		let retail = BootRegion::parse(&retail).unwrap();
		assert!(matches!(
			check_input(&retail, None, BootInput::Kernel, &[0; 0x10]),
			Err(Error::RequiresDevkitChain { operation: DevkitOperation::ReplaceKernel })
		));
	}

	/// The copyright text replaces 0x10..0x60 of the flash header, NUL-terminated and zero
	/// filled, and leaves the word at 0x60 and every other byte as they were.
	#[test]
	fn copyright_replaces_the_header_text() {
		let mut rom = compact_rom();
		rom[0x10..0x60].fill(b'x');
		rom[0x60..0x64].copy_from_slice(&0x4000u32.to_be_bytes());
		let region = BootRegion::parse(&rom).unwrap();
		let copyright: Copyright = "\u{a9} 2026 Shadowboot".parse().unwrap();
		let output =
			compile(&region, &BootLayer { copyright: Some(&copyright), ..BootLayer::default() }).unwrap().image;
		assert!(output[0x80..] == rom[0x80..]);
		let lines: Vec<String> = output[..0x80]
			.chunks(16)
			.enumerate()
			.map(|(index, line)| {
				let bytes: Vec<String> = line.iter().map(|byte| format!("{byte:02x}")).collect();
				format!("{:#04x}: {}", index * 16, bytes.join(" "))
			})
			.collect();
		insta::assert_snapshot!(lines.join("\n"));
	}

	/// The conditions the hypervisor checks before it verifies SB.
	#[test]
	fn image_must_hold_the_entry_point_and_sb() {
		let image = |size: usize, entry: u32, sb_entry: u32, sb_size: u32| {
			let mut image = vec![0u8; size];
			image[0x08..0x0c].copy_from_slice(&entry.to_be_bytes());
			let sb = entry as usize;
			if sb + 0x10 <= size {
				image[sb + 0x08..sb + 0x0c].copy_from_slice(&sb_entry.to_be_bytes());
				image[sb + 0x0c..sb + 0x10].copy_from_slice(&sb_size.to_be_bytes());
			}
			image
		};

		assert!(check_loadable(&image(0x1000, 0x80, 0x3c0, 0x400)).is_ok());
		let errors = [
			check_loadable(&image(0x1000, 0x1000, 0x3c0, 0x400)).unwrap_err(),
			check_loadable(&image(0x1000, 0x80, 0xf80, 0x400)).unwrap_err(),
			check_loadable(&image(0x1000, 0x80, 0x3c0, 0xf80)).unwrap_err(),
		];
		insta::assert_snapshot!(errors.map(|error| error.to_string()).join("\n"));
	}

	/// Runs against a devkit image of any build named by `SHADOWBOOT_BASE_IMAGE` and the
	/// hypervisor and kernel of that build named by `SHADOWBOOT_REFERENCE_HYPERVISOR` and
	/// `SHADOWBOOT_REFERENCE_KERNEL`, such as a build 17489 flash and the hypervisor and kernel
	/// files of the matching XDK. The extracted payload is those files, and the SD keeps the
	/// digest of SE and is signed.
	#[test]
	#[ignore = "requires SHADOWBOOT_BASE_IMAGE, SHADOWBOOT_REFERENCE_HYPERVISOR and SHADOWBOOT_REFERENCE_KERNEL"]
	fn extracted_payload_matches_reference_files() {
		let base = image("SHADOWBOOT_BASE_IMAGE");
		let region = BootRegion::parse(&base).unwrap();

		let extracted = payload(&region, false).unwrap();
		assert_eq!(extracted.warnings, []);
		assert!(extracted.payload.hypervisor() == &image("SHADOWBOOT_REFERENCE_HYPERVISOR")[..]);
		assert!(extracted.payload.kernel() == &image("SHADOWBOOT_REFERENCE_KERNEL")[..]);
	}

	/// An SE with a zero nonce that does not decode names what it likely is.
	#[test]
	fn unencrypted_se_fails_extraction() {
		let mut rom = compact_rom();
		let region = BootRegion::parse(&rom).unwrap();
		let se = devkit_stages(&region).unwrap()[3];
		let start = se.offset().get();
		rom[start + 0x10..start + se.size().get()].fill(0);
		let region = BootRegion::parse(&rom).unwrap();

		let error = payload(&region, false).unwrap_err();
		assert!(matches!(error, Error::UnencryptedSe { build: 1337, .. }));
		assert!(compile(&region, &BootLayer::default()).unwrap().image == rom);
	}

	/// Runs against a bound devkit image named by `SHADOWBOOT_BASE_IMAGE`, such as a 60 MiB
	/// devkit flash or a ROM cut from one. With `bind`, unchanged layers reproduce it.
	#[test]
	#[ignore = "requires SHADOWBOOT_BASE_IMAGE"]
	fn unchanged_layers_reproduce_base_boot_region() {
		let base = image("SHADOWBOOT_BASE_IMAGE");
		let region = BootRegion::parse(&base).unwrap();
		let size = region.bytes().len();
		let stages = devkit_stages(&region).unwrap();
		let stage = |index: usize| region.boot_stage_data(&stages[index]);
		let payload = se::decode(stage(1), stage(2), stage(3)).unwrap();
		let all_stages = [
			(StageRole::Sb, stage(0)),
			(StageRole::Sc, stage(1)),
			(StageRole::Sd, stage(2)),
			(StageRole::Se, stage(3)),
		];

		let layers = [
			BootLayer::default(),
			BootLayer { stages: &all_stages, ..BootLayer::default() },
			BootLayer {
				hypervisor: Some(payload.hypervisor()),
				kernel: Some(payload.kernel()),
				..BootLayer::default()
			},
		];
		for layer in &layers {
			let Build { image: output, report, .. } = compile(&region, &BootLayer { bind: true, ..*layer }).unwrap();
			assert_eq!(report.warnings, []);
			assert!(report.binding == Binding::Unchanged);
			assert_eq!(output.len(), size);
			assert!(output == base[..size]);
		}
	}

	/// Runs against a bound devkit image named by `SHADOWBOOT_BASE_IMAGE` and the unbound
	/// RGLoader ROM named by `SHADOWBOOT_UNBOUND_IMAGE`. By default the SB binding is cleared:
	/// the SB plaintext changes only at 0x20..0x40, which becomes zero, and then matches the
	/// RGLoader SB apart from the nonce. Every other byte, SC, SD and SE included, stays.
	#[test]
	#[ignore = "requires SHADOWBOOT_BASE_IMAGE and SHADOWBOOT_UNBOUND_IMAGE"]
	fn bound_sb_is_unbound_by_default() {
		let base = image("SHADOWBOOT_BASE_IMAGE");
		let region = BootRegion::parse(&base).unwrap();
		let sb_stage = devkit_stages(&region).unwrap()[0];
		let sb_range = sb_stage.offset().get()..sb_stage.offset().get() + sb_stage.size().get();
		let Build { image: output, report, .. } = compile(&region, &BootLayer::default()).unwrap();
		assert!(report.binding == Binding::Cleared);
		assert_eq!(report.warnings, []);
		let before = sb::plaintext(&base[sb_range.clone()]);
		let after = sb::plaintext(&output[sb_range.clone()]);
		assert!(after[0x20..0x40].iter().all(|byte| *byte == 0));
		assert!(before[0x20..0x40].iter().any(|byte| *byte != 0));
		assert_eq!(before[..0x20], after[..0x20]);
		assert!(before[0x40..] == after[0x40..]);
		assert!(output[..sb_range.start] == base[..sb_range.start]);
		assert!(output[sb_range.end..] == base[sb_range.end..output.len()]);

		let rgloader = image("SHADOWBOOT_UNBOUND_IMAGE");
		let rgloader_region = BootRegion::parse(&rgloader).unwrap();
		let rgloader_sb = rgloader_region.boot_stage_data(&devkit_stages(&rgloader_region).unwrap()[0]);
		let rgloader_plaintext = sb::plaintext(rgloader_sb);
		assert_eq!(after[..0x10], rgloader_plaintext[..0x10]);
		assert!(after[0x20..] == rgloader_plaintext[0x20..]);
	}

	/// Runs against the shadowboot ROMs named by `SHADOWBOOT_UNBOUND_IMAGE` (RGLoader),
	/// `SHADOWBOOT_FREEBOOT_IMAGE` and `SHADOWBOOT_XELL_IMAGE`. Their SBs are unbound, so an
	/// empty layer reproduces each byte for byte. The freeboot SE decodes to a hypervisor and
	/// kernel; the XeLL SE is unencrypted code.
	#[test]
	#[ignore = "requires SHADOWBOOT_UNBOUND_IMAGE, SHADOWBOOT_FREEBOOT_IMAGE and SHADOWBOOT_XELL_IMAGE"]
	fn unbound_roms_compile_unchanged() {
		for variable in ["SHADOWBOOT_UNBOUND_IMAGE", "SHADOWBOOT_FREEBOOT_IMAGE", "SHADOWBOOT_XELL_IMAGE"] {
			let rom = image(variable);
			let region = BootRegion::parse(&rom).unwrap();
			let Build { image: output, report, .. } = compile(&region, &BootLayer::default()).unwrap();
			assert!(report.binding == Binding::Unchanged, "{variable}");
			assert!(output == rom[..], "{variable}");

			let extracted = payload(&region, false);
			match variable {
				"SHADOWBOOT_XELL_IMAGE" => assert!(matches!(extracted, Err(Error::UnencryptedSe { build: 1337, .. }))),
				_ => assert!(extracted.is_ok(), "{variable}"),
			}
		}
	}

	/// Runs against a private 60 MiB devkit flash capture named by `SHADOWBOOT_BASE_IMAGE`. A
	/// recompressed SE and a changed kernel each decompress to their payload, and the compiled
	/// SD authenticates the new SE digest. The compiled boot region is a base image itself.
	#[test]
	#[ignore = "requires SHADOWBOOT_BASE_IMAGE"]
	fn rebuilt_se_round_trips_with_authenticated_sd() {
		let base = image("SHADOWBOOT_BASE_IMAGE");
		let region = BootRegion::parse(&base).unwrap();
		let stages = devkit_stages(&region).unwrap();
		let stage = |index: usize| region.boot_stage_data(&stages[index]);
		let stock = payload(&region, false).unwrap().payload;

		let recompressed = se::encode(stage(1), stage(2), stage(3), &stock).unwrap();
		assert_ne!(recompressed.as_slice(), stage(3));
		let mut kernel = stock.kernel().to_vec();
		kernel[0x1000] ^= 0xff;
		let changed = Payload::parse([stock.hypervisor(), kernel.as_slice()].concat()).unwrap();

		let cases = [
			(BootLayer { rebuild_se: true, ..BootLayer::default() }, &stock),
			(BootLayer { stages: &[(StageRole::Se, &recompressed)], ..BootLayer::default() }, &stock),
			(BootLayer { kernel: Some(&kernel), ..BootLayer::default() }, &changed),
		];
		let conflict = BootLayer { stages: &[(StageRole::Se, stage(3))], rebuild_se: true, ..BootLayer::default() };
		assert!(matches!(compile(&region, &conflict), Err(Error::SeRebuildConflict)));
		for (layer, expected) in &cases {
			let Build { image: output, report, .. } = compile(&region, layer).unwrap();
			assert!(report.updated_sd_signature);
			assert_eq!(report.warnings, []);
			let compiled = BootRegion::parse(&output).unwrap();
			let extracted = payload(&compiled, false).unwrap();
			assert_eq!(extracted.warnings, []);
			assert!(extracted.payload == **expected);
			assert!(compiled.boot_stage_data(&devkit_stages(&compiled).unwrap()[1]) == stage(1));
		}
	}

	/// Runs against a private 60 MiB devkit flash capture named by `SHADOWBOOT_BASE_IMAGE`. An SD
	/// whose signature does not verify is written with a warning, reported once.
	#[test]
	#[ignore = "requires SHADOWBOOT_BASE_IMAGE"]
	fn unverified_sd_signature_warns() {
		let base = image("SHADOWBOOT_BASE_IMAGE");
		let region = BootRegion::parse(&base).unwrap();
		let sd_stage = devkit_stages(&region).unwrap()[2];
		// RC4 flips the plaintext byte under a flipped ciphertext byte. 0x300 is signed and is
		// not the SE digest.
		let flipped = sd_stage.offset().get() + 0x300;
		let mut sd = region.boot_stage_data(&sd_stage).to_vec();
		sd[0x300] ^= 0x01;
		let layer = BootLayer { stages: &[(StageRole::Sd, &sd)], ..BootLayer::default() };
		let Build { image: output, report, .. } = compile(&region, &layer).unwrap();
		assert!(matches!(report.warnings.as_slice(), [Warning::SdSignature { .. }]));
		assert!(output[flipped] != base[flipped]);

		let mut tampered = region.bytes().to_vec();
		tampered[flipped] ^= 0x01;
		let tampered = BootRegion::parse(&tampered).unwrap();
		assert!(matches!(payload(&tampered, false).unwrap().warnings.as_slice(), [Warning::BaseSdSignature { .. }]));
		let report = compile(&tampered, &BootLayer::default()).unwrap().report;
		assert!(matches!(report.warnings.as_slice(), [Warning::BaseSdSignature { .. }]));
	}

	/// Runs against a private 60 MiB devkit flash capture named by `SHADOWBOOT_BASE_IMAGE`. An SD
	/// that keeps another SE digest is reported, not rejected. A base SD with a wrong digest is
	/// written unchanged when SE is unchanged, and a changed SE cannot be authenticated by it.
	#[test]
	#[ignore = "requires SHADOWBOOT_BASE_IMAGE"]
	fn mismatched_sd_digest_warns() {
		const SD_SE_DIGEST: usize = 0x24c;

		let base = image("SHADOWBOOT_BASE_IMAGE");
		let region = BootRegion::parse(&base).unwrap();
		let sd_stage = devkit_stages(&region).unwrap()[2];
		let flipped = sd_stage.offset().get() + SD_SE_DIGEST;
		let mut sd = region.boot_stage_data(&sd_stage).to_vec();
		sd[SD_SE_DIGEST] ^= 0x01;
		let layer = BootLayer { stages: &[(StageRole::Sd, &sd)], ..BootLayer::default() };
		let report = compile(&region, &layer).unwrap().report;
		assert!(matches!(report.warnings.as_slice(), [Warning::SdDigest { .. }, Warning::SdSignature { .. }]));

		let mut tampered = region.bytes().to_vec();
		tampered[flipped] ^= 0x01;
		let tampered_region = BootRegion::parse(&tampered).unwrap();
		let extracted = payload(&tampered_region, false).unwrap();
		assert!(matches!(
			extracted.warnings.as_slice(),
			[Warning::BaseSdDigest { .. }, Warning::BaseSdSignature { .. }]
		));
		let bind = BootLayer { bind: true, ..BootLayer::default() };
		let Build { image: output, report, .. } = compile(&tampered_region, &bind).unwrap();
		assert!(!report.updated_sd_signature);
		assert!(matches!(report.warnings.as_slice(), [Warning::BaseSdDigest { .. }, Warning::BaseSdSignature { .. }]));
		assert!(output == tampered);
		let rebuild = BootLayer { rebuild_se: true, ..BootLayer::default() };
		assert!(matches!(compile(&tampered_region, &rebuild), Err(Error::SdKeepsNoSeDigest)));
	}

	/// Stages whose sizes are not multiples of 16 keep their places and the bytes after them:
	/// unbinding changes only the binding, and the compiled chain still parses. A replacement
	/// stage that does not end on the boundary is rejected.
	#[test]
	fn unaligned_stages_keep_their_places() {
		let rom = rom([0x104, 0x108, 0x30c], true);
		let region = BootRegion::parse(&rom).unwrap();
		let offsets: Vec<usize> = devkit_stages(&region).unwrap().iter().map(|stage| stage.offset().get()).collect();
		assert_eq!(offsets[..3], [0x80, 0x190, 0x2a0]);
		let Build { image: output, report, .. } = compile(&region, &BootLayer::default()).unwrap();
		assert!(report.binding == Binding::Cleared);
		assert!(output[..0xa0] == rom[..0xa0]);
		assert!(output[0xc0..] == rom[0xc0..]);
		let compiled = BootRegion::parse(&output).unwrap();
		assert!(!sb::is_bound(compiled.boot_stage_data(&devkit_stages(&compiled).unwrap()[0])).unwrap());

		let sb_stage = devkit_stages(&region).unwrap()[0];
		let same = [(StageRole::Sb, region.boot_stage_data(&sb_stage))];
		let same_sb = BootLayer { stages: &same, bind: true, ..BootLayer::default() };
		assert!(compile(&region, &same_sb).unwrap().image == rom);

		let sc_stage = devkit_stages(&region).unwrap()[1];
		let mut sc = region.boot_stage_data(&sc_stage).to_vec();
		sc[0x100] ^= 0x01;
		let layer = BootLayer { stages: &[(StageRole::Sc, &sc)], ..BootLayer::default() };
		let error = compile(&region, &layer).unwrap_err();
		assert!(matches!(error, Error::UnalignedBootStage { stage: StageName::SC, size: 0x108 }));
	}

	/// A chain that ends past the boot region that the base declares grows the package. A base
	/// declaring 0xd0000 bytes, whose chain ends at 0xd25b0 with a larger SC, packages to the
	/// chain's end rounded up to 0x800, and the flash header declares that size. The package
	/// parses with the chain the compiler placed and gives back the base payload. A base that
	/// declares no size grows the same way and keeps declaring none.
	#[test]
	fn chain_past_the_boot_region_grows_the_package() {
		const GROWTH: usize = 0x2600;
		let sizes = [0x100, 0x100, 0x300];
		let probe = chain_rom(0x80, sizes, false, 1337);
		let probe = BootRegion::parse(&probe).unwrap();
		let chain = devkit_stages(&probe).unwrap()[3].aligned_end() - 0x80;
		let entry = 0xd25b0 - GROWTH - chain;
		let mut base = chain_rom(entry, sizes, false, 1337);
		base.resize(0xd0000, 0);
		base[BOOT_SIZE_FIELD].copy_from_slice(&0xd0000u32.to_be_bytes());
		let region = BootRegion::parse(&base).unwrap();
		let stock = payload(&region, false).unwrap().payload;
		let base_sc = region.boot_stage_data(&devkit_stages(&region).unwrap()[1]);
		let mut sc = [base_sc, &[0; GROWTH]].concat();
		let size = sc.len() as u32;
		sc[0x0c..0x10].copy_from_slice(&size.to_be_bytes());
		let stages = [(StageRole::Sc, sc.as_slice())];
		let layer = BootLayer { stages: &stages, ..BootLayer::default() };

		let build = compile(&region, &layer).unwrap();
		assert_eq!(build.image.len(), 0xd2800);
		assert_eq!(build.image[BOOT_SIZE_FIELD], 0xd2800u32.to_be_bytes());
		let compiled = BootRegion::parse(&build.image).unwrap();
		let se = devkit_stages(&compiled).unwrap()[3];
		assert_eq!(se.aligned_end(), 0xd25b0);
		assert_eq!(ChainLayout::of(&compiled), build.layout);
		assert!(compiled.boot_stage_data(&devkit_stages(&compiled).unwrap()[1]) == sc);
		assert!(build.image[0xd25b0..].iter().all(|byte| *byte == 0));
		assert!(payload(&compiled, false).unwrap().payload == stock);

		let compact = compact_rom();
		let region = BootRegion::parse(&compact).unwrap();
		let base_sc = region.boot_stage_data(&devkit_stages(&region).unwrap()[1]);
		let mut sc = [base_sc, &[0; 0x1000]].concat();
		let size = sc.len() as u32;
		sc[0x0c..0x10].copy_from_slice(&size.to_be_bytes());
		let stages = [(StageRole::Sc, sc.as_slice())];
		let build = compile(&region, &BootLayer { stages: &stages, ..BootLayer::default() }).unwrap();
		assert!(build.image.len() > compact.len() && build.image.len().is_multiple_of(PACKAGE_ALIGNMENT));
		assert_eq!(build.image[BOOT_SIZE_FIELD], [0; 4]);
		assert!(payload(&BootRegion::parse(&build.image).unwrap(), false).is_ok());
	}

	/// The package is at most what the 16547 and 17489 devkit kernels read, 0x801000 bytes,
	/// unless another limit is given. The limit parses as hexadecimal with a `0x` prefix or as
	/// decimal.
	#[test]
	fn loader_size_limit_bounds_the_package() {
		let base = |size: usize| {
			let mut base = chain_rom(0x80, [0x100, 0x100, 0x300], false, 1337);
			base.resize(size, 0);
			base[BOOT_SIZE_FIELD].copy_from_slice(&(size as u32).to_be_bytes());
			base
		};
		let largest = base(0x80_1000);
		let region = BootRegion::parse(&largest).unwrap();
		assert_eq!(compile(&region, &BootLayer::default()).unwrap().image.len(), 0x80_1000);

		let larger = base(0x80_1800);
		let region = BootRegion::parse(&larger).unwrap();
		let error = compile(&region, &BootLayer::default()).unwrap_err();
		assert!(matches!(error, Error::LoaderSizeLimit { size: 0x80_1800, limit: LoaderSizeLimit::DEVKIT_KERNEL }));
		assert_eq!(
			error.to_string(),
			"the package is 0x801800 bytes; the loading kernel reads at most 0x801000 bytes: the 16547 and 17489 devkit kernels allocate the file in physical pages 0x1000 through 0x1800 (ExpTryToBootMediaKernel)"
		);
		let limit: LoaderSizeLimit = "0x802000".parse().unwrap();
		assert_eq!(limit, "8396800".parse().unwrap());
		assert!(compile(&region, &BootLayer { loader_size_limit: limit, ..BootLayer::default() }).is_ok());
		assert!("8 MiB".parse::<LoaderSizeLimit>().is_err());
	}

	/// SB is at most what the hypervisor verifies before it starts a shadowboot. SB 14352 holds
	/// SB and SC in SRAM from 0x11000 to 0x1c000 and loads an SD of at most 0x10000 bytes.
	#[test]
	fn stages_stay_within_what_sb_loads() {
		let rom = compact_rom();
		let region = BootRegion::parse(&rom).unwrap();
		let compile_stage = |role: StageRole, bytes: &[u8]| {
			compile(&region, &BootLayer { stages: &[(role, bytes)], ..BootLayer::default() }).unwrap_err()
		};

		let error = compile_stage(StageRole::Sb, &stage(*b"SB", 0, 0xac10));
		assert!(matches!(error, Error::SbTooLarge { size: 0xac10, limit: 0xac00 }));
		let error = compile_stage(StageRole::Sc, &stage(*b"SC", 0, 0xaf10));
		assert!(matches!(error, Error::ScPastSram { size: 0xb010, limit: 0xb000 }));
		let error = compile_stage(StageRole::Sc, &stage(*b"SC", 0, 0xaf00));
		assert!(!matches!(error, Error::ScPastSram { .. }));
		let error = compile_stage(StageRole::Sd, &stage(*b"SD", 0, 0x1_0010));
		assert!(matches!(error, Error::SdTooLarge { size: 0x1_0010, limit: 0x1_0000 }));
		let messages = [
			compile_stage(StageRole::Sb, &stage(*b"SB", 0, 0xac10)),
			compile_stage(StageRole::Sc, &stage(*b"SC", 0, 0xaf10)),
			compile_stage(StageRole::Sd, &stage(*b"SD", 0, 0x1_0010)),
		];
		insta::assert_snapshot!(messages.map(|error| error.to_string()).join("\n"));
	}

	/// SD 17489 loads an SE of at most 0xf0000 bytes and decompresses it from its SE buffer at
	/// 0x280000, so the payload must end there.
	#[test]
	fn se_stays_within_what_sd_loads() {
		let rom = chain_rom(0x80, [0x100, 0x100, 0x300], false, 17489);
		let region = BootRegion::parse(&rom).unwrap();
		let [_, sc, sd, base_se] = devkit_stages(&region).unwrap().map(|stage| region.boot_stage_data(&stage));
		let compile_se = |se: &[u8]| {
			compile(&region, &BootLayer { stages: &[(StageRole::Se, se)], ..BootLayer::default() }).unwrap_err()
		};

		let error = compile_se(&stage(*b"SE", 0, 0xf_0010));
		assert!(matches!(error, Error::SeTooLarge { size: 0xf_0010, limit: 0xf_0000, build: 17489 }));
		assert!(!matches!(compile_se(&stage(*b"SE", 0, 0xf_0000)), Error::SeTooLarge { .. }));

		// RC4 is a stream cipher: flipping ciphertext bits flips the plaintext destination.
		let stock = payload(&region, false).unwrap().payload;
		let at = |destination: u64| {
			let mut moved = se::encode(sc, sd, base_se, &stock).unwrap();
			for (byte, flip) in moved[0x20..0x28].iter_mut().zip(destination.to_be_bytes()) {
				*byte ^= flip;
			}
			moved
		};
		let error = compile_se(&at(0x27_c000));
		assert!(matches!(
			error,
			Error::SePayloadPastBuffer { start: 0x27_c000, end: 0x28_4000, buffer: 0x28_0000, build: 17489 }
		));
		assert!(matches!(compile_se(&at(0x27_8000)), Error::SdKeepsNoSeDigest));
		let messages = [compile_se(&stage(*b"SE", 0, 0xf_0010)), error];
		insta::assert_snapshot!(messages.map(|error| error.to_string()).join("\n"));
	}

	/// A flash header of 0x80 bytes without boot size or SMC, then SB, SC, SD and SE. SD is
	/// 0x300 bytes and keeps a zero SE digest; SE holds a small payload.
	fn compact_rom() -> Vec<u8> {
		rom([0x100, 0x100, 0x300], false)
	}

	/// A compact ROM with SB, SC and SD of `sizes`. Each stage starts at the end of the one
	/// before it rounded up to 16 bytes; the bytes in between are 0xee. A bound SB keeps a
	/// binding.
	fn rom(sizes: [usize; 3], bound: bool) -> Vec<u8> {
		chain_rom(0x80, sizes, bound, 1337)
	}

	/// A flash header without boot size or SMC and a chain from `entry` of SB 14352, SC 17489 and
	/// SD `sd_build` of `sizes`, then SE with a 0x8000-byte payload, up to a multiple of 0x1000.
	fn chain_rom(entry: usize, sizes: [usize; 3], bound: bool, sd_build: u16) -> Vec<u8> {
		let stage = |name: [u8; 2], build: u16, size: usize, nonce: u8| {
			let mut stage = vec![0u8; size];
			stage[..2].copy_from_slice(&name);
			stage[2..4].copy_from_slice(&build.to_be_bytes());
			stage[0x0c..0x10].copy_from_slice(&(size as u32).to_be_bytes());
			stage[0x10..0x20].fill(nonce);
			stage
		};
		let sb = stage(*b"SB", 14352, sizes[0], 0x11);
		let sb = if bound { sb } else { sb::unbound(&sb).unwrap() };
		let sc = stage(*b"SC", 17489, sizes[1], 0x22);
		let sd = stage(*b"SD", sd_build, sizes[2], 0x33);
		let mut bytes = vec![0u8; 0x8000];
		bytes[se::HYPERVISOR_SIZE_FIELD].copy_from_slice(&0x1000u32.to_be_bytes());
		let payload = Payload::parse(bytes).unwrap();
		let se = se::encode(&sc, &sd, &stage(*b"SE", 1337, 0x30, 0x44), &payload).unwrap();
		let se = [se.as_slice(), &se::padding(&sc, &sd, &se).unwrap()].concat();

		let mut rom = vec![0u8; entry];
		rom[..2].copy_from_slice(&[0xff, 0x4f]);
		rom[2..4].copy_from_slice(&1337u16.to_be_bytes());
		rom[8..12].copy_from_slice(&(entry as u32).to_be_bytes());
		for stage in [sb, sc, sd] {
			rom.extend_from_slice(&stage);
			rom.resize(rom.len().next_multiple_of(16), 0xee);
		}
		rom.extend_from_slice(&se);
		rom.resize(rom.len().next_multiple_of(0x1000), 0);
		rom
	}

	fn image(variable: &str) -> Mmap {
		let path = std::env::var_os(variable).unwrap_or_else(|| panic!("{variable} is set"));
		let file = File::open(path).unwrap();
		unsafe { Mmap::map(&file) }.unwrap()
	}
}
