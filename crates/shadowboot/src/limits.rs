//! What the code that starts a shadowboot accepts of the stages of a devkit chain. A package may
//! grow past its base's boot region; these are the limits that remain. The hypervisor's limit
//! applies to every SB. The limits of SB and SD belong to their code, so they apply to the
//! builds whose code establishes them.

use std::ops::Range;

use crate::Error;
use crate::SE_ALIGNMENT;

/// The largest SB that `HvpShadowBootVerifyCb` of the 16547 and 17489 devkit hypervisors
/// verifies (`Size - 0x10 > 0xabf0` fails, `0x320b8` in both).
pub const SB_SIZE_LIMIT: usize = 0xac00;

/// The SB build whose limits are established (SB 14352, the SB of the 16547 and 17489 devkit
/// flashes and of the XDK recovery images).
const SB_14352: u16 = 14352;
/// On a shadow boot `HvpShadowBootStart` copies SB to SRAM `0x11000`, and SbLoadSc of SB 14352
/// (`0x194c`) copies SC behind SB rounded up to 16 bytes and halts with POST `0xa6` or `0xa7`
/// unless SC ends by SRAM `0x1c000`.
const SB_14352_SB_SC_SPACE: usize = 0x1_c000 - 0x1_1000;
/// SbLoadSd of SB 14352 halts with POST `0xab` on an SD larger than its 64 KiB area
/// (`HV_BOOT_LOADER_MAX_SIZE`).
const SB_14352_SD_SIZE_LIMIT: usize = 0x1_0000;

/// The SD builds whose limits are established: SD 16547, 17489 and 21256 are one program.
const SD_BUILDS: [u16; 3] = [16547, 17489, 21256];
/// SdLoadSe copies SE into its SE buffer at `0x280000` and halts on an SE larger than this, which
/// fills the buffer up to the LZX decoder memory at `0x370000`.
const SD_SE_SIZE_LIMIT: usize = 0xf_0000;
/// SdDecompressSe decompresses SE from the SE buffer at `0x280000` to the address that SE names,
/// so the payload must end where the buffer starts.
const SD_SE_BUFFER: u64 = 0x28_0000;

/// The build field of a stage header.
fn build(stage: &[u8]) -> u16 {
	u16::from_be_bytes([stage[2], stage[3]])
}

/// Checks SB against the hypervisor that starts the shadowboot, and SC and SD against SB.
pub(crate) fn check_loaders(sb: &[u8], sc: &[u8], sd: &[u8]) -> Result<(), Error> {
	if sb.len() > SB_SIZE_LIMIT {
		return Err(Error::SbTooLarge { size: sb.len(), limit: SB_SIZE_LIMIT });
	}
	if build(sb) == SB_14352 {
		let size = sb.len().next_multiple_of(SE_ALIGNMENT) + sc.len();
		if size > SB_14352_SB_SC_SPACE {
			return Err(Error::ScPastSram { size, limit: SB_14352_SB_SC_SPACE });
		}
		if sd.len() > SB_14352_SD_SIZE_LIMIT {
			return Err(Error::SdTooLarge { size: sd.len(), limit: SB_14352_SD_SIZE_LIMIT });
		}
	}

	Ok(())
}

/// Checks the size of SE against SD.
pub(crate) fn check_se(sd: &[u8], se: &[u8]) -> Result<(), Error> {
	let build = build(sd);
	if SD_BUILDS.contains(&build) && se.len() > SD_SE_SIZE_LIMIT {
		return Err(Error::SeTooLarge { size: se.len(), limit: SD_SE_SIZE_LIMIT, build });
	}

	Ok(())
}

/// Checks where SE decompresses, `output`, against SD.
pub(crate) fn check_payload(sd: &[u8], output: Range<u64>) -> Result<(), Error> {
	let build = build(sd);
	if SD_BUILDS.contains(&build) && output.end > SD_SE_BUFFER {
		return Err(Error::SePayloadPastBuffer { start: output.start, end: output.end, buffer: SD_SE_BUFFER, build });
	}

	Ok(())
}
