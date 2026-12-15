use anyhow::{Context, Result, bail};
use log::warn;
use uefi::ResultExt;
use uefi::boot::ScopedProtocol;
use uefi::proto::tcg::PcrIndex;
use uefi::proto::tcg::v2::{PcrEventInputs, Tcg};
use uefi_raw::Status;
use uefi_raw::protocol::tcg::EventType;
use uefi_raw::protocol::tcg::v2::{Tcg2HashLogExtendEventFlags, Tcg2Protocol, Tcg2Version};

/// TPM2 command header tag indicating no authorization sessions (`TPM_ST_NO_SESSIONS`).
const TPM2_ST_NO_SESSIONS: u16 = 0x8001;
/// TPM2 command code for `TPM2_PCR_Read` (`TPM_CC_PCR_Read`).
const TPM2_CC_PCR_READ: u32 = 0x0000_017E;
/// TPM2 algorithm identifier for SHA-256 (`TPM_ALG_SHA256`).
const TPM2_ALG_SHA256: u16 = 0x000B;
/// Byte length of a SHA-256 digest.
const SHA256_DIGEST_LEN: usize = 32;
/// Fixed byte length of a single-bank `TPM2_PCR_Read` command block.
const TPM2_PCR_READ_CMD_LEN: usize = 20;
/// Maximum supported PCR index addressable in a 3-byte `pcrSelect` bitmap (PCRs 0..=23).
const MAX_PCR_INDEX: u32 = 23;

/// Represents the platform TPM.
pub struct PlatformTpm;

/// Represents an open TPM handle.
pub struct TpmProtocolHandle {
    /// The version of the TPM protocol.
    version: Tcg2Version,
    /// The protocol itself.
    protocol: ScopedProtocol<Tcg>,
}

impl TpmProtocolHandle {
    /// Construct a new [TpmProtocolHandle] from the `version` and `protocol`.
    pub fn new(version: Tcg2Version, protocol: ScopedProtocol<Tcg>) -> Self {
        Self { version, protocol }
    }

    /// Access the version provided by the tcg2 protocol.
    pub fn version(&self) -> Tcg2Version {
        self.version
    }

    /// Access the protocol interface for tcg2.
    pub fn protocol(&mut self) -> &mut ScopedProtocol<Tcg> {
        &mut self.protocol
    }
}

impl PlatformTpm {
    /// The PCR for measuring the bootloader configuration into.
    pub const PCR_BOOT_LOADER_CONFIG: PcrIndex = PcrIndex(5);

    /// The PCR for measuring the dom0 initrd payload into.
    pub const PCR_INITRD: PcrIndex = PcrIndex(9);

    /// The PCR for measuring the dom0 kernel payload into.
    pub const PCR_KERNEL: PcrIndex = PcrIndex(11);

    /// The PCR for measuring kernel command line and xen options into.
    pub const PCR_KERNEL_PARAMETERS: PcrIndex = PcrIndex(12);

    /// Acquire access to the TPM protocol handle, if possible.
    /// Returns None if TPM is not available.
    fn protocol() -> Result<Option<TpmProtocolHandle>> {
        // Attempt to acquire the TCG2 protocol handle. If it's not available, return None.
        let Some(handle) = crate::handle::find_handle(&Tcg2Protocol::GUID)
            .context("unable to determine tpm presence")?
        else {
            return Ok(None);
        };

        // Open the TCG2 protocol via GetProtocol so we do not disconnect firmware or other
        // consumers holding a reference to the platform TPM protocol.
        let mut protocol =
            crate::handle::open_shared::<Tcg>(handle).context("unable to open tcg2 protocol")?;

        // Acquire the capabilities of the TPM.
        let capability = protocol
            .get_capability()
            .context("unable to get tcg2 boot service capability")?;

        // If the TPM is not present, return None.
        if !capability.tpm_present() {
            return Ok(None);
        }

        // If the TPM is present, we need to determine the version of the TPM.
        let version = capability.protocol_version;

        // We have a TPM, so return the protocol version and the protocol handle.
        Ok(Some(TpmProtocolHandle::new(version, protocol)))
    }

    /// Determines whether the platform TPM is present.
    pub fn present() -> Result<bool> {
        Ok(PlatformTpm::protocol()?.is_some())
    }

    /// Determine the bitmap of active PCR banks on the TPM (`EFI_TCG2_BOOT_HASH_ALG_*`).
    /// If no TPM is available, this will return zero.
    pub fn active_pcr_banks() -> Result<u32> {
        // Acquire access to the TPM protocol handle.
        let Some(mut handle) = PlatformTpm::protocol()? else {
            return Ok(0);
        };

        // Check if the TPM supports `GetActivePcrBanks`, and if it doesn't return zero.
        if (handle.version().major < 1)
            || (handle.version().major == 1 && (handle.version().minor < 1))
        {
            return Ok(0);
        }

        // The safe wrapper for this function will decode the bitmap.
        // Strictly speaking, it's not future-proof to re-encode that, but in practice it will work.
        let banks = handle
            .protocol()
            .get_active_pcr_banks()
            .context("unable to get active pcr banks")?;

        // Return the bitmap of active PCR banks.
        Ok(banks.bits())
    }

    /// Reads the current SHA-256 digest of `pcr_index` directly from the TPM via `TPM2_PCR_Read`.
    ///
    /// Returns `Ok(None)` if no TPM is present.
    pub fn read_pcr_sha256(pcr_index: PcrIndex) -> Result<Option<[u8; SHA256_DIGEST_LEN]>> {
        const {
            assert!(TPM2_PCR_READ_CMD_LEN == 10 + 4 + 2 + 1 + 3);
            assert!(SHA256_DIGEST_LEN == 32);
        }

        if pcr_index.0 > MAX_PCR_INDEX {
            bail!(
                "PCR index {} exceeds 24-PCR selection bitmap (0..={})",
                pcr_index.0,
                MAX_PCR_INDEX
            );
        }

        let Some(mut handle) = PlatformTpm::protocol()? else {
            return Ok(None);
        };

        let mut pcr_select = [0u8; 3];
        pcr_select[(pcr_index.0 / 8) as usize] = 1u8 << (pcr_index.0 % 8);

        let mut cmd = [0u8; TPM2_PCR_READ_CMD_LEN];
        cmd[0..2].copy_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
        cmd[2..6].copy_from_slice(&(TPM2_PCR_READ_CMD_LEN as u32).to_be_bytes());
        cmd[6..10].copy_from_slice(&TPM2_CC_PCR_READ.to_be_bytes());
        // TPML_PCR_SELECTION: count = 1, hash = SHA-256, sizeofSelect = 3, pcrSelect[3]
        cmd[10..14].copy_from_slice(&1u32.to_be_bytes());
        cmd[14..16].copy_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
        cmd[16] = 3;
        cmd[17..20].copy_from_slice(&pcr_select);

        let mut resp = [0u8; 128];
        handle
            .protocol()
            .submit_command(&cmd, &mut resp)
            .context("unable to submit TPM2_PCR_Read command")?;

        let resp_size = u32::from_be_bytes([resp[2], resp[3], resp[4], resp[5]]) as usize;
        let resp_code = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
        if resp_code != 0 {
            bail!("TPM2_PCR_Read returned error code 0x{:08x}", resp_code);
        }
        if resp_size > resp.len() || resp_size < 18 {
            bail!("TPM2_PCR_Read returned invalid response size {}", resp_size);
        }

        // Skip 10-byte header + 4-byte pcrUpdateCounter.
        let mut cursor = 14usize;
        let sel_count = u32::from_be_bytes([
            resp[cursor],
            resp[cursor + 1],
            resp[cursor + 2],
            resp[cursor + 3],
        ]) as usize;
        cursor += 4;
        for _ in 0..sel_count {
            if cursor + 3 > resp_size {
                bail!("truncated TPML_PCR_SELECTION in TPM2_PCR_Read response");
            }
            let sizeof_select = resp[cursor + 2] as usize;
            cursor += 3 + sizeof_select;
        }

        if cursor + 6 > resp_size {
            bail!("truncated TPML_DIGEST header in TPM2_PCR_Read response");
        }
        let digest_count = u32::from_be_bytes([
            resp[cursor],
            resp[cursor + 1],
            resp[cursor + 2],
            resp[cursor + 3],
        ]);
        cursor += 4;
        if digest_count == 0 {
            bail!(
                "TPM2_PCR_Read returned no SHA-256 digest for PCR {}",
                pcr_index.0
            );
        }

        let digest_len = u16::from_be_bytes([resp[cursor], resp[cursor + 1]]) as usize;
        cursor += 2;
        if digest_len != SHA256_DIGEST_LEN || cursor + digest_len > resp_size {
            bail!(
                "unexpected SHA-256 digest length {} in TPM2_PCR_Read response",
                digest_len
            );
        }

        let mut digest = [0u8; SHA256_DIGEST_LEN];
        digest.copy_from_slice(&resp[cursor..cursor + SHA256_DIGEST_LEN]);
        Ok(Some(digest))
    }

    /// Log an event into the TPM pcr `pcr_index` with `buffer` as data. The `description`
    /// is used to describe what the event is.
    ///
    /// If a TPM is not available, this will do nothing.
    pub fn log_event(pcr_index: PcrIndex, buffer: &[u8], description: &str) -> Result<()> {
        // Acquire access to the TPM protocol handle.
        let Some(mut handle) = PlatformTpm::protocol()? else {
            return Ok(());
        };

        // Construct an event input for the TPM.
        let event = PcrEventInputs::new_in_box(pcr_index, EventType::IPL, description.as_bytes())
            .discard_errdata()
            .context("unable to construct pcr event inputs")?;

        // Log the event into the TPM.
        let result = handle.protocol().hash_log_extend_event(
            Tcg2HashLogExtendEventFlags::empty(),
            buffer,
            &event,
        );

        // A full event log means the PCR was extended, but the event could not be logged.
        // The measurement still happened, so this should not prevent booting.
        if let Err(ref error) = result
            && error.status() == Status::VOLUME_FULL
        {
            warn!(
                "tpm event log is full, unable to log event: {}",
                description
            );
            return Ok(());
        }

        result.context("unable to log event to tpm")?;
        Ok(())
    }
}
