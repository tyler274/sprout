use crate::path::ResolvedPath;
use crate::variables::{VariableClass, VariableController};
use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec::Vec;
use anyhow::{Context, Result, bail};
use core::pin::Pin;
use uefi::proto::device_path::DevicePath;
use uefi::proto::device_path::text::{AllowShortcuts, DisplayOnly};
use uefi_raw::table::runtime::VariableVendor;
use uefi_raw::{Guid, Status, guid};

/// Security hook support.
pub mod hook;

/// Support for the shim loader application for Secure Boot.
pub struct ShimSupport;

/// Input to the shim mechanisms.
pub enum ShimInput<'a> {
    /// Data loaded into a buffer and ready to be verified, owned.
    OwnedDataBuffer(Option<&'a ResolvedPath>, Pin<Box<[u8]>>),
    /// Data loaded into a buffer and ready to be verified.
    DataBuffer(Option<&'a ResolvedPath>, &'a [u8]),
    /// Data buffer provided synchronously by the security hook.
    SecurityHookBuffer(Option<&'a DevicePath>, &'a [u8]),
    /// Owned data buffer provided synchronously by the security hook.
    SecurityHookOwnedBuffer(Option<&'a DevicePath>, Pin<Box<[u8]>>),
    /// Device path provided synchronously by the security hook.
    SecurityHookPath(&'a DevicePath),
    /// Data is provided as a resolved path; it will be loaded during verification.
    ResolvedPath(&'a ResolvedPath),
}

impl<'a> ShimInput<'a> {
    /// Accesses the buffer behind the shim input, if available.
    pub fn buffer(&self) -> Option<&[u8]> {
        match self {
            ShimInput::OwnedDataBuffer(_, data) => Some(data),
            ShimInput::SecurityHookOwnedBuffer(_, data) => Some(data),
            ShimInput::SecurityHookBuffer(_, data) => Some(data),
            ShimInput::SecurityHookPath(_) => None,
            ShimInput::DataBuffer(_, data) => Some(data),
            ShimInput::ResolvedPath(_) => None,
        }
    }

    /// Accesses the full device path to the input.
    pub fn file_path(&self) -> Option<&DevicePath> {
        match self {
            ShimInput::OwnedDataBuffer(path, _) => path.as_ref().map(|it| it.full_path.as_ref()),
            ShimInput::DataBuffer(path, _) => path.as_ref().map(|it| it.full_path.as_ref()),
            ShimInput::SecurityHookBuffer(path, _) => *path,
            ShimInput::SecurityHookPath(path) => Some(*path),
            ShimInput::ResolvedPath(path) => Some(path.full_path.as_ref()),
            ShimInput::SecurityHookOwnedBuffer(path, _) => *path,
        }
    }

    /// Converts this input into an owned data buffer.
    /// For `ResolvedPath` and `SecurityHookPath`, reads the file contents.
    pub fn into_owned_data_buffer(self) -> Result<ShimInput<'a>> {
        match self {
            ShimInput::OwnedDataBuffer(root, data) => Ok(ShimInput::OwnedDataBuffer(root, data)),

            ShimInput::DataBuffer(root, data) => Ok(ShimInput::OwnedDataBuffer(
                root,
                Box::into_pin(data.to_vec().into_boxed_slice()),
            )),

            ShimInput::SecurityHookPath(dev_path) => {
                let path = dev_path
                    .to_string16(DisplayOnly(false), AllowShortcuts(false))
                    .context("unable to convert device path to string")?;
                let path = crate::path::resolve_path(None, path.to_string())
                    .context("unable to resolve path")?;
                let data = path.read_file()?;
                Ok(ShimInput::SecurityHookOwnedBuffer(
                    Some(dev_path),
                    Box::into_pin(data.to_vec().into_boxed_slice()),
                ))
            }

            ShimInput::SecurityHookBuffer(_, _) => {
                bail!("unable to convert security hook buffer to owned data buffer")
            }

            ShimInput::ResolvedPath(path) => {
                let data = path.read_file()?;
                Ok(ShimInput::OwnedDataBuffer(
                    Some(path),
                    Box::into_pin(data.to_vec().into_boxed_slice()),
                ))
            }

            ShimInput::SecurityHookOwnedBuffer(path, data) => {
                Ok(ShimInput::SecurityHookOwnedBuffer(path, data))
            }
        }
    }
}

/// Output of the shim verification function.
pub enum ShimVerificationOutput {
    /// The verification failed.
    VerificationFailed(Status),
    /// The data provided to the verifier was already a buffer.
    VerifiedDataNotLoaded,
    /// Verifying the data resulted in loading the data from the source.
    VerifiedDataBuffer(Vec<u8>),
}

impl ShimSupport {
    /// Variable controller for the shim lock.
    const SHIM_LOCK_VARIABLES: VariableController =
        VariableController::new(VariableVendor(eficore_abi::shim::SHIM_LOCK_GUID));

    /// GUID for the shim image loader protocol.
    const SHIM_IMAGE_LOADER_GUID: Guid = guid!("1f492041-fadb-4e59-9e57-7cafe73a55ab");

    /// Determines whether the shim is loaded.
    pub fn loaded() -> Result<bool> {
        Ok(
            crate::handle::find_handle(&eficore_abi::shim::SHIM_LOCK_GUID)
                .context("unable to find shim lock protocol")?
                .is_some(),
        )
    }

    /// Determines whether the shim loader is available.
    pub fn loader_available() -> Result<bool> {
        Ok(crate::handle::find_handle(&Self::SHIM_IMAGE_LOADER_GUID)
            .context("unable to find shim image loader protocol")?
            .is_some())
    }

    /// Uses shim to validate `input`, returning [`ShimVerificationOutput`] when complete.
    pub fn verify(input: ShimInput) -> Result<ShimVerificationOutput> {
        let maybe_loaded_data = match input {
            ShimInput::OwnedDataBuffer(_, _data) => {
                bail!("owned data buffer is not supported in the verification function");
            }
            ShimInput::SecurityHookBuffer(_, _) => None,
            ShimInput::SecurityHookOwnedBuffer(_, _) => None,
            ShimInput::DataBuffer(_, _) => None,
            ShimInput::ResolvedPath(path) => Some(path.read_file()?),
            ShimInput::SecurityHookPath(_) => None,
        };

        let buffer = match &input {
            ShimInput::OwnedDataBuffer(_root, data) => data,
            ShimInput::DataBuffer(_root, data) => *data,
            ShimInput::ResolvedPath(_path) => maybe_loaded_data
                .as_deref()
                .context("expected data buffer to be loaded already")?,
            ShimInput::SecurityHookBuffer(_, data) => data,
            ShimInput::SecurityHookOwnedBuffer(_, data) => data,
            ShimInput::SecurityHookPath(_) => {
                bail!("security hook path input not supported in the verification function")
            }
        };

        let status = eficore_abi::shim::verify_buffer(buffer)?;
        if !status.is_success() {
            return Ok(ShimVerificationOutput::VerificationFailed(status));
        }

        Ok(maybe_loaded_data
            .map(ShimVerificationOutput::VerifiedDataBuffer)
            .unwrap_or(ShimVerificationOutput::VerifiedDataNotLoaded))
    }

    /// Reads the raw `SbatLevel` EFI variable bytes under `SHIM_LOCK_GUID`, if present.
    pub fn sbat_level() -> Result<Option<Vec<u8>>> {
        Self::SHIM_LOCK_VARIABLES.get_bytes("SbatLevel")
    }

    /// Sets `ShimRetainProtocol` so shim retains its protocols for the lifetime of boot services.
    pub fn retain() -> Result<()> {
        Self::SHIM_LOCK_VARIABLES
            .set_bool(
                "ShimRetainProtocol",
                true,
                VariableClass::BootAndRuntimeTemporary,
            )
            .context("unable to retain shim protocol")
    }
}
