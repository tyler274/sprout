#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![no_std]
extern crate alloc;

use crate::{
    context::{RootContext, SproutContext},
    entries::BootableEntry,
    options::SproutOptions,
    phases::phase,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use anyhow::{Context, Result, bail};
use core::{ops::Deref, time::Duration};
use edera_sprout_bls::{ConsoleMode, LoaderConf, LoaderTimeout, compare_versions};
use edera_sprout_config::{
    DEFAULT_MENU_TIMEOUT_SECONDS, RootConfiguration,
    actions::{ActionDeclaration, chainload::ChainloadConfiguration},
    entries::EntryDeclaration,
    generators::{GeneratorDeclaration, bls::BlsConfiguration},
};
use eficore::{
    bootloader_interface::{BootloaderInterface, BootloaderInterfaceTimeout},
    partition::PartitionGuidForm,
    platform::{timer::PlatformTimer, tpm::PlatformTpm},
    secure::SecureBoot,
    setup,
    shim::ShimSupport,
};
use log::{error, info, warn};
use uefi::{proto::device_path::LoadedImageDevicePath, runtime::ResetType};
use uefi_raw::Status;

/// actions: Code that can be configured and executed by Sprout.
pub mod actions;

/// autoconfigure: Autoconfigure Sprout based on the detected environment.
pub mod autoconfigure;

/// boot_counter: Consume the boot counter tries of BLS entries.
pub mod boot_counter;

/// config: Sprout configuration mechanism.
pub mod config;

/// context: Stored values that can be cheaply forked and cloned.
pub mod context;

/// drivers: EFI drivers to load and provide extra functionality.
pub mod drivers;

/// entries: Boot menu entries that have a title and can execute actions.
pub mod entries;

/// extractors: Runtime code that can extract values into the Sprout context.
pub mod extractors;

/// generators: Runtime code that can generate entries with specific values.
pub mod generators;

/// menu: Display a boot menu to select an entry to boot.
pub mod menu;

/// options: Parse the options of the Sprout executable.
pub mod options;

/// phases: Hooks into specific parts of the boot process.
pub mod phases;

/// The delay to wait for when an error occurs in Sprout.
const DELAY_ON_ERROR: Duration = Duration::from_secs(10);

/// Unwraps the `result` of a bootloader interface operation, logging the error if one occurs.
/// The bootloader interface only exchanges information with the operating system, so a
/// firmware variable that can't be read or written should not prevent booting.
/// If an error occurs, the default value is provided instead.
fn advisory<T: Default>(result: Result<T>) -> T {
    result.unwrap_or_else(|error| {
        warn!("{:#}", error);
        T::default()
    })
}

/// Applies a `loader.conf` `console-mode` preference when supported by the firmware console.
fn apply_console_mode(mode: ConsoleMode) {
    let result = uefi::system::with_stdout(|output| match mode {
        ConsoleMode::Auto | ConsoleMode::Keep => Ok(()),
        ConsoleMode::Mode(index) => {
            if let Some(target) = output.modes().find(|m| m.index() == index) {
                output
                    .set_mode(target)
                    .context("unable to set requested console mode")
            } else {
                bail!("console mode {} is not available", index)
            }
        }
        ConsoleMode::Max => {
            if let Some(best) = output
                .modes()
                .max_by_key(|m| m.columns().saturating_mul(m.rows()))
            {
                output
                    .set_mode(best)
                    .context("unable to set maximum console mode")
            } else {
                Ok(())
            }
        }
    });
    if let Err(error) = result {
        warn!("ignoring loader.conf console-mode: {:#}", error);
    }
}

/// Loads the loader.conf of the partition Sprout was loaded from.
/// A missing loader.conf has no settings.
fn load_loader_conf(context: &SproutContext) -> Result<LoaderConf> {
    let Ok(content) = eficore::path::read_file_contents(
        Some(context.root().loaded_image_path()?),
        "\\loader\\loader.conf",
    ) else {
        return Ok(LoaderConf::default());
    };

    // Measure the loader.conf into the TPM, as it changes how Sprout boots.
    // A failure to measure is only a warning, as it was not Sprout's own configuration.
    if let Err(error) = PlatformTpm::log_event(
        PlatformTpm::PCR_BOOT_LOADER_CONFIG,
        &content,
        "sprout: loader.conf",
    ) {
        warn!(
            "unable to measure the loader.conf file into the TPM: {:#}",
            error
        );
    }

    // Read what is valid, as a stray byte should not discard the whole file.
    let content = String::from_utf8_lossy(&content);
    Ok(LoaderConf::parse(&content))
}

/// Inserts a BLS generator and matching chainload action targeting `bls_path` when auto-entries
/// are enabled for `[zfs]` (either the resolved ZFS dataset/snapshot or its Stage-1 fallback).
fn register_zfs_bls_generator(
    config: &mut RootConfiguration,
    generator_name: &str,
    action_name: &str,
    bls_path: String,
) {
    config.generators.insert(
        generator_name.to_string(),
        GeneratorDeclaration {
            bls: Some(BlsConfiguration {
                entry: EntryDeclaration {
                    title: "$title".to_string(),
                    actions: vec![action_name.to_string()],
                    ..Default::default()
                },
                path: bls_path,
                uki_path: None,
                xbootldr: false,
                pin_names: true,
            }),
            ..Default::default()
        },
    );
    config.actions.insert(
        action_name.to_string(),
        ActionDeclaration {
            chainload: Some(ChainloadConfiguration {
                path: "$entry-root\\$chainload".to_string(),
                options: vec!["$options".to_string()],
                linux_initrd: None,
                linux_initrd_chain: (0..generators::bls::BLS_INITRD_SLOTS)
                    .map(|slot| format!("$entry-root\\$initrd-{}", slot))
                    .collect(),
                devicetree: Some("$entry-root\\$devicetree".to_string()),
            }),
            ..Default::default()
        },
    );
}

/// Maps `eficore::secure::SecureBootMode` to the canonical `philia093::SecureBootMode`.
const fn map_secure_boot_mode(mode: eficore::secure::SecureBootMode) -> philia093::SecureBootMode {
    match mode {
        eficore::secure::SecureBootMode::Disabled => philia093::SecureBootMode::Disabled,
        eficore::secure::SecureBootMode::Setup => philia093::SecureBootMode::Setup,
        eficore::secure::SecureBootMode::Audit => philia093::SecureBootMode::Audit,
        eficore::secure::SecureBootMode::User => philia093::SecureBootMode::UserEnforcing,
        eficore::secure::SecureBootMode::Deployed => philia093::SecureBootMode::DeployedEnforcing,
    }
}

/// Evaluates configured pre-boot DMA-lock and AMD SKINIT DRTM policies, probes ACPI `IVRS`/`DMAR`
/// presence, and records the observed outcome into `handoff`.
///
/// ACPI `IVRS`/`DMAR` presence only establishes that firmware advertised IOMMU tables. Active
/// pre-boot DMA-lock enforcement and CPUID `SKINIT` probes are not yet wired into UEFI boot code,
/// so `preboot_dma_lock` and `amd_skinit` remain `false` honestly: `best-effort` logs explicit
/// degradation and continues, while `required` fails closed.
fn configure_core_isolation(
    config: &RootConfiguration,
    active_pcr_banks: u32,
    handoff: &mut philia093::BootHandoffContract,
) -> Result<()> {
    use edera_sprout_bls::{
        DmaLockPolicy, DmaLockState, DrtmPolicy, DrtmState, HardwareCapabilities,
    };

    let map_dma = |policy: philia093::DmaPolicy| match policy {
        philia093::DmaPolicy::Disabled => DmaLockPolicy::Disabled,
        philia093::DmaPolicy::BestEffort => DmaLockPolicy::BestEffort,
        philia093::DmaPolicy::Required => DmaLockPolicy::Required,
    };
    let map_drtm = |policy: philia093::DrtmPolicy| match policy {
        philia093::DrtmPolicy::Disabled => DrtmPolicy::Disabled,
        philia093::DrtmPolicy::BestEffort => DrtmPolicy::BestEffort,
        philia093::DrtmPolicy::Required => DrtmPolicy::Required,
    };

    let acpi = eficore::philia::probe_acpi_dma_tables();
    handoff.stage = philia093::BootStage::CoreIsolation;
    handoff.dma_policy = config.security.dma_lock_policy.to_dma_policy();
    handoff.drtm_policy = config.security.drtm_policy.to_drtm_policy();
    handoff.dma_locked = false;
    handoff.drtm_active = false;
    handoff.tpm2_pcr_banks = active_pcr_banks;
    handoff.acpi_table_flags = acpi.to_acpi_flags();

    let dma_policy = map_dma(handoff.dma_policy);
    let drtm_policy = map_drtm(handoff.drtm_policy);
    if dma_policy == DmaLockPolicy::Disabled && drtm_policy == DrtmPolicy::Disabled {
        info!(
            "acpi dma probe: rsdp={} ivrs={} dmar={} (dma_lock/drtm disabled by policy)",
            acpi.rsdp_found, acpi.ivrs_present, acpi.dmar_present
        );
        return Ok(());
    }

    let caps = HardwareCapabilities {
        iommu_dma_remap: acpi.ivrs_present || acpi.dmar_present,
        preboot_dma_lock: false,
        amd_skinit: false,
        tpm2_present: active_pcr_banks != 0,
        tpm2_drtm_pcrs_available: false,
    };
    let slb: Option<edera_sprout_bls::SlbMetadata> = None;
    let plan = edera_sprout_bls::evaluate_security_plan(dma_policy, drtm_policy, caps, slb);
    handoff.dma_locked = plan.dma_state == DmaLockState::Locked;
    handoff.drtm_active = matches!(plan.drtm_state, DrtmState::Ready { .. });
    if handoff.drtm_active
        && let Some(meta) = slb
    {
        handoff
            .record_slb(meta.base_phys, meta.size_bytes)
            .map_err(|err| anyhow::anyhow!("invalid SKINIT SLB range: {:?}", err))?;
    }
    info!(
        "core isolation: dma_lock={:?} (acpi_rsdp={}, acpi_ivrs={}, acpi_dmar={}, \
         iommu_dma_remap={}, preboot_dma_lock={}), drtm={:?} (amd_skinit={}, tpm2_present={}, \
         tpm2_drtm_pcrs={})",
        plan.dma_state,
        acpi.rsdp_found,
        acpi.ivrs_present,
        acpi.dmar_present,
        caps.iommu_dma_remap,
        caps.preboot_dma_lock,
        plan.drtm_state,
        caps.amd_skinit,
        caps.tpm2_present,
        caps.tpm2_drtm_pcrs_available
    );
    if !plan.should_boot {
        bail!(
            "core isolation policy refused boot: dma_lock={:?}, drtm={:?}",
            plan.dma_state,
            plan.drtm_state
        );
    }
    Ok(())
}

/// Loads and activates the optional Authenticode-signed `.vdb` vulnerable driver blocklist,
/// recording verification status into `handoff`.
///
/// Fails closed when `[security].driver-blocklist-required = true` and the path is unset,
/// unreadable, unverifiable, missing `.vdb`, malformed, or violates `driver-blocklist-min-epoch`.
fn configure_driver_blocklist(
    config: &RootConfiguration,
    loaded_image_path: &uefi::proto::device_path::DevicePath,
    handoff: &mut philia093::BootHandoffContract,
) -> Result<()> {
    let sec = &config.security;
    handoff.record_driver_blocklist(sec.driver_blocklist_required, None);
    let Some(path) = sec.driver_blocklist.as_deref() else {
        if sec.driver_blocklist_required {
            bail!(
                "security.driver-blocklist-required is true, \
                 but security.driver-blocklist is not configured"
            );
        }
        return Ok(());
    };

    let result = (|| -> Result<(u32, Option<u32>)> {
        let nv_epoch = match eficore::loader::read_nv_blocklist_min_epoch() {
            Ok(epoch) => epoch,
            Err(error) if sec.driver_blocklist_required => return Err(error),
            Err(error) => {
                warn!("ignoring unreadable driver blocklist NV epoch: {:#}", error);
                None
            }
        };
        let effective_floor =
            edera_sprout_bls::effective_min_epoch(sec.driver_blocklist_min_epoch, nv_epoch);
        let pe_bytes = eficore::path::read_file_contents(Some(loaded_image_path), path)
            .with_context(|| format!("unable to read driver blocklist '{}'", path))?;
        let epoch =
            eficore::loader::install_verified_pe_driver_blocklist(&pe_bytes, effective_floor)?;
        let ratcheted = if let Some(next) = edera_sprout_bls::next_nv_epoch(nv_epoch, epoch) {
            match eficore::loader::persist_nv_blocklist_min_epoch(next) {
                Ok(()) => Some(next),
                Err(error) if sec.driver_blocklist_required => return Err(error),
                Err(error) => {
                    warn!(
                        "unable to advance driver blocklist NV epoch to {}: {:#}",
                        next, error
                    );
                    None
                }
            }
        } else {
            None
        };
        if let Err(error) = PlatformTpm::log_event(
            PlatformTpm::PCR_BOOT_LOADER_CONFIG,
            &pe_bytes,
            "sprout: driver blocklist",
        ) {
            warn!(
                "unable to measure driver blocklist into the TPM: {:#}",
                error
            );
        }
        Ok((epoch, ratcheted))
    })();

    match result {
        Ok((epoch, ratcheted)) => {
            handoff.record_driver_blocklist(sec.driver_blocklist_required, Some(epoch));
            if let Some(new_floor) = ratcheted {
                info!(
                    "loaded verified driver blocklist '{}' (epoch={}, nv_epoch_ratcheted={})",
                    path, epoch, new_floor
                );
            } else {
                info!(
                    "loaded verified driver blocklist '{}' (epoch={})",
                    path, epoch
                );
            }
            Ok(())
        }
        Err(error) if sec.driver_blocklist_required => Err(error),
        Err(error) => {
            warn!("ignoring driver blocklist '{}': {:#}", path, error);
            Ok(())
        }
    }
}

/// Resolves the optional `[zfs]` boot-pool source after UEFI drivers have loaded, exposing
/// `$zfs-root`, updating `handoff.boot_pool`, and registering a read-only BLS generator unless
/// disabled or already declared.
fn configure_zfs_boot(
    config: &mut RootConfiguration,
    handoff: &mut philia093::BootHandoffContract,
) -> Result<()> {
    handoff.stage = philia093::BootStage::PoolResolve;
    let Some(zfs_cfg) = config.zfs.clone() else {
        handoff.boot_pool = philia093::BootPoolKind::Fat32Esp;
        return Ok(());
    };

    match eficore::zfs::resolve_boot_root(
        &zfs_cfg.pool,
        zfs_cfg.dataset.as_deref(),
        zfs_cfg.snapshot.as_deref(),
    ) {
        Ok(zfs_root) => {
            handoff.boot_pool = philia093::BootPoolKind::ZfsBootPool;
            info!("ZFS boot root resolved: {}", zfs_root);
            config
                .values
                .insert("zfs-root".to_string(), zfs_root.clone());

            let has_zfs_generator = config.generators.values().any(|g| {
                g.bls
                    .as_ref()
                    .is_some_and(|b| b.path.starts_with("zfs:") || b.path.contains("$zfs-root"))
            });
            if zfs_cfg.auto_entries && !has_zfs_generator {
                register_zfs_bls_generator(
                    config,
                    "zfs-bls",
                    "zfs-chainload",
                    format!("{}\\loader", zfs_root),
                );
            }
            Ok(())
        }
        Err(error) => {
            if let Some(fallback) = zfs_cfg.fallback {
                handoff.boot_pool = philia093::BootPoolKind::Fat32Esp;
                warn!(
                    "unable to open ZFS boot source ({:#}); falling back to {}",
                    error, fallback
                );
                let fallback_root = BlsConfiguration::root_of(&fallback).to_string();
                config.values.insert("zfs-root".to_string(), fallback_root);
                let has_fallback_generator = config
                    .generators
                    .values()
                    .any(|g| g.bls.as_ref().is_some_and(|b| b.path == fallback));
                if zfs_cfg.auto_entries && !has_fallback_generator {
                    register_zfs_bls_generator(
                        config,
                        "zfs-fallback-bls",
                        "zfs-fallback-chainload",
                        fallback,
                    );
                }
                Ok(())
            } else {
                Err(error).context("unable to open configured ZFS boot source")
            }
        }
    }
}

/// Run Sprout, returning an error if one occurs.
fn run(sbat_bytes: &[u8], reboot_on_error: &mut bool) -> Result<()> {
    // Start the platform timer.
    let timer = PlatformTimer::start();

    // Mark the initialization of Sprout in the bootloader interface.
    advisory(
        BootloaderInterface::mark_init(&timer)
            .context("unable to mark initialization in bootloader interface"),
    );

    // Tell the bootloader interface what firmware we are running on.
    advisory(
        BootloaderInterface::set_firmware_info()
            .context("unable to set firmware info in bootloader interface"),
    );

    // Tell the bootloader interface what loader is being used.
    advisory(
        BootloaderInterface::set_loader_info()
            .context("unable to set loader info in bootloader interface"),
    );

    // Acquire the number of active PCR banks on the TPM.
    // If no TPM is available, this will return zero.
    // This is only reported to the bootloader interface, so a TPM that fails to report its
    // PCR banks is treated as having none, rather than preventing boot.
    let active_pcr_banks = PlatformTpm::active_pcr_banks().unwrap_or_else(|error| {
        warn!("unable to determine the active TPM PCR banks: {}", error);
        0
    });
    // Tell the bootloader interface what the active TPM2 PCR banks bitmap is.
    advisory(
        BootloaderInterface::set_tpm2_active_pcr_banks(active_pcr_banks)
            .context("unable to set tpm2 active PCR banks in bootloader interface"),
    );

    // Log Secure Boot, Shim, and TPM2 posture for boot diagnostics.
    let secure_boot_mode = SecureBoot::mode().unwrap_or_else(|error| {
        warn!("unable to determine Secure Boot mode: {:#}", error);
        eficore::secure::SecureBootMode::Disabled
    });
    let shim_loaded = ShimSupport::loaded().unwrap_or_else(|error| {
        warn!("unable to determine Shim presence: {:#}", error);
        false
    });
    info!(
        "security posture: secure_boot={}, shim={}, tpm2_pcr_banks=0x{:08x}",
        secure_boot_mode,
        if shim_loaded { "present" } else { "absent" },
        active_pcr_banks
    );
    info!(
        "allocator: elymalloc (mi_secure, mem_attr={})",
        if eficore::allocator::has_memory_attribute_protocol() {
            "yes"
        } else {
            "no"
        }
    );

    if secure_boot_mode.is_enforcing()
        && let Some(sbat_policy) =
            ShimSupport::sbat_level().context("unable to read SbatLevel EFI variable")?
    {
        edera_sprout_bls::verify_sbat_against_policy(sbat_bytes, &sbat_policy)
            .context("sprout binary failed SBAT revocation check")?;
    }

    // Parse the options to the sprout executable.
    let Some(options) = SproutOptions::parse().context("unable to parse options")? else {
        return Ok(());
    };

    // If --autoconfigure is specified, we use a stub configuration.
    let mut config = if options.autoconfigure {
        info!("autoconfiguration enabled, configuration file will be ignored");
        RootConfiguration::default()
    } else {
        // Load the configuration of sprout.
        // At this point, the configuration has been validated and the specified
        // version is checked to ensure compatibility.
        config::loader::load(&options)?
    };

    // Grab the sprout.efi loaded image path.
    // This is done in a block to ensure the release of the LoadedImageDevicePath protocol.
    let loaded_image_path = {
        let current_image_device_path_protocol = uefi::boot::open_protocol_exclusive::<
            LoadedImageDevicePath,
        >(uefi::boot::image_handle())
        .context("unable to get loaded image device path")?;
        current_image_device_path_protocol.deref().to_boxed()
    };

    // Grab the partition GUID of the ESP that sprout was loaded from.
    // This is only reported to the bootloader interface.
    let loaded_image_partition_guid = advisory(
        eficore::partition::partition_guid(&loaded_image_path, PartitionGuidForm::Partition)
            .context("unable to retrieve loaded image partition guid"),
    );

    // Set the partition GUID of the ESP that sprout was loaded from in the bootloader interface.
    if let Some(loaded_image_partition_guid) = loaded_image_partition_guid {
        // Tell the system about the partition GUID.
        advisory(
            BootloaderInterface::set_partition_guid(&loaded_image_partition_guid)
                .context("unable to set partition guid in bootloader interface"),
        );
    }

    // Tell the bootloader interface what the loaded image path is.
    advisory(
        BootloaderInterface::set_loader_path(&loaded_image_path)
            .context("unable to set loader path in bootloader interface"),
    );

    // Strict mode can be asked for on the command line or in the configuration.
    let mut options = options;
    options.bls_strict_mode |= config.options.bls_strict_mode;
    if options.bls_strict_mode {
        info!("BLS strict mode is enabled");
    }

    // Create the root context.
    let mut root = RootContext::new(loaded_image_path, timer, options);

    // Insert the configuration actions into the root context.
    root.actions_mut().extend(config.actions.clone());

    // Create a new sprout context with the root context.
    let mut context = SproutContext::new(root);

    // Insert the configuration values into the sprout context.
    context.insert(&config.values);

    // Freeze the sprout context so it can be shared and cheaply cloned.
    let context = context.freeze();

    // Execute the early phase.
    phase(context.clone(), &config.phases.early).context("unable to execute early phase")?;

    // Initialize the canonical PhiLia093 handoff contract with observed firmware posture.
    let mut handoff = philia093::BootHandoffContract::new(philia093::BootPoolKind::Fat32Esp);
    handoff.stage = philia093::BootStage::EarlyInit;
    handoff.secure_boot = map_secure_boot_mode(secure_boot_mode);
    handoff.tpm2_pcr_banks = active_pcr_banks;

    // Evaluate optional pre-boot DMA-lock and AMD SKINIT DRTM policies before loading drivers.
    configure_core_isolation(&config, active_pcr_banks, &mut handoff)?;

    // Load the optional signed driver blocklist before loading any configured EFI drivers.
    configure_driver_blocklist(&config, context.root().loaded_image_path()?, &mut handoff)?;

    // Load all configured drivers.
    handoff.stage = philia093::BootStage::DriverLoad;
    drivers::load(context.clone(), &config.drivers).context("unable to load drivers")?;

    // Resolve the optional read-only OpenZFS boot-pool source after drivers are loaded.
    configure_zfs_boot(&mut config, &mut handoff)?;

    // If --autoconfigure is specified or the loaded configuration has autoconfigure enabled,
    // trigger the autoconfiguration mechanism.
    if context.root().options().autoconfigure || config.options.autoconfigure {
        autoconfigure::autoconfigure(
            &mut config,
            context.root().options().bls_strict_mode,
            context.root().loaded_image_path()?,
        )
        .context("unable to autoconfigure")?;
    }

    // Unload the context so that it can be modified.
    let Some(mut context) = context.unload() else {
        bail!("context safety violation while trying to unload context");
    };

    // Perform root context modification in a block to release the modification when complete.
    {
        // Modify the root context to include the autoconfigured actions.
        let Some(root) = context.root_mut() else {
            bail!("context safety violation while trying to modify root context");
        };

        // Extend the root context with the autoconfigured actions.
        root.actions_mut().extend(config.actions);

        // Insert any modified root values.
        context.insert(&config.values);
    }

    // Refreeze the context to ensure that further operations can share the context.
    let context = context.freeze();

    // Run all the extractors declared in the configuration.
    let mut extracted = BTreeMap::new();
    for (name, extractor) in &config.extractors {
        let value = extractors::extract(context.clone(), extractor)
            .context(format!("unable to extract value {}", name))?;
        info!("extracted value {}: {}", name, value);
        extracted.insert(name.clone(), value);
    }
    let mut context = context.fork();
    // Insert the extracted values into the sprout context.
    context.insert(&extracted);
    let context = context.freeze();

    // Execute the startup phase.
    phase(context.clone(), &config.phases.startup).context("unable to execute startup phase")?;

    let mut entries = Vec::new();

    // Insert all the static entries from the configuration into the entry list.
    for (name, entry) in config.entries {
        // Associate the main context with the static entry.
        entries.push(BootableEntry::new(
            name,
            entry.title.clone(),
            context.clone(),
            entry,
        ));
    }

    // Run all the generators declared in the configuration.
    for (name, generator) in config.generators {
        let context = context.fork().freeze();

        // Add all the entries generated by the generator to the entry list.
        // The generator specifies the context associated with the entry.
        entries.extend(generators::generate(&name, context, &generator)?);
    }

    // Entry names are used to select entries, so duplicates make the selection ambiguous.
    // This can happen when two generators pin names, like two BLS generators reading the
    // same BLS directory.
    let mut seen_names = BTreeSet::new();
    for entry in &entries {
        if !seen_names.insert(entry.name()) {
            warn!(
                "more than one entry is named {}, selecting it by name is ambiguous",
                entry.name()
            );
        }
    }

    // Entries whose context can't be finalized are skipped, as one broken entry
    // should not prevent booting any of the other entries.
    entries.retain_mut(|entry| {
        let mut context = entry.context().fork();
        // Insert the values from the entry configuration into the
        // sprout context to use with the entry itself.
        context.insert(&entry.declaration().values);
        let context = match context.finalize() {
            Ok(context) => context.freeze(),
            Err(error) => {
                warn!(
                    "skipping entry {}, unable to finalize context: {:#}",
                    entry.name(),
                    error
                );
                return false;
            }
        };
        // Provide the new context to the bootable entry.
        entry.swap_context(context);
        // Restamp the title and sort key with any values.
        entry.restamp_title();
        entry.restamp_sort_key();

        true
    });

    // Sort the entries by their sort key, finalizing the order to show entries. This happens
    // in reverse order so that entries that would come last show up first in the menu.
    entries.sort_by(|a, b| compare_versions(a.sort_key(), b.sort_key()).reverse());

    // Tell the bootloader interface what entries are available.
    advisory(
        BootloaderInterface::set_entries(entries.iter().map(|entry| entry.id()))
            .context("unable to set entries in bootloader interface"),
    );

    // Load the loader.conf of the partition Sprout was loaded from.
    let loader_conf = load_loader_conf(&context).context("unable to load loader.conf")?;
    for warning in &loader_conf.warnings {
        warn!("{}", warning);
    }
    if let Some(console_mode) = loader_conf.console_mode {
        apply_console_mode(console_mode);
    }
    if loader_conf.editor == Some(true) {
        info!("loader.conf editor=true is ignored: Sprout disables boot-time cmdline editing");
    }

    // Acquire the timeouts from the bootloader interface.
    let bootloader_interface_timeouts = advisory(
        BootloaderInterface::get_timeouts().context("unable to get bootloader interface timeouts"),
    );

    // Acquire the default entry from the bootloader interface.
    let bootloader_interface_default_entry = advisory(
        BootloaderInterface::get_default_entry()
            .context("unable to get bootloader interface default entry"),
    );

    // Acquire the preferred entry from the bootloader interface.
    let bootloader_interface_preferred_entry = advisory(
        BootloaderInterface::get_preferred_entry()
            .context("unable to get bootloader interface preferred entry"),
    );

    // Acquire the entry that was saved by the previous boot.
    let mut last_booted_entry = advisory(
        BootloaderInterface::get_last_booted_entry()
            .context("unable to get last booted entry from bootloader interface"),
    );

    // Whether to follow the specification and systemd-boot exactly.
    let strict = context.root().options().bls_strict_mode;

    // Acquire the oneshot entry from the bootloader interface.
    let bootloader_interface_oneshot_entry = advisory(
        BootloaderInterface::get_oneshot_entry()
            .context("unable to get bootloader interface oneshot entry"),
    );

    // If --boot is specified, boot that entry immediately.
    let force_boot_entry = context.root().options().boot.clone();
    // If --force-menu is specified, show the boot menu regardless of the value of --boot.
    let mut force_boot_menu = context.root().options().force_menu;

    // Pick the menu timeout from the first source that specifies one, in this order:
    // the one-shot timeout, --menu-timeout, LoaderConfigTimeout, the configuration, loader.conf.
    // The bootloader interface is what tools like bootctl set, so it outranks the configuration.
    let seconds = |seconds: Option<u64>| {
        seconds.map_or(
            BootloaderInterfaceTimeout::Unspecified,
            BootloaderInterfaceTimeout::Timeout,
        )
    };
    let loader_conf_timeout = match loader_conf.timeout {
        None => BootloaderInterfaceTimeout::Unspecified,
        Some(LoaderTimeout::Seconds(0)) | Some(LoaderTimeout::Hidden) => {
            BootloaderInterfaceTimeout::MenuHidden
        }
        Some(LoaderTimeout::Seconds(timeout)) => BootloaderInterfaceTimeout::Timeout(timeout),
        Some(LoaderTimeout::Disabled) => BootloaderInterfaceTimeout::MenuDisabled,
        Some(LoaderTimeout::Force) => BootloaderInterfaceTimeout::MenuForce,
    };
    let timeout = [
        bootloader_interface_timeouts.oneshot,
        seconds(context.root().options().menu_timeout),
        bootloader_interface_timeouts.direct,
        seconds(config.options.menu_timeout),
        loader_conf_timeout,
    ]
    .into_iter()
    .find(|timeout| !matches!(timeout, BootloaderInterfaceTimeout::Unspecified))
    .unwrap_or_default();

    // The menu timeout in seconds, if no source specified one. systemd-boot does not show the
    // menu by default, while outside of strict mode it is shown for a while.
    let mut menu_timeout = if strict {
        0
    } else {
        DEFAULT_MENU_TIMEOUT_SECONDS
    };

    // Whether the boot menu should wait for the user, instead of counting down.
    let mut wait_for_user = false;

    // Whether the menu is disabled, so that a key press can't bring it up.
    let mut menu_disabled = false;

    // Apply the chosen timeout.
    match timeout {
        BootloaderInterfaceTimeout::MenuForce => {
            // Force the boot menu, and wait for the user to choose an entry.
            force_boot_menu = true;
            wait_for_user = true;
        }

        BootloaderInterfaceTimeout::MenuForceTimeout(timeout) => {
            // Force the boot menu with the specified timeout.
            force_boot_menu = true;
            menu_timeout = timeout;
        }

        BootloaderInterfaceTimeout::MenuHidden => {
            // Hide the boot menu by setting the timeout to zero.
            menu_timeout = 0;
        }

        BootloaderInterfaceTimeout::MenuDisabled => {
            // Hide the boot menu, and don't let a key press show it.
            menu_timeout = 0;
            menu_disabled = true;
        }

        BootloaderInterfaceTimeout::Timeout(timeout) => {
            // Configure the timeout to the specified value.
            menu_timeout = timeout;
        }

        BootloaderInterfaceTimeout::Unspecified => {
            if !strict {
                info!(
                    "no menu timeout is set, so the menu is shown for {} seconds \
                     (systemd-boot and strict mode do not show it)",
                    DEFAULT_MENU_TIMEOUT_SECONDS
                );
            }
        }
    }

    // Whether the default entry is saved on every boot, which is what `@saved` asks for.
    // The saved entry is selected by `@saved` from the bootloader interface, or from loader.conf
    // when the bootloader interface does not set an entry.
    let is_saved = |value: &Option<String>| {
        value
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("@saved"))
    };
    let use_saved_entry = is_saved(&bootloader_interface_default_entry)
        || (bootloader_interface_default_entry.is_none() && is_saved(&loader_conf.default));

    // Turns the value of an entry setting into a pattern. `@saved` is the entry that was saved
    // by the previous boot, and any other value that starts with `@` is not supported.
    let entry_pattern = |value: Option<String>| -> Option<String> {
        let value = value?;
        if value.eq_ignore_ascii_case("@saved") {
            return last_booted_entry.clone();
        }
        if value.starts_with('@') {
            warn!("ignoring unsupported entry setting '{}'", value);
            return None;
        }
        Some(value)
    };

    // Pick the default entry from the first source that matches an entry, where the bootloader
    // interface, which is what tools like bootctl set, outranks the configuration. A source that matches
    // no entry, such as when the entry was removed, is ignored so that the next source is used.
    // The preferred entry sources never use an entry with no boot counter tries left.
    // Each source has whether it matches by id, and whether it skips bad entries.
    // In strict mode, the one-shot entry is the default entry for this boot, like in
    // systemd-boot, and the menu or its timeout still decides what is booted. This also holds
    // when the menu is forced, as the one-shot entry is then not booted at once.
    let oneshot_source = if strict || force_boot_menu {
        bootloader_interface_oneshot_entry.clone()
    } else {
        None
    };
    for (source, value, by_id, skip_bad) in [
        ("bootloader interface one-shot", oneshot_source, true, false),
        (
            "bootloader interface preferred",
            bootloader_interface_preferred_entry.clone(),
            true,
            true,
        ),
        (
            "loader.conf preferred",
            loader_conf.preferred.clone(),
            true,
            true,
        ),
        (
            "bootloader interface default",
            bootloader_interface_default_entry.clone(),
            true,
            false,
        ),
        (
            "configuration",
            config.options.default_entry.clone(),
            false,
            false,
        ),
        (
            "loader.conf default",
            loader_conf.default.clone(),
            true,
            false,
        ),
    ] {
        // The configuration is a pattern as it is. The other sources can be `@saved`.
        let pattern = if by_id { entry_pattern(value) } else { value };
        let Some(pattern) = pattern else {
            continue;
        };
        let pattern_matches = |entry: &BootableEntry| {
            if by_id {
                entry.is_match_id(&pattern)
            } else {
                entry.is_match(&pattern)
            }
        };
        let matches =
            |entry: &BootableEntry| pattern_matches(entry) && !(skip_bad && entry.is_bad());
        // A source that only matches entries with no boot counter tries left is skipped while
        // another source could pick a usable entry, unless every entry is bad. systemd-boot
        // does not look at the tries for the default entry, so strict mode does not either.
        let any_usable = entries.iter().any(|entry| !entry.is_bad());
        if entries
            .iter()
            .any(|entry| matches(entry) && (strict || !any_usable || !entry.is_bad()))
        {
            // Mark the matching entries as the default and unmark all the others.
            for entry in &mut entries {
                if matches(entry) {
                    entry.mark_default();
                } else {
                    entry.unmark_default();
                }
            }
            break;
        }
        if !skip_bad
            && entries
                .iter()
                .any(|entry| pattern_matches(entry) && entry.is_bad())
        {
            warn!(
                "the {} entry '{}' has no boot counter tries left, so it is not the default \
                 (systemd-boot and strict mode use it)",
                source, pattern
            );
            continue;
        }
        warn!("ignoring {} entry '{}': no matching entry", source, pattern);
    }

    // Entries that have no boot counter tries left are never picked automatically.
    // If no entries are the default, pick the first usable entry as the default entry.
    let default_flags = edera_sprout_bls::resolve_default_flags(
        &entries
            .iter()
            .map(|entry| {
                // In strict mode, an entry that was asked for stays the default even without tries.
                let bad = entry.is_bad() && !(strict && entry.is_default());
                (entry.is_default(), bad, entry.is_extra_profile())
            })
            .collect::<Vec<_>>(),
    );
    for (entry, default) in entries.iter_mut().zip(default_flags) {
        if default {
            entry.mark_default();
        } else {
            entry.unmark_default();
        }
    }

    loop {
        // Convert the menu timeout to a duration.
        // A zero timeout boots without showing the menu, so a forced menu with a zero timeout
        // waits for the user instead.
        let menu_timeout = if wait_for_user || (force_boot_menu && menu_timeout == 0) {
            None
        } else {
            Some(Duration::from_secs(menu_timeout))
        };

        // Determine the menu style based on the options or configuration.
        // We prefer the options over the configuration to allow for overriding.
        let menu_style = context
            .root()
            .options()
            .menu_style
            .unwrap_or(config.options.menu_style);

        // The settings of the graphical menu, which only uses the mouse when it is enabled.
        let graphical = &config.menu_styles.graphical;

        // Find the forced boot entry, unless the boot menu is forced.
        // The oneshot entry from the bootloader interface is forced by id, and it is used instead of
        // --boot. If the forced boot entry can't be found, such as when it was removed,
        // the boot menu is used instead.
        let forced_entry = if force_boot_menu {
            None
        } else if !strict && let Some(ref oneshot) = bootloader_interface_oneshot_entry {
            let entry = BootableEntry::find_id(oneshot, entries.iter());
            match entry {
                Some(entry) => info!(
                    "booting the one-shot entry {} without showing the menu \
                     (systemd-boot and strict mode only make it the default)",
                    entry.id()
                ),
                None => warn!("unable to find entry '{}', using the boot menu", oneshot),
            }
            entry
        } else {
            force_boot_entry.as_ref().and_then(|force_boot_entry| {
                let entry = BootableEntry::find(force_boot_entry, entries.iter());
                if entry.is_none() {
                    warn!(
                        "unable to find entry '{}', using the boot menu",
                        force_boot_entry
                    );
                }
                entry
            })
        };

        // Use the forced boot entry if possible, otherwise pick an entry using a boot menu.
        let entry = match forced_entry {
            Some(entry) => entry,
            // Delegate to the menu to select an entry to boot.
            None => menu::select(
                &timer,
                menu_timeout,
                menu_disabled,
                menu_style,
                graphical,
                &entries,
            )
            .context("unable to select entry via boot menu")?,
        };

        // Tell the bootloader interface what the selected entry is.
        advisory(
            BootloaderInterface::set_selected_entry(entry.id())
                .context("unable to set selected entry in bootloader interface"),
        );

        // Save the selected entry for the next boot when `@saved` asks for it, and forget a saved
        // entry that is no longer used. A forced boot, such as a one-shot entry, changes nothing,
        // and neither does an unchanged value.
        let oneshot_selected = strict
            && bootloader_interface_oneshot_entry
                .as_deref()
                .is_some_and(|oneshot| entry.is_match_id(oneshot));
        if forced_entry.is_none() && !oneshot_selected {
            let id = entry.id();
            if use_saved_entry {
                if !last_booted_entry
                    .as_deref()
                    .is_some_and(|saved| saved.eq_ignore_ascii_case(&id))
                {
                    advisory(
                        BootloaderInterface::set_last_booted_entry(&id)
                            .context("unable to save last booted entry in bootloader interface"),
                    );
                    last_booted_entry = Some(id.clone());
                }
            } else if last_booted_entry.is_some() {
                advisory(
                    BootloaderInterface::remove_last_booted_entry()
                        .context("unable to remove last booted entry in bootloader interface"),
                );
                last_booted_entry = None;
            }
        }

        // Execute the late phase, now that the entry is chosen but before its actions are executed.
        phase(context.clone(), &config.phases.late).context("unable to execute late phase")?;

        // Consume a try from the boot counter of the selected entry.
        // Failing to do so must not prevent the entry from booting.
        // An entry with no tries left, which was picked by hand, is counted too, so that it can
        // still be marked as good.
        // The tries that were left before this boot used one up, if it did.
        let mut consumed_tries_left = None;
        let mut entry_context = entry.context();
        if let Some(target) = entry.boot_counter()
            && target.counting
        {
            match target.consume() {
                Ok(path) => {
                    info!("updated boot counter of entry {}: {}", entry.name(), path);
                    consumed_tries_left = Some(target.counter.tries_left);
                    // A unified kernel image is the entry file itself, so it has to be booted by
                    // its new name.
                    if let Some(chainload) = entry_context.get("chainload")
                        && let Some(directory) = chainload.len().checked_sub(target.file_name.len())
                        && chainload
                            .get(directory..)
                            .is_some_and(|name| name.eq_ignore_ascii_case(&target.file_name))
                        && let Some(renamed) =
                            path.to_string().rsplit('\\').next().map(String::from)
                    {
                        let renamed = format!("{}{}", &chainload[..directory], renamed);
                        let mut context = entry_context.fork();
                        context.set("chainload", renamed);
                        entry_context = context.freeze();
                    }
                    // Tell the system where the counter is, so it can mark the boot as good.
                    let path = edera_sprout_bls::boot_path(&path.to_string());
                    advisory(
                        BootloaderInterface::set_boot_count_path(&path)
                            .context("unable to set boot count path in bootloader interface"),
                    );
                }
                Err(error) => warn!(
                    "unable to update boot counter of entry {}: {:#}",
                    entry.name(),
                    error
                ),
            }
        }

        // Decide whether a failure to start the entry reboots the machine. This is only decided now,
        // as an earlier failure did not use up a try, so a reboot would not make any progress.
        *reboot_on_error = loader_conf
            .reboot_on_error
            .should_reboot(consumed_tries_left);

        // Finalize, fail-closed validate, and publish the canonical PhiLia093 handoff contract
        // as an ACPI_RECLAIM EFI Configuration Table kept alive across entry execution.
        handoff.stage = philia093::BootStage::Handoff;
        let handoff_bytes = handoff
            .to_bytes()
            .map_err(|err| anyhow::anyhow!("philia093 handoff contract invalid: {:?}", err))?;
        let installed_handoff = eficore::philia::InstalledPhiliaHandoff::install(&handoff_bytes)?;
        info!(
            "philia093 handoff: version={} stage={} boot_pool={:?} secure_boot={:?} \
             dma={:?}(locked={}) drtm={:?}(active={}, slb=0x{:x}+{}) \
             vdb=(req={}, loaded={}, epoch={}) acpi_flags=0x{:08x} \
             tpm2_pcr_banks=0x{:08x} table=0x{:x} crc32=0x{:08x}",
            handoff.version,
            handoff.stage,
            handoff.boot_pool,
            handoff.secure_boot,
            handoff.dma_policy,
            handoff.dma_locked,
            handoff.drtm_policy,
            handoff.drtm_active,
            handoff.slb_base_phys,
            handoff.slb_size_bytes,
            handoff.driver_blocklist_required,
            handoff.driver_blocklist_loaded,
            handoff.driver_blocklist_epoch,
            handoff.acpi_table_flags,
            handoff.tpm2_pcr_banks,
            installed_handoff.addr(),
            installed_handoff.crc32()
        );

        // Execute all the actions for the selected entry while `installed_handoff` stays live.
        for action in &entry.declaration().actions {
            let action = entry_context.stamp(action);
            actions::execute(entry_context.clone(), &action)
                .context(format!("unable to execute action '{}'", action))?;
        }
        drop(installed_handoff);

        // Once the image returns, which is not usual, systemd-boot shows the menu again and waits,
        // while outside of strict mode Sprout goes on to exit to the firmware.
        if strict {
            info!("the boot entry returned, showing the menu again");
            force_boot_menu = true;
            wait_for_user = true;
            menu_disabled = false;
            continue;
        }
        info!(
            "the boot entry returned, so Sprout exits to the firmware \
             (systemd-boot and strict mode show the menu again)"
        );
        break;
    }

    Ok(())
}

/// Runs the Sprout bootloader application using the binary's embedded `.sbat` section bytes.
///
/// Kept in the `#![forbid(unsafe_code)]` library crate so only the UEFI entry-point symbol
/// trampoline and `.sbat` linker section attribute reside in the binary crate.
pub fn run_app(sbat_bytes: &[u8]) -> Status {
    // Initialize the basic UEFI environment.
    // If initialization fails, we will return ABORTED.
    // NOTE: This function will also initialize the logger.
    // The logger will panic if it is unable to initialize.
    // It is guaranteed that if this returns, the logger is initialized.
    if let Err(error) = setup::init() {
        error!("unable to initialize environment: {}", error);
        return Status::ABORTED;
    }

    // Register an ExitBootServices notification so ElyMalloc's Boot Services pointers are
    // severed atomically if a chainloaded image exits Boot Services. Dropped cleanly if
    // Sprout returns to firmware without exiting Boot Services.
    let _ebs_guard = match eficore::allocator::register_exit_boot_services_hook() {
        Ok(guard) => Some(guard),
        Err(error) => {
            warn!(
                "unable to register ExitBootServices allocator hook: {:#}",
                error
            );
            None
        }
    };

    // Run Sprout, then handle the error.
    let mut reboot_on_error = false;
    let result = run(sbat_bytes, &mut reboot_on_error);
    if let Err(ref error) = result {
        // Print an error trace.
        error!("sprout encountered an error: {}", error);
        for (index, stack) in error.chain().enumerate() {
            error!("[{}]: {}", index, stack);
        }
        // Sleep to allow the user to read the error. A reboot is announced first, so it is
        // known why the machine is about to reset.
        if reboot_on_error {
            error!(
                "rebooting in {} seconds after a failure to start the boot entry",
                DELAY_ON_ERROR.as_secs()
            );
        }
        uefi::boot::stall(DELAY_ON_ERROR);

        // Reboot when asked to, so that the next boot can use the next try or entry.
        if reboot_on_error {
            uefi::runtime::reset(ResetType::COLD, Status::SUCCESS, None);
        }
        return Status::ABORTED;
    }

    // Sprout doesn't necessarily guarantee anything was booted.
    // If we reach here, we will exit back to whoever called us.
    Status::SUCCESS
}
