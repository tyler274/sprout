# PhiLia093

`philia093` is the bootloader identity and boot-contract crate for **PhiLia093**,
the evolution of the [Sprout](https://github.com/tyler274/sprout) UEFI bootloader.

This crate is `#![no_std]`, zero-dependency, and `#![forbid(unsafe_code)]`. It
defines the shared version, boot-stage, security-posture, core-isolation policy,
boot-pool kind, and kernel handoff contract types that downstream tools and the
[Elysia](https://github.com/tyler274/moss-kernel) kernel can depend on without
pulling in UEFI firmware bindings.

## Roadmap

- Custom-key and Shim-chained UEFI Secure Boot enforcement with SBAT and `.vdb`
  driver blocklist anti-rollback (`SproutDriverBlocklistMinEpoch`).
- TPM 2.0 measured boot covering configuration, policy, and kernel artifacts
  (PCR 5, PCR 7, PCR 11, and PCR 12).
- Core Isolation policy evaluation for pre-boot DMA locking and AMD SKINIT DRTM.
- Read-only OpenZFS Boot-on-ZFS (`single`, `mirror`, `raidz1`, snapshot boot)
  behind a Stage-1 FAT32 ESP fallback.
- Explicit, versioned handoff contract to the Elysia kernel.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
