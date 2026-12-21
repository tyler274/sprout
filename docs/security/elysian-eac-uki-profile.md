# Opt-in `elysian-eac` UKI Profile

`[security.eac]` configures an opt-in hardened Unified Kernel Image (UKI) boot
profile intended for systems that require integrity lockdown and TPM2 PCR
attestation (such as Epic Games Easy Anti-Cheat v2 partner enrollment).

Default behavior is unchanged: `mode = "disabled"`.

## Required Enforcing Baseline

When `mode = "enforce"`, Sprout's config validator requires all of the
following invariants (fail-closed):

- Kernel command-line tokens:
  - `lockdown=integrity` (or `lockdown=confidentiality`)
  - `module.sig_enforce=1`
  - `kexec_load_disabled=1`
  - `iommu.passthrough=0`
- UEFI Secure Boot verified (`secure-boot-required = true`)
- TPM2 PCR policy active (`tpm-pcr-policy-required = true`)
- PCR bitmask covering PCRs `0`, `2`, `4`, `7`, `11`, and `14`
  (`EAC_REQUIRED_PCR_MASK = 0x4895`)
- Anti-rollback CA epoch floor `ca-min-epoch >= 1`

## Example Configuration

```toml
[security.eac]
mode = "enforce"
profile-name = "elysian-eac"
lockdown-mode = "integrity"
module-sig-enforce = true
kexec-load-disabled = true
iommu-passthrough = false
secure-boot-required = true
tpm-pcr-policy-required = true
pcr-mask = 18581
ca-min-epoch = 1
```

## Secrets Policy

Sprout stores **no** signing keys, CA certificates, or anti-cheat enrollment
tokens in this repository. All signing material is managed offline inside the
operator's air-gapped HSM during the enrollment ceremony.
