/// Wrapper enforcing 512-byte alignment for the `.sbat` PE section payload.
#[repr(C, align(512))]
struct SbatSection([u8; {size}]);

/// Define the SBAT attestation by including the sbat.csv file.
/// See this document for more details: <https://github.com/rhboot/shim/blob/main/SBAT.md>
/// NOTE: This data must be aligned by 512 bytes.
#[used]
#[unsafe(link_section = ".sbat")]
static SBAT: SbatSection = SbatSection(*include_bytes!(concat!(env!("OUT_DIR"), "/sbat.out")));

/// Returns the embedded `.sbat` section bytes for self-revocation checks.
pub fn bytes() -> &'static [u8] {
    &SBAT.0
}
