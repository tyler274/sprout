#!/usr/bin/env bash
# Headless OVMF (enforcing Secure Boot) + swtpm verification for Sprout Core Isolation:
#   1. valid-vdb-load-and-nv-epoch: Signed .vdb PE (epoch 2) passes ShimLockProtocol Authenticode
#      check, measures into TPM2 PCR 5, ratchets boot-services-only SproutDriverBlocklistMinEpoch
#      (BS+NV, no RUNTIME_ACCESS), logs honest best-effort DMA/SKINIT degradation, and boots payload.
#   2. tampered-vdb-rejected: 1-byte tamper in signed .vdb PE fails Authenticode verification closed.
#   3. downgraded-vdb-epoch-rejected: Validly-signed epoch 1 .vdb PE fails anti-rollback against
#      persisted SproutDriverBlocklistMinEpoch=2 from Case 1's OVMF_VARS.fd.
#   4. revoked-driver-blocked: Validly-signed sprout-test-driver.efi matching a .vdb SHA-256 rule is
#      blocked by ImageLoader::load() before executing its entry point.
#   5. dma-required-refused: dma-lock-policy="required" refuses boot cleanly without IOMMU/DMA-lock.
#   6. drtm-required-refused: drtm-policy="required" refuses boot cleanly without AMD SKINIT DRTM.
#
# Uses ephemeral PK/KEK/db keys and a temporary directory; never touches /var/lib/sbctl.
# Usage: ./hack/dev/run/core-isolation-smoke.sh [debug|release]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PROFILE="${1:-debug}"
TIMEOUT_SECS="${TIMEOUT_SECS:-60}"
QEMU_ACCEL="${QEMU_ACCEL:-tcg}"
SKIP_BUILD="${SKIP_BUILD:-0}"

case "${PROFILE}" in
debug)
	CARGO_PROFILE_ARGS=()
	TARGET_SUBDIR="debug"
	;;
release)
	CARGO_PROFILE_ARGS=(--release)
	TARGET_SUBDIR="release"
	;;
*)
	echo "ERROR: unsupported profile '${PROFILE}' (expected 'debug' or 'release')" >&2
	exit 2
	;;
esac

die() {
	echo "ERROR: $*" >&2
	exit 1
}

require_cmd() {
	command -v "$1" >/dev/null 2>&1 || die "required command not found in PATH: $1"
}

for cmd in qemu-system-x86_64 swtpm sbsign sbverify openssl virt-fw-vars parted mkfs.vfat mmd mcopy python3 sha256sum; do
	require_cmd "${cmd}"
done

find_ovmf() {
	OVMF_CODE="${OVMF_CODE:-${OVMF_CODE_PATH:-}}"
	OVMF_VARS="${OVMF_VARS:-${OVMF_VARS_PATH:-}}"
	if [[ -n "${OVMF_CODE}" && -n "${OVMF_VARS}" ]]; then
		return 0
	fi
	local pair
	for pair in \
		"/usr/share/OVMF/OVMF_CODE_4M.secboot.fd:/usr/share/OVMF/OVMF_VARS_4M.fd" \
		"/usr/share/OVMF/OVMF_CODE_4M.secboot.fd:/usr/share/OVMF/OVMF_VARS_4M.ms.fd" \
		"/usr/share/OVMF/OVMF_CODE.secboot.fd:/usr/share/OVMF/OVMF_VARS.fd" \
		"/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd" \
		"/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd"; do
		local code="${pair%%:*}"
		local vars="${pair#*:}"
		if [[ -r "${code}" && -r "${vars}" ]]; then
			OVMF_CODE="${code}"
			OVMF_VARS="${vars}"
			return 0
		fi
	done
	die "unable to locate Secure Boot OVMF firmware; set OVMF_CODE and OVMF_VARS"
}

find_ovmf

if [[ "${SKIP_BUILD}" != "1" ]]; then
	(
		cd "${ROOT_DIR}"
		cargo build --target x86_64-unknown-uefi "${CARGO_PROFILE_ARGS[@]}" \
			--bin philia093 \
			--bin sprout-test-payload \
			--bin sprout-test-driver \
			--bin sprout-test-shim
	)
fi

SPROUT_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/philia093.efi"
PAYLOAD_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-payload.efi"
DRIVER_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-driver.efi"
SHIM_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-shim.efi"

for bin in "${SPROUT_EFI}" "${PAYLOAD_EFI}" "${DRIVER_EFI}" "${SHIM_EFI}"; do
	[[ -f "${bin}" ]] || die "required binary missing: ${bin}"
done

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sprout-core-isolation.XXXXXX")"
SWTPM_PID=""

cleanup() {
	if [[ -n "${SWTPM_PID}" ]] && kill -0 "${SWTPM_PID}" 2>/dev/null; then
		kill "${SWTPM_PID}" 2>/dev/null || true
		wait "${SWTPM_PID}" 2>/dev/null || true
	fi
	rm -rf "${WORKDIR}"
}
trap cleanup EXIT

# Generate ephemeral PK/KEK/db keys inside WORKDIR (never touching /var/lib/sbctl).
PKI_DIR="${WORKDIR}/pki"
mkdir -p "${PKI_DIR}/PK" "${PKI_DIR}/KEK" "${PKI_DIR}/db"
for role in PK KEK db; do
	openssl req -newkey rsa:2048 -nodes \
		-keyout "${PKI_DIR}/${role}/${role}.key" \
		-new -x509 -sha256 -days 1 \
		-subj "/CN=Sprout Core Isolation Test ${role}/" \
		-out "${PKI_DIR}/${role}/${role}.pem" >/dev/null 2>&1
done

OWNER_GUID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
ENROLLED_VARS="${WORKDIR}/OVMF_VARS.enrolled.fd"
virt-fw-vars \
	-i "${OVMF_VARS}" \
	-o "${ENROLLED_VARS}" \
	--set-pk "${OWNER_GUID}" "${PKI_DIR}/PK/PK.pem" \
	--add-kek "${OWNER_GUID}" "${PKI_DIR}/KEK/KEK.pem" \
	--add-db "${OWNER_GUID}" "${PKI_DIR}/db/db.pem" \
	--sb >/dev/null

sign_efi() {
	local src="$1"
	local dst="$2"
	sbsign \
		--key "${PKI_DIR}/db/db.key" \
		--cert "${PKI_DIR}/db/db.pem" \
		--output "${dst}" \
		"${src}" >/dev/null
	sbverify --cert "${PKI_DIR}/db/db.pem" "${dst}" >/dev/null
}

# Appends a `.vdb` section to an unsigned PE32+ image and records its file offset for tamper tests.
build_vdb_pe() {
	local csv_content="$1"
	local out_signed="$2"
	local offset_file="${3:-}"
	local unsigned_pe="${WORKDIR}/vdb-unsigned.efi"

	python3 - "${DRIVER_EFI}" "${unsigned_pe}" "${csv_content}" "${offset_file}" <<'PY'
import struct
import sys

src_path, dst_path, csv_text, offset_path = sys.argv[1:5]
data = bytearray(open(src_path, "rb").read())
payload = csv_text.encode("utf-8")

def align_up(val: int, align: int) -> int:
    return (val + align - 1) // align * align

e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
assert data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00", "missing PE signature"
coff = e_lfanew + 4
num_sections = struct.unpack_from("<H", data, coff + 2)[0]
size_opt_hdr = struct.unpack_from("<H", data, coff + 16)[0]
opt = coff + 20
magic = struct.unpack_from("<H", data, opt)[0]
assert magic == 0x020B, f"expected PE32+ (0x020b), got {magic:#x}"
section_align = struct.unpack_from("<I", data, opt + 32)[0]
file_align = struct.unpack_from("<I", data, opt + 36)[0]
size_of_headers = struct.unpack_from("<I", data, opt + 60)[0]
sec_dir_off, sec_dir_size = struct.unpack_from("<II", data, opt + 112 + 4 * 8)
assert (sec_dir_off, sec_dir_size) == (0, 0), "input PE must be unsigned"

sec_tab = opt + size_opt_hdr
new_sec_hdr_off = sec_tab + num_sections * 40
assert new_sec_hdr_off + 40 <= size_of_headers, "no room in PE headers for .vdb section"

max_va_end = 0
for i in range(num_sections):
    off = sec_tab + i * 40
    vsize, vaddr, rsize = struct.unpack_from("<III", data, off + 8)
    end = vaddr + max(vsize, rsize)
    if end > max_va_end:
        max_va_end = end

new_vaddr = align_up(max_va_end, section_align)
new_ptr_raw = align_up(len(data), file_align)
new_raw_size = align_up(len(payload), file_align)
new_size_of_image = align_up(new_vaddr + new_raw_size, section_align)

# IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE
chars = 0x42000040
hdr = struct.pack(
    "<8sIIIIIIHHI",
    b".vdb\x00\x00\x00\x00",
    len(payload),
    new_vaddr,
    new_raw_size,
    new_ptr_raw,
    0,
    0,
    0,
    0,
    chars,
)
data[new_sec_hdr_off:new_sec_hdr_off + 40] = hdr
size_of_init_data = struct.unpack_from("<I", data, opt + 8)[0]
struct.pack_into("<H", data, coff + 2, num_sections + 1)
struct.pack_into("<I", data, opt + 8, size_of_init_data + new_raw_size)
struct.pack_into("<I", data, opt + 56, new_size_of_image)
struct.pack_into("<I", data, opt + 64, 0)  # CheckSum recalculated by sbsign

out = bytearray(data)
out.extend(b"\x00" * (new_ptr_raw - len(out)))
out.extend(payload)
out.extend(b"\x00" * (new_raw_size - len(payload)))
open(dst_path, "wb").write(out)

if offset_path:
    open(offset_path, "w").write(f"{new_ptr_raw}\n")
PY

	sign_efi "${unsigned_pe}" "${out_signed}"
}

SHIM_SIGNED="${WORKDIR}/BOOTX64.EFI"
SPROUT_SIGNED="${WORKDIR}/sproutx64.efi"
PAYLOAD_SIGNED="${WORKDIR}/payload.efi"
DRIVER_SIGNED="${WORKDIR}/testdrv.efi"
sign_efi "${SHIM_EFI}" "${SHIM_SIGNED}"
sign_efi "${SPROUT_EFI}" "${SPROUT_SIGNED}"
sign_efi "${PAYLOAD_EFI}" "${PAYLOAD_SIGNED}"
sign_efi "${DRIVER_EFI}" "${DRIVER_SIGNED}"
DRIVER_SHA256="$(sha256sum "${DRIVER_SIGNED}" | awk '{print $1}')"

pack_esp() {
	local img="$1"
	local toml_src="$2"
	local vdb_src="${3:-}"
	local include_driver="${4:-0}"
	local fat_img="${img}.fat"

	rm -f "${img}" "${fat_img}"
	truncate -s 40M "${img}"
	parted -s "${img}" mklabel gpt mkpart ESP fat32 1MiB 39MiB set 1 esp on
	truncate -s 38M "${fat_img}"
	mkfs.vfat -F 32 -n "SPROUTCI" "${fat_img}" >/dev/null

	mmd -i "${fat_img}" ::/EFI ::/EFI/BOOT ::/EFI/sprout ::/EFI/sprout/drivers ::/EFI/Linux
	mcopy -i "${fat_img}" "${SHIM_SIGNED}" ::/EFI/BOOT/BOOTX64.EFI
	mcopy -i "${fat_img}" "${SPROUT_SIGNED}" ::/EFI/sprout/sproutx64.efi
	mcopy -i "${fat_img}" "${PAYLOAD_SIGNED}" ::/EFI/Linux/payload.efi
	mcopy -i "${fat_img}" "${toml_src}" ::/sprout.toml
	if [[ -n "${vdb_src}" ]]; then
		mcopy -i "${fat_img}" "${vdb_src}" ::/EFI/sprout/vdb.efi
	fi
	if [[ "${include_driver}" == "1" ]]; then
		mcopy -i "${fat_img}" "${DRIVER_SIGNED}" ::/EFI/sprout/drivers/testdrv.efi
	fi

	dd if="${fat_img}" of="${img}" bs=1M seek=1 conv=notrunc status=none
	rm -f "${fat_img}"
}

run_case() {
	local name="$1"
	local img="$2"
	local vars_in="$3"
	local stop_pattern="$4"
	local case_dir="${WORKDIR}/run-${name}"
	mkdir -p "${case_dir}/tpm"
	local vars_copy="${case_dir}/OVMF_VARS.fd"
	cp "${vars_in}" "${vars_copy}"
	chmod u+w "${vars_copy}"

	local serial_log="${case_dir}/serial.log"
	local stderr_log="${case_dir}/qemu.stderr.log"
	local swtpm_log="${case_dir}/swtpm.log"
	local tpm_sock="${case_dir}/tpm/swtpm.sock"
	: >"${serial_log}"

	swtpm socket \
		--tpmstate "dir=${case_dir}/tpm" \
		--ctrl "type=unixio,path=${tpm_sock}" \
		--tpm2 \
		--log "file=${swtpm_log}" &
	SWTPM_PID=$!

	local i
	for i in $(seq 1 50); do
		[[ -S "${tpm_sock}" ]] && break
		sleep 0.1
	done
	[[ -S "${tpm_sock}" ]] || die "swtpm socket failed to start for ${name}"

	local -a qemu_args=(
		-machine "q35,smm=on"
		-m 512M
		-no-user-config
		-nodefaults
		-display none
		-serial stdio
		-global "driver=cfi.pflash01,property=secure,value=on"
		-drive "if=pflash,format=raw,unit=0,readonly=on,file=${OVMF_CODE}"
		-drive "if=pflash,format=raw,unit=1,file=${vars_copy}"
		-drive "if=virtio,format=raw,readonly=on,file=${img}"
		-chardev "socket,id=chrtpm,path=${tpm_sock}"
		-tpmdev "emulator,id=tpm0,chardev=chrtpm"
		-device "tpm-crb,tpmdev=tpm0"
	)
	if [[ "${QEMU_ACCEL}" == "kvm" ]]; then
		qemu_args+=(-accel kvm -cpu host)
	else
		qemu_args+=(-accel tcg -cpu max)
	fi

	qemu-system-x86_64 "${qemu_args[@]}" </dev/null >"${serial_log}" 2>"${stderr_log}" &
	local qemu_pid=$!

	local deadline=$(($(date +%s) + TIMEOUT_SECS))
	while kill -0 "${qemu_pid}" 2>/dev/null; do
		if grep -aEq "${stop_pattern}" "${serial_log}" 2>/dev/null; then
			sleep 0.3
			break
		fi
		[[ "$(date +%s)" -ge "${deadline}" ]] && break
		sleep 0.2
	done
	kill "${qemu_pid}" >/dev/null 2>&1 || true
	wait "${qemu_pid}" >/dev/null 2>&1 || true

	if kill -0 "${SWTPM_PID}" 2>/dev/null; then
		kill "${SWTPM_PID}" 2>/dev/null || true
		wait "${SWTPM_PID}" 2>/dev/null || true
	fi
	SWTPM_PID=""

	LAST_SERIAL_LOG="${serial_log}"
	LAST_VARS_OUT="${vars_copy}"
}

assert_grep() {
	local pattern="$1"
	local file="$2"
	local msg="$3"
	if ! grep -aEq "${pattern}" "${file}"; then
		echo "FAIL: ${msg} (missing pattern: ${pattern})" >&2
		tail -n 80 "${file}" >&2 || true
		exit 1
	fi
}

assert_not_grep() {
	local pattern="$1"
	local file="$2"
	local msg="$3"
	if grep -aEq "${pattern}" "${file}"; then
		echo "FAIL: ${msg} (unexpected pattern: ${pattern})" >&2
		tail -n 80 "${file}" >&2 || true
		exit 1
	fi
}

# ==============================================================================
# Case 1: Valid signed .vdb PE (epoch 2), PCR 5 measurement, BootPersistent NV
#         epoch ratchet, and honest best-effort DMA/SKINIT degradation.
# ==============================================================================
echo "[case 1] valid signed .vdb PE + PCR 5 measurement + BootPersistent NV epoch + best-effort DMA/DRTM"
VDB_EPOCH2="${WORKDIR}/vdb-epoch2.efi"
VDB_EPOCH2_OFF="${WORKDIR}/vdb-epoch2.off"
BENIGN_SHA256="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
build_vdb_pe $'vdb,1,2\nsha256,'"${BENIGN_SHA256}"$'\n' "${VDB_EPOCH2}" "${VDB_EPOCH2_OFF}"
VDB_EPOCH2_SHA256="$(sha256sum "${VDB_EPOCH2}" | awk '{print $1}')"

TOML_C1="${WORKDIR}/c1.toml"
cat >"${TOML_C1}" <<'EOF'
version = 1

[options]
menu-timeout = 0
autoconfigure = true

[security]
driver-blocklist = "\\EFI\\sprout\\vdb.efi"
driver-blocklist-required = true
driver-blocklist-min-epoch = 1
dma-lock-policy = "best-effort"
drtm-policy = "best-effort"
EOF
pack_esp "${WORKDIR}/c1.img" "${TOML_C1}" "${VDB_EPOCH2}" 0
run_case "valid-vdb" "${WORKDIR}/c1.img" "${ENROLLED_VARS}" "SPROUT_TEST_PAYLOAD_OK"
LOG_C1="${LAST_SERIAL_LOG}"
VARS_EPOCH2="${LAST_VARS_OUT}"

assert_grep "SB_ENFORCING=1" "${LOG_C1}" "Secure Boot enforcing"
assert_grep "security posture: secure_boot=user \(enforcing\), shim=present" "${LOG_C1}" "ShimLockProtocol active"
assert_grep "SPROUT_TEST_SHIM_VERIFY=SUCCESS" "${LOG_C1}" "OVMF Authenticode verified signed .vdb PE"
assert_grep "loaded verified driver blocklist.*epoch=2, nv_epoch_ratcheted=2" "${LOG_C1}" "blocklist loaded and NV epoch ratcheted to 2"
assert_grep "core isolation: dma_lock=UnprotectedDegraded \(acpi_rsdp=true, acpi_ivrs=false, acpi_dmar=false, iommu_dma_remap=false, preboot_dma_lock=false\), drtm=DegradedToStatic \{ reason: NoSkinitSupport \} \(amd_skinit=false, tpm2_present=true, tpm2_drtm_pcrs=false\)" "${LOG_C1}" "best-effort DMA/SKINIT degradation logged honestly"
assert_grep "TCG2_EVENT pcr=5 alg=sha256 digest=${VDB_EPOCH2_SHA256} desc=sprout: driver blocklist" "${LOG_C1}" "signed .vdb PE measured into TPM2 PCR 5"
assert_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_C1}" "payload booted cleanly"

# Verify SproutDriverBlocklistMinEpoch on host in OVMF_VARS.fd: BS+NV (0x3), NO RT (0x4),
# vendor GUID 7e3d4f90-2b6a-4c8f-9e12-5d0f8c3a6b41, value = b"VDB1" + LE u32(2).
virt-fw-vars -i "${VARS_EPOCH2}" --output-json "${WORKDIR}/vars-c1.json" >/dev/null
python3 - "${WORKDIR}/vars-c1.json" <<'PY'
import json
import sys

dump = json.load(open(sys.argv[1], "r", encoding="utf-8"))
matches = [
    v for v in dump["variables"]
    if v.get("name") == "SproutDriverBlocklistMinEpoch"
]
assert len(matches) == 1, f"expected 1 SproutDriverBlocklistMinEpoch entry, got: {matches}"
var = matches[0]
assert var["guid"].lower() == "7e3d4f90-2b6a-4c8f-9e12-5d0f8c3a6b41", f"wrong vendor GUID: {var}"
# UEFI attributes: NON_VOLATILE=0x1, BOOTSERVICE_ACCESS=0x2, RUNTIME_ACCESS=0x4
assert var["attr"] == 0x3, f"expected attr=0x3 (NV|BS, no RT), got {var['attr']:#x}: {var}"
assert var["data"].lower() == "5644423102000000", f"expected VDB1+LE(2), got {var['data']!r}"
print("  verified OVMF_VARS.fd: SproutDriverBlocklistMinEpoch attr=0x3 (NV|BS, no RT) data=5644423102000000")
PY
echo "  PASS: Case 1"

# ==============================================================================
# Case 2: Tampered .vdb PE signature rejected fail-closed.
# ==============================================================================
echo "[case 2] negative: tampered .vdb PE rejected fail-closed"
VDB_TAMPERED="${WORKDIR}/vdb-tampered.efi"
cp "${VDB_EPOCH2}" "${VDB_TAMPERED}"
python3 - "${VDB_TAMPERED}" "$(cat "${VDB_EPOCH2_OFF}")" <<'PY'
import sys

path = sys.argv[1]
off = int(sys.argv[2])
data = bytearray(open(path, "rb").read())
data[off] ^= 0x01  # Flip 1 bit in .vdb payload after signing.
open(path, "wb").write(data)
PY
pack_esp "${WORKDIR}/c2.img" "${TOML_C1}" "${VDB_TAMPERED}" 0
run_case "tampered-vdb" "${WORKDIR}/c2.img" "${ENROLLED_VARS}" "driver blocklist PE failed shim verification"
LOG_C2="${LAST_SERIAL_LOG}"

assert_grep "SPROUT_TEST_SHIM_VERIFY=(SECURITY_VIOLATION|ACCESS_DENIED)" "${LOG_C2}" "OVMF rejected tampered .vdb PE signature"
assert_grep "driver blocklist PE failed shim verification" "${LOG_C2}" "Sprout aborted on failed .vdb signature"
assert_not_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_C2}" "payload must not boot on tampered .vdb PE"
echo "  PASS: Case 2"

# ==============================================================================
# Case 3: Downgraded .vdb epoch (1 < persisted NV epoch 2) rejected fail-closed.
# ==============================================================================
echo "[case 3] negative: downgraded .vdb epoch (1 < persisted 2) rejected fail-closed"
VDB_EPOCH1="${WORKDIR}/vdb-epoch1.efi"
build_vdb_pe $'vdb,1,1\nsha256,'"${BENIGN_SHA256}"$'\n' "${VDB_EPOCH1}"
pack_esp "${WORKDIR}/c3.img" "${TOML_C1}" "${VDB_EPOCH1}" 0
# Reuse Case 1's OVMF_VARS.fd where SproutDriverBlocklistMinEpoch = 2 is already persisted!
run_case "downgraded-vdb" "${WORKDIR}/c3.img" "${VARS_EPOCH2}" "driver blocklist epoch 1 is older than stored minimum 2"
LOG_C3="${LAST_SERIAL_LOG}"

assert_grep "SPROUT_TEST_SHIM_VERIFY=SUCCESS" "${LOG_C3}" "epoch-1 PE had valid signature (testing anti-rollback, not sig)"
assert_grep "driver blocklist epoch 1 is older than stored minimum 2" "${LOG_C3}" "anti-rollback rejected downgraded .vdb epoch"
assert_not_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_C3}" "payload must not boot on downgraded .vdb epoch"
echo "  PASS: Case 3"

# ==============================================================================
# Case 4: Validly-signed EFI driver matching a .vdb SHA-256 entry blocked by ImageLoader::load().
# ==============================================================================
echo "[case 4] negative: revoked signed EFI driver blocked by ImageLoader::load()"
VDB_REVOKE="${WORKDIR}/vdb-revoke.efi"
build_vdb_pe $'vdb,1,3\nsha256,'"${DRIVER_SHA256}"$'\n' "${VDB_REVOKE}"
TOML_C4="${WORKDIR}/c4.toml"
cat >"${TOML_C4}" <<'EOF'
version = 1

[options]
menu-timeout = 0
autoconfigure = true

[security]
driver-blocklist = "\\EFI\\sprout\\vdb.efi"
driver-blocklist-required = true
driver-blocklist-min-epoch = 1

[drivers.testdrv]
path = "\\EFI\\sprout\\drivers\\testdrv.efi"
provides = "filesystems"
EOF
pack_esp "${WORKDIR}/c4.img" "${TOML_C4}" "${VDB_REVOKE}" 1
run_case "revoked-driver" "${WORKDIR}/c4.img" "${ENROLLED_VARS}" "vulnerable driver blocklist rejected image: RevokedSha256"
LOG_C4="${LAST_SERIAL_LOG}"

assert_grep "loaded verified driver blocklist.*epoch=3" "${LOG_C4}" "revocation blocklist epoch 3 loaded"
assert_grep "vulnerable driver blocklist rejected image: RevokedSha256" "${LOG_C4}" "ImageLoader::load blocked revoked driver SHA-256"
assert_not_grep "SPROUT_TEST_DRIVER_OK" "${LOG_C4}" "revoked driver entry point must never execute"
assert_not_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_C4}" "payload must not boot when driver is revoked"
echo "  PASS: Case 4"

# ==============================================================================
# Case 5: dma-lock-policy="required" refuses boot cleanly without IOMMU/DMA-lock.
# ==============================================================================
echo "[case 5] negative: dma-lock-policy=required refuses boot cleanly on QEMU"
TOML_C5="${WORKDIR}/c5.toml"
cat >"${TOML_C5}" <<'EOF'
version = 1

[options]
menu-timeout = 0
autoconfigure = true

[security]
dma-lock-policy = "required"
drtm-policy = "best-effort"
EOF
pack_esp "${WORKDIR}/c5.img" "${TOML_C5}" "" 0
run_case "dma-required" "${WORKDIR}/c5.img" "${ENROLLED_VARS}" "core isolation policy refused boot"
LOG_C5="${LAST_SERIAL_LOG}"

assert_grep "core isolation: dma_lock=Refused.*drtm=DegradedToStatic" "${LOG_C5}" "DMA required refused and DRTM degraded"
assert_grep "core isolation policy refused boot: dma_lock=Refused" "${LOG_C5}" "Sprout refused boot fail-closed"
assert_not_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_C5}" "payload must not boot when DMA lock required is unmet"
echo "  PASS: Case 5"

# ==============================================================================
# Case 6: drtm-policy="required" refuses boot cleanly without AMD SKINIT DRTM.
# ==============================================================================
echo "[case 6] negative: drtm-policy=required refuses boot cleanly on non-SKINIT QEMU"
TOML_C6="${WORKDIR}/c6.toml"
cat >"${TOML_C6}" <<'EOF'
version = 1

[options]
menu-timeout = 0
autoconfigure = true

[security]
dma-lock-policy = "disabled"
drtm-policy = "required"
EOF
pack_esp "${WORKDIR}/c6.img" "${TOML_C6}" "" 0
run_case "drtm-required" "${WORKDIR}/c6.img" "${ENROLLED_VARS}" "core isolation policy refused boot"
LOG_C6="${LAST_SERIAL_LOG}"

assert_grep "core isolation policy refused boot: dma_lock=DisabledByPolicy, drtm=Refused \{ reason: NoSkinitSupport \}" "${LOG_C6}" "Sprout refused boot without SKINIT"
assert_not_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_C6}" "payload must not boot when DRTM required is unmet"
echo "  PASS: Case 6"

echo "OK: all 6 live OVMF Secure Boot + swtpm Core Isolation smoke cases passed"
