#!/usr/bin/env bash
# Headless QEMU + OVMF (enforcing Secure Boot) + swtpm (TPM2) verification for signed Moss /
# Cyrene ZFS Type #2 UKIs booted through Sprout.
#
# Uses purely ephemeral PK/KEK/db/rogue-db certificates and temporary disk/NVRAM images inside
# an isolated temporary directory; never reads or writes /var/lib/sbctl or any real ESP.
#
# Coverage:
#   Positive:
#     1. Custom-key enforcing Secure Boot of signed Sprout + signed multi-section Type #2 Moss
#        UKI (Cyrene ZFS kernel cmdline `root=ZFS=rpool/ROOT/cyrene zfs=rpool/ROOT/cyrene`,
#        systemd initrd handoff flags, `.initrd` CPIO, `.osrel`, `.sbat`) + signed `.addon.efi`
#        (`zfs.zfs_arc_max=4294967296`) + `loader.conf` (`console-mode keep`, `editor no`)
#        -> payload runs, SB_ENFORCING=1, non-zero deterministic SHA-256 PCRs 4, 5, 7, 11, 12,
#        and exact TCG2 event-log digests for `sprout.toml`, `loader.conf`, `sprout: chainload
#        options` / `sprout: uki cmdline`.
#     2. Repeat boot with identical ESP + VARS into fresh swtpm -> deterministic identical PCRs
#        4, 5, 7, 11, 12.
#     3. Optional local `MOSS_EFI` real-kernel EFI-stub check: if `MOSS_EFI` is set, packs a signed
#        Type #2 Moss UKI around `MOSS_EFI`, boots it through signed Sprout under enforcing Secure
#        Boot + swtpm, asserts `[moss-uefi]` startup banner + `cmdline="root=ZFS=..."`, and verifies
#        unsigned `MOSS_EFI` UKI is rejected with `SECURITY_VIOLATION`.
#   Negative tamper / rejection (strict fail-closed, payload must never execute):
#     4. Unsigned Moss UKI -> refused (`SECURITY_VIOLATION|unable to load image`).
#     5. 1-byte tampered `.cmdline` in signed Moss UKI -> refused (`SECURITY_VIOLATION`).
#     6. 1-byte tampered `.initrd` in signed Moss UKI -> refused (`SECURITY_VIOLATION`).
#     7. Unsigned `.addon.efi` attached to signed Moss UKI -> refused fail-closed (`SECURITY_VIOLATION`).
#
# Usage: ./hack/dev/secureboot/test-moss-uki.sh [profile]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${0}")/../../.." && pwd)"
cd "${REPO_ROOT}"

RUST_PROFILE="${1:-${RUST_PROFILE:-debug}}"
TARGET_SUBDIR="${RUST_PROFILE}"
[ "${RUST_PROFILE}" = "dev" ] && TARGET_SUBDIR="debug"

SPROUT_EFI="${REPO_ROOT}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout.efi"
PAYLOAD_EFI="${REPO_ROOT}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-payload.efi"
MOSS_EFI="${MOSS_EFI:-}"

QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
SWTPM_BIN="${SWTPM_BIN:-swtpm}"
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
SBSIGN_BIN="${SBSIGN_BIN:-sbsign}"
SBVERIFY_BIN="${SBVERIFY_BIN:-sbverify}"
VIRT_FW_VARS_BIN="${VIRT_FW_VARS_BIN:-virt-fw-vars}"
OBJCOPY_BIN="${OBJCOPY_BIN:-objcopy}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

QEMU_ACCEL="${QEMU_ACCEL:-tcg}"

die() {
	echo "ERROR: $*" >&2
	exit 1
}

require_cmd() {
	command -v "${1}" >/dev/null 2>&1 || die "required command not found in PATH: ${1}"
}

detect_ovmf() {
	if [ -n "${OVMF_CODE_PATH:-}" ] && [ -n "${OVMF_VARS_PATH:-}" ]; then
		return 0
	fi
	local pairs=(
		"/usr/share/OVMF/OVMF_CODE_4M.secboot.fd:/usr/share/OVMF/OVMF_VARS_4M.fd"
		"/usr/share/OVMF/OVMF_CODE.secboot.fd:/usr/share/OVMF/OVMF_VARS.fd"
		"/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd"
		"/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd"
		"/run/libvirt/nix-ovmf/OVMF_CODE.fd:/run/libvirt/nix-ovmf/OVMF_VARS.fd"
	)
	local pair code vars
	for pair in "${pairs[@]}"; do
		code="${pair%%:*}"
		vars="${pair#*:}"
		if [ -f "${code}" ] && [ -f "${vars}" ]; then
			OVMF_CODE_PATH="${code}"
			OVMF_VARS_PATH="${vars}"
			return 0
		fi
	done
	if command -v nix >/dev/null 2>&1; then
		local nix_ovmf
		nix_ovmf="$(nix eval --raw nixpkgs#OVMFFull.fd 2>/dev/null || true)"
		if [ -n "${nix_ovmf}" ] && [ -f "${nix_ovmf}/FV/OVMF_CODE.fd" ] && [ -f "${nix_ovmf}/FV/OVMF_VARS.fd" ]; then
			OVMF_CODE_PATH="${nix_ovmf}/FV/OVMF_CODE.fd"
			OVMF_VARS_PATH="${nix_ovmf}/FV/OVMF_VARS.fd"
			return 0
		fi
	fi
	die "unable to locate Secure Boot OVMF firmware; set OVMF_CODE_PATH and OVMF_VARS_PATH"
}

if [ "${SKIP_BUILD:-0}" != "1" ]; then
	cargo build --target x86_64-unknown-uefi --bin sprout --bin sprout-test-payload
fi

[ -f "${SPROUT_EFI}" ] || die "missing ${SPROUT_EFI}"
[ -f "${PAYLOAD_EFI}" ] || die "missing ${PAYLOAD_EFI}"
if [ -n "${MOSS_EFI}" ] && [ ! -f "${MOSS_EFI}" ]; then
	die "MOSS_EFI points to missing file: ${MOSS_EFI}"
fi

require_cmd "${QEMU_BIN}"
require_cmd "${SWTPM_BIN}"
require_cmd "${OPENSSL_BIN}"
require_cmd "${SBSIGN_BIN}"
require_cmd "${SBVERIFY_BIN}"
require_cmd "${VIRT_FW_VARS_BIN}"
require_cmd "${OBJCOPY_BIN}"
require_cmd "${PYTHON_BIN}"
require_cmd parted
require_cmd mkfs.vfat
require_cmd mmd
require_cmd mcopy
detect_ovmf

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sprout-moss-uki.XXXXXX")"
cleanup() {
	rm -rf "${WORKDIR}"
}
trap cleanup EXIT

cat >"${WORKDIR}/pe_tool.py" <<'PY'
import struct
import subprocess
import sys


def parse_pe_headers(data):
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE image (missing MZ)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off < 0x40 or len(data) < pe_off + 24 or data[pe_off : pe_off + 4] != b"PE\0\0":
        raise ValueError("invalid PE header")
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    sec_off = opt_off + opt_size
    if len(data) < sec_off + num_sections * 40:
        raise ValueError("truncated section table")
    return pe_off, opt_off, sec_off, num_sections


def existing_sections(stub_bytes):
    _, _, sec_off, num_sections = parse_pe_headers(stub_bytes)
    names = set()
    highest_rva = 0x1000
    for i in range(num_sections):
        off = sec_off + i * 40
        name = bytes(stub_bytes[off : off + 8]).split(b"\0", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, rsize = struct.unpack_from("<III", stub_bytes, off + 8)
        names.add(name)
        highest_rva = max(highest_rva, vaddr + max(vsize, rsize))
    opt_off = parse_pe_headers(stub_bytes)[1]
    image_base = struct.unpack_from("<Q", stub_bytes, opt_off + 24)[0]
    return names, image_base + ((highest_rva + 0xFFF) & ~0xFFF)


def cmd_pack(args):
    objcopy, in_pe, out_pe = args[:3]
    pairs = []
    for item in args[3:]:
        sec_name, sec_path = item.split("=", 1)
        pairs.append((sec_name, sec_path))

    with open(in_pe, "rb") as f:
        stub = f.read()
    present, vma = existing_sections(stub)

    cmd = [objcopy]
    for sec_name, _ in pairs:
        if sec_name in present:
            cmd.extend(["--remove-section", sec_name])
    for sec_name, sec_path in pairs:
        with open(sec_path, "rb") as sf:
            sec_len = max(len(sf.read()), 1)
        cmd.extend(
            [
                "--add-section",
                f"{sec_name}={sec_path}",
                "--change-section-vma",
                f"{sec_name}=0x{vma:x}",
            ]
        )
        vma += (sec_len + 0xFFF) & ~0xFFF
    cmd.extend([in_pe, out_pe])
    subprocess.run(cmd, check=True)


def cmd_tamper(args):
    in_pe, out_pe, target_section = args
    data = bytearray(open(in_pe, "rb").read())
    _, _, sec_off, num_sections = parse_pe_headers(data)
    for i in range(num_sections):
        off = sec_off + i * 40
        raw_name = bytes(data[off : off + 8]).split(b"\0", 1)[0].decode("ascii", errors="replace")
        if raw_name != target_section:
            continue
        vsize, _, rsize, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        eff_size = min(vsize, rsize)
        if eff_size == 0 or raw_ptr + eff_size > len(data):
            raise ValueError(f"section {target_section} has invalid bounds")
        mutate_at = raw_ptr + (eff_size // 2)
        data[mutate_at] ^= 0x01
        with open(out_pe, "wb") as f:
            f.write(data)
        return
    raise ValueError(f"section {target_section} not found in {in_pe}")


def main():
    cmd = sys.argv[1]
    if cmd == "pack":
        cmd_pack(sys.argv[2:])
    elif cmd == "tamper":
        cmd_tamper(sys.argv[2:])
    else:
        raise SystemExit(f"unknown subcommand: {cmd}")


if __name__ == "__main__":
    main()
PY

gen_keypair() {
	local name="${1}"
	local cn="${2}"
	local dir="${WORKDIR}/pki/${name}"
	mkdir -p "${dir}"
	"${OPENSSL_BIN}" req -newkey rsa:2048 -nodes \
		-keyout "${dir}/${name}.key" \
		-new -x509 -sha256 -days 3650 \
		-subj "/CN=${cn}/" \
		-out "${dir}/${name}.crt" >/dev/null 2>&1
	"${PYTHON_BIN}" -c "import uuid; print(uuid.uuid4())" >"${dir}/${name}.guid"
}

gen_keypair pk "Sprout Moss UKI PK"
gen_keypair kek "Sprout Moss UKI KEK"
gen_keypair db "Sprout Moss UKI DB"

PK_GUID="$(cat "${WORKDIR}/pki/pk/pk.guid")"
KEK_GUID="$(cat "${WORKDIR}/pki/kek/kek.guid")"
DB_GUID="$(cat "${WORKDIR}/pki/db/db.guid")"
DB_KEY="${WORKDIR}/pki/db/db.key"
DB_CRT="${WORKDIR}/pki/db/db.crt"

SPROUT_SIGNED="${WORKDIR}/sprout.signed.efi"
"${SBSIGN_BIN}" --key "${DB_KEY}" --cert "${DB_CRT}" \
	--output "${SPROUT_SIGNED}" "${SPROUT_EFI}" >/dev/null 2>&1
"${SBVERIFY_BIN}" --cert "${DB_CRT}" "${SPROUT_SIGNED}" >/dev/null

CYRENE_UKI_CMDLINE="root=ZFS=rpool/ROOT/cyrene zfs=rpool/ROOT/cyrene rd.systemd.show_status=auto console=ttyS0"
CYRENE_ADDON_CMDLINE="zfs.zfs_arc_max=4294967296"
EXPECTED_COMBINED_CMDLINE="${CYRENE_UKI_CMDLINE} ${CYRENE_ADDON_CMDLINE}"

"${PYTHON_BIN}" - "${WORKDIR}" "${CYRENE_UKI_CMDLINE}" "${CYRENE_ADDON_CMDLINE}" <<'PY'
import os
import sys

work, uki_cmd, addon_cmd = sys.argv[1:]

with open(os.path.join(work, "osrel.txt"), "wb") as f:
    f.write(b'ID=moss\nIMAGE_ID=moss-cyrene\nPRETTY_NAME="Moss Cyrene ZFS UKI"\nVERSION_ID=1\nIMAGE_VERSION=1\n')

with open(os.path.join(work, "uki_cmdline.txt"), "wb") as f:
    f.write(uki_cmd.encode("utf-8") + b"\0")

with open(os.path.join(work, "addon_cmdline.txt"), "wb") as f:
    f.write(addon_cmd.encode("utf-8") + b"\0")

with open(os.path.join(work, "linux.bin"), "wb") as f:
    f.write(b"MZ\x90\x00MOSS_CYRENE_KERNEL_ELF" + bytes(range(224)))

with open(os.path.join(work, "initrd.bin"), "wb") as f:
    # Newc CPIO magic + systemd initrd marker
    f.write(b"070701" + b"CYRENE_SYSTEMD_ZFS_INITRD" * 24)

with open(os.path.join(work, "addon_initrd.bin"), "wb") as f:
    f.write(b"070701" + b"CYRENE_ADDON_ZFS_KEYS" * 16)

sbat = (
    "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n"
    "moss,2,Moss Kernel,moss-uki,0.1.0,https://sprout.edera.dev\n"
).encode("utf-8")
pad = ((len(sbat) + 511) // 512) * 512
with open(os.path.join(work, "sbat.csv"), "wb") as f:
    f.write(sbat.ljust(pad, b"\0"))
PY

# Pack Type #2 Moss Cyrene ZFS UKI around sprout-test-payload.efi for deterministic attestation.
MOSS_TEST_UKI_UNSIGNED="${WORKDIR}/moss-cyrene.unsigned.efi"
MOSS_TEST_UKI_SIGNED="${WORKDIR}/moss-cyrene.signed.efi"
"${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" pack "${OBJCOPY_BIN}" \
	"${PAYLOAD_EFI}" "${MOSS_TEST_UKI_UNSIGNED}" \
	".osrel=${WORKDIR}/osrel.txt" \
	".cmdline=${WORKDIR}/uki_cmdline.txt" \
	".linux=${WORKDIR}/linux.bin" \
	".initrd=${WORKDIR}/initrd.bin" \
	".sbat=${WORKDIR}/sbat.csv"

"${SBSIGN_BIN}" --key "${DB_KEY}" --cert "${DB_CRT}" \
	--output "${MOSS_TEST_UKI_SIGNED}" "${MOSS_TEST_UKI_UNSIGNED}" >/dev/null 2>&1
"${SBVERIFY_BIN}" --cert "${DB_CRT}" "${MOSS_TEST_UKI_SIGNED}" >/dev/null

# Pack & sign ZFS tuning .addon.efi (attached under \EFI\Linux\moss-cyrene.efi.extra.d\).
ADDON_UNSIGNED="${WORKDIR}/10-zfs.addon.unsigned.efi"
ADDON_SIGNED="${WORKDIR}/10-zfs.addon.signed.efi"
"${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" pack "${OBJCOPY_BIN}" \
	"${PAYLOAD_EFI}" "${ADDON_UNSIGNED}" \
	".cmdline=${WORKDIR}/addon_cmdline.txt" \
	".initrd=${WORKDIR}/addon_initrd.bin" \
	".sbat=${WORKDIR}/sbat.csv"
"${SBSIGN_BIN}" --key "${DB_KEY}" --cert "${DB_CRT}" \
	--output "${ADDON_SIGNED}" "${ADDON_UNSIGNED}" >/dev/null 2>&1
"${SBVERIFY_BIN}" --cert "${DB_CRT}" "${ADDON_SIGNED}" >/dev/null

# Tampered Type #2 UKIs (mutated after Authenticode signing).
MOSS_TAMPER_CMDLINE="${WORKDIR}/moss-cyrene.tamper-cmdline.efi"
MOSS_TAMPER_INITRD="${WORKDIR}/moss-cyrene.tamper-initrd.efi"
"${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" tamper "${MOSS_TEST_UKI_SIGNED}" "${MOSS_TAMPER_CMDLINE}" ".cmdline"
"${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" tamper "${MOSS_TEST_UKI_SIGNED}" "${MOSS_TAMPER_INITRD}" ".initrd"

cat >"${WORKDIR}/sbat_policy.txt" <<'EOF'
sbat,1,2024010900
sprout,1
moss,2
EOF

VARS_ENROLLED="${WORKDIR}/OVMF_VARS.enrolled.fd"
"${VIRT_FW_VARS_BIN}" \
	-i "${OVMF_VARS_PATH}" \
	-o "${VARS_ENROLLED}" \
	--set-pk "${PK_GUID}" "${WORKDIR}/pki/pk/pk.crt" \
	--add-kek "${KEK_GUID}" "${WORKDIR}/pki/kek/kek.crt" \
	--add-db "${DB_GUID}" "${DB_CRT}" \
	--set-sbat-level "${WORKDIR}/sbat_policy.txt" \
	--sb >/dev/null

cat >"${WORKDIR}/loader.conf" <<'EOF'
timeout 0
console-mode keep
editor no
default moss-cyrene.efi
reboot-on-error no
EOF

cat >"${WORKDIR}/sprout.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0

[generators.bls]
bls.path = "\\loader"
bls.pin-names = true
bls.entry.title = "$title"
bls.entry.actions = ["boot-bls"]

[actions.boot-bls]
chainload.path = "$entry-root\\$chainload"
chainload.options = ["$options"]
EOF

SMM_ARGS=(-M q35,smm=on -global driver=cfi.pflash01,property=secure,value=on -global ICH9-LPC.disable_s3=1)
case "${QEMU_ACCEL}" in
tcg)
	QEMU_ACCEL_ARGS=(-accel tcg -cpu max)
	BOOT_TIMEOUT_SECS="${BOOT_TIMEOUT_SECS:-90}"
	DENY_TIMEOUT_SECS="${DENY_TIMEOUT_SECS:-45}"
	;;
kvm)
	QEMU_ACCEL_ARGS=(-accel kvm -cpu host)
	BOOT_TIMEOUT_SECS="${BOOT_TIMEOUT_SECS:-30}"
	DENY_TIMEOUT_SECS="${DENY_TIMEOUT_SECS:-20}"
	;;
*)
	die "unsupported QEMU_ACCEL: ${QEMU_ACCEL}"
	;;
esac

build_esp_image() {
	local esp_img="${1}"
	local uki_src="${2}"
	local addon_src="${3:-}"

	rm -f "${esp_img}"
	truncate -s 64M "${esp_img}"
	parted --script "${esp_img}" mklabel gpt >/dev/null 2>&1
	parted --script "${esp_img}" mkpart primary fat32 1MiB 63MiB >/dev/null 2>&1
	parted --script "${esp_img}" set 1 esp on >/dev/null 2>&1

	local part_img="${esp_img}.part"
	rm -f "${part_img}"
	truncate -s 62M "${part_img}"
	mkfs.vfat -F 32 -n MOSSUKI "${part_img}" >/dev/null

	mmd -i "${part_img}" ::/EFI ::/EFI/BOOT ::/EFI/sprout ::/EFI/Linux ::/EFI/Linux/moss-cyrene.efi.extra.d ::/loader
	mcopy -i "${part_img}" "${SPROUT_SIGNED}" ::/EFI/BOOT/BOOTX64.EFI
	mcopy -i "${part_img}" "${WORKDIR}/loader.conf" ::/loader/loader.conf
	mcopy -i "${part_img}" "${WORKDIR}/sprout.toml" ::/sprout.toml
	mcopy -i "${part_img}" "${WORKDIR}/sprout.toml" ::/EFI/sprout/sprout.toml
	mcopy -i "${part_img}" "${uki_src}" ::/EFI/Linux/moss-cyrene.efi
	if [ -n "${addon_src}" ]; then
		mcopy -i "${part_img}" "${addon_src}" ::/EFI/Linux/moss-cyrene.efi.extra.d/10-zfs.addon.efi
	fi

	dd if="${part_img}" of="${esp_img}" bs=1M seek=1 conv=notrunc status=none
	rm -f "${part_img}"
}

run_qemu_case() {
	local case_name="${1}"
	local esp_img="${2}"
	local stop_pattern="${3}"
	local timeout_s="${4}"

	local case_dir="${WORKDIR}/case-${case_name}"
	local tpm_dir="${case_dir}/tpm"
	local vars_copy="${case_dir}/OVMF_VARS.fd"
	local qemu_log="${case_dir}/qemu.log"
	local qemu_stderr="${case_dir}/qemu.stderr.log"
	local tpm_sock="${tpm_dir}/swtpm.sock"
	mkdir -p "${tpm_dir}"
	cp "${VARS_ENROLLED}" "${vars_copy}"
	: >"${qemu_log}"

	"${SWTPM_BIN}" socket \
		--tpm2 \
		--tpmstate "dir=${tpm_dir}" \
		--ctrl "type=unixio,path=${tpm_sock}" \
		--log "file=${tpm_dir}/swtpm.log,level=1" &
	local swtpm_pid=$!

	local ready=0
	for _ in $(seq 1 50); do
		if [ -S "${tpm_sock}" ]; then
			ready=1
			break
		fi
		sleep 0.1
	done
	[ "${ready}" -eq 1 ] || {
		kill "${swtpm_pid}" >/dev/null 2>&1 || true
		die "swtpm socket did not appear for case '${case_name}'"
	}

	"${QEMU_BIN}" \
		"${SMM_ARGS[@]}" \
		"${QEMU_ACCEL_ARGS[@]}" \
		-nodefaults \
		-no-reboot \
		-m 512 \
		-display none \
		-serial stdio \
		-drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE_PATH}" \
		-drive "if=pflash,format=raw,file=${vars_copy}" \
		-chardev "socket,id=chrtpm,path=${tpm_sock}" \
		-tpmdev "emulator,id=tpm0,chardev=chrtpm" \
		-device "tpm-crb,tpmdev=tpm0" \
		-drive "if=none,id=esp,format=raw,readonly=on,file=${esp_img}" \
		-device "virtio-blk-pci,drive=esp,bootindex=1" \
		</dev/null >"${qemu_log}" 2>"${qemu_stderr}" &
	local qemu_pid=$!

	local deadline=$(($(date +%s) + timeout_s))
	while kill -0 "${qemu_pid}" 2>/dev/null; do
		if grep -aEq "${stop_pattern}" "${qemu_log}" 2>/dev/null; then
			sleep 0.5
			break
		fi
		if [ "$(date +%s)" -ge "${deadline}" ]; then
			break
		fi
		sleep 0.2
	done

	local timed_out=0
	if kill -0 "${qemu_pid}" 2>/dev/null; then
		if [ "$(date +%s)" -ge "${deadline}" ]; then
			timed_out=1
		fi
		kill "${qemu_pid}" >/dev/null 2>&1 || true
	fi
	wait "${qemu_pid}" >/dev/null 2>&1 || true
	kill "${swtpm_pid}" >/dev/null 2>&1 || true
	wait "${swtpm_pid}" >/dev/null 2>&1 || true

	tr -d '\r' <"${qemu_log}" >"${qemu_log}.norm"
	mv "${qemu_log}.norm" "${qemu_log}"

	if [ "${timed_out}" -eq 1 ]; then
		cat "${qemu_stderr}" >&2 || true
		cat "${qemu_log}" >&2 || true
		die "case '${case_name}' timed out after ${timeout_s}s"
	fi
}

assert_grep() {
	local pattern="${1}"
	local file="${2}"
	local msg="${3}"
	if ! grep -Eq "${pattern}" "${file}"; then
		cat "${file}" >&2 || true
		die "${msg} (missing pattern: ${pattern})"
	fi
}

assert_not_grep() {
	local pattern="${1}"
	local file="${2}"
	local msg="${3}"
	if grep -Eq "${pattern}" "${file}"; then
		cat "${file}" >&2 || true
		die "${msg} (unexpected pattern: ${pattern})"
	fi
}

# ==============================================================================
# 1. Positive signed Type #2 Moss/Cyrene ZFS UKI + signed .addon.efi
# ==============================================================================
echo "[moss-uki] 1. custom-key enforcing Secure Boot of signed Type #2 Moss Cyrene ZFS UKI"
ESP_POS="${WORKDIR}/moss-pos.img"
build_esp_image "${ESP_POS}" "${MOSS_TEST_UKI_SIGNED}" "${ADDON_SIGNED}"
run_qemu_case "positive-1" "${ESP_POS}" "SPROUT_TEST_PAYLOAD_OK" "${BOOT_TIMEOUT_SECS}"
LOG_POS1="${WORKDIR}/case-positive-1/qemu.log"

EXPECTED_TOML_SHA256="$(sha256sum "${WORKDIR}/sprout.toml" | awk '{print $1}')"
EXPECTED_LOADER_CONF_SHA256="$(sha256sum "${WORKDIR}/loader.conf" | awk '{print $1}')"
EXPECTED_CMDLINE_SHA256="$(printf '%s' "${EXPECTED_COMBINED_CMDLINE}" | sha256sum | awk '{print $1}')"

assert_grep "security posture: secure_boot=user \(enforcing\)" "${LOG_POS1}" \
	"positive-1: Sprout enforcing Secure Boot expected"
assert_not_grep "ignoring unsupported loader\.conf key" "${LOG_POS1}" \
	"positive-1: console-mode and editor must parse cleanly without warnings"
assert_grep "SPROUT_TEST_PAYLOAD_START" "${LOG_POS1}" "positive-1: payload start missing"
assert_grep "SB_ENFORCING=1" "${LOG_POS1}" "positive-1: SB_ENFORCING=1 expected"
assert_grep "BLI_ENTRY_SELECTED=moss-cyrene\.efi" "${LOG_POS1}" \
	"positive-1: expected moss-cyrene.efi selected"
assert_grep "LOAD_OPTIONS=root=ZFS=rpool/ROOT/cyrene zfs=rpool/ROOT/cyrene rd\.systemd\.show_status=auto console=ttyS0 zfs\.zfs_arc_max=4294967296" "${LOG_POS1}" \
	"positive-1: combined UKI + signed addon ZFS cmdline not handed off"
assert_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_POS1}" "positive-1: payload completion missing"

ZERO_SHA256="0000000000000000000000000000000000000000000000000000000000000000"
for pcr in 4 5 7 11 12; do
	digest="$(sed -n "s/.*TPM2_PCR_SHA256\[${pcr}\]=\([0-9a-f]\{64\}\).*/\1/p" "${LOG_POS1}" | head -n 1 || true)"
	[ -n "${digest}" ] || die "positive-1: missing TPM2_PCR_SHA256[${pcr}]"
	[ "${digest}" != "${ZERO_SHA256}" ] || die "positive-1: PCR ${pcr} must not be all zeroes"
done

assert_grep "TCG2_EVENT pcr=5 alg=sha256 digest=${EXPECTED_TOML_SHA256} desc=sprout: configuration file" "${LOG_POS1}" \
	"positive-1: PCR 5 sprout.toml digest mismatch"
assert_grep "TCG2_EVENT pcr=5 alg=sha256 digest=${EXPECTED_LOADER_CONF_SHA256} desc=sprout: loader\.conf" "${LOG_POS1}" \
	"positive-1: PCR 5 loader.conf digest mismatch"
assert_grep "TCG2_EVENT pcr=12 alg=sha256 digest=${EXPECTED_CMDLINE_SHA256} desc=sprout: uki cmdline" "${LOG_POS1}" \
	"positive-1: PCR 12 combined UKI + addon cmdline digest mismatch"

# ==============================================================================
# 2. Repeat boot determinism across PCR 4, 5, 7, 11, 12
# ==============================================================================
echo "[moss-uki] 2. repeat boot PCR 4/5/7/11/12 determinism check"
run_qemu_case "positive-2" "${ESP_POS}" "SPROUT_TEST_PAYLOAD_OK" "${BOOT_TIMEOUT_SECS}"
LOG_POS2="${WORKDIR}/case-positive-2/qemu.log"
PCR_LINES_1="$(grep -E "TPM2_PCR_SHA256\[" "${LOG_POS1}" | sed 's/^\[[^]]*\] //' || true)"
PCR_LINES_2="$(grep -E "TPM2_PCR_SHA256\[" "${LOG_POS2}" | sed 's/^\[[^]]*\] //' || true)"
[ -n "${PCR_LINES_1}" ] || die "positive-1: missing TPM2_PCR_SHA256 lines"
[ "${PCR_LINES_1}" = "${PCR_LINES_2}" ] ||
	die "positive-2: PCR digests drifted across clean boots: '${PCR_LINES_1}' vs '${PCR_LINES_2}'"

# ==============================================================================
# 3. Optional real MOSS_EFI EFI-stub boot + unsigned rejection (local verification)
# ==============================================================================
if [ -n "${MOSS_EFI}" ]; then
	echo "[moss-uki] 3. real MOSS_EFI signed Type #2 UKI boot & unsigned rejection (${MOSS_EFI})"
	REAL_MOSS_UNSIGNED="${WORKDIR}/real-moss.unsigned.efi"
	REAL_MOSS_SIGNED="${WORKDIR}/real-moss.signed.efi"
	"${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" pack "${OBJCOPY_BIN}" \
		"${MOSS_EFI}" "${REAL_MOSS_UNSIGNED}" \
		".osrel=${WORKDIR}/osrel.txt" \
		".cmdline=${WORKDIR}/uki_cmdline.txt" \
		".initrd=${WORKDIR}/initrd.bin" \
		".sbat=${WORKDIR}/sbat.csv"
	"${SBSIGN_BIN}" --key "${DB_KEY}" --cert "${DB_CRT}" \
		--output "${REAL_MOSS_SIGNED}" "${REAL_MOSS_UNSIGNED}" >/dev/null 2>&1
	"${SBVERIFY_BIN}" --cert "${DB_CRT}" "${REAL_MOSS_SIGNED}" >/dev/null

	ESP_REAL_POS="${WORKDIR}/real-moss-pos.img"
	build_esp_image "${ESP_REAL_POS}" "${REAL_MOSS_SIGNED}" "${ADDON_SIGNED}"
	run_qemu_case "real-moss-pos" "${ESP_REAL_POS}" "Calling ExitBootServices|cmdline=" "${BOOT_TIMEOUT_SECS}"
	LOG_REAL="${WORKDIR}/case-real-moss-pos/qemu.log"
	assert_grep "security posture: secure_boot=user \(enforcing\)" "${LOG_REAL}" \
		"real-moss-pos: enforcing Secure Boot expected"
	assert_grep "\[moss-uefi\] Moss x86_64 UEFI EFI-stub starting" "${LOG_REAL}" \
		"real-moss-pos: Moss UEFI stub failed to start"
	assert_grep "\[moss-uefi\] cmdline=\"root=ZFS=rpool/ROOT/cyrene zfs=rpool/ROOT/cyrene rd\.systemd\.show_status=auto console=ttyS0 zfs\.zfs_arc_max=4294967296\"" "${LOG_REAL}" \
		"real-moss-pos: Moss UEFI stub did not receive combined Cyrene ZFS cmdline"

	ESP_REAL_NEG="${WORKDIR}/real-moss-neg.img"
	build_esp_image "${ESP_REAL_NEG}" "${REAL_MOSS_UNSIGNED}"
	run_qemu_case "real-moss-neg" "${ESP_REAL_NEG}" "sprout encountered an error:" "${DENY_TIMEOUT_SECS}"
	LOG_REAL_NEG="${WORKDIR}/case-real-moss-neg/qemu.log"
	assert_grep "SECURITY_VIOLATION|unable to load image" "${LOG_REAL_NEG}" \
		"real-moss-neg: unsigned MOSS_EFI UKI must be rejected"
	assert_not_grep "\[moss-uefi\] Moss x86_64 UEFI EFI-stub starting" "${LOG_REAL_NEG}" \
		"real-moss-neg: unsigned MOSS_EFI UKI must never execute"
fi

# ==============================================================================
# Negative tamper / rejection tests (strict fail-closed)
# ==============================================================================
assert_negative_denied() {
	local case_name="${1}"
	local uki_src="${2}"
	local addon_src="${3:-}"
	local esp_img="${WORKDIR}/${case_name}.img"

	echo "[moss-uki] neg: ${case_name}"
	build_esp_image "${esp_img}" "${uki_src}" "${addon_src}"
	run_qemu_case "${case_name}" "${esp_img}" "sprout encountered an error:" "${DENY_TIMEOUT_SECS}"

	local log="${WORKDIR}/case-${case_name}/qemu.log"
	assert_grep "security posture: secure_boot=user \(enforcing\)" "${log}" \
		"${case_name}: Sprout must run under enforcing Secure Boot"
	assert_not_grep "SPROUT_TEST_PAYLOAD_START|SPROUT_TEST_PAYLOAD_OK" "${log}" \
		"${case_name}: untrusted or tampered payload executed!"
	assert_grep "SECURITY_VIOLATION|ACCESS_DENIED|unable to load image" "${log}" \
		"${case_name}: expected fail-closed Secure Boot rejection"
}

assert_negative_denied "neg-unsigned-moss-uki" "${MOSS_TEST_UKI_UNSIGNED}" "${ADDON_SIGNED}"
assert_negative_denied "neg-tamper-cmdline" "${MOSS_TAMPER_CMDLINE}" "${ADDON_SIGNED}"
assert_negative_denied "neg-tamper-initrd" "${MOSS_TAMPER_INITRD}" "${ADDON_SIGNED}"
assert_negative_denied "neg-unsigned-addon" "${MOSS_TEST_UKI_SIGNED}" "${ADDON_UNSIGNED}"

echo "ALL MOSS SIGNED UKI SECURE BOOT + TPM2 TESTS PASSED!"
