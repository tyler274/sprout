#!/usr/bin/env bash
# Headless QEMU + OVMF (enforcing Secure Boot) + swtpm (TPM2) red-team tamper verification.
#
# Uses purely ephemeral PK/KEK/db/rogue-db certificates and temporary disk/NVRAM images inside
# an isolated temporary directory; never reads or writes /var/lib/sbctl or any real ESP.
#
# Coverage:
#   Positive:
#     1. Custom-key Secure Boot of signed Sprout + signed multi-section UKI (.text, .linux,
#        .initrd, .cmdline, .osrel, .uname, .sbat) with SbatLevel active -> payload runs,
#        SB_ENFORCING=1, non-zero SHA-256 PCRs 4, 5, 7, 12 and readable 64-hex PCR 11.
#     2. Repeat boot with identical ESP + VARS into fresh swtpm -> deterministic identical PCRs.
#   Red-team negative (strict fail-closed verification, payload must never execute):
#     3. Unsigned UKI execution -> refused.
#     4. 1-byte tampered .text section in signed UKI -> refused.
#     5. 1-byte tampered .linux section in signed UKI -> refused.
#     6. 1-byte tampered .initrd section in signed UKI -> refused.
#     7. 1-byte tampered .cmdline section in signed UKI -> refused.
#     8. Valid signature from untrusted/rogue keypair not enrolled in db -> refused.
#     9. Legitimately db-signed UKI with downgraded/revoked SBAT epoch (sprout-test,1 vs
#        SbatLevel sprout-test,2) -> refused by Sprout SBAT policy enforcement.
#    10. Legitimately db-signed Sprout binary (sprout,1) revoked by SbatLevel (sprout,2)
#        -> refused fail-closed at startup.
#    11. Legitimately db-signed UKI whose Authenticode SHA-256 is revoked in dbx -> refused.
#
# Usage: ./hack/dev/secureboot/test-redteam.sh [profile]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${0}")/../../.." && pwd)"
cd "${REPO_ROOT}"

RUST_PROFILE="${1:-${RUST_PROFILE:-debug}}"
TARGET_SUBDIR="${RUST_PROFILE}"
[ "${RUST_PROFILE}" = "dev" ] && TARGET_SUBDIR="debug"

SPROUT_EFI="${REPO_ROOT}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout.efi"
PAYLOAD_EFI="${REPO_ROOT}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-payload.efi"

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
require_cmd mcopy
require_cmd mmd

detect_ovmf

WORKDIR="$(mktemp -d -t sprout-redteam.XXXXXX)"
trap 'rm -rf "${WORKDIR}"' EXIT

cat >"${WORKDIR}/pe_tool.py" <<'PY'
import hashlib
import shutil
import struct
import subprocess
import sys


def parse_pe_headers(data: bytes):
    if len(data) < 0x40 or data[0:2] != b"MZ":
        raise ValueError("missing MZ signature")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off < 0x40 or len(data) < pe_off + 24 or data[pe_off : pe_off + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    if len(data) < opt_off + opt_size:
        raise ValueError("truncated optional header")
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise ValueError(f"expected PE32+ optional header (0x20b), got 0x{magic:x}")
    sec_off = opt_off + opt_size
    if len(data) < sec_off + num_sections * 40:
        raise ValueError("truncated section table")
    return pe_off, opt_off, sec_off, num_sections


def next_vma(stub_bytes: bytes) -> int:
    _, opt_off, sec_off, num_sections = parse_pe_headers(stub_bytes)
    image_base = struct.unpack_from("<Q", stub_bytes, opt_off + 24)[0]
    highest_rva = 0x1000
    for i in range(num_sections):
        off = sec_off + i * 40
        vsize, vaddr, rsize = struct.unpack_from("<III", stub_bytes, off + 8)
        highest_rva = max(highest_rva, vaddr + max(vsize, rsize))
    return image_base + ((highest_rva + 0xFFF) & ~0xFFF)


def cmd_pack(args):
    objcopy, in_pe, out_pe, linux_f, initrd_f, sbat_f = args
    with open(in_pe, "rb") as f:
        stub = f.read()
    vma = next_vma(stub)
    cmd = [objcopy]
    for sec_name, sec_path in [(".linux", linux_f), (".initrd", initrd_f), (".sbat", sbat_f)]:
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


def cmd_authenticode_sha256(args):
    (in_pe,) = args
    data = open(in_pe, "rb").read()
    _, opt_off, sec_off, num_sections = parse_pe_headers(data)
    checksum_off = opt_off + 64
    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    num_rvas = struct.unpack_from("<I", data, opt_off + 108)[0]
    if num_rvas <= 4:
        raise ValueError("PE has no Certificate Table DataDirectory entry")
    cert_dir_off = opt_off + 112 + 4 * 8
    cert_rva, cert_size = struct.unpack_from("<II", data, cert_dir_off)

    h = hashlib.sha256()
    h.update(data[0:checksum_off])
    h.update(data[checksum_off + 4 : cert_dir_off])
    h.update(data[cert_dir_off + 8 : size_of_headers])

    sections = []
    for i in range(num_sections):
        off = sec_off + i * 40
        rsize, raw_ptr = struct.unpack_from("<II", data, off + 16)
        if rsize > 0:
            sections.append((raw_ptr, rsize))
    sections.sort()

    sum_hashed = size_of_headers
    for raw_ptr, rsize in sections:
        h.update(data[raw_ptr : raw_ptr + rsize])
        sum_hashed += rsize

    end_limit = len(data) - cert_size if cert_rva != 0 else len(data)
    if end_limit > sum_hashed:
        h.update(data[sum_hashed:end_limit])

    print(h.hexdigest())


def main():
    cmd = sys.argv[1]
    if cmd == "pack":
        cmd_pack(sys.argv[2:])
    elif cmd == "tamper":
        cmd_tamper(sys.argv[2:])
    elif cmd == "authenticode-sha256":
        cmd_authenticode_sha256(sys.argv[2:])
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

gen_keypair pk "Sprout RedTeam PK"
gen_keypair kek "Sprout RedTeam KEK"
gen_keypair db "Sprout RedTeam DB"
gen_keypair rogue "Sprout RedTeam Rogue Untrusted"

PK_GUID="$(cat "${WORKDIR}/pki/pk/pk.guid")"
KEK_GUID="$(cat "${WORKDIR}/pki/kek/kek.guid")"
DB_GUID="$(cat "${WORKDIR}/pki/db/db.guid")"
ROGUE_GUID="$(cat "${WORKDIR}/pki/rogue/rogue.guid")"

DB_KEY="${WORKDIR}/pki/db/db.key"
DB_CRT="${WORKDIR}/pki/db/db.crt"
ROGUE_KEY="${WORKDIR}/pki/rogue/rogue.key"
ROGUE_CRT="${WORKDIR}/pki/rogue/rogue.crt"

SPROUT_SIGNED="${WORKDIR}/sprout.signed.efi"
"${SBSIGN_BIN}" --key "${DB_KEY}" --cert "${DB_CRT}" \
	--output "${SPROUT_SIGNED}" "${SPROUT_EFI}" >/dev/null 2>&1
"${SBVERIFY_BIN}" --cert "${DB_CRT}" "${SPROUT_SIGNED}" >/dev/null

# Deterministic dummy .linux, .initrd, and .sbat payloads to attach to UKIs.
"${PYTHON_BIN}" - "${WORKDIR}/linux.bin" "${WORKDIR}/initrd.bin" "${WORKDIR}/sbat_v2.csv" "${WORKDIR}/sbat_v1.csv" <<'PY'
import sys

linux_p, initrd_p, sbat2_p, sbat1_p = sys.argv[1:]
with open(linux_p, "wb") as f:
    f.write(b"MZ\x90\x00SPROUT_REDTEAM_LINUX_IMAGE" + bytes(range(224)))
with open(initrd_p, "wb") as f:
    f.write(b"070701" + b"SPROUT_REDTEAM_INITRD" * 24)

def write_sbat(path, gen):
    txt = (
        f"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n"
        f"sprout-test,{gen},Edera,sprout-test,0.0.31,https://sprout.edera.dev\n"
    ).encode("utf-8")
    pad = ((len(txt) + 511) // 512) * 512
    with open(path, "wb") as f:
        f.write(txt.ljust(pad, b"\0"))

write_sbat(sbat2_p, 2)
write_sbat(sbat1_p, 1)
PY

UKI_V2_UNSIGNED="${WORKDIR}/uki-v2.unsigned.efi"
UKI_V1_UNSIGNED="${WORKDIR}/uki-v1.unsigned.efi"
"${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" pack "${OBJCOPY_BIN}" \
	"${PAYLOAD_EFI}" "${UKI_V2_UNSIGNED}" "${WORKDIR}/linux.bin" "${WORKDIR}/initrd.bin" "${WORKDIR}/sbat_v2.csv"
"${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" pack "${OBJCOPY_BIN}" \
	"${PAYLOAD_EFI}" "${UKI_V1_UNSIGNED}" "${WORKDIR}/linux.bin" "${WORKDIR}/initrd.bin" "${WORKDIR}/sbat_v1.csv"

UKI_V2_SIGNED="${WORKDIR}/uki-v2.signed.efi"
UKI_V1_SIGNED="${WORKDIR}/uki-v1.signed.efi"
UKI_ROGUE_SIGNED="${WORKDIR}/uki-rogue.signed.efi"

"${SBSIGN_BIN}" --key "${DB_KEY}" --cert "${DB_CRT}" \
	--output "${UKI_V2_SIGNED}" "${UKI_V2_UNSIGNED}" >/dev/null 2>&1
"${SBSIGN_BIN}" --key "${DB_KEY}" --cert "${DB_CRT}" \
	--output "${UKI_V1_SIGNED}" "${UKI_V1_UNSIGNED}" >/dev/null 2>&1
"${SBSIGN_BIN}" --key "${ROGUE_KEY}" --cert "${ROGUE_CRT}" \
	--output "${UKI_ROGUE_SIGNED}" "${UKI_V2_UNSIGNED}" >/dev/null 2>&1

"${SBVERIFY_BIN}" --cert "${DB_CRT}" "${UKI_V2_SIGNED}" >/dev/null
"${SBVERIFY_BIN}" --cert "${DB_CRT}" "${UKI_V1_SIGNED}" >/dev/null
"${SBVERIFY_BIN}" --cert "${ROGUE_CRT}" "${UKI_ROGUE_SIGNED}" >/dev/null
if "${SBVERIFY_BIN}" --cert "${DB_CRT}" "${UKI_ROGUE_SIGNED}" >/dev/null 2>&1; then
	die "rogue-signed UKI unexpectedly verified against db cert"
fi

UKI_TAMPER_TEXT="${WORKDIR}/uki-tamper-text.efi"
UKI_TAMPER_LINUX="${WORKDIR}/uki-tamper-linux.efi"
UKI_TAMPER_INITRD="${WORKDIR}/uki-tamper-initrd.efi"
UKI_TAMPER_CMDLINE="${WORKDIR}/uki-tamper-cmdline.efi"

"${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" tamper "${UKI_V2_SIGNED}" "${UKI_TAMPER_TEXT}" ".text"
"${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" tamper "${UKI_V2_SIGNED}" "${UKI_TAMPER_LINUX}" ".linux"
"${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" tamper "${UKI_V2_SIGNED}" "${UKI_TAMPER_INITRD}" ".initrd"
"${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" tamper "${UKI_V2_SIGNED}" "${UKI_TAMPER_CMDLINE}" ".cmdline"

cat >"${WORKDIR}/sbat_policy_payload2.txt" <<'EOF'
sbat,1,2024010900
sprout,1
sprout-test,2
EOF

cat >"${WORKDIR}/sbat_policy_sprout2.txt" <<'EOF'
sbat,1,2024010900
sprout,2
sprout-test,2
EOF

UKI_V2_AUTH_SHA256="$("${PYTHON_BIN}" "${WORKDIR}/pe_tool.py" authenticode-sha256 "${UKI_V2_SIGNED}")"
echo "Authenticode SHA-256 of signed test UKI: ${UKI_V2_AUTH_SHA256}"

VARS_ENROLLED="${WORKDIR}/OVMF_VARS.enrolled.fd"
VARS_SBAT_SPROUT2="${WORKDIR}/OVMF_VARS.sbat-sprout2.fd"
VARS_DBX_REVOKED="${WORKDIR}/OVMF_VARS.dbx-revoked.fd"

"${VIRT_FW_VARS_BIN}" \
	-i "${OVMF_VARS_PATH}" \
	-o "${VARS_ENROLLED}" \
	--set-pk "${PK_GUID}" "${WORKDIR}/pki/pk/pk.crt" \
	--add-kek "${KEK_GUID}" "${WORKDIR}/pki/kek/kek.crt" \
	--add-db "${DB_GUID}" "${DB_CRT}" \
	--set-sbat-level "${WORKDIR}/sbat_policy_payload2.txt" \
	--sb >/dev/null

"${VIRT_FW_VARS_BIN}" \
	-i "${OVMF_VARS_PATH}" \
	-o "${VARS_SBAT_SPROUT2}" \
	--set-pk "${PK_GUID}" "${WORKDIR}/pki/pk/pk.crt" \
	--add-kek "${KEK_GUID}" "${WORKDIR}/pki/kek/kek.crt" \
	--add-db "${DB_GUID}" "${DB_CRT}" \
	--set-sbat-level "${WORKDIR}/sbat_policy_sprout2.txt" \
	--sb >/dev/null

"${VIRT_FW_VARS_BIN}" \
	-i "${VARS_ENROLLED}" \
	-o "${VARS_DBX_REVOKED}" \
	--add-dbx-hash "${ROGUE_GUID}" "${UKI_V2_AUTH_SHA256}" >/dev/null

cat >"${WORKDIR}/loader.conf" <<'EOF'
timeout 0
reboot-on-error yes
EOF

cat >"${WORKDIR}/sprout.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0

[generators.bls]
bls.entry.title = "$title"
bls.entry.actions = ["boot-bls"]

[actions.boot-bls]
chainload.path = "$entry-root\\$chainload"
chainload.options = ["$options", "sprout.redteam=1"]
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
	local uki_name="${3:-redteam-uki.efi}"

	rm -f "${esp_img}"
	truncate -s 64M "${esp_img}"
	parted --script "${esp_img}" mklabel gpt >/dev/null 2>&1
	parted --script "${esp_img}" mkpart primary fat32 1MiB 63MiB >/dev/null 2>&1
	parted --script "${esp_img}" set 1 esp on >/dev/null 2>&1

	local part_img="${esp_img}.part"
	rm -f "${part_img}"
	truncate -s 62M "${part_img}"
	mkfs.vfat -F 32 -n REDTEAM "${part_img}" >/dev/null

	mmd -i "${part_img}" ::/EFI ::/EFI/BOOT ::/EFI/sprout ::/EFI/Linux ::/loader
	mcopy -i "${part_img}" "${SPROUT_SIGNED}" ::/EFI/BOOT/BOOTX64.EFI
	mcopy -i "${part_img}" "${WORKDIR}/loader.conf" ::/loader/loader.conf
	mcopy -i "${part_img}" "${WORKDIR}/sprout.toml" ::/sprout.toml
	mcopy -i "${part_img}" "${WORKDIR}/sprout.toml" ::/EFI/sprout/sprout.toml
	mcopy -i "${part_img}" "${uki_src}" "::/EFI/Linux/${uki_name}"

	dd if="${part_img}" of="${esp_img}" bs=1M seek=1 conv=notrunc status=none
	rm -f "${part_img}"
}

run_qemu_case() {
	local case_name="${1}"
	local vars_src="${2}"
	local esp_img="${3}"
	local expect_boot="${4}"

	local case_dir="${WORKDIR}/case-${case_name}"
	local tpm_dir="${case_dir}/tpm"
	local vars_copy="${case_dir}/OVMF_VARS.fd"
	local qemu_log="${case_dir}/qemu.log"
	local qemu_stderr="${case_dir}/qemu.stderr.log"
	local tpm_sock="${tpm_dir}/swtpm.sock"
	mkdir -p "${tpm_dir}"
	cp "${vars_src}" "${vars_copy}"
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

	local timeout_s="${BOOT_TIMEOUT_SECS}"
	if [ "${expect_boot}" != "1" ]; then
		timeout_s="${DENY_TIMEOUT_SECS}"
	fi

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
		if [ "${expect_boot}" = "1" ] && grep -aEq "SPROUT_TEST_PAYLOAD_OK" "${qemu_log}" 2>/dev/null; then
			sleep 0.5
			break
		fi
		if [ "${expect_boot}" != "1" ] && grep -aEq "sprout encountered an error:" "${qemu_log}" 2>/dev/null; then
			# Give error trace lines a moment to flush, then stop cleanly.
			sleep 1.0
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

assert_negative_denied() {
	local case_name="${1}"
	local vars_src="${2}"
	local uki_src="${3}"
	local deny_pattern="${4}"
	local esp_img="${WORKDIR}/${case_name}.img"

	echo "[red-team] ${case_name}"
	build_esp_image "${esp_img}" "${uki_src}"
	run_qemu_case "${case_name}" "${vars_src}" "${esp_img}" 0

	local log="${WORKDIR}/case-${case_name}/qemu.log"
	assert_grep "security posture: secure_boot=user \(enforcing\)" "${log}" \
		"${case_name}: Sprout must run under enforcing Secure Boot"
	assert_not_grep "SPROUT_TEST_PAYLOAD_START|SPROUT_TEST_PAYLOAD_OK" "${log}" \
		"${case_name}: tampered/untrusted payload executed!"
	assert_grep "${deny_pattern}" "${log}" \
		"${case_name}: expected explicit fail-closed rejection message"
}

echo "[positive] 1. custom-key signed UKI with SbatLevel active"
ESP_POS="${WORKDIR}/positive.img"
build_esp_image "${ESP_POS}" "${UKI_V2_SIGNED}"
run_qemu_case "positive-1" "${VARS_ENROLLED}" "${ESP_POS}" 1
LOG_POS1="${WORKDIR}/case-positive-1/qemu.log"

assert_grep "security posture: secure_boot=user \(enforcing\)" "${LOG_POS1}" \
	"positive-1: enforcing Secure Boot expected"
assert_grep "SPROUT_TEST_PAYLOAD_START" "${LOG_POS1}" "positive-1: payload start missing"
assert_grep "SB_ENFORCING=1" "${LOG_POS1}" "positive-1: payload did not observe SB_ENFORCING=1"
assert_grep "BLI_ENTRY_SELECTED=redteam-uki.efi" "${LOG_POS1}" "positive-1: BLS UKI selection mismatch"
assert_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_POS1}" "positive-1: payload completion missing"

for pcr in 4 5 7 12; do
	digest="$(sed -n "s/.*TPM2_PCR_SHA256\[${pcr}\]=\([0-9a-f]\{64\}\).*/\1/p" "${LOG_POS1}" | head -n 1 || true)"
	[ -n "${digest}" ] || die "positive-1: missing TPM2_PCR_SHA256[${pcr}]"
	[ "${digest}" != "0000000000000000000000000000000000000000000000000000000000000000" ] ||
		die "positive-1: PCR ${pcr} must not be all zeroes"
done
assert_grep "TPM2_PCR_SHA256\[11\]=[0-9a-f]{64}" "${LOG_POS1}" "positive-1: invalid PCR 11 digest format"
assert_grep "LOAD_OPTIONS=sprout\.redteam=1" "${LOG_POS1}" "positive-1: load options mismatch"
assert_grep "TCG2_SUMMARY " "${LOG_POS1}" "positive-1: missing TCG2_SUMMARY"

echo "[positive] 2. repeat boot PCR measurement stability"
run_qemu_case "positive-2" "${VARS_ENROLLED}" "${ESP_POS}" 1
LOG_POS2="${WORKDIR}/case-positive-2/qemu.log"
PCR_LINES_1="$(grep -E "TPM2_PCR_SHA256\[" "${LOG_POS1}" | sed 's/^\[[^]]*\] //' || true)"
PCR_LINES_2="$(grep -E "TPM2_PCR_SHA256\[" "${LOG_POS2}" | sed 's/^\[[^]]*\] //' || true)"
[ -n "${PCR_LINES_1}" ] || die "positive-1: missing TPM2_PCR_SHA256 lines"
[ "${PCR_LINES_1}" = "${PCR_LINES_2}" ] ||
	die "positive-2: PCR digests drifted across identical clean boots: '${PCR_LINES_1}' vs '${PCR_LINES_2}'"

assert_negative_denied "neg-unsigned-uki" "${VARS_ENROLLED}" "${UKI_V2_UNSIGNED}" \
	"SECURITY_VIOLATION|unable to load image"

assert_negative_denied "neg-tamper-text" "${VARS_ENROLLED}" "${UKI_TAMPER_TEXT}" \
	"SECURITY_VIOLATION|unable to load image"

assert_negative_denied "neg-tamper-linux" "${VARS_ENROLLED}" "${UKI_TAMPER_LINUX}" \
	"SECURITY_VIOLATION|unable to load image"

assert_negative_denied "neg-tamper-initrd" "${VARS_ENROLLED}" "${UKI_TAMPER_INITRD}" \
	"SECURITY_VIOLATION|unable to load image"

assert_negative_denied "neg-tamper-cmdline" "${VARS_ENROLLED}" "${UKI_TAMPER_CMDLINE}" \
	"SECURITY_VIOLATION|unable to load image"

assert_negative_denied "neg-untrusted-key" "${VARS_ENROLLED}" "${UKI_ROGUE_SIGNED}" \
	"SECURITY_VIOLATION|unable to load image"

assert_negative_denied "neg-revoked-sbat-payload" "${VARS_ENROLLED}" "${UKI_V1_SIGNED}" \
	"SBAT policy rejected image|SBAT component 'sprout-test' generation 1 is revoked"

assert_negative_denied "neg-revoked-sbat-sprout" "${VARS_SBAT_SPROUT2}" "${UKI_V2_SIGNED}" \
	"sprout binary failed SBAT revocation check|SBAT component 'sprout' generation 1 is revoked"

assert_negative_denied "neg-revoked-dbx-hash" "${VARS_DBX_REVOKED}" "${UKI_V2_SIGNED}" \
	"SECURITY_VIOLATION|unable to load image"

echo "ALL 11 RED-TEAM SECURE BOOT + TPM2 TESTS PASSED!"
