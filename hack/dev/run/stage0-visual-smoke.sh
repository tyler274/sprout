#!/usr/bin/env bash
# Headless OVMF (enforcing Secure Boot) + swtpm Stage 0 verification for Sprout/PhiLia093:
#   1. stage0-graphical-logo: boots philia093.efi with menu-style = "graphical" and enable-logo = true,
#      captures QMP screendump PPM, and verifies non-blank framebuffer rendering with the Love Elf
#      pink/magenta logo accent pixels present in the upper logo region.
#   2. philia-handoff-table-and-acpi: boots philia093.efi with dma-lock-policy = "best-effort" into
#      sprout-test-payload.efi and verifies the live ACPI RSDP probe, installed 64-byte PhiLia093
#      EFI Configuration Table (GUID a393b963-0957-4bc2-a214-a0fd4489ebad), CRC-32 match, honest
#      dma_locked=0, and Secure Boot UserEnforcing posture.
#   3. esp-coexistence-install-verify: runs philia093-nixos-tool install + verify against a temp ESP
#      containing a foreign \EFI\systemd\systemd-bootx64.efi and verifies byte-for-byte retention.
#
# Uses ephemeral PK/KEK/db keys and a temporary directory; never touches /var/lib/sbctl.
# Usage: ./hack/dev/run/stage0-visual-smoke.sh [debug|release]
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

for cmd in qemu-system-x86_64 swtpm sbsign sbverify openssl virt-fw-vars parted mkfs.vfat mmd mcopy python3 sha256sum; do
	command -v "${cmd}" >/dev/null 2>&1 || die "required command not found in PATH: ${cmd}"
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
			--bin sprout-test-shim
		cargo build --manifest-path "${ROOT_DIR}/crates/nixos-tool/Cargo.toml" \
			--target x86_64-unknown-linux-gnu "${CARGO_PROFILE_ARGS[@]}" \
			--bin philia093-nixos-tool
	)
fi

SPROUT_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/philia093.efi"
PAYLOAD_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-payload.efi"
SHIM_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-shim.efi"
NIXOS_TOOL="${ROOT_DIR}/crates/nixos-tool/target/x86_64-unknown-linux-gnu/${TARGET_SUBDIR}/philia093-nixos-tool"

for bin in "${SPROUT_EFI}" "${PAYLOAD_EFI}" "${SHIM_EFI}" "${NIXOS_TOOL}"; do
	[[ -f "${bin}" ]] || die "required binary missing: ${bin}"
done

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sprout-stage0.XXXXXX")"
SWTPM_PID=""
QEMU_PID=""

cleanup() {
	if [[ -n "${QEMU_PID}" ]] && kill -0 "${QEMU_PID}" 2>/dev/null; then
		kill "${QEMU_PID}" 2>/dev/null || true
		wait "${QEMU_PID}" 2>/dev/null || true
	fi
	if [[ -n "${SWTPM_PID}" ]] && kill -0 "${SWTPM_PID}" 2>/dev/null; then
		kill "${SWTPM_PID}" 2>/dev/null || true
		wait "${SWTPM_PID}" 2>/dev/null || true
	fi
	rm -rf "${WORKDIR}"
}
trap cleanup EXIT

PKI_DIR="${WORKDIR}/pki"
mkdir -p "${PKI_DIR}/PK" "${PKI_DIR}/KEK" "${PKI_DIR}/db"
for role in PK KEK db; do
	openssl req -newkey rsa:2048 -nodes \
		-keyout "${PKI_DIR}/${role}/${role}.key" \
		-new -x509 -sha256 -days 1 \
		-subj "/CN=Sprout Stage 0 Test ${role}/" \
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
	sbsign \
		--key "${PKI_DIR}/db/db.key" \
		--cert "${PKI_DIR}/db/db.pem" \
		--output "$2" \
		"$1" >/dev/null
	sbverify --cert "${PKI_DIR}/db/db.pem" "$2" >/dev/null
}

SHIM_SIGNED="${WORKDIR}/BOOTX64.EFI"
SPROUT_SIGNED="${WORKDIR}/sproutx64.efi"
PAYLOAD_SIGNED="${WORKDIR}/payload.efi"
sign_efi "${SHIM_EFI}" "${SHIM_SIGNED}"
sign_efi "${SPROUT_EFI}" "${SPROUT_SIGNED}"
sign_efi "${PAYLOAD_EFI}" "${PAYLOAD_SIGNED}"

pack_esp() {
	local img="$1"
	local toml_src="$2"
	local fat_img="${img}.fat"

	rm -f "${img}" "${fat_img}"
	truncate -s 40M "${img}"
	parted -s "${img}" mklabel gpt mkpart ESP fat32 1MiB 39MiB set 1 esp on
	truncate -s 38M "${fat_img}"
	mkfs.vfat -F 32 -n "STAGE0" "${fat_img}" >/dev/null
	mmd -i "${fat_img}" ::/EFI ::/EFI/BOOT ::/EFI/sprout ::/EFI/Linux
	mcopy -i "${fat_img}" "${SHIM_SIGNED}" ::/EFI/BOOT/BOOTX64.EFI
	mcopy -i "${fat_img}" "${SPROUT_SIGNED}" ::/EFI/sprout/sproutx64.efi
	mcopy -i "${fat_img}" "${toml_src}" ::/sprout.toml
	mcopy -i "${fat_img}" "${PAYLOAD_SIGNED}" ::/EFI/Linux/sprout-test.efi
	dd if="${fat_img}" of="${img}" bs=1M seek=1 conv=notrunc status=none
}

start_swtpm() {
	local tpm_dir="$1"
	rm -rf "${tpm_dir}"
	mkdir -p "${tpm_dir}"
	swtpm socket --tpm2 \
		--tpmstate dir="${tpm_dir}" \
		--ctrl type=unixio,path="${tpm_dir}/swtpm-sock" \
		--log level=0 &
	SWTPM_PID=$!
	local i
	for i in $(seq 1 50); do
		[[ -S "${tpm_dir}/swtpm-sock" ]] && return 0
		sleep 0.1
	done
	die "swtpm socket failed to appear"
}

stop_swtpm() {
	if [[ -n "${SWTPM_PID}" ]] && kill -0 "${SWTPM_PID}" 2>/dev/null; then
		kill "${SWTPM_PID}" 2>/dev/null || true
		wait "${SWTPM_PID}" 2>/dev/null || true
	fi
	SWTPM_PID=""
}

echo "=== Case 1: stage0-graphical-logo ==="
TOML_GFX="${WORKDIR}/sprout-gfx.toml"
cat >"${TOML_GFX}" <<'EOF'
version = 1

[options]
menu-style = "graphical"
menu-timeout = 30
autoconfigure = true

[menu-styles.graphical]
enable-logo = true
enable-animation = false

[security]
dma-lock-policy = "best-effort"
drtm-policy = "best-effort"
EOF

IMG_GFX="${WORKDIR}/stage0-gfx.img"
VARS_GFX="${WORKDIR}/VARS_gfx.fd"
LOG_GFX="${WORKDIR}/serial-gfx.log"
QMP_GFX="${WORKDIR}/qmp-gfx.sock"
PPM_GFX="${WORKDIR}/stage0-menu.ppm"
TPM_GFX="${WORKDIR}/tpm-gfx"
cp "${ENROLLED_VARS}" "${VARS_GFX}"
chmod u+w "${VARS_GFX}"
pack_esp "${IMG_GFX}" "${TOML_GFX}"
start_swtpm "${TPM_GFX}"
rm -f "${LOG_GFX}" "${QMP_GFX}" "${PPM_GFX}"

qemu-system-x86_64 \
	-machine "q35,accel=${QEMU_ACCEL},smm=on" \
	-global driver=cfi.pflash01,property=secure,value=on \
	-m 512M \
	-cpu qemu64 \
	-vga std \
	-display none \
	-no-reboot \
	-serial "file:${LOG_GFX}" \
	-qmp "unix:${QMP_GFX},server=on,wait=off" \
	-chardev "socket,id=chrtpm,path=${TPM_GFX}/swtpm-sock" \
	-tpmdev emulator,id=tpm0,chardev=chrtpm \
	-device tpm-tis,tpmdev=tpm0 \
	-drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
	-drive "if=pflash,format=raw,file=${VARS_GFX}" \
	-drive "if=ide,format=raw,file=${IMG_GFX}" \
	-net none &
QEMU_PID=$!

found_menu=0
for _ in $(seq 1 "$((TIMEOUT_SECS * 2))"); do
	if [[ -f "${LOG_GFX}" ]] && grep -q "graphical boot menu opened: screens=" "${LOG_GFX}"; then
		found_menu=1
		break
	fi
	kill -0 "${QEMU_PID}" 2>/dev/null || break
	sleep 0.5
done
[[ "${found_menu}" == "1" ]] || {
	cat "${LOG_GFX}" >&2 || true
	die "graphical boot menu did not open in time"
}
sleep 2

python3 - "${QMP_GFX}" "${PPM_GFX}" <<'PY'
import json
import socket
import sys
import time

sock_path, ppm_path = sys.argv[1:3]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect(sock_path)
f = s.makefile("rwb", buffering=0)
f.readline()  # greeting
f.write(json.dumps({"execute": "qmp_capabilities"}).encode() + b"\n")
assert "return" in json.loads(f.readline().decode())
f.write(json.dumps({"execute": "screendump", "arguments": {"filename": ppm_path}}).encode() + b"\n")
resp = json.loads(f.readline().decode())
assert "return" in resp, f"screendump failed: {resp}"
time.sleep(0.2)
f.write(json.dumps({"execute": "quit"}).encode() + b"\n")
s.close()

data = open(ppm_path, "rb").read()
assert data.startswith(b"P6\n"), "expected binary P6 PPM screendump"
# Parse header skipping any comments.
pos = 3
tokens = []
while len(tokens) < 3:
    while pos < len(data) and data[pos:pos + 1] in b" \t\r\n":
        pos += 1
    if data[pos:pos + 1] == b"#":
        while pos < len(data) and data[pos:pos + 1] != b"\n":
            pos += 1
        continue
    start = pos
    while pos < len(data) and data[pos:pos + 1] not in b" \t\r\n":
        pos += 1
    tokens.append(int(data[start:pos]))
w, h, maxval = tokens
assert maxval == 255 and w > 0 and h > 0, f"unexpected PPM header {w}x{h} max={maxval}"
pos += 1  # single whitespace byte before raw RGB
pixels = data[pos:]
assert len(pixels) == w * h * 3, f"truncated PPM pixels: {len(pixels)} != {w * h * 3}"

# Verify non-blank screen and distinct Love Elf pink/magenta accent pixels in the upper half.
colors = set()
pink_pixels = 0
for y in range(h):
    row_off = y * w * 3
    for x in range(w):
        idx = row_off + x * 3
        r, g, b = pixels[idx], pixels[idx + 1], pixels[idx + 2]
        if len(colors) < 64:
            colors.add((r, g, b))
        if y < h // 2 and r >= 180 and b >= 120 and r > g + 35:
            pink_pixels += 1

print(f"PPM {w}x{h}: distinct_sample_colors={len(colors)} upper_pink_pixels={pink_pixels}")
assert len(colors) >= 16, f"framebuffer appears blank or flat ({len(colors)} colors)"
assert pink_pixels >= 100, f"expected Love Elf pink logo pixels in upper half, got {pink_pixels}"
PY

wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""
stop_swtpm
echo "PASS  stage0-graphical-logo"

echo "=== Case 2: philia-handoff-table-and-acpi ==="
TOML_HANDOFF="${WORKDIR}/sprout-handoff.toml"
cat >"${TOML_HANDOFF}" <<'EOF'
version = 1

[options]
menu-style = "simple"
menu-timeout = 0
autoconfigure = true

[security]
dma-lock-policy = "best-effort"
drtm-policy = "best-effort"
EOF

IMG_HANDOFF="${WORKDIR}/stage0-handoff.img"
VARS_HANDOFF="${WORKDIR}/VARS_handoff.fd"
LOG_HANDOFF="${WORKDIR}/serial-handoff.log"
TPM_HANDOFF="${WORKDIR}/tpm-handoff"
cp "${ENROLLED_VARS}" "${VARS_HANDOFF}"
chmod u+w "${VARS_HANDOFF}"
pack_esp "${IMG_HANDOFF}" "${TOML_HANDOFF}"
start_swtpm "${TPM_HANDOFF}"
rm -f "${LOG_HANDOFF}"

timeout "${TIMEOUT_SECS}" qemu-system-x86_64 \
	-machine "q35,accel=${QEMU_ACCEL},smm=on" \
	-global driver=cfi.pflash01,property=secure,value=on \
	-m 512M \
	-cpu qemu64 \
	-vga std \
	-display none \
	-no-reboot \
	-serial "file:${LOG_HANDOFF}" \
	-chardev "socket,id=chrtpm,path=${TPM_HANDOFF}/swtpm-sock" \
	-tpmdev emulator,id=tpm0,chardev=chrtpm \
	-device tpm-tis,tpmdev=tpm0 \
	-drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
	-drive "if=pflash,format=raw,file=${VARS_HANDOFF}" \
	-drive "if=ide,format=raw,file=${IMG_HANDOFF}" \
	-net none || die "Case 2 QEMU exited non-zero"
stop_swtpm

for needle in \
	"acpi_rsdp=true" \
	"philia093 handoff table installed: guid=a393b963-0957-4bc2-a214-a0fd4489ebad" \
	"len=64" \
	"PHILIA_TABLE_FOUND=1" \
	"PHILIA_TABLE_OK version=0.1.0 stage=handoff" \
	"secure_boot=UserEnforcing" \
	"dma_locked=0" \
	"SPROUT_TEST_PAYLOAD_OK"; do
	grep -q "${needle}" "${LOG_HANDOFF}" || {
		cat "${LOG_HANDOFF}" >&2
		die "Case 2 missing expected marker: ${needle}"
	}
done
echo "PASS  philia-handoff-table-and-acpi"

echo "=== Case 3: esp-coexistence-install-verify ==="
COEX_ESP="${WORKDIR}/esp-coex"
COEX_CFG="${WORKDIR}/manifest.json"
mkdir -p "${COEX_ESP}/EFI/systemd" "${COEX_ESP}/loader/entries"
printf 'FOREIGN-SYSTEMD-BOOT-MARKER\n' >"${COEX_ESP}/EFI/systemd/systemd-bootx64.efi"
printf 'title Foreign OS\n' >"${COEX_ESP}/loader/entries/foreign.conf"
FOREIGN_EFI_SHA="$(sha256sum "${COEX_ESP}/EFI/systemd/systemd-bootx64.efi" | awk '{print $1}')"
FOREIGN_CONF_SHA="$(sha256sum "${COEX_ESP}/loader/entries/foreign.conf" | awk '{print $1}')"

cat >"${COEX_CFG}" <<EOF
{
  "arch": "x86_64",
  "menu_style": "graphical",
  "timeout": 5,
  "configuration_limit": 3,
  "auto_enroll_keys": false,
  "can_touch_efi_variables": false,
  "drivers": [],
  "generations": [],
  "extra_profiles": []
}
EOF

"${NIXOS_TOOL}" install \
	--esp "${COEX_ESP}" \
	--pki "${PKI_DIR}" \
	--sprout-efi "${SPROUT_EFI}" \
	--config "${COEX_CFG}" \
	--no-efibootmgr
"${NIXOS_TOOL}" verify \
	--esp "${COEX_ESP}" \
	--pki "${PKI_DIR}"

AFTER_EFI_SHA="$(sha256sum "${COEX_ESP}/EFI/systemd/systemd-bootx64.efi" | awk '{print $1}')"
AFTER_CONF_SHA="$(sha256sum "${COEX_ESP}/loader/entries/foreign.conf" | awk '{print $1}')"
[[ "${FOREIGN_EFI_SHA}" == "${AFTER_EFI_SHA}" ]] || die "foreign systemd-bootx64.efi modified!"
[[ "${FOREIGN_CONF_SHA}" == "${AFTER_CONF_SHA}" ]] || die "foreign loader entry modified!"
echo "PASS  esp-coexistence-install-verify"

echo "ALL STAGE 0 CHECKS PASSED (3/3)"
