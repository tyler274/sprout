#!/usr/bin/env bash
# End-to-end headless QEMU + OVMF (Secure Boot) + swtpm verification of `sprout-nixos-tool`.
#
# Exercises the full declarative NixOS boot installation pipeline without touching /var/lib/sbctl:
#   1. Generates ephemeral PK/KEK/db keys in a temporary workspace.
#   2. Runs `sprout-nixos-tool install` with a 3-generation NixOS manifest, configuration_limit=2,
#      a currently-booted generation (gen 2), a foreign ESP file, and a dual-kernel extra profile.
#   3. Verifies safe GC (gen 1 pruned, gen 2 + gen 3 + foreign file preserved), `sprout-nixos-tool
#      verify`, and idempotent second run (`SkippedUpToDate`).
#   4. Packs the tool-generated ESP into a FAT32 GPT disk image, enrolls the ephemeral keys into
#      an ephemeral OVMF_VARS copy, and boots it in QEMU (q35,smm=on, TCG) + swtpm under enforcing
#      Secure Boot, asserting Sprout (on ElyMalloc) chainloads the signed UKI generation and records
#      exact SHA-256 PCR 5 measurements for the generated sprout.toml and loader.conf.
#
# Usage: ./hack/dev/secureboot/test-nixos-tool.sh [profile]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${0}")/../../.." && pwd)"
cd "${REPO_ROOT}"

RUST_PROFILE="${1:-${RUST_PROFILE:-debug}}"
TARGET_SUBDIR="${RUST_PROFILE}"
[ "${RUST_PROFILE}" = "dev" ] && TARGET_SUBDIR="debug"

SPROUT_EFI="${REPO_ROOT}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout.efi"
PAYLOAD_EFI="${REPO_ROOT}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-payload.efi"
NIXOS_TOOL_BIN="${NIXOS_TOOL_BIN:-${REPO_ROOT}/crates/nixos-tool/target/debug/sprout-nixos-tool}"

QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
SWTPM_BIN="${SWTPM_BIN:-swtpm}"
SBSIGN_BIN="${SBSIGN_BIN:-sbsign}"
SBVERIFY_BIN="${SBVERIFY_BIN:-sbverify}"
VIRT_FW_VARS_BIN="${VIRT_FW_VARS_BIN:-virt-fw-vars}"
SBCTL_BIN="${SBCTL_BIN:-sbctl}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

SB_KEY_BACKEND="${SB_KEY_BACKEND:-auto}"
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
	cargo build --manifest-path crates/nixos-tool/Cargo.toml
fi

[ -f "${SPROUT_EFI}" ] || die "missing ${SPROUT_EFI}"
[ -f "${PAYLOAD_EFI}" ] || die "missing ${PAYLOAD_EFI}"
[ -x "${NIXOS_TOOL_BIN}" ] || die "missing ${NIXOS_TOOL_BIN}"

require_cmd "${QEMU_BIN}"
require_cmd "${SWTPM_BIN}"
require_cmd "${SBSIGN_BIN}"
require_cmd "${SBVERIFY_BIN}"
require_cmd "${VIRT_FW_VARS_BIN}"
require_cmd "${PYTHON_BIN}"
require_cmd parted
require_cmd mkfs.vfat
require_cmd mcopy
require_cmd mmd
require_cmd sha256sum
detect_ovmf

case "${QEMU_ACCEL}" in
tcg)
	QEMU_ACCEL_ARGS=(-accel tcg -cpu max)
	QEMU_TIMEOUT="${QEMU_TIMEOUT:-90}"
	;;
kvm)
	[ -r /dev/kvm ] && [ -w /dev/kvm ] || die "QEMU_ACCEL=kvm requested but /dev/kvm is not accessible"
	QEMU_ACCEL_ARGS=(-accel kvm -cpu host)
	QEMU_TIMEOUT="${QEMU_TIMEOUT:-30}"
	;;
*)
	die "unsupported QEMU_ACCEL: ${QEMU_ACCEL}"
	;;
esac

SMM_ARGS=(-M q35,smm=on -global driver=cfi.pflash01,property=secure,value=on -global ICH9-LPC.disable_s3=1)

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sprout-nixos-tool-e2e.XXXXXX")"
SWTPM_PID=""
QEMU_PID=""

cleanup() {
	if [ -n "${QEMU_PID}" ] && kill -0 "${QEMU_PID}" 2>/dev/null; then
		kill "${QEMU_PID}" 2>/dev/null || true
		wait "${QEMU_PID}" 2>/dev/null || true
	fi
	if [ -n "${SWTPM_PID}" ] && kill -0 "${SWTPM_PID}" 2>/dev/null; then
		kill "${SWTPM_PID}" 2>/dev/null || true
		wait "${SWTPM_PID}" 2>/dev/null || true
	fi
	rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# 1. Generate strictly ephemeral PK/KEK/db keys inside WORK_DIR.
PKI_DIR="${WORK_DIR}/pki"
mkdir -p "${PKI_DIR}/keys"
backend="${SB_KEY_BACKEND}"
if [ "${backend}" = "auto" ]; then
	if command -v "${SBCTL_BIN}" >/dev/null 2>&1; then
		backend="sbctl"
	else
		backend="openssl"
	fi
fi

if [ "${backend}" = "sbctl" ]; then
	cat >"${PKI_DIR}/sbctl.conf" <<EOF
keydir: ${PKI_DIR}/keys
guid: ${PKI_DIR}/GUID
files_db: ${PKI_DIR}/files.db
bundles_db: ${PKI_DIR}/bundles.db
EOF
	"${SBCTL_BIN}" --disable-landlock --config "${PKI_DIR}/sbctl.conf" create-keys >/dev/null
else
	require_cmd openssl
	"${PYTHON_BIN}" -c 'import uuid; print(uuid.uuid4())' >"${PKI_DIR}/GUID"
	for role in PK KEK db; do
		mkdir -p "${PKI_DIR}/keys/${role}"
		openssl req -newkey rsa:2048 -nodes \
			-keyout "${PKI_DIR}/keys/${role}/${role}.key" \
			-new -x509 -sha256 -days 1 \
			-subj "/CN=Sprout NixOS Tool E2E ${role}/" \
			-out "${PKI_DIR}/keys/${role}/${role}.pem" \
			>/dev/null 2>&1
	done
fi

OWNER_GUID="$(tr -d '[:space:]' <"${PKI_DIR}/GUID")"
PK_PEM="${PKI_DIR}/keys/PK/PK.pem"
KEK_PEM="${PKI_DIR}/keys/KEK/KEK.pem"
DB_PEM="${PKI_DIR}/keys/db/db.pem"

# 2. Populate ESP using sprout-nixos-tool (with pre-existing stale gen 1 + foreign file).
ESP_DIR="${WORK_DIR}/esp"
mkdir -p "${ESP_DIR}/EFI/Linux" "${ESP_DIR}/EFI/sprout"
echo "foreign-untracked-file" >"${ESP_DIR}/EFI/Linux/foreign.efi"

MANIFEST_V1="${WORK_DIR}/manifest-v1.json"
cat >"${MANIFEST_V1}" <<EOF
{
  "arch": "x86_64",
  "configuration_limit": 2,
  "can_touch_efi_variables": false,
  "timeout": 0,
  "generations": [
    {
      "id": 1,
      "title": "NixOS",
      "version": "Generation 1",
      "kernel": "${PAYLOAD_EFI}",
      "is_current": false
    },
    {
      "id": 2,
      "title": "NixOS",
      "version": "Generation 2",
      "kernel": "${PAYLOAD_EFI}",
      "is_current": true
    }
  ],
  "extra_profiles": [
    {
      "id": "moss",
      "title": "Moss Kernel (x86_64)",
      "sort_key": "moss",
      "efi_binary": "${PAYLOAD_EFI}",
      "options": ["console=ttyS0"]
    }
  ]
}
EOF

echo "[install 1] installing gens 1+2 and moss extra profile"
"${NIXOS_TOOL_BIN}" install \
	--esp "${ESP_DIR}" \
	--pki "${PKI_DIR}" \
	--sprout-efi "${SPROUT_EFI}" \
	--config "${MANIFEST_V1}" \
	--current-generation 1 \
	--no-efibootmgr

MANIFEST_V2="${WORK_DIR}/manifest-v2.json"
cat >"${MANIFEST_V2}" <<EOF
{
  "arch": "x86_64",
  "configuration_limit": 2,
  "can_touch_efi_variables": false,
  "timeout": 0,
  "generations": [
    {
      "id": 1,
      "title": "NixOS",
      "version": "Generation 1",
      "kernel": "${PAYLOAD_EFI}",
      "is_current": false
    },
    {
      "id": 2,
      "title": "NixOS",
      "version": "Generation 2",
      "kernel": "${PAYLOAD_EFI}",
      "is_current": false
    },
    {
      "id": 3,
      "title": "NixOS",
      "version": "Generation 3",
      "kernel": "${PAYLOAD_EFI}",
      "is_current": true
    }
  ],
  "extra_profiles": [
    {
      "id": "moss",
      "title": "Moss Kernel (x86_64)",
      "sort_key": "moss",
      "efi_binary": "${PAYLOAD_EFI}",
      "options": ["console=ttyS0"]
    }
  ]
}
EOF

echo "[install 2] installing gen 3 (limit=2, booted=2 -> gen 1 pruned, foreign.efi preserved)"
"${NIXOS_TOOL_BIN}" install \
	--esp "${ESP_DIR}" \
	--pki "${PKI_DIR}" \
	--sprout-efi "${SPROUT_EFI}" \
	--config "${MANIFEST_V2}" \
	--current-generation 2 \
	--no-efibootmgr

[ ! -e "${ESP_DIR}/EFI/Linux/nixos-generation-1.efi" ] || die "gen 1 should have been garbage-collected"
[ -f "${ESP_DIR}/EFI/Linux/nixos-generation-2.efi" ] || die "booted gen 2 must be preserved"
[ -f "${ESP_DIR}/EFI/Linux/nixos-generation-3.efi" ] || die "current gen 3 must be installed"
[ -f "${ESP_DIR}/EFI/sprout/profiles/sprout-profile-moss.efi" ] || die "moss extra profile must be installed"
[ -f "${ESP_DIR}/EFI/Linux/foreign.efi" ] || die "foreign ESP file must never be deleted"

echo "[verify] running sprout-nixos-tool verify"
"${NIXOS_TOOL_BIN}" verify --esp "${ESP_DIR}" --pki "${PKI_DIR}"

echo "[idempotency] verifying second install skips re-signing"
IDEMP_OUT="$("${NIXOS_TOOL_BIN}" install \
	--esp "${ESP_DIR}" \
	--pki "${PKI_DIR}" \
	--sprout-efi "${SPROUT_EFI}" \
	--config "${MANIFEST_V2}" \
	--current-generation 2 \
	--no-efibootmgr)"
echo "${IDEMP_OUT}"
echo "${IDEMP_OUT}" | grep -q "SkippedUpToDate" || die "expected SkippedUpToDate on idempotent re-run"
echo "${IDEMP_OUT}" | grep -vq "SignedAndInstalled" || die "unexpected re-signing on idempotent re-run"

# 3. Pack generated ESP directory into a 40 MiB GPT FAT32 disk image.
ESP_IMG="${WORK_DIR}/esp.img"
ESP_PART="${WORK_DIR}/esp.part"
truncate -s 40M "${ESP_IMG}"
parted --script "${ESP_IMG}" mklabel gpt >/dev/null 2>&1
parted --script "${ESP_IMG}" mkpart primary fat32 1MiB 39MiB >/dev/null 2>&1
parted --script "${ESP_IMG}" set 1 esp on >/dev/null 2>&1

truncate -s 38M "${ESP_PART}"
mkfs.vfat -F 32 -n EFI "${ESP_PART}" >/dev/null
mcopy -s -i "${ESP_PART}" "${ESP_DIR}"/* ::/
dd if="${ESP_PART}" of="${ESP_IMG}" bs=1M seek=1 conv=notrunc status=none
rm -f "${ESP_PART}"

# 4. Enroll ephemeral keys into OVMF_VARS and boot in QEMU + swtpm under enforcing Secure Boot.
ENROLLED_VARS="${WORK_DIR}/OVMF_VARS.enrolled.fd"
"${VIRT_FW_VARS_BIN}" \
	-i "${OVMF_VARS_PATH}" \
	-o "${ENROLLED_VARS}" \
	--set-pk "${OWNER_GUID}" "${PK_PEM}" \
	--add-kek "${OWNER_GUID}" "${KEK_PEM}" \
	--add-db "${OWNER_GUID}" "${DB_PEM}" \
	--sb >/dev/null

mkdir -p "${WORK_DIR}/tpm"
TPM_SOCK="${WORK_DIR}/swtpm.sock"
SERIAL_LOG="${WORK_DIR}/serial.log"
QEMU_STDERR="${WORK_DIR}/qemu.stderr.log"
SWTPM_LOG="${WORK_DIR}/swtpm.log"
: >"${SERIAL_LOG}"

"${SWTPM_BIN}" socket \
	--tpm2 \
	--tpmstate "dir=${WORK_DIR}/tpm" \
	--ctrl "type=unixio,path=${TPM_SOCK}" \
	--log "file=${SWTPM_LOG},level=1" &
SWTPM_PID=$!

for _ in $(seq 1 50); do
	[ -S "${TPM_SOCK}" ] && break
	sleep 0.1
done
[ -S "${TPM_SOCK}" ] || die "swtpm socket did not appear"

echo "[boot] booting sprout-nixos-tool ESP under OVMF enforcing Secure Boot + swtpm"
"${QEMU_BIN}" \
	"${SMM_ARGS[@]}" \
	"${QEMU_ACCEL_ARGS[@]}" \
	-nodefaults \
	-no-reboot \
	-m 512 \
	-display none \
	-serial stdio \
	-drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE_PATH}" \
	-drive "if=pflash,format=raw,file=${ENROLLED_VARS}" \
	-chardev "socket,id=chrtpm,path=${TPM_SOCK}" \
	-tpmdev "emulator,id=tpm0,chardev=chrtpm" \
	-device "tpm-crb,tpmdev=tpm0" \
	-drive "if=none,id=esp,format=raw,readonly=on,file=${ESP_IMG}" \
	-device "virtio-blk-pci,drive=esp,bootindex=1" \
	</dev/null >"${SERIAL_LOG}" 2>"${QEMU_STDERR}" &
QEMU_PID=$!

DEADLINE=$(($(date +%s) + QEMU_TIMEOUT))
while kill -0 "${QEMU_PID}" 2>/dev/null; do
	if grep -aEq "SPROUT_TEST_PAYLOAD_OK" "${SERIAL_LOG}" 2>/dev/null; then
		sleep 1
		break
	fi
	[ "$(date +%s)" -ge "${DEADLINE}" ] && break
	sleep 0.25
done
if kill -0 "${QEMU_PID}" 2>/dev/null; then
	kill "${QEMU_PID}" 2>/dev/null || true
fi
wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""

EXPECTED_TOML_SHA256="$(sha256sum "${ESP_DIR}/sprout.toml" | awk '{print $1}')"
EXPECTED_LOADER_CONF_SHA256="$(sha256sum "${ESP_DIR}/loader/loader.conf" | awk '{print $1}')"

assert_grep() {
	local pat="${1}"
	local desc="${2}"
	if ! grep -aEq -- "${pat}" "${SERIAL_LOG}"; then
		echo "FAIL: ${desc} (missing: ${pat})" >&2
		echo "--- serial.log ---" >&2
		cat "${SERIAL_LOG}" >&2 || true
		[ -s "${QEMU_STDERR}" ] && { echo "--- qemu.stderr.log ---" >&2; cat "${QEMU_STDERR}" >&2; }
		[ -s "${SWTPM_LOG}" ] && { echo "--- swtpm.log ---" >&2; cat "${SWTPM_LOG}" >&2; }
		exit 1
	fi
}

assert_grep "security posture: secure_boot=user \(enforcing\), shim=absent, tpm2_pcr_banks=0x0000000[1-9a-f]" "enforcing direct custom-key posture"
assert_grep "allocator: elymalloc \(mi_secure, mem_attr=(yes|no)\)" "Sprout running on ElyMalloc"
assert_grep "SPROUT_TEST_PAYLOAD_OK" "signed NixOS UKI generation booted"
assert_grep "SB_ENFORCING=1" "Secure Boot enforcing inside booted UKI"
assert_grep "BLI_ENTRY_SELECTED=nixos-generation-3\.efi" "default current NixOS generation 3 booted"
assert_grep "TPM2_PRESENT=1" "virtual TPM2 detected"
assert_grep "TCG2_EVENT pcr=5 alg=sha256 digest=${EXPECTED_TOML_SHA256} desc=sprout: configuration file" "generated sprout.toml measured into PCR 5"
assert_grep "TCG2_EVENT pcr=5 alg=sha256 digest=${EXPECTED_LOADER_CONF_SHA256} desc=sprout: loader\.conf" "generated loader.conf measured into PCR 5"

echo "PASS: sprout-nixos-tool E2E (install + safe GC + verify + idempotency + OVMF Secure Boot + swtpm PCR 5)"
