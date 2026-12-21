#!/bin/sh
# Headless aarch64-unknown-uefi QEMU boot smoke for Sprout / PhiLia093.
# Builds the aarch64 UEFI target and, when qemu-system-aarch64 and AAVMF
# firmware are available, boots a minimal virt machine and checks serial output.
# Usage: hack/dev/run/aarch64-smoke.sh [debug|release]
set -eu

cd "$(dirname "${0}")/../../.." || exit 1

PROFILE="${1:-debug}"
TARGET="aarch64-unknown-uefi"
TIMEOUT_SECS="${AARCH64_SMOKE_TIMEOUT:-30}"

if [ "${PROFILE}" = "release" ]; then
	CARGO_PROFILE_FLAG="--release"
	PROFILE_DIR="release"
else
	CARGO_PROFILE_FLAG=""
	PROFILE_DIR="debug"
fi

# Build the aarch64 UEFI bootloader artifact unconditionally so compile/link
# regressions are always caught even on x86_64-only hosts.
if [ "${SKIP_BUILD:-0}" != "1" ]; then
	# shellcheck disable=SC2086
	cargo build --target "${TARGET}" ${CARGO_PROFILE_FLAG}
fi

EFI_BIN="target/${TARGET}/${PROFILE_DIR}/philia093.efi"
if [ ! -f "${EFI_BIN}" ]; then
	echo "ERROR: expected UEFI artifact not found: ${EFI_BIN}" >&2
	exit 1
fi

if ! command -v qemu-system-aarch64 >/dev/null 2>&1; then
	echo "SKIP: qemu-system-aarch64 not installed on host (compile verified: ${EFI_BIN})"
	exit 0
fi

FIRMWARE="${QEMU_FIRMWARE:-}"
if [ -z "${FIRMWARE}" ]; then
	for cand in \
		/usr/share/AAVMF/AAVMF_CODE.fd \
		/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd \
		/usr/share/qemu-efi-aarch64/QEMU_EFI.fd \
		/usr/share/edk2/aarch64/QEMU_EFI.fd; do
		if [ -f "${cand}" ]; then
			FIRMWARE="${cand}"
			break
		fi
	done
fi

if [ -z "${FIRMWARE}" ] || [ ! -f "${FIRMWARE}" ]; then
	echo "SKIP: AAVMF/QEMU_EFI.fd firmware not found (set QEMU_FIRMWARE; compile verified: ${EFI_BIN})"
	exit 0
fi

TMPDIR_SMOKE="$(mktemp -d)"
trap 'rm -rf "${TMPDIR_SMOKE}"' EXIT

ESP_DIR="${TMPDIR_SMOKE}/esp"
mkdir -p "${ESP_DIR}/EFI/BOOT" "${ESP_DIR}/EFI/sprout"
cp "${EFI_BIN}" "${ESP_DIR}/EFI/BOOT/BOOTAA64.EFI"
cat >"${ESP_DIR}/EFI/sprout/sprout.toml" <<'EOF'
timeout = 0
EOF

SERIAL_LOG="${TMPDIR_SMOKE}/serial.log"
set +e
timeout "${TIMEOUT_SECS}" qemu-system-aarch64 \
	-M virt \
	-cpu cortex-a57 \
	-m 1024 \
	-smp 2 \
	-nodefaults \
	-nographic \
	-bios "${FIRMWARE}" \
	-drive "file=fat:rw:${ESP_DIR},format=raw,media=disk" \
	-serial "file:${SERIAL_LOG}" \
	-monitor none \
	>/dev/null 2>&1
RC=$?
set -e

if grep -qiE 'sprout|philia' "${SERIAL_LOG}" 2>/dev/null; then
	echo "PASS: aarch64-unknown-uefi booted under QEMU virt (${FIRMWARE})"
	exit 0
fi

echo "ERROR: aarch64 QEMU boot (rc=${RC}) produced no Sprout/PhiLia banner" >&2
cat "${SERIAL_LOG}" >&2 || true
exit 1
