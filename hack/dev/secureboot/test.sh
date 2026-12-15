#!/usr/bin/env bash
# Headless QEMU + OVMF (Secure Boot) + swtpm (virtual TPM 2.0) verification harness for Sprout.
#
# Generates strictly ephemeral PK/KEK/db keys in a temporary workspace (never touching
# /var/lib/sbctl or any host keystore), enrolls them into an ephemeral OVMF_VARS copy via
# virt-fw-vars, and runs five end-to-end tests:
#   1. Positive direct custom-key (non-Shim) signed boot + live TPM2 PCR & TCG2 event-log checks
#   2. Positive BLS Type #2 UKI autodiscovery under enforcing Secure Boot
#   3. Negative tamper-rejection: unsigned sprout.efi refused by OVMF
#   4. Negative tamper-rejection: unsigned target binary refused when chainloaded by signed Sprout
#   5. Negative tamper-rejection: mutated signed UKI (1-byte flip in .cmdline) refused by OVMF
#
# Usage: ./hack/dev/secureboot/test.sh [profile]
# Environment overrides:
#   RUST_PROFILE        Cargo profile to test (default: debug)
#   SKIP_BUILD          Set to 1 to reuse prebuilt target/x86_64-unknown-uefi/<profile>/*.efi
#   OVMF_CODE_PATH      Explicit path to Secure Boot-capable OVMF_CODE*.fd
#   OVMF_VARS_PATH      Explicit path to matching blank OVMF_VARS*.fd
#   SB_KEY_BACKEND      auto (default: sbctl if installed, else openssl) | sbctl | openssl
#   QEMU_ACCEL          tcg (default: deterministic across Intel/AMD/CI with SMM) | kvm
#   SB_KEEP_WORKDIR     Set to 1 to preserve the temporary workspace on exit
#   QEMU_TIMEOUT        Per-case timeout in seconds (default: 90 with TCG, 30 with KVM)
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
SBSIGN_BIN="${SBSIGN_BIN:-sbsign}"
VIRT_FW_VARS_BIN="${VIRT_FW_VARS_BIN:-virt-fw-vars}"
SBCTL_BIN="${SBCTL_BIN:-sbctl}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

SB_KEY_BACKEND="${SB_KEY_BACKEND:-auto}"
SB_KEEP_WORKDIR="${SB_KEEP_WORKDIR:-0}"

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

	# Candidate (CODE, VARS) pairs across Ubuntu/Debian, Fedora/Arch, and NixOS.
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
	echo "[build] building sprout and sprout-test-payload (${RUST_PROFILE})"
	if [ "${RUST_PROFILE}" = "debug" ] || [ "${RUST_PROFILE}" = "dev" ]; then
		cargo build --target x86_64-unknown-uefi --bin sprout --bin sprout-test-payload
	else
		cargo build --target x86_64-unknown-uefi --profile "${RUST_PROFILE}" --bin sprout --bin sprout-test-payload
	fi
fi

[ -f "${SPROUT_EFI}" ] || die "missing ${SPROUT_EFI}"
[ -f "${PAYLOAD_EFI}" ] || die "missing ${PAYLOAD_EFI}"

require_cmd "${QEMU_BIN}"
require_cmd "${SWTPM_BIN}"
require_cmd "${SBSIGN_BIN}"
require_cmd "${VIRT_FW_VARS_BIN}"
require_cmd "${PYTHON_BIN}"
require_cmd parted
require_cmd mkfs.vfat
require_cmd mmd
require_cmd mcopy
require_cmd sha256sum
detect_ovmf

echo "[env] OVMF_CODE=${OVMF_CODE_PATH}"
echo "[env] OVMF_VARS=${OVMF_VARS_PATH}"

# Default to TCG for deterministic OVMF + SMM + swtpm boots across AMD/Intel hosts and CI.
# Callers may opt into KVM via QEMU_ACCEL=kvm (uses -cpu host, never a hardcoded CPU model).
QEMU_ACCEL="${QEMU_ACCEL:-tcg}"
case "${QEMU_ACCEL}" in
tcg)
	QEMU_ACCEL_ARGS=(-accel tcg -cpu max)
	DEFAULT_TIMEOUT=90
	;;
kvm)
	[ -r /dev/kvm ] && [ -w /dev/kvm ] || die "QEMU_ACCEL=kvm requested but /dev/kvm is not accessible"
	QEMU_ACCEL_ARGS=(-accel kvm -cpu host)
	DEFAULT_TIMEOUT=30
	;;
*)
	die "unsupported QEMU_ACCEL: ${QEMU_ACCEL} (expected tcg or kvm)"
	;;
esac
QEMU_TIMEOUT="${QEMU_TIMEOUT:-${DEFAULT_TIMEOUT}}"

# Secure Boot pflash protection uses Q35 + SMM on both NixOS OVMFFull and Debian/Ubuntu secboot OVMF.
SMM_ARGS=(-M q35,smm=on -global driver=cfi.pflash01,property=secure,value=on -global ICH9-LPC.disable_s3=1)

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sprout-sb-harness.XXXXXX")"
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
	if [ "${SB_KEEP_WORKDIR}" = "1" ]; then
		echo "[cleanup] keeping workspace at ${WORK_DIR}"
	else
		rm -rf "${WORK_DIR}"
	fi
}
trap cleanup EXIT

generate_ephemeral_keys() {
	local backend="${SB_KEY_BACKEND}"
	if [ "${backend}" = "auto" ]; then
		if command -v "${SBCTL_BIN}" >/dev/null 2>&1; then
			backend="sbctl"
		else
			backend="openssl"
		fi
	fi

	mkdir -p "${WORK_DIR}/keys"
	if [ "${backend}" = "sbctl" ]; then
		echo "[keys] generating ephemeral PK/KEK/db keys via sbctl in ${WORK_DIR}"
		cat >"${WORK_DIR}/sbctl.conf" <<EOF
keydir: ${WORK_DIR}/keys
guid: ${WORK_DIR}/GUID
files_db: ${WORK_DIR}/files.db
bundles_db: ${WORK_DIR}/bundles.db
EOF
		"${SBCTL_BIN}" --disable-landlock --config "${WORK_DIR}/sbctl.conf" create-keys >/dev/null
	elif [ "${backend}" = "openssl" ]; then
		require_cmd openssl
		echo "[keys] generating ephemeral PK/KEK/db keys via openssl in ${WORK_DIR}"
		"${PYTHON_BIN}" -c 'import uuid; print(uuid.uuid4())' >"${WORK_DIR}/GUID"
		local role
		for role in PK KEK db; do
			mkdir -p "${WORK_DIR}/keys/${role}"
			openssl req -newkey rsa:2048 -nodes \
				-keyout "${WORK_DIR}/keys/${role}/${role}.key" \
				-new -x509 -sha256 -days 1 \
				-subj "/CN=Sprout Ephemeral Test ${role}/" \
				-out "${WORK_DIR}/keys/${role}/${role}.pem" \
				>/dev/null 2>&1
		done
	else
		die "unsupported SB_KEY_BACKEND: ${backend}"
	fi

	OWNER_GUID="$(tr -d '[:space:]' <"${WORK_DIR}/GUID")"
	PK_PEM="${WORK_DIR}/keys/PK/PK.pem"
	KEK_PEM="${WORK_DIR}/keys/KEK/KEK.pem"
	DB_PEM="${WORK_DIR}/keys/db/db.pem"
	DB_KEY="${WORK_DIR}/keys/db/db.key"

	[ -n "${OWNER_GUID}" ] || die "ephemeral owner GUID is empty"
	[ -f "${PK_PEM}" ] && [ -f "${KEK_PEM}" ] && [ -f "${DB_PEM}" ] && [ -f "${DB_KEY}" ] ||
		die "ephemeral Secure Boot key generation failed"
}

enroll_ovmf_vars() {
	ENROLLED_VARS="${WORK_DIR}/OVMF_VARS.enrolled.fd"
	echo "[ovmf] enrolling ephemeral PK/KEK/db (owner=${OWNER_GUID}) into ${ENROLLED_VARS}"
	"${VIRT_FW_VARS_BIN}" \
		-i "${OVMF_VARS_PATH}" \
		-o "${ENROLLED_VARS}" \
		--set-pk "${OWNER_GUID}" "${PK_PEM}" \
		--add-kek "${OWNER_GUID}" "${KEK_PEM}" \
		--add-db "${OWNER_GUID}" "${DB_PEM}" \
		--sb >/dev/null
}

sign_artifacts() {
	SPROUT_SIGNED="${WORK_DIR}/sprout.signed.efi"
	PAYLOAD_SIGNED="${WORK_DIR}/sprout-test-payload.signed.efi"
	PAYLOAD_MUTATED="${WORK_DIR}/sprout-test-payload.mutated.efi"

	echo "[sign] signing sprout.efi and sprout-test-payload.efi with ephemeral db key"
	"${SBSIGN_BIN}" --key "${DB_KEY}" --cert "${DB_PEM}" --output "${SPROUT_SIGNED}" "${SPROUT_EFI}" >/dev/null 2>&1
	"${SBSIGN_BIN}" --key "${DB_KEY}" --cert "${DB_PEM}" --output "${PAYLOAD_SIGNED}" "${PAYLOAD_EFI}" >/dev/null 2>&1

	# Flip one byte inside the signed UKI .cmdline section after signing to simulate tampering.
	"${PYTHON_BIN}" - "${PAYLOAD_SIGNED}" "${PAYLOAD_MUTATED}" <<'EOF'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_bytes()
needle = b"sprout.selftest=1"
idx = src.find(needle)
assert idx != -1, "could not locate .cmdline marker in signed UKI"
mutated = bytearray(src)
mutated[idx + len(needle) - 1] = ord("9")
pathlib.Path(sys.argv[2]).write_bytes(mutated)
EOF
}

# Builds a 40 MiB GPT disk image with a spec-compliant 38 MiB FAT32 EFI System Partition at offset 1 MiB.
# Args: <img_path> <boot_efi> <uki_efi> <sprout_toml> [loader_conf]
build_esp_image() {
	local img="${1}"
	local boot_efi="${2}"
	local uki_efi="${3}"
	local sprout_toml="${4}"
	local loader_conf="${5:-}"
	local part="${img}.part"

	rm -f "${img}" "${part}"
	truncate -s 40M "${img}"
	parted --script "${img}" mklabel gpt >/dev/null 2>&1
	parted --script "${img}" mkpart primary fat32 1MiB 39MiB >/dev/null 2>&1
	parted --script "${img}" set 1 esp on >/dev/null 2>&1

	truncate -s 38M "${part}"
	mkfs.vfat -F 32 -n EFI "${part}" >/dev/null
	mmd -i "${part}" ::/EFI ::/EFI/BOOT ::/EFI/Linux ::/loader
	mcopy -i "${part}" "${boot_efi}" ::/EFI/BOOT/BOOTX64.EFI
	mcopy -i "${part}" "${uki_efi}" ::/EFI/Linux/test-uki.efi
	mcopy -i "${part}" "${sprout_toml}" ::/sprout.toml
	if [ -n "${loader_conf}" ]; then
		mcopy -i "${part}" "${loader_conf}" ::/loader/loader.conf
	fi

	dd if="${part}" of="${img}" bs=1M seek=1 conv=notrunc status=none
	rm -f "${part}"
}

# Runs QEMU with fresh swtpm + enrolled OVMF_VARS until QEMU exits, a stop pattern is matched,
# or the timeout expires.
# Args: <case_name> <esp_img> <stop_regex_or_empty> <max_wait_seconds>
run_vm_case() {
	local case_name="${1}"
	local esp_img="${2}"
	local stop_regex="${3}"
	local max_wait="${4}"

	local case_dir="${WORK_DIR}/case-${case_name}"
	rm -rf "${case_dir}"
	mkdir -p "${case_dir}/tpm"

	local vars_copy="${case_dir}/OVMF_VARS.fd"
	cp "${ENROLLED_VARS}" "${vars_copy}"

	local tpm_sock="${case_dir}/swtpm.sock"
	SERIAL_LOG="${case_dir}/serial.log"
	DEBUGCON_LOG="${case_dir}/debugcon.log"
	QEMU_STDERR="${case_dir}/qemu.stderr.log"
	SWTPM_LOG="${case_dir}/swtpm.log"
	: >"${SERIAL_LOG}"

	"${SWTPM_BIN}" socket \
		--tpm2 \
		--tpmstate "dir=${case_dir}/tpm" \
		--ctrl "type=unixio,path=${tpm_sock}" \
		--log "file=${SWTPM_LOG},level=1" &
	SWTPM_PID=$!

	local wait_sock=0
	while [ ! -S "${tpm_sock}" ]; do
		kill -0 "${SWTPM_PID}" 2>/dev/null || die "swtpm exited prematurely for ${case_name}"
		wait_sock=$((wait_sock + 1))
		[ "${wait_sock}" -lt 50 ] || die "timed out waiting for swtpm socket"
		sleep 0.1
	done

	"${QEMU_BIN}" \
		"${SMM_ARGS[@]}" \
		"${QEMU_ACCEL_ARGS[@]}" \
		-nodefaults \
		-no-reboot \
		-m 512 \
		-display none \
		-serial stdio \
		-debugcon "file:${DEBUGCON_LOG}" -global isa-debugcon.iobase=0x402 \
		-drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE_PATH}" \
		-drive "if=pflash,format=raw,file=${vars_copy}" \
		-chardev "socket,id=chrtpm,path=${tpm_sock}" \
		-tpmdev "emulator,id=tpm0,chardev=chrtpm" \
		-device "tpm-crb,tpmdev=tpm0" \
		-drive "if=none,id=esp,format=raw,readonly=on,file=${esp_img}" \
		-device "virtio-blk-pci,drive=esp,bootindex=1" \
		</dev/null >"${SERIAL_LOG}" 2>"${QEMU_STDERR}" &
	QEMU_PID=$!

	local deadline=$(($(date +%s) + max_wait))
	while kill -0 "${QEMU_PID}" 2>/dev/null; do
		if [ -n "${stop_regex}" ] && grep -aEq -- "${stop_regex}" "${SERIAL_LOG}" "${DEBUGCON_LOG}" 2>/dev/null; then
			# Allow a brief settle period so any subsequent log lines flush before shutdown.
			sleep 1
			break
		fi
		if [ "$(date +%s)" -ge "${deadline}" ]; then
			break
		fi
		sleep 0.25
	done

	if kill -0 "${QEMU_PID}" 2>/dev/null; then
		kill "${QEMU_PID}" 2>/dev/null || true
	fi
	wait "${QEMU_PID}" 2>/dev/null || true
	QEMU_PID=""

	if kill -0 "${SWTPM_PID}" 2>/dev/null; then
		kill "${SWTPM_PID}" 2>/dev/null || true
	fi
	wait "${SWTPM_PID}" 2>/dev/null || true
	SWTPM_PID=""
}

dump_failure_logs() {
	local file="${1}"
	echo "--- serial.log ---" >&2
	cat "${file}" >&2 || true
	if [ -n "${QEMU_STDERR:-}" ] && [ -s "${QEMU_STDERR}" ]; then
		echo "--- qemu.stderr.log ---" >&2
		cat "${QEMU_STDERR}" >&2 || true
	fi
	if [ -n "${SWTPM_LOG:-}" ] && [ -s "${SWTPM_LOG}" ]; then
		echo "--- swtpm.log ---" >&2
		cat "${SWTPM_LOG}" >&2 || true
	fi
}

assert_grep() {
	local pattern="${1}"
	local file="${2}"
	local desc="${3}"
	if ! grep -aEq -- "${pattern}" "${file}"; then
		echo "FAIL: ${desc} (missing pattern: ${pattern})" >&2
		dump_failure_logs "${file}"
		exit 1
	fi
}

assert_not_grep() {
	local pattern="${1}"
	local file="${2}"
	local desc="${3}"
	if grep -aEq -- "${pattern}" "${file}"; then
		echo "FAIL: ${desc} (unexpected pattern matched: ${pattern})" >&2
		dump_failure_logs "${file}"
		exit 1
	fi
}

generate_ephemeral_keys
enroll_ovmf_vars
sign_artifacts

# ---------------------------------------------------------------------------
# Case 1: Positive direct custom-key signed boot + TPM2 PCR & event-log checks
# ---------------------------------------------------------------------------
echo "[case 1] positive signed boot + TPM2 PCR & event-log verification"
CASE1_OPTIONS="sprout.test=positive audit=1"
CASE1_TOML="${WORK_DIR}/case1.sprout.toml"
CASE1_LOADER_CONF="${WORK_DIR}/case1.loader.conf"
cat >"${CASE1_TOML}" <<'EOF'
version = 1

[options]
menu-timeout = 0
default-entry = "test-uki"

[actions.boot-test-uki.chainload]
path = "\\EFI\\Linux\\test-uki.efi"
options = ["sprout.test=positive", "audit=1"]

[entries.test-uki]
title = "Signed Test UKI"
actions = ["boot-test-uki"]
EOF
cat >"${CASE1_LOADER_CONF}" <<'EOF'
timeout 0
EOF

EXPECTED_TOML_SHA256="$(sha256sum "${CASE1_TOML}" | awk '{print $1}')"
EXPECTED_LOADER_CONF_SHA256="$(sha256sum "${CASE1_LOADER_CONF}" | awk '{print $1}')"
EXPECTED_OPTS_SHA256="$(printf '%s' "${CASE1_OPTIONS}" | sha256sum | awk '{print $1}')"

build_esp_image "${WORK_DIR}/case1.img" "${SPROUT_SIGNED}" "${PAYLOAD_SIGNED}" "${CASE1_TOML}" "${CASE1_LOADER_CONF}"
run_vm_case "positive-signed" "${WORK_DIR}/case1.img" "SPROUT_TEST_PAYLOAD_OK" "${QEMU_TIMEOUT}"

assert_grep "security posture: secure_boot=user \(enforcing\), shim=absent, tpm2_pcr_banks=0x0000000[1-9a-f]" "${SERIAL_LOG}" "Sprout direct custom-key enforcing posture"
assert_grep "allocator: elymalloc \(mi_secure, mem_attr=(yes|no)\)" "${SERIAL_LOG}" "Sprout running on ElyMalloc MI_SECURE UEFI allocator"
assert_grep "SPROUT_TEST_PAYLOAD_START" "${SERIAL_LOG}" "signed UKI payload started"
assert_grep "ALLOCATOR=elymalloc mem_attr=[01]" "${SERIAL_LOG}" "test payload running on ElyMalloc UEFI allocator"
assert_grep "SPROUT_TEST_PAYLOAD_OK" "${SERIAL_LOG}" "signed UKI payload completed"
assert_grep "SB_ENABLED=1" "${SERIAL_LOG}" "SecureBoot=1"
assert_grep "SB_SETUP_MODE=0" "${SERIAL_LOG}" "SetupMode=0"
assert_grep "SB_ENFORCING=1" "${SERIAL_LOG}" "SecureBoot enforcing=1"
assert_grep "BLI_LOADER_INFO=Sprout " "${SERIAL_LOG}" "Boot Loader Interface LoaderInfo set"
assert_grep "BLI_ENTRY_SELECTED=test-uki" "${SERIAL_LOG}" "Boot Loader Interface LoaderEntrySelected set"
assert_grep "LOAD_OPTIONS=sprout\.test=positive audit=1" "${SERIAL_LOG}" "chainload options passed to UKI"
assert_grep "TPM2_PRESENT=1" "${SERIAL_LOG}" "virtual TPM2 detected"

# Verify live SHA-256 PCR values (PCR 4, 5, 7, 12) are present and non-zero.
ZERO_SHA256="0000000000000000000000000000000000000000000000000000000000000000"
for pcr in 4 5 7 12; do
	assert_grep "TPM2_PCR_SHA256\[${pcr}\]=[0-9a-f]{64}" "${SERIAL_LOG}" "TPM2 SHA-256 PCR ${pcr} read"
	assert_not_grep "TPM2_PCR_SHA256\[${pcr}\]=${ZERO_SHA256}" "${SERIAL_LOG}" "TPM2 SHA-256 PCR ${pcr} must be extended (non-zero)"
done

# Verify exact SHA-256 digests in the TCG2 v2 event log match host-computed hashes byte-for-byte.
assert_grep "TCG2_EVENT pcr=5 alg=sha256 digest=${EXPECTED_TOML_SHA256} desc=sprout: configuration file" "${SERIAL_LOG}" "PCR 5 sprout.toml SHA-256 event log digest"
assert_grep "TCG2_EVENT pcr=5 alg=sha256 digest=${EXPECTED_LOADER_CONF_SHA256} desc=sprout: loader\.conf" "${SERIAL_LOG}" "PCR 5 loader.conf SHA-256 event log digest"
assert_grep "TCG2_EVENT pcr=12 alg=sha256 digest=${EXPECTED_OPTS_SHA256} desc=sprout: chainload options" "${SERIAL_LOG}" "PCR 12 chainload options SHA-256 event log digest"
echo "  PASS: Case 1 (direct custom-key signed boot + PCR 4/5/7/12 + exact TCG2 event-log digests)"

# ---------------------------------------------------------------------------
# Case 2: Positive BLS Type #2 UKI autodiscovery under enforcing Secure Boot
# ---------------------------------------------------------------------------
echo "[case 2] positive BLS Type #2 UKI autodiscovery under Secure Boot"
CASE2_TOML="${WORK_DIR}/case2.sprout.toml"
cat >"${CASE2_TOML}" <<'EOF'
version = 1

[options]
menu-timeout = 0

[actions.boot-bls.chainload]
path = "\\$chainload"
options = ["$options"]

[generators.bls.bls]
path = "\\loader"
pin-names = true

[generators.bls.bls.entry]
title = "$title"
actions = ["boot-bls"]
EOF

build_esp_image "${WORK_DIR}/case2.img" "${SPROUT_SIGNED}" "${PAYLOAD_SIGNED}" "${CASE2_TOML}"
run_vm_case "positive-bls-uki" "${WORK_DIR}/case2.img" "SPROUT_TEST_PAYLOAD_OK" "${QEMU_TIMEOUT}"

assert_grep "SPROUT_TEST_PAYLOAD_OK" "${SERIAL_LOG}" "BLS Type #2 UKI booted"
assert_grep "SB_ENFORCING=1" "${SERIAL_LOG}" "BLS Type #2 UKI enforcing Secure Boot"
assert_grep "BLI_ENTRY_SELECTED=test-uki\.efi" "${SERIAL_LOG}" "BLS Type #2 UKI entry id selected"
echo "  PASS: Case 2 (BLS Type #2 UKI autodiscovery under Secure Boot)"

# ---------------------------------------------------------------------------
# Case 3: Negative tamper-rejection — unsigned sprout.efi refused by OVMF
# ---------------------------------------------------------------------------
echo "[case 3] negative: unsigned sprout.efi must be refused by OVMF"
build_esp_image "${WORK_DIR}/case3.img" "${SPROUT_EFI}" "${PAYLOAD_SIGNED}" "${CASE1_TOML}"
NEG_TIMEOUT=20
[ "${DEFAULT_TIMEOUT}" -gt 30 ] && NEG_TIMEOUT=45
run_vm_case "negative-unsigned-sprout" "${WORK_DIR}/case3.img" "Access Denied|Security Violation|failed to load Boot" "${NEG_TIMEOUT}"

assert_grep "Access Denied|Security Violation|failed to load Boot" "${SERIAL_LOG}" "OVMF must boot and explicitly reject unsigned sprout.efi"
assert_not_grep "security posture:" "${SERIAL_LOG}" "unsigned sprout.efi must never execute"
assert_not_grep "SPROUT_TEST_PAYLOAD_START" "${SERIAL_LOG}" "payload must not execute when sprout.efi is unsigned"
echo "  PASS: Case 3 (unsigned sprout.efi refused by OVMF)"

# ---------------------------------------------------------------------------
# Case 4: Negative tamper-rejection — unsigned target chainloaded by signed Sprout
# ---------------------------------------------------------------------------
echo "[case 4] negative: unsigned target binary must be refused by signed Sprout + OVMF"
build_esp_image "${WORK_DIR}/case4.img" "${SPROUT_SIGNED}" "${PAYLOAD_EFI}" "${CASE1_TOML}"
run_vm_case "negative-unsigned-target" "${WORK_DIR}/case4.img" "unable to load image" "${QEMU_TIMEOUT}"

assert_grep "security posture: secure_boot=user \(enforcing\)" "${SERIAL_LOG}" "signed Sprout started"
assert_grep "unable to load image" "${SERIAL_LOG}" "Sprout rejected unsigned target"
assert_grep "SECURITY_VIOLATION|ACCESS_DENIED" "${SERIAL_LOG}" "UEFI Secure Boot rejection status logged"
assert_not_grep "SPROUT_TEST_PAYLOAD_START" "${SERIAL_LOG}" "unsigned target must never execute"
echo "  PASS: Case 4 (unsigned target binary refused with SECURITY_VIOLATION/ACCESS_DENIED)"

# ---------------------------------------------------------------------------
# Case 5: Negative tamper-rejection — mutated signed UKI (1-byte flip after signing)
# ---------------------------------------------------------------------------
echo "[case 5] negative: mutated signed UKI must be refused by signed Sprout + OVMF"
build_esp_image "${WORK_DIR}/case5.img" "${SPROUT_SIGNED}" "${PAYLOAD_MUTATED}" "${CASE1_TOML}"
run_vm_case "negative-mutated-uki" "${WORK_DIR}/case5.img" "unable to load image" "${QEMU_TIMEOUT}"

assert_grep "security posture: secure_boot=user \(enforcing\)" "${SERIAL_LOG}" "signed Sprout started"
assert_grep "unable to load image" "${SERIAL_LOG}" "Sprout rejected mutated signed UKI"
assert_grep "SECURITY_VIOLATION|ACCESS_DENIED" "${SERIAL_LOG}" "UEFI Secure Boot Authenticode failure logged"
assert_not_grep "SPROUT_TEST_PAYLOAD_START" "${SERIAL_LOG}" "mutated signed UKI must never execute"
echo "  PASS: Case 5 (mutated signed UKI refused with SECURITY_VIOLATION/ACCESS_DENIED)"

echo "ALL 5 SECURE BOOT + SWTPM TESTS PASSED"
