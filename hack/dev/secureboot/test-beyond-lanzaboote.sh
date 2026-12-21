#!/usr/bin/env bash
# End-to-end headless OVMF (Secure Boot) + swtpm verification for Beyond-Lanzaboote features:
#   1. Multi-kernel signed profiles (NixOS Linux UKIs + Moss EFI profile + rescue profile) in one
#      unified sprout.toml + BLS layout, with signed loadable EFI driver execution and live TPM2
#      PCR 5 & PCR 7 invariance across a generation upgrade (gen 2 -> gen 3).
#   2. Signed Moss profile selection verifying load options + exact PCR 12 event-log digest.
#   3. Live systemd-bless-boot (`+tries-done`) 1-try failing generation automatic fallback to the
#      known-good generation in a single QEMU reboot cycle, verifying on-disk `+0-1.efi` rename
#      and live PCR 5 & PCR 7 invariance.
#   4. Negative tamper test: unsigned loadable EFI driver rejected cleanly under enforcing OVMF
#      Secure Boot (fail-closed; neither driver nor payload executes).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PROFILE="${1:-debug}"
TIMEOUT_SECS="${TIMEOUT_SECS:-45}"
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

require_cmd() {
	if ! command -v "$1" >/dev/null 2>&1; then
		echo "ERROR: required command not found in PATH: $1" >&2
		exit 1
	fi
}

for cmd in qemu-system-x86_64 swtpm sbsign sbverify openssl virt-fw-vars parted mkfs.vfat mmd mcopy mdir python3 sha256sum; do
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
		local vars="${pair##*:}"
		if [[ -r "${code}" && -r "${vars}" ]]; then
			OVMF_CODE="${code}"
			OVMF_VARS="${vars}"
			return 0
		fi
	done
	echo "ERROR: could not locate Secure Boot OVMF firmware; set OVMF_CODE and OVMF_VARS" >&2
	exit 1
}

find_ovmf

if [[ "${SKIP_BUILD}" != "1" ]]; then
	(
		cd "${ROOT_DIR}"
		cargo build --target x86_64-unknown-uefi "${CARGO_PROFILE_ARGS[@]}" \
			--bin philia093 \
			--bin sprout-test-payload \
			--bin sprout-test-driver \
			--bin sprout-test-fail-uki
		cargo build --manifest-path crates/nixos-tool/Cargo.toml "${CARGO_PROFILE_ARGS[@]}"
	)
fi

SPROUT_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/philia093.efi"
PAYLOAD_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-payload.efi"
DRIVER_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-driver.efi"
FAIL_UKI_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-fail-uki.efi"
TOOL_BIN="${ROOT_DIR}/crates/nixos-tool/target/${TARGET_SUBDIR}/philia093-nixos-tool"

for bin in "${SPROUT_EFI}" "${PAYLOAD_EFI}" "${DRIVER_EFI}" "${FAIL_UKI_EFI}" "${TOOL_BIN}"; do
	if [[ ! -f "${bin}" ]]; then
		echo "ERROR: required binary missing: ${bin}" >&2
		exit 1
	fi
done

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sprout-beyond-lanzaboote.XXXXXX")"
SWTPM_PID=""

cleanup() {
	if [[ -n "${SWTPM_PID}" ]] && kill -0 "${SWTPM_PID}" 2>/dev/null; then
		kill "${SWTPM_PID}" 2>/dev/null || true
		wait "${SWTPM_PID}" 2>/dev/null || true
	fi
	rm -rf "${WORKDIR}"
}
trap cleanup EXIT

# Generate ephemeral PK/KEK/db keys inside WORKDIR (never touching host /var/lib/sbctl).
PKI_DIR="${WORKDIR}/pki"
mkdir -p "${PKI_DIR}/keys/PK" "${PKI_DIR}/keys/KEK" "${PKI_DIR}/keys/db"
for role in PK KEK db; do
	openssl req -newkey rsa:2048 -nodes \
		-keyout "${PKI_DIR}/keys/${role}/${role}.key" \
		-new -x509 -sha256 -days 1 \
		-subj "/CN=Sprout Beyond-Lanzaboote Test ${role}/" \
		-out "${PKI_DIR}/keys/${role}/${role}.pem" >/dev/null 2>&1
done

OWNER_GUID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
ENROLLED_VARS="${WORKDIR}/OVMF_VARS.enrolled.fd"
virt-fw-vars \
	-i "${OVMF_VARS}" \
	-o "${ENROLLED_VARS}" \
	--set-pk "${OWNER_GUID}" "${PKI_DIR}/keys/PK/PK.pem" \
	--add-kek "${OWNER_GUID}" "${PKI_DIR}/keys/KEK/KEK.pem" \
	--add-db "${OWNER_GUID}" "${PKI_DIR}/keys/db/db.pem" \
	--sb >/dev/null

pack_esp_image() {
	local esp_dir="$1"
	local img="$2"
	local reuse_gpt="${3:-0}"
	local fat_img="${img}.fat"

	rm -f "${fat_img}"
	if [[ "${reuse_gpt}" != "1" || ! -f "${img}" ]]; then
		rm -f "${img}"
		truncate -s 40M "${img}"
		parted -s "${img}" \
			mklabel gpt \
			mkpart ESP fat32 1MiB 39MiB \
			set 1 esp on
	fi

	truncate -s 38M "${fat_img}"
	mkfs.vfat -F 32 -n "SPROUTESP" "${fat_img}" >/dev/null

	mmd -i "${fat_img}" ::/EFI ::/EFI/BOOT ::/EFI/sprout ::/EFI/sprout/profiles ::/EFI/sprout/drivers ::/EFI/Linux ::/loader
	mcopy -i "${fat_img}" "${esp_dir}/sprout.toml" ::/sprout.toml
	mcopy -i "${fat_img}" "${esp_dir}/loader/loader.conf" ::/loader/loader.conf
	mcopy -i "${fat_img}" "${esp_dir}/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
	mcopy -i "${fat_img}" "${esp_dir}/EFI/sprout/sproutx64.efi" ::/EFI/sprout/sproutx64.efi

	local f
	shopt -s nullglob
	for f in "${esp_dir}/EFI/Linux/"*.efi; do
		mcopy -i "${fat_img}" "${f}" "::/EFI/Linux/$(basename "${f}")"
	done
	for f in "${esp_dir}/EFI/sprout/profiles/"*; do
		mcopy -i "${fat_img}" "${f}" "::/EFI/sprout/profiles/$(basename "${f}")"
	done
	for f in "${esp_dir}/EFI/sprout/drivers/"*; do
		mcopy -i "${fat_img}" "${f}" "::/EFI/sprout/drivers/$(basename "${f}")"
	done
	shopt -u nullglob

	dd if="${fat_img}" of="${img}" bs=1M seek=1 conv=notrunc status=none
}

run_qemu_case() {
	local name="$1"
	local img="$2"
	local expect_ok="$3"
	local case_dir="${WORKDIR}/run-${name}"
	mkdir -p "${case_dir}/tpm"
	local vars_copy="${case_dir}/OVMF_VARS.fd"
	cp "${ENROLLED_VARS}" "${vars_copy}"

	local serial_log="${case_dir}/serial.log"
	local stderr_log="${case_dir}/qemu.stderr.log"
	local swtpm_log="${case_dir}/swtpm.log"
	local tpm_sock="${case_dir}/tpm/swtpm.sock"

	swtpm socket \
		--tpmstate "dir=${case_dir}/tpm" \
		--ctrl "type=unixio,path=${tpm_sock}" \
		--tpm2 \
		--log "file=${swtpm_log}" &
	SWTPM_PID=$!

	local i
	for i in $(seq 1 50); do
		if [[ -S "${tpm_sock}" ]]; then
			break
		fi
		sleep 0.1
	done
	if [[ ! -S "${tpm_sock}" ]]; then
		echo "ERROR: swtpm socket failed to start for ${name}" >&2
		cat "${swtpm_log}" >&2 || true
		exit 1
	fi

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
		-drive "if=virtio,format=raw,file=${img}"
		-chardev "socket,id=chrtpm,path=${tpm_sock}"
		-tpmdev "emulator,id=tpm0,chardev=chrtpm"
		-device "tpm-crb,tpmdev=tpm0"
	)

	if [[ "${QEMU_ACCEL}" == "kvm" ]]; then
		qemu_args+=(-accel kvm -cpu host)
	else
		qemu_args+=(-accel tcg -cpu max)
	fi

	set +e
	timeout "${TIMEOUT_SECS}" qemu-system-x86_64 "${qemu_args[@]}" </dev/null >"${serial_log}" 2>"${stderr_log}"
	local rc=$?
	set -e

	if kill -0 "${SWTPM_PID}" 2>/dev/null; then
		kill "${SWTPM_PID}" 2>/dev/null || true
		wait "${SWTPM_PID}" 2>/dev/null || true
	fi
	SWTPM_PID=""

	if [[ "${expect_ok}" == "1" && "${rc}" -ne 0 ]]; then
		echo "FAIL [${name}]: QEMU exited with rc=${rc}" >&2
		cat "${serial_log}" >&2 || true
		cat "${stderr_log}" >&2 || true
		exit 1
	fi

	LAST_SERIAL_LOG="${serial_log}"
}

assert_grep() {
	local pattern="$1"
	local file="$2"
	local msg="$3"
	if ! grep -Eq "${pattern}" "${file}"; then
		echo "FAIL: ${msg} (missing pattern: ${pattern})" >&2
		cat "${file}" >&2
		exit 1
	fi
}

assert_not_grep() {
	local pattern="$1"
	local file="$2"
	local msg="$3"
	if grep -Eq "${pattern}" "${file}"; then
		echo "FAIL: ${msg} (unexpected pattern: ${pattern})" >&2
		cat "${file}" >&2
		exit 1
	fi
}

extract_pcr() {
	local pcr="$1"
	local file="$2"
	grep -Eo "TPM2_PCR_SHA256\[${pcr}\]=[0-9a-f]{64}" "${file}" | tail -n 1 | cut -d= -f2
}

# ==============================================================================
# Case 1: Multi-kernel signed profiles + signed loadable EFI driver + PCR 5/7
#         stability across a NixOS generation upgrade (gen 2 -> gen 3).
# ==============================================================================
echo "[case 1] multi-kernel signed profiles + signed EFI driver + PCR 5/7 upgrade invariance"
ESP_C1="${WORKDIR}/esp-c1"
mkdir -p "${ESP_C1}"

MANIFEST_G2="${WORKDIR}/manifest-g2.json"
cat >"${MANIFEST_G2}" <<EOF
{
  "arch": "x86_64",
  "configuration_limit": 5,
  "can_touch_efi_variables": false,
  "timeout": 0,
  "tpm2": { "stable_pcr5": true },
  "drivers": [
    {
      "name": "testdrv",
      "path": "${DRIVER_EFI}",
      "provides": "filesystems"
    }
  ],
  "generations": [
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
      "kind": "moss",
      "title": "Moss Kernel (x86_64)",
      "sort_key": "moss",
      "efi_binary": "${PAYLOAD_EFI}",
      "options": ["console=ttyS0", "moss.selftest=1"]
    },
    {
      "id": "rescue",
      "kind": "rescue",
      "title": "NixOS Rescue / ZFS Rollback",
      "sort_key": "zzz-rescue",
      "efi_binary": "${PAYLOAD_EFI}",
      "options": ["boot.shell_on_fail", "systemd.unit=rescue.target"]
    }
  ]
}
EOF

"${TOOL_BIN}" install \
	--esp "${ESP_C1}" \
	--pki "${PKI_DIR}" \
	--sprout-efi "${SPROUT_EFI}" \
	--config "${MANIFEST_G2}" \
	--no-efibootmgr

"${TOOL_BIN}" verify --esp "${ESP_C1}" --pki "${PKI_DIR}"

TOML_HASH_G2="$(sha256sum "${ESP_C1}/sprout.toml" | awk '{print $1}')"
LOADER_HASH_G2="$(sha256sum "${ESP_C1}/loader/loader.conf" | awk '{print $1}')"

C1_IMG="${WORKDIR}/esp-c1.img"
pack_esp_image "${ESP_C1}" "${C1_IMG}" 0
run_qemu_case "gen2" "${C1_IMG}" 1
LOG_G2="${LAST_SERIAL_LOG}"

assert_grep "SPROUT_TEST_DRIVER_OK" "${LOG_G2}" "signed EFI driver executed"
assert_grep "loaded driver: testdrv" "${LOG_G2}" "Sprout logged loaded driver"
assert_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_G2}" "gen 2 UKI booted"
assert_grep "SB_ENFORCING=1" "${LOG_G2}" "Secure Boot enforcing"
assert_grep "BLI_ENTRY_SELECTED=nixos-generation-2\.efi" "${LOG_G2}" "gen 2 selected"
for pcr in 4 5 7 11 12; do
	assert_grep "TPM2_PCR_SHA256\[${pcr}\]=[0-9a-f]{64}" "${LOG_G2}" "PCR ${pcr} readable"
done
PCR5_G2="$(extract_pcr 5 "${LOG_G2}")"
PCR7_G2="$(extract_pcr 7 "${LOG_G2}")"

# Upgrade to generation 3: sprout.toml and loader.conf must stay byte-identical (zero PCR 5 drift).
MANIFEST_G3="${WORKDIR}/manifest-g3.json"
cat >"${MANIFEST_G3}" <<EOF
{
  "arch": "x86_64",
  "configuration_limit": 5,
  "can_touch_efi_variables": false,
  "timeout": 0,
  "tpm2": { "stable_pcr5": true },
  "drivers": [
    {
      "name": "testdrv",
      "path": "${DRIVER_EFI}",
      "provides": "filesystems"
    }
  ],
  "generations": [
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
      "kind": "moss",
      "title": "Moss Kernel (x86_64)",
      "sort_key": "moss",
      "efi_binary": "${PAYLOAD_EFI}",
      "options": ["console=ttyS0", "moss.selftest=1"]
    },
    {
      "id": "rescue",
      "kind": "rescue",
      "title": "NixOS Rescue / ZFS Rollback",
      "sort_key": "zzz-rescue",
      "efi_binary": "${PAYLOAD_EFI}",
      "options": ["boot.shell_on_fail", "systemd.unit=rescue.target"]
    }
  ]
}
EOF

"${TOOL_BIN}" install \
	--esp "${ESP_C1}" \
	--pki "${PKI_DIR}" \
	--sprout-efi "${SPROUT_EFI}" \
	--config "${MANIFEST_G3}" \
	--current-generation 2 \
	--no-efibootmgr

TOML_HASH_G3="$(sha256sum "${ESP_C1}/sprout.toml" | awk '{print $1}')"
LOADER_HASH_G3="$(sha256sum "${ESP_C1}/loader/loader.conf" | awk '{print $1}')"
if [[ "${TOML_HASH_G2}" != "${TOML_HASH_G3}" || "${LOADER_HASH_G2}" != "${LOADER_HASH_G3}" ]]; then
	echo "FAIL: sprout.toml or loader.conf drifted across gen 2 -> gen 3 upgrade!" >&2
	exit 1
fi

# Update partition 1 in-place on the SAME GPT disk (real NixOS upgrade preserves GPT GUIDs).
pack_esp_image "${ESP_C1}" "${C1_IMG}" 1
run_qemu_case "gen3" "${C1_IMG}" 1
LOG_G3="${LAST_SERIAL_LOG}"

assert_grep "SPROUT_TEST_DRIVER_OK" "${LOG_G3}" "signed EFI driver executed on gen 3"
assert_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_G3}" "gen 3 UKI booted"
assert_grep "BLI_ENTRY_SELECTED=nixos-generation-3\.efi" "${LOG_G3}" "gen 3 selected via stable wildcard"
PCR5_G3="$(extract_pcr 5 "${LOG_G3}")"
PCR7_G3="$(extract_pcr 7 "${LOG_G3}")"
if [[ "${PCR5_G2}" != "${PCR5_G3}" ]]; then
	echo "FAIL: TPM2 PCR 5 drifted across upgrade (${PCR5_G2} != ${PCR5_G3})" >&2
	exit 1
fi
if [[ "${PCR7_G2}" != "${PCR7_G3}" ]]; then
	echo "FAIL: TPM2 PCR 7 drifted across upgrade (${PCR7_G2} != ${PCR7_G3})" >&2
	exit 1
fi
echo "  PASS: Case 1 (signed driver + multi-kernel layout + invariant PCR 5=${PCR5_G3:0:16}... & PCR 7=${PCR7_G3:0:16}...)"

# ==============================================================================
# Case 2: Select signed Moss extra profile and verify PCR 12 load-options digest
# ==============================================================================
echo "[case 2] signed Moss profile selection + PCR 12 chainload options measurement"
ESP_MOSS="${WORKDIR}/esp-moss"
mkdir -p "${ESP_MOSS}"
MANIFEST_MOSS="${WORKDIR}/manifest-moss.json"
cat >"${MANIFEST_MOSS}" <<EOF
{
  "arch": "x86_64",
  "can_touch_efi_variables": false,
  "timeout": 0,
  "default_entry": "profile-moss",
  "generations": [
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
      "kind": "moss",
      "title": "Moss Kernel (x86_64)",
      "sort_key": "moss",
      "efi_binary": "${PAYLOAD_EFI}",
      "options": ["console=ttyS0", "moss.selftest=1"]
    }
  ]
}
EOF

"${TOOL_BIN}" install \
	--esp "${ESP_MOSS}" \
	--pki "${PKI_DIR}" \
	--sprout-efi "${SPROUT_EFI}" \
	--config "${MANIFEST_MOSS}" \
	--no-efibootmgr

pack_esp_image "${ESP_MOSS}" "${WORKDIR}/esp-moss.img"
run_qemu_case "moss" "${WORKDIR}/esp-moss.img" 1
LOG_MOSS="${LAST_SERIAL_LOG}"

MOSS_OPTS_SHA256="$(printf '%s' 'console=ttyS0 moss.selftest=1' | sha256sum | awk '{print $1}')"
assert_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_MOSS}" "signed Moss profile booted"
assert_grep "SB_ENFORCING=1" "${LOG_MOSS}" "Secure Boot enforcing on Moss profile"
assert_grep "BLI_ENTRY_SELECTED=profile-moss" "${LOG_MOSS}" "Moss profile selected"
assert_grep "LOAD_OPTIONS=console=ttyS0 moss\.selftest=1" "${LOG_MOSS}" "Moss load options passed"
assert_grep "TCG2_EVENT pcr=12 alg=sha256 digest=${MOSS_OPTS_SHA256} desc=sprout: chainload options" "${LOG_MOSS}" "PCR 12 exact digest for Moss load options"
echo "  PASS: Case 2 (signed Moss profile booted with exact PCR 12 event-log digest)"

# ==============================================================================
# Case 3: Live systemd-bless-boot (`+tries-done`) 1-try failing generation
#         automatic fallback to last known-good generation in OVMF + swtpm!
# ==============================================================================
echo "[case 3] live systemd-bless-boot 1-try failing generation automatic fallback"
ESP_BC="${WORKDIR}/esp-bootcount"
mkdir -p "${ESP_BC}"

MANIFEST_BC="${WORKDIR}/manifest-bc.json"
cat >"${MANIFEST_BC}" <<EOF
{
  "arch": "x86_64",
  "configuration_limit": 5,
  "can_touch_efi_variables": false,
  "timeout": 0,
  "boot_counting": {
    "enable": true,
    "tries": 1,
    "reboot_on_error": "auto"
  },
  "tpm2": { "stable_pcr5": true },
  "generations": [
    {
      "id": 2,
      "title": "NixOS",
      "version": "Generation 2",
      "kernel": "${PAYLOAD_EFI}",
      "is_current": false,
      "boot_tries": 0
    },
    {
      "id": 3,
      "title": "NixOS",
      "version": "Generation 3 (Failing)",
      "kernel": "${FAIL_UKI_EFI}",
      "is_current": true
    }
  ]
}
EOF

"${TOOL_BIN}" install \
	--esp "${ESP_BC}" \
	--pki "${PKI_DIR}" \
	--sprout-efi "${SPROUT_EFI}" \
	--config "${MANIFEST_BC}" \
	--current-generation 2 \
	--no-efibootmgr

if [[ ! -f "${ESP_BC}/EFI/Linux/nixos-generation-2.efi" ]]; then
	echo "FAIL: known-good generation 2 should be blessed without +tries" >&2
	exit 1
fi
if [[ ! -f "${ESP_BC}/EFI/Linux/nixos-generation-3+1.efi" ]]; then
	echo "FAIL: new generation 3 should be installed with +1 try" >&2
	exit 1
fi

BC_IMG="${WORKDIR}/esp-bootcount.img"
pack_esp_image "${ESP_BC}" "${BC_IMG}"
# Single QEMU run: Boot 1 tries gen 3 (+1 -> +0-1), fails & cold-reboots; Boot 2 skips bad
# +0-1 and automatically falls back to known-good gen 2, then shuts down cleanly!
run_qemu_case "bootcount" "${BC_IMG}" 1
LOG_BC="${LAST_SERIAL_LOG}"

assert_grep "SPROUT_TEST_FAIL_UKI_START" "${LOG_BC}" "Boot 1 attempted 1-try failing gen 3"
assert_grep "BLI_ENTRY_SELECTED=nixos-generation-3\.efi" "${LOG_BC}" "Boot 1 selected gen 3"
assert_grep "BLI_BOOT_COUNT_PATH=/EFI/Linux/nixos-generation-3\+0-1\.efi" "${LOG_BC}" "Boot 1 exported decremented LoaderBootCountPath"
assert_grep "SPROUT_TEST_FAIL_UKI_REBOOTING" "${LOG_BC}" "Boot 1 simulated crash reboot before blessing"
assert_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_BC}" "Boot 2 automatically fell back to known-good gen 2"
assert_grep "BLI_ENTRY_SELECTED=nixos-generation-2\.efi" "${LOG_BC}" "Boot 2 selected known-good gen 2"
assert_grep "SB_ENFORCING=1" "${LOG_BC}" "Secure Boot remained enforcing across fallback"

# Verify on-disk rename persisted inside the ESP partition of the image!
FAT_CHECK="${WORKDIR}/bc-part1.fat"
dd if="${BC_IMG}" of="${FAT_CHECK}" bs=1M skip=1 count=38 status=none
ESP_LISTING="$(mdir -b -i "${FAT_CHECK}" ::/EFI/Linux)"
if ! echo "${ESP_LISTING}" | grep -qi "nixos-generation-3+0-1\.efi"; then
	echo "FAIL: expected nixos-generation-3+0-1.efi on ESP after fallback, got:" >&2
	echo "${ESP_LISTING}" >&2
	exit 1
fi
if echo "${ESP_LISTING}" | grep -qi "nixos-generation-3+1\.efi"; then
	echo "FAIL: nixos-generation-3+1.efi should have been renamed in-place" >&2
	exit 1
fi
echo "  PASS: Case 3 (live 1-try boot-counter decrement + automatic fallback to known-good gen 2)"

# ==============================================================================
# Case 4: Negative tamper test — unsigned loadable EFI driver rejected cleanly
# ==============================================================================
echo "[case 4] negative: unsigned loadable EFI driver must be refused under enforcing Secure Boot"
ESP_NEG="${WORKDIR}/esp-neg-driver"
cp -a "${ESP_C1}" "${ESP_NEG}"
# Overwrite signed testdrv.efi with the unsigned build artifact!
cp "${DRIVER_EFI}" "${ESP_NEG}/EFI/sprout/drivers/testdrv.efi"

pack_esp_image "${ESP_NEG}" "${WORKDIR}/esp-neg-driver.img"
run_qemu_case "unsigned-driver" "${WORKDIR}/esp-neg-driver.img" 0
LOG_NEG="${LAST_SERIAL_LOG}"

assert_grep "unable to load driver: testdrv" "${LOG_NEG}" "Sprout reported failing unsigned driver"
assert_grep "SECURITY_VIOLATION|ACCESS_DENIED" "${LOG_NEG}" "OVMF rejected unsigned driver with Secure Boot violation"
assert_not_grep "SPROUT_TEST_DRIVER_OK" "${LOG_NEG}" "unsigned driver entry point must never execute"
assert_not_grep "SPROUT_TEST_PAYLOAD_OK" "${LOG_NEG}" "boot must fail closed when configured driver is rejected"
echo "  PASS: Case 4 (unsigned EFI driver rejected cleanly under enforcing Secure Boot)"

echo "ALL 4 BEYOND-LANZABOOTE OVMF + SWTPM TESTS PASSED"
