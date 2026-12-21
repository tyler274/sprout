#!/usr/bin/env bash
# Headless QEMU + OVMF end-to-end boot-from-ZFS smoke harness for Sprout.
#
# Synthesizes real single-disk, 2-way mirror (with corrupt disk 0), 3-disk RAIDZ1 (booted
# degraded with 2 of 3 disks), and snapshot OpenZFS pool images via `make_zfs_image` inside an
# isolated temporary directory; never touches /var/lib/sbctl or any real disk.
#
# Cases:
#   1. single-bls-type1:       Single-disk pool, BLS Type #1 entry -> chainload payload from ZFS
#   2. single-uki-type2:       Single-disk pool, BLS Type #2 UKI auto-discovery from ZFS
#   3. mirror-failover:        2-way mirror with payload corrupted on disk 0 -> failover to disk 1
#   4. raidz1-degraded:        3-disk RAIDZ1 with disk 0 missing -> degraded parity reconstruction
#   5. snapshot-boot:          `snapshot = "snap1"` boots pre-mutation snapshot entry over live
#   6. missing-pool-fallback:  Missing ZFS pool falls back to Stage-1 FAT32 ESP `\loader`
#
# Usage: ./hack/dev/run/zfs-smoke.sh [profile]
# Run inside `nix develop` if qemu-system-x86_64, parted, or OVMF firmware are not on PATH.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${0}")/../../.." && pwd)"
cd "${REPO_ROOT}"

RUST_PROFILE="${1:-${RUST_PROFILE:-debug}}"
TARGET_SUBDIR="${RUST_PROFILE}"
[ "${RUST_PROFILE}" = "dev" ] && TARGET_SUBDIR="debug"

SPROUT_EFI="${REPO_ROOT}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/philia093.efi"
PAYLOAD_EFI="${REPO_ROOT}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/sprout-test-payload.efi"
ZFS_TOOL="${REPO_ROOT}/target/x86_64-unknown-linux-gnu/debug/examples/make_zfs_image"
QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
QEMU_ACCEL="${QEMU_ACCEL:-tcg}"

die() {
	echo "ERROR: $*" >&2
	exit 1
}

require_cmd() {
	command -v "${1}" >/dev/null 2>&1 || die "required command not found in PATH: ${1} (try running inside 'nix develop')"
}

detect_ovmf() {
	if [ -n "${OVMF_CODE_PATH:-}" ] && [ -n "${OVMF_VARS_PATH:-}" ]; then
		return 0
	fi
	local pairs=(
		"/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd"
		"/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd"
		"/usr/share/OVMF/OVMF_CODE_4M.secboot.fd:/usr/share/OVMF/OVMF_VARS_4M.fd"
		"/usr/share/OVMF/OVMF_CODE.secboot.fd:/usr/share/OVMF/OVMF_VARS.fd"
		"/usr/share/edk2/ovmf/OVMF_CODE.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd"
		"/usr/share/edk2/x64/OVMF_CODE.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd"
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
	die "unable to locate OVMF firmware; run inside 'nix develop' or set OVMF_CODE_PATH and OVMF_VARS_PATH"
}

if [ "${SKIP_BUILD:-0}" != "1" ]; then
	cargo build --target x86_64-unknown-uefi --bin philia093 --bin sprout-test-payload
	cargo build --target x86_64-unknown-linux-gnu -p philia093-zfs --example make_zfs_image
fi

[ -f "${SPROUT_EFI}" ] || die "missing ${SPROUT_EFI}"
[ -f "${PAYLOAD_EFI}" ] || die "missing ${PAYLOAD_EFI}"
[ -f "${ZFS_TOOL}" ] || die "missing ${ZFS_TOOL}"

require_cmd "${QEMU_BIN}"
require_cmd parted
require_cmd mkfs.vfat
require_cmd mmd
require_cmd mcopy
detect_ovmf

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sprout-zfs-smoke.XXXXXX")"
cleanup() {
	rm -rf "${WORKDIR}"
}
trap cleanup EXIT

make_esp_image() {
	local esp_img="${1}"
	local toml_src="${2}"
	local fallback_conf="${3:-}"
	local fallback_efi="${4:-}"

	rm -f "${esp_img}"
	truncate -s 64M "${esp_img}"
	parted --script "${esp_img}" mklabel gpt >/dev/null 2>&1
	parted --script "${esp_img}" mkpart primary fat32 1MiB 63MiB >/dev/null 2>&1
	parted --script "${esp_img}" set 1 esp on >/dev/null 2>&1

	local part_img="${esp_img}.part"
	rm -f "${part_img}"
	truncate -s 62M "${part_img}"
	mkfs.vfat -F 32 -n SPROUTZFS "${part_img}" >/dev/null

	mmd -i "${part_img}" ::/EFI ::/EFI/BOOT ::/EFI/sprout ::/loader ::/loader/entries
	mcopy -i "${part_img}" "${SPROUT_EFI}" ::/EFI/BOOT/BOOTX64.EFI
	mcopy -i "${part_img}" "${toml_src}" ::/sprout.toml
	mcopy -i "${part_img}" "${toml_src}" ::/EFI/sprout/sprout.toml

	if [ -n "${fallback_conf}" ] && [ -n "${fallback_efi}" ]; then
		mmd -i "${part_img}" ::/boot
		mcopy -i "${part_img}" "${fallback_conf}" ::/loader/entries/fallback.conf
		mcopy -i "${part_img}" "${fallback_efi}" ::/boot/fallback.efi
	fi

	dd if="${part_img}" of="${esp_img}" bs=1M seek=1 conv=notrunc status=none
	rm -f "${part_img}"
}

run_case() {
	local name="${1}"
	local esp_img="${2}"
	local expected_a="${3}"
	local expected_b="${4}"
	shift 4
	local extra_disks=("$@")

	local case_dir="${WORKDIR}/${name}"
	local vars_copy="${case_dir}/OVMF_VARS.fd"
	local qemu_log="${case_dir}/serial.log"
	local qemu_err="${case_dir}/qemu.stderr.log"
	mkdir -p "${case_dir}"
	cp "${OVMF_VARS_PATH}" "${vars_copy}"
	chmod u+w "${vars_copy}"
	: >"${qemu_log}"

	local disk_args=(
		-drive "if=none,id=esp,format=raw,readonly=on,file=${esp_img}"
		-device "virtio-blk-pci,drive=esp,bootindex=1"
	)
	local idx=0
	for disk in "${extra_disks[@]}"; do
		disk_args+=(
			-drive "if=none,id=zfs${idx},format=raw,readonly=on,file=${disk}"
			-device "virtio-blk-pci,drive=zfs${idx}"
		)
		idx=$((idx + 1))
	done

	"${QEMU_BIN}" \
		-M q35 \
		-accel "${QEMU_ACCEL}" \
		-nodefaults \
		-no-reboot \
		-m 512 \
		-display none \
		-serial stdio \
		-drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE_PATH}" \
		-drive "if=pflash,format=raw,file=${vars_copy}" \
		"${disk_args[@]}" \
		</dev/null >"${qemu_log}" 2>"${qemu_err}" &
	local qemu_pid=$!

	local timeout_s="${ZFS_SMOKE_TIMEOUT:-90}"
	local deadline=$(($(date +%s) + timeout_s))
	while kill -0 "${qemu_pid}" 2>/dev/null; do
		if grep -aFq "SPROUT_TEST_PAYLOAD_OK" "${qemu_log}" 2>/dev/null; then
			sleep 0.3
			break
		fi
		if [ "$(date +%s)" -ge "${deadline}" ]; then
			break
		fi
		sleep 0.2
	done
	kill "${qemu_pid}" >/dev/null 2>&1 || true
	wait "${qemu_pid}" >/dev/null 2>&1 || true

	if ! grep -aFq "SPROUT_TEST_PAYLOAD_OK" "${qemu_log}" \
		|| ! grep -aFq "${expected_a}" "${qemu_log}" \
		|| ! grep -aFq "${expected_b}" "${qemu_log}"; then
		echo "=== FAIL: ${name} ===" >&2
		echo "Expected: '${expected_a}' AND '${expected_b}' AND 'SPROUT_TEST_PAYLOAD_OK'" >&2
		tail -n 60 "${qemu_log}" >&2 || true
		[ -s "${qemu_err}" ] && tail -n 20 "${qemu_err}" >&2 || true
		die "ZFS smoke case '${name}' failed"
	fi
	echo "PASS: ${name}"
}

# 1. Single-disk pool, BLS Type #1 entry (placed in /boot so it is not also scanned as a Type #2 UKI).
cat >"${WORKDIR}/single-bls.conf" <<'EOF'
title Sprout ZFS Single BLS
efi /boot/zfs-payload.efi
options zfs.smoke=single
EOF
cat >"${WORKDIR}/single.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0

[zfs]
pool = "rpool"
auto-entries = true
EOF
"${ZFS_TOOL}" \
	--pool rpool \
	--topology single \
	--out-dir "${WORKDIR}/disks" \
	--prefix single-bls \
	--file "/loader/entries/zfs-single.conf=${WORKDIR}/single-bls.conf" \
	--file "/boot/zfs-payload.efi=${PAYLOAD_EFI}" >/dev/null
make_esp_image "${WORKDIR}/esp-single-bls.img" "${WORKDIR}/single.toml"
run_case "single-bls-type1" \
	"${WORKDIR}/esp-single-bls.img" \
	"ZFS boot root resolved: zfs:rpool:/" \
	"LOAD_OPTIONS=zfs.smoke=single" \
	"${WORKDIR}/disks/single-bls-disk0.img"

# 2. Single-disk pool, BLS Type #2 UKI auto-discovery.
"${ZFS_TOOL}" \
	--pool rpool \
	--topology single \
	--out-dir "${WORKDIR}/disks" \
	--prefix single-uki \
	--file "/EFI/Linux/zfs-uki.efi=${PAYLOAD_EFI}" >/dev/null
run_case "single-uki-type2" \
	"${WORKDIR}/esp-single-bls.img" \
	"ZFS boot root resolved: zfs:rpool:/" \
	"LOAD_OPTIONS=sprout.selftest=1 console=ttyS0" \
	"${WORKDIR}/disks/single-uki-disk0.img"

# 3. 2-way mirror with payload byte corrupted on disk 0 -> must fail over to disk 1.
cat >"${WORKDIR}/mirror-bls.conf" <<'EOF'
title Sprout ZFS Mirror Failover
efi /boot/zfs-payload.efi
options zfs.smoke=mirror
EOF
cat >"${WORKDIR}/mirror.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0

[zfs]
pool = "mpool"
auto-entries = true
EOF
"${ZFS_TOOL}" \
	--pool mpool \
	--topology mirror \
	--out-dir "${WORKDIR}/disks" \
	--prefix mirror \
	--file "/loader/entries/zfs-mirror.conf=${WORKDIR}/mirror-bls.conf" \
	--file "/boot/zfs-payload.efi=${PAYLOAD_EFI}" \
	--corrupt-disk0-from "${PAYLOAD_EFI}" >/dev/null
make_esp_image "${WORKDIR}/esp-mirror.img" "${WORKDIR}/mirror.toml"
run_case "mirror-failover" \
	"${WORKDIR}/esp-mirror.img" \
	"ZFS boot root resolved: zfs:mpool:/" \
	"LOAD_OPTIONS=zfs.smoke=mirror" \
	"${WORKDIR}/disks/mirror-disk0.img" \
	"${WORKDIR}/disks/mirror-disk1.img"

# 4. 3-disk RAIDZ1 booted degraded with only disks 1 and 2 attached (disk 0 omitted).
cat >"${WORKDIR}/raidz-bls.conf" <<'EOF'
title Sprout ZFS RAIDZ1 Degraded
efi /boot/zfs-payload.efi
options zfs.smoke=raidz1
EOF
cat >"${WORKDIR}/raidz.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0

[zfs]
pool = "rzpool"
auto-entries = true
EOF
"${ZFS_TOOL}" \
	--pool rzpool \
	--topology raidz1 \
	--out-dir "${WORKDIR}/disks" \
	--prefix raidz \
	--file "/loader/entries/zfs-raidz.conf=${WORKDIR}/raidz-bls.conf" \
	--file "/boot/zfs-payload.efi=${PAYLOAD_EFI}" >/dev/null
make_esp_image "${WORKDIR}/esp-raidz.img" "${WORKDIR}/raidz.toml"
run_case "raidz1-degraded" \
	"${WORKDIR}/esp-raidz.img" \
	"ZFS boot root resolved: zfs:rzpool:/" \
	"LOAD_OPTIONS=zfs.smoke=raidz1" \
	"${WORKDIR}/disks/raidz-disk1.img" \
	"${WORKDIR}/disks/raidz-disk2.img"

# 5. Snapshot boot (`@snap1` retains pre-mutation BLS options over live dataset).
cat >"${WORKDIR}/snap-v1.conf" <<'EOF'
title Sprout ZFS Snapshot V1
efi /boot/zfs-payload.efi
options zfs.smoke=snap1
EOF
cat >"${WORKDIR}/snap-v2.conf" <<'EOF'
title Sprout ZFS Live V2
efi /boot/zfs-payload.efi
options zfs.smoke=live-new
EOF
cat >"${WORKDIR}/snap.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0

[zfs]
pool = "rpool"
snapshot = "snap1"
auto-entries = true
EOF
"${ZFS_TOOL}" \
	--pool rpool \
	--topology single \
	--out-dir "${WORKDIR}/disks" \
	--prefix snap \
	--file "/loader/entries/zfs-snap.conf=${WORKDIR}/snap-v1.conf" \
	--file "/boot/zfs-payload.efi=${PAYLOAD_EFI}" \
	--snapshot snap1 \
	--post-file "/loader/entries/zfs-snap.conf=${WORKDIR}/snap-v2.conf" >/dev/null
make_esp_image "${WORKDIR}/esp-snap.img" "${WORKDIR}/snap.toml"
run_case "snapshot-boot" \
	"${WORKDIR}/esp-snap.img" \
	"ZFS boot root resolved: zfs:rpool@snap1:/" \
	"LOAD_OPTIONS=zfs.smoke=snap1" \
	"${WORKDIR}/disks/snap-disk0.img"

# 6. Missing ZFS pool falls back cleanly to Stage-1 FAT32 ESP `\loader`.
cat >"${WORKDIR}/fallback.conf" <<'EOF'
title Sprout ZFS Stage1 Fallback
efi /boot/fallback.efi
options zfs.smoke=fallback
EOF
cat >"${WORKDIR}/fallback.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0

[zfs]
pool = "missing-pool"
fallback = "\\loader"
auto-entries = true
EOF
make_esp_image \
	"${WORKDIR}/esp-fallback.img" \
	"${WORKDIR}/fallback.toml" \
	"${WORKDIR}/fallback.conf" \
	"${PAYLOAD_EFI}"
run_case "missing-pool-fallback" \
	"${WORKDIR}/esp-fallback.img" \
	"unable to open ZFS boot source" \
	"LOAD_OPTIONS=zfs.smoke=fallback"

echo "OK: all 6 live OVMF boot-from-ZFS smoke cases passed"
