#!/usr/bin/env bash
# Audits Sprout's Trusted Computing Base (TCB) and `#![forbid(unsafe_code)]` boundary:
#   1. Verifies every pure-safe crate (`bls`, `build`, `config`, `parsing`, `philia093`, `zfs`,
#      `nixos-tool`, `boot` library, `eficore`) declares `#![forbid(unsafe_code)]` in its crate root.
#   2. Verifies zero `unsafe` keywords exist in pure-safe crate sources (excluding text templates,
#      `boot`'s thin `main.rs`/`sbat.rs` entry trampoline, comments, and string literals).
#   3. Verifies audited ABI crates (`eficore-abi`) deny `unsafe_op_in_unsafe_fn` and
#      `clippy::undocumented_unsafe_blocks`.
#   4. Prints a LOC and `unsafe` token summary across pure-safe vs hardware UEFI crates.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${0}")/.." && pwd)"
cd "${REPO_ROOT}"

PURE_SAFE_ROOTS=(
	"bls:crates/bls/src/lib.rs"
	"build:crates/build/src/lib.rs"
	"config:crates/config/src/lib.rs"
	"parsing:crates/parsing/src/lib.rs"
	"philia093:crates/philia093/src/lib.rs"
	"zfs:crates/zfs/src/lib.rs"
	"nixos-tool:crates/nixos-tool/src/main.rs"
	"boot:crates/boot/src/lib.rs"
	"eficore:crates/eficore/src/lib.rs"
)
AUDITED_ABI_ROOTS=(
	"eficore-abi:crates/eficore-abi/src/lib.rs"
)
UEFI_CRATES=("eficore-abi" "test-payload")
BOOT_SHIM_FILES=("crates/boot/src/main.rs" "crates/boot/src/sbat.rs")

for spec in "${PURE_SAFE_ROOTS[@]}"; do
	crate="${spec%%:*}"
	root="${spec#*:}"
	if ! grep -Eq '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "${root}"; then
		echo "ERROR: missing #![forbid(unsafe_code)] in ${root} (${crate})" >&2
		exit 1
	fi
done

for spec in "${AUDITED_ABI_ROOTS[@]}"; do
	crate="${spec%%:*}"
	root="${spec#*:}"
	if ! grep -Eq '^[[:space:]]*#!\[deny\(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks\)\]' "${root}"; then
		echo "ERROR: missing #![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)] in ${root} (${crate})" >&2
		exit 1
	fi
done

# Strips // line comments, /* ... */ block comments, and "..." string literals, then emits
# `<unsafe_count> <nonempty_loc>` for the given Rust source file.
scan_rs_file() {
	awk '
	BEGIN { in_block = 0; unsafe_count = 0; loc = 0 }
	{
		if ($0 ~ /[^[:space:]]/) {
			loc++
		}
		line = $0
		out = ""
		n = length(line)
		i = 1
		while (i <= n) {
			c = substr(line, i, 1)
			c2 = (i < n) ? substr(line, i, 2) : ""
			if (in_block) {
				if (c2 == "*/") {
					in_block = 0
					i += 2
				} else {
					i++
				}
			} else if (c2 == "//") {
				break
			} else if (c2 == "/*") {
				in_block = 1
				i += 2
			} else if (c == "\"") {
				i++
				while (i <= n) {
					sc = substr(line, i, 1)
					if (sc == "\\") {
						i += 2
					} else if (sc == "\"") {
						i++
						break
					} else {
						i++
					}
				}
				out = out " "
			} else {
				out = out c
				i++
			}
		}
		# Match whole-word `unsafe` tokens.
		tmp = out
		while (match(tmp, /(^|[^A-Za-z0-9_])unsafe([^A-Za-z0-9_]|$)/)) {
			unsafe_count++
			tmp = substr(tmp, RSTART + RLENGTH - 1)
		}
	}
	END { printf "%d %d\n", unsafe_count, loc }
	' "${1}"
}

echo "Sprout TCB & #![forbid(unsafe_code)] Audit"
echo "-----------------------------------------"

safe_loc_total=0
uefi_loc_total=0
uefi_unsafe_total=0

for spec in "${PURE_SAFE_ROOTS[@]}"; do
	crate="${spec%%:*}"
	crate_files=0
	crate_loc=0
	crate_unsafe=0
	while IFS= read -r -d '' file; do
		case "${file}" in
		*.template.rs) continue ;;
		crates/boot/src/main.rs | crates/boot/src/sbat.rs) continue ;;
		esac
		read -r u l <<<"$(scan_rs_file "${file}")"
		if [ "${u}" -ne 0 ]; then
			echo "ERROR: pure-safe crate '${crate}' contains unsafe token(s) in ${file}" >&2
			exit 1
		fi
		crate_files=$((crate_files + 1))
		crate_loc=$((crate_loc + l))
		crate_unsafe=$((crate_unsafe + u))
	done < <(find "crates/${crate}/src" -type f -name '*.rs' -print0 | sort -z)
	safe_loc_total=$((safe_loc_total + crate_loc))
	printf "  [forbid(unsafe_code)] %-14s files=%-3d loc=%-5d unsafe=%d\n" \
		"${crate}" "${crate_files}" "${crate_loc}" "${crate_unsafe}"
done

shim_files=0
shim_loc=0
shim_unsafe=0
for file in "${BOOT_SHIM_FILES[@]}"; do
	read -r u l <<<"$(scan_rs_file "${file}")"
	shim_files=$((shim_files + 1))
	shim_loc=$((shim_loc + l))
	shim_unsafe=$((shim_unsafe + u))
done
uefi_loc_total=$((uefi_loc_total + shim_loc))
uefi_unsafe_total=$((uefi_unsafe_total + shim_unsafe))
printf "  [hardware-uefi]       %-14s files=%-3d loc=%-5d unsafe=%d\n" \
	"boot-entry" "${shim_files}" "${shim_loc}" "${shim_unsafe}"

for crate in "${UEFI_CRATES[@]}"; do
	crate_files=0
	crate_loc=0
	crate_unsafe=0
	while IFS= read -r -d '' file; do
		read -r u l <<<"$(scan_rs_file "${file}")"
		crate_files=$((crate_files + 1))
		crate_loc=$((crate_loc + l))
		crate_unsafe=$((crate_unsafe + u))
	done < <(find "crates/${crate}/src" -type f -name '*.rs' -print0 | sort -z)
	uefi_loc_total=$((uefi_loc_total + crate_loc))
	uefi_unsafe_total=$((uefi_unsafe_total + crate_unsafe))
	printf "  [hardware-uefi]       %-14s files=%-3d loc=%-5d unsafe=%d\n" \
		"${crate}" "${crate_files}" "${crate_loc}" "${crate_unsafe}"
done

total_loc=$((safe_loc_total + uefi_loc_total))
safe_pct=$(awk -v s="${safe_loc_total}" -v t="${total_loc}" 'BEGIN { printf "%.1f", (t > 0 ? s * 100.0 / t : 0.0) }')
echo "-----------------------------------------"
echo "Summary: pure-safe=${safe_loc_total} LOC (${safe_pct}%), hardware-uefi=${uefi_loc_total} LOC (${uefi_unsafe_total} unsafe tokens)"
