#!/bin/bash
# Checks a built mobile mesh library (iOS c-archive .a or Android c-shared .so):
#   - its global C functions are exactly the noli_mesh_* functions declared in
#     bindings/c/noli_mesh.h, plus Go's own cgo runtime entry points;
#   - it contains no SSH client, SSH host, desktop IPC or Tailscale SSH code.
# The second check reads Go function names from the binary itself, so it also
# holds for stripped libraries.
# Usage: check-symbols.sh LIBRARY...
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HEADER="$ROOT/bindings/c/noli_mesh.h"
NM=${NM:-$(command -v llvm-nm || xcrun --find llvm-nm 2>/dev/null || command -v nm)}

declared=$(grep -oE '^(void|u?int32_t) +noli_mesh_[a-z_]+\(' "$HEADER" | sed -E 's/.* (noli_mesh_[a-z_]+)\(/\1/' | sort -u)
[ "$(echo "$declared" | wc -l)" -ge 18 ] || { echo "cannot read the ABI declarations from $HEADER"; exit 2; }

check() {
  local lib=$1 symbols exported unexpected forbidden rc=0
  case "$lib" in
    *.so) symbols=$("$NM" -D --defined-only "$lib") ;;
    *) symbols=$("$NM" -g --defined-only "$lib" 2>/dev/null) ;;
  esac
  # Global text symbols; Mach-O names carry a leading underscore.
  symbols=$(echo "$symbols" | awk 'NF >= 2 && $(NF-1) == "T" { print $NF }' | sed 's/^_//' | grep -v '\.' | sort -u)
  exported=$(echo "$symbols" | grep '^noli_mesh_' || true)
  unexpected=$(echo "$symbols" | grep -v '^noli_mesh_' | grep -vE '^(_?cgo_|_cgo|cgoexp_|x_cgo_|crosscall[12]$|fatalf$|threadentry$)' || true)
  if [ "$exported" != "$declared" ]; then
    echo "FAIL $lib: exported ABI differs from the header"
    diff <(echo "$declared") <(echo "$exported") || true
    rc=1
  fi
  if [ -n "$unexpected" ]; then
    echo "FAIL $lib: unexpected global symbols:"; echo "$unexpected"; rc=1
  fi
  forbidden=$(LC_ALL=C strings -a "$lib" | grep -oE 'golang\.org/x/crypto/ssh[./][A-Za-z0-9_.()*]*|noli-mesh-core/internal/(sshhost|desktop)[./][A-Za-z0-9_.()*]*|mesh\.\(\*Node\)\.(DialSSH|SSHInfo|sshInfo)|tailscale\.com/ssh/tailssh' | sort -u | head -20 || true)
  if [ -n "$forbidden" ]; then
    echo "FAIL $lib: contains SSH or desktop code:"; echo "$forbidden"; rc=1
  fi
  if [ $rc -eq 0 ]; then
    echo "PASS $lib: $(echo "$exported" | wc -l | tr -d ' ') noli_mesh_* exports match the header; no SSH or desktop code"
  fi
  return $rc
}

status=0
for lib in "$@"; do check "$lib" || status=1; done
exit $status
