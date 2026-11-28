#!/bin/bash
# CI-only disposable cross-repository qualification; never enrolls a node.
set -euo pipefail
umask 077
scratch=$(mktemp -d /tmp/noli-core-ci.XXXXXX)
trap 'rm -rf "$scratch"' EXIT
export NOLI_SMOKE_SOURCE="$scratch/noli"
python3 scripts/smoke/fetch-noli.py
core=$PWD
case "${1:?smoke kind required}" in
  rpc)
    for path in crates/noli-server/tests Cargo.toml; do
      if [ ! -e "$NOLI_SMOKE_SOURCE/$path" ]; then
        echo "RPC qualification requires a Noli workspace: missing $path in downloaded Noli tree" >&2
        exit 1
      fi
    done
# Install only the explicitly pinned Rust toolchain; this runs in a disposable container.
curl --fail --silent --show-error https://sh.rustup.rs -o "$scratch/rustup.sh"
sh "$scratch/rustup.sh" -y --profile minimal --default-toolchain 1.98
export PATH="$HOME/.cargo/bin:$PATH"
    go build -o "$scratch/noli-mesh" ./cmd/noli-mesh
    cp scripts/smoke/rust_rpc.rs "$NOLI_SMOKE_SOURCE/crates/noli-server/tests/core_extraction_ci.rs"
    export NOLI_MESH_BINARY="$scratch/noli-mesh"
    export NOLI_MESH_CORE_CHECKOUT="$core"
    # Helpers start disabled, and the server has a fake agent only. No real OMP setup.
    cargo test --locked --manifest-path "$NOLI_SMOKE_SOURCE/Cargo.toml" -p noli-server --test core_extraction_ci -- --nocapture
    ;;
  *) echo 'unknown smoke kind' >&2; exit 2 ;;
esac
