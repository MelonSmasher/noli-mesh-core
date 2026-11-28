#!/usr/bin/env bash
# Run only inside a fresh privileged container, never a host namespace.
set -euo pipefail
if [[ ! -e /.dockerenv || ${NOLI_MESH_DISPOSABLE_NAMESPACE:-} != 1 ]]; then
  echo 'This qualification requires a disposable privileged Docker container.' >&2
  exit 1
fi
# Discard fragments rather than letting the kernel hide oversized WireGuard
# datagrams through fragmentation. Keep established TCP/control and small disco.
iptables -A OUTPUT -f -j DROP
ip6tables -A OUTPUT -m frag -j DROP
# lo carries local endpoints, eth0 is also advertised by the node. The Go test
# lowers both to 1280 only after both nodes and their direct path have started.
export NOLI_MESH_TEST_VPN_LINK=1
export TS_DEBUG_MTU=1280
if control=$(go test ./mesh -run '^TestVPNTunnelLargeTransfer$' -count=1 -v 2>&1); then
  printf '%s\n' "$control"
  echo 'Invalid negative control: a 1280-byte inner MTU crossed the constrained link.' >&2
  exit 1
fi
printf '%s\n' "$control"
if [[ $control != *'egress MTU lowered to 1280 after both tsnet nodes started'* || $control != *'i/o timeout'* ]]; then
  echo 'Negative control failed for a reason other than the constrained transfer.' >&2
  exit 1
fi
ip link set dev lo mtu 65536
ip link set dev eth0 mtu 1500
unset TS_DEBUG_MTU
go test ./mesh -run '^TestVPNTunnelLargeTransfer$' -count=1 -v
echo VPN_MTU_LATE_LINK_QUALIFIED
