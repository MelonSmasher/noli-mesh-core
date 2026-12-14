# Changelog

## 0.2.0-rc.3

- `status.peers` is a live list: a peer that was never paired leaves it once it is gone from the tailnet, offline there, or probed without answering, instead of staying forever as offline. Peers paired in either direction, and peers with a pairing in `status.pairings`, stay listed as offline. A peer a pass did not finish probing keeps its previous entry for one pass at most. State saved by an older core sheds its remembered strangers when opened. Stale entries no longer fill the 1024-peer bound and hide newly discovered peers.
- Contracts are unchanged from 0.2.0-rc.2.

## 0.2.0-rc.2

- Desktop IPC `set_role` (`controller_id`, `role`) changes an existing incoming grant's role without pairing again. The grant keeps its request ID and generation, the new role is saved, and the controller's live connections (tunnels and SSH sessions) close so it applies at once. Setting the current role changes nothing. `role` is required and must be from the closed set; only the host holding the grant can change it. `Node.SetRole` is the Go API.
- The RPC ingress preface also carries the grant's `role`, read under the same lock as `set_role`, so the host can bound each live connection by its current role. Hosts that ignore unknown preface fields are unaffected.
- Release contract `desktop_ipc: 3`. An older helper refuses `set_role` as an invalid request.

## 0.2.0-rc.1

Prerelease for the Noli T3 port's Mesh milestone (M2).

- Desktop IPC `status_wait` (`after_seq`, `timeout_ms` capped at 25000 ms) returns `{seq, status}` as soon as the status changes, with `status: null` on timeout. Built on `Node.WaitStatus`; waits use their own pool of 8 permits, release the request permit, and are cancelled when the client closes. `after_seq` and `timeout_ms` are refused on other ops.
- Controller role `control_no_ssh` ("chat only"). SSH routes answer such a grant `409 Conflict`, never 403; controllers report the new `ErrSSHNotGranted` from `DialSSH`, `SSHInfo`, `ssh_dial` and `ssh_info`. `control` and `control_fleet_sync` are unchanged.
- Release contracts `desktop_ipc: 2` and `state: 2`; `mesh_wire` and `mobile_c_abi` stay 1. The state document stays `version: 1`, and 0.1.0 refuses state holding a `control_no_ssh` grant as unreadable.

## 0.1.0

Initial public release of Noli Mesh Core on GitHub.

- Shared authenticated identity, directional pairing with host-selected roles, revocation, protected mobile state and userspace Tailscale networking.
- Desktop helpers for macOS arm64/amd64, Linux amd64/arm64 and Windows amd64, with private IPC and Unix SSH execution.
- Mobile C ABI 1 with protected state, lifecycle/network hooks, status streams, terminal server-denial reporting and goroutine diagnostics; unsigned iOS XCFramework and Android 16 KiB-aligned AAR packages.
- Desktop IPC, mesh wire, state and release manifest schema 1. Development-state migration paths are removed.
- GitHub Actions verification and complete GitHub Releases with source/contract manifests, SHA-256 integrity records, SPDX SBOMs and dependency notices.
