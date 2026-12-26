# Changelog

## 0.2.1

- Adds the `windows-arm64` desktop helper, for Windows on ARM.
- A Windows helper now serves SSH: terminals (through ConPTY), commands, SFTP and loopback TCP forwarding, under the same grants and roles as on Unix. It uses the helper's built-in server; Windows' OpenSSH Server isn't needed. The README lists what differs from Unix.
  - Windows 10 before 1809 and Server 2016 have no ConPTY: they refuse terminals and run commands.
  - A paired machine still running 0.2.0 on Windows keeps answering `501`, which controllers report as `ErrSSHUnsupported`.
- Contracts are unchanged from 0.2.0, and so is SSH on macOS and Linux.

## 0.2.0

The first release since 0.1.0, with the same code as 0.2.0-rc.10. The release candidates below describe each change in full.

- Desktop IPC: `status_wait` returns as soon as the status changes. `set_role` changes an incoming grant's role without pairing again. `dial` takes `forwarded: true` for a tunnel the controller bridges to something other than itself.
- Controller role `control_no_ssh` ("chat only"). SSH routes answer such a grant `409 Conflict`, and controllers report `ErrSSHNotGranted`.
- The RPC ingress preface carries the grant's `role` and `generation`, and `"forwarded": true` on a forwarded tunnel. With them, a host can:
  - bound each live connection by its current role;
  - bind the credentials it issues to the grant;
  - refuse to grant anything on the controller's identity alone over a forwarded tunnel.
- Changing a role or pairing again closes the controller's live connections, as revoking does.
- Mobile C ABI `noli_mesh_dial_forwarded` is the forwarded dial for a stream the app bridges to something other than itself. `noli_mesh_dial` is only for the requests the app makes and reads itself.
- Discovery:
  - It runs as soon as a run comes online, and probes paired servers first. Paired servers no longer show offline for about 30 s after each start.
  - A discover on a run that isn't online yet returns `ErrOffline` (`NOLI_MESH_E_STATE` on mobile) instead of probing.
  - `status.peers` lists only peers that are available or paired.
- The release workflow can run its Apple Silicon jobs on a self-hosted runner (`APPLE_SILICON_RUNNER`).
- Release contracts are `desktop_ipc: 4`, `state: 2` and `mobile_c_abi: 2`. `mesh_wire` stays 1. Compatibility with older versions:
  - Mesh Core 0.1.0 refuses state that holds a `control_no_ssh` grant.
  - An older helper refuses `status_wait`, `set_role` and `forwarded`.
  - A 0.1.0 host ignores the forwarded mark without saying so, because `mesh_wire` stays 1. A host's application sees `"forwarded": true` only when both machines run 0.2.0.
  - A host built against mobile ABI 1 refuses this library.
  - Noli 0.1.x refuses the ingress preface this release writes.

## 0.2.0-rc.10

- Mobile C ABI `noli_mesh_dial_forwarded` is `noli_mesh_dial` for a stream the app bridges to something other than itself, such as a loopback port any app on the phone can open: the same arguments, errors, 10 s bound and descriptor, over Go `Node.DialForwarded`. The phone's CONNECT carries `Noli-Forwarded: 1`, so a server running 0.2.0-rc.8 or later puts `"forwarded": true` in its ingress preface and its application can refuse to grant anything on the phone's identity alone over that stream. An unforwarded dial carries the phone's identity: use it only for the requests the app makes and reads itself (for Noli, the session, update and descriptor exchange).
- Release contract `mobile_c_abi: 2`, and `noli_mesh_abi_version()` returns 2. A host built against ABI 1 refuses this library, as the header requires. `desktop_ipc` stays 4 and `mesh_wire` stays 1: the mark reaches a server's application only when that server runs 0.2.0-rc.8 or later.
- CI no longer runs the composed Rust RPC smoke: Noli 0.2 replaced the Rust server it built, and Noli 0.1.x refuses the ingress preface Mesh Core writes since 0.2.0-rc.2. No check against a real Noli host runs here.

## 0.2.0-rc.9

- The release workflow can run its Apple Silicon jobs (verify, build, smoke) on a self-hosted runner: set the `APPLE_SILICON_RUNNER` repository variable to a JSON `runs-on` such as `["self-hosted","macOS","ARM64","noli-release"]`. Unset, they run on hosted `macos-15` as before. Pull requests never use it.
- 0.2.0-rc.8 was tagged but never published (no hosted `macos-15` runner picked up its jobs); this release carries its changes, listed below.
- Contracts are unchanged from 0.2.0-rc.8.

## 0.2.0-rc.8

- Desktop IPC `dial` takes an optional `forwarded: true` (Go `Node.DialForwarded`) for a tunnel the controller bridges to something other than itself, such as a loopback port any local program can open. The controller sends `Noli-Forwarded: 1` on that tunnel's CONNECT; the host's ingress preface then carries `"forwarded": true` (the key is omitted otherwise), and the dial reply echoes `{"forwarded": …}` so a caller can refuse a helper that ignored the request. A host can refuse to grant anything on the controller's identity alone over such a tunnel. `forwarded` is refused on any other op; SSH dials are never marked.
- Release contract `desktop_ipc: 4`. `mesh_wire` stays 1: an older helper ignores the header, so the mark reaches a host only when both machines run 0.2.0-rc.8 or later. An older helper refuses a `forwarded` field as an invalid request.
- 0.2.0-rc.7 was tagged but never published (its macOS build never got a runner); this release carries its changes, listed below.

## 0.2.0-rc.7

- The RPC ingress preface also carries the grant's `generation` beside its `role`. It is the persisted generation `status` reports: it survives a helper restart and changes only when the controller pairs again. A host can bind credentials it issues over the ingress to that generation and refuse them once the grant is replaced. Hosts that ignore unknown preface fields are unaffected.
- Pairing a controller that already holds a grant on this host closes that controller's live connections, as revoke and `set_role` do. A connection registered under the old grant carried the old generation's preface, and used to stay open after the re-pair.
- Contracts are unchanged from 0.2.0-rc.2.

## 0.2.0-rc.6

- A run that comes online just as a discovery pass begins no longer gets a second full pass straight after it: the pass already covered it, so only the follow-ups for missing paired servers run. Found by the late-network-map test on the macOS release runner.
- 0.2.0-rc.4 and 0.2.0-rc.5 were tagged but never published; this release carries their changes, listed below.
- Contracts are unchanged from 0.2.0-rc.2.

## 0.2.0-rc.5

- A discovery pass no longer lists a paired server offline when a probe found it online after the pass read the network map. A pass that started just before the server joined the network map, and was held open by slow probes while a follow-up probe reached the server, used to mark it offline again at its end until the next pass.
- Contracts are unchanged from 0.2.0-rc.2.

## 0.2.0-rc.4

- Discovery runs when a run comes online instead of only on its 30 s interval. The first pass used to run as soon as the node listened, while it was still starting and had no network map, so it found nobody, and every paired server, loaded as offline, stayed listed offline for about 30 s after each start. A run that is not online no longer probes at all (`ErrOffline`).
- Every pass probes paired servers before strangers (only controller-only nodes did), and lists each paired server that answers as online at once, waking status waiters, instead of after the slowest probe of the pass. The pass still saves everything when it ends.
- After a run comes online, while a server this node controls is still not listed online, follow-ups 1, 2, 4 and 8 s apart probe only those servers (no strangers), because a node reports online once it reaches control, which can precede a server's arrival in the network map. They stop once every such server is listed online, and do not follow the periodic passes.
- Contracts are unchanged from 0.2.0-rc.2.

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
