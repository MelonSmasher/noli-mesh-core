# Noli Mesh Core

Shared Go implementation of Noli application identity, discovery, directional comparison pairing, trust persistence, app-owned upstream tsnet, and authenticated streams. The desktop/headless `noli-mesh` helper imports this core; IPC and host execution remain separate adapters.

Public source and releases: [MelonSmasher/noli-mesh-core](https://github.com/MelonSmasher/noli-mesh-core). The initial public release is **0.1.0**, tagged `v0.1.0`.

## Boundaries

- `mesh/`: identity, pinned TLS 1.3, pairing, directional grants, persisted state/reset recovery, connection registries, userspace tsnet lifecycle and authenticated dialing.
- `internal/desktop/`: private control IPC (Unix sockets; current-user named pipes on Windows), Rust RPC ingress adapter, environment isolation and owner-stdin/signal supervision.
- `internal/sshhost/`: desktop SSH handshake, sessions, terminals, SFTP and constrained forwarding, on Unix and Windows. Not in the production `mesh` import graph.
- `internal/winsec/`: Windows SIDs, owner-only security descriptors, handle-based owner/DACL checks, identification-only opens and handle-based deletion for the helper's state and pipes.
- `cmd/noli-mesh/`: desktop/headless executable. CLI and control JSON retain Noli's existing contract.
- `bindings/c/`: the mobile C ABI (`noli_mesh.h`, contract `mobile_c_abi` 2) over a controller-only node with protected state, built as an iOS c-archive and an Android c-shared library.
- `internal/fdbridge/`: hands an authenticated stream to native code as an owned socketpair descriptor.

`mesh.Open(stateDir, name, host)` opens an exclusively locked identity store as a full node. The caller owns the returned `Node` and must call `Close`. `Host` supplies RPC ingress and SSH execution after application authentication. A nil host denies those capabilities but still listens and accepts incoming comparison pairing.

A full node discovers in the background: one pass each time its run comes online (a run that is still starting has no network map, so it does not probe), follow-ups 1, 2, 4 and 8 s later that probe only the servers it controls that are still not listed online (one can join the network map after the node reports online), then every 30 s. Paired servers are probed first, and each one that answers is listed online at once, before the rest of the pass ends. Paired servers load as offline from state until a probe answers.

`mesh.OpenController(stateDir, name)` opens a **controller-only** node, the phone's mode. It never calls listen on the mesh port, so peers' connections to it are refused and no `/v1/pair`, RPC, context or SSH request can reach it. It runs no background discovery: `Discover` probes once on request, paired servers first, within the same bounds as the desktop loop (8 s, 16 concurrent probes, 512 peers). It refuses approval of incoming pairing, `Revoke`, `ContextRequest`, `DialSSH` and `SSHInfo` (`ErrControllerOnly`), and refuses to open state that holds incoming controller grants. It pairs outward (server approval, then confirmation on the phone) and dials paired servers. `WaitServer` reports when a paired server's tailnet node is in the network map and online, because a node reports `online` as soon as it reaches control, which after a cold start can precede the server's arrival.

`status.peers` is a live list. Discovery lists a Noli application while it answers. A peer leaves the list once it is gone from the tailnet, offline there, or probed without answering, unless it is paired in either direction or has a pairing in `status.pairings`; those stay listed as offline. A peer a pass did not finish probing (the 8 s bound, or past 512 peers) keeps what the previous pass found, for one pass at most. Peers that are not paired are not remembered across a restart, disconnect or stopped run, so state saved by an older core sheds them when it is next opened.

`Dial` and `DialSSH` accept a paired instance ID, not an arbitrary network address. Returned connections are caller-owned and close on trust removal, disconnect, reset or shutdown. Incoming grants and outgoing pins remain separate. Pairing grants host-account authority, not a workspace sandbox or read-only role. An outgoing pairing whose server-side window ends is reported as `expired`: the server starts its 120 s window when it receives the offer, so its close at window end precedes the phone's own deadline.

The host chooses a controller role when it approves an incoming request: `ApprovePair(requestID, role)` with `control`, `control_fleet_sync` or `control_no_ssh`. The role describes what Noli may sync to that controller and, for `control_no_ssh` ("chat only"), whether it may use SSH. The core enforces only that refusal: both SSH routes (`/v1/ssh`, `/v1/ssh-info`) answer a `control_no_ssh` grant `409 Conflict`, and the controller reports `ErrSSHNotGranted`. It is never 403, which keeps its single meaning (no grant for this key, reported as `ErrDenied`: pair again); the grant stays valid for RPC, and what RPC allows is the host application's decision. Every other role still carries the host-account authority above. The controller's confirmation stores the grant with that request's `request_id` and `role`, so a cancelled or expired approval, another request from the same controller and an older grant never lend their role: re-pairing replaces the grant with the new request's own ID, role and generation. `status.controllers[]` reports both fields. The role set is closed: state holding any other role, or a role without a 64-hex request ID, is unreadable, and adding a role is a contract change. 0.2.0 added `control_no_ssh`, `status_wait`, `set_role` and `dial`'s `forwarded`, so its release contracts are `desktop_ipc: 4` and `state: 2`. The state document itself stays `version: 1`: 0.1.0 reads 0.2.0 state unless it holds a `control_no_ssh` grant, which it refuses as unreadable. Desktop IPC `pair_approve` takes an optional `role`, and a caller that omits it approves as `control`. Desktop IPC `set_role` (`controller_id`, required `role`; Go `SetRole`) changes an existing grant's role in place: request ID and generation stay, and the controller's live connections close so the new role applies at once. Only these two ops accept `role`. Each RPC tunnel's ingress preface (`{"version":1,"controller_id":…,"role":…,"generation":…}`) carries the grant's role and generation at registration; `set_role`, `revoke` and a re-pair close every registered tunnel, so both are current on a live connection and the host can bound what that connection may do. Desktop IPC `dial` takes an optional `forwarded: true` (Go `DialForwarded`) for a tunnel the controller bridges to something other than itself, such as a loopback port; the controller sends `Noli-Forwarded` on that tunnel's CONNECT, the preface then carries `"forwarded": true` (omitted otherwise), and the dial reply echoes `{"forwarded": …}`. A host can refuse to grant anything on the controller's identity alone over such a tunnel. SSH dials are never marked. An older helper ignores the header, so a host and controller both need 0.2.0-rc.8 for the mark to reach the host. An older helper refuses a `role` field as an invalid request rather than approving without it, and a 0.1.0 helper refuses `control_no_ssh` as an invalid role. Older cores reading newer state ignore both fields and save the grant as legacy. The initiator does not see the role yet; binding it into the comparison code would need a `mesh_wire` change.

Desktop IPC `status_wait` (`{"op":"status_wait","after_seq":N,"timeout_ms":T}`) streams status without polling. It is built on `Node.WaitStatus`: it answers `{"seq":S,"status":{…}}` as soon as the status differs from snapshot `N` (0, or an omitted `after_seq`, answers at once), or `{"seq":N,"status":null}` when `T` ms pass unchanged. `timeout_ms` is capped at 25000, which is also its default. A caller loops on the last `seq`; snapshots coalesce, so a slow caller gets the newest status and nothing queues. Waits hold their own pool of 8 permits and release the request permit, so idle waiters never starve other operations; a ninth concurrent wait is refused with `active status wait limit reached`. Closing the connection cancels the wait. `after_seq` and `timeout_ms` are refused on every other op, as `role` is.

The SSH client API (`DialSSH`, `SSHInfo`) and the SSH metadata endpoint are desktop-only. iOS and Android builds omit them, so `golang.org/x/crypto/ssh` is not in the mobile library.

A Windows helper serves SSH from 0.2.1, with the same built-in server as on Unix: Windows' OpenSSH Server is neither needed nor used. Helpers before it answer both SSH routes `501 Not Implemented` after the incoming-grant check, and a controller's `DialSSH`/`SSHInfo` then return `ErrSSHUnsupported`. No contract changed, so older controllers reach a newer Windows helper as they are. What differs from Unix:

- **Shell.** Commands run as `cmd.exe /d /s /c "<command>"` with the command string untouched, and a session without a command is a plain `cmd.exe`. That is the shell Windows' own SSH server uses, so it is what `scp` and editors' remote support write their commands for, and every Windows has it. An administrator's `DefaultShell` and `DefaultShellCommandOption` in `HKLM\SOFTWARE\OpenSSH`, the settings Windows documents for SSH, choose another shell; it gets the command as one argument after `-c`. `/d` skips cmd's AutoRun, whose output would corrupt a file copy.
- **Terminal.** A PTY is a pseudo console (ConPTY), always UTF-8 on the wire. Windows 10 before 1809 and Server 2016 have none: they refuse the PTY request and still run commands. Terminal modes have no equivalent and are ignored, and closing stdin doesn't end a terminal session. Without a terminal, stdin, stdout and stderr are three pipes, and cmd's own commands write in the system's OEM code page.
- **Processes.** Every process of a session is in a job object from its creation, with no breakaway, and ends when the session's first process exits, the session closes, the grant goes or the helper dies. A detached daemon survives its session on Unix; here nothing does, except what another service starts on the session's behalf (a scheduled task, WMI).
- **Identity.** Sessions run with the helper's own token, which is never elevated, in the user's profile folder. Their environment is built from the registry as at sign-in (`CreateEnvironmentBlock`), not from the helper's, plus the few names a client may set on any platform.
- **SFTP** is the same in-process server. It takes a drive's path as `/C:/x`, `C:/x` or `C:\x`; `/` is the root of the drive the helper runs on.
- **Signals.** `TERM`, `KILL`, `HUP` and `QUIT` end the session and are reported as its exit signal. Others are refused; in a terminal Ctrl+C works as input.
- **Forwarding** is loopback TCP only. Unix sockets are refused.

The embedded node's LocalAPI client sends no credentials (`OmitAuth`). tsnet's in-memory LocalAPI needs none, and a client that sends them forks `lsof` on macOS for every request, which hung `Logout` and shutdown when a child stalled before exec under load. `TestEmbeddedLocalAPIStartsNoProcesses` fails if start, status, WhoIs or logout starts `lsof`.

### Protected state

Desktop callers keep the plaintext layout: `state.json` plus tsnet's own `tailscale/tailscaled.state`. State format 1 requires complete request, role and generation bindings on incoming grants.

Phones pass `mesh.WithKeyProtector(p)` to `OpenController` (`Open` accepts it too). The mobile C ABI always does. The core then writes `state.sealed` instead of `state.json` and gives tsnet a `Server.Store` that writes `tailscale/tailscaled.state.sealed` instead of its plaintext FileStore. Both files are XChaCha20-Poly1305 (`golang.org/x/crypto`) under a random 32-byte data key. The purpose and key generation are authenticated, so a tsnet document cannot be opened as Noli state. The protector wraps the data key with a platform key (Keychain or Secure Enclave on iOS, Keystore on Android). The wrapped copy lives inside `state.sealed`, so one rename commits the generation and the state it opens. Protected processes also turn off tsnet's netmap disk cache, the one other file it writes under its directory in this configuration. The log identity and buffers are removed by #8.

`KeyProtector` has four calls. `Wrap(generation, key)` creates the platform key for a generation if needed. `Unwrap(generation, wrapped)` returns the data key. `Count(except)` reports how many other keys exist without touching them. `Prune(keep)` deletes every other generation. The core prunes only after a synced save of the state that needs `keep`. Until then, older keys stay as recovery keys for a document a crash could bring back, or as the evidence of a reinstall. Native code returns `ErrKeyLocked`, `ErrKeyMissing` or `ErrKeyUnavailable`, and the core reports them with fixed text. Wrapping keys never reach Go and nothing in this path reaches JavaScript. The data key, the Ed25519 application key and the Tailscale machine and node keys are plain memory in this process while a node is open. A hardware-backed wrapping key protects them at rest. It does not make them hardware-resident.

Failure handling:

- A locked or unavailable keystore makes `Open` fail, or a reset fail before its commit point. No identity, pairing or stream changes.
- A keystore failure after a reset has committed returns `ErrResetIncomplete`. The new identity is in place, every pairing is gone and streams are closed, but networking stays refused until a retried reset or the next `Open` finishes the job.
- State that fails authentication or validation makes `Open` fail with `ErrStateUnreadable`. It is never repaired silently. `DiscardProtectedState(dir, p)` is the explicit recovery: it takes the owner lock, prunes all keys, then deletes the files.
- A tsnet state write that cannot commit puts the run in `error` with a storage message and closes its connections. Later bus notifications do not revive it; disconnect and reconnect start a new run.

A new identity replaces protected state in three cases, and `Status.StateReset` names which one until `AcknowledgeStateReset`:

- `protected_key_without_state`: wrapping keys exist but the container has no state. iOS can keep Keychain items after the app is deleted, so this is the reinstall case.
- `protected_key_missing`: state exists but its key does not. This covers a signing-team or app ID prefix change that orphans Keychain items, a container restored onto another device, and keystore invalidation.
- `unprotected_state_discarded`: plaintext state from an unprotected build was found and deleted.

The old controller ID keeps its grant on servers until it is revoked there. The phone has no outgoing pins and must pair again. Reset (`Logout`) seals the new identity under a new generation. Once that save is synced, it prunes the old platform key and then clears the reset marker. Any earlier sealed copy, including a restored backup, then hits `protected_key_missing` and cannot come back as a live node.

The platform side must provide these, and the core cannot check them:

- iOS: a device-only, non-synchronizing wrapping key with an explicit accessibility class. The state directory goes in Application Support with file protection and is excluded from backup.
- Android: a Keystore key, and state under `noBackupFilesDir` with backup and device transfer excluded.
- One protector namespace per state directory, because `Prune` deletes every other generation.

The embedded node installs no TUN interface or host routes. Package initialization disables Tailscale's process-wide `netns` socket controls on every OS before constructing any `tsnet.Server`, so control-plane, DERP and peer traffic follows normal host routing, including Cloudflare WARP. This avoids Linux `SO_BINDTODEVICE` and macOS `IP_BOUND_IF` pinning that can bypass the VPN and be dropped. A system Tailscale exit node can therefore carry this node's traffic too. Do not combine this core with a TUN-owning Tailscale server in the same process, or re-enable `netns` after importing it.

Following host routing can carry peer UDP inside a VPN tunnel with a 1280-byte MTU. Package initialization therefore sets Tailscale's `TS_DEBUG_MTU` to 1200 unless the process environment already sets it. With 80 bytes of worst-case IPv6/UDP/WireGuard overhead, every encrypted peer datagram fits such a tunnel without IP fragmentation. Tailscale's default 1280-byte inner MTU produces 1360-byte datagrams. Disco path checks use small unpadded pings, so they can validate a path that drops full-size packets.

Noli peer connections use only Tailscale IPv4 addresses. A tailnet that disables IPv4 receives an actionable error rather than falling back to IPv6, because the pinned gVisor stack refuses IPv6 link MTUs below 1280. This does not restrict the outer host transport to IPv4. The inner MTU is always VPN-safe, including when Linux's `CloudflareWARP` tun interface appears after Noli starts. No VPN detection, interface-name heuristic, polling or extra route watcher is needed. DERP and disco use the host transport, and MagicDNS resolves from the network map rather than requiring inner IPv6.

Discovery still succeeds when tailnet devices have no IPv4 dial addresses and preserves any reachable, authenticated Noli peers. While online, `Status.Error` reports `N tailnet devices have no IPv4 address; Noli Mesh needs Tailscale IPv4 enabled` unless a runtime or persistence error takes priority. Enable Tailscale IPv4 addresses in the tailnet policy. Devices without IPv4 do not become Noli peer identities. This warning is not persisted and clears after a clean discovery or when a new backend run starts.

`TestVPNTunnelLargeTransfer` exchanges 8,800,000 bytes in each direction between two disposable tsnet nodes over a direct path. It requires `NOLI_MESH_TEST_VPN_LINK=1` and runs only in the privileged Linux late-link release gate. Generic macOS and Linux suites retain the platform-independent MTU and IPv4 regression tests. Run `scripts/smoke/vpn-mtu-linux.sh` only in a disposable privileged Linux container with `NOLI_MESH_DISPOSABLE_NAMESPACE=1`, Go, `iproute2` and `iptables` installed. It drops IP fragments and lowers the egress MTU to 1280 after both nodes start. The 1280-byte inner-MTU negative control must stall; the default 1200-byte run must complete without a DERP fallback.

Tagged publication waits for the VPN MTU qualification on a GitHub-hosted Ubuntu runner. The harness runs in a disposable Docker namespace with only `NET_ADMIN` and `NET_RAW` added; no fleet host or SSH credentials are needed.

The transfer qualification uses bounded 128 KiB requests followed by complete replies, without simultaneous bulk sends. Each request stays below the pinned stack's 512-packet outbound queue capacity. The pinned Tailscale v1.102.5 can deadlock on saturated outbound queues while running or closing a stack. Upstream fixed both paths in [3c0508fa](https://github.com/tailscale/tailscale/commit/3c0508fa283fb759afc7e2360aeb293520233155), but v1.104.1 does not contain the fix. The upstream queue issue requires upgrading to the first fixed stable release and restoring unchunked full-duplex qualification. The VPN MTU change does not fix that separate defect.

`ContextRequest` uses the separate authenticated `/v1/context` endpoint and optional `ContextHost`; it never creates an incoming/outgoing application pairing or falls back to RPC, SSH or an arbitrary address. It accepts only bounded reference operations, pins the discovered source application identity and forwards the authenticated peer identity to the private Rust context ingress. A nil/unsupported context host denies access. The Rust host—not discovery, the transport, or a public reference ID—authorizes the exact source thread and destination owning binding. Incoming controller grants carry persistent random generations; removing and re-pairing trust does not resurrect delegated authorization.

### Tailscale log uploads and provider metadata

The embedded node never uploads Tailscale client logs. `tsnet.Server.Start` always starts a `logtail` uploader to `log.tailscale.com` and has no opt-out field. Package initialization therefore calls `envknob.SetNoLogsNoSupport()` and `logtail.Disable()` before any `tsnet.Server` exists. This is the same pair Tailscale's control `DisableLogTail` directive applies. It does not depend on the host environment. The desktop helper and the `mesh` library that the mobile C ABI links share this code path. `logtail.Disable` drops new entries, and no-logs-no-support turns tsnet's log transport into a no-op that never dials. Neither switch removes what an older release left on disk: a started logger still drains its buffered lines, and only the no-op transport discards them. The backend therefore removes `tailscaled.log.conf` (log `PrivateID`) and the `tailscaled.log1.txt`/`log2.txt` buffers before every start, and again after start, so no log identity or buffered lines stay at rest.

`envknob` sets `TS_NO_LOGS_NO_SUPPORT=true` in the process environment. The SSH session environment allowlist does not pass it to children, but an embedding app process keeps it. Do not combine this core with Tailscale code in the same process that expects log uploads.

A tailnet with network flow logs grants nodes the data-plane audit-log capability. In no-logs mode, Tailscale stops such a node with `WantRunning=false`. The core reports the terminal status `policy_requires_logs`, with an `error` telling the user to ask the tailnet admin to turn off network flow logging or to use a different tailnet. It does not report a generic offline state. Tailscale can refuse a cached netmap inside `Start`, before the status watcher subscribes. The watcher therefore checks the node's capabilities on its first notification as well as on later refusals. `Enable`/Connect does not restart into the same refusal or prompt for sign-in. Disconnect and then connect to re-check after a policy change. These tailnets are unsupported by default; supporting them would need an explicit, default-off log upload opt-in, which is not implemented.

The opt-out costs Tailscale support access to client logs: "no logs, no support". The following still reaches the provider:

- **Control plane** `controlplane.tailscale.com`: node and machine keys, and Hostinfo (OS and version, Go/Tailscale version, the `noli-<name>` hostname and the `NoLogsNoSupport` flag). It also receives endpoints, and returns the netmap.
- **DERP relays**: encrypted WireGuard packets, plus node keys, IP addresses and timing.
- **STUN/netcheck** probes to DERP regions.
- **Browser sign-in** at `login.tailscale.com`.

Noli payloads remain end-to-end encrypted by WireGuard plus Noli's mutually authenticated TLS 1.3.

Every Tailscale bump must re-run `scripts/smoke/log_upload_capture.py`: `selftest` first, then `run`/`analyze` against the new build. A release is blocked if the new build shows a `log.tailscale.com` TLS ClientHello or connection. A run with any dropped packet is inconclusive. The script never completes a sign-in. It captures TCP of both address families plus DNS; `selftest` proves it detects IPv4 and IPv6 ClientHellos on any port.

On Linux, run it in a dedicated network namespace, for example a container. It captures all TCP and DNS with `tcpdump -i any`, and any DNS query for the log host also fails the run. For an IPv6 positive control without IPv6 internet access, start the container with `--add-host log.tailscale.com:::1` and pass `--log-sink '[::1]:443'`.

On macOS, it captures the listed interfaces with `tshark` and attributes flows by polling `lsof`. macOS caps BPF buffers at 512 KiB (`debug.bpf_maxbufsize`), so a busy host drops packets when capturing all TCP. The macOS filter therefore keeps DNS plus TCP sent from the captured interfaces' addresses (IPv4 and IPv6), which still covers SYNs, ClientHellos, uploads and proxy `CONNECT`s. Addresses are read when the capture starts; a temporary IPv6 address created later is not covered. Include `lo0` only when a local proxy is configured. The run records which `*_proxy` environment variables were set.

The helper starts only after the capture has recorded a readiness probe. Until then, the script sends numbered DNS queries for `nm-capture-ready-*.invalid` to the default gateway (macOS) or `127.0.0.1` (Linux). It doesn't rely on tshark's `Capturing on` banner, which tshark prints before its capture child records packets. `tshark` is therefore required on both OSes, also for analysis. Script unit tests: `python3 -m unittest discover -s scripts/smoke -p '*_test.py'`.

## Contributor commands

Go 1.27.1; upstream `tailscale.com v1.102.5`, pinned by `go.mod`/`go.sum`. The public module is `github.com/MelonSmasher/noli-mesh-core`; no private module authentication is needed.

```sh
go test -race ./...
go vet ./...
go build -o /tmp/noli-mesh ./cmd/noli-mesh
/tmp/noli-mesh --version
```

Run tests as an unprivileged user with OpenSSH and SFTP clients installed. SSH execution intentionally refuses root, and on Windows an elevated process. CI checks macOS arm64, macOS x86_64, Linux amd64/arm64 and Windows amd64/arm64. Verification-job artifacts expire; tagged releases use GitHub Releases described below.

On Windows (no cgo, so the mobile `bindings/c` package is left out), as a non-elevated user:

```powershell
$env:CGO_ENABLED = "0"
go test ./cmd/... ./internal/... ./mesh/...
go vet ./cmd/... ./internal/... ./mesh/...
go build -o noli-mesh.exe ./cmd/noli-mesh
python scripts/release/smoke.py --local noli-mesh.exe
```

On Windows the `mesh` suite runs its platform tests (private state, the store lock) and its SSH tests, which reach a real session host over real pairing and TLS, with a Go client and with Windows' own `ssh.exe`, `sftp.exe` and `scp.exe`. The rest of the suite is Unix-only, and the named-pipe IPC tests are in `internal/desktop`. In an elevated process, as on hosted runners, the SSH tests run in a second process with a standard user's token (`TestStandardUserSSH`), because sessions refuse to run elevated.

The darwin-amd64 helper builds with Go 1.26.9, not Go 1.27, because Go 1.27 requires macOS 13 and Intel Macs such as the 2015 MacBook Pro cannot run anything later than macOS 12. `GO_FLOOR` in `scripts/release/build.py` pins that toolchain; Actions setup-go installs it on the Intel runner. `go.mod` keeps `go 1.27.1` for every other build. For the floor build, `build.py modfile darwin-amd64` writes `build/go-floor/go.mod`: the same requirements and `go.sum`, with only the `go` line lowered. Tailscale v1.102.5 itself requires only Go 1.26.6. To run the Intel verification suite (the hosted runner is macos-15-intel, not a macOS 12 qualification host):

```sh
export GOTOOLCHAIN=local MACOSX_DEPLOYMENT_TARGET=12.0
export GOFLAGS="-modfile=$(python3 scripts/release/build.py modfile darwin-amd64)"
go test -race -skip '^TestPinnedTailscaleNetworkHooks$' ./...
```

Go 1.26 test binaries carry no module dependency build info, so the Tailscale pin test cannot read its pin there. It still runs in every Go 1.27 job. Go 1.26 gets security fixes until Go 1.28 ships, expected in February 2027. Keeping macOS 12 after that needs a deliberate release decision.

```sh
/tmp/noli-mesh serve --state-dir /private/state/mesh \
  --control /private/runtime/control.sock \
  --ingress /private/runtime/ingress.sock --name Noli --owner-stdin
```

State/runtime directories must be private, user-owned mode 0700. Development data directories must be wiped before running the initial public release. State JSON version 1, directional grants, Tailscale subdirectory, exclusive lock, reset marker and committed-versus-uncommitted persistence semantics are unchanged. Do not copy a live identity store to another node. Reset retires application trust locally before bounded best-effort provider logout; an interrupted reset finishes before tsnet starts again.

On Windows the helper follows the same IPC contract as Noli's `noli-platform` ipc module. It refuses to run elevated: an elevated token would make its files and pipes administrator objects. "Private" means owned by the current user's SID with a DACL that lets no other account in, checked through a handle that never follows a link. A directory must also have a protected DACL whose inheritable grants, inherit-only ACEs included, are owner-only too (as Noli's `fs::is_private` after noli !328), and every state, lock, temporary and key file is created with an explicit protected owner-only DACL, never an inherited one; a new state directory gets a protected owner-only DACL. `--control` and `--ingress` keep their socket paths, and each endpoint is a byte-mode named pipe `\\.\pipe\noli-<sha256(path)>-<key>`. The listener writes a fresh random 128-bit key (32 lowercase hex digits) to a private key file at the endpoint path; clients read it, so other accounts can neither predict nor squat the name. Pipes are created with an explicit owner and owner-only DACL (`O:<user>D:P(A;;GA;;;<user>)`), first instance exclusive, remote clients rejected. Clients open with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and require the pipe object's owner, read with `GetSecurityInfo` on the handle, to be their own SID before sending anything; a server's process ID is never trusted. The helper dials Noli's Mesh ingress (and `<ingress>.context`) through the key files Noli publishes there. A listener holds its new key file open without delete sharing until the key is written, so a second helper starting on the same path finds it in use rather than stale; a key file is replaced only when it can be opened for deletion and its pipe no longer exists; the helper's own key file is removed on shutdown, unless a replacement has already published its own.

## Continuous integration

GitHub Actions runs on pull requests to `staging` and `main` and on pushes to them. It verifies Go tests, vet, helper build/version and Windows native IPC smoke on Ubuntu 22.04, Apple-silicon macOS 15, Intel macOS 15 and Windows Server 2022. Release-script tests and both mobile dry-run packages with publisher/consumer verification also run. No check against a real Noli host runs here: the composed smoke against Noli's Rust server is retired, because Noli 0.2 replaced that server, and Noli 0.1.x pins Mesh Core 0.1.0 and refuses the ingress preface Mesh Core writes since 0.2.0-rc.2. Old development-state upgrade qualification is intentionally absent: development data is wiped for the public release.

Go 1.27.1 (Intel: 1.26.9) and Python 3.14 are installed with setup actions; Android NDK r30/build-tools 36 are installed from SHA-256-verified archives by `install-android-tools.sh`; Xcode is supplied by macos-15. Linux installs OpenSSH. The tag-only VPN MTU gate uses Docker on Ubuntu, installing iproute2/iptables in its disposable container. Hosted macOS and Windows runners do not certify the minimum supported OS versions themselves; executable headers are still checked.

## Mobile C ABI

`bindings/c/noli_mesh.h` is the contract: opaque never-reused handles, `int32_t` status codes with static messages written into a caller buffer, library-allocated JSON released with `noli_mesh_string_free`, and no Go pointers across the boundary. The cgo preamble includes the header, so every build fails if an exported Go signature drifts from it. `noli_mesh_abi_version()` returns `NOLI_MESH_ABI_VERSION` (2); hosts refuse a mismatch. The initial ABI includes protected open, network/lifecycle/status-stream calls, terminal denial reporting and `noli_mesh_goroutine_count`. ABI 2 adds `noli_mesh_dial_forwarded`.

- **One Go runtime per app process.** The library contains a Go runtime and an embedded Tailscale node. Do not link libtailscale, TailscaleKit, a gomobile library or another Go c-archive/c-shared library next to it. At most one node is open per process; a second `noli_mesh_open` returns `NOLI_MESH_E_BUSY`. Every call leases its handle; `noli_mesh_close` stops admitting calls, stops the node, waits for calls in progress and only then frees the slot, and a closed `Node` refuses to write state, so a call that raced close cannot overwrite a reopened or reset directory. App extensions must not open the same state. iOS uses the c-archive and Android the c-shared library; gomobile bind is not used.
- **Data path.** Rust calls `noli_mesh_dial` directly and receives an owned, blocking, close-on-exec AF_UNIX socketpair descriptor (SO_NOSIGPIPE on Darwin), bridged to the pinned TLS stream after an accepted `CONNECT /v1/rpc`, as the desktop control `dial` bridges its socket. No port or path is bound. Swift and Kotlin are not in the data path. Copying is bounded (32 KiB); a stalled reader blocks the writer. EOF either way ends the stream (no half-close). Revoke on the server, forget, disconnect, reset and close make the descriptor read EOF. `noli_mesh_dial_forwarded` is the same dial with the same errors and descriptor, for a stream the app bridges to a loopback port any app can open (Go `Node.DialForwarded`). Its CONNECT carries `Noli-Forwarded: 1`; a server running 0.2.0-rc.8 or later puts `"forwarded": true` in its ingress preface, so its host application can refuse to grant anything on the phone's identity alone over that stream (Noli refuses its identity-only paths there). An older server ignores the mark without saying so. `noli_mesh_dial` carries the phone's identity, so use it only for the requests the app makes and reads itself (for Noli, the session, update and descriptor exchange). A dial the paired server refuses (HTTP 403 over TLS to its pinned key: it holds no grant for this phone, because it was revoked there) returns `NOLI_MESH_E_DENIED` (-14), which is terminal: stop redialling and ask the user to pair again. Servers answer 403 only for a missing grant and 503 while they are stopping, so an offline, stopping or unreachable server stays `NOLI_MESH_E_UNAVAILABLE` (-6). Closing the descriptor releases the core's stream and goroutines, even when the server has stopped reading and the bridge is blocked mid-write: a third goroutine waits for the socket's hangup flag (poll `POLLHUP`, plus `POLLRDHUP` on Linux/Android) without consuming data.
- **Protected state.** `noli_mesh_open` requires a `noli_mesh_key_protector`: `wrap`, `unwrap`, `count` and `prune` callbacks over the platform keystore, with an opaque `context`. There is no unprotected mobile open. Callbacks run on the calling thread during `noli_mesh_open`, `noli_mesh_reset` and `noli_mesh_discard_protected_state` only, never after `noli_mesh_close` returns, and must not call back into the library. `NOLI_MESH_E_KEY_LOCKED` (-10) and `NOLI_MESH_E_KEY_UNAVAILABLE` (-11) leave identity, pairings and streams unchanged. `NOLI_MESH_E_RESET_INCOMPLETE` (-13) means a reset committed and then hit a keystore failure; retry the reset. `NOLI_MESH_E_STATE_UNREADABLE` (-12) leaves the state for `noli_mesh_discard_protected_state`. Status `state_reset` names a replaced identity until `noli_mesh_acknowledge_state_reset`.
- **Sign-in.** `noli_mesh_enable` always starts with the saved enrolment and never asks an enrolled node to log in again; a node that needs sign-in gets an auth URL anyway. `noli_mesh_login` is accepted only in `needs_login`.
- **Process configuration.** `noli_mesh_open` removes ambient Tailscale credential and control-URL variables, points `TS_LOGS_DIR` at `<state>/tailscale/logs` (Tailscale aborts an Android app without a writable log-state directory; reset removes it with the rest of the node's state) and, when unset, `TMPDIR` at `<state>/tmp`.
- **Status stream, not polling.** A host thread loops on `noli_mesh_status_wait(handle, seq, NOLI_MESH_WAIT_FOREVER, &seq, &json, ...)`. It returns the full status JSON when it differs from snapshot `seq` (state, auth URL, error, peers, servers, pairings). Snapshots coalesce, so a slow reader gets the newest status and nothing queues. While nothing changes, no timer runs in the library; a pending pairing's expiry is the only self-timed change. The core detects changes centrally: `Node.mu` wakes waiters on every unlock, and a waiter only reports a snapshot whose encoding changed. Close wakes a waiter with `NOLI_MESH_E_HANDLE`.
- **Suspend and resume.** On background, `noli_mesh_suspend(handle, timeout_ms)` closes streams and pending pairings, stops the embedded node within the deadline and keeps identity, enrolment, pairings and the persisted "enabled" choice; status shows `suspended`. If stopping overruns, it continues, and resume, enable, reset and close wait for it, so two nodes never share the state directory. On foreground, `noli_mesh_resume` restarts an enabled node from the same state, non-interactively. Every new stream repeats the pinned TLS handshake, so a server whose key changed while the phone was away is refused. Two states are left running. In `needs_login`, Tailscale holds the pending registration key only in memory (`control/controlclient/direct.go`, `tryingNewKey`), so a fresh node would void a sign-in completed in the browser; the OS may freeze the node, and resume asks it to re-read the network. If that sign-in completes while the app is still suspended (approved, starting, online), the node is stopped instead of networking in the background. Tailscale has already saved the new node key (`ipn/ipnlocal` writes prefs before the state machine advances), and resume brings it online without a new sign-in. The suspend deadline also bounds waiting for another lifecycle call and for an earlier suspend's unfinished stop. `policy_requires_logs` is terminal for its run. Nothing keeps sockets alive in the background, and nothing needs a background mode, Network Extension, VPN profile or route/DNS change.
- **Network change hooks.** `noli_mesh_set_network` takes the platform's network report and, while the node runs, injects a link change into its network monitor. On Android, Go cannot enumerate interfaces (SDK 30+). Package initialization registers `netmon.RegisterInterfaceGetter` before any node can start. The getter serves only the app's report (complete `java.net.NetworkInterface` list) and fails until the first report; enable and resume return `NOLI_MESH_E_STATE` until then. The default network's LinkProperties feed `netmon.UpdateLastKnownDefaultRouteInterface` and `UpdateLastKnownDefaultGateway`. On iOS (as on desktops) the report is `{}`: each NWPathMonitor update makes the running node re-read interfaces and the routing table, which an app without a packet tunnel can trust. The Darwin `UpdateLastKnownDefaultRouteInterface` override is deliberately not used. In v1.102.5 it ignores `""`, so a lost default route could never clear it, and `OSDefaultRoute` would keep reporting the old interface while it stays up with an address. Interfaces, a default interface or a gateway are refused on iOS. Report publication and the choice of run to kick are serialized with run start-up, and one report's interfaces and route are published together, so a starting node never misses a report and concurrent reports never mix. No interface is invented: an empty report means no network. No `VpnService`, VPN permission, TUN or route changes are involved. Desktop builds never call these, so macOS and Linux behaviour is unchanged.
- **Pin-and-test.** tsnet keeps its monitor private. The only path to `Monitor.InjectEvent` is `tsnet.Server.Sys().NetMon`, and Tailscale documents `Sys()` as "not a stable API" (`tsnet/tsnet.go`, `Sys`). Android's monitor otherwise polls every 10 minutes (`net/netmon/polling.go`). `TestPinnedTailscaleNetworkHooks` runs a real embedded node (unreachable control, no enrolment) and fails on any `tailscale.com` other than v1.102.5. It shows three things: the node's own monitor reads the app's interface list from its first read; a changed list is not noticed without the kick (negative control); `SetNetwork`'s kick delivers the change to the monitor's subscribers as an interface-address change within milliseconds. Rule: every Tailscale bump re-reads `tsnet.Server.Sys`, `tsd.System.NetMon` and `net/netmon`, then reruns this test and the Android Wi-Fi/cellular roaming device check before the pin moves. If upstream removes this path without a replacement, that is a release blocker, not a fallback to 10-minute polling. Upstream request (drafted below; filing awaits the owner):

  > **tsnet: public hook to signal a network change (for Android/iOS apps embedding tsnet without a VPN)**
  >
  > Apps that embed `tsnet` in-process on Android cannot let netmon discover network changes. `net.Interfaces` is denied on SDK 30+, so apps install `netmon.RegisterInterfaceGetter` and `UpdateLastKnownDefaultRouteInterface`/`Gateway`. The Android monitor polls only every 10 minutes (`net/netmon/polling.go`, "We'll have Android notify the link monitor"). The Tailscale Android app calls `Monitor.InjectEvent()` itself. A `tsnet.Server` keeps its monitor private, though, and the only route is `Server.Sys().NetMon.Get().InjectEvent()`, while `Sys()` is documented as "not a stable API". Could tsnet expose a supported method, for example `(*Server).NetworkChanged()` (inject a link-change event) or a `Server.NetMon` option, so embedders can report Wi-Fi/cellular transitions without depending on `Sys()`? Separately, the Darwin `UpdateLastKnownDefaultRouteInterface` ignores `""`, so an NWPathMonitor-driven override cannot be cleared when the path is lost; a clear operation would let in-app embedders use it safely.

```sh
scripts/mobile/build-ios.sh       # build/mobile/ios/NoliMesh.xcframework (ios-arm64, ios-arm64-simulator); needs Xcode
scripts/mobile/build-android.sh   # build/mobile/android/noli-mesh.aar + jniLibs/{arm64-v8a,x86_64}/libnolimesh.so; needs NDK 30, build-tools 36
scripts/mobile/check-16k-controls.sh  # the 16 KiB gate rejects a 4 KiB library and a misaligned AAR, accepts aligned ones
```

Both run `scripts/mobile/check-symbols.sh`, which fails unless the library's global C functions are exactly the header's `noli_mesh_*` functions (plus Go's cgo runtime entry points in the static archive) and the binary contains no SSH client, SSH host, desktop IPC or Tailscale SSH code. The Android library exports only `noli_mesh_*` through a linker version script, and `scripts/mobile/check-16k.sh` fails unless every `PT_LOAD` segment is aligned to at least 16 KiB (`llvm-readelf -lW`) and the AAR passes `zipalign -c -P 16 4`. `go test ./bindings/c` builds a host c-archive, checks its exports against the header, runs a C harness that calls every export (argument errors, offline errors, double close, stale handles, buffer truncation, reset, reopen, platform network reports built from the host's real `getifaddrs`, the status stream including a close-woken forever wait, suspend/resume) and checks the iOS/Android `go list -deps` graph. Set `NOLI_MESH_ABI_LIVE=1` to also enable against Tailscale's control plane up to `needs_login`, sign in again and reset; it never completes a login. Tagged releases publish these libraries (below).

## Tagged packages

**Publish through CI, not a local upload.** Push a semver tag (`v0.1.0`, including semver prerelease/build-metadata forms). The release workflow validates the tag, runs CI and the VPN MTU gate, builds all seven targets, revalidates every package, uploads a draft release's assets, downloads and byte-compares them, then publishes the GitHub Release. Only the publisher job has `contents: write`; all others use `contents: read`. No Apple credentials or external secret is required. Post-publication native desktop smokes and mobile consumer verification download public release assets.

Public download base (version excludes the `v`):

```text
https://github.com/MelonSmasher/noli-mesh-core/releases/download/v<version>/
```

Assets: `manifest.json`, plus each pair below:

- `manifest-darwin-arm64.json`, `noli-mesh-darwin-arm64.tar.gz`
- `manifest-darwin-amd64.json`, `noli-mesh-darwin-amd64.tar.gz`
- `manifest-linux-amd64.json`, `noli-mesh-linux-amd64.tar.gz`
- `manifest-linux-arm64.json`, `noli-mesh-linux-arm64.tar.gz`
- `manifest-windows-amd64.json`, `noli-mesh-windows-amd64.tar.gz`
- `manifest-windows-arm64.json`, `noli-mesh-windows-arm64.tar.gz` (from 0.2.1)
- `manifest-ios.json`, `noli-mesh-ios.tar.gz`
- `manifest-android.json`, `noli-mesh-android.tar.gz`

`manifest.json` has exactly `schema_version: 1`, `version`, `tag`, `source_commit`, `contracts` (`desktop_ipc: 4`, `mesh_wire: 1`, `state: 2`, `mobile_c_abi: 2`; 0.2.0-rc.9 and earlier published `mobile_c_abi: 1`, 0.2.0-rc.2 to rc.7 `desktop_ipc: 3`, 0.2.0-rc.1 `desktop_ipc: 2`, 0.1.0 `desktop_ipc: 1`, `state: 1`) and `artifacts` containing every target's manifest. The manifest schema and asset names are unchanged.

### Desktop helpers

Each desktop target records archive/executable SHA-256 and size, SBOM hash, notice inventory, actual Go/native compiler evidence and build flags. Desktop target contracts keep `mobile_c_abi: null`: desktop archives contain no mobile library. Each archive contains `noli-mesh` (`noli-mesh.exe` for the Windows targets; mode 0755), the extracted source `LICENSE`, actual linked-module and Go toolchain texts under `notices/`, and `sbom.spdx.json` (SPDX 2.3). The SBOM records linked module versions and authenticated Go `h1` evidence, not fabricated archive checksums or guessed SPDX license identifiers. Archive metadata and SBOM timestamps are normalized; byte-for-byte source rebuilds still require equivalent Go/C toolchains, target options and compression implementation. Desktop helpers declare no mobile ABI.

**Minimum macOS: darwin-amd64 12.0, darwin-arm64 13.0.** Each is the oldest macOS the target's Go toolchain supports. `MACOS_MINIMUM` in `scripts/release/build.py` is the only declaration. The build passes it to clang as `MACOSX_DEPLOYMENT_TARGET` and publishes it as the darwin manifest's `minimum`. The builder, the publisher and the registry smoke all check that the executable's Mach-O `LC_BUILD_VERSION` names that version, for the right architecture. Linux manifests have no `minimum`. Hosted Intel verification runs on macos-15-intel; it validates the declared minimum in the executable, not by running macOS 12.

**Minimum Windows: windows-amd64 and windows-arm64 10.0, that is Windows 10 or Windows Server 2016.** Go 1.21 and later require it, and the helper calls no newer Windows API without a fallback. `WINDOWS_MINIMUM` in `scripts/release/build.py` is the only declaration, published as each Windows manifest's `minimum`. Go 1.27 writes 10.0 as the PE subsystem (and operating system) version, which the loader enforces; the builder, the publisher and the registry smoke check that header, the PE32+ console executable kind for the target's machine and the archive name `noli-mesh.exe`. Because the build cross-compiles, it checks the stamped version in the bytes instead of running `--version`; the release smoke runs it on windows-2022 and windows-11-arm.

Noli builds should lock **exact version, source commit, target, trusted archive/executable hashes and required contract versions** before staging. Reject mismatches, corruption and missing files; do not select `latest`, a different version or an implicit source fallback. Stage the notices/SBOM with the helper. Only verified cached bytes are suitable for offline reuse. The consumer owns the trusted pins; the release manifest alone is not an independent trust root.

### Mobile packages

| Package | Targets | Format | Minimum OS | Toolchain |
| --- | --- | --- | --- | --- |
| `noli-mesh-ios.tar.gz` | `ios-arm64`, `ios-arm64-simulator` | static `NoliMesh.xcframework` (Go `c-archive`, `xcodebuild -create-xcframework`) | iOS 17.0 | the runner's Xcode and SDKs, recorded |
| `noli-mesh-android.tar.gz` | `android-arm64-v8a`, `android-x86_64` | `noli-mesh.aar` with `jni/<abi>/libnolimesh.so` (Go `c-shared`) | `minSdk` 26 | NDK 30.0.16248370 (r30), build-tools 36.0.0 |

**Minimum OS: consumers must target iOS 17.0 or later and Android API 26 (`minSdk` 26) or later.** Older OS versions are not qualified. `MINIMUM` in `scripts/release/mobile.py` is the only declaration: the build scripts read it (`mobile.py minimum ios|android`), the libraries are compiled for it (clang `-target arm64-apple-ios17.0[-simulator]`, the NDK `*-linux-android26-clang` compilers and the AAR's `uses-sdk`), the gates check every object against it, the publisher refuses a manifest that differs from it, and each manifest publishes it once as `minimum`. Raising or lowering it is a deliberate release decision.

Android ships as an **AAR**, not a bare `jniLibs` zip: Gradle consumes it directly (`implementation files(...)`), it carries the `minSdk` in its manifest, and its `.so` entries are stored uncompressed at 16 KiB offsets so `zipalign -c -P 16` can gate it. The AAR has no Java/Kotlin code; the app's JNI shim compiles against `noli_mesh.h` from the same archive. Neither platform uses gomobile. The libraries are **unsigned**; iOS code signing happens in the app build (a free Personal Team locally until a paid account exists) and no core job needs Apple credentials.

Each archive contains the package, `noli_mesh.h`, the source `LICENSE`, the linked Go modules' and Go toolchain's notice texts under `notices/`, and `sbom.spdx.json` (SPDX 2.3). Notices and SBOM come from the module information embedded in the built library itself (`go version -m` cannot read a c-archive), cross-checked against the target's `go list -deps` graph. The platform manifest (`kind: "mobile"`) records:

- `contracts`: `mobile_c_abi` (the header's), `mesh_wire`, `state`; `desktop_ipc: null`.
- `minimum`: the declared minimum OS (`"17.0"` for iOS, `26` for Android). Every iOS object's `LC_BUILD_VERSION` minimum and the AAR's `uses-sdk` must equal it.
- `slices`: per target, the library's SHA-256 and size, Go build settings and `app_contribution_bytes` (iOS: stripped size added to a dead-stripped test app that references every export, so it tracks what an app pays; Android: the `.so` size, stored uncompressed in the APK). Compare these across releases.
- `toolchain`: Go; Xcode version/build, `iphoneos`/`iphonesimulator` SDK versions and clang; or NDK revision/release, clang and build-tools.
- `tailscale`: the linked `tailscale.com` version and the result of `TestPinnedTailscaleNetworkHooks` run on the build host. Both releases and dry runs require `pass`.
- `gates`: iOS `symbols`, `link`; Android `symbols`, `page_size_16k`, `zipalign_p16`. A gate that fails stops the build, so a published manifest only ever says `pass`.
- `link`: `single_go_runtime: true` with the rule: **an app links exactly one Go runtime**, so no libtailscale, TailscaleKit, gomobile or other Go library may sit next to this one. iOS apps also link `CoreFoundation`, `Security` and `-lresolv`.
- `files`: SHA-256 and size of every file in the archive, plus `header`, `license`, `sbom` and `notices`.

Before upload, `publish.py` re-derives what it can from the bytes: slice identity (Mach-O `LC_BUILD_VERSION` platform 2 or 7 and minimum OS of every object; ELF machine), 16 KiB `PT_LOAD` alignment and AAR entry offsets, the XCFramework `Info.plist` and headers, the packaged header's ABI against the source header, the declared `minimum` against `MINIMUM`, and every file hash. Branch pipelines build both packages as a **dry run** (version `0.0.0-dry-run`, `tag: null`), then `publish:dry-run` runs the same publisher checks and prints the upload plan without network access, and the reference consumer pins, verifies and extracts them (`qualify:ios-consumer-dry-run` also links the XCFramework). A dry-run manifest has no tag, so the publisher refuses it.

#### Consumer contract (noli-mobile)

A consumer pins one release with a lock like this (`scripts/release/mobile_consumer.py pin` prints it after downloading and verifying everything it pins):

```json
{
  "schema_version": 1,
  "registry": "https://github.com/MelonSmasher/noli-mesh-core/releases/download/v0.2.0",
  "version": "0.2.0",
  "tag": "v0.2.0",
  "source_commit": "<40-hex commit of the tag>",
  "mobile_c_abi": 2,
  "platforms": {
    "ios": {
      "manifest": {"filename": "manifest-ios.json", "sha256": "<64 hex>", "size": 19917},
      "archive": {"filename": "noli-mesh-ios.tar.gz", "sha256": "<64 hex>", "size": 30639929},
      "targets": ["ios-arm64", "ios-arm64-simulator"]
    },
    "android": {
      "manifest": {"filename": "manifest-android.json", "sha256": "<64 hex>", "size": 18861},
      "archive": {"filename": "noli-mesh-android.tar.gz", "sha256": "<64 hex>", "size": 16015280},
      "targets": ["android-arm64-v8a", "android-x86_64"]
    }
  }
}
```

The lock is the trust root; the manifest's SHA-256 pins every file hash inside it. A consumer must, before staging anything into an app build:

1. Download `manifest-<platform>.json` and `noli-mesh-<platform>.tar.gz` from the locked public GitHub Release URL, bounded by pinned sizes. Downloads follow GitHub asset redirects without credentials. The lock field `registry` now means the GitHub Release download base, not a package registry.
2. Reject unless both files match the pinned SHA-256 and size, the manifest's version, tag, source commit, `target` and `contracts.mobile_c_abi` equal the lock's, its `slices` are exactly the locked targets, and the archive matches the manifest.
3. Unpack only regular files with safe relative paths, and reject unless the files are exactly the manifest's inventory with matching hashes, `noli_mesh.h` declares the locked `NOLI_MESH_ABI_VERSION`, and each slice library is the right one (iOS: the XCFramework lists exactly the two slices and each archive's objects are arm64 for platform 2/7 with the manifest's `minimum`; Android: the AAR's `.so` entries are stored, start on 16 KiB boundaries, CRCs match, ELF machine and `PT_LOAD` alignment are right, and its `uses-sdk` is the manifest's `minimum`).
4. Refuse the package when the app's iOS deployment target or Android `minSdk` is below the manifest's `minimum`. Raise the app instead; a manifest override would not make the library safe on an older OS.
5. Publish only after full verification, and atomically: write each verified package once to an immutable directory named by its archive SHA-256, and switch the path the build uses to it with an atomic exchange (`renamex_np(RENAME_SWAP)` on macOS, `renameat2(RENAME_EXCHANGE)` on Linux). A concurrent build then sees the old or the new complete package, never a missing or partial one, and a failure leaves the previous package in place. Do not delete a directory the path may still point to. Cache verified bytes by SHA-256 and re-verify on reuse: a corrupt cache entry is an error, not a cue to use something else. Offline builds may use only verified cache entries.
6. Never fall back to another version, `latest`, a different target or a source build. A core contributor may build from pinned source only through an explicit, separate option.

`mobile_consumer.py fetch LOCK PLATFORM DEST [--cache DIR] [--offline] [--link-check] [--app-minimum VERSION]` implements these steps (standard library only). DEST becomes a symlink to `.<name>.versions/<archive SHA-256>/`; on macOS a plain rename over a symlink makes concurrent opens through it fail transiently with `EINVAL`, so the switch uses the exchange and retires the old link until the next fetch. A build reading many files should resolve DEST once for a consistent view across a switch. `scripts/release/mobile_test.py` defines the rejections (wrong `mobile_c_abi`, wrong or missing slice, corrupt XCFramework, corrupt or misaligned AAR, 4 KiB library, declared minimum that differs from the libraries or the source, app below the minimum, corrupt download or cache, missing file, dry run presented as a release) and the switch behaviour (failed switch keeps the old package, concurrent readers never see a missing or mixed package, a changed version directory is not reused, an unmanaged DEST is not overwritten). noli-mobile implements its own installer against this contract and its own lock; it does not check out or copy this repository. Updating the lock is a deliberate pin update after the new release has been tested.

### Publication and integrity

Public downloads require no credentials. Publication uses only `GITHUB_TOKEN` through `gh release`. The publisher preflights existing assets and refuses differing bytes before uploading; byte-identical complete releases and partial drafts can be safely retried without replacing any asset. Consumers must retain independent trusted SHA-256 pins, verify every downloaded/cached byte, refuse mismatched contracts/source/targets and never select `latest` or silently rebuild from source.
