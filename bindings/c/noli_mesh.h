/*
 * Noli Mesh Core mobile C ABI (contract `mobile_c_abi` 2).
 *
 * A controller-only Noli mesh node for iOS (static c-archive) and Android
 * (c-shared library). The node can enrol, discover on request, pair outward and
 * dial already-paired Noli servers. It never listens on the mesh port, so it
 * accepts no pairing, RPC, context or SSH connections, and runs no background
 * discovery. There are no SSH, LocalAPI, arbitrary-address or generic-dial
 * entry points.
 *
 * ONE GO RUNTIME PER PROCESS. This library contains a Go runtime and an
 * embedded Tailscale node. An app must not link libtailscale, TailscaleKit, a
 * gomobile library or any other Go c-archive/c-shared library next to it, and
 * at most one node is open per process (a second noli_mesh_open returns
 * NOLI_MESH_E_BUSY, also while a close is still in progress). App extensions
 * must not open the same state directory.
 *
 * Conventions
 * - Every call except noli_mesh_abi_version, noli_mesh_goroutine_count and
 *   noli_mesh_string_free may block (disk, the embedded node, or the network)
 *   and must be made off the UI/JS thread. Calls are safe from any thread,
 *   concurrently.
 * - Fallible calls return NOLI_MESH_OK (0) or a negative NOLI_MESH_E_* code.
 *   When `err` is non-NULL and `err_len` > 0, a NUL-terminated static English
 *   message is written there (truncated to fit), or an empty string on
 *   success. Messages never carry keys, tokens, peer addresses or paths; show
 *   them, but branch only on the code.
 * - Input strings are NUL-terminated UTF-8, borrowed for the call only.
 * - Output JSON strings (`*out_json`) are allocated by the library, owned by
 *   the caller and must be released with noli_mesh_string_free (never free()).
 *   On error `*out_json` is set to NULL. No pointer into Go memory is ever
 *   returned and no caller pointer is retained after a call returns.
 * - Handles are opaque, never 0 and never reused within a process. Once
 *   noli_mesh_close starts, every new call with that handle returns
 *   NOLI_MESH_E_HANDLE, including a second close; a call already in progress
 *   either completes or fails with NOLI_MESH_E_HANDLE, and never writes state
 *   after the close.
 *
 * App lifecycle (both platforms)
 * 1. noli_mesh_open; on Android, noli_mesh_set_network with the current
 *    network before the first enable.
 * 2. A status thread loops on noli_mesh_status_wait (no polling).
 * 3. Platform network callbacks call noli_mesh_set_network on every change.
 * 4. Background: noli_mesh_suspend within the OS's background allowance.
 *    Foreground: noli_mesh_resume. Cold start: noli_mesh_enable when status
 *    `enabled` is true.
 * Nothing in the library keeps sockets alive in the background or needs a
 * VPN, packet tunnel, route/DNS change or background mode.
 *
 * Identifiers: `instance_id` is a paired server's application identity (64
 * lowercase hex, SHA-256 of its public key) from status `servers[]`.
 * `peer_id` is a tailnet node id from status `peers[]`. `request_id` is a
 * pairing transaction id (64 lowercase hex) from noli_mesh_pair_start.
 */
#ifndef NOLI_MESH_H
#define NOLI_MESH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NOLI_MESH_ABI_VERSION 2u

/* noli_mesh_status_wait timeout: wait until the status changes or the handle
 * closes, with no timer in the library. */
#define NOLI_MESH_WAIT_FOREVER 0xFFFFFFFFu

typedef uint64_t noli_mesh_handle;

#define NOLI_MESH_OK 0
/* NULL or malformed argument; an output pointer is missing. */
#define NOLI_MESH_E_INVALID_ARGUMENT (-1)
/* Unknown or closed handle. */
#define NOLI_MESH_E_HANDLE (-2)
/* A node is already open in this process, or the state directory is locked. */
#define NOLI_MESH_E_BUSY (-3)
/* Not valid now: offline/not connected, closing, login not needed, pairing
 * not active or not yet approved, peer not discovered, pairing limit. */
#define NOLI_MESH_E_STATE (-4)
/* No outgoing pairing with this server (never paired, or forgotten/reset). */
#define NOLI_MESH_E_NOT_PAIRED (-5)
/* Peer unreachable, offline, stopping, changed key, or timed out. Retrying
 * later may succeed; a changed key needs re-pairing. A peer that refuses this
 * phone is NOLI_MESH_E_DENIED, never this code. */
#define NOLI_MESH_E_UNAVAILABLE (-6)
/* Refused by the controller-only boundary (for example state that holds
 * incoming controller grants). */
#define NOLI_MESH_E_UNSUPPORTED (-7)
/* Mesh state could not be read or persisted. */
#define NOLI_MESH_E_STORAGE (-8)
/* Unexpected internal failure (including a recovered Go panic). */
#define NOLI_MESH_E_INTERNAL (-9)
/* The platform key exists but is locked (device locked, authentication
 * needed). No identity, pairing or stream changed; retry after unlock. */
#define NOLI_MESH_E_KEY_LOCKED (-10)
/* The platform keystore failed or returned an unusable result. No identity,
 * pairing or stream changed; retry later. */
#define NOLI_MESH_E_KEY_UNAVAILABLE (-11)
/* Stored state exists but fails authentication or validation. It is never
 * repaired silently: offer noli_mesh_discard_protected_state, which ends in a
 * new identity that must pair again. */
#define NOLI_MESH_E_STATE_UNREADABLE (-12)
/* noli_mesh_reset committed: the identity is replaced, every pairing removed
 * and every stream closed, but the keystore failed before the reset could
 * finish (the old platform key is not yet deleted). The node stays offline;
 * retry noli_mesh_reset (after unlock), or the next noli_mesh_open finishes
 * it. */
#define NOLI_MESH_E_RESET_INCOMPLETE (-13)
/* The paired server answered over TLS to its pinned key and refused this
 * phone (HTTP 403 to CONNECT): it holds no grant for this phone's key, because
 * it was revoked there (`noli-server mesh revoke`, or the desktop app) or the
 * server lost it. Terminal: retrying cannot succeed. Stop reconnecting to
 * this server and tell the user to pair with it again; this phone keeps its
 * own pin until noli_mesh_forget. Only the server's own answer yields this
 * code: an offline, stopping or unreachable server is
 * NOLI_MESH_E_UNAVAILABLE. */
#define NOLI_MESH_E_DENIED (-14)

/*
 * Protected state.
 *
 * All state (the Noli Ed25519 identity, pins, and the embedded Tailscale
 * node's machine and node keys) is encrypted on disk by the core with
 * XChaCha20-Poly1305 under a random 32-byte data key. The host wraps that
 * data key with a platform key that never leaves the keystore: iOS Keychain or
 * Secure Enclave with a device-only, non-synchronizing accessibility class;
 * Android Keystore. The wrapped key is stored by the core inside the state
 * directory. While a node is open, the data key and the plaintext identity and
 * Tailscale keys are in this process's memory: hardware wrapping protects
 * them at rest, it does not make them hardware-resident. No secret crosses to
 * JavaScript; only the native host implements these callbacks.
 *
 * A generation is 32 lowercase hex characters naming one platform wrapping
 * key. One protector namespace backs exactly one state directory.
 *
 * Callbacks run synchronously on the thread that called noli_mesh_open,
 * noli_mesh_reset or noli_mesh_discard_protected_state, only during that call,
 * and never after noli_mesh_close returns. They must not call any noli_mesh_*
 * function. Input buffers are borrowed for the call; never retain them.
 * Return one of the NOLI_MESH_KEY_* results; anything else counts as
 * NOLI_MESH_KEY_UNAVAILABLE. Return NOLI_MESH_KEY_MISSING only when the
 * platform key definitively does not exist or rejects the wrapped bytes
 * (deleted, invalidated, orphaned by a signing-team or app ID prefix change):
 * the core then discards the undecryptable state and creates a new identity.
 */
#define NOLI_MESH_KEY_OK 0
#define NOLI_MESH_KEY_LOCKED 1
#define NOLI_MESH_KEY_MISSING 2
#define NOLI_MESH_KEY_UNAVAILABLE 3

/* Size of a data key, and the capacity offered for a wrapped key. */
#define NOLI_MESH_DATA_KEY_LEN 32u
#define NOLI_MESH_WRAPPED_KEY_MAX 4096u

typedef struct noli_mesh_key_protector {
	/* Opaque host pointer passed to every callback. Must stay valid until
	 * noli_mesh_close (or the discard call) returns. */
	void *context;
	/* Encrypts `data_key` (NOLI_MESH_DATA_KEY_LEN bytes) under the platform key
	 * of `generation`, creating that key first if it does not exist. Writes at
	 * most `out_capacity` bytes to `out` and their count to `*out_len`. */
	int32_t (*wrap)(void *context, const char *generation, const uint8_t *data_key, size_t data_key_len,
	                uint8_t *out, size_t out_capacity, size_t *out_len);
	/* Decrypts `wrapped` with the platform key of `generation` into `out`
	 * (capacity NOLI_MESH_DATA_KEY_LEN) and writes the length to `*out_len`. */
	int32_t (*unwrap)(void *context, const char *generation, const uint8_t *wrapped, size_t wrapped_len,
	                  uint8_t *out, size_t out_capacity, size_t *out_len);
	/* Writes to `*out_count` how many platform keys of this namespace exist
	 * other than `except` (all keys when `except` is ""), changing nothing.
	 * The core uses it to detect keys that survived a reinstall before it
	 * records that reset durably. */
	int32_t (*count)(void *context, const char *except, uint32_t *out_count);
	/* Deletes every platform key of this namespace except `keep` (every key
	 * when `keep` is ""), writing how many were deleted to `*out_removed`.
	 * Absent keys are not an error. The core prunes only after the state that
	 * needs `keep` is durable on disk. */
	int32_t (*prune)(void *context, const char *keep, uint32_t *out_removed);
} noli_mesh_key_protector;

/* Returns NOLI_MESH_ABI_VERSION of the linked library. Hosts must refuse to
 * run when it differs from the header they were built against. Never blocks. */
uint32_t noli_mesh_abi_version(void);

/* Returns how many goroutines this library's Go runtime is running (the
 * whole process's, since it is the only Go runtime), for leak checks in
 * debug builds and tests: a node that is opened and closed repeatedly must
 * return to the same count. Not a status signal; release apps need not call
 * it. Needs no handle and never blocks. */
uint32_t noli_mesh_goroutine_count(void);

/* Opens the controller-only node stored in `state_dir` (absolute path; created
 * mode 0700 if missing; must be owned by this user and not group/world
 * accessible; on Android under noBackupFilesDir, on iOS excluded from backup)
 * with its state protected by `protector` (required; the struct is copied, its
 * `context` is kept), and writes a new handle to `*out_handle`. `name` is the display
 * name offered to servers when pairing (control characters removed, at most
 * 80 characters; empty means "Noli"). The node starts disconnected. Opening
 * removes ambient Tailscale credential/control-URL environment variables from
 * the process and points Tailscale's log-state directory inside `state_dir`.
 * State that holds incoming controller grants is refused
 * (NOLI_MESH_E_UNSUPPORTED). */
/* A locked or failing keystore returns NOLI_MESH_E_KEY_LOCKED or
 * NOLI_MESH_E_KEY_UNAVAILABLE and changes nothing. A new identity replaces the
 * state, reported in status `state_reset`, when keys exist without state
 * (reinstall: iOS can keep Keychain items after the app is deleted), when the
 * state's key is missing (signing-team change, restore onto another device),
 * or when plaintext state from an unprotected build is found. */
int32_t noli_mesh_open(const char *state_dir, const char *name, const noli_mesh_key_protector *protector,
                       noli_mesh_handle *out_handle, char *err, size_t err_len);

/* Stops the node, closes every stream (dialled descriptors read EOF), waits
 * for every call already in progress on this handle to return, releases the
 * state lock and invalidates the handle. Calls in progress are cut short by
 * the stop (a dial or wait does not run to its timeout). Only then can a node
 * be opened again. Persisted enrolment and pairings are kept. */
int32_t noli_mesh_close(noli_mesh_handle handle, char *err, size_t err_len);

/* Turns the mesh on and connects using the saved enrolment; persists "enabled"
 * so hosts call it again on the next cold start. Never requests a new sign-in
 * for an enrolled node. Returns once start-up is under way; follow `state`
 * with noli_mesh_status_wait. A node that is not enrolled reaches
 * `needs_login` with an `auth_url` for the system browser. On Android it
 * returns NOLI_MESH_E_STATE until noli_mesh_set_network reported the
 * network. */
int32_t noli_mesh_enable(noli_mesh_handle handle, char *err, size_t err_len);

/* Requests a fresh interactive sign-in. Only valid while status `state` is
 * `needs_login` (otherwise NOLI_MESH_E_STATE); use it when the user asks to
 * sign in again, for example after an auth URL expired. */
int32_t noli_mesh_login(noli_mesh_handle handle, char *err, size_t err_len);

/* Turns the mesh off and persists that choice. Closes every stream and pending
 * pairing. Enrolment and pairings are kept. */
int32_t noli_mesh_disconnect(noli_mesh_handle handle, char *err, size_t err_len);

/* Log out and reset: replaces this phone's application identity under a new
 * key generation, deletes the previous platform key, removes every pairing and
 * the embedded node's enrolment, keys and log state, then makes a bounded
 * best-effort provider logout. A locked keystore before the new key exists
 * fails with nothing changed (NOLI_MESH_E_KEY_LOCKED); a keystore failure
 * after the commit returns NOLI_MESH_E_RESET_INCOMPLETE. Every stream closes. Servers keep their
 * (now unusable) grant until revoked there. An interrupted reset completes on
 * the next open, before any networking. */
int32_t noli_mesh_reset(noli_mesh_handle handle, char *err, size_t err_len);

/* Writes the node status as a JSON object to `*out_json`. Does not touch the
 * network. Fields: enabled (bool), state ("disabled" | "starting" |
 * "needs_login" | "needs_approval" | "online" | "suspended" | "error" |
 * "policy_requires_logs": the tailnet requires network flow logs, which this
 * node refuses; `error` explains), auth_url (string or
 * null, an https://login.tailscale.com/ or controlplane.tailscale.com URL),
 * error (string or null), instance_id, name, peers [{peer_id, instance_id,
 * name, online, paired}], servers [{instance_id, peer_id, name}],
 * controllers (always []), pairings [{request_id, peer_id, instance_id, name,
 * direction ("outgoing"), code, state ("pending" | "approved" | "complete" |
 * "rejected" | "expired" | "error"), expires_ms, error}], context_api (0),
 * state_reset (absent, or why a new identity replaced the stored one:
 * "protected_key_without_state" | "protected_key_missing" |
 * "unprotected_state_discarded"; shown until noli_mesh_acknowledge_state_reset).
 * `online` in state means the embedded node reached control; it does not mean
 * a paired server is reachable yet (see noli_mesh_wait_ready). `suspended`
 * means noli_mesh_suspend stopped an enabled node; noli_mesh_resume
 * restarts it. */
int32_t noli_mesh_status(noli_mesh_handle handle, char **out_json, char *err, size_t err_len);

/* The status event stream. Blocks until the status differs from the snapshot
 * numbered `after_seq` (0 returns the current status at once), then writes it
 * as noli_mesh_status JSON to `*out_json` and its number to `*out_seq`.
 * Covers state, auth URL, error, enabled, peers, servers and pairings.
 * Snapshots coalesce: a slow reader gets the newest status, never a backlog,
 * so memory and wakeups are bounded. Loop on one dedicated thread:
 *   seq = 0; for (;;) { rc = noli_mesh_status_wait(h, seq, NOLI_MESH_WAIT_FOREVER, &seq, &json, ...); ... }
 * `timeout_ms` is at most 60000, or NOLI_MESH_WAIT_FOREVER; with it no timer
 * runs in the library while nothing changes (a pending pairing's expiry is
 * the only self-timed change). Returns NOLI_MESH_E_UNAVAILABLE on timeout
 * (`*out_seq` = `after_seq`, `*out_json` NULL) and NOLI_MESH_E_HANDLE once
 * the handle is closed, which also wakes a waiting call. */
int32_t noli_mesh_status_wait(noli_mesh_handle handle, uint64_t after_seq, uint32_t timeout_ms, uint64_t *out_seq, char **out_json, char *err, size_t err_len);

/* Reports the device network from the platform's callbacks, then makes a
 * running node re-read it now (rebinding when the default path changed),
 * instead of Android's 10-minute netmon poll. Call on every change; the
 * report applies to the whole process. `network_json` (at most 256 KiB):
 *   {"interfaces": [{"name": "wlan0", "index": 30, "mtu": 1500, "up": true,
 *     "broadcast": true, "loopback": false, "point_to_point": false,
 *     "multicast": true, "addrs": ["192.168.1.5/24", "2001:db8::5/64"]}],
 *    "default_interface": "wlan0", "gateway": "192.168.1.1"}
 * Android: `interfaces` is required and complete (every interface from
 * java.net.NetworkInterface, addresses with prefix length and without a
 * zone; [] when there is none; `mtu` as reported, 0 to 2147483647, for
 * example 65536 on `lo`); `default_interface` and `gateway` come from
 * the default network's LinkProperties ("" when there is no default network
 * or no gateway, for example cellular); `default_interface` must be in the
 * list. iOS (and every other platform): send {} on each NWPathMonitor
 * update. iOS enumerates interfaces and reads the routing table itself; the
 * call makes a running node re-read them now. Interfaces, a default
 * interface or a gateway are refused there: the pinned Darwin default-route
 * override cannot be cleared once set, so a lost path would leave it stale. Never report an interface that does not exist: an
 * honest empty report keeps offline detection and roaming correct.
 * Malformed or inapplicable reports return NOLI_MESH_E_INVALID_ARGUMENT and
 * change nothing. Never needs VPN permission. */
int32_t noli_mesh_set_network(noli_mesh_handle handle, const char *network_json, char *err, size_t err_len);

/* For the app entering the background (call within the background task).
 * Closes every stream (descriptors read EOF) and pending pairing, then stops
 * the embedded node, waiting at most `timeout_ms` (<= 60000). Persisted
 * enrolment, pairings, identity and the "enabled" choice are kept; state
 * becomes `suspended`. Returns NOLI_MESH_E_UNAVAILABLE if stopping did not
 * finish in time, including while another lifecycle call holds the node or
 * an earlier suspend's stop is still running: stopping continues, and resume,
 * enable, reset or close wait for it. Exceptions, left as they are:
 * `needs_login` (browser sign-in under way), because the pending sign-in
 * exists only in the node's memory and a new node would need a new sign-in
 * (the OS may freeze it), and `policy_requires_logs`, which is terminal for
 * its run. If the sign-in completes while still suspended, the node is
 * stopped with its new enrolment saved and state becomes `suspended`; only
 * resume brings it online. */
int32_t noli_mesh_suspend(noli_mesh_handle handle, uint32_t timeout_ms, char *err, size_t err_len);

/* For the app returning to the foreground. An enabled node stopped by
 * suspend restarts from the same state without interactive sign-in and
 * re-reads its sign-in state (follow it with noli_mesh_status_wait: a sign-in
 * completed in the browser shows `online` or `needs_approval`); every new
 * stream re-verifies the server's pinned key. A node left running is told to
 * re-read the network. A disabled node stays disabled. On Android it returns
 * NOLI_MESH_E_STATE until the network was reported. */
int32_t noli_mesh_resume(noli_mesh_handle handle, char *err, size_t err_len);

/* Probes tailnet peers once for Noli servers, paired servers first; bounded to
 * 8 s, 16 concurrent probes and 512 peers. Results appear in status `peers`.
 * Discovery is not trust: a discovered identity is never pinned by itself. */
int32_t noli_mesh_discover(noli_mesh_handle handle, char *err, size_t err_len);

/* Starts outgoing comparison pairing with a discovered online peer and writes
 * the pairing JSON (fields as in status `pairings`) to `*out_json`. Show its
 * `code`; the server's owner compares it and approves there. The pairing then
 * becomes `approved`, and this phone must confirm with
 * noli_mesh_pair_confirm. The window is 120 s; a window that ends is reported
 * as `expired`. Bounded to 10 s for the initial handshake. */
int32_t noli_mesh_pair_start(noli_mesh_handle handle, const char *peer_id, char **out_json, char *err, size_t err_len);

/* Confirms an `approved` outgoing pairing after the user compared the code.
 * The pairing becomes `complete` and the server appears in status `servers`
 * once the server acknowledges. */
int32_t noli_mesh_pair_confirm(noli_mesh_handle handle, const char *request_id, char *err, size_t err_len);

/* Cancels a `pending` or `approved` pairing; no grant is created. */
int32_t noli_mesh_pair_cancel(noli_mesh_handle handle, const char *request_id, char *err, size_t err_len);

/* Forgets a paired server: removes the pin and closes every open stream to it
 * (its descriptors read EOF). A later dial returns NOLI_MESH_E_NOT_PAIRED. */
int32_t noli_mesh_forget(noli_mesh_handle handle, const char *instance_id, char *err, size_t err_len);

/* Waits up to `timeout_ms` (at most 60000; 0 checks once) until the paired
 * server's tailnet node is in this node's network map and online per control.
 * Each check reads the embedded node's peer list, bounded to 2 s, so a call
 * can return up to 2 s after `timeout_ms`.
 * Use after a cold start before the first dial: the node reports `online` as
 * soon as it reaches control, which can precede the server's arrival.
 * Returns NOLI_MESH_OK when ready, NOLI_MESH_E_UNAVAILABLE on timeout,
 * NOLI_MESH_E_STATE when the mesh is off, NOLI_MESH_E_NOT_PAIRED. Ready is a
 * hint, not a reachability proof; the dial still authenticates. */
int32_t noli_mesh_wait_ready(noli_mesh_handle handle, const char *instance_id, uint32_t timeout_ms, char *err, size_t err_len);

/* Opens an authenticated RPC stream to a paired server and writes an owned
 * descriptor to `*out_fd` (-1 on error). The stream is TLS 1.3 to the pinned
 * server key followed by an accepted CONNECT /v1/rpc; the descriptor carries
 * the RPC bytes in the clear, inside this process only.
 *
 * The server may trust this stream as the phone itself and answer on its
 * Mesh identity alone. Use it only for the requests the app makes and reads
 * itself, which for Noli are the session, update and descriptor exchange.
 * Anything bridged to a loopback port uses noli_mesh_dial_forwarded.
 *
 * Descriptor: one end of an AF_UNIX SOCK_STREAM socketpair, blocking,
 * close-on-exec, SO_NOSIGPIPE on Darwin/iOS (Android processes ignore SIGPIPE
 * already). The caller owns it and must close it exactly once; set O_NONBLOCK
 * for async runtimes. Reads and writes may be partial. Copying is bounded
 * (32 KiB chunks); a slow reader fills the socket buffers and blocks the
 * writer, which is the backpressure. EOF either way (including shutdown) ends
 * the whole stream: half-close is not carried. When the server revokes, the
 * server is forgotten, or the node is disconnected, reset or closed, the
 * descriptor reads EOF and writes fail with EPIPE; the caller still closes it.
 * Closing it releases the core's stream and goroutines, also when the server
 * has stopped reading and the stream is blocked mid-write.
 *
 * Bounded to 10 s; disconnect, reset or close cancels a dial in progress.
 * Returns NOLI_MESH_E_DENIED when the server refuses this phone (revoked
 * there): do not retry that server until it is paired again. Offline,
 * stopping or unreachable servers return NOLI_MESH_E_UNAVAILABLE. */
int32_t noli_mesh_dial(noli_mesh_handle handle, const char *instance_id, int32_t *out_fd, char *err, size_t err_len);

/* noli_mesh_dial for a stream the app bridges to something other than
 * itself, such as a loopback port any app on the device can open: one dial
 * per accepted connection. The stream is marked forwarded (the server's
 * ingress preface carries `"forwarded": true`), so the server's application
 * can refuse to grant anything on this phone's identity alone over it: Noli
 * refuses its identity-only paths there, such as /api/mesh/session.
 * Arguments, errors, the 10 s bound and the descriptor are exactly
 * noli_mesh_dial's.
 *
 * The mark reaches the server's application only when the server runs Mesh
 * Core 0.2.0-rc.8 or later; an older server ignores it without saying so.
 * Since ABI 2. */
int32_t noli_mesh_dial_forwarded(noli_mesh_handle handle, const char *instance_id, int32_t *out_fd, char *err, size_t err_len);

/* Clears status `state_reset` after the user has been told that this phone
 * has a new identity and must pair again. */
int32_t noli_mesh_acknowledge_state_reset(noli_mesh_handle handle, char *err, size_t err_len);

/* Recovery for NOLI_MESH_E_STATE_UNREADABLE: deletes every platform key of
 * `protector`, then the state in `state_dir`. Fails with NOLI_MESH_E_BUSY
 * while a node has the directory open. The next open creates a new identity;
 * servers keep the old grant until it is revoked there. */
int32_t noli_mesh_discard_protected_state(const char *state_dir, const noli_mesh_key_protector *protector,
                                          char *err, size_t err_len);

/* Releases a string returned in `*out_json`. NULL is ignored. */
void noli_mesh_string_free(char *value);

#ifdef __cplusplus
}
#endif

#endif /* NOLI_MESH_H */
