// Command c is the Noli Mesh Core mobile C ABI (contract mobile_c_abi 2). It
// is built as an iOS c-archive and an Android c-shared library; the contract
// is include/noli_mesh.h. Every export wraps a controller-only mesh.Node.
//
// The preamble includes the published header, so the C compiler checks every
// exported Go signature against it on each build.
package main

/*
#include <stdlib.h>
#include "noli_mesh.h"

typedef const char noli_mesh_cchar;
typedef const noli_mesh_key_protector noli_mesh_cprotector;

// Go cannot call C function pointers directly.
static int32_t noli_mesh_call_wrap(const noli_mesh_key_protector *p, const char *generation, const uint8_t *key,
                                   size_t key_len, uint8_t *out, size_t capacity, size_t *out_len) {
	return p->wrap(p->context, generation, key, key_len, out, capacity, out_len);
}
static int32_t noli_mesh_call_unwrap(const noli_mesh_key_protector *p, const char *generation, const uint8_t *wrapped,
                                     size_t wrapped_len, uint8_t *out, size_t capacity, size_t *out_len) {
	return p->unwrap(p->context, generation, wrapped, wrapped_len, out, capacity, out_len);
}
static int32_t noli_mesh_call_count(const noli_mesh_key_protector *p, const char *except, uint32_t *out_count) {
	return p->count(p->context, except, out_count);
}
static int32_t noli_mesh_call_prune(const noli_mesh_key_protector *p, const char *keep, uint32_t *out_removed) {
	return p->prune(p->context, keep, out_removed);
}
*/
import "C"

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"github.com/MelonSmasher/noli-mesh-core/internal/fdbridge"
	"github.com/MelonSmasher/noli-mesh-core/mesh"
)

func main() {}

const (
	abiVersion       = 2
	maxWaitReadyMS   = 60000
	maxSuspendMS     = 60000
	waitForever      = 0xFFFFFFFF
	maxPeerIDBytes   = 256
	maxStateDirBytes = 4096
)

const (
	codeOK              = C.int32_t(0)
	codeInvalidArgument = C.int32_t(-1)
	codeHandle          = C.int32_t(-2)
	codeBusy            = C.int32_t(-3)
	codeState           = C.int32_t(-4)
	codeNotPaired       = C.int32_t(-5)
	codeUnavailable     = C.int32_t(-6)
	codeUnsupported     = C.int32_t(-7)
	codeStorage         = C.int32_t(-8)
	codeInternal        = C.int32_t(-9)
	codeKeyLocked       = C.int32_t(-10)
	codeKeyUnavailable  = C.int32_t(-11)
	codeStateUnreadable = C.int32_t(-12)
	codeResetIncomplete = C.int32_t(-13)
	codeDenied          = C.int32_t(-14)
)

// abiError carries a code chosen at the boundary with a static message.
type abiError struct {
	code    C.int32_t
	message string
}

func (e abiError) Error() string { return e.message }

var (
	errHandle     = abiError{codeHandle, "unknown or closed mesh handle"}
	errOneNode    = abiError{codeBusy, "a mesh node is already open in this process"}
	errLoginState = abiError{codeState, "sign-in is only needed when status is needs_login"}
)

func invalid(message string) error { return abiError{codeInvalidArgument, message} }

// codeOf maps core errors to stable codes; fallback covers the remaining
// failures of the calling operation.
func codeOf(err error, fallback C.int32_t) C.int32_t {
	var boundary abiError
	switch {
	case errors.As(err, &boundary):
		return boundary.code
	case errors.Is(err, mesh.ErrClosed):
		// The handle was closed while this call was in flight.
		return codeHandle
	case errors.Is(err, mesh.ErrResetIncomplete):
		// Before the key codes: its keystore cause also matches them, but
		// those promise an unchanged node.
		return codeResetIncomplete
	case errors.Is(err, mesh.ErrKeyLocked):
		return codeKeyLocked
	case errors.Is(err, mesh.ErrKeyUnavailable), errors.Is(err, mesh.ErrKeyMissing):
		return codeKeyUnavailable
	case errors.Is(err, mesh.ErrStateUnreadable):
		return codeStateUnreadable
	case errors.Is(err, mesh.ErrInvalidNetwork):
		return codeInvalidArgument
	case errors.Is(err, mesh.ErrNetworkUnknown):
		return codeState
	case errors.Is(err, mesh.ErrSuspendIncomplete):
		return codeUnavailable
	case errors.Is(err, mesh.ErrControllerOnly):
		return codeUnsupported
	case errors.Is(err, mesh.ErrStateInUse):
		return codeBusy
	case errors.Is(err, mesh.ErrNotPaired):
		return codeNotPaired
	case errors.Is(err, mesh.ErrDenied):
		// Only a 403 from the pinned server; offline or stopping peers keep
		// their transient code.
		return codeDenied
	case errors.Is(err, mesh.ErrOffline), errors.Is(err, mesh.ErrPeerNotFound),
		errors.Is(err, mesh.ErrPairingLimit), errors.Is(err, mesh.ErrPairingNotActive):
		return codeState
	case errors.Is(err, mesh.ErrServerNotReady):
		return codeUnavailable
	case mesh.IsStorageError(err):
		return codeStorage
	}
	return fallback
}

// finish writes the outcome to the caller's buffer and converts a panic into
// NOLI_MESH_E_INTERNAL: a Go panic must never unwind into native frames.
func finish(code *C.int32_t, err *C.char, errLen C.size_t, fallback C.int32_t, failure *error) {
	if recovered := recover(); recovered != nil {
		*failure = errors.New("internal mesh failure")
		fallback = codeInternal
	}
	if *failure == nil {
		*code = codeOK
		writeMessage(err, errLen, "")
		return
	}
	*code = codeOf(*failure, fallback)
	writeMessage(err, errLen, (*failure).Error())
}

func writeMessage(dst *C.char, size C.size_t, message string) {
	if dst == nil || size == 0 {
		return
	}
	buffer := unsafe.Slice((*byte)(unsafe.Pointer(dst)), int(size))
	n := copy(buffer[:len(buffer)-1], message)
	buffer[n] = 0
}

func goString(value *C.noli_mesh_cchar) (string, bool) {
	if value == nil {
		return "", false
	}
	return C.GoString((*C.char)(unsafe.Pointer(value))), true
}

func hexID(value *C.noli_mesh_cchar, what string) (string, error) {
	id, ok := goString(value)
	if !ok {
		return "", invalid(what + " is required")
	}
	if decoded, err := hex.DecodeString(id); err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != id {
		return "", invalid(what + " must be 64 lowercase hex characters")
	}
	return id, nil
}

func jsonOut(out **C.char, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return abiError{codeInternal, "cannot encode mesh result"}
	}
	*out = C.CString(string(data))
	return nil
}

// logsDir lives inside the embedded node's directory so reset removes it with
// the rest of the Tailscale state. tsnet's backend asks for a log-state
// directory even with uploads off; an Android app has no HOME, XDG or writable
// default, so without it Tailscale aborts the process.
func logsDir(stateDir string) string { return filepath.Join(stateDir, "tailscale", "logs") }

func ensureLogsDir(stateDir string) error {
	if err := os.MkdirAll(logsDir(stateDir), 0700); err != nil {
		return abiError{codeStorage, "cannot create mesh runtime directory"}
	}
	return nil
}

// keyProtector adapts the host's callbacks to mesh.KeyProtector. It holds a
// copy of the caller's struct (C pointers only), never the caller's pointer.
type keyProtector struct {
	callbacks C.noli_mesh_key_protector
}

func newKeyProtector(cp *C.noli_mesh_cprotector) (*keyProtector, error) {
	p := (*C.noli_mesh_key_protector)(unsafe.Pointer(cp))
	if p == nil || p.wrap == nil || p.unwrap == nil || p.count == nil || p.prune == nil {
		return nil, invalid("key protector with wrap, unwrap, count and prune callbacks is required")
	}
	return &keyProtector{callbacks: *p}, nil
}

func keyResult(result C.int32_t) error {
	switch result {
	case C.NOLI_MESH_KEY_OK:
		return nil
	case C.NOLI_MESH_KEY_LOCKED:
		return mesh.ErrKeyLocked
	case C.NOLI_MESH_KEY_MISSING:
		return mesh.ErrKeyMissing
	}
	return mesh.ErrKeyUnavailable
}

func (p *keyProtector) Wrap(generation string, dataKey []byte) ([]byte, error) {
	cGeneration := C.CString(generation)
	defer C.free(unsafe.Pointer(cGeneration))
	out := make([]byte, C.NOLI_MESH_WRAPPED_KEY_MAX)
	var n C.size_t
	result := C.noli_mesh_call_wrap(&p.callbacks, cGeneration, (*C.uint8_t)(unsafe.Pointer(&dataKey[0])), C.size_t(len(dataKey)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)), &n)
	if err := keyResult(result); err != nil {
		return nil, err
	}
	if n == 0 || int(n) > len(out) {
		return nil, mesh.ErrKeyUnavailable
	}
	return out[:n], nil
}

func (p *keyProtector) Unwrap(generation string, wrapped []byte) ([]byte, error) {
	if len(wrapped) == 0 {
		return nil, mesh.ErrKeyMissing
	}
	cGeneration := C.CString(generation)
	defer C.free(unsafe.Pointer(cGeneration))
	out := make([]byte, C.NOLI_MESH_DATA_KEY_LEN)
	var n C.size_t
	result := C.noli_mesh_call_unwrap(&p.callbacks, cGeneration, (*C.uint8_t)(unsafe.Pointer(&wrapped[0])), C.size_t(len(wrapped)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)), &n)
	if err := keyResult(result); err != nil {
		clear(out)
		return nil, err
	}
	if int(n) != len(out) {
		clear(out)
		return nil, mesh.ErrKeyUnavailable
	}
	return out, nil
}

func (p *keyProtector) Count(except string) (int, error) {
	cExcept := C.CString(except)
	defer C.free(unsafe.Pointer(cExcept))
	var count C.uint32_t
	if err := keyResult(C.noli_mesh_call_count(&p.callbacks, cExcept, &count)); err != nil {
		return 0, err
	}
	return int(count), nil
}

func (p *keyProtector) Prune(keep string) (int, error) {
	cKeep := C.CString(keep)
	defer C.free(unsafe.Pointer(cKeep))
	var removed C.uint32_t
	if err := keyResult(C.noli_mesh_call_prune(&p.callbacks, cKeep, &removed)); err != nil {
		return 0, err
	}
	return int(removed), nil
}

func stateDirectory(stateDir *C.noli_mesh_cchar) (string, error) {
	dir, ok := goString(stateDir)
	if !ok || !filepath.IsAbs(dir) || len(dir) > maxStateDirBytes || filepath.Clean(dir) != dir {
		return "", invalid("state directory must be a clean absolute path")
	}
	return dir, nil
}

//export noli_mesh_abi_version
func noli_mesh_abi_version() C.uint32_t { return abiVersion }

// The count is process-wide: this library is the process's only Go runtime.
//
//export noli_mesh_goroutine_count
func noli_mesh_goroutine_count() C.uint32_t { return C.uint32_t(runtime.NumGoroutine()) }

//export noli_mesh_open
func noli_mesh_open(stateDir, name *C.noli_mesh_cchar, protector *C.noli_mesh_cprotector, outHandle *C.noli_mesh_handle, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeStorage, &failure)
	if outHandle == nil {
		failure = invalid("handle output is required")
		return
	}
	*outHandle = 0
	dir, failure := stateDirectory(stateDir)
	if failure != nil {
		return
	}
	keys, failure := newKeyProtector(protector)
	if failure != nil {
		return
	}
	display, ok := goString(name)
	if !ok {
		failure = invalid("display name is required")
		return
	}
	id, failure := handles.open(dir, display, keys)
	if failure != nil {
		return
	}
	*outHandle = C.noli_mesh_handle(id)
	return
}

//export noli_mesh_close
func noli_mesh_close(handle C.noli_mesh_handle, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeInternal, &failure)
	failure = handles.close(uint64(handle))
	return
}

//export noli_mesh_enable
func noli_mesh_enable(handle C.noli_mesh_handle, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeState, &failure)
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	if failure = ensureLogsDir(n.dir); failure != nil {
		return
	}
	// Non-interactive: an enrolled node reconnects with its saved keys, and a
	// node that needs sign-in still gets an auth URL from tsnet. An interactive
	// start of an enrolled node would request a needless new login.
	failure = n.node.Enable(false)
	return
}

//export noli_mesh_login
func noli_mesh_login(handle C.noli_mesh_handle, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeState, &failure)
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	if n.node.Status().State != "needs_login" {
		failure = errLoginState
		return
	}
	if failure = ensureLogsDir(n.dir); failure != nil {
		return
	}
	failure = n.node.Enable(true)
	return
}

//export noli_mesh_disconnect
func noli_mesh_disconnect(handle C.noli_mesh_handle, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeStorage, &failure)
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	failure = n.node.Disconnect()
	return
}

//export noli_mesh_reset
func noli_mesh_reset(handle C.noli_mesh_handle, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeStorage, &failure)
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	failure = n.node.Logout()
	return
}

//export noli_mesh_status
func noli_mesh_status(handle C.noli_mesh_handle, outJSON **C.char, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeInternal, &failure)
	if outJSON == nil {
		failure = invalid("JSON output is required")
		return
	}
	*outJSON = nil
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	failure = jsonOut(outJSON, n.node.Status())
	return
}

//export noli_mesh_discover
func noli_mesh_discover(handle C.noli_mesh_handle, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeUnavailable, &failure)
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	failure = n.node.Discover()
	return
}

//export noli_mesh_pair_start
func noli_mesh_pair_start(handle C.noli_mesh_handle, peerID *C.noli_mesh_cchar, outJSON **C.char, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeUnavailable, &failure)
	if outJSON == nil {
		failure = invalid("JSON output is required")
		return
	}
	*outJSON = nil
	peer, ok := goString(peerID)
	if !ok || peer == "" || len(peer) > maxPeerIDBytes {
		failure = invalid("peer id is required")
		return
	}
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	pairing, failure := n.node.StartPair(peer)
	if failure != nil {
		return
	}
	failure = jsonOut(outJSON, pairing)
	return
}

func decide(handle C.noli_mesh_handle, requestID *C.noli_mesh_cchar, decision string) error {
	id, err := hexID(requestID, "pairing request id")
	if err != nil {
		return err
	}
	n, release, err := handles.acquire(uint64(handle))
	if err != nil {
		return err
	}
	defer release()
	return n.node.DecidePair(id, decision)
}

//export noli_mesh_pair_confirm
func noli_mesh_pair_confirm(handle C.noli_mesh_handle, requestID *C.noli_mesh_cchar, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeState, &failure)
	failure = decide(handle, requestID, "confirm")
	return
}

//export noli_mesh_pair_cancel
func noli_mesh_pair_cancel(handle C.noli_mesh_handle, requestID *C.noli_mesh_cchar, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeState, &failure)
	failure = decide(handle, requestID, "reject")
	return
}

//export noli_mesh_forget
func noli_mesh_forget(handle C.noli_mesh_handle, instanceID *C.noli_mesh_cchar, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	// Forget fails only for an unknown server or a storage error.
	defer finish(&code, err, errLen, codeNotPaired, &failure)
	id, failure := hexID(instanceID, "server instance id")
	if failure != nil {
		return
	}
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	failure = n.node.Forget(id)
	return
}

//export noli_mesh_wait_ready
func noli_mesh_wait_ready(handle C.noli_mesh_handle, instanceID *C.noli_mesh_cchar, timeoutMS C.uint32_t, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeUnavailable, &failure)
	id, failure := hexID(instanceID, "server instance id")
	if failure != nil {
		return
	}
	if timeoutMS > maxWaitReadyMS {
		failure = invalid("timeout must be at most 60000 ms")
		return
	}
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()
	failure = n.node.WaitServer(ctx, id)
	return
}

//export noli_mesh_dial
func noli_mesh_dial(handle C.noli_mesh_handle, instanceID *C.noli_mesh_cchar, outFD *C.int32_t, err *C.char, errLen C.size_t) (code C.int32_t) {
	return dialDescriptor(handle, instanceID, outFD, err, errLen, (*mesh.Node).Dial)
}

// The server's application learns the mark in its ingress preface, so it can
// refuse to grant anything on the phone's identity alone over this stream.
//
//export noli_mesh_dial_forwarded
func noli_mesh_dial_forwarded(handle C.noli_mesh_handle, instanceID *C.noli_mesh_cchar, outFD *C.int32_t, err *C.char, errLen C.size_t) (code C.int32_t) {
	return dialDescriptor(handle, instanceID, outFD, err, errLen, (*mesh.Node).DialForwarded)
}

// dialDescriptor is both dial exports: the same checks, codes and descriptor,
// over the node's plain or forwarded dial.
func dialDescriptor(handle C.noli_mesh_handle, instanceID *C.noli_mesh_cchar, outFD *C.int32_t, err *C.char, errLen C.size_t,
	dial func(*mesh.Node, string) (net.Conn, error)) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeUnavailable, &failure)
	if outFD == nil {
		failure = invalid("descriptor output is required")
		return
	}
	*outFD = -1
	id, failure := hexID(instanceID, "server instance id")
	if failure != nil {
		return
	}
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	stream, failure := dial(n.node, id)
	if failure != nil {
		return
	}
	fd, failure := fdbridge.Bridge(stream)
	if failure != nil {
		failure = abiError{codeInternal, failure.Error()}
		return
	}
	*outFD = C.int32_t(fd)
	return
}

//export noli_mesh_acknowledge_state_reset
func noli_mesh_acknowledge_state_reset(handle C.noli_mesh_handle, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeStorage, &failure)
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	failure = n.node.AcknowledgeStateReset()
	return
}

//export noli_mesh_discard_protected_state
func noli_mesh_discard_protected_state(stateDir *C.noli_mesh_cchar, protector *C.noli_mesh_cprotector, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeStorage, &failure)
	dir, failure := stateDirectory(stateDir)
	if failure != nil {
		return
	}
	keys, failure := newKeyProtector(protector)
	if failure != nil {
		return
	}
	failure = handles.discard(dir, keys)
	return
}

//export noli_mesh_set_network
func noli_mesh_set_network(handle C.noli_mesh_handle, networkJSON *C.noli_mesh_cchar, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeInternal, &failure)
	if networkJSON == nil {
		failure = invalid("network report is required")
		return
	}
	report := C.GoString((*C.char)(unsafe.Pointer(networkJSON)))
	network, failure := parseNetwork([]byte(report))
	if failure != nil {
		return
	}
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	failure = n.node.SetNetwork(network)
	return
}

//export noli_mesh_suspend
func noli_mesh_suspend(handle C.noli_mesh_handle, timeoutMS C.uint32_t, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeInternal, &failure)
	if timeoutMS > maxSuspendMS {
		failure = invalid("timeout must be at most 60000 ms")
		return
	}
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()
	failure = n.node.Suspend(ctx)
	return
}

//export noli_mesh_resume
func noli_mesh_resume(handle C.noli_mesh_handle, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeInternal, &failure)
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	if failure = ensureLogsDir(n.dir); failure != nil {
		return
	}
	failure = n.node.Resume()
	return
}

//export noli_mesh_status_wait
func noli_mesh_status_wait(handle C.noli_mesh_handle, afterSeq C.uint64_t, timeoutMS C.uint32_t, outSeq *C.uint64_t, outJSON **C.char, err *C.char, errLen C.size_t) (code C.int32_t) {
	var failure error
	defer finish(&code, err, errLen, codeInternal, &failure)
	if outJSON == nil || outSeq == nil {
		failure = invalid("sequence and JSON outputs are required")
		return
	}
	*outJSON, *outSeq = nil, afterSeq
	if timeoutMS > maxWaitReadyMS && timeoutMS != waitForever {
		failure = invalid("timeout must be at most 60000 ms or NOLI_MESH_WAIT_FOREVER")
		return
	}
	n, release, failure := handles.acquire(uint64(handle))
	if failure != nil {
		return
	}
	defer release()
	ctx := context.Background()
	if timeoutMS != waitForever {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
		defer cancel()
	}
	status, seq, failure := n.node.WaitStatus(ctx, uint64(afterSeq))
	if errors.Is(failure, context.DeadlineExceeded) {
		failure = abiError{codeUnavailable, "status did not change before the timeout"}
		return
	}
	if failure != nil {
		return
	}
	if failure = jsonOut(outJSON, status); failure != nil {
		return
	}
	*outSeq = C.uint64_t(seq)
	return
}

//export noli_mesh_string_free
func noli_mesh_string_free(value *C.char) { C.free(unsafe.Pointer(value)) }
