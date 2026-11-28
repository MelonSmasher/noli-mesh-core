//go:build windows

package desktop

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"

	"github.com/MelonSmasher/noli-mesh-core/internal/winsec"
)

// Local IPC on Windows, the contract Noli's noli-platform ipc module follows:
// byte-mode named pipes created with an explicit owner of the current user's
// SID and a protected DACL granting only that SID (O:<user>D:P(A;;GA;;;<user>)),
// the first instance created exclusively (FILE_CREATE, the native form of
// FILE_FLAG_FIRST_PIPE_INSTANCE) and remote clients rejected. Pipe names carry
// a random key published in a private key file at the endpoint path
// (pipe_name.go). A client opens the pipe with SECURITY_SQOS_PRESENT |
// SECURITY_IDENTIFICATION and requires the pipe object's owner, read through
// the handle, to be the current user's SID before it sends anything; a server's
// process ID can be reused, its pipe's owner can't be forged. The helper never
// runs elevated.

var (
	errElevated = errors.New("refusing to run elevated (as administrator). An elevated helper would make its " +
		"files and pipes administrator objects; start Noli from a normal, non-elevated session")
	errPipeOwner      = errors.New("local endpoint is served by another user")
	errNotListening   = errors.New("local endpoint is not listening yet")
	errMalformedKey   = errors.New("local endpoint has a malformed pipe key")
	errEndpointInUse  = errors.New("control socket already in use")
	errUnsafeEndpoint = errors.New("unsafe existing control endpoint")
)

// pipeBusyWait bounds how long a client waits for a busy listener to offer its
// next instance.
const pipeBusyWait = 2 * time.Second

// pipeBufferSize is each direction's pipe buffer quota.
const pipeBufferSize = 64 << 10

func secureProcess() error {
	elevated, err := winsec.Elevated()
	if err != nil {
		return errors.New("cannot tell whether this process is elevated, so it won't start")
	}
	if elevated {
		return errElevated
	}
	return nil
}

func privateDir(path string) error {
	if err := winsec.PrivateDir(path); err != nil {
		return errors.New("directory must be a real directory owned by and private to this user")
	}
	return nil
}

// currentPipeName is the pipe the listener bound at endpoint publishes. The
// key file read is bounded and, should the path name a pipe, identification-only.
func currentPipeName(endpoint string) (string, error) {
	file, err := winsec.Open(endpoint, windows.GENERIC_READ, windows.OPEN_EXISTING, 0, nil)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 64))
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(data))
	if key == "" {
		return "", errNotListening
	}
	if !isPipeKey(key) {
		return "", errMalformedKey
	}
	return pipeName(endpoint, key), nil
}

func pipeHandle(conn net.Conn) (windows.Handle, error) {
	file, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return 0, errors.New("not a named pipe connection")
	}
	return windows.Handle(file.Fd()), nil
}

// dialPipe opens the client end of pipe name, letting its server identify but
// never impersonate this process, and requires the pipe object to be owned by
// the current user's SID.
func dialPipe(ctx context.Context, name string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, pipeBusyWait)
	defer cancel()
	conn, err := winio.DialPipeAccessImpLevel(ctx, name, windows.GENERIC_READ|windows.GENERIC_WRITE, winio.PipeImpLevelIdentification)
	if err != nil {
		return nil, err
	}
	if err := verifyPipeOwner(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func verifyPipeOwner(conn net.Conn) error {
	handle, err := pipeHandle(conn)
	if err != nil {
		return err
	}
	owner, err := winsec.HandleOwner(handle)
	if err != nil {
		return err
	}
	user, err := winsec.CurrentUserSID()
	if err != nil {
		return err
	}
	if owner != user {
		return errPipeOwner
	}
	return nil
}

var procWaitNamedPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("WaitNamedPipeW")

// pipeExists reports whether an instance of pipe name exists, free or busy,
// without connecting: WaitNamedPipeW succeeds on a free instance and times out
// on a busy one (go-winio's listener holds a disconnected first instance).
func pipeExists(name string) bool {
	wide, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false
	}
	ok, _, err := procWaitNamedPipe.Call(uintptr(unsafe.Pointer(wide)), 1)
	return ok != 0 || errors.Is(err, windows.ERROR_SEM_TIMEOUT)
}

// dialLocal connects to the listener whose key file is at path: Noli's Mesh
// ingress or its scoped context endpoint.
func dialLocal(ctx context.Context, path string) (net.Conn, error) {
	name, err := currentPipeName(path)
	if err != nil {
		return nil, err
	}
	return dialPipe(ctx, name)
}

// pipeListener is a pipe listener and the key file that publishes its name.
type pipeListener struct {
	net.Listener
	keyFile string
	key     string
	once    sync.Once
}

// Close stops listening, then removes the key file unless a replacement
// listener has already published its own key there.
func (l *pipeListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { removeKeyFile(l.keyFile, l.key, nil) })
	return err
}

// removeKeyFile deletes the key file at path if it holds key, comparing and
// deleting through one handle: a replacement listener that removes this file
// and publishes its own in between (between, for tests) keeps its file.
func removeKeyFile(path, key string, between func()) (bool, error) {
	file, err := winsec.Open(path, windows.GENERIC_READ|windows.DELETE, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, nil)
	if err != nil {
		return false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(len(key))+1))
	if err != nil {
		return false, err
	}
	if between != nil {
		between()
	}
	if strings.TrimSpace(string(data)) != key {
		return false, nil
	}
	return true, winsec.DeleteByHandle(file)
}

// listenControl claims the control endpoint as a Unix socket file would be: a
// key file left by a dead helper is replaced, a live listener's is refused.
func listenControl(path string) (net.Listener, error) {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := replaceStaleKeyFile(path); err != nil {
		return nil, err
	}
	return listenPipe(path)
}

// replaceStaleKeyFile removes the key file at path only when it is stale: it
// can be opened for deletion (a listener holds its file undeletable until the
// key is written, so an empty file being published is never taken) and the
// pipe its key names no longer exists.
func replaceStaleKeyFile(path string) error {
	file, err := winsec.OpenPrivateFile(path, windows.GENERIC_READ|windows.DELETE, windows.OPEN_EXISTING)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return errEndpointInUse
	}
	if errors.Is(err, winsec.ErrNotPrivate) {
		return errUnsafeEndpoint
	}
	if err != nil {
		return errors.New("cannot inspect control endpoint")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 64))
	if err != nil {
		return errors.New("cannot inspect control endpoint")
	}
	// The pipe a key names exists, free or busy, only while its listener does;
	// another account can't create it without reading the key.
	if key := strings.TrimSpace(string(data)); isPipeKey(key) && pipeExists(pipeName(path, key)) {
		return errEndpointInUse
	}
	if winsec.DeleteByHandle(file) != nil {
		return errors.New("cannot replace stale control endpoint")
	}
	return nil
}

// listenPipe claims the endpoint by creating the key file at path (refused if
// one exists) and keeps the claim undeletable, sharing no delete access, until
// it has listened on a fresh random pipe name and published the key. Clients
// read the file as empty, not listening yet, until then; another helper
// starting on the same path finds it in use and fails without touching it.
func listenPipe(path string) (net.Listener, error) {
	var raw [pipeKeyLength / 2]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, errors.New("cannot generate a pipe key")
	}
	key := hex.EncodeToString(raw[:])
	descriptor, err := winsec.KernelOwnerOnly()
	if err != nil {
		return nil, errors.New("cannot read the current user")
	}
	file, err := winsec.ClaimPrivateFile(path, windows.GENERIC_WRITE|windows.DELETE)
	if errors.Is(err, os.ErrExist) {
		return nil, errEndpointInUse
	}
	if err != nil {
		return nil, errors.New("cannot create control endpoint")
	}
	defer file.Close()
	// Byte mode (the default). go-winio's zero buffer quotas would make every
	// write wait for the peer's read; Noli's tokio pipes use 64 KiB each way.
	listener, err := winio.ListenPipe(pipeName(path, key), &winio.PipeConfig{
		SecurityDescriptor: descriptor,
		InputBufferSize:    pipeBufferSize,
		OutputBufferSize:   pipeBufferSize,
	})
	if err == nil {
		if _, err = file.WriteString(key); err == nil {
			err = file.Sync()
		}
		if err != nil {
			listener.Close()
		}
	}
	if err != nil {
		winsec.DeleteByHandle(file)
		return nil, errors.New("cannot open control pipe")
	}
	return &pipeListener{Listener: listener, keyFile: path, key: key}, nil
}
