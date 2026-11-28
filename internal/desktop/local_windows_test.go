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
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"

	"github.com/MelonSmasher/noli-mesh-core/internal/winsec"
)

func userSID(t *testing.T) string {
	t.Helper()
	user, err := winsec.CurrentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func endpoint(t *testing.T) string {
	// The helper creates the endpoint directory itself, as private (a test
	// temporary directory inherits its parent's DACL, so it isn't).
	return filepath.Join(t.TempDir(), "run", "control.sock")
}

func listen(t *testing.T, path string) net.Listener {
	t.Helper()
	listener, err := listenControl(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

// acceptOne accepts one connection in the background.
func acceptOne(listener net.Listener) <-chan net.Conn {
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- conn
	}()
	return accepted
}

func received(t *testing.T, accepted <-chan net.Conn) net.Conn {
	t.Helper()
	select {
	case conn, ok := <-accepted:
		if !ok {
			t.Fatal("accept failed")
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	case <-time.After(5 * time.Second):
		t.Fatal("no connection accepted")
	}
	return nil
}

func readKey(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func randomPipe(t *testing.T) string {
	var raw [16]byte
	rand.Read(raw[:])
	return `\\.\pipe\noli-test-` + hex.EncodeToString(raw[:])
}

// The control pipe is owned by the user's SID and its DACL grants only that
// SID: the IPC permission control. A connection round-trips bytes.
func TestControlPipeGrantsOnlyTheCurrentUser(t *testing.T) {
	user := userSID(t)
	path := endpoint(t)
	accepted := acceptOne(listen(t, path))
	client, err := dialLocal(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := received(t, accepted)
	handle, err := pipeHandle(server)
	if err != nil {
		t.Fatal(err)
	}
	owner, grants, err := winsec.HandleSecurity(handle, windows.SE_KERNEL_OBJECT)
	if err != nil {
		t.Fatal(err)
	}
	if owner != user || grants.NullDACL || grants.Opaque || len(grants.Allowed) != 1 || grants.Allowed[0] != user {
		t.Fatalf("pipe owner %s grants %+v, want only %s", owner, grants, user)
	}
	// Owned by the user's SID even when the token's default owner is
	// Administrators (an elevated token), as the client verified.
	clientHandle, _ := pipeHandle(client)
	if owner, err := winsec.HandleOwner(clientHandle); err != nil || owner != user {
		t.Fatalf("client sees owner %s, %v", owner, err)
	}
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 5)
	if _, err := io.ReadFull(server, buffer); err != nil || string(buffer) != "hello" {
		t.Fatalf("server read %q, %v", buffer, err)
	}
	client.Close()
	if _, err := server.Read(buffer); err != io.EOF {
		t.Fatalf("server read after client close: %v, want EOF", err)
	}
}

// A pipe owned by another SID is refused before anything is sent, even when its
// server would pass a process check. A token that may own objects as
// Administrators (an elevated administrator, or SYSTEM) creates its own pipe
// owned by O:BA. A standard user can't (ERROR_INVALID_OWNER), and then LSA's
// pipe, which every Windows machine has, open to clients and owned by
// Administrators or SYSTEM, is the control instead.
func TestPipeOwnedByAnotherSIDIsRefused(t *testing.T) {
	user := userSID(t)
	name, label := randomPipe(t), "a pipe owned by Administrators"
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;GA;;;" + user + ")")
	if err != nil {
		t.Fatal(err)
	}
	pipePath, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	handle, err := windows.CreateNamedPipe(pipePath, windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT, 1, 4096, 4096, 0, &sa)
	switch {
	case err == nil:
		defer windows.CloseHandle(handle)
		// A raw instance accepts clients without ConnectNamedPipe, avoiding go-winio's refusal/Close ERROR_NO_DATA retry race.
	case errors.Is(err, windows.ERROR_INVALID_OWNER):
		if user == "S-1-5-18" {
			t.Fatal("SYSTEM may own objects as Administrators")
		}
		name, label = `\\.\pipe\lsass`, "the LSA pipe"
	default:
		t.Fatalf("creating a pipe owned by Administrators: %v", err)
	}
	conn, err := dialPipe(context.Background(), name)
	if err == nil {
		conn.Close()
		t.Fatalf("%s was accepted", label)
	}
	if !errors.Is(err, errPipeOwner) {
		t.Fatalf("%s: %v, want the foreign-owner refusal", label, err)
	}
}

// Pipe names carry a fresh random key published in a private key file at the
// endpoint path; the file claims the endpoint as a socket file would.
func TestKeyFilePublishesAFreshPipeNamePerListener(t *testing.T) {
	path := endpoint(t)
	// A squatter on the keyless name doesn't block a listener.
	squatter, err := winio.ListenPipe(pipeName(path, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer squatter.Close()
	first, err := listenControl(path)
	if err != nil {
		t.Fatal(err)
	}
	key := readKey(t, path)
	if !isPipeKey(key) {
		t.Fatalf("key file holds %q", key)
	}
	file, err := winsec.OpenPrivateFile(path, windows.GENERIC_READ, windows.OPEN_EXISTING)
	if err != nil {
		t.Fatalf("key file is not private to this user: %v", err)
	}
	file.Close()
	if name, err := currentPipeName(path); err != nil || name != pipeName(path, key) {
		t.Fatalf("currentPipeName = %q, %v", name, err)
	}
	if _, err := listenControl(path); !errors.Is(err, errEndpointInUse) {
		t.Fatalf("a second listener: %v, want in use", err)
	}
	first.Close()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the closed listener left its key file: %v", err)
	}
	// A squatter on the previous name doesn't block the next listener, which
	// picks a new one.
	old, err := winio.ListenPipe(pipeName(path, key), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	second := listen(t, path)
	if next := readKey(t, path); next == key {
		t.Fatal("the next listener reused the previous key")
	}
	accepted := acceptOne(second)
	conn, err := dialLocal(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	received(t, accepted)
	conn.Close()
	second.Close()
	// A stale key file (its listener died) is not listening, and is replaced.
	if err := os.WriteFile(path, []byte(strings.TrimPrefix(randomPipe(t), `\\.\pipe\noli-test-`)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := dialLocal(context.Background(), path); err == nil {
		t.Fatal("a stale key file was dialled")
	}
	listen(t, path).Close()
	// An empty key file: a listener is starting. A malformed one is refused.
	for content, want := range map[string]error{"": errNotListening, "not-a-key": errMalformedKey} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := dialLocal(context.Background(), path); !errors.Is(err, want) {
			t.Fatalf("key file %q: %v, want %v", content, err, want)
		}
	}
	if _, err := dialLocal(context.Background(), filepath.Join(t.TempDir(), "absent.sock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no key file: %v", err)
	}
}

// A listener going away leaves a replacement's key file alone, even when the
// replacement publishes it between the old listener's read and its delete.
func TestClosedListenerNeverRemovesItsReplacementsKeyFile(t *testing.T) {
	path := endpoint(t)
	old, err := listenControl(path)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := readKey(t, path)
	var replacement net.Listener
	// The old listener's delete fails or finds the file replaced; either way
	// the replacement's file must survive (as noli-platform's test).
	removeKeyFile(path, oldKey, func() {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		replacement = listen(t, path)
	})
	if replacement == nil {
		t.Fatal("no replacement listener")
	}
	newKey := readKey(t, path)
	if newKey == oldKey {
		t.Fatal("the replacement reused the old key")
	}
	old.Close()
	if got := readKey(t, path); got != newKey {
		t.Fatalf("the old listener's close removed or changed the replacement's key file: %q", got)
	}
	accepted := acceptOne(replacement)
	conn, err := dialLocal(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	// go-winio deliberately discards clients that disconnect before Accept.
	// Keep this client alive until the replacement proves it can accept it.
	received(t, accepted)
	conn.Close()
}

// impersonationLevel is the level the client granted, read on the server end
// after it has read the client's data.
func impersonationLevel(t *testing.T, server net.Conn) uint32 {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	handle, err := pipeHandle(server)
	if err != nil {
		t.Fatal(err)
	}
	impersonate := windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")
	if ok, _, err := impersonate.Call(uintptr(handle)); ok == 0 {
		t.Fatalf("ImpersonateNamedPipeClient: %v", err)
	}
	defer windows.RevertToSelf()
	thread, err := windows.GetCurrentThread()
	if err != nil {
		t.Fatal(err)
	}
	var token windows.Token
	if err := windows.OpenThreadToken(thread, windows.TOKEN_QUERY, true, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	var level, length uint32
	if err := windows.GetTokenInformation(token, windows.TokenImpersonationLevel, (*byte)(unsafe.Pointer(&level)), uint32(unsafe.Sizeof(level)), &length); err != nil {
		t.Fatal(err)
	}
	return level
}

// Every open of a path that may name a pipe, the key file read and the pipe
// dial, lets the server identify this process, never impersonate it.
func TestPipeOpensOnlyIdentifyTheClient(t *testing.T) {
	path := endpoint(t)
	listener := listen(t, path)
	name, err := currentPipeName(path)
	if err != nil {
		t.Fatal(err)
	}
	opens := map[string]func() (io.WriteCloser, error){
		"key file open": func() (io.WriteCloser, error) {
			// The listener offers its next instance asynchronously; wait
			// out ERROR_PIPE_BUSY as a pipe client does.
			deadline := time.Now().Add(pipeBusyWait)
			for {
				file, err := winsec.Open(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.OPEN_EXISTING, 0, nil)
				if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
					return file, err
				}
				time.Sleep(10 * time.Millisecond)
			}
		},
		"pipe dial": func() (io.WriteCloser, error) { return dialPipe(context.Background(), name) },
	}
	for label, open := range opens {
		accepted := acceptOne(listener)
		client, err := open()
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if _, err := client.Write([]byte("x")); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		server := received(t, accepted)
		if _, err := io.ReadFull(server, make([]byte, 1)); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if level := impersonationLevel(t, server); level != windows.SecurityIdentification {
			t.Fatalf("%s: impersonation level %d, want SecurityIdentification", label, level)
		}
		client.Close()
	}
}

// The helper refuses exactly an elevated token, as the integrity level shows
// independently (High or System).
func TestHelperRefusesToRunElevated(t *testing.T) {
	output, err := exec.Command("whoami", "/groups").Output()
	if err != nil {
		t.Fatal(err)
	}
	groups := string(output)
	elevated := strings.Contains(groups, "S-1-16-12288") || strings.Contains(groups, "S-1-16-16384")
	err = secureProcess()
	if elevated != errors.Is(err, errElevated) || (!elevated && err != nil) {
		t.Fatalf("elevated %v, secureProcess: %v", elevated, err)
	}
	if elevated {
		if err := Run([]string{"serve", "--state-dir", t.TempDir(), "--control", endpoint(t), "--ingress", filepath.Join(t.TempDir(), "ingress.sock")}); !errors.Is(err, errElevated) {
			t.Fatalf("Run while elevated: %v", err)
		}
	}
	t.Logf("elevated: %v", elevated)
}

// The helper reaches Noli's Mesh ingress and its scoped context endpoint
// through the key files Noli publishes at the paths it passes.
func TestHostDialsNoliIngressThroughItsKeyFiles(t *testing.T) {
	ingress := filepath.Join(t.TempDir(), "mesh-ingress.sock")
	host := NewHost(ingress)
	for path, dial := range map[string]func(context.Context) (net.Conn, error){
		ingress:              host.DialIngress,
		ingress + ".context": host.DialContextIngress,
	} {
		listener, err := listenPipe(path)
		if err != nil {
			t.Fatal(err)
		}
		accepted := acceptOne(listener)
		conn, err := dial(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if _, err := conn.Write([]byte("preface\n")); err != nil {
			t.Fatal(err)
		}
		server := received(t, accepted)
		line := make([]byte, 8)
		if _, err := io.ReadFull(server, line); err != nil || string(line) != "preface\n" {
			t.Fatalf("%s: read %q, %v", path, line, err)
		}
		conn.Close()
		listener.Close()
	}
}

// Helpers starting together on one control path: exactly one listens and
// publishes its key; every other fails cleanly as in use, without removing the
// winner's key file or orphaning its pipe.
func TestConcurrentStartsOnOneEndpointHaveOneWinner(t *testing.T) {
	path := endpoint(t)
	const starts = 8
	type result struct {
		listener net.Listener
		err      error
	}
	results := make(chan result, starts)
	ready := make(chan struct{})
	for range starts {
		go func() {
			<-ready
			listener, err := listenControl(path)
			results <- result{listener, err}
		}()
	}
	close(ready)
	var winner net.Listener
	for range starts {
		r := <-results
		switch {
		case r.err == nil && winner == nil:
			winner = r.listener
			t.Cleanup(func() { winner.Close() })
		case r.err == nil:
			r.listener.Close()
			t.Fatal("two helpers listen on one endpoint")
		case !errors.Is(r.err, errEndpointInUse):
			t.Fatalf("a losing start failed with %v, want in use", r.err)
		}
	}
	if winner == nil {
		t.Fatal("no start won the endpoint")
	}
	key := readKey(t, path)
	if name, err := currentPipeName(path); err != nil || name != pipeName(path, key) {
		t.Fatalf("the winner's key file: %q, %v", name, err)
	}
	accepted := acceptOne(winner)
	conn, err := dialLocal(context.Background(), path)
	if err != nil {
		t.Fatalf("the winner's pipe is unreachable: %v", err)
	}
	received(t, accepted)
	conn.Close()
}

// A key file still being published (empty, its claim open) is in use, never
// stale: it is neither deleted nor replaced.
func TestKeyFileBeingPublishedIsNotStale(t *testing.T) {
	path := endpoint(t)
	if err := privateDir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	claim, err := winsec.ClaimPrivateFile(path, windows.GENERIC_WRITE|windows.DELETE)
	if err != nil {
		t.Fatal(err)
	}
	defer claim.Close()
	if _, err := listenControl(path); !errors.Is(err, errEndpointInUse) {
		t.Fatalf("starting during publication: %v, want in use", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the claim was removed: %v", err)
	}
	if _, err := dialLocal(context.Background(), path); !errors.Is(err, errNotListening) {
		t.Fatalf("dialling during publication: %v, want not listening", err)
	}
	// Once its creator is gone without publishing, the empty file is stale.
	winsec.DeleteByHandle(claim)
	claim.Close()
	listen(t, path)
}
