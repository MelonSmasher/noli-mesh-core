//go:build unix

package fdbridge

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Native hosts use the raw descriptor with read/write(2), so these tests do
// too, with socket timeouts instead of Go deadlines.
func setTimeout(t *testing.T, fd int, d time.Duration) {
	t.Helper()
	tv := unix.NsecToTimeval(d.Nanoseconds())
	if unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv) != nil || unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv) != nil {
		t.Fatal("cannot set socket timeouts")
	}
}

func writeAll(fd int, data []byte) (int, error) {
	total := 0
	for total < len(data) {
		n, err := unix.Write(fd, data[total:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func readFull(fd int, out []byte) error {
	for got := 0; got < len(out); {
		n, err := unix.Read(fd, out[got:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
		got += n
	}
	return nil
}

func expectEOF(t *testing.T, fd int) {
	t.Helper()
	// Best effort: Darwin refuses socket options once the peer has closed,
	// and then the read returns at once anyway.
	tv := unix.NsecToTimeval((3 * time.Second).Nanoseconds())
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	var one [1]byte
	for {
		n, err := unix.Read(fd, one[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n != 0 {
			t.Fatalf("descriptor did not read EOF: n=%d err=%v", n, err)
		}
		return
	}
}

func awaitTrue(t *testing.T, what string, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !predicate() {
		if time.Now().After(deadline) {
			t.Fatal("timed out awaiting " + what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDescriptorIsPrivateStreamWithCloexec(t *testing.T) {
	core, far := net.Pipe()
	defer far.Close()
	fd, err := Bridge(core)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("descriptor is inheritable across exec")
	}
	if typ, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || typ != unix.SOCK_STREAM {
		t.Fatal("descriptor is not a stream socket")
	}
	name, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	// An unnamed socket has an empty path; x/sys renders Linux's all-zero
	// path as "@", while any bound or abstract name would be longer.
	if address, ok := name.(*unix.SockaddrUnix); !ok || (address.Name != "" && address.Name != "@") {
		t.Fatalf("descriptor is bound to a reachable address: %#v", name)
	}
	if status, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0); err != nil || status&unix.O_NONBLOCK != 0 {
		t.Fatal("descriptor is not blocking")
	}
	if err := checkNoSigpipe(fd); err != nil {
		t.Fatal(err)
	}
}

func TestPartialIOCarriesBytesBothWays(t *testing.T) {
	core, far := net.Pipe()
	defer far.Close()
	fd, err := Bridge(core)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	setTimeout(t, fd, 5*time.Second)
	payload := make([]byte, 3<<20)
	rand.Read(payload)
	// Echo in small, odd-sized reads so both directions see partial transfers.
	go func() {
		buffer := make([]byte, 1021)
		for {
			n, err := far.Read(buffer)
			if n > 0 {
				if _, err := far.Write(buffer[:n]); err != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	written := make(chan error, 1)
	go func() {
		for offset := 0; offset < len(payload); {
			end := min(offset+7919, len(payload))
			if _, err := writeAll(fd, payload[offset:end]); err != nil {
				written <- err
				return
			}
			offset = end
		}
		written <- nil
	}()
	echoed := make([]byte, len(payload))
	for got := 0; got < len(echoed); {
		n, err := unix.Read(fd, echoed[got:min(got+4093, len(echoed))])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 {
			t.Fatalf("read after %d bytes: n=%d err=%v", got, n, err)
		}
		got += n
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatal("bridged bytes were reordered or corrupted")
	}
}

func TestStalledReaderBlocksWriterWithBoundedBuffering(t *testing.T) {
	core, far := net.Pipe() // unbuffered: the bridge cannot hide a stalled reader
	defer far.Close()
	fd, err := Bridge(core)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	payload := make([]byte, 16<<20)
	rand.Read(payload)
	var accepted atomic.Int64
	done := make(chan error, 1)
	go func() {
		for offset := 0; offset < len(payload); {
			// Small writes: a blocking write of the whole payload would only
			// return when everything was sent, hiding progress.
			n, err := unix.Write(fd, payload[offset:min(offset+4<<10, len(payload))])
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				done <- err
				return
			}
			offset += n
			accepted.Add(int64(n))
		}
		done <- nil
	}()
	time.Sleep(300 * time.Millisecond)
	stalled := accepted.Load()
	if stalled >= 4<<20 {
		t.Fatalf("writer was not held back: %d bytes accepted with no reader", stalled)
	}
	select {
	case err := <-done:
		t.Fatal("writer finished without a reader", err)
	default:
	}
	received := make([]byte, len(payload))
	if _, err := io.ReadFull(far, received); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(received, payload) {
		t.Fatal("backpressured bytes were corrupted")
	}
	t.Logf("accepted %d bytes while the reader was stalled", stalled)
}

func TestClosingDescriptorClosesCoreStream(t *testing.T) {
	core, far := net.Pipe()
	fd, err := Bridge(core)
	if err != nil {
		t.Fatal(err)
	}
	if unix.Close(fd) != nil {
		t.Fatal("close failed")
	}
	far.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := far.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("core stream stayed open after the host closed its descriptor", err)
	}
}

func TestShutdownWriteEndsWholeStream(t *testing.T) {
	core, far := net.Pipe()
	defer far.Close()
	fd, err := Bridge(core)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	setTimeout(t, fd, 3*time.Second)
	if unix.Shutdown(fd, unix.SHUT_WR) != nil {
		t.Fatal("shutdown failed")
	}
	far.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := far.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("half-close was carried instead of ending the stream", err)
	}
	expectEOF(t, fd)
}

func TestCoreCloseGivesEOFThenEPIPE(t *testing.T) {
	core, far := net.Pipe()
	fd, err := Bridge(core)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	far.Close() // what revoke, forget, disconnect or reset do to the tunnel
	expectEOF(t, fd)
	var writeErr error
	for range 10 { // the first write may still be accepted into the buffer
		if _, writeErr = unix.Write(fd, []byte("x")); writeErr != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !errors.Is(writeErr, unix.EPIPE) {
		t.Fatal("write after core close did not fail with EPIPE", writeErr)
	}
}

// openDescriptors lists names only. /dev/fd includes the descriptor that reads
// it, and Go 1.26's os.ReadDir on macOS (the darwin-amd64 floor toolchain)
// stats entries and fails with "fstatat /dev/fd: bad file descriptor".
func openDescriptors(t *testing.T) int {
	t.Helper()
	dir, err := os.Open("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		t.Fatal(err)
	}
	return len(names)
}

func TestRepeatedBridgesReleaseGoroutinesAndDescriptors(t *testing.T) {
	baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)
	for i := range 1000 {
		core, far := net.Pipe()
		fd, err := Bridge(core)
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 {
			unix.Close(fd)
			far.Close()
		} else {
			far.Close()
			unix.Close(fd)
		}
	}
	awaitTrue(t, "bridge goroutines to exit", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
	awaitTrue(t, "descriptors to close", func() bool { return openDescriptors(t) <= baseFDs })
}

func TestBridgeFailureClosesStream(t *testing.T) {
	// Exhaust the descriptor limit so socketpair fails; Bridge must still own
	// and close the stream it was given.
	var limit unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &limit) != nil {
		t.Fatal("getrlimit")
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	core, far := net.Pipe()
	lowered := unix.Rlimit{Cur: uint64(openDescriptors(t) + 1), Max: limit.Max}
	if unix.Setrlimit(unix.RLIMIT_NOFILE, &lowered) != nil {
		t.Skip("cannot lower descriptor limit")
	}
	var fillers []int
	for {
		fd, err := unix.Dup(int(null.Fd()))
		if err != nil {
			break
		}
		fillers = append(fillers, fd)
	}
	fd, err := Bridge(core)
	for _, filler := range fillers {
		unix.Close(filler)
	}
	unix.Setrlimit(unix.RLIMIT_NOFILE, &limit)
	if err == nil {
		unix.Close(fd)
		t.Fatal("bridge reported success without a descriptor")
	}
	if fd != -1 {
		t.Fatal("failed bridge returned a descriptor")
	}
	far.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := far.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("failed bridge leaked the stream", err)
	}
}

// stuckConn is a peer that never reads and never sends: Write blocks after
// accepting nothing, Read blocks, and only Close releases them.
type stuckConn struct {
	writing chan struct{}
	closed  chan struct{}
	once    sync.Once
	signal  sync.Once
}

func newStuckConn() *stuckConn {
	return &stuckConn{writing: make(chan struct{}), closed: make(chan struct{})}
}
func (c *stuckConn) Read([]byte) (int, error) { <-c.closed; return 0, net.ErrClosed }
func (c *stuckConn) Write([]byte) (int, error) {
	c.signal.Do(func() { close(c.writing) })
	<-c.closed
	return 0, net.ErrClosed
}
func (c *stuckConn) Close() error                     { c.once.Do(func() { close(c.closed) }); return nil }
func (c *stuckConn) LocalAddr() net.Addr              { return nil }
func (c *stuckConn) RemoteAddr() net.Addr             { return nil }
func (c *stuckConn) SetDeadline(time.Time) error      { return nil }
func (c *stuckConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stuckConn) SetWriteDeadline(time.Time) error { return nil }

func TestClosingDescriptorReleasesBlockedForwarding(t *testing.T) {
	for _, pending := range []int{1, 256 << 10} {
		t.Run(fmt.Sprintf("%d_bytes_queued", pending), func(t *testing.T) {
			baseGoroutines := runtime.NumGoroutine()
			stuck := newStuckConn()
			fd, err := Bridge(stuck)
			if err != nil {
				t.Fatal(err)
			}
			setTimeout(t, fd, 200*time.Millisecond)
			// The first chunk reaches stuck.Write and blocks there; the rest
			// stays queued in the socket, unread.
			payload := make([]byte, pending)
			for offset := 0; offset < len(payload); {
				n, err := unix.Write(fd, payload[offset:])
				if errors.Is(err, unix.EINTR) {
					continue
				}
				if err != nil {
					break // the socket buffer is full: forwarding is blocked
				}
				offset += n
			}
			select {
			case <-stuck.writing:
			case <-time.After(3 * time.Second):
				t.Fatal("forwarding never reached the stream")
			}
			unix.Close(fd)
			select {
			case <-stuck.closed:
			case <-time.After(3 * time.Second):
				t.Fatal("closing the descriptor left the blocked stream open")
			}
			awaitTrue(t, "bridge goroutines to exit", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
		})
	}
}
