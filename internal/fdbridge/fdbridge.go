//go:build unix

// Package fdbridge hands a Go stream to native code as an owned socket
// descriptor, as libtailscale does for its connections: no listening socket,
// port or path exists, so nothing else on the device can reach the stream.
package fdbridge

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// Bridge connects conn to one end of a new AF_UNIX stream socketpair and
// returns the other end. The caller owns the returned descriptor and must close
// it exactly once. Bridge owns conn from the moment it is called, including on
// error.
//
// The descriptor is blocking, close-on-exec and, on Darwin/iOS, SO_NOSIGPIPE.
// Bytes are copied in bounded 32 KiB chunks; when either side stops reading,
// the kernel socket buffers fill and writers block, so backpressure reaches the
// peer. An end-of-stream on either side, including shutdown(SHUT_WR), closes
// both: half-close is not carried. Closing the descriptor closes conn; closing
// conn (revoke, forget, disconnect, reset) makes the descriptor read EOF and
// writes fail with EPIPE.
//
// Closing the descriptor is noticed independently of the copy loops: when the
// peer has stopped reading, the outgoing loop can be blocked writing to conn
// and the incoming loop blocked reading from it, and neither would ever read
// the descriptor's EOF. A third goroutine waits for the socket to report the
// hangup without consuming data and then closes both sides, so a closed
// descriptor always releases the stream and all three goroutines, with no
// data-path timeout.
func Bridge(conn net.Conn) (int, error) {
	local, watch, remote, err := socketPair()
	if err != nil {
		conn.Close()
		return -1, err
	}
	go bridge(local, watch, conn)
	return remote, nil
}

func bridge(local, watch, conn net.Conn) {
	var once sync.Once
	stop := func() {
		once.Do(func() {
			local.Close()
			conn.Close()
			watch.Close()
		})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); copyStream(local, conn); stop() }()
	go func() { defer wg.Done(); awaitHangup(watch); stop() }()
	copyStream(conn, local)
	stop()
	wg.Wait()
}

// awaitHangup returns once the caller's end of the pair is closed or shut down
// for writing, or once watch itself is closed. watch is a separate descriptor
// for the same socket, so waiting never contends with the copy loops' reads.
// The runtime poller wakes it on readability, which includes the hangup; each
// wake checks the hangup flags with a zero-timeout poll, so queued data that
// the blocked copy loop has not read yet does not hide the close.
func awaitHangup(watch net.Conn) {
	sc, ok := watch.(syscall.Conn)
	if !ok {
		return
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return
	}
	raw.Read(func(fd uintptr) bool { return hungUp(int(fd)) })
}

func hungUp(fd int) bool {
	fds := []unix.PollFd{{Fd: int32(fd), Events: hangupEvents}}
	for {
		n, err := unix.Poll(fds, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err != nil || (n > 0 && fds[0].Revents&hangupMask != 0)
	}
}

func copyStream(dst io.Writer, src io.Reader) {
	buffer := make([]byte, 32<<10)
	io.CopyBuffer(dst, src, buffer)
}

// socketPair returns two Go-owned net.Conns for one end (one for copying, one
// for watching for hangup) and a raw descriptor for the caller's end.
func socketPair() (local, watch net.Conn, remote int, err error) {
	// Hold ForkLock so a concurrent fork cannot inherit the pair before CLOEXEC.
	syscall.ForkLock.RLock()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(fds[0])
		unix.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, -1, errors.New("cannot create stream socket pair")
	}
	if err := noSigpipe(fds[1]); err != nil {
		unix.Close(fds[0])
		unix.Close(fds[1])
		return nil, nil, -1, errors.New("cannot configure stream socket")
	}
	file := os.NewFile(uintptr(fds[0]), "noli-mesh-stream")
	defer file.Close()
	// Each FileConn duplicates the descriptor.
	local, err = net.FileConn(file)
	if err == nil {
		watch, err = net.FileConn(file)
		if err != nil {
			local.Close()
		}
	}
	if err != nil {
		unix.Close(fds[1])
		return nil, nil, -1, errors.New("cannot wrap stream socket")
	}
	return local, watch, fds[1], nil
}
