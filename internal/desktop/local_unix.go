//go:build unix

package desktop

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Local IPC on Unix: Unix sockets in a private (0700) directory, mode 0600.

func secureProcess() error {
	// Socket creation must not have a mode-0777 exposure window.
	syscall.Umask(0077)
	return nil
}

func privateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return errors.New("cannot create private directory")
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Getuid()) || st.Mode&0077 != 0 {
		return errors.New("directory must be owned by this user with mode 0700")
	}
	return nil
}

func dialLocal(ctx context.Context, path string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "unix", path)
}

func listenControl(path string) (net.Listener, error) {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != uint32(os.Getuid()) {
			return nil, errors.New("unsafe existing control socket")
		}
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			conn.Close()
			return nil, errors.New("control socket already in use")
		}
		if err := os.Remove(path); err != nil {
			return nil, errors.New("cannot replace stale control socket")
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, errors.New("cannot inspect control socket")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errors.New("cannot open control socket")
	}
	if err := os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, errors.New("cannot secure control socket")
	}
	return listener, nil
}
