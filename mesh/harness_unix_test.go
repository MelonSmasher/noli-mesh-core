//go:build unix

package mesh

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// makePrivateTemp: /tmp is short enough for a macOS Unix socket path.
func makePrivateTemp() (string, error) { return os.MkdirTemp("/tmp", "noli-mesh-") }

func listenControl(path string) (*net.UnixListener, error) {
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

const sshTestSleep = "sleep 120"
