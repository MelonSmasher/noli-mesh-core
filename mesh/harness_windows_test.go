//go:build windows

package mesh

import (
	"net"
	"os"
	"path/filepath"
)

// makePrivateTemp: a temporary directory inherits its parent's DACL, which the
// helper refuses, so this one is made as the helper makes its own.
func makePrivateTemp() (string, error) {
	dir, err := os.MkdirTemp("", "noli-mesh-")
	if err == nil {
		err = os.Remove(dir)
	}
	if err == nil {
		err = privateDir(dir)
	}
	return dir, err
}

// listenControl stands in for internal/desktop's control pipe, which has its
// own tests: Windows has Unix sockets too, and this harness only needs a stream.
func listenControl(path string) (net.Listener, error) {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	return net.Listen("unix", path)
}
