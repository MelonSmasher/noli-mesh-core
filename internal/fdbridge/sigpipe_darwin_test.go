package fdbridge

import (
	"errors"

	"golang.org/x/sys/unix"
)

func checkNoSigpipe(fd int) error {
	if value, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_NOSIGPIPE); err != nil || value == 0 {
		return errors.New("descriptor can raise SIGPIPE")
	}
	return nil
}
