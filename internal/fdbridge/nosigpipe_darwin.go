package fdbridge

import "golang.org/x/sys/unix"

// GOOS=ios also satisfies the darwin build constraint. Without SO_NOSIGPIPE a
// native write after the core closes its end would raise SIGPIPE in the app.
func noSigpipe(fd int) error {
	return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_NOSIGPIPE, 1)
}
