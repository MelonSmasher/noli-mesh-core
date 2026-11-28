package fdbridge

import "golang.org/x/sys/unix"

// Darwin's poll reports a socket whose peer closed or shut down writing as
// POLLHUP (kqueue EV_EOF), even while unread data is queued.
const (
	hangupEvents = unix.POLLIN
	hangupMask   = unix.POLLHUP | unix.POLLERR | unix.POLLNVAL
)
