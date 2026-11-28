package fdbridge

import "golang.org/x/sys/unix"

// Linux (and Android) report the peer's close or shutdown(SHUT_WR) of an
// AF_UNIX stream as POLLRDHUP, and a full close as POLLHUP, even while unread
// data is queued.
const (
	hangupEvents = unix.POLLIN | unix.POLLRDHUP
	hangupMask   = unix.POLLHUP | unix.POLLRDHUP | unix.POLLERR | unix.POLLNVAL
)
