package sshhost

import "golang.org/x/sys/unix"

// kqueue observes exit without wait/reap. A zombie retains its PID until the
// caller has killed any remaining members of the session process group.
func waitSSHProcessExit(pid int) {
	queue, err := unix.Kqueue()
	if err != nil {
		return
	} // Caller kills the still-owned group before reaping.
	defer unix.Close(queue)
	change := unix.Kevent_t{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}
	events := make([]unix.Kevent_t, 1)
	for {
		_, err := unix.Kevent(queue, []unix.Kevent_t{change}, events, nil)
		if err != unix.EINTR {
			return
		}
	}
}
