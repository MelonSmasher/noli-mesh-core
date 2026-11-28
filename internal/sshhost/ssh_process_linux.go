package sshhost

import "golang.org/x/sys/unix"

// WNOWAIT observes termination without releasing the leader PID. The caller
// cleans up its process group before cmd.Wait performs the one actual reap.
func waitSSHProcessExit(pid int) {
	for {
		err := unix.Waitid(unix.P_PID, pid, nil, unix.WEXITED|unix.WNOWAIT, nil)
		if err != unix.EINTR {
			return
		}
	}
}
