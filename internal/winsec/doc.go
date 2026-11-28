// Package winsec holds the Windows security primitives the desktop helper's
// private state and local IPC rely on: the current user's SID, owner-only
// security descriptors, handle-based owner and DACL checks, opens that only
// let a pipe server identify this process, and handle-based deletion. Other
// platforms use mode bits and Unix sockets instead, so the package is empty
// there.
package winsec
