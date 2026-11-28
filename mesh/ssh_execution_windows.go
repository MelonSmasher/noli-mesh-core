//go:build windows

package mesh

// sshExecution: the Windows helper has no SSH execution (no ConPTY session
// host), so its SSH routes answer 501 Not Implemented to a granted controller,
// which reports ErrSSHUnsupported. Never accepted and then dropped.
const sshExecution = false
