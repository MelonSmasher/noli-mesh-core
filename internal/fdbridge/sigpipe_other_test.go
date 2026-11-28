//go:build unix && !darwin

package fdbridge

// Linux has no per-socket SIGPIPE switch; see nosigpipe_other.go.
func checkNoSigpipe(int) error { return nil }
