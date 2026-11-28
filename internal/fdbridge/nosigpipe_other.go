//go:build unix && !darwin

package fdbridge

// Linux and Android have no SO_NOSIGPIPE. Android app processes inherit an
// ignored SIGPIPE from zygote, so native writers receive EPIPE; other Linux
// hosts must ignore SIGPIPE or write with MSG_NOSIGNAL.
func noSigpipe(int) error { return nil }
