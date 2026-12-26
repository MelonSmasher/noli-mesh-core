//go:build windows

package sshhost

import "errors"

// resolveSSHSocket: forwarding to a Unix socket isn't offered on Windows, where
// nothing the sessions serve listens on one. TCP forwarding is.
func resolveSSHSocket(string) (string, error) { return "", errors.ErrUnsupported }
