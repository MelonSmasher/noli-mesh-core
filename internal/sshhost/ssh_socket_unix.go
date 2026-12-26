//go:build unix

package sshhost

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// resolveSSHSocket is the canonical path of a streamlocal socket the session
// may reach, or an error.
func resolveSSHSocket(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("private Unix socket required")
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	address := filepath.Join(parent, filepath.Base(path))
	return address, safeSSHSocket(address)
}

// A streamlocal socket must be owned by the helper user and live inside a
// private user-owned directory. Ancestors cannot be replaceable by another
// user: only root/user ownership and sticky shared directories are allowed.
func safeSSHSocket(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
		return errors.New("private Unix socket required")
	}
	var socket unix.Stat_t
	if unix.Lstat(path, &socket) != nil || socket.Mode&unix.S_IFMT != unix.S_IFSOCK || socket.Uid != uint32(os.Geteuid()) {
		return errors.New("private Unix socket required")
	}
	parent := filepath.Dir(path)
	// Canonicalize platform aliases (e.g. /var -> /private/var on macOS), then
	// check the canonical chain. The immediate directory must be private.
	parent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return errors.New("private Unix socket required")
	}
	var dir unix.Stat_t
	if unix.Lstat(parent, &dir) != nil || dir.Mode&unix.S_IFMT != unix.S_IFDIR || dir.Uid != uint32(os.Geteuid()) || dir.Mode&0077 != 0 {
		return errors.New("private Unix socket directory required")
	}
	for current := filepath.Dir(parent); ; current = filepath.Dir(current) {
		if unix.Lstat(current, &dir) != nil || dir.Mode&unix.S_IFMT != unix.S_IFDIR || (dir.Uid != 0 && dir.Uid != uint32(os.Geteuid())) || (dir.Mode&0022 != 0 && dir.Mode&unix.S_ISVTX == 0) {
			return errors.New("unsafe Unix socket ancestor")
		}
		if current == filepath.Dir(current) {
			break
		}
	}
	return nil
}
