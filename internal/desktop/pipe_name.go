package desktop

import (
	"crypto/sha256"
	"encoding/hex"
)

// Windows endpoint names, shared with Noli (noli-platform's ipc module) and
// OMP's bridge extension. Every endpoint is named by the socket path the Unix
// build uses. On Windows a listener claims that path the way a Unix socket file
// does: it creates a private file there (refused if one exists) holding a fresh
// random key of 32 lowercase hex digits, and listens on
// \\.\pipe\noli-<hex>-<key>, where <hex> is the lowercase hex SHA-256 of the
// path's UTF-8 bytes exactly as given. Clients read the key from the file, which
// only the user can read, so other accounts can neither predict nor squat the
// name. The derivation is pure so its vectors are checked on every platform.

const pipeKeyLength = 32

func pipeName(endpoint, key string) string {
	digest := sha256.Sum256([]byte(endpoint))
	return `\\.\pipe\noli-` + hex.EncodeToString(digest[:]) + "-" + key
}

func isPipeKey(key string) bool {
	if len(key) != pipeKeyLength {
		return false
	}
	for i := range len(key) {
		if !('0' <= key[i] && key[i] <= '9' || 'a' <= key[i] && key[i] <= 'f') {
			return false
		}
	}
	return true
}
