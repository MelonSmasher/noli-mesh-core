package desktop

import (
	"strings"
	"testing"
)

// The derivation's contract vectors, shared with noli-platform's ipc tests
// (SHA-256 of the UTF-8 path, then the key).
func TestPipeNamesMatchNoliVectors(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	vectors := map[string]string{
		"/run/noli/mesh.sock":                               `\\.\pipe\noli-c6a80d7a67c301c35f98375c0e769d2175b9ac1ddc0f502550b01f59673277dc-` + key,
		`C:\Users\noli\AppData\Local\Noli\server\mesh.sock`: `\\.\pipe\noli-aa491d7e7cb33185c7ba27c4cf846df3fb832b441e526ad9d052d223b3483248-` + key,
	}
	for path, want := range vectors {
		if got := pipeName(path, key); got != want {
			t.Fatalf("pipeName(%q) = %q, want %q", path, got, want)
		}
	}
	if pipeName("/run/noli/mesh.sock", key) == pipeName("/run/noli/server.sock", key) {
		t.Fatal("distinct endpoints share a pipe name")
	}
	if pipeName("/run/noli/mesh.sock", key) == pipeName("/run/noli/mesh.sock", "fedcba9876543210fedcba9876543210") {
		t.Fatal("distinct keys share a pipe name")
	}
	if got := len(pipeName(strings.Repeat("x", 4096), key)); got != len(`\\.\pipe\noli-`)+64+1+32 {
		t.Fatalf("a long path gives a %d-character name", got)
	}
}

func TestPipeKeysAreThirtyTwoLowercaseHexDigits(t *testing.T) {
	for key, want := range map[string]bool{
		"0123456789abcdef0123456789abcdef":  true,
		"0123456789ABCDEF0123456789abcdef":  false,
		"0123456789abcdef0123456789abcde":   false,
		"0123456789abcdef0123456789abcdef0": false,
		"0123456789abcdef0123456789abcdeg":  false,
		"":                                  false,
	} {
		if isPipeKey(key) != want {
			t.Fatalf("isPipeKey(%q) != %v", key, want)
		}
	}
}
