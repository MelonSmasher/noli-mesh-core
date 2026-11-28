package mesh

import (
	"errors"
	"path/filepath"
	"testing"

	"tailscale.com/net/netmon"
)

// The pinned Darwin default-route override cannot be cleared (it ignores ""),
// so the core never sets it: a reported interface that stays up with an
// address would otherwise remain the default route after the path is lost.
func TestDarwinNeverSetsTheStickyDefaultRouteOverride(t *testing.T) {
	if _, err := netmon.OSDefaultRoute(); err == nil {
		t.Skip("an override was set earlier in this process")
	}
	h, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	// lo0 is always up with an address: exactly the case that sticks.
	if err := h.SetNetwork(Network{DefaultInterface: "lo0"}); !errors.Is(err, ErrInvalidNetwork) {
		t.Fatal("a default interface was accepted on Darwin", err)
	}
	if err := h.SetNetwork(Network{}); err != nil {
		t.Fatal(err)
	}
	if d, err := netmon.OSDefaultRoute(); err == nil {
		t.Fatalf("netmon holds an app-set default route %q that a lost path could never clear", d.InterfaceName)
	}
}
