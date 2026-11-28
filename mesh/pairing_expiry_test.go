//go:build unix

package mesh

import (
	"testing"
	"time"
)

// The target starts its 120 s window when it receives the offer, after the
// initiator sent it but before the initiator learns its own deadline. The
// target therefore closes first at the end of its window; the initiator must
// report that as an expiry, not as a connection failure.
func TestOutgoingPairingReportsTargetWindowEndAsExpired(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "a", "", "")
	b := startNode(t, network, "b", "", "")
	p := beginPair(t, a, b)
	// Model the moment b's window ends while a's own countdown still runs.
	a.Node.mu.Lock()
	a.Node.pairs[p.RequestID].peerExpiresMS = time.Now().Add(-time.Millisecond).UnixMilli()
	initiatorExpires := a.Node.pairs[p.RequestID].view.ExpiresMS
	a.Node.mu.Unlock()
	b.Node.mu.Lock()
	b.Node.pairs[p.RequestID].view.ExpiresMS = time.Now().Add(-time.Millisecond).UnixMilli()
	b.Node.mu.Unlock()
	if findPair(b.Node, p.RequestID).State != "expired" { // expiry closes the target's side
		t.Fatal("target window did not expire")
	}
	await(t, func() bool { return findPair(a.Node, p.RequestID).State != "pending" })
	got := findPair(a.Node, p.RequestID)
	if got.State != "expired" || got.Error != nil || got.Code != "" {
		t.Fatalf("initiator reported %q (%v) when the target's window ended", got.State, got.Error)
	}
	if time.Now().UnixMilli() >= initiatorExpires {
		t.Fatal("test did not run inside the initiator's own window")
	}
	// Negative control: a close well inside both windows is still an error.
	early := beginPair(t, a, b)
	mustControl(t, b, controlRequest{Op: "pair_reject", RequestID: early.RequestID}, nil)
	await(t, func() bool { return findPair(a.Node, early.RequestID).State != "pending" })
	if got := findPair(a.Node, early.RequestID); got.State != "error" || got.Error == nil {
		t.Fatalf("early close reported %q", got.State)
	}
	if len(a.Node.status().Servers) != 0 || len(b.Node.status().Controllers) != 0 {
		t.Fatal("expired or refused pairing granted access")
	}
}
