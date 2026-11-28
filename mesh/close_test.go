//go:build unix

package mesh

import (
	"errors"
	"path/filepath"
	"testing"
)

// A call that holds a Node across Close (for example an ABI call racing
// noli_mesh_close) must not write state after the lock is released: by then
// the directory may belong to a reopened and reset node.
func TestClosedNodeCannotOverwriteReopenedState(t *testing.T) {
	spki := []byte("paired server key")
	serverID := fingerprint(spki)
	for _, stale := range []string{"disconnect", "forget"} {
		t.Run(stale, func(t *testing.T) {
			dir := filepath.Join(privateTemp(t), "state")
			old, err := OpenController(dir, "phone")
			if err != nil {
				t.Fatal(err)
			}
			old.mu.Lock()
			old.disk.Enabled = true
			old.disk.Outgoing[serverID] = outgoingGrant{PairedServer: PairedServer{InstanceID: serverID, PeerID: "server", Name: "s"}, SPKI: spki}
			err = old.store.save(old.disk)
			old.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			oldID := old.id
			old.Close()

			reopened, err := OpenController(dir, "phone")
			if err != nil {
				t.Fatal(err)
			}
			if err := reopened.Logout(); err != nil {
				t.Fatal(err)
			}
			resetID := reopened.id
			if resetID == oldID {
				t.Fatal("reset kept the identity")
			}

			switch stale {
			case "disconnect":
				err = old.Disconnect()
			case "forget":
				err = old.Forget(serverID)
			}
			if !errors.Is(err, ErrClosed) {
				t.Fatalf("%s on a closed node: %v", stale, err)
			}
			reopened.Close()
			check, err := OpenController(dir, "phone")
			if err != nil {
				t.Fatal(err)
			}
			defer check.Close()
			if check.id != resetID || len(check.disk.Outgoing) != 0 {
				t.Fatalf("closed node's %s overwrote the reset state (identity %s, want %s)", stale, check.id[:8], resetID[:8])
			}
		})
	}
}
