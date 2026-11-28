//go:build unix

package mesh

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func seedTailscaleState(t *testing.T, h *Node) string {
	t.Helper()
	path := filepath.Join(h.store.dir, "tailscale")
	if err := os.MkdirAll(filepath.Join(path, "profiles", "old"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tailscaled.state", "tailscaled.log.conf", "profiles/old/credentials", "cache"} {
		if err := os.WriteFile(filepath.Join(path, name), []byte("disposable old identity"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func assertReset(t *testing.T, h *Node, oldID string, oldKey []byte) {
	t.Helper()
	s := h.status()
	if s.Enabled || s.State != "disabled" || s.AuthURL != nil || len(s.Servers) != 0 || len(s.Controllers) != 0 || len(s.Peers) != 0 || len(s.Pairings) != 0 || s.InstanceID == oldID {
		t.Fatal("reset retained enrollment, pairings, peers or application identity")
	}
	state := readPersistedState(t, h.store.dir)
	if state.Enabled || state.ResetPending || bytes.Equal(state.Key, oldKey) || len(state.Outgoing) != 0 || len(state.Incoming) != 0 || len(state.Peers) != 0 {
		t.Fatal("reset did not persist fresh disabled state")
	}
	if _, err := os.Lstat(filepath.Join(h.store.dir, "tailscale")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reset retained Tailscale credentials or caches")
	}
}

func TestLogoutClearsBothDirectionsAndRekeys(t *testing.T) {
	for _, disconnected := range []bool{false, true} {
		t.Run(map[bool]string{false: "online", true: "disconnected"}[disconnected], func(t *testing.T) {
			network := newNetwork()
			ingress, _ := echoIngress(t)
			a := startNode(t, network, "a", "", ingress)
			b := startNode(t, network, "b", "", ingress)
			pairNodes(t, a, b)
			pairNodes(t, b, a)
			out := controlDial(t, a, b.Node.id)
			defer out.Close()
			in := controlDial(t, b, a.Node.id)
			defer in.Close()
			assertEcho(t, out)
			assertEcho(t, in)
			beginPair(t, a, b)
			oldID, oldKey := a.Node.id, bytes.Clone(a.Node.disk.Key)
			seedTailscaleState(t, a.Node)
			if disconnected {
				mustControl(t, a, controlRequest{Op: "disconnect"}, nil)
				if len(a.Node.status().Servers) != 1 || len(a.Node.status().Controllers) != 1 {
					t.Fatal("disconnect must preserve pairings")
				}
			}
			mustControl(t, a, controlRequest{Op: "logout"}, nil)
			assertClosed(t, in)
			assertClosed(t, out)
			assertReset(t, a.Node, oldID, oldKey)
			newID := a.Node.id
			a.close()
			h, err := openHelper(filepath.Join(a.dir, "state"), "a", ingress)
			if err != nil {
				t.Fatal(err)
			}
			defer h.close()
			assertReset(t, h, oldID, oldKey)
			if h.id != newID || h.run != nil {
				t.Fatal("restart changed the reset identity or enabled networking")
			}
			// Reconnect with the new application key: the other device's saved
			// pins must not silently authorize this new identity.
			h.mu.Lock()
			h.disk.Enabled = true
			err = h.store.save(h.disk)
			h.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			backend := &testBackend{network: network, id: "a"}
			h.startRun(backend, false)
			await(t, func() bool { return h.status().State == "online" })
			if _, err := b.Node.dialTunnel(oldID); err == nil {
				t.Fatal("old pairing authorized the reset identity")
			}
			if _, err := h.dialTunnel(b.Node.id); err == nil {
				t.Fatal("reset restored an outgoing grant")
			}
			mustControl(t, b, controlRequest{Op: "forget", InstanceID: oldID}, nil)
			mustControl(t, b, controlRequest{Op: "revoke", ControllerID: oldID}, nil)
			listener, err := listenControl(a.control)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			fresh := &testNode{Node: h, dir: a.dir, control: a.control, listener: listener, backend: backend}
			go h.serveControl(listener)
			pairNodes(t, fresh, b)
			pairNodes(t, b, fresh)
			freshOut := controlDial(t, fresh, b.Node.id)
			defer freshOut.Close()
			assertEcho(t, freshOut)
			freshIn := controlDial(t, b, fresh.Node.id)
			defer freshIn.Close()
			assertEcho(t, freshIn)
		})
	}
}

func TestLogoutPersistenceFailure(t *testing.T) {
	for _, afterRename := range []bool{false, true} {
		t.Run(map[bool]string{false: "before_commit", true: "after_commit"}[afterRename], func(t *testing.T) {
			network := newNetwork()
			a := startNode(t, network, "a", "", "")
			oldID := a.Node.id
			path := seedTailscaleState(t, a.Node)
			restore := injectPersistenceFault(t, a.Node, afterRename)
			err := controlCall(t, a, controlRequest{Op: "logout"}, nil)
			if err == nil {
				t.Fatal("reset hid persistence failure")
			}
			assertVisibleStatePersisted(t, a.Node)
			if afterRename {
				if a.Node.status().Enabled || a.Node.id == oldID || !a.Node.disk.ResetPending {
					t.Fatal("committed reset restored old identity or networking")
				}
				if err := a.Node.enable(true); err == nil {
					t.Fatal("incomplete reset allowed reuse of credentials")
				}
			} else {
				if !a.Node.status().Enabled || a.Node.id != oldID {
					t.Fatal("uncommitted reset changed active identity")
				}
				if _, err := os.Stat(path); err != nil {
					t.Fatal("uncommitted reset removed credentials")
				}
			}
			restore()
			mustControl(t, a, controlRequest{Op: "logout"}, nil)
			if a.Node.disk.ResetPending {
				t.Fatal("retry did not finish reset")
			}
		})
	}
}

func TestInterruptedLogoutFinishesBeforeStartup(t *testing.T) {
	h, err := openHelper(filepath.Join(privateTemp(t), "state"), "a", "")
	if err != nil {
		t.Fatal(err)
	}
	seedTailscaleState(t, h)
	h.disk.ResetPending = true
	if err := h.store.save(h.disk); err != nil {
		t.Fatal(err)
	}
	h.close()
	restarted, err := openHelper(h.store.dir, "a", "")
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.close()
	if restarted.disk.ResetPending || restarted.run != nil {
		t.Fatal("startup did not finish reset before networking")
	}
	if _, err := os.Stat(filepath.Join(h.store.dir, "tailscale")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("startup retained interrupted reset credentials")
	}
}

func TestLogoutDoesNotFollowTailscaleSymlink(t *testing.T) {
	h, err := openHelper(filepath.Join(privateTemp(t), "state"), "a", "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	outside := privateTemp(t)
	sentinel := filepath.Join(outside, "system-tailscale")
	if err := os.WriteFile(sentinel, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(h.store.dir, "tailscale")); err != nil {
		t.Fatal(err)
	}
	if err := h.logout(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(sentinel)
	if err != nil || string(data) != "untouched" {
		t.Fatal("reset modified configuration outside the embedded node directory")
	}
}
