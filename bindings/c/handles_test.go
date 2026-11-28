package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MelonSmasher/noli-mesh-core/mesh"
)

func scratchDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "noli-mesh-handles-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func instanceID(t *testing.T, n *mesh.Node) string {
	t.Helper()
	data, _ := json.Marshal(n.Status())
	var status struct {
		InstanceID string `json:"instance_id"`
	}
	json.Unmarshal(data, &status)
	return status.InstanceID
}

// A call admitted before close keeps the process slot, so neither the same
// directory nor another can be opened, reset and then overwritten by the
// stale call when it resumes.
func TestCloseDrainsAdmittedCallsBeforeFreeingTheSlot(t *testing.T) {
	root := scratchDir(t)
	dir, other := filepath.Join(root, "state"), filepath.Join(root, "other")
	keys := newMemoryProtector()
	handle, err := handles.open(dir, "Phone", keys)
	if err != nil {
		t.Fatal(err)
	}
	original := instanceID(t, handles.nodes[handle].node)
	inFlight, release, err := handles.acquire(handle)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- handles.close(handle) }()
	for start := time.Now(); ; time.Sleep(time.Millisecond) {
		_, done, err := handles.acquire(handle)
		if err != nil {
			break
		}
		done()
		if time.Since(start) > 5*time.Second {
			t.Fatal("close never started")
		}
	}
	// While the call is in flight: no new calls on the handle, and the slot
	// stays taken for both directories.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, _, err := handles.acquire(handle); !errors.Is(err, errHandle) {
			t.Fatal("closing handle admitted a new call", err)
		}
		for _, d := range []string{dir, other} {
			if h, err := handles.open(d, "Phone", newMemoryProtector()); !errors.Is(err, errOneNode) {
				if err == nil {
					// What the race allows without draining: reopen and reset,
					// which the stale call below then overwrites.
					n := handles.nodes[h].node
					n.Logout()
					handles.close(h)
				}
				t.Fatalf("open of %s during close: %v", filepath.Base(d), err)
			}
		}
		select {
		case err := <-closed:
			t.Fatal("close returned while a call was in flight", err)
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := handles.close(handle); !errors.Is(err, errHandle) {
		t.Fatal("second close while closing", err)
	}

	// The stale call resumes after the node closed: it cannot write state.
	if err := inFlight.node.Disconnect(); !errors.Is(err, mesh.ErrClosed) || codeOf(err, codeStorage) != codeHandle {
		t.Fatal("stale disconnect after close", err)
	}
	release()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("close did not finish after the call completed")
	}

	again, err := handles.open(dir, "Phone", keys)
	if err != nil {
		t.Fatal(err)
	}
	defer handles.close(again)
	if again == handle {
		t.Fatal("handle reused")
	}
	n, done, err := handles.acquire(again)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if id := instanceID(t, n.node); id != original {
		t.Fatal("identity changed across close and reopen")
	}
}
