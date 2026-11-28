//go:build unix

package mesh

import (
	"encoding/json"
	"errors"
	"testing"
)

// pairWithRole completes one pairing in which the host approves with role ("" is
// an IPC v1 approval that omits it).
func pairWithRole(t *testing.T, a, b *testNode, role string) Pairing {
	t.Helper()
	p := beginPair(t, a, b)
	mustControl(t, b, controlRequest{Op: "pair_approve", RequestID: p.RequestID, Role: role}, nil)
	await(t, func() bool { return findPair(a.Node, p.RequestID).State == "approved" })
	mustControl(t, a, controlRequest{Op: "pair_confirm", RequestID: p.RequestID}, nil)
	await(t, func() bool {
		return findPair(a.Node, p.RequestID).State == "complete" && findPair(b.Node, p.RequestID).State == "complete"
	})
	return p
}

func onlyController(t *testing.T, n *testNode) Controller {
	t.Helper()
	controllers := n.Node.status().Controllers
	if len(controllers) != 1 {
		t.Fatalf("want one controller, have %d", len(controllers))
	}
	return controllers[0]
}

func assertGrant(t *testing.T, n *testNode, requestID, role string) Controller {
	t.Helper()
	c := onlyController(t, n)
	if c.RequestID != requestID || c.Role != role {
		t.Fatalf("grant has request %q role %q, want request %q role %q", c.RequestID, c.Role, requestID, role)
	}
	return c
}

// An approval belongs to its request only: a cancelled fleet-sync approval and
// existing grants never lend their role to a later request.
func TestApprovalRoleBindsToItsRequest(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "controller", "", "")
	b := startNode(t, network, "server", "", "")

	first := beginPair(t, a, b)
	mustControl(t, b, controlRequest{Op: "pair_approve", RequestID: first.RequestID, Role: RoleControlFleetSync}, nil)
	await(t, func() bool { return findPair(a.Node, first.RequestID).State == "approved" })
	mustControl(t, a, controlRequest{Op: "pair_reject", RequestID: first.RequestID}, nil)
	await(t, func() bool {
		state := findPair(b.Node, first.RequestID).State
		return state != "pending" && state != "approved"
	})
	if len(b.Node.status().Controllers) != 0 {
		t.Fatal("cancelled approval left a grant")
	}

	control := pairWithRole(t, a, b, RoleControl)
	generation := assertGrant(t, b, control.RequestID, RoleControl).Generation

	// Re-pairing replaces the grant with the new request's own choice, in
	// both directions; an IPC v1 approval without a role is control.
	fleet := pairWithRole(t, a, b, RoleControlFleetSync)
	if assertGrant(t, b, fleet.RequestID, RoleControlFleetSync).Generation == generation {
		t.Fatal("re-pairing kept the earlier grant generation")
	}
	v1 := pairWithRole(t, a, b, "")
	assertGrant(t, b, v1.RequestID, RoleControl)

	fleet = pairWithRole(t, a, b, RoleControlFleetSync)
	b.close()
	b = startNode(t, network, "server", b.dir, "")
	assertGrant(t, b, fleet.RequestID, RoleControlFleetSync)
}

func TestApprovalRequiresAClosedRole(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "controller", "", "")
	b := startNode(t, network, "server", "", "")
	p := beginPair(t, a, b)
	for _, role := range []string{"legacy", "admin", "Control", " control"} {
		if err := controlCall(t, b, controlRequest{Op: "pair_approve", RequestID: p.RequestID, Role: role}, nil); err == nil {
			t.Fatalf("approval with role %q accepted", role)
		}
	}
	if err := b.Node.DecidePair(p.RequestID, "approve"); !errors.Is(err, ErrInvalidRole) {
		t.Fatal("approval without a role accepted through DecidePair", err)
	}
	if err := b.Node.decidePair(p.RequestID, "reject", RoleControl); err == nil {
		t.Fatal("rejection accepted a role")
	}
	if controlCall(t, b, controlRequest{Op: "pair_reject", RequestID: p.RequestID, Role: RoleControl}, nil) == nil {
		t.Fatal("control IPC accepted a role outside pair_approve")
	}
	if findPair(b.Node, p.RequestID).State != "pending" {
		t.Fatal("refused approval changed the request")
	}
	mustControl(t, b, controlRequest{Op: "pair_approve", RequestID: p.RequestID, Role: RoleControlFleetSync}, nil)
	if controlCall(t, b, controlRequest{Op: "pair_approve", RequestID: p.RequestID, Role: RoleControl}, nil) == nil {
		t.Fatal("a second approval replaced the host's role")
	}
	await(t, func() bool { return findPair(a.Node, p.RequestID).State == "approved" })
	mustControl(t, a, controlRequest{Op: "pair_confirm", RequestID: p.RequestID}, nil)
	await(t, func() bool { return findPair(b.Node, p.RequestID).State == "complete" })
	assertGrant(t, b, p.RequestID, RoleControlFleetSync)
}

func TestGrantBindingValidation(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "controller", "", "")
	b := startNode(t, network, "server", "", "")
	pairWithRole(t, a, b, RoleControlFleetSync)
	b.Node.mu.Lock()
	grant := b.Node.disk.Incoming[a.Node.id]
	stateJSON, err := json.Marshal(b.Node.disk)
	b.Node.mu.Unlock()
	if err != nil { t.Fatal(err) }
	for _, binding := range []struct{ requestID, role string }{
		{"", RoleControl},
		{grant.Generation, ""},
		{grant.Generation, "legacy"},
		{grant.Generation, "admin"},
		{grant.Generation[:63], RoleControl},
		{"zz" + grant.Generation[2:], RoleControl},
	} {
		var state map[string]any
		if err := json.Unmarshal(stateJSON, &state); err != nil { t.Fatal(err) }
		stored := state["incoming"].(map[string]any)[a.Node.id].(map[string]any)
		stored["request_id"], stored["role"] = binding.requestID, binding.role
		data, _ := json.Marshal(state)
		if _, err := decodeState(data); !errors.Is(err, ErrStateUnreadable) {
			t.Fatalf("state with request %q role %q accepted", binding.requestID, binding.role)
		}
	}
	if _, err := decodeState(stateJSON); err != nil { t.Fatal("well-formed grant binding refused", err) }
}
