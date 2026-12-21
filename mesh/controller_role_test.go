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
	for _, role := range []string{"legacy", "admin", "Control", " control", "control_no_ssh ", "Control_No_SSH", "no_ssh"} {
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

// A chat-only grant (RoleControlNoSSH) is approved, persisted and reported like
// any other role. Its SSH routes refuse it with sshRoleRefusal, which the
// controller reports as ErrSSHNotGranted, never as ErrDenied ("pair again").
// A control grant gets no such refusal.
func TestChatOnlyRoleRefusesSSHOnly(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "controller", "", "")
	b := startNode(t, network, "server", "", "")
	chat := pairWithRole(t, a, b, RoleControlNoSSH)
	assertGrant(t, b, chat.RequestID, RoleControlNoSSH)
	b.close()
	b = startNode(t, network, "server", b.dir, "")
	assertGrant(t, b, chat.RequestID, RoleControlNoSSH)
	await(t, func() bool {
		r, err := a.Node.currentRun()
		return err == nil && a.Node.discover(r) == nil && len(a.Node.status().Servers) == 1
	})

	for _, op := range []string{"ssh_info", "ssh_dial"} {
		var err error
		await(t, func() bool {
			err = controlCall(t, a, controlRequest{Op: op, InstanceID: b.Node.id}, nil)
			return err != nil && err.Error() != "peer did not open the SSH connection or is offline" &&
				err.Error() != "SSH information unavailable"
		})
		if err.Error() != ErrSSHNotGranted.Error() {
			t.Fatalf("%s for a chat-only grant: %v", op, err)
		}
	}
	if _, err := a.Node.SSHInfo(b.Node.id); !errors.Is(err, ErrSSHNotGranted) {
		t.Fatal("SSHInfo for a chat-only grant", err)
	}
	if _, err := a.Node.DialSSH(b.Node.id); !errors.Is(err, ErrSSHNotGranted) {
		t.Fatal("DialSSH for a chat-only grant", err)
	}

	control := pairWithRole(t, a, b, RoleControl)
	assertGrant(t, b, control.RequestID, RoleControl)
	if _, err := a.Node.SSHInfo(b.Node.id); errors.Is(err, ErrSSHNotGranted) || errors.Is(err, ErrDenied) {
		t.Fatal("SSHInfo for a control grant refused by role", err)
	}
}

// set_role changes a grant's role in place: request ID and generation stay, the
// new role persists and governs SSH at once, and only a host's own grant with
// a role from the closed set can be changed: a controller never raises its own.
func TestSetRoleChangesTheGrantInPlace(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "controller", "", "")
	b := startNode(t, network, "server", "", "")
	p := pairWithRole(t, a, b, RoleControlNoSSH)
	generation := assertGrant(t, b, p.RequestID, RoleControlNoSSH).Generation
	await(t, func() bool {
		r, err := a.Node.currentRun()
		return err == nil && a.Node.discover(r) == nil && len(a.Node.status().Servers) == 1
	})
	if _, err := a.Node.SSHInfo(b.Node.id); !errors.Is(err, ErrSSHNotGranted) {
		t.Fatal("SSHInfo for a chat-only grant", err)
	}

	for _, role := range []string{"", "legacy", "Control", RoleControl + " "} {
		if controlCall(t, b, controlRequest{Op: "set_role", ControllerID: a.Node.id, Role: role}, nil) == nil {
			t.Fatalf("set_role with role %q accepted", role)
		}
	}
	if controlCall(t, b, controlRequest{Op: "set_role", ControllerID: b.Node.id, Role: RoleControl}, nil) == nil {
		t.Fatal("set_role accepted a controller without a grant")
	}
	if a.Node.SetRole(b.Node.id, RoleControl) == nil {
		t.Fatal("the controller changed its own grant on the server")
	}
	assertGrant(t, b, p.RequestID, RoleControlNoSSH)

	mustControl(t, b, controlRequest{Op: "set_role", ControllerID: a.Node.id, Role: RoleControl}, nil)
	if assertGrant(t, b, p.RequestID, RoleControl).Generation != generation {
		t.Fatal("set_role changed the grant generation")
	}
	if _, err := a.Node.SSHInfo(b.Node.id); errors.Is(err, ErrSSHNotGranted) || errors.Is(err, ErrDenied) {
		t.Fatal("SSHInfo after raising to control refused by role", err)
	}
	mustControl(t, b, controlRequest{Op: "set_role", ControllerID: a.Node.id, Role: RoleControl}, nil)

	mustControl(t, b, controlRequest{Op: "set_role", ControllerID: a.Node.id, Role: RoleControlFleetSync}, nil)
	b.close()
	b = startNode(t, network, "server", b.dir, "")
	assertGrant(t, b, p.RequestID, RoleControlFleetSync)
}
