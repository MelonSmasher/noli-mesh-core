package desktop

import "testing"

// forwarded belongs to dial alone: ssh_dial and every other op refuse it, so an SSH stream or a
// management call can never be marked.
func TestForwardedIsDialsAlone(t *testing.T) {
	yes, no := true, false
	for _, req := range []controlRequest{
		{Op: "dial", InstanceID: "server", Forwarded: &yes},
		{Op: "dial", InstanceID: "server", Forwarded: &no},
		{Op: "dial", InstanceID: "server"},
	} {
		if !validControlRequest(req) {
			t.Fatalf("refused %+v", req)
		}
	}
	for _, op := range []string{"ssh_dial", "status", "status_wait", "pair_approve", "revoke"} {
		if validControlRequest(controlRequest{Op: op, InstanceID: "server", Forwarded: &yes}) {
			t.Fatalf("%s accepted forwarded", op)
		}
	}
}
