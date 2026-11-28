//go:build unix

package mesh

import (
	"net/http"
	"testing"
)

func TestAbsentHostCannotExecute(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "controller", "", "")
	b := startNode(t, network, "server", "", "")
	pairNodes(t, a, b)
	// A real directional grant is the positive control. Removing the capability
	// must deny ingress even though application authorization is still valid.
	b.Node.mu.Lock()
	b.Node.host = nil
	b.Node.mu.Unlock()
	for _, endpoint := range []struct{ method, path string }{
		{"CONNECT", "/v1/rpc"}, {"CONNECT", "/v1/ssh"}, {"GET", "/v1/ssh-info"},
	} {
		r, err := a.Node.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		conn, err := a.Node.dialPeer(r.ctx, r, b.backend.id, b.Node.identity.Leaf.RawSubjectPublicKeyInfo)
		if err != nil {
			t.Fatal(err)
		}
		response, _, err := request(conn, endpoint.method, endpoint.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("hostless %s accepted: %d", endpoint.path, response.StatusCode)
		}
		response.Body.Close()
		conn.Close()
		a.Node.untrack(conn)
	}
}
