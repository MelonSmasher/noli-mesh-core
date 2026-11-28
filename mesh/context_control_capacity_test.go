//go:build unix

package mesh

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"
)

func TestScopedControlCapacityPreservesStatusAndRevoke(t *testing.T) {
	entered := make(chan struct{}, maxControlContexts)
	a, b := scopedFixture(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		if _, err := readLine(reader, maxControlLine); err != nil { return }
		entered <- struct{}{}
		io.Copy(io.Discard, reader)
	})
	// The source's incoming controller is independent of its scoped outgoing
	// reads. Revoking it must remain accessible at full scoped capacity.
	pairNodes(t, b, a)
	for range maxControlContexts {
		conn, err := net.Dial("unix", a.control)
		if err != nil { t.Fatal(err) }
		t.Cleanup(func() { conn.Close() })
		if err := writeJSON(conn, controlRequest{Op:"context_request", InstanceID:b.Node.id, Payload:json.RawMessage(`{"op":"read","reference_id":"ref"}`)}); err != nil { t.Fatal(err) }
		select {
		case <-entered:
		case <-time.After(2*time.Second): t.Fatal("scoped request did not reach held endpoint")
		}
	}
	call := func(req controlRequest) (bool, string) {
		t.Helper()
		conn, err := net.Dial("unix", a.control)
		if err != nil { t.Fatal(err) }
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2*time.Second))
		if writeJSON(conn, req) != nil { t.Fatal("management request write failed") }
		var reply struct { OK bool `json:"ok"`; Error string `json:"error"` }
		if json.NewDecoder(conn).Decode(&reply) != nil { t.Fatal("scoped saturation starved management control") }
		return reply.OK, reply.Error
	}
	if ok, _ := call(controlRequest{Op:"status"}); !ok { t.Fatal("status denied at scoped capacity") }
	if ok, message := call(controlRequest{Op:"context_request", InstanceID:b.Node.id, Payload:json.RawMessage(`{"op":"read","reference_id":"ref"}`)}); ok || message != "active context limit reached" { t.Fatalf("scoped capacity failed open: %t %s",ok,message) }
	if ok, message := call(controlRequest{Op:"revoke", ControllerID:b.Node.id}); !ok { t.Fatalf("revoke denied at scoped capacity: %s",message) }
	if ok, _ := call(controlRequest{Op:"status"}); !ok { t.Fatal("status denied after revoke") }
}
