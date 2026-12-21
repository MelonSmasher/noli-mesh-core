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

func fillControlTunnels(t *testing.T, from, to *testNode, ids <-chan string) []net.Conn {
	t.Helper()
	connections := make([]net.Conn, 0, 64)
	for range 64 {
		conn := controlDial(t, from, to.Node.id)
		t.Cleanup(func() { conn.Close() })
		assertEcho(t, conn)
		conn.SetDeadline(time.Time{})
		select {
		case id := <-ids:
			if id != from.Node.id {
				t.Fatal("tunnel ingress used the wrong controller identity")
			}
		case <-time.After(time.Second):
			t.Fatal("missing tunnel ingress preface")
		}
		connections = append(connections, conn)
	}
	return connections
}

func assertControlTunnelCap(t *testing.T, from, to *testNode) {
	t.Helper()
	mustControl(t, from, controlRequest{Op: "status"}, nil)
	for range 3 {
		started := time.Now()
		err := controlCall(t, from, controlRequest{Op: "dial", InstanceID: to.Node.id}, nil)
		if err == nil || err.Error() != "active tunnel limit reached" {
			t.Fatalf("unexpected tunnel capacity response: %v", err)
		}
		if time.Since(started) > time.Second {
			t.Fatal("full tunnel capacity did not fail promptly")
		}
	}
	mustControl(t, from, controlRequest{Op: "status"}, nil)
}

func TestControlTunnelCapacity(t *testing.T) {
	for _, operation := range []string{"forget", "disconnect", "revoke"} {
		t.Run(operation, func(t *testing.T) {
			network := newNetwork()
			ingress, ids := echoIngress(t)
			a := startNode(t, network, "a", "", ingress)
			b := startNode(t, network, "b", "", ingress)
			pairNodes(t, a, b)

			var reverse []net.Conn
			if operation == "revoke" {
				// Saturate the revoking node's own outgoing tunnels too, so the
				// revoke request exercises management on a full control server.
				p := beginPair(t, b, a)
				mustControl(t, a, controlRequest{Op: "pair_approve", RequestID: p.RequestID}, nil)
				await(t, func() bool { return findPair(b.Node, p.RequestID).State == "approved" })
				mustControl(t, b, controlRequest{Op: "pair_confirm", RequestID: p.RequestID}, nil)
				await(t, func() bool {
					return findPair(a.Node, p.RequestID).State == "complete" && findPair(b.Node, p.RequestID).State == "complete"
				})
				reverse = fillControlTunnels(t, b, a, ids)
				assertControlTunnelCap(t, b, a)
			}

			connections := fillControlTunnels(t, a, b, ids)
			assertControlTunnelCap(t, a, b)
			switch operation {
			case "forget":
				mustControl(t, a, controlRequest{Op: "forget", InstanceID: b.Node.id}, nil)
			case "disconnect":
				mustControl(t, a, controlRequest{Op: "disconnect"}, nil)
			case "revoke":
				mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
			}
			for _, conn := range connections {
				assertClosed(t, conn)
			}
			mustControl(t, a, controlRequest{Op: "status"}, nil)
			mustControl(t, b, controlRequest{Op: "status"}, nil)

			if operation == "revoke" {
				// Revoking inbound access must not close the independent reverse
				// direction; its full outgoing capacity remains manageable.
				assertEcho(t, reverse[0])
				assertControlTunnelCap(t, b, a)
				mustControl(t, b, controlRequest{Op: "forget", InstanceID: a.Node.id}, nil)
				for _, conn := range reverse {
					assertClosed(t, conn)
				}
			}
		})
	}
}

// Fail only the local control acknowledgement after the real application TLS
// handshake. No production backend or application authentication is replaced.
type failedControlReplyConn struct{ net.Conn }

func (c *failedControlReplyConn) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestControlPermitRelease(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	a := startNode(t, network, "a", "", ingress)
	b := startNode(t, network, "b", "", ingress)
	pairNodes(t, a, b)
	dial, err := json.Marshal(controlRequest{Op: "dial", InstanceID: b.Node.id})
	if err != nil {
		t.Fatal(err)
	}
	dialLine := string(dial) + "\n"
	for _, test := range []struct {
		name         string
		request      string
		errorMessage string
		full         bool
		failedReply  bool
		bridge       bool
	}{
		{name: "malformed", request: "{\n", errorMessage: "invalid control request"},
		{name: "unknown_operation", request: "{\"op\":\"unknown\"}\n", errorMessage: "unknown control operation"},
		{name: "unpaired", request: "{\"op\":\"dial\",\"instance_id\":\"unknown\"}\n", errorMessage: "outgoing paired server required"},
		{name: "full", request: dialLine, errorMessage: "active tunnel limit reached", full: true},
		{name: "failed_acknowledgement", request: dialLine, failedReply: true},
		{name: "bridge", request: dialLine, bridge: true},
		{name: "revoked", request: dialLine, errorMessage: ErrDenied.Error()},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "revoked" {
				mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
			}
			requests := make(chan struct{}, 1)
			tunnels := make(chan struct{}, 1)
			requests <- struct{}{}
			if test.full {
				tunnels <- struct{}{}
			}
			server, client := net.Pipe()
			defer client.Close()
			if test.failedReply {
				server = &failedControlReplyConn{Conn: server}
			}
			done := make(chan struct{})
			go func() {
				a.Node.controlConn(server, requests, tunnels, make(chan struct{}, maxControlContexts), make(chan struct{}, maxControlWaits))
				close(done)
			}()
			client.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(client, test.request); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(client)
			line, err := readLine(reader, maxControlLine)
			if test.failedReply {
				if err == nil {
					t.Fatal("failed acknowledgement unexpectedly returned a response")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				var response struct {
					OK    bool   `json:"ok"`
					Error string `json:"error"`
				}
				if err := json.Unmarshal(line, &response); err != nil {
					t.Fatal(err)
				}
				if response.OK != test.bridge || response.Error != test.errorMessage {
					t.Fatalf("unexpected control response: %s", line)
				}
			}
			if test.bridge {
				assertEcho(t, &bufferedConn{Conn: client, reader: reader})
				if len(requests) != 0 || len(tunnels) != 1 {
					t.Fatal("successful handshake did not transfer request capacity to the tunnel")
				}
			}
			client.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("control handler did not release its permits")
			}
			wantTunnels := 0
			if test.full {
				wantTunnels = 1
			}
			if len(requests) != 0 || len(tunnels) != wantTunnels {
				t.Fatal("control handler leaked or released another handler's permit")
			}
			a.Node.mu.Lock()
			active := len(a.Node.outbound[b.Node.id])
			a.Node.mu.Unlock()
			if active != 0 {
				t.Fatal("control handler left an active outgoing tunnel")
			}
		})
	}
}
