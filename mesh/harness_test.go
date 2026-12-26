package mesh

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Loopback routing exists exclusively in this _test.go file. The executable
// always constructs tailscaleBackend; neither flags nor environment select a
// fake provider. Application TLS, pairing, persistence, IPC and grants are real.
type testNetwork struct {
	mu        sync.Mutex
	addresses map[string]string
	callers   map[string]string
	// offline peers stay in the network map but control reports them offline.
	offline map[string]bool
}
type testBackend struct {
	network  *testNetwork
	id       string
	listener net.Listener
	listens  atomic.Int32
	dials    atomic.Int32
	kicks    atomic.Int32
}

func (b *testBackend) start(_ context.Context, _ bool, update func(string, string)) error {
	update("online", "")
	return nil
}
func (b *testBackend) listen() (net.Listener, error) {
	b.listens.Add(1)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b.network.mu.Lock()
	b.listener = listener
	b.network.addresses[b.id] = listener.Addr().String()
	b.network.mu.Unlock()
	return listener, nil
}
func (b *testBackend) dial(ctx context.Context, address string) (net.Conn, error) {
	b.dials.Add(1)
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err == nil {
		b.network.mu.Lock()
		b.network.callers[conn.LocalAddr().String()] = b.id
		b.network.mu.Unlock()
	}
	return conn, err
}
func (b *testBackend) peers(ctx context.Context) ([]networkPeer, error) {
	// Like LocalClient.Status, which sends its request with ctx.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.network.mu.Lock()
	defer b.network.mu.Unlock()
	var peers []networkPeer
	for id, address := range b.network.addresses {
		if id != b.id {
			peers = append(peers, networkPeer{ID: id, Addresses: []string{address}, Online: !b.network.offline[id]})
		}
	}
	return peers, nil
}
func (b *testBackend) peerID(_ context.Context, remote string) (string, error) {
	b.network.mu.Lock()
	defer b.network.mu.Unlock()
	id := b.network.callers[remote]
	if id == "" {
		return "", fmt.Errorf("unknown test peer")
	}
	return id, nil
}
func (b *testBackend) logout(context.Context) error { return nil }
func (b *testBackend) networkChanged() error {
	b.kicks.Add(1)
	return nil
}
func (b *testBackend) close() {
	b.network.mu.Lock()
	defer b.network.mu.Unlock()
	if b.listener != nil {
		b.listener.Close()
		if b.network.addresses[b.id] == b.listener.Addr().String() {
			delete(b.network.addresses, b.id)
		}
	}
}

type testNode struct {
	Node     *Node
	dir      string
	control  string
	listener net.Listener
	backend  *testBackend
	closed   bool
}

func newNetwork() *testNetwork {
	return &testNetwork{addresses: map[string]string{}, callers: map[string]string{}}
}
func privateTemp(t *testing.T) string {
	t.Helper()
	dir, err := makePrivateTemp()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
func startNode(t *testing.T, network *testNetwork, id, dir, ingress string, options ...Option) *testNode {
	t.Helper()
	if dir == "" {
		dir = privateTemp(t)
	}
	h, err := openHelper(filepath.Join(dir, "state"), id, ingress, options...)
	if err != nil {
		t.Fatal(err)
	}
	n := &testNode{Node: h, dir: dir, control: filepath.Join(dir, "control.sock"), backend: &testBackend{network: network, id: id}}
	h.mu.Lock()
	h.disk.Enabled = true
	err = h.store.save(h.disk)
	h.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	h.startRun(n.backend, false)
	n.listener, err = listenControl(n.control)
	if err != nil {
		t.Fatal(err)
	}
	go h.serveControl(n.listener)
	t.Cleanup(n.close)
	await(t, func() bool {
		network.mu.Lock()
		address := network.addresses[id]
		network.mu.Unlock()
		return address != "" && h.status().State == "online"
	})
	return n
}
func (n *testNode) close() {
	if !n.closed {
		n.closed = true
		n.listener.Close()
		n.Node.close()
	}
}
func await(t *testing.T, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if predicate() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out awaiting local protocol state")
}
func controlCall(t *testing.T, n *testNode, req controlRequest, result any) error {
	t.Helper()
	conn, err := net.Dial("unix", n.control)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if writeJSON(conn, req) != nil {
		t.Fatal("control request write")
	}
	line, err := readLine(bufio.NewReader(conn), maxControlLine)
	if err != nil {
		t.Fatal(err)
	}
	var reply struct {
		OK    bool            `json:"ok"`
		Value json.RawMessage `json:"value"`
		Error string          `json:"error"`
	}
	if json.Unmarshal(line, &reply) != nil {
		t.Fatal("invalid control reply")
	}
	if !reply.OK {
		return fmt.Errorf("%s", reply.Error)
	}
	if result != nil {
		if err := json.Unmarshal(reply.Value, result); err != nil {
			t.Fatal(err)
		}
	}
	return nil
}
func mustControl(t *testing.T, n *testNode, req controlRequest, result any) {
	t.Helper()
	if err := controlCall(t, n, req, result); err != nil {
		t.Fatal(err)
	}
}
func findPair(h *Node, id string) Pairing {
	for _, p := range h.status().Pairings {
		if p.RequestID == id {
			return p
		}
	}
	return Pairing{}
}
func beginPair(t *testing.T, a, b *testNode) Pairing {
	t.Helper()
	await(t, func() bool {
		r, err := a.Node.currentRun()
		if err != nil {
			return false
		}
		a.Node.discover(r)
		for _, p := range a.Node.status().Peers {
			if p.PeerID == b.backend.id && p.Online {
				return true
			}
		}
		return false
	})
	var p Pairing
	mustControl(t, a, controlRequest{Op: "pair_start", PeerID: b.backend.id}, &p)
	await(t, func() bool { return findPair(b.Node, p.RequestID).State == "pending" })
	if len(p.Code) != 19 || p.Code != findPair(b.Node, p.RequestID).Code {
		t.Fatal("TLS exporter compare codes do not match")
	}
	return p
}
func pairNodes(t *testing.T, a, b *testNode) Pairing {
	t.Helper()
	p := beginPair(t, a, b)
	if controlCall(t, a, controlRequest{Op: "pair_confirm", RequestID: p.RequestID}, nil) == nil {
		t.Fatal("confirmed before target approval")
	}
	mustControl(t, b, controlRequest{Op: "pair_approve", RequestID: p.RequestID}, nil)
	await(t, func() bool { return findPair(a.Node, p.RequestID).State == "approved" })
	if len(b.Node.status().Controllers) != 0 || len(a.Node.status().Servers) != 0 {
		t.Fatal("target approval alone grants access")
	}
	mustControl(t, a, controlRequest{Op: "pair_confirm", RequestID: p.RequestID}, nil)
	await(t, func() bool {
		return findPair(a.Node, p.RequestID).State == "complete" && findPair(b.Node, p.RequestID).State == "complete"
	})
	return p
}
func controlDial(t *testing.T, n *testNode, id string) net.Conn {
	t.Helper()
	return controlDialWith(t, n, controlRequest{Op: "dial", InstanceID: id}, "{\"ok\":true,\"value\":{\"forwarded\":false}}\n")
}
func controlDialWith(t *testing.T, n *testNode, req controlRequest, want string) net.Conn {
	t.Helper()
	conn, err := net.Dial("unix", n.control)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if writeJSON(conn, req) != nil {
		t.Fatal("dial write")
	}
	reader := bufio.NewReader(conn)
	line, err := readLine(reader, maxControlLine)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(line, []byte(want)) {
		conn.Close()
		t.Fatalf("unexpected dial reply: %s", line)
	}
	return &bufferedConn{Conn: conn, reader: reader}
}
func echoIngress(t *testing.T) (string, <-chan string) {
	t.Helper()
	path := filepath.Join(privateTemp(t), "ingress.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	controllers := make(chan string, 20)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				var preface struct {
					Version      int    `json:"version"`
					ControllerID string `json:"controller_id"`
					Role         string `json:"role"`
					Generation   string `json:"generation"`
				}
				if readJSON(reader, &preface) != nil || preface.Version != 1 || !approvableRole(preface.Role) || len(preface.Generation) != 64 {
					return
				}
				controllers <- preface.ControllerID
				io.Copy(conn, reader)
			}()
		}
	}()
	return path, controllers
}
func assertEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("mesh-rpc")); err != nil {
		t.Fatal(err)
	}
	var out [8]byte
	if _, err := io.ReadFull(conn, out[:]); err != nil || string(out[:]) != "mesh-rpc" {
		t.Fatal("tunnel did not forward raw RPC bytes", err)
	}
}
func assertClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	_, err := conn.Read(one[:])
	var timeout net.Error
	if err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
		t.Fatal("active tunnel was not closed", err)
	}
}
