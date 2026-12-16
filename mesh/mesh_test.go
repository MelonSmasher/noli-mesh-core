//go:build unix

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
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
	dir, err := os.MkdirTemp("/tmp", "noli-mesh-")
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
func rawConnect(t *testing.T, a, b *testNode) int {
	t.Helper()
	r, _ := a.Node.currentRun()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := a.Node.dialPeer(ctx, r, b.backend.id, b.Node.identity.Leaf.RawSubjectPublicKeyInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	defer a.Node.untrack(conn)
	response, _, err := request(conn, "CONNECT", "/v1/rpc", nil)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode
}

func TestDirectionalPairingRealTLS(t *testing.T) {
	network := newNetwork()
	ingress, ids := echoIngress(t)
	a := startNode(t, network, "node-a", "", ingress)
	b := startNode(t, network, "node-b", "", ingress)
	if rawConnect(t, a, b) != 403 {
		t.Fatal("unpaired TLS key accepted")
	}
	p := pairNodes(t, a, b)
	if len(a.Node.status().Controllers) != 0 || len(b.Node.status().Servers) != 0 {
		t.Fatal("pairing created reciprocal trust")
	}
	if rawConnect(t, b, a) != 403 {
		t.Fatal("reverse direction accepted")
	}
	if _, err := b.Node.dialTunnel(a.Node.id); err == nil {
		t.Fatal("reverse outgoing dial accepted")
	}
	conn := controlDial(t, a, b.Node.id)
	defer conn.Close()
	assertEcho(t, conn)
	select {
	case id := <-ids:
		if id != a.Node.id {
			t.Fatal("ingress identity is not authenticated TLS key")
		}
	case <-time.After(time.Second):
		t.Fatal("missing ingress preface")
	}
	if controlCall(t, b, controlRequest{Op: "pair_approve", RequestID: p.RequestID}, nil) == nil {
		t.Fatal("approval replay accepted")
	}
	if controlCall(t, a, controlRequest{Op: "pair_confirm", RequestID: p.RequestID}, nil) == nil {
		t.Fatal("confirmation replay accepted")
	}
	mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
	assertClosed(t, conn)
	if rawConnect(t, a, b) != 403 {
		t.Fatal("revoked controller accepted")
	}
	if len(a.Node.status().Servers) != 1 {
		t.Fatal("target revoke unexpectedly forgot initiator pin")
	}
}

func TestApprovalCancellationExpiryAndReplay(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "a", "", "")
	b := startNode(t, network, "b", "", "")
	p := beginPair(t, a, b)
	mustControl(t, b, controlRequest{Op: "pair_approve", RequestID: p.RequestID}, nil)
	await(t, func() bool { return findPair(a.Node, p.RequestID).State == "approved" })
	mustControl(t, a, controlRequest{Op: "pair_reject", RequestID: p.RequestID}, nil)
	await(t, func() bool {
		state := findPair(b.Node, p.RequestID).State
		return state != "pending" && state != "approved"
	})
	if len(b.Node.status().Controllers) != 0 || len(a.Node.status().Servers) != 0 {
		t.Fatal("cancellation left usable grant")
	}
	p = beginPair(t, a, b)
	b.Node.mu.Lock()
	b.Node.pairs[p.RequestID].view.ExpiresMS = time.Now().Add(-time.Second).UnixMilli()
	b.Node.mu.Unlock()
	if controlCall(t, b, controlRequest{Op: "pair_approve", RequestID: p.RequestID}, nil) == nil {
		t.Fatal("expired approval accepted")
	}
	if findPair(b.Node, p.RequestID).State != "expired" {
		t.Fatal("expired transaction not consumed")
	}
	if len(b.Node.status().Controllers) != 0 {
		t.Fatal("expiry grants access")
	}
	// A fresh TLS session cannot replay a consumed transaction ID.
	r, _ := a.Node.currentRun()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := a.Node.dialPeer(ctx, r, b.backend.id, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	defer a.Node.untrack(conn)
	offer, _ := json.Marshal(pairOffer{1, p.RequestID, a.Node.id, b.Node.id, a.Node.name})
	response, _, err := request(conn, "POST", "/v1/pair", offer)
	if err != nil || response.StatusCode != 403 {
		t.Fatal("pairing transaction replay not rejected", err)
	}
}

func TestRetryPairingAfterConnectionFailure(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "a", "", "")
	b := startNode(t, network, "b", "", "")
	failed := beginPair(t, a, b)
	b.Node.mu.Lock()
	b.Node.pairs[failed.RequestID].conn.Close()
	b.Node.mu.Unlock()
	await(t, func() bool { return findPair(a.Node, failed.RequestID).State == "error" })
	if findPair(a.Node, failed.RequestID).Code != "" {
		t.Fatal("failed pairing retained verification code")
	}
	if controlCall(t, a, controlRequest{Op: "pair_confirm", RequestID: failed.RequestID}, nil) == nil {
		t.Fatal("failed transaction accepted confirmation")
	}
	retry := beginPair(t, a, b)
	if retry.RequestID == failed.RequestID || retry.Code == failed.Code {
		t.Fatal("retry reused failed transaction or verification code")
	}
	if controlCall(t, a, controlRequest{Op: "pair_confirm", RequestID: retry.RequestID}, nil) == nil {
		t.Fatal("retry bypassed target approval")
	}
	if len(a.Node.status().Servers) != 0 || len(b.Node.status().Controllers) != 0 {
		t.Fatal("retry granted access before approval and confirmation")
	}
	mustControl(t, b, controlRequest{Op: "pair_approve", RequestID: retry.RequestID}, nil)
	await(t, func() bool { return findPair(a.Node, retry.RequestID).State == "approved" })
	mustControl(t, a, controlRequest{Op: "pair_confirm", RequestID: retry.RequestID}, nil)
	await(t, func() bool {
		return findPair(a.Node, retry.RequestID).State == "complete" && findPair(b.Node, retry.RequestID).State == "complete"
	})
}

func TestRestartStableNodeAndKeyReplacement(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	a := startNode(t, network, "a", "", ingress)
	b := startNode(t, network, "b", "", ingress)
	pairNodes(t, a, b)
	aid, bid := a.Node.id, b.Node.id
	adir, bdir := a.dir, b.dir
	a.close()
	b.close()
	a = startNode(t, network, "a", adir, ingress)
	b = startNode(t, network, "b", bdir, ingress)
	if a.Node.id != aid || b.Node.id != bid {
		t.Fatal("application identity changed across restart")
	}
	conn := controlDial(t, a, bid)
	assertEcho(t, conn)
	conn.Close()
	if rawConnect(t, b, a) != 403 {
		t.Fatal("restart widened direction")
	}
	b.close()
	replacement := startNode(t, network, "b", "", ingress)
	if replacement.Node.id == bid {
		t.Fatal("replacement unexpectedly retained key")
	}
	if conn, err := a.Node.dialTunnel(bid); err == nil {
		conn.Close()
		t.Fatal("same node with new key bypassed pin")
	}
	if a.Node.status().Servers[0].InstanceID != bid {
		t.Fatal("pin silently replaced")
	}
}

func TestForgetDisconnectAndPendingLimit(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	a := startNode(t, network, "a", "", ingress)
	b := startNode(t, network, "b", "", ingress)
	pairNodes(t, a, b)
	conn := controlDial(t, a, b.Node.id)
	assertEcho(t, conn)
	mustControl(t, a, controlRequest{Op: "forget", InstanceID: b.Node.id}, nil)
	assertClosed(t, conn)
	conn.Close()
	if len(b.Node.status().Controllers) != 1 {
		t.Fatal("forget revoked opposite direction")
	}
	for range 8 {
		beginPair(t, a, b)
	}
	if _, err := a.Node.startPair(b.backend.id); err == nil {
		t.Fatal("pending pairing cap not enforced")
	}
	mustControl(t, a, controlRequest{Op: "disconnect"}, nil)
	if a.Node.status().Enabled || a.Node.status().State != "disabled" {
		t.Fatal("disconnect not persisted")
	}
	for _, p := range a.Node.status().Pairings {
		if p.State == "pending" || p.State == "approved" {
			t.Fatal("disconnect left active pairing")
		}
	}
	dir := a.dir
	a.close()
	h, err := openHelper(filepath.Join(dir, "state"), "a", ingress)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	if h.disk.Enabled || h.run != nil {
		t.Fatal("disabled restart starts networking")
	}
}

func TestTLSProofOfPossessionAndExporterBinding(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "a", "", "")
	b := startNode(t, network, "b", "", "")
	p := beginPair(t, a, b)
	a.Node.mu.Lock()
	conn := a.Node.pairs[p.RequestID].conn.(*tls.Conn)
	a.Node.mu.Unlock()
	state := conn.ConnectionState()
	changed, _ := compareCode(state, p.RequestID, b.Node.id, a.Node.id)
	if changed == p.Code {
		t.Fatal("exporter code not direction bound")
	}
	changed, _ = compareCode(state, strings.Repeat("f", 64), a.Node.id, b.Node.id)
	if changed == p.Code {
		t.Fatal("exporter code not transaction bound")
	}
	offer, _ := json.Marshal(pairOffer{1, p.RequestID, a.Node.id, b.Node.id, a.Node.name})
	if bytes.Contains(offer, []byte(p.Code)) || bytes.Contains(offer, []byte("code")) {
		t.Fatal("compare code transmitted on mesh")
	}
	// Supplying the approved public certificate with a different private key
	// must fail TLS CertificateVerify, even on the provisional pairing path.
	_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := a.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	config := r.clientTLS(nil)
	config.Certificates[0].PrivateKey = wrongKey
	network.mu.Lock()
	address := network.addresses[b.backend.id]
	network.mu.Unlock()
	raw, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	bad := tls.Client(raw, config)
	bad.SetDeadline(time.Now().Add(2 * time.Second))
	if err := bad.Handshake(); err == nil {
		if _, _, err := request(bad, "GET", "/v1/discovery", nil); err == nil {
			t.Fatal("TLS accepted certificate without its private key")
		}
	}
}

func TestPrivateStateAndDisabledControl(t *testing.T) {
	dir := privateTemp(t)
	stateDir := filepath.Join(dir, "state")
	h, err := openHelper(stateDir, "local", "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	if h.status().State != "disabled" || h.status().Enabled || h.run != nil {
		t.Fatal("fresh helper enrolled or enabled")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "tailscale")); !os.IsNotExist(err) {
		t.Fatal("fresh helper initialized tsnet")
	}
	if second, err := openHelper(stateDir, "second", ""); err == nil {
		second.close()
		t.Fatal("state lock allows concurrent owner")
	}
	info, err := os.Stat(filepath.Join(stateDir, "state.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("state is not mode 0600")
	}
	listener, err := listenControl(filepath.Join(dir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	info, err = os.Stat(listener.Addr().String())
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("control socket not private")
	}
	go h.serveControl(listener)
	n := &testNode{control: listener.Addr().String()}
	var status Status
	mustControl(t, n, controlRequest{Op: "status"}, &status)
	if status.Enabled || status.Peers == nil || status.Controllers == nil || status.Servers == nil || status.Pairings == nil {
		t.Fatal("disabled status contract violated")
	}
	unsafe := filepath.Join(dir, "unsafe")
	if os.Mkdir(unsafe, 0755) != nil {
		t.Fatal("mkdir")
	}
	if other, err := openHelper(unsafe, "unsafe", ""); err == nil {
		other.close()
		t.Fatal("insecure state directory accepted")
	}
	linkDir := filepath.Join(dir, "symlink")
	if os.Symlink(stateDir, linkDir) != nil {
		t.Fatal("symlink")
	}
	if other, err := openHelper(linkDir, "unsafe", ""); err == nil {
		other.close()
		t.Fatal("symlink state directory accepted")
	}
}

func TestProductionRustIngress(t *testing.T) {
	ingress := os.Getenv("NOLI_MESH_SMOKE_INGRESS")
	if ingress == "" {
		t.Skip("parent supplies scratch production Rust mesh ingress for composed smoke")
	}
	network := newNetwork()
	a := startNode(t, network, "smoke-controller", "", ingress)
	b := startNode(t, network, "smoke-server", "", ingress)
	pairNodes(t, a, b)
	if rawConnect(t, b, a) != 403 {
		t.Fatal("production integration reverse trust accepted")
	}
	conn := controlDial(t, a, b.Node.id)
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET /.well-known/noli/server HTTP/1.1\r\nHost: noli.mesh\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	var descriptor map[string]any
	if response.StatusCode != 200 || json.Unmarshal(body, &descriptor) != nil || descriptor["server_id"] == nil {
		t.Fatalf("real Rust descriptor unavailable: status=%d", response.StatusCode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	transport := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return a.Node.dialTunnel(b.Node.id) }}
	defer transport.CloseIdleConnections()
	ws, _, err := websocket.Dial(ctx, "ws://noli.mesh/ws", &websocket.DialOptions{HTTPClient: &http.Client{Transport: transport}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	if err := ws.Write(ctx, websocket.MessageText, []byte(`{"type":"hello","wire_version":1,"client":{"name":"mesh-integration","version":"0","device":"local-test"},"credential":null,"features":[]}`)); err != nil {
		t.Fatal(err)
	}
	_, welcome, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var greeting struct {
		Type    string `json:"type"`
		Session struct {
			Method string   `json:"method"`
			Scopes []string `json:"scopes"`
		} `json:"session"`
	}
	if json.Unmarshal(welcome, &greeting) != nil || greeting.Type != "welcome" || greeting.Session.Method != "paired_key" {
		t.Fatal("real Rust mesh handshake did not authenticate as paired_key")
	}
	scopes := strings.Join(greeting.Session.Scopes, ",")
	if !strings.Contains(scopes, "read") || !strings.Contains(scopes, "operate") || !strings.Contains(scopes, "admin") {
		t.Fatal("paired session lacks required host-user scopes")
	}
	if err := ws.Write(ctx, websocket.MessageText, []byte(`{"type":"request","id":1,"trace_id":null,"timeout_ms":3000,"request":{"command_id":null,"expected":null,"command":{"command":"server.info"}}}`)); err != nil {
		t.Fatal(err)
	}
	_, result, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var rpc struct {
		Type    string `json:"type"`
		ID      int    `json:"id"`
		Outcome struct {
			Status string `json:"status"`
			Result struct {
				Command string `json:"command"`
				Result  struct {
					ServerID string `json:"server_id"`
				} `json:"result"`
			} `json:"result"`
		} `json:"outcome"`
	}
	if json.Unmarshal(result, &rpc) != nil || rpc.Type != "result" || rpc.ID != 1 || rpc.Outcome.Status != "ok" || rpc.Outcome.Result.Command != "server.info" || rpc.Outcome.Result.Result.ServerID != descriptor["server_id"] {
		t.Fatal("authenticated real Rust read RPC failed")
	}
	active := controlDial(t, a, b.Node.id)
	defer active.Close()
	mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
	assertClosed(t, active)
	if _, _, err := ws.Read(ctx); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("revocation did not close authenticated WebSocket", err)
	}
}
