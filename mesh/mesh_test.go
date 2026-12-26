//go:build unix

package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
