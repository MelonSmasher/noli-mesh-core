//go:build unix

package mesh

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"tailscale.com/tailcfg"
)

func TestMeshIPv4Addresses(t *testing.T) {
	v4 := netip.MustParseAddr("100.64.0.1")
	v6 := netip.MustParseAddr("fd7a:115c:a1e0::1")
	if got := meshIPv4Addresses([]netip.Addr{v6, v4}); !slices.Equal(got, []string{"100.64.0.1:7443"}) {
		t.Fatalf("mesh addresses = %v, want only IPv4", got)
	}
	if got := meshIPv4Addresses([]netip.Addr{v6}); len(got) != 0 {
		t.Fatalf("IPv6-only peer has dialable addresses: %v", got)
	}
	node := new(Node)
	_, err := node.dialAddresses(context.Background(), nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "this tailnet disables IPv4; Noli Mesh needs it") {
		t.Fatalf("IPv6-only peer error = %v", err)
	}
}

// The production backend leaves Addresses empty for IPv6-only devices.
type ipv4DiscoveryBackend struct {
	*testBackend
	withoutIPv4 []networkPeer
}

func (b *ipv4DiscoveryBackend) peers(ctx context.Context) ([]networkPeer, error) {
	peers, err := b.testBackend.peers(ctx)
	if err != nil {
		return nil, err
	}
	return append(peers, b.withoutIPv4...), nil
}

func TestDiscoveryIPv4WarningLifecycle(t *testing.T) {
	network := newNetwork()
	h, err := OpenController(privateTemp(t), "controller")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.close)
	missing := []networkPeer{{ID: "ipv6-only", Online: true}, {ID: "ipv6-only-offline"}}
	var backend *ipv4DiscoveryBackend
	h.newBackend = func() networkBackend {
		backend = &ipv4DiscoveryBackend{
			testBackend: &testBackend{network: network, id: "controller"},
			withoutIPv4: missing,
		}
		return backend
	}
	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })
	const warning = "2 tailnet devices have no IPv4 address; Noli Mesh needs Tailscale IPv4 enabled"
	assertWarning := func(wantPeers int) {
		t.Helper()
		status := h.Status()
		if status.State != "online" || status.Error == nil || *status.Error != warning {
			t.Fatalf("discovery status = %s, error %v; want online with IPv4 policy warning", status.State, status.Error)
		}
		if len(status.Peers) != wantPeers || len(status.Servers) != 0 || len(status.Controllers) != 0 || len(status.Pairings) != 0 {
			t.Fatalf("discovery invented peers or grants: %+v", status)
		}
	}
	if err := h.Discover(); err != nil {
		t.Fatalf("IPv6-only discovery failed: %v", err)
	}
	assertWarning(0)
	if backend.dials.Load() != 0 {
		t.Fatal("discovery dialled an IPv6-only device")
	}

	server := startNode(t, network, "real-server", "", "")
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	assertWarning(1)
	peer := h.Status().Peers[0]
	if peer.PeerID != server.backend.id || peer.InstanceID != server.Node.id || !peer.Online || peer.Paired {
		t.Fatalf("partial discovery lost the real unpaired application identity: %+v", peer)
	}
	backend.withoutIPv4 = nil
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	if status := h.Status(); status.Error != nil || len(status.Peers) != 1 || !status.Peers[0].Online {
		t.Fatalf("clean discovery did not clear only the warning: %+v", status)
	}

	// A real failed save takes priority, and a later clean discovery must not
	// clear that error along with the IPv4 warning.
	backend.withoutIPv4 = missing
	h.mu.Lock()
	h.store.syncFile = persistenceSyncFault(false)
	h.mu.Unlock()
	err = h.Discover()
	h.mu.Lock()
	h.store.syncFile = nil
	h.mu.Unlock()
	assertPersistenceError(t, err, false)
	assertPersistenceStatus := func() {
		t.Helper()
		status := h.Status()
		if status.State != "online" || status.Error == nil || *status.Error != persistenceErrorMessage(false) {
			t.Fatalf("discovery warning replaced persistence error: %+v", status)
		}
	}
	assertPersistenceStatus()
	backend.withoutIPv4 = nil
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	assertPersistenceStatus()
	backend.withoutIPv4 = missing
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	assertPersistenceStatus()

	if err := h.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if status := h.Status(); status.Error != nil {
		t.Fatalf("offline status exposed the discovery warning: %+v", status)
	}
	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })
	if status := h.Status(); status.Error != nil {
		t.Fatalf("new backend run retained the old discovery warning: %+v", status)
	}
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	assertWarning(1)
}

// TestVPNTunnelLargeTransfer uses two real tsnet nodes and a private control,
// DERP and STUN server. In a disposable Linux network namespace, set
// NOLI_MESH_TEST_VPN_LINK=1 to lower the egress MTU after both nodes start.
// Fragment dropping is installed by scripts/smoke/vpn-mtu-linux.sh. The
// 1280-byte control run must fail while the default 1200-byte run must pass.
func TestVPNTunnelLargeTransfer(t *testing.T) {
	// Generic CI can fail to establish disco before any data is sent (Mesh
	// Core #13). Keep this real-network proof in the privileged Linux late-link
	// job, where it exercises the constrained path rather than host networking.
	if os.Getenv("NOLI_MESH_TEST_VPN_LINK") != "1" {
		t.Skip("requires the privileged Linux late-link qualification harness; see Mesh Core #13")
	}
	control := startTestControl(t)
	a := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	b := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	a.await("online")
	b.await("online")
	v4, _ := b.backend.server.TailscaleIPs()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	client, err := a.backend.localClient()
	if err != nil {
		t.Fatal(err)
	}
	// Require a real direct path before transferring, so DERP cannot conceal a
	// black-holed UDP path. Its small disco packets fit either MTU.
	for {
		pong, err := client.Ping(ctx, v4, tailcfg.PingDisco)
		if err == nil && pong.Endpoint != "" {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("direct path was not discovered: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, name := range []string{"lo", "eth0"} {
		if output, err := exec.Command("ip", "link", "set", "dev", name, "mtu", "1280").CombinedOutput(); err != nil {
			t.Fatalf("lower disposable interface MTU: %v: %s", err, output)
		}
	}
	t.Log("egress MTU lowered to 1280 after both tsnet nodes started; IP fragments are dropped by the namespace harness")
	listener, err := b.backend.listen()
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	payload := bytes.Repeat([]byte("Noli VPN MTU transfer\n"), 400000)
	const chunkSize = 128 * 1024
	const transferTimeout = 15 * time.Second
	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(transferTimeout))
		buffer := make([]byte, chunkSize)
		for remaining := len(payload); remaining > 0; {
			chunk := buffer[:min(remaining, len(buffer))]
			if _, err := io.ReadFull(conn, chunk); err != nil {
				result <- err
				return
			}
			if _, err := io.Copy(conn, bytes.NewReader(chunk)); err != nil {
				result <- err
				return
			}
			remaining -= len(chunk)
		}
		result <- nil
	}()
	conn, err := a.backend.dial(ctx, net.JoinHostPort(v4.String(), meshPort))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(transferTimeout))
	got := make([]byte, len(payload))
	// Keep each request/reply below the pinned stack's outbound queue capacity.
	// Unbounded simultaneous writes can deadlock in tailscale/tailscale#21631,
	// fixed upstream by 3c0508fa but not yet in a stable release. Mesh Core #12
	// tracks the stable bump and restoring the unchunked full-duplex regression.
	// Read the complete request before replying; echoing while still reading
	// reintroduces simultaneous bulk sends even with a bounded client request.
	for offset := 0; offset < len(payload); {
		end := min(offset+chunkSize, len(payload))
		if _, err := io.Copy(conn, bytes.NewReader(payload[offset:end])); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, got[offset:end]); err != nil {
			t.Fatalf("transfer read at %d/%d bytes: %v", offset, len(payload), err)
		}
		offset = end
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("bidirectional transfer corrupted data")
	}
	status, err := client.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range status.Peer {
		if slices.Contains(peer.TailscaleIPs, v4) && peer.CurAddr != "" {
			t.Logf("VPN_MTU_TRANSFER_OK: %d bytes in each direction, direct path %s", len(payload), peer.CurAddr)
			return
		}
	}
	t.Fatal("transfer fell back to DERP instead of using the constrained direct path")
}
