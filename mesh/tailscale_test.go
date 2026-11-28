//go:build unix

package mesh

import (
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/net/tstun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// localDERPMap serves one loopback DERP/STUN region. A node reports Running
// only once it has a live DERP home, and this keeps tests off the internet.
func localDERPMap(t *testing.T) *tailcfg.DERPMap {
	t.Helper()
	derp := derpserver.New(key.NewNode(), logger.Discard)
	t.Cleanup(func() { derp.Close() })
	server := httptest.NewUnstartedServer(derpserver.Handler(derp))
	server.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	server.StartTLS()
	t.Cleanup(server.Close)
	stun, stopSTUN := stuntest.Serve(t)
	t.Cleanup(stopSTUN)
	return &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "t1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none", STUNTestIP: "127.0.0.1",
		STUNPort: stun.Port, DERPPort: server.Listener.Addr().(*net.TCPAddr).Port, InsecureForTests: true,
	}}}}}
}

func startTestControl(t *testing.T) *testcontrol.Server {
	t.Helper()
	control := &testcontrol.Server{DERPMap: localDERPMap(t), Logf: logger.Discard}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control
}

// policyRun is one real embedded-node run that records every reported state.
type policyRun struct {
	t        *testing.T
	backend  *tailscaleBackend
	cancel   context.CancelFunc
	stopOnce sync.Once
	mu       sync.Mutex
	states   []string
}

func startPolicyRun(t *testing.T, dir, controlURL string) *policyRun {
	t.Helper()
	r := &policyRun{t: t, backend: newTailscaleBackend(dir, "policy").(*tailscaleBackend)}
	r.backend.server.ControlURL = controlURL
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	t.Cleanup(r.stop)
	if err := r.backend.start(ctx, false, func(state, _ string) {
		r.mu.Lock()
		r.states = append(r.states, state)
		r.mu.Unlock()
	}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *policyRun) stop() {
	r.stopOnce.Do(func() {
		r.cancel()
		r.backend.close()
	})
}

func (r *policyRun) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.states)
}

func (r *policyRun) await(want string) {
	r.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if slices.Contains(r.snapshot(), want) {
			return
		}
	}
	r.t.Fatalf("embedded node never reported %q; saw %v", want, r.snapshot())
}

// assertRefused checks the upstream refusal and that the policy state is
// terminal for the run: no online state, no flapping and no retry.
func (r *policyRun) assertRefused() {
	r.t.Helper()
	r.await(statePolicyRequiresLogs)
	client, err := r.backend.localClient()
	if err != nil {
		r.t.Fatal(err)
	}
	prefs, err := client.GetPrefs(context.Background())
	if err != nil || prefs.WantRunning {
		r.t.Fatal("upstream no-logs refusal did not stop the embedded node")
	}
	reported := len(r.snapshot())
	time.Sleep(time.Second)
	if after := r.snapshot(); len(after) != reported || after[len(after)-1] != statePolicyRequiresLogs {
		r.t.Fatalf("log-policy state was not terminal: %v", after)
	}
}

func (r *policyRun) nodeKey() key.NodePublic {
	r.t.Helper()
	client, err := r.backend.localClient()
	if err != nil {
		r.t.Fatal(err)
	}
	status, err := client.StatusWithoutPeers(context.Background())
	if err != nil || status.Self == nil {
		r.t.Fatal("cannot read embedded node identity")
	}
	return status.Self.PublicKey
}

// TestAuditLogTailnetReportsPolicyStatus drives the real embedded node against
// a local test control server, then grants the node the data-plane audit-log
// capability that a tailnet with network flow logs sends. A restart then
// receives an initial netmap that already requires logs.
func TestAuditLogTailnetReportsPolicyStatus(t *testing.T) {
	control := startTestControl(t)
	dir := privateTemp(t)
	run := startPolicyRun(t, dir, control.HTTPTestServer.URL)
	run.await("online")
	if slices.Contains(run.snapshot(), statePolicyRequiresLogs) {
		t.Fatal("tailnet without audit logs was reported as requiring logs")
	}
	control.SetNodeCapMap(run.nodeKey(), tailcfg.NodeCapMap{tailcfg.CapabilityDataPlaneAuditLogs: nil})
	run.assertRefused()
	run.stop()

	restart := startPolicyRun(t, dir, control.HTTPTestServer.URL)
	restart.assertRefused()
	if slices.Contains(restart.snapshot(), "online") {
		t.Fatalf("restart into an audit-log tailnet reported online: %v", restart.snapshot())
	}
}

// TestCachedAuditLogNetmapReportsPolicyAtStart covers a refusal that happens
// inside tsnet Start, before the status watcher exists: a node allowed to cache
// netmaps restarts offline and upstream refuses the cached audit-log netmap.
func TestCachedAuditLogNetmapReportsPolicyAtStart(t *testing.T) {
	control := startTestControl(t)
	dir := privateTemp(t)
	run := startPolicyRun(t, dir, control.HTTPTestServer.URL)
	run.await("online")
	control.SetNodeCapMap(run.nodeKey(), tailcfg.NodeCapMap{
		tailcfg.NodeAttrCacheNetworkMaps: nil, tailcfg.CapabilityDataPlaneAuditLogs: nil})
	run.assertRefused()
	run.stop()

	// No live netmap can arrive: only the cached one is refused, during Start.
	controlURL := control.HTTPTestServer.URL
	control.HTTPTestServer.Close()
	restart := startPolicyRun(t, dir, controlURL)
	restart.assertRefused()
	if slices.Contains(restart.snapshot(), "online") {
		t.Fatalf("offline restart from a cached audit-log netmap reported online: %v", restart.snapshot())
	}
}

// TestEmbeddedLocalAPIStartsNoProcesses guards noli-mesh-core#9. The in-process
// LocalAPI must never fork: on macOS a credentialed local.Client ran lsof on
// every request, and a child stalled before exec under load hung logout and
// shutdown. A PATH shim records any lsof start through the run's whole
// lifecycle: start and the status watcher, peers, WhoIs and logout.
func TestEmbeddedLocalAPIStartsNoProcesses(t *testing.T) {
	shims := t.TempDir()
	started := filepath.Join(shims, "started")
	script := "#!/bin/sh\necho \"$0 $*\" >> '" + started + "'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(shims, "lsof"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shims)
	control := startTestControl(t)
	run := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	run.await("online")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := run.backend.peers(ctx); err != nil {
		t.Fatal(err)
	}
	client, err := run.backend.localClient()
	if err != nil {
		t.Fatal(err)
	}
	status, err := client.StatusWithoutPeers(ctx)
	if err != nil || status.Self == nil || len(status.Self.TailscaleIPs) == 0 {
		t.Fatal("cannot read embedded node address")
	}
	if _, err := run.backend.peerID(ctx, status.Self.TailscaleIPs[0].String()); err != nil {
		t.Fatal(err)
	}
	if err := run.backend.logout(ctx); err != nil {
		t.Fatal(err)
	}
	run.stop()
	if record, err := os.ReadFile(started); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("embedded LocalAPI started a process: %q (%v)", record, err)
	}
}

func TestEmbeddedTailscaleFollowsHostRouting(t *testing.T) {
	// Construct without starting tsnet or enrolling a node. Package startup must
	// disable netns before this first server exists, for both TCP and UDP sockets.
	backend := newTailscaleBackend(t.TempDir(), "routing-test")
	defer backend.close()
	monitor := netmon.NewStatic()
	defer monitor.Close()

	dialer, ok := netns.NewDialer(logger.Discard, monitor).(*net.Dialer)
	if !ok {
		t.Fatal("embedded Tailscale dialer unexpectedly wraps host routing")
	}
	if dialer.Control != nil || dialer.ControlContext != nil {
		t.Fatal("embedded Tailscale dialer still installs socket routing controls")
	}
	if netns.Listener(logger.Discard, monitor).Control != nil {
		t.Fatal("embedded Tailscale listener still installs socket routing controls")
	}
}

func TestEmbeddedTailscalePacketsFitVPNTunnel(t *testing.T) {
	// tsnet sizes its netstack link from DefaultTUNMTU. Every encrypted peer datagram,
	// with worst-case IPv6 overhead, must fit a 1280-byte host VPN tunnel unfragmented.
	const vpnTunnelMTU = 1280
	inner := tstun.DefaultTUNMTU()
	if inner != 1200 {
		t.Fatalf("embedded Tailscale inner MTU = %d, want 1200", inner)
	}
	if wire := tstun.TUNToWireMTU(inner); wire > vpnTunnelMTU {
		t.Fatalf("embedded Tailscale wire MTU = %d, exceeds a %d-byte VPN tunnel", wire, vpnTunnelMTU)
	}
}
