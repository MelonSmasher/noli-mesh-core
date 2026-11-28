package mesh

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"tailscale.com/client/local"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/logtail"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

const meshPort = "7443"

// tunnelMTUKnob sizes tsnet's netstack once, when the first server starts.
const tunnelMTUKnob = "TS_DEBUG_MTU"

// vpnTunnelSafeMTU plus Tailscale's worst-case IPv6/UDP/WireGuard overhead (80 bytes)
// fills, but never exceeds, a 1280-byte VPN tunnel such as Cloudflare WARP.
const vpnTunnelSafeMTU = "1200"

func init() {
	// This userspace node installs no TUN or routes, so socket pinning only bypasses
	// host VPN routing such as WARP on Linux and macOS. Follow host routing on every OS.
	netns.SetEnabled(false)
	// Host routing can put peer UDP inside a 1280-byte VPN tunnel. Tailscale's default
	// 1280-byte inner MTU produces 1360-byte datagrams there, which the host must
	// fragment, while disco path checks use small unpadded pings. Keep full-size TCP
	// segments unfragmented on such paths; an explicit operator value still wins.
	if _, set := os.LookupEnv(tunnelMTUKnob); !set {
		envknob.Setenv(tunnelMTUKnob, vpnTunnelSafeMTU)
	}
	// Never upload Tailscale client logs. tsnet always starts a logtail uploader to
	// log.tailscale.com and has no opt-out field. logtail.Disable drops new
	// entries process-wide; NoLogsNoSupport also makes tsnet's logtail transport a
	// no-op, stops netlog and reports the opt-out to control. Control's own
	// DisableLogTail directive applies this pair. Set both before any
	// tsnet.Server exists, independent of the host environment.
	envknob.SetNoLogsNoSupport()
	logtail.Disable()
}

// statePolicyRequiresLogs is terminal for a run: upstream has set
// WantRunning=false, and only a new run (disconnect, then connect) re-checks.
const statePolicyRequiresLogs = "policy_requires_logs"

const policyRequiresLogsMessage = "This tailnet requires Tailscale network flow logs, which need client log uploads. " +
	"Noli never uploads Tailscale logs, so it cannot connect to this tailnet. Ask the tailnet admin to turn off " +
	"network flow logging, then disconnect and reconnect, or log out and use a different tailnet."

// tsnet.Server.Start creates these outside `go test`: the logtail identity
// (PrivateID) and the filch upload buffer. logtail.Disable does not stop a
// started logger draining lines already buffered by an older release; only the
// no-op transport drops them. Remove them so no log identity or buffered lines
// stay at rest and no stale line depends on that single layer. Nothing reads
// these files after Start returns.
var tailscaleLogFiles = []string{"tailscaled.log.conf", "tailscaled.log1.txt", "tailscaled.log2.txt"}

func removeTailscaleLogState(dir string) error {
	for _, name := range tailscaleLogFiles {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// tailnetRequiresLogs reports whether the node's own netmap requires
// data-plane audit (network flow) logs, which this no-logs process refuses.
func tailnetRequiresLogs(status *ipnstate.Status) bool {
	return status != nil && status.Self != nil && (status.Self.HasCap(tailcfg.CapabilityDataPlaneAuditLogs) ||
		slices.Contains(status.Self.Capabilities, tailcfg.CapabilityDataPlaneAuditLogs))
}

type networkPeer struct {
	ID        string
	Addresses []string
	// Online is control's view that the peer is connected; it is a readiness
	// hint only and never an authorization input.
	Online bool
}

type networkBackend interface {
	start(context.Context, bool, func(string, string)) error
	listen() (net.Listener, error)
	dial(context.Context, string) (net.Conn, error)
	peers(context.Context) ([]networkPeer, error)
	peerID(context.Context, string) (string, error)
	logout(context.Context) error
	// networkChanged makes the backend re-read interfaces and routes now.
	networkChanged() error
	close()
}

// stateStorageFailed is reported through the backend update callback when
// protected tsnet state cannot be persisted. It ends the run's availability.
const stateStorageFailed = "storage_failed"

type tailscaleBackend struct {
	server      *tsnet.Server
	protected   *protectedTailscale
	initialized bool
	// started is set once Start returned: tsnet.Server.Sys is only safe to
	// read after that. A kick requested during Start is replayed then.
	started     bool
	pendingKick bool
	mu          sync.RWMutex
	client      *local.Client
}

type protectedTailscale struct {
	key  *dataKey
	sync func(*os.File) error
}

// newBackend builds the run's backend; protected stores seal tsnet's state.
func (s *stateStore) newBackend(name string) networkBackend {
	backend := newTailscaleBackend(s.dir, name).(*tailscaleBackend)
	if s.protector != nil {
		backend.protected = &protectedTailscale{key: s.key, sync: s.sync}
	}
	return backend
}

func newTailscaleBackend(dir, name string) networkBackend {
	return &tailscaleBackend{server: &tsnet.Server{
		// Keep the app-owned node distinct from a system Tailscale installation.
		Dir: filepath.Join(dir, "tailscale"), Hostname: "noli-" + name,
		ControlURL: "https://controlplane.tailscale.com",
		UserLogf:   func(string, ...any) {}, Logf: func(string, ...any) {},
	}}
}

func (b *tailscaleBackend) start(ctx context.Context, interactive bool, update func(string, string)) error {
	if err := privateDir(b.server.Dir); err != nil {
		return err
	}
	if err := removeTailscaleLogState(b.server.Dir); err != nil {
		return errors.New("cannot clear Tailscale log state")
	}
	if b.protected != nil {
		store, err := openSealedTailscaleStore(b.server.Dir, b.protected.key, b.protected.sync, func() { update(stateStorageFailed, "") })
		if err != nil {
			return errors.New("cannot read protected Tailscale state")
		}
		b.server.Store = store
		// The netmap disk cache is a plaintext file under Dir outside Store.
		// Protected processes never write it.
		envknob.Setenv("TS_USE_CACHED_NETMAP", "false")
	}
	b.mu.Lock()
	b.initialized = true
	b.mu.Unlock()
	if err := b.server.Start(); err != nil {
		return errors.New("cannot start embedded Tailscale")
	}
	if err := removeTailscaleLogState(b.server.Dir); err != nil {
		return errors.New("cannot clear Tailscale log state")
	}
	b.mu.Lock()
	b.started = true
	kick := b.pendingKick
	b.mu.Unlock()
	if kick {
		if err := b.networkChanged(); err != nil {
			return err
		}
	}
	inMemory, err := b.server.LocalClient()
	if err != nil {
		return errors.New("cannot access embedded Tailscale")
	}
	// tsnet's LocalAPI is in-process and needs no credentials, but a client
	// that sends them looks them up on every request: on macOS that searches
	// for the Tailscale app's same-user proof by forking lsof under a global
	// lock, and Go waits for exec without a deadline. Under load a forked
	// child can stall before exec, so logout, status and shutdown hung behind
	// it (noli-mesh-core#9). OmitAuth keeps every request in memory.
	client := &local.Client{Dial: inMemory.Dial, OmitAuth: true}
	b.mu.Lock()
	b.client = client
	b.mu.Unlock()
	// A cached or early netmap can be refused inside Start, before this watcher
	// exists; that ErrMessage is not replayed, so the first (initial) notification
	// always reconciles against the node's own capabilities.
	watcher, err := client.WatchIPNBus(ctx, ipn.NotifyInitialState|ipn.NotifyInitialPrefs|ipn.NotifyNoNetMap)
	if err != nil {
		return errors.New("cannot watch embedded Tailscale")
	}
	go func() {
		defer watcher.Close()
		state, authURL, initial := "starting", "", true
		for {
			n, err := watcher.Next()
			if err != nil {
				if ctx.Err() == nil {
					update("error", "")
				}
				return
			}
			if state == statePolicyRequiresLogs {
				continue
			}
			if n.State != nil {
				switch *n.State {
				case ipn.Running:
					state, authURL = "online", ""
				case ipn.NeedsLogin:
					state = "needs_login"
				case ipn.NeedsMachineAuth:
					state, authURL = "needs_approval", ""
				default:
					state, authURL = "starting", ""
				}
			}
			if n.BrowseToURL != nil && safeAuthURL(*n.BrowseToURL) {
				authURL = *n.BrowseToURL
			}
			// Upstream refuses an audit-log tailnet with an ErrMessage and
			// WantRunning=false; confirm it from the node's own capabilities.
			if initial || n.ErrMessage != nil || (n.Prefs != nil && n.Prefs.Valid() && !n.Prefs.WantRunning()) {
				if status, err := client.StatusWithoutPeers(ctx); err == nil && tailnetRequiresLogs(status) {
					state, authURL = statePolicyRequiresLogs, ""
				}
			}
			initial = false
			update(state, authURL)
		}
	}()
	if interactive {
		status, err := client.Status(ctx)
		if err != nil {
			return errors.New("cannot read Tailscale login status")
		}
		// A refused audit-log tailnet is not a sign-in problem; do not prompt.
		if status.BackendState != "Running" && status.BackendState != "NeedsMachineAuth" && !tailnetRequiresLogs(status) {
			if err := client.StartLoginInteractive(ctx); err != nil {
				return errors.New("cannot request Tailscale login")
			}
		}
	}
	return nil
}

func safeAuthURL(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.User == nil && u.Port() == "" &&
		(u.Hostname() == "login.tailscale.com" || u.Hostname() == "controlplane.tailscale.com")
}

func (b *tailscaleBackend) listen() (net.Listener, error) {
	return b.server.Listen("tcp4", ":"+meshPort)
}
func (b *tailscaleBackend) dial(ctx context.Context, address string) (net.Conn, error) {
	return b.server.Dial(ctx, "tcp4", address)
}
func (b *tailscaleBackend) localClient() (*local.Client, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.client == nil {
		return nil, errors.New("Tailscale is starting")
	}
	return b.client, nil
}
func (b *tailscaleBackend) peers(ctx context.Context) ([]networkPeer, error) {
	client, err := b.localClient()
	if err != nil {
		return nil, err
	}
	status, err := client.Status(ctx)
	if err != nil {
		return nil, errors.New("cannot read Tailscale peers")
	}
	result := make([]networkPeer, 0, len(status.Peer))
	for _, peer := range status.Peer {
		if peer.ID == "" {
			continue
		}
		p := networkPeer{ID: string(peer.ID), Online: peer.Online}
		p.Addresses = meshIPv4Addresses(peer.TailscaleIPs)
		if len(peer.TailscaleIPs) > 0 {
			result = append(result, p)
		}
	}
	return result, nil
}

// Noli uses IPv4 inside the tunnel so its 1200-byte MTU does not rely on
// gVisor's IPv6 stack, which refuses link MTUs below 1280. The outer host
// transport can still use either IP family.
func meshIPv4Addresses(ips []netip.Addr) []string {
	var addresses []string
	for _, ip := range ips {
		if ip.Is4() {
			addresses = append(addresses, net.JoinHostPort(ip.String(), meshPort))
		}
	}
	return addresses
}
func (b *tailscaleBackend) peerID(ctx context.Context, address string) (string, error) {
	client, err := b.localClient()
	if err != nil {
		return "", err
	}
	who, err := client.WhoIs(ctx, address)
	if err != nil || who.Node == nil || strings.TrimSpace(string(who.Node.StableID)) == "" {
		return "", errors.New("unknown Tailscale peer")
	}
	return string(who.Node.StableID), nil
}
func (b *tailscaleBackend) logout(ctx context.Context) error {
	client, err := b.localClient()
	if err != nil {
		return err
	}
	return client.Logout(ctx)
}

// errNetworkMonitor means the pinned tsnet no longer exposes its network
// monitor where TestPinnedTailscaleNetworkHooks expects it.
var errNetworkMonitor = errors.New("embedded Tailscale network monitor unavailable")

// networkChanged injects a link-change event into the running node's netmon,
// which re-reads interfaces and the default route, and rebinds when they
// changed. tsnet keeps its monitor private; the only route is Sys(), which
// Tailscale documents as "not a stable API". It is used under the pin-and-test
// policy in README.md ("Network change hooks"): TestPinnedTailscaleNetworkHooks
// fails on any other tailscale.com version, and a tsnet that drops the path
// is a release blocker, never a silent fallback to netmon's own polling.
func (b *tailscaleBackend) networkChanged() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.started {
		b.pendingKick = b.initialized
		return nil
	}
	sys := b.server.Sys()
	if sys == nil {
		return errNetworkMonitor
	}
	monitor, ok := sys.NetMon.GetOK()
	if !ok || monitor == nil {
		return errNetworkMonitor
	}
	monitor.InjectEvent()
	return nil
}

func (b *tailscaleBackend) close() {
	b.mu.Lock()
	initialized := b.initialized
	b.started = false
	b.mu.Unlock()
	if initialized {
		b.server.Close()
	}
}
