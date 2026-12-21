//go:build unix

package mesh

import (
	"context"
	"encoding/json"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func peerByID(h *Node, id string) (Peer, bool) {
	for _, peer := range h.status().Peers {
		if peer.PeerID == id {
			return peer, true
		}
	}
	return Peer{}, false
}

// discoverWithin runs one pass bounded by deadline (0: the default), after any
// background pass in progress, so the pass is never skipped.
func discoverWithin(t *testing.T, n *testNode, deadline time.Duration) {
	t.Helper()
	n.Node.discovery.Lock()
	defer n.Node.discovery.Unlock()
	n.Node.discoveryDeadline = deadline
	defer func() { n.Node.discoveryDeadline = 0 }()
	r, err := n.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Node.discoverLocked(r); err != nil {
		t.Fatal(err)
	}
}

// route points the tailnet's address for id at address, as if the node there
// stopped answering as a Noli application while staying on the tailnet.
func route(network *testNetwork, id, address string) {
	network.mu.Lock()
	network.addresses[id] = address
	network.mu.Unlock()
}

// hangingAddress accepts connections and never answers, so a probe runs until
// its deadline.
func hangingAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range held {
			conn.Close()
		}
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, conn)
			mu.Unlock()
		}
	}()
	return listener.Addr().String()
}

func TestDiscoveryListsOnlyAvailableOrPairedPeers(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	a := startNode(t, network, "a", "", ingress)
	server := startNode(t, network, "server", "", ingress)
	controller := startNode(t, network, "controller", "", ingress)
	gone := startNode(t, network, "gone", "", ingress)
	requester := startNode(t, network, "requester", "", ingress)
	for _, id := range []string{"silent", "slow", "asleep", "idle"} {
		startNode(t, network, id, "", ingress)
	}
	pairNodes(t, a, server)
	pairNodes(t, controller, a)
	beginPair(t, requester, a)
	discoverWithin(t, a, 0)
	for _, id := range []string{"server", "controller", "gone", "requester", "silent", "slow", "asleep", "idle"} {
		if peer, ok := peerByID(a.Node, id); !ok || !peer.Online {
			t.Fatalf("%s not discovered", id)
		}
	}

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := closed.Addr().String()
	closed.Close()
	server.close()
	controller.close()
	gone.close()
	route(network, "silent", refused)
	route(network, "requester", refused)
	discoverWithin(t, a, 0)
	if _, ok := peerByID(a.Node, "gone"); ok {
		t.Fatal("a peer gone from the tailnet stayed listed")
	}
	if _, ok := peerByID(a.Node, "silent"); ok {
		t.Fatal("a peer that stopped answering stayed listed")
	}
	for _, id := range []string{"server", "controller", "requester"} {
		if peer, ok := peerByID(a.Node, id); !ok || peer.Online {
			t.Fatalf("%s, paired or pairing, was not kept as offline", id)
		}
	}

	// A probe the pass deadline cuts short keeps the last pass's entry once,
	// unless control already reports the peer offline.
	hang := hangingAddress(t)
	route(network, "slow", hang)
	route(network, "asleep", hang)
	network.mu.Lock()
	network.offline = map[string]bool{"asleep": true}
	network.mu.Unlock()
	discoverWithin(t, a, 200*time.Millisecond)
	if peer, ok := peerByID(a.Node, "slow"); !ok || !peer.Online {
		t.Fatal("a peer whose probe the deadline cut was dropped")
	}
	if _, ok := peerByID(a.Node, "asleep"); ok {
		t.Fatal("a peer control reports offline stayed listed")
	}
	discoverWithin(t, a, 200*time.Millisecond)
	if _, ok := peerByID(a.Node, "slow"); ok {
		t.Fatal("a peer cut on two passes in a row stayed listed")
	}

	// A restart forgets every peer that holds no grant.
	a.Node.mu.Lock()
	data, err := json.Marshal(a.Node.disk)
	a.Node.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	state, err := decodeState(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Peers) != 2 || state.Peers["server"].InstanceID == "" || state.Peers["controller"].InstanceID == "" {
		t.Fatalf("restart kept %d peers, want the paired server and controller", len(state.Peers))
	}

	// So does disconnecting.
	discoverWithin(t, a, 0)
	if peer, ok := peerByID(a.Node, "idle"); !ok || !peer.Online {
		t.Fatal("idle not discovered")
	}
	mustControl(t, a, controlRequest{Op: "disconnect"}, nil)
	if _, ok := peerByID(a.Node, "idle"); ok {
		t.Fatal("disconnect kept a peer that was never paired")
	}
	if peer, ok := peerByID(a.Node, "server"); !ok || peer.Online {
		t.Fatal("disconnect did not keep the paired server as offline")
	}
}

// lateOnlineBackend reports "starting" until the test brings it online, as
// tsnet does until its first network map arrives.
type lateOnlineBackend struct {
	*testBackend
	started chan struct{}
	update  func(string, string)
	online  atomic.Bool
	// Peer list reads once online, one per discovery pass that reached the network map.
	reads atomic.Int32
	// Dials by address.
	mu     sync.Mutex
	dialed map[string]int
}

func (b *lateOnlineBackend) dial(ctx context.Context, address string) (net.Conn, error) {
	b.mu.Lock()
	if b.dialed == nil {
		b.dialed = map[string]int{}
	}
	b.dialed[address]++
	b.mu.Unlock()
	return b.testBackend.dial(ctx, address)
}

func (b *lateOnlineBackend) dials(address string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dialed[address]
}

// peers is empty until the run is online: there is no network map before that.
func (b *lateOnlineBackend) peers(ctx context.Context) ([]networkPeer, error) {
	if !b.online.Load() {
		return nil, nil
	}
	peers, err := b.testBackend.peers(ctx)
	b.reads.Add(1)
	return peers, err
}

func (b *lateOnlineBackend) start(_ context.Context, _ bool, update func(string, string)) error {
	b.update = update
	update("starting", "")
	close(b.started)
	return nil
}

// comeOnline reports the run online once the helper has started the backend.
func (b *lateOnlineBackend) comeOnline() {
	<-b.started
	b.online.Store(true)
	b.update("online", "")
}

func TestDiscoveryRunsWhenTheRunComesOnline(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	a := startNode(t, network, "a", "", ingress)
	server := startNode(t, network, "server", "", ingress)
	pairNodes(t, a, server)
	mustControl(t, a, controlRequest{Op: "disconnect"}, nil)

	late := &lateOnlineBackend{testBackend: &testBackend{network: network, id: "a"}, started: make(chan struct{})}
	a.Node.newBackend = func() networkBackend { return late }
	if err := a.Node.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return a.Node.status().State == "starting" })
	if peer, ok := peerByID(a.Node, "server"); !ok || peer.Online {
		t.Fatal("the paired server was listed online before the run came online")
	}
	// The pass the loop ran while starting found nobody; the next one runs now,
	// not at the 30 s interval.
	late.comeOnline()
	await(t, func() bool {
		peer, ok := peerByID(a.Node, "server")
		return ok && peer.Online
	})
}

func TestDiscoveryListsAPairedServerBeforeThePassEnds(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	a := startNode(t, network, "a", "", ingress)
	server := startNode(t, network, "server", "", ingress)
	pairNodes(t, a, server)
	startNode(t, network, "stranger", "", ingress)
	route(network, "stranger", hangingAddress(t))
	a.Node.mu.Lock()
	listed := a.Node.disk.Peers["server"]
	listed.Online = false
	a.Node.disk.Peers["server"] = listed
	a.Node.mu.Unlock()

	r, err := a.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	started := time.Now()
	go func() {
		a.Node.discovery.Lock()
		defer a.Node.discovery.Unlock()
		done <- a.Node.discoverLocked(r)
	}()
	await(t, func() bool {
		peer, ok := peerByID(a.Node, "server")
		return ok && peer.Online
	})
	// The stranger's probe holds the pass for its full 2 s.
	if listed := time.Since(started); listed > time.Second {
		t.Fatalf("the paired server was listed after %v, when the pass ended", listed)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDiscoveryFindsAPairedServerThatJoinsTheNetworkMapLate(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	a := startNode(t, network, "a", "", ingress)
	server := startNode(t, network, "server", "", ingress)
	pairNodes(t, a, server)
	startNode(t, network, "stranger", "", ingress)
	mustControl(t, a, controlRequest{Op: "disconnect"}, nil)

	late := &lateOnlineBackend{testBackend: &testBackend{network: network, id: "a"}, started: make(chan struct{})}
	a.Node.newBackend = func() networkBackend { return late }
	if err := a.Node.Enable(false); err != nil {
		t.Fatal(err)
	}
	network.mu.Lock()
	stranger := network.addresses["stranger"]
	network.mu.Unlock()
	// Online before the server is in the network map: the pass at online misses it.
	network.mu.Lock()
	address := network.addresses["server"]
	delete(network.addresses, "server")
	network.mu.Unlock()
	late.comeOnline()
	await(t, func() bool { return late.reads.Load() > 0 })
	route(network, "server", address)
	// A follow-up pass finds it, not the next 30 s interval.
	await(t, func() bool {
		peer, ok := peerByID(a.Node, "server")
		return ok && peer.Online
	})
	// Follow-ups probe only the missing server; the stranger was probed once, at online.
	if n := late.dials(stranger); n != 1 {
		t.Fatalf("the stranger was dialled %d times", n)
	}
}

func TestDiscoveryKeepsAPairedServerAFollowUpFoundDuringAPass(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	a := startNode(t, network, "a", "", ingress)
	server := startNode(t, network, "server", "", ingress)
	pairNodes(t, a, server)
	startNode(t, network, "stranger", "", ingress)
	route(network, "stranger", hangingAddress(t))
	// The server is listed offline and not in the network map yet.
	network.mu.Lock()
	address := network.addresses["server"]
	delete(network.addresses, "server")
	network.mu.Unlock()
	a.Node.mu.Lock()
	listed := a.Node.disk.Peers["server"]
	listed.Online = false
	a.Node.disk.Peers["server"] = listed
	a.Node.mu.Unlock()

	r, err := a.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	dials := a.backend.dials.Load()
	done := make(chan error, 1)
	go func() {
		a.Node.discovery.Lock()
		defer a.Node.discovery.Unlock()
		done <- a.Node.discoverLocked(r)
	}()
	// The pass has read the network map once it dials the stranger, which holds it for 2 s.
	await(t, func() bool { return a.backend.dials.Load() > dials })
	route(network, "server", address)
	a.Node.probeMissingPaired(r)
	if peer, ok := peerByID(a.Node, "server"); !ok || !peer.Online {
		t.Fatal("the follow-up did not list the server")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if peer, ok := peerByID(a.Node, "server"); !ok || !peer.Online {
		t.Fatal("a pass that read the network map before the server joined listed it offline again")
	}
}
