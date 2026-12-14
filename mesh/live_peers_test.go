//go:build unix

package mesh

import (
	"encoding/json"
	"net"
	"sync"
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
