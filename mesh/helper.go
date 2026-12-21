package mesh

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"
)

const pairLifetime = 120 * time.Second

type Pairing struct {
	RequestID  string  `json:"request_id"`
	PeerID     string  `json:"peer_id"`
	InstanceID string  `json:"instance_id"`
	Name       string  `json:"name"`
	Direction  string  `json:"direction"`
	Code       string  `json:"code"`
	State      string  `json:"state"`
	ExpiresMS  int64   `json:"expires_ms"`
	Error      *string `json:"error"`
}

type pendingPair struct {
	view      Pairing
	spki      []byte
	conn      net.Conn
	decision  chan string
	confirmed bool
	// role is the host's choice, set only by approval of this request.
	role string
	// The earliest moment the other side's window can end. A target starts its
	// window when it receives the offer, after the controller sent it but before
	// the controller learns its own ExpiresMS, so a target closing at its window
	// end is an expiry from the controller's point of view too.
	peerExpiresMS int64
}

type Status struct {
	Enabled     bool           `json:"enabled"`
	State       string         `json:"state"`
	AuthURL     *string        `json:"auth_url"`
	Error       *string        `json:"error"`
	InstanceID  string         `json:"instance_id"`
	Name        string         `json:"name"`
	Peers       []Peer         `json:"peers"`
	Servers     []PairedServer `json:"servers"`
	Controllers []Controller   `json:"controllers"`
	Pairings    []Pairing      `json:"pairings"`
	ContextAPI uint32 `json:"context_api"`
	// StateReset names why protected state was replaced by a new identity
	// (StateReset* constants). Empty for desktop state and after acknowledgement.
	StateReset string `json:"state_reset,omitempty"`
}

type networkRun struct {
	backend  networkBackend
	identity tls.Certificate
	id       string
	ctx      context.Context
	cancel   context.CancelFunc
	started  chan struct{}
	// Signalled each time the run comes online, so discovery runs then rather than waiting
	// for its next interval. Before the first netmap a pass would find nobody.
	online chan struct{}
	server *http.Server
	// Set under Node.mu once protected tsnet state failed to persist; the run
	// stays unavailable until replaced.
	storageFailed bool
	// Under Node.mu: a count of listPairedOnline listings, and the count at each
	// paired server's latest one, so a pass that began earlier keeps them.
	listings     uint64
	listedOnline map[string]uint64
}

type Node struct {
	// mu wakes status waiters on every unlock (events.go).
	mu          stateMutex
	lifecycle   lifecycleLock
	discovery   sync.Mutex
	store       *stateStore
	disk        diskState
	identity    tls.Certificate
	id          string
	name        string
	host        Host
	state       string
	authURL     *string
	lastError   *string
	// discoveryWarning is runtime-only and never replaces lastError.
	discoveryWarning *string
	// carried holds the peers the last discovery pass kept without finishing
	// their probes; each is kept that way for one pass at most. Guarded by discovery.
	carried map[string]bool
	// discoveryDeadline replaces the 8 s pass bound when set (tests). Guarded by discovery.
	discoveryDeadline time.Duration
	run         *networkRun
	pairs       map[string]*pendingPair
	connections map[net.Conn]struct{}
	inbound     map[string]map[net.Conn]struct{}
	outbound    map[string]map[net.Conn]struct{}
	contextActive int
	closed      bool
	controller  bool
	// newBackend builds each run's network backend from this node's store.
	newBackend func() networkBackend
	// suspended is set by Suspend until Resume, Enable, Disconnect or Logout.
	// stopping is closed once every run stopped for suspension has fully
	// stopped. Both are guarded by mu.
	suspended bool
	stopping  chan struct{}
	// eventSeq numbers distinct status snapshots for WaitStatus; eventKey is
	// the encoding of the last numbered one. Guarded by mu.
	eventSeq uint64
	eventKey []byte
}

// Option configures Open and OpenController.
type Option func(*openOptions)

type openOptions struct {
	protector    KeyProtector
	protectorSet bool
}

// WithKeyProtector seals the identity, grants and tsnet state under data keys
// wrapped by protector instead of the desktop plaintext files. A nil protector
// makes opening fail rather than fall back to plaintext.
func WithKeyProtector(protector KeyProtector) Option {
	return func(o *openOptions) { o.protector, o.protectorSet = protector, true }
}

func openNode(dir, name string, host Host, controller bool, options []Option) (*Node, error) {
	var opts openOptions
	for _, option := range options {
		option(&opts)
	}
	if opts.protectorSet && opts.protector == nil {
		return nil, &protectedError{kind: ErrKeyUnavailable, cause: errors.New("nil key protector")}
	}
	store, state, err := openStore(dir, opts.protector)
	if err != nil {
		return nil, err
	}
	// Finish an interrupted reset before any backend can reuse old credentials.
	if state.ResetPending {
		if err := store.clearTailscale(); err != nil {
			store.close()
			return nil, err
		}
		state.ResetPending = false
	}
	identity, id, err := loadIdentity(&state)
	if err != nil {
		store.close()
		return nil, err
	}
	if controller && len(state.Incoming) != 0 {
		store.close()
		return nil, fmt.Errorf("mesh state holds incoming controller grants: %w", ErrControllerOnly)
	}
	if err := store.save(state); err != nil {
		store.close()
		return nil, err
	}
	// The save above synced this document, so earlier generations (a reset
	// that never finished, keys that survived a reinstall) can go now.
	if err := store.prune(); err != nil {
		store.close()
		return nil, err
	}
	h := &Node{store: store, disk: state, identity: identity, id: id, name: cleanName(name), host: host,
		state: "disabled", pairs: map[string]*pendingPair{}, connections: map[net.Conn]struct{}{},
		inbound: map[string]map[net.Conn]struct{}{}, outbound: map[string]map[net.Conn]struct{}{}, controller: controller}
	h.newBackend = func() networkBackend { return store.newBackend(h.name) }
	return h, nil
}

func (h *Node) status() Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.statusLocked()
}

func (h *Node) statusLocked() Status {
	h.expireLocked()
	s := Status{Enabled: h.disk.Enabled, State: h.state, AuthURL: h.authURL, Error: h.lastError,
		InstanceID: h.id, Name: h.name, Peers: []Peer{}, Servers: []PairedServer{}, Controllers: []Controller{}, Pairings: []Pairing{},
		StateReset: h.disk.StateReset}
	if s.Error == nil && h.state == "online" {
		s.Error = h.discoveryWarning
	}
	if _, supported := h.host.(ContextHost); supported {
		s.ContextAPI = 1
	}
	for _, peer := range h.disk.Peers {
		_, paired := h.disk.Outgoing[peer.InstanceID]
		peer.Paired = paired
		s.Peers = append(s.Peers, peer)
	}
	for _, grant := range h.disk.Outgoing {
		s.Servers = append(s.Servers, grant.PairedServer)
	}
	for _, grant := range h.disk.Incoming {
		controller := grant.Controller
		s.Controllers = append(s.Controllers, controller)
	}
	for _, p := range h.pairs {
		s.Pairings = append(s.Pairings, p.view)
	}
	sort.Slice(s.Peers, func(i, j int) bool { return s.Peers[i].PeerID < s.Peers[j].PeerID })
	sort.Slice(s.Servers, func(i, j int) bool { return s.Servers[i].InstanceID < s.Servers[j].InstanceID })
	sort.Slice(s.Controllers, func(i, j int) bool { return s.Controllers[i].ControllerID < s.Controllers[j].ControllerID })
	sort.Slice(s.Pairings, func(i, j int) bool { return s.Pairings[i].RequestID < s.Pairings[j].RequestID })
	return s
}

func (h *Node) expireLocked() {
	now := time.Now().UnixMilli()
	for id, p := range h.pairs {
		if now >= p.view.ExpiresMS && (p.view.State == "pending" || p.view.State == "approved") {
			p.view.State, p.view.Code = "expired", ""
			p.conn.Close()
		}
		if now >= p.view.ExpiresMS+int64(pairLifetime/time.Millisecond) {
			delete(h.pairs, id)
		}
	}
}

func (h *Node) enable(interactive bool) error {
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.settle()
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return ErrClosed
	}
	if h.disk.ResetPending {
		h.mu.Unlock()
		return errors.New("local Tailscale reset is incomplete; retry Log out and reset before signing in")
	}
	if h.run != nil && h.state != "error" && !(interactive && h.state == "needs_login") {
		h.suspended = false
		h.mu.Unlock()
		return nil
	}
	if err := networkReady(); err != nil {
		h.mu.Unlock()
		return err
	}
	old := h.run
	if !h.disk.Enabled {
		h.disk.Enabled = true
		if err := h.store.save(h.disk); err != nil {
			if stateSaveCommitted(err) {
				message := err.Error()
				h.state, h.lastError = "error", &message
			} else {
				h.disk.Enabled = false
			}
			h.mu.Unlock()
			return err
		}
	}
	h.run = nil
	h.suspended = false
	h.mu.Unlock()
	if old != nil {
		h.stopRun(old)
	}
	h.startRun(h.newBackend(), interactive)
	return nil
}

func (h *Node) startRun(backend networkBackend, interactive bool) {
	ctx, cancel := context.WithCancel(context.Background())
	h.mu.Lock()
	r := &networkRun{backend: backend, identity: h.identity, id: h.id, ctx: ctx, cancel: cancel, started: make(chan struct{}), online: make(chan struct{}, 1)}
	controller := h.controller
	h.mu.Unlock()
	if !controller {
		h.newMeshServer(r)
	}
	h.mu.Lock()
	h.run, h.state, h.authURL, h.lastError = r, "starting", nil, nil
	h.discoveryWarning = nil
	h.mu.Unlock()
	go func() {
		err := backend.start(ctx, interactive, func(state, auth string) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.run != r || r.storageFailed {
				return
			}
			if state == stateStorageFailed {
				// Fail closed: tsnet keeps only unsaved keys in memory, so no
				// Noli traffic may use this run until it is replaced.
				r.storageFailed = true
				message := "cannot persist protected Tailscale state; disconnect and reconnect to retry"
				h.state, h.authURL, h.lastError = "error", nil, &message
				h.closeConnectionsLocked()
				return
			}
			if h.onUpdateWhileSuspendedLocked(r, state) {
				return
			}
			if state != "online" && h.state == "online" {
				h.closeConnectionsLocked()
			}
			if state == "online" && h.state != "online" {
				select {
				case r.online <- struct{}{}:
				default:
				}
			}
			h.state, h.authURL = state, nil
			if auth != "" && safeAuthURL(auth) {
				h.authURL = &auth
			}
			switch state {
			case "error":
				message := "embedded Tailscale is unavailable"
				h.lastError = &message
			case statePolicyRequiresLogs:
				message := policyRequiresLogsMessage
				h.lastError = &message
			default:
				h.lastError = nil
			}
		})
		close(r.started)
		if err != nil {
			h.runError(r, "cannot start embedded Tailscale")
			return
		}
		// A controller-only node never calls listen: no socket exists on the mesh
		// port, so peers' connections are refused by the userspace stack, and
		// discovery runs only when the caller asks.
		if ctx.Err() != nil || controller {
			return
		}
		listener, err := backend.listen()
		if err != nil {
			h.runError(r, "cannot listen on Tailscale")
			return
		}
		go h.discoveryLoop(r)
		if err := r.server.Serve(tls.NewListener(listener, r.serverTLS())); err != nil && ctx.Err() == nil && !errors.Is(err, http.ErrServerClosed) {
			h.runError(r, "Tailscale listener stopped")
		}
	}()
}

func (h *Node) newMeshServer(r *networkRun) {
	r.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { h.serveMesh(r, w, req) }),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0),
		ConnState: func(c net.Conn, state http.ConnState) {
			h.mu.Lock()
			defer h.mu.Unlock()
			switch state {
			case http.StateNew:
				if h.run != r || len(h.connections) >= 512 {
					c.Close()
				} else {
					h.connections[c] = struct{}{}
				}
			case http.StateClosed:
				delete(h.connections, c)
			}
		},
	}
}

func (h *Node) runError(r *networkRun, message string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.run == r && !r.storageFailed {
		h.state = "error"
		h.lastError = &message
		h.closeConnectionsLocked()
	}
}
func (h *Node) closeConnectionsLocked() {
	for conn := range h.connections {
		conn.Close()
	}
	for _, p := range h.pairs {
		if p.view.State == "pending" || p.view.State == "approved" {
			p.view.State, p.view.Code = "rejected", ""
			p.conn.Close()
		}
	}
	h.disk.Peers = offlinePeers(h.disk.Peers, h.remembersPeerLocked)
}

// remembersPeerLocked reports whether peer stays listed while it is not
// available: it holds a grant in either direction or has a pairing in status.
// Discovery lists every other peer only while it answers.
func (h *Node) remembersPeerLocked(peer Peer) bool {
	if h.disk.pairedWith(peer.InstanceID) {
		return true
	}
	for _, p := range h.pairs {
		if p.view.InstanceID == peer.InstanceID {
			return true
		}
	}
	return false
}

// offlinePeers is peers marked offline, keeping only those remember accepts.
func offlinePeers(peers map[string]Peer, remember func(Peer) bool) map[string]Peer {
	result := make(map[string]Peer, len(peers))
	for id, peer := range peers {
		if remember(peer) {
			peer.Online = false
			result[id] = peer
		}
	}
	return result
}
func (h *Node) stopRun(r *networkRun) {
	r.cancel()
	h.mu.Lock()
	h.closeConnectionsLocked()
	h.mu.Unlock()
	<-r.started
	if r.server != nil {
		r.server.Close()
	}
	r.backend.close()
}
func (h *Node) disconnect() error {
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.mu.Lock()
	oldEnabled := h.disk.Enabled
	h.disk.Enabled = false
	oldPeers := h.disk.Peers
	h.disk.Peers = offlinePeers(oldPeers, h.remembersPeerLocked)
	err := h.store.save(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		h.disk.Enabled = oldEnabled
		h.disk.Peers = oldPeers
		h.mu.Unlock()
		return err
	}
	r := h.run
	h.run, h.state, h.authURL, h.lastError = nil, "disabled", nil, nil
	h.suspended = false
	if err != nil {
		message := err.Error()
		h.lastError = &message
	}
	h.closeConnectionsLocked()
	h.mu.Unlock()
	if r != nil {
		h.stopRun(r)
	}
	return err
}

func (h *Node) logout() error {
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	// A run Suspend left stopping must be gone before its state is removed.
	h.settle()
	state := diskState{Version: 1, ResetPending: true, Outgoing: map[string]outgoingGrant{}, Incoming: map[string]incomingGrant{}, Peers: map[string]Peer{}}
	var err error
	state.Key, state.Certificate, err = makeIdentity()
	if err != nil {
		return err
	}
	identity, id, err := loadIdentity(&state)
	if err != nil {
		return err
	}
	// Protected stores seal the new identity under a new key generation, so
	// that pruning the old platform key makes every earlier sealed copy,
	// including flash remnants, unreadable.
	next, err := h.store.newKey()
	if err != nil {
		return err
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return ErrClosed
	}
	err = h.store.rotate(state, next)
	if err != nil && !stateSaveCommitted(err) {
		h.mu.Unlock()
		// The unused generation encrypts nothing; Open prunes it once the
		// current document is known durable.
		return err
	}
	r := h.run
	h.run, h.state, h.authURL, h.lastError = nil, "disabled", nil, nil
	h.suspended = false
	h.closeConnectionsLocked()
	h.disk, h.identity, h.id = state, identity, id
	h.pairs = map[string]*pendingPair{}
	h.mu.Unlock()
	if r != nil {
		// Revoke locally first. Provider logout is best effort and bounded;
		// lack of internet must not retain credentials or prevent a reset.
		r.cancel()
		<-r.started
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = r.backend.logout(ctx)
		cancel()
		h.stopRun(r)
	}
	// Prune only once the new document is durable: if its directory sync
	// failed, a crash can still bring back the previous document, which then
	// needs its key. Open finishes the reset either way.
	if clearErr := h.store.clearTailscale(); clearErr != nil {
		err = errors.Join(err, clearErr)
	} else if err == nil {
		if pruneErr := h.store.prune(); pruneErr != nil {
			// The key failed after the commit point: the old identity, pairings
			// and streams are already gone, so this is not an unchanged failure.
			err = &resetIncompleteError{cause: pruneErr}
		} else {
			h.mu.Lock()
			h.disk.ResetPending = false
			err = h.store.save(h.disk)
			if err != nil && !stateSaveCommitted(err) {
				h.disk.ResetPending = true
			}
			h.mu.Unlock()
		}
	}
	if err != nil {
		h.mu.Lock()
		message := err.Error()
		h.lastError = &message
		h.mu.Unlock()
	}
	return err
}

// acknowledgeStateReset clears a reported StateReset condition.
func (h *Node) acknowledgeStateReset() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrClosed
	}
	if h.disk.StateReset == "" {
		return nil
	}
	old := h.disk.StateReset
	h.disk.StateReset = ""
	err := h.store.save(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		h.disk.StateReset = old
	}
	return err
}

func (h *Node) close() {
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.mu.Lock()
	h.closed = true
	r := h.run
	h.run = nil
	h.closeConnectionsLocked()
	h.mu.Unlock()
	if r != nil {
		h.stopRun(r)
	}
	h.settle()
	// Release the lock under mu: every state write holds mu and is refused
	// once the store is closed, so a call that raced Close cannot overwrite
	// state that another node has since opened from the same directory.
	h.mu.Lock()
	h.store.close()
	h.mu.Unlock()
}

func (h *Node) currentRun() (*networkRun, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.run == nil || h.state != "online" {
		return nil, ErrOffline
	}
	return h.run, nil
}
