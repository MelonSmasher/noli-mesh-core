package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

const maxWireLine = 4096

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func cleanName(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
	runes := []rune(strings.TrimSpace(value))
	if len(runes) > 80 {
		runes = runes[:80]
	}
	if len(runes) == 0 {
		return "Noli"
	}
	return string(runes)
}

func readLine(reader *bufio.Reader, limit int) ([]byte, error) {
	var result []byte
	for {
		part, err := reader.ReadSlice('\n')
		if len(result)+len(part) > limit {
			return nil, errors.New("message too large")
		}
		result = append(result, part...)
		if err == nil {
			return result, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, errors.New("incomplete message")
		}
	}
}
func readJSON(reader *bufio.Reader, value any) error {
	line, err := readLine(reader, maxWireLine)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return errors.New("invalid mesh message")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid mesh message")
	}
	return nil
}
func writeJSON(writer io.Writer, value any) error { return json.NewEncoder(writer).Encode(value) }

func (h *Node) track(r *networkRun, conn net.Conn) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.run != r || !h.disk.Enabled || h.state != "online" {
		conn.Close()
		return errors.New("Tailscale is offline")
	}
	h.connections[conn] = struct{}{}
	return nil
}
func (h *Node) untrack(conn net.Conn) { h.mu.Lock(); delete(h.connections, conn); h.mu.Unlock() }

func (h *Node) dialPeer(ctx context.Context, r *networkRun, peerID string, pin []byte) (*tls.Conn, error) {
	peers, err := r.backend.peers(ctx)
	if err != nil {
		return nil, errors.New("Tailscale peer list unavailable")
	}
	for _, peer := range peers {
		if peer.ID != peerID {
			continue
		}
		return h.dialAddresses(ctx, r, peer.Addresses, pin)
	}
	return nil, errors.New("paired Tailscale node is unavailable")
}
func (h *Node) dialAddresses(ctx context.Context, r *networkRun, addresses []string, pin []byte) (*tls.Conn, error) {
	if len(addresses) == 0 {
		return nil, errors.New("this tailnet disables IPv4; Noli Mesh needs it, so enable Tailscale IPv4 addresses in the tailnet policy")
	}
	for _, address := range addresses {
		raw, err := r.backend.dial(ctx, address)
		if err != nil {
			continue
		}
		conn := tls.Client(raw, r.clientTLS(pin))
		if err := h.track(r, conn); err != nil {
			return nil, err
		}
		if err := conn.HandshakeContext(ctx); err != nil {
			conn.Close()
			h.untrack(conn)
			continue
		}
		if deadline, ok := ctx.Deadline(); ok {
			conn.SetDeadline(deadline)
		}
		return conn, nil
	}
	return nil, errors.New("Noli peer unavailable or application key changed")
}

func request(conn net.Conn, method, path string, body []byte) (*http.Response, *bufio.Reader, error) {
	return requestWith(conn, method, path, body, "")
}

// requestWith sends extra, a block of complete "Name: value\r\n" header lines.
func requestWith(conn net.Conn, method, path string, body []byte, extra string) (*http.Response, *bufio.Reader, error) {
	if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: noli.mesh\r\nContent-Length: %d\r\n%sConnection: close\r\n\r\n", method, path, len(body), extra); err != nil {
		return nil, nil, err
	}
	if len(body) != 0 {
		if _, err := conn.Write(body); err != nil {
			return nil, nil, err
		}
	}
	// Bound the response header separately without consuming tunnel bytes.
	reader := bufio.NewReaderSize(conn, 4096)
	var header bytes.Buffer
	for header.Len() <= 8192 {
		line, err := readLine(reader, 8192-header.Len())
		if err != nil {
			return nil, nil, errors.New("invalid mesh response")
		}
		header.Write(line)
		if bytes.Equal(line, []byte("\r\n")) {
			stream := bufio.NewReader(io.MultiReader(bytes.NewReader(header.Bytes()), reader))
			response, err := http.ReadResponse(stream, &http.Request{Method: method})
			return response, stream, err
		}
	}
	return nil, nil, errors.New("mesh response header too large")
}

type discoveryInfo struct {
	Version    int    `json:"version"`
	InstanceID string `json:"instance_id"`
	Name       string `json:"name"`
}

func (h *Node) serveMesh(r *networkRun, w http.ResponseWriter, req *http.Request) {
	if req.TLS == nil || len(req.TLS.PeerCertificates) != 1 {
		http.Error(w, "application TLS required", http.StatusForbidden)
		return
	}
	h.mu.Lock()
	online := h.run == r && h.disk.Enabled && h.state == "online"
	h.mu.Unlock()
	if !online {
		http.Error(w, "offline", http.StatusServiceUnavailable)
		return
	}
	switch {
	case req.Method == "GET" && req.URL.Path == "/v1/discovery":
		w.Header().Set("Content-Type", "application/json")
		writeJSON(w, discoveryInfo{1, r.id, h.name})
	case req.Method == "POST" && req.URL.Path == "/v1/pair":
		h.acceptPair(r, w, req)
	case req.Method == "POST" && req.URL.Path == "/v1/context":
		h.acceptContext(r, w, req)
	case req.Method == "CONNECT" && req.URL.Path == "/v1/rpc":
		h.acceptTunnel(r, w, req)
	case req.Method == "CONNECT" && req.URL.Path == "/v1/ssh":
		h.acceptSSH(r, w, req)
	case req.Method == "GET" && req.URL.Path == "/v1/ssh-info":
		h.acceptSSHInfo(r, w, req)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// discoveryFollowUps space the passes after a run comes online while a paired
// server is still not listed online: a node reports online once it reaches
// control, which can precede a server's arrival in the network map.
var discoveryFollowUps = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

func (h *Node) discoveryLoop(r *networkRun) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	// No follow-ups until the run comes online, and none after the periodic passes.
	next := len(discoveryFollowUps)
	followingUp := false
	for {
		// A run that came online before this pass is covered by it.
		select {
		case <-r.online:
			next, followingUp = 0, false
		default:
		}
		if followingUp {
			// Strangers were probed by the pass at online; only missing servers are left.
			h.probeMissingPaired(r)
		} else if err := h.discover(r); !errors.Is(err, ErrOffline) {
			// A run that came online after the drain above but before that pass began was
			// covered by it: follow up instead of running another full pass.
			select {
			case <-r.online:
				next = 0
			default:
			}
		}
		var followUp <-chan time.Time
		if next < len(discoveryFollowUps) && h.pairedServerMissing(r) {
			followUp = time.After(discoveryFollowUps[next])
			next++
		} else {
			next = len(discoveryFollowUps)
		}
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			next, followingUp = len(discoveryFollowUps), false
		case <-r.online:
			next, followingUp = 0, false
		case <-followUp:
			followingUp = true
		}
	}
}

// pairedServerMissing reports whether a server this node controls is not
// listed online.
func (h *Node) pairedServerMissing(r *networkRun) bool {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if h.run != r || h.state != "online" {
		return false
	}
	for _, grant := range h.disk.Outgoing {
		if peer, ok := h.disk.Peers[grant.PeerID]; !ok || !peer.Online {
			return true
		}
	}
	return false
}

func (h *Node) discover(r *networkRun) error {
	if !h.discovery.TryLock() {
		return nil
	}
	defer h.discovery.Unlock()
	return h.discoverLocked(r)
}

// discoverLocked runs one discovery pass. Callers hold discovery.
func (h *Node) discoverLocked(r *networkRun) error {
	// A run that is not online yet has no network map and cannot dial: a pass now would only
	// record every peer as unreachable. The loop runs one as soon as the run comes online.
	h.mu.Lock()
	online := h.run == r && h.state == "online"
	since := r.listings
	h.mu.unlockQuiet()
	if !online {
		return ErrOffline
	}
	deadline := 8 * time.Second
	if h.discoveryDeadline != 0 {
		deadline = h.discoveryDeadline
	}
	ctx, cancel := context.WithTimeout(r.ctx, deadline)
	defer cancel()
	peers, err := r.backend.peers(ctx)
	if err != nil {
		return errors.New("cannot refresh Tailscale peers")
	}
	withoutIPv4 := 0
	// Control's online flag for every listed peer, including any past the probe bound.
	listed := make(map[string]bool, len(peers))
	for _, peer := range peers {
		if len(peer.Addresses) == 0 {
			withoutIPv4++
		}
		listed[peer.ID] = peer.Online
	}
	h.mu.Lock()
	pins := make(map[string][]byte, len(h.disk.Outgoing))
	for _, grant := range h.disk.Outgoing {
		pins[grant.PeerID] = grant.SPKI
	}
	h.mu.Unlock()
	sort.Slice(peers, func(i, j int) bool { return peers[i].ID < peers[j].ID })
	// Paired servers are probed before strangers, so the bounds below never crowd
	// them out on a large tailnet and the first workers reach them.
	sort.SliceStable(peers, func(i, j int) bool { return pins[peers[i].ID] != nil && pins[peers[j].ID] == nil })
	if len(peers) > 512 {
		peers = peers[:512]
	}
	results := make(chan Peer, len(peers))
	// Peers probed in full that did not answer as a Noli application. One the
	// pass deadline cut short, or never reached, is not among them.
	failed := make(chan string, len(peers))
	jobs := make(chan networkPeer)
	var workers sync.WaitGroup
	for range 16 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for peer := range jobs {
				found, answered := h.probe(ctx, r, peer, pins[peer.ID])
				if answered {
					if pins[peer.ID] != nil {
						h.listPairedOnline(r, found)
					}
					results <- found
				} else if ctx.Err() == nil {
					failed <- peer.ID
				}
			}
		}()
	}
feed:
	for _, peer := range peers {
		select {
		case jobs <- peer:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	workers.Wait()
	close(results)
	close(failed)
	missed := make(map[string]bool, len(failed))
	for id := range failed {
		missed[id] = true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.run != r {
		return errors.New("Tailscale disconnected")
	}
	// A run that left online during the pass already listed every peer offline; its
	// answers are no longer true.
	if h.state != "online" {
		return ErrOffline
	}
	h.discoveryWarning = nil
	if withoutIPv4 != 0 {
		message := fmt.Sprintf("%d tailnet devices have no IPv4 address; Noli Mesh needs Tailscale IPv4 enabled", withoutIPv4)
		h.discoveryWarning = &message
	}
	// The list is live: a peer leaves once it is gone from the tailnet, offline
	// there, or probed without answering, unless it is paired. A peer this pass
	// did not finish probing keeps what the last pass found, for one pass only,
	// so one the deadline cuts on every pass does not stay online.
	oldPeers := h.disk.Peers
	h.disk.Peers = make(map[string]Peer, len(oldPeers)+len(results))
	carried := map[string]bool{}
	for id, peer := range oldPeers {
		// A probe that answered after this pass read the network map knows better.
		if peer.Online && r.listedOnline[id] > since {
			h.disk.Peers[id] = peer
			continue
		}
		if online, ok := listed[id]; ok && online && !missed[id] && !h.carried[id] {
			h.disk.Peers[id] = peer
			carried[id] = true
		} else if h.remembersPeerLocked(peer) {
			peer.Online = false
			h.disk.Peers[id] = peer
		}
	}
	for peer := range results {
		delete(carried, peer.PeerID)
		if _, known := h.disk.Peers[peer.PeerID]; known || len(h.disk.Peers) < 1024 {
			h.disk.Peers[peer.PeerID] = peer
		}
	}
	err = h.store.save(h.disk)
	if err == nil || stateSaveCommitted(err) {
		h.carried = carried
	}
	if err != nil {
		if !stateSaveCommitted(err) {
			h.disk.Peers = oldPeers
		}
		message := err.Error()
		h.lastError = &message
	}
	return err
}

// probe asks one peer, within 2 s, whether it is a Noli application and which.
func (h *Node) probe(ctx context.Context, r *networkRun, peer networkPeer, pin []byte) (Peer, bool) {
	probeCtx, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	conn, err := h.dialAddresses(probeCtx, r, peer.Addresses, pin)
	if err != nil {
		return Peer{}, false
	}
	defer func() {
		conn.Close()
		h.untrack(conn)
	}()
	// Discovery is not trust: the returned identity must nevertheless match
	// this TLS session, and saved peers are never silently repinned.
	response, _, err := request(conn, "GET", "/v1/discovery", nil)
	if deadline, ok := probeCtx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	var info discoveryInfo
	if err == nil && response.StatusCode == 200 && readJSON(bufio.NewReader(io.LimitReader(response.Body, maxWireLine+1)), &info) == nil && info.Version == 1 && info.InstanceID == fingerprint(conn.ConnectionState().PeerCertificates[0].RawSubjectPublicKeyInfo) && info.InstanceID != r.id {
		return Peer{PeerID: peer.ID, InstanceID: info.InstanceID, Name: cleanName(info.Name), Online: true}, true
	}
	return Peer{}, false
}

// probeMissingPaired probes only the servers this node controls that are not
// listed online, and lists each one that answers. It saves nothing; the next
// full pass does. It takes no discovery lock, so an explicit Discover is never
// skipped for it; listPairedOnline is safe beside a pass.
func (h *Node) probeMissingPaired(r *networkRun) {
	h.mu.Lock()
	online := h.run == r && h.state == "online"
	missing := make(map[string][]byte)
	for _, grant := range h.disk.Outgoing {
		if peer, ok := h.disk.Peers[grant.PeerID]; !ok || !peer.Online {
			missing[grant.PeerID] = grant.SPKI
		}
	}
	h.mu.unlockQuiet()
	if !online || len(missing) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	peers, err := r.backend.peers(ctx)
	if err != nil {
		return
	}
	var probes sync.WaitGroup
	slots := make(chan struct{}, 16)
	for _, peer := range peers {
		if pin := missing[peer.ID]; pin != nil {
			slots <- struct{}{}
			probes.Go(func() {
				defer func() { <-slots }()
				if found, answered := h.probe(ctx, r, peer, pin); answered {
					h.listPairedOnline(r, found)
				}
			})
		}
	}
	probes.Wait()
}

// listPairedOnline lists a paired server that answered its probe as online at
// once, without waiting for the rest of the pass: dialling it needs nothing
// else, and status waiters see it now. The pass saves it with everything else.
func (h *Node) listPairedOnline(r *networkRun, peer Peer) {
	h.mu.Lock()
	if h.run != r || h.state != "online" {
		h.mu.unlockQuiet()
		return
	}
	if r.listedOnline == nil {
		r.listedOnline = map[string]uint64{}
	}
	r.listings++
	r.listedOnline[peer.PeerID] = r.listings
	if known, ok := h.disk.Peers[peer.PeerID]; ok && known == peer {
		h.mu.unlockQuiet()
		return
	}
	if h.disk.Peers == nil {
		h.disk.Peers = map[string]Peer{}
	}
	h.disk.Peers[peer.PeerID] = peer
	h.mu.Unlock()
}

func bridge(left net.Conn, right net.Conn) {
	done := make(chan struct{}, 1)
	go func() { io.Copy(left, right); left.Close(); right.Close(); done <- struct{}{} }()
	io.Copy(right, left)
	left.Close()
	right.Close()
	<-done
}
