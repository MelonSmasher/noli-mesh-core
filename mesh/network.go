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
	if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: noli.mesh\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", method, path, len(body)); err != nil {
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

func (h *Node) discoveryLoop(r *networkRun) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		h.discover(r)
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
		}
	}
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
	if h.controller {
		// On-demand discovery refreshes paired servers before strangers, so the
		// bounds below never crowd them out on a large tailnet.
		sort.SliceStable(peers, func(i, j int) bool { return pins[peers[i].ID] != nil && pins[peers[j].ID] == nil })
	}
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
				probeCtx, stop := context.WithTimeout(ctx, 2*time.Second)
				conn, err := h.dialAddresses(probeCtx, r, peer.Addresses, pins[peer.ID])
				found := false
				if err == nil {
					// Discovery is not trust: the returned identity must nevertheless match
					// this TLS session, and saved peers are never silently repinned.
					response, _, err := request(conn, "GET", "/v1/discovery", nil)
					if deadline, ok := probeCtx.Deadline(); ok {
						conn.SetDeadline(deadline)
					}
					var info discoveryInfo
					if err == nil && response.StatusCode == 200 && readJSON(bufio.NewReader(io.LimitReader(response.Body, maxWireLine+1)), &info) == nil && info.Version == 1 && info.InstanceID == fingerprint(conn.ConnectionState().PeerCertificates[0].RawSubjectPublicKeyInfo) && info.InstanceID != r.id {
						results <- Peer{PeerID: peer.ID, InstanceID: info.InstanceID, Name: cleanName(info.Name), Online: true}
						found = true
					}
					conn.Close()
					h.untrack(conn)
				}
				if !found && ctx.Err() == nil {
					failed <- peer.ID
				}
				stop()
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

func bridge(left net.Conn, right net.Conn) {
	done := make(chan struct{}, 1)
	go func() { io.Copy(left, right); left.Close(); right.Close(); done <- struct{}{} }()
	io.Copy(right, left)
	left.Close()
	right.Close()
	<-done
}
