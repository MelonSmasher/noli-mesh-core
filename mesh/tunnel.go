package mesh

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

func (h *Node) acceptTunnel(r *networkRun, w http.ResponseWriter, req *http.Request) {
	spki := req.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo
	id := fingerprint(spki)
	h.mu.Lock()
	grant, granted := h.disk.Incoming[id]
	granted = granted && bytes.Equal(grant.SPKI, spki)
	online := h.run == r && h.state == "online"
	h.mu.Unlock()
	// 403 means exactly "no grant for this key": controllers report it as
	// ErrDenied and stop retrying. A run that ended or a node going offline
	// between serveMesh's check and this one is transient: 503.
	if !granted {
		http.Error(w, "incoming application grant required", http.StatusForbidden)
		return
	}
	if !online {
		http.Error(w, "offline", http.StatusServiceUnavailable)
		return
	}
	if req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
		http.Error(w, "CONNECT body forbidden", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	if h.host == nil {
		http.Error(w, "local mesh ingress unavailable", 503)
		return
	}
	ingress, err := h.host.DialIngress(ctx)
	if err != nil {
		http.Error(w, "local mesh ingress unavailable", 503)
		return
	}
	defer ingress.Close()
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	defer h.untrack(conn)
	h.mu.Lock()
	current, exists := h.disk.Incoming[id]
	if !exists || !bytes.Equal(current.SPKI, spki) || h.run != r || h.state != "online" {
		h.mu.Unlock()
		return
	}
	// Register before writing ingress preface or acknowledging CONNECT. Revoke
	// and registration share the mutex, so no tunnel can escape active-close.
	if h.inbound[id] == nil {
		h.inbound[id] = map[net.Conn]struct{}{}
	}
	h.inbound[id][conn] = struct{}{}
	h.inbound[id][ingress] = struct{}{}
	h.connections[ingress] = struct{}{}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.inbound[id], conn)
		delete(h.inbound[id], ingress)
		delete(h.connections, ingress)
		h.mu.Unlock()
	}()
	ingress.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, forwarded := req.Header[http.CanonicalHeaderKey(forwardedHeader)]
	// Role and generation are the grant's at registration. set_role, revoke and
	// a re-pair close every registered connection, so a live connection's role
	// and generation are always current. Forwarded is omitted unless the
	// controller marked this tunnel, so a host never reads a stray false.
	preface := struct {
		Version      int    `json:"version"`
		ControllerID string `json:"controller_id"`
		Role         string `json:"role"`
		Generation   string `json:"generation"`
		Forwarded    bool   `json:"forwarded,omitempty"`
	}{1, id, current.Role, current.Generation, forwarded}
	if writeJSON(ingress, preface) != nil {
		return
	}
	ingress.SetWriteDeadline(time.Time{})
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if rw.Flush() != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	bridge(&bufferedConn{Conn: conn, reader: rw.Reader}, ingress)
}

func (h *Node) dialTunnel(instanceID string) (net.Conn, error) {
	return h.dialTunnelPath(instanceID, "/v1/rpc", false)
}

// forwardedHeader marks an RPC tunnel the controller bridges to something other
// than itself. Its presence is the mark, whatever its value; SSH never sends it.
const forwardedHeader = "Noli-Forwarded"

func (h *Node) dialTunnelPath(instanceID, path string, forwarded bool) (net.Conn, error) {
	r, err := h.currentRun()
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	grant, exists := h.disk.Outgoing[instanceID]
	h.mu.Unlock()
	if !exists {
		return nil, ErrNotPaired
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	conn, err := h.dialPeer(ctx, r, grant.PeerID, grant.SPKI)
	if err != nil {
		return nil, err
	}
	// Everything but a 403, a 501 or a role refusal: offline, stopping, busy, a
	// dropped answer or a pairing that changed during the request. Retrying
	// later may succeed.
	fail := func() (net.Conn, error) {
		conn.Close()
		h.untrack(conn)
		if path == "/v1/ssh" {
			return nil, errors.New("peer did not open the SSH connection or is offline")
		}
		return nil, errors.New("peer did not open the RPC connection or is offline")
	}
	extra := ""
	if forwarded && path == "/v1/rpc" {
		extra = forwardedHeader + ": 1\r\n"
	}
	response, reader, err := requestWith(conn, "CONNECT", path, nil, extra)
	if err == nil && path == "/v1/ssh" && (response.StatusCode == http.StatusNotImplemented || response.StatusCode == sshRoleRefusal) {
		conn.Close()
		h.untrack(conn)
		if response.StatusCode == sshRoleRefusal {
			return nil, ErrSSHNotGranted
		}
		return nil, ErrSSHUnsupported
	}
	// The answer arrived over TLS to the pinned server key, so a 403 is the
	// paired server itself refusing this controller, never a middlebox.
	if err == nil && response.StatusCode == http.StatusForbidden {
		conn.Close()
		h.untrack(conn)
		return nil, ErrDenied
	}
	if err != nil || response.StatusCode != 200 {
		return fail()
	}
	h.mu.Lock()
	current, exists := h.disk.Outgoing[instanceID]
	if !exists || !bytes.Equal(current.SPKI, grant.SPKI) || current.PeerID != grant.PeerID || h.run != r || h.state != "online" {
		h.mu.Unlock()
		return fail()
	}
	if h.outbound[instanceID] == nil {
		h.outbound[instanceID] = map[net.Conn]struct{}{}
	}
	h.outbound[instanceID][conn] = struct{}{}
	h.mu.Unlock()
	conn.SetDeadline(time.Time{})
	return &tunnelConn{Conn: &bufferedConn{Conn: conn, reader: reader}, Node: h, raw: conn, id: instanceID}, nil
}

// Each check reads the local peer list with its own short deadline, tied only
// to the run: the caller's ctx decides whether to check again, so an expired
// ctx (a zero timeout) still gets one complete check.
const serverReadyCheck = 2 * time.Second

func (h *Node) waitServer(ctx context.Context, instanceID string) error {
	poll := time.NewTicker(250 * time.Millisecond)
	defer poll.Stop()
	for {
		h.mu.Lock()
		grant, exists := h.disk.Outgoing[instanceID]
		enabled, r := h.disk.Enabled, h.run
		online := r != nil && h.state == "online"
		h.mu.Unlock()
		if !exists {
			return ErrNotPaired
		}
		if !enabled || r == nil {
			return ErrOffline
		}
		if online {
			check, cancel := context.WithTimeout(r.ctx, serverReadyCheck)
			peers, err := r.backend.peers(check)
			cancel()
			if err == nil {
				for _, peer := range peers {
					if peer.ID == grant.PeerID && peer.Online {
						return nil
					}
				}
			}
		}
		// Never start another check once the caller's deadline has passed:
		// a slow failed check can outlast the poll interval, and then select
		// could pick the ticker over the expired context.
		if ctx.Err() != nil {
			return ErrServerNotReady
		}
		select {
		case <-ctx.Done():
			return ErrServerNotReady
		case <-poll.C:
		}
	}
}

type tunnelConn struct {
	net.Conn
	Node *Node
	raw  net.Conn
	id   string
}

func (c *tunnelConn) Close() error {
	err := c.Conn.Close()
	c.Node.mu.Lock()
	delete(c.Node.connections, c.raw)
	delete(c.Node.outbound[c.id], c.raw)
	c.Node.mu.Unlock()
	return err
}

func (h *Node) revoke(id string) error {
	if h.controller {
		return ErrControllerOnly
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	old, exists := h.disk.Incoming[id]
	if !exists {
		return errors.New("incoming controller not found")
	}
	delete(h.disk.Incoming, id)
	err := h.store.save(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		h.disk.Incoming[id] = old
		return err
	}
	for conn := range h.inbound[id] {
		conn.Close()
	}
	for _, p := range h.pairs {
		if p.view.Direction == "incoming" && p.view.InstanceID == id && (p.view.State == "pending" || p.view.State == "approved") {
			p.view.State, p.view.Code = "rejected", ""
			p.conn.Close()
		}
	}
	return err
}

// setRole changes an incoming grant's role in place. The grant keeps its key,
// request and generation. Live connections close so the controller reconnects
// under the new role; setting the current role changes nothing.
func (h *Node) setRole(id, role string) error {
	if h.controller {
		return ErrControllerOnly
	}
	if !approvableRole(role) {
		return ErrInvalidRole
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	old, exists := h.disk.Incoming[id]
	if !exists {
		return errors.New("incoming controller not found")
	}
	if old.Role == role {
		return nil
	}
	grant := old
	grant.Role = role
	h.disk.Incoming[id] = grant
	err := h.store.save(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		h.disk.Incoming[id] = old
		return err
	}
	for conn := range h.inbound[id] {
		conn.Close()
	}
	return err
}

func (h *Node) forget(id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	old, exists := h.disk.Outgoing[id]
	if !exists {
		return errors.New("outgoing paired server not found")
	}
	delete(h.disk.Outgoing, id)
	err := h.store.save(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		h.disk.Outgoing[id] = old
		return err
	}
	for conn := range h.outbound[id] {
		conn.Close()
	}
	for _, p := range h.pairs {
		if p.view.Direction == "outgoing" && p.view.InstanceID == id && (p.view.State == "pending" || p.view.State == "approved") {
			p.view.State, p.view.Code = "rejected", ""
			p.conn.Close()
		}
	}
	return err
}
