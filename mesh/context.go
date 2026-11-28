package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	maxContextRequest = 8192
	maxContextResponse = 128 << 10
	maxContextActive = 64
	contextTimeout = 10 * time.Second
)

// Decode field-by-field so duplicate security-sensitive keys cannot silently
// overwrite an earlier operation, reference or envelope discriminator.
func decodeContextObject(data []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errors.New("invalid context object")
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, valid := token.(string)
		if err != nil || !valid {
			return nil, errors.New("invalid context object")
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, errors.New("duplicate context field")
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, errors.New("invalid context object")
		}
		fields[key] = value
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid context object")
	}
	return fields, nil
}

// This transport has no address parameter, pairing side effects or RPC fallback.
// The Rust endpoint authorizes each reference and its owning controller.
func validateContextPayload(payload []byte) error {
	if len(payload) == 0 || len(payload) > maxContextRequest {
		return errors.New("invalid context request")
	}
	fields, err := decodeContextObject(payload)
	if err != nil {
		return errors.New("invalid context request")
	}
	var op, reference string
	if json.Unmarshal(fields["op"], &op) != nil || json.Unmarshal(fields["reference_id"], &reference) != nil || reference == "" || len(reference) > 256 {
		return errors.New("invalid context request")
	}
	if op != "inspect" && op != "check" && op != "read" && op != "confirm" {
		return errors.New("unsupported context operation")
	}
	for key, value := range fields {
		switch key {
		case "op", "reference_id":
		case "before":
			var before *string
			if op != "read" || json.Unmarshal(value, &before) != nil || (before != nil && len(*before) > 4096) {
				return errors.New("invalid context request")
			}
		case "limit":
			var limit *uint32
			if op != "read" || json.Unmarshal(value, &limit) != nil {
				return errors.New("invalid context request")
			}
		default:
			return errors.New("invalid context request")
		}
	}
	return nil
}

// Relay only static allowlisted categories, never arbitrary endpoint text.
// Both local and remote callers get nonsecret application failures.
func decodeContextResponse(data []byte) (json.RawMessage, error) {
	if len(data) > maxContextResponse {
		return nil, errors.New("context response exceeds size limit")
	}
	envelope, err := decodeContextObject(data)
	if err != nil {
		return nil, errors.New("invalid context response")
	}
	var ok bool
	if json.Unmarshal(envelope["ok"], &ok) != nil || len(envelope) != 2 {
		return nil, errors.New("invalid context response")
	}
	if ok {
		if value, exists := envelope["value"]; exists {
			return value, nil
		}
	} else if _, exists := envelope["error"]; exists {
		var category string
		if json.Unmarshal(envelope["error"], &category) == nil && category == "context request unavailable" {
			return nil, errors.New("context request unavailable")
		}
		return nil, errors.New("context request denied")
	}
	return nil, errors.New("invalid context response")
}

func (h *Node) ContextRequest(parent context.Context, instanceID string, payload json.RawMessage) (json.RawMessage, error) {
	if h.controller {
		return nil, ErrControllerOnly
	}
	if err := validateContextPayload(payload); err != nil {
		return nil, err
	}
	decoded, err := hex.DecodeString(instanceID)
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("invalid context peer identity")
	}
	r, err := h.currentRun()
	if err != nil {
		return nil, errors.New("context peer unavailable")
	}
	h.mu.Lock()
	peerID := ""
	for _, peer := range h.disk.Peers {
		if peer.InstanceID == instanceID && peer.Online {
			peerID = peer.PeerID
			break
		}
	}
	h.mu.Unlock()
	if peerID == "" {
		return nil, errors.New("context peer not discovered or offline")
	}
	ctx, cancel := context.WithTimeout(parent, contextTimeout)
	stopRun := context.AfterFunc(r.ctx, cancel)
	defer stopRun()
	defer cancel()
	peers, err := r.backend.peers(ctx)
	if err != nil {
		return nil, errors.New("context peer unavailable")
	}
	var conn *tls.Conn
	for _, peer := range peers {
		if peer.ID != peerID {
			continue
		}
		for _, address := range peer.Addresses {
			raw, dialErr := r.backend.dial(ctx, address)
			if dialErr != nil {
				continue
			}
			config := r.clientTLS(nil)
			config.VerifyConnection = func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) != 1 || fingerprint(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != instanceID {
					return errors.New("context peer identity mismatch")
				}
				return nil
			}
			candidate := tls.Client(raw, config)
			if h.track(r, candidate) != nil {
				return nil, errors.New("context peer unavailable")
			}
			stop := context.AfterFunc(ctx, func() { candidate.Close() })
			if candidate.HandshakeContext(ctx) != nil {
				stop()
				candidate.Close()
				h.untrack(candidate)
				continue
			}
			defer stop()
			conn = candidate
			break
		}
		break
	}
	if conn == nil {
		return nil, errors.New("context peer unavailable or identity changed")
	}
	defer conn.Close()
	defer h.untrack(conn)
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if fingerprint(conn.ConnectionState().PeerCertificates[0].RawSubjectPublicKeyInfo) != instanceID {
		return nil, errors.New("context peer identity mismatch")
	}
	response, _, err := request(conn, "POST", "/v1/context", payload)
	if err != nil || response.StatusCode != http.StatusOK {
		return nil, errors.New("context request denied or peer unavailable")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxContextResponse+1))
	if err != nil || ctx.Err() != nil {
		return nil, errors.New("context request cancelled or peer unavailable")
	}
	h.mu.Lock()
	current := h.disk.Peers[peerID]
	online := h.run == r && h.disk.Enabled && h.state == "online" && current.Online && current.InstanceID == instanceID
	h.mu.Unlock()
	if !online {
		return nil, errors.New("context peer unavailable")
	}
	return decodeContextResponse(data)
}

func (h *Node) acceptContext(r *networkRun, w http.ResponseWriter, req *http.Request) {
	h.mu.Lock()
	if h.contextActive >= maxContextActive {
		h.mu.Unlock()
		http.Error(w, "active context limit reached", http.StatusServiceUnavailable)
		return
	}
	h.contextActive++
	h.mu.Unlock()
	defer func() { h.mu.Lock(); h.contextActive--; h.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(req.Context(), contextTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		http.Error(w, "context transport unavailable", http.StatusServiceUnavailable)
		return
	}
	payload, err := io.ReadAll(io.LimitReader(req.Body, maxContextRequest+1))
	if err != nil || validateContextPayload(payload) != nil {
		http.Error(w, "invalid context request", http.StatusBadRequest)
		return
	}
	host, supported := h.host.(ContextHost)
	if !supported {
		http.Error(w, "context endpoint unavailable", http.StatusServiceUnavailable)
		return
	}
	ingress, err := host.DialContextIngress(ctx)
	if err != nil {
		http.Error(w, "context endpoint unavailable", http.StatusServiceUnavailable)
		return
	}
	defer ingress.Close()
	conn, rw, err := controller.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	defer h.untrack(conn)
	id := fingerprint(req.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	h.mu.Lock()
	if h.run != r || !h.disk.Enabled || h.state != "online" {
		h.mu.Unlock()
		return
	}
	// Index by the certificate identity, not any payload/controller claim.
	// Controller/reference revocation is independently enforced by Rust.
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
	conn.SetDeadline(deadline)
	ingress.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { ingress.Close(); conn.Close() })
	defer stop()
	go func() { rw.Reader.ReadByte(); cancel() }()
	preface := struct {
		PeerID string `json:"peer_id"`
		Payload json.RawMessage `json:"payload"`
	}{id, payload}
	var data []byte
	if writeJSON(ingress, preface) == nil {
		data, err = readLine(bufio.NewReader(ingress), maxContextResponse)
	} else {
		err = errors.New("context endpoint unavailable")
	}
	var value json.RawMessage
	if err == nil {
		value, err = decodeContextResponse(data)
	}
	if err != nil {
		data = []byte(`{"ok":false,"error":"context request denied"}`)
		if err.Error() == "context request unavailable" {
			data = []byte(`{"ok":false,"error":"context request unavailable"}`)
		}
	} else {
		// Re-encode: only the validated envelope can leave the private endpoint.
		data = append(append([]byte(`{"ok":true,"value":`), bytes.TrimSpace(value)...), '}')
	}
	if ctx.Err() != nil {
		return
	}
	fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(data))
	rw.Write(data)
	rw.Flush()
}
