package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/MelonSmasher/noli-mesh-core/mesh"
)

const (
	maxControlLine     = 1 << 20
	maxControlRequests = 64
	maxControlTunnels  = 64
	maxControlContexts = 64
)

type controlRequest struct {
	Op           string `json:"op"`
	PeerID       string `json:"peer_id,omitempty"`
	RequestID    string `json:"request_id,omitempty"`
	ControllerID string `json:"controller_id,omitempty"`
	InstanceID   string `json:"instance_id,omitempty"`
	// Role is the host's choice for pair_approve and is refused on any other
	// op. An omitted role defaults to mesh.RoleControl.
	Role    string          `json:"role,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

func ServeControl(h *mesh.Node, listener net.Listener) error {
	requests := make(chan struct{}, maxControlRequests)
	tunnels := make(chan struct{}, maxControlTunnels)
	contexts := make(chan struct{}, maxControlContexts)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case requests <- struct{}{}:
			go controlConn(h, conn, requests, tunnels, contexts)
		default:
			conn.Close()
		}
	}
}
func controlReply(conn net.Conn, value any, err error) error {
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	var response any
	if err == nil {
		response = struct {
			OK    bool `json:"ok"`
			Value any  `json:"value"`
		}{true, value}
	} else {
		// Every caller supplies a static application error; never relay transport,
		// provider, JSON parser, peer, path, or certificate contents here.
		response = struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}{false, err.Error()}
	}
	data, marshalErr := json.Marshal(response)
	if marshalErr != nil || len(data)+1 > maxControlLine {
		data = []byte(`{"ok":false,"error":"control response exceeds size limit"}`)
	}
	_, writeErr := conn.Write(append(data, '\n'))
	return writeErr
}

func controlConn(h *mesh.Node, conn net.Conn, requests, tunnels, contexts chan struct{}) {
	defer func() {
		if requests != nil {
			<-requests
		}
	}()
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReaderSize(conn, 4096)
	line, err := readLine(reader, maxControlLine)
	if err != nil {
		controlReply(conn, nil, errors.New("invalid control request"))
		return
	}
	var req controlRequest
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil || decoder.Decode(new(any)) != io.EOF || (req.Role != "" && req.Op != "pair_approve") {
		controlReply(conn, nil, errors.New("invalid control request"))
		return
	}
	conn.SetReadDeadline(time.Time{})
	var value any
	switch req.Op {
	case "status":
		value = h.Status()
	case "login":
		err = h.Enable(true)
		if err == nil {
			value = h.Status()
		}
	case "disconnect":
		err = h.Disconnect()
	case "logout":
		err = h.Logout()
	case "discover":
		err = h.Discover()
		if err == nil {
			value = h.Status()
		}
	case "pair_start":
		value, err = h.StartPair(req.PeerID)
	case "pair_confirm":
		err = h.DecidePair(req.RequestID, "confirm")
	case "pair_approve":
		role := req.Role
		if role == "" {
			role = mesh.RoleControl
		}
		err = h.ApprovePair(req.RequestID, role)
	case "pair_reject":
		err = h.DecidePair(req.RequestID, "reject")
	case "revoke":
		err = h.Revoke(req.ControllerID)
	case "forget":
		err = h.Forget(req.InstanceID)
	case "ssh_info":
		value, err = h.SSHInfo(req.InstanceID)
	case "context_request":
		select {
		case contexts <- struct{}{}:
			defer func() { <-contexts }()
		default:
			controlReply(conn, nil, errors.New("active context limit reached"))
			return
		}
		// Scoped remote reads hold only their separate bounded permit. Trust
		// management and status remain available while all reads are blocked.
		<-requests
		requests = nil
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// EOF closes the remote scoped connection even during dial/read.
		go func() { reader.ReadByte(); cancel() }()
		value, err = h.ContextRequest(ctx, req.InstanceID, req.Payload)
	case "dial", "ssh_dial":
		select {
		case tunnels <- struct{}{}:
			defer func() { <-tunnels }()
		default:
			controlReply(conn, nil, errors.New("active tunnel limit reached"))
			return
		}
		var tunnel net.Conn
		if req.Op == "ssh_dial" {
			tunnel, err = h.DialSSH(req.InstanceID)
		} else {
			tunnel, err = h.Dial(req.InstanceID)
		}
		if err != nil {
			controlReply(conn, nil, err)
			return
		}
		defer tunnel.Close()
		if controlReply(conn, nil, nil) != nil {
			return
		}
		conn.SetDeadline(time.Time{})
		// The handshake is complete: only the tunnel permit remains held while
		// bridging, so idle tunnels cannot starve status or trust management.
		<-requests
		requests = nil
		// SSH stdin EOF is a framed channel message, not transport EOF. A raw
		// control/tunnel EOF is a disconnect and actively tears down sessions.
		bridge(&bufferedConn{Conn: conn, reader: reader}, tunnel)
		return
	default:
		err = errors.New("unknown control operation")
	}
	controlReply(conn, value, err)
}
