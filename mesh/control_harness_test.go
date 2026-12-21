//go:build unix

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxControlLine     = 1 << 20
	maxControlRequests = 64
	maxControlTunnels  = 64
	maxControlContexts = 64
	maxControlWaits    = 8
	maxStatusWait      = 25 * time.Second
)

type controlRequest struct {
	Op           string          `json:"op"`
	PeerID       string          `json:"peer_id,omitempty"`
	RequestID    string          `json:"request_id,omitempty"`
	ControllerID string          `json:"controller_id,omitempty"`
	InstanceID   string          `json:"instance_id,omitempty"`
	Role         string          `json:"role,omitempty"`
	AfterSeq     *uint64         `json:"after_seq,omitempty"`
	TimeoutMS    *int64          `json:"timeout_ms,omitempty"`
	Payload      json.RawMessage `json:"payload,omitempty"`
	Forwarded    *bool           `json:"forwarded,omitempty"`
}

type dialReply struct {
	Forwarded bool `json:"forwarded"`
}

func validControlRequest(req controlRequest) bool {
	if req.Role != "" && req.Op != "pair_approve" && req.Op != "set_role" {
		return false
	}
	if (req.AfterSeq != nil || req.TimeoutMS != nil) && req.Op != "status_wait" {
		return false
	}
	if req.Forwarded != nil && req.Op != "dial" {
		return false
	}
	return req.TimeoutMS == nil || *req.TimeoutMS >= 0
}

type statusWaitReply struct {
	Seq    uint64  `json:"seq"`
	Status *Status `json:"status"`
}

func (h *Node) statusWait(reader *bufio.Reader, req controlRequest) (statusWaitReply, error) {
	var after uint64
	if req.AfterSeq != nil {
		after = *req.AfterSeq
	}
	timeout := maxStatusWait
	if req.TimeoutMS != nil && *req.TimeoutMS < maxStatusWait.Milliseconds() {
		timeout = time.Duration(*req.TimeoutMS) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	go func() { reader.ReadByte(); cancel() }()
	status, seq, err := h.WaitStatus(ctx, after)
	if err == nil {
		return statusWaitReply{Seq: seq, Status: &status}, nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return statusWaitReply{Seq: after}, nil
	}
	return statusWaitReply{}, err
}

func listenControl(path string) (*net.UnixListener, error) {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != uint32(os.Getuid()) {
			return nil, errors.New("unsafe existing control socket")
		}
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			conn.Close()
			return nil, errors.New("control socket already in use")
		}
		if err := os.Remove(path); err != nil {
			return nil, errors.New("cannot replace stale control socket")
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, errors.New("cannot inspect control socket")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errors.New("cannot open control socket")
	}
	if err := os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, errors.New("cannot secure control socket")
	}
	return listener, nil
}

func (h *Node) serveControl(listener net.Listener) error {
	requests := make(chan struct{}, maxControlRequests)
	tunnels := make(chan struct{}, maxControlTunnels)
	contexts := make(chan struct{}, maxControlContexts)
	waits := make(chan struct{}, maxControlWaits)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case requests <- struct{}{}:
			go h.controlConn(conn, requests, tunnels, contexts, waits)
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

func (h *Node) controlConn(conn net.Conn, requests, tunnels, contexts, waits chan struct{}) {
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
	if decoder.Decode(&req) != nil || decoder.Decode(new(any)) != io.EOF || !validControlRequest(req) {
		controlReply(conn, nil, errors.New("invalid control request"))
		return
	}
	conn.SetReadDeadline(time.Time{})
	var value any
	switch req.Op {
	case "status":
		value = h.status()
	case "status_wait":
		select {
		case waits <- struct{}{}:
			defer func() { <-waits }()
		default:
			controlReply(conn, nil, errors.New("active status wait limit reached"))
			return
		}
		<-requests
		requests = nil
		value, err = h.statusWait(reader, req)
		if errors.Is(err, context.Canceled) {
			return
		}
	case "login":
		err = h.enable(true)
		if err == nil {
			value = h.status()
		}
	case "disconnect":
		err = h.disconnect()
	case "logout":
		err = h.logout()
	case "discover":
		var r *networkRun
		r, err = h.currentRun()
		if err == nil {
			err = h.discover(r)
		}
		if err == nil {
			value = h.status()
		}
	case "pair_start":
		value, err = h.startPair(req.PeerID)
	case "pair_confirm":
		err = h.decidePair(req.RequestID, "confirm", "")
	case "pair_approve":
		role := req.Role
		if role == "" {
			role = RoleControl
		}
		err = h.decidePair(req.RequestID, "approve", role)
	case "pair_reject":
		err = h.decidePair(req.RequestID, "reject", "")
	case "set_role":
		err = h.setRole(req.ControllerID, req.Role)
	case "revoke":
		err = h.revoke(req.ControllerID)
	case "forget":
		err = h.forget(req.InstanceID)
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
		var reply any
		if req.Op == "ssh_dial" {
			tunnel, err = h.DialSSH(req.InstanceID)
		} else {
			forwarded := req.Forwarded != nil && *req.Forwarded
			if forwarded {
				tunnel, err = h.DialForwarded(req.InstanceID)
			} else {
				tunnel, err = h.dialTunnel(req.InstanceID)
			}
			reply = dialReply{Forwarded: forwarded}
		}
		if err != nil {
			controlReply(conn, nil, err)
			return
		}
		defer tunnel.Close()
		if controlReply(conn, reply, nil) != nil {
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
