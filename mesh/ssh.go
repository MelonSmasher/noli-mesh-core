//go:build !ios && !android

package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// The SSH client API and SSH metadata endpoint are desktop-only. iOS and
// Android builds omit this file, keeping golang.org/x/crypto/ssh out of the
// mobile library; see ssh_mobile.go.

type SSHInfo struct {
	HostKey string `json:"host_key"`
}

func sshPublicKey(spki []byte) (ssh.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, errors.New("invalid application identity")
	}
	public, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("unsupported application identity")
	}
	return ssh.NewPublicKey(public)
}

func (h *Node) acceptSSHInfo(r *networkRun, w http.ResponseWriter, req *http.Request) {
	spki := req.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo
	h.mu.Lock()
	refusal := h.sshRefusal(r, spki)
	h.mu.Unlock()
	if refuseSSH(w, refusal) {
		return
	}
	if !sshExecution {
		http.Error(w, errSSHExecutionUnavailable, http.StatusNotImplemented)
		return
	}
	if h.host == nil || os.Geteuid() == 0 {
		http.Error(w, "SSH requires an unprivileged Noli user", http.StatusServiceUnavailable)
		return
	}
	key, err := sshPublicKey(r.identity.Leaf.RawSubjectPublicKeyInfo)
	if err != nil {
		http.Error(w, "SSH identity unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, SSHInfo{HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))})
}

// DialSSH and SSHInfo are desktop SSH client operations. A controller-only node
// refuses them; mobile builds do not contain them.
func (h *Node) DialSSH(instanceID string) (net.Conn, error) {
	if h.controller {
		return nil, ErrControllerOnly
	}
	return h.dialTunnelPath(instanceID, "/v1/ssh", false)
}

func (h *Node) SSHInfo(instanceID string) (SSHInfo, error) {
	if h.controller {
		return SSHInfo{}, ErrControllerOnly
	}
	return h.sshInfo(instanceID)
}

func (h *Node) sshInfo(instanceID string) (SSHInfo, error) {
	var info SSHInfo
	r, err := h.currentRun()
	if err != nil {
		return info, err
	}
	h.mu.Lock()
	grant, exists := h.disk.Outgoing[instanceID]
	h.mu.Unlock()
	if !exists {
		return info, errors.New("outgoing paired server required")
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	conn, err := h.dialPeer(ctx, r, grant.PeerID, grant.SPKI)
	if err != nil {
		return info, err
	}
	defer conn.Close()
	defer h.untrack(conn)
	response, _, err := request(conn, "GET", "/v1/ssh-info", nil)
	if err != nil {
		return info, errors.New("SSH information unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotImplemented {
		return info, ErrSSHUnsupported
	}
	if response.StatusCode == http.StatusForbidden {
		return info, ErrDenied
	}
	if response.StatusCode == sshRoleRefusal {
		return info, ErrSSHNotGranted
	}
	if response.StatusCode != http.StatusOK {
		return info, errors.New("SSH information is unavailable on the peer")
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 4097))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&info) != nil || decoder.Decode(new(any)) != io.EOF {
		return SSHInfo{}, errors.New("invalid SSH information")
	}
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(info.HostKey))
	pinned, pinErr := sshPublicKey(grant.SPKI)
	if err != nil || pinErr != nil || len(rest) != 0 || !bytes.Equal(key.Marshal(), pinned.Marshal()) {
		return SSHInfo{}, errors.New("SSH host key does not match paired application identity")
	}
	h.mu.Lock()
	current, exists := h.disk.Outgoing[instanceID]
	valid := exists && bytes.Equal(current.SPKI, grant.SPKI) && current.PeerID == grant.PeerID && h.run == r && h.state == "online"
	h.mu.Unlock()
	if !valid {
		return SSHInfo{}, errors.New("outgoing paired server required")
	}
	return SSHInfo{HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pinned)))}, nil
}
