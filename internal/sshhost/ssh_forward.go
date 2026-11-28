//go:build unix

package sshhost

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

// A streamlocal socket must be owned by the helper user and live inside a
// private user-owned directory. Ancestors cannot be replaceable by another
// user: only root/user ownership and sticky shared directories are allowed.
func safeSSHSocket(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
		return errors.New("private Unix socket required")
	}
	var socket unix.Stat_t
	if unix.Lstat(path, &socket) != nil || socket.Mode&unix.S_IFMT != unix.S_IFSOCK || socket.Uid != uint32(os.Geteuid()) {
		return errors.New("private Unix socket required")
	}
	parent := filepath.Dir(path)
	// Canonicalize platform aliases (e.g. /var -> /private/var on macOS), then
	// check the canonical chain. The immediate directory must be private.
	parent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return errors.New("private Unix socket required")
	}
	var dir unix.Stat_t
	if unix.Lstat(parent, &dir) != nil || dir.Mode&unix.S_IFMT != unix.S_IFDIR || dir.Uid != uint32(os.Geteuid()) || dir.Mode&0077 != 0 {
		return errors.New("private Unix socket directory required")
	}
	for current := filepath.Dir(parent); ; current = filepath.Dir(current) {
		if unix.Lstat(current, &dir) != nil || dir.Mode&unix.S_IFMT != unix.S_IFDIR || (dir.Uid != 0 && dir.Uid != uint32(os.Geteuid())) || (dir.Mode&0022 != 0 && dir.Mode&unix.S_ISVTX == 0) {
			return errors.New("unsafe Unix socket ancestor")
		}
		if current == filepath.Dir(current) {
			break
		}
	}
	return nil
}

func serveSSHForward(ctx context.Context, incoming ssh.NewChannel) {
	var network, address string
	switch incoming.ChannelType() {
	case "direct-tcpip":
		var request struct {
			Host       string
			Port       uint32
			Origin     string
			OriginPort uint32
		}
		if ssh.Unmarshal(incoming.ExtraData(), &request) != nil || request.Port == 0 || request.Port > 65535 {
			incoming.Reject(ssh.Prohibited, "invalid forwarding destination")
			return
		}
		host := request.Host
		if strings.EqualFold(host, "localhost") {
			host = "127.0.0.1"
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			incoming.Reject(ssh.Prohibited, "only loopback forwarding is permitted")
			return
		}
		network, address = "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(request.Port)))
	case "direct-streamlocal@openssh.com":
		var request struct {
			Path, Reserved string
			ReservedPort   uint32
		}
		if ssh.Unmarshal(incoming.ExtraData(), &request) != nil || request.Reserved != "" || request.ReservedPort != 0 || !filepath.IsAbs(request.Path) || filepath.Clean(request.Path) != request.Path {
			incoming.Reject(ssh.Prohibited, "private user-owned Unix socket required")
			return
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(request.Path))
		address = filepath.Join(parent, filepath.Base(request.Path))
		if err != nil || safeSSHSocket(address) != nil {
			incoming.Reject(ssh.Prohibited, "private user-owned Unix socket required")
			return
		}
		network = "unix"
	default:
		incoming.Reject(ssh.UnknownChannelType, "unsupported forwarding")
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, network, address)
	if err != nil {
		incoming.Reject(ssh.ConnectionFailed, "forward destination unavailable")
		return
	}
	defer conn.Close()
	channel, requests, err := incoming.Accept()
	if err != nil {
		return
	}
	defer channel.Close()
	go func() {
		for request := range requests {
			if request.WantReply {
				request.Reply(false, nil)
			}
		}
		conn.Close()
	}()
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
			channel.Close()
		case <-finished:
		}
	}()
	copied := make(chan struct{}, 1)
	go func() {
		io.Copy(channel, conn)
		channel.CloseWrite()
		copied <- struct{}{}
	}()
	_, err = io.Copy(conn, channel)
	if err != nil {
		conn.Close()
	} else if half, ok := conn.(interface{ CloseWrite() error }); ok {
		half.CloseWrite()
	}
	// A complete channel close must interrupt a target which never writes.
	// Its request stream closes for channel CLOSE, but not for stdin EOF.
	select {
	case <-copied:
	case <-ctx.Done():
		conn.Close()
		<-copied
	}
}
