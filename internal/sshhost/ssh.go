//go:build unix

package sshhost

import (
	"context"
	"crypto"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	maxSSHTunnels           = 64
	maxSSHChannels          = 128
	maxSSHChannelsPerTunnel = 32
	sshSetupTimeout         = 15 * time.Second
)

// Host executes SSH sessions as the current, unprivileged desktop user.
// Application identity authentication and revocation belong to the mesh core.
type Host struct {
	tunnels  chan struct{}
	channels chan struct{}
}

func New() *Host {
	return &Host{tunnels: make(chan struct{}, maxSSHTunnels), channels: make(chan struct{}, maxSSHChannels)}
}

// ActiveChannels reports the number of channels currently holding execution permits.
func (h *Host) ActiveChannels() int { return len(h.channels) }

// ReserveSSH admits a tunnel before the core acknowledges CONNECT. The caller
// must release the permit after ServeSSH returns or setup fails.
func (h *Host) ReserveSSH() (release func(), ok bool) {
	select {
	case h.tunnels <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-h.tunnels }) }, true
	default:
		return nil, false
	}
}

// ServeSSH consumes an already authenticated application tunnel. The private
// identity key stays within the native Go host and is used only as its SSH key.
func (h *Host) ServeSSH(parent context.Context, conn net.Conn, key crypto.PrivateKey) {
	defer conn.Close()
	if os.Geteuid() == 0 || parent.Err() != nil {
		return
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	go func() { <-ctx.Done(); conn.Close() }()
	conn.SetDeadline(time.Now().Add(sshSetupTimeout))
	config := &ssh.ServerConfig{
		NoClientAuth: true,
		NoClientAuthCallback: func(metadata ssh.ConnMetadata) (*ssh.Permissions, error) {
			if metadata.User() != "noli" {
				return nil, errors.New("SSH user must be noli")
			}
			return nil, nil
		},
		ServerVersion: "SSH-2.0-Noli",
	}
	config.AddHostKey(signer)
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	defer server.Close()
	conn.SetDeadline(time.Time{})
	go func() { server.Wait(); cancel() }()
	go ssh.DiscardRequests(requests) // Includes reverse, agent and X11 forwarding.
	permits := make(chan struct{}, maxSSHChannelsPerTunnel)
	var workers sync.WaitGroup
	defer workers.Wait()
	for channel := range channels {
		kind := channel.ChannelType()
		if kind != "session" && kind != "direct-tcpip" && kind != "direct-streamlocal@openssh.com" {
			channel.Reject(ssh.UnknownChannelType, "unsupported SSH channel")
			continue
		}
		select {
		case permits <- struct{}{}:
		default:
			channel.Reject(ssh.ResourceShortage, "SSH channel limit reached")
			continue
		}
		select {
		case h.channels <- struct{}{}:
		default:
			<-permits
			channel.Reject(ssh.ResourceShortage, "SSH channel limit reached")
			continue
		}
		workers.Add(1)
		go func(channel ssh.NewChannel) {
			defer workers.Done()
			defer func() { <-permits; <-h.channels }()
			if channel.ChannelType() == "session" {
				serveSSHSession(ctx, channel)
			} else {
				serveSSHForward(ctx, channel)
			}
		}(channel)
	}
	cancel()
}
