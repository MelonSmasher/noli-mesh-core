//go:build windows

package sshhost

import (
	"context"
	"crypto"
	"net"
)

// Host on Windows has no SSH execution: there is no ConPTY session host. The
// mesh core answers SSH routes with 501 Not Implemented on Windows before it
// would reserve or serve, so a controller gets a typed ErrSSHUnsupported. These
// methods only satisfy mesh.Host, and refuse should they ever be reached.
type Host struct{}

func New() *Host { return &Host{} }

// ReserveSSH admits nothing.
func (*Host) ReserveSSH() (release func(), ok bool) { return nil, false }

// ServeSSH closes the tunnel without executing anything.
func (*Host) ServeSSH(_ context.Context, conn net.Conn, _ crypto.PrivateKey) { conn.Close() }
