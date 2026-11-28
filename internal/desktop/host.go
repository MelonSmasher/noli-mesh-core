package desktop

import (
	"context"
	"crypto"
	"net"

	"github.com/MelonSmasher/noli-mesh-core/internal/sshhost"
	"github.com/MelonSmasher/noli-mesh-core/mesh"
)

// Host connects trusted mesh RPC tunnels to the desktop's dedicated ingress
// (a Unix socket, or on Windows the named pipe its key file names) and
// delegates execution to the native SSH adapter.
type Host struct {
	ingress string
	ssh     *sshhost.Host
}

var _ mesh.Host = (*Host)(nil)
var _ mesh.ContextHost = (*Host)(nil)

func NewHost(ingress string) *Host {
	return &Host{ingress: ingress, ssh: sshhost.New()}
}

func (h *Host) DialIngress(ctx context.Context) (net.Conn, error) {
	return dialLocal(ctx, h.ingress)
}

func (h *Host) DialContextIngress(ctx context.Context) (net.Conn, error) {
	return dialLocal(ctx, h.ingress+".context")
}

func (h *Host) ReserveSSH() (func(), bool) { return h.ssh.ReserveSSH() }

func (h *Host) ServeSSH(ctx context.Context, conn net.Conn, key crypto.PrivateKey) {
	h.ssh.ServeSSH(ctx, conn, key)
}
