//go:build unix

package mesh

import (
	"context"
	"crypto"
	"net"
	"time"

	"github.com/MelonSmasher/noli-mesh-core/internal/sshhost"
)

const (
	maxSSHTunnels           = 64
	maxSSHChannels          = 128
	maxSSHChannelsPerTunnel = 32
	sshSetupTimeout         = 15 * time.Second
)

type testHost struct {
	ingress string
	ssh     *sshhost.Host
}

func (h *testHost) DialIngress(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", h.ingress)
}
func (h *testHost) DialContextIngress(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", h.ingress+".context")
}
func (h *testHost) ReserveSSH() (func(), bool) { return h.ssh.ReserveSSH() }
func (h *testHost) ServeSSH(ctx context.Context, conn net.Conn, key crypto.PrivateKey) {
	h.ssh.ServeSSH(ctx, conn, key)
}
func openHelper(dir, name, ingress string, options ...Option) (*Node, error) {
	return Open(dir, name, &testHost{ingress: ingress, ssh: sshhost.New()}, options...)
}
