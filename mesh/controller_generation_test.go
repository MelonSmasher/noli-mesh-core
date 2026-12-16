//go:build unix

package mesh

import (
	"bufio"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestControllerGenerationPersistsAndChangesAfterRePair(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "controller", "", "")
	b := startNode(t, network, "server", "", "")
	pairNodes(t, a, b)
	first := b.Node.status().Controllers[0].Generation
	if len(first) != 64 { t.Fatal("missing controller generation") }
	b.close()
	b = startNode(t, network, "server", b.dir, "")
	if b.Node.status().Controllers[0].Generation != first { t.Fatal("generation changed on restart") }
	if err := b.Node.revoke(a.Node.id); err != nil { t.Fatal(err) }
	if err := a.Node.forget(b.Node.id); err != nil { t.Fatal(err) }
	pairNodes(t, a, b)
	second := b.Node.status().Controllers[0].Generation
	if len(second) != 64 || second == first { t.Fatal("re-pair resurrected prior controller generation") }
}

// generationIngress echoes like echoIngress and reports each preface's generation.
func generationIngress(t *testing.T) (string, <-chan string) {
	t.Helper()
	path := filepath.Join(privateTemp(t), "ingress.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	generations := make(chan string, 20)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				var preface struct {
					Version      int    `json:"version"`
					ControllerID string `json:"controller_id"`
					Role         string `json:"role"`
					Generation   string `json:"generation"`
				}
				if readJSON(reader, &preface) != nil {
					return
				}
				generations <- preface.Generation
				io.Copy(conn, reader)
			}()
		}
	}()
	return path, generations
}

func nextGeneration(t *testing.T, generations <-chan string) string {
	t.Helper()
	select {
	case generation := <-generations:
		return generation
	case <-time.After(time.Second):
		t.Fatal("missing ingress preface")
		return ""
	}
}

// The preface carries the grant's generation, and pairing the same controller
// again closes its live tunnels, so no connection outlives the generation it
// was registered under.
func TestIngressPrefaceCarriesGenerationAndRePairCloses(t *testing.T) {
	network := newNetwork()
	ingress, generations := generationIngress(t)
	a := startNode(t, network, "controller", "", "")
	b := startNode(t, network, "server", "", ingress)
	pairNodes(t, a, b)
	first := b.Node.status().Controllers[0].Generation
	conn := controlDial(t, a, b.Node.id)
	defer conn.Close()
	assertEcho(t, conn)
	if nextGeneration(t, generations) != first {
		t.Fatal("preface generation is not the grant's")
	}

	pairWithRole(t, a, b, RoleControl)
	second := b.Node.status().Controllers[0].Generation
	if second == first {
		t.Fatal("re-pair kept the generation")
	}
	assertClosed(t, conn)
	again := controlDial(t, a, b.Node.id)
	defer again.Close()
	assertEcho(t, again)
	if nextGeneration(t, generations) != second {
		t.Fatal("preface after re-pair does not carry the new generation")
	}
}
