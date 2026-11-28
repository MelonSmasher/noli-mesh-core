//go:build unix

package mesh

import "testing"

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
