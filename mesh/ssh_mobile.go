//go:build ios || android

package mesh

import "net/http"

// Mobile builds have no SSH client or SSH metadata: phones never execute or
// relay SSH. A full node on these platforms answers the metadata route as
// unavailable; the controller-only node used by the mobile ABI never listens.
func (h *Node) acceptSSHInfo(_ *networkRun, w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "SSH unavailable", http.StatusServiceUnavailable)
}
