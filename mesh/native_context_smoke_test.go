//go:build unix

package mesh

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// This opt-in fixture serves real canonical helper TLS/context transport and
// test-only private control IPC, with two native Rust endpoints supplied by the
// caller. The network provider is loopback-only: this makes no tailnet claim.
// No grant or endpoint response is synthesized here, and no broad pairing is
// created. Native code owns its endpoint sockets and the completion signal.
func TestNativeContextTwoServerSmoke(t *testing.T) {
	sourceIngress := os.Getenv("NOLI_CONTEXT_SMOKE_SOURCE_INGRESS")
	destinationIngress := os.Getenv("NOLI_CONTEXT_SMOKE_DEST_INGRESS")
	readyPath := os.Getenv("NOLI_CONTEXT_SMOKE_READY")
	donePath := os.Getenv("NOLI_CONTEXT_SMOKE_DONE")
	if sourceIngress == "" && destinationIngress == "" && readyPath == "" && donePath == "" {
		t.Skip("native scoped context fixture is opt-in")
	}
	for _, path := range []string{sourceIngress, destinationIngress, readyPath, donePath} {
		if path == "" || !filepath.IsAbs(path) { t.Fatal("native fixture paths must be absolute") }
	}
	if _, err := os.Stat(donePath); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatal("native completion signal must not already exist")
	}
	network := newNetwork()
	source := startNode(t, network, "native-source", "", sourceIngress)
	destination := startNode(t, network, "native-destination", "", destinationIngress)
	for _, node := range []*testNode{source, destination} {
		run, err := node.Node.currentRun()
		if err != nil { t.Fatal(err) }
		if err := node.Node.discover(run); err != nil { t.Fatal(err) }
		if len(node.Node.Status().Controllers) != 0 || len(node.Node.Status().Servers) != 0 {
			t.Fatal("native scoped fixture unexpectedly paired")
		}
	}
	metadata := struct {
		SourceMachine string `json:"source_machine"`
		DestinationMachine string `json:"destination_machine"`
		SourceControl string `json:"source_control"`
		DestinationControl string `json:"destination_control"`
	}{source.Node.id, destination.Node.id, source.control, destination.control}
	data, err := json.Marshal(metadata)
	if err != nil { t.Fatal(err) }
	// O_EXCL prevents overwriting an unrelated metadata file. This file contains
	// only public certificate fingerprints and local socket paths, no secrets.
	ready, err := os.OpenFile(readyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil { t.Fatal("cannot publish native fixture metadata", err) }
	if _, err := ready.Write(append(data, '\n')); err != nil { ready.Close(); t.Fatal(err) }
	if err := ready.Close(); err != nil { t.Fatal(err) }
	deadline := time.NewTimer(180*time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(25*time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-deadline.C:
			t.Fatal("native fixture did not receive completion within 180 seconds")
		case <-ticker.C:
			if _, err := os.Stat(donePath); err == nil {
				for _, node := range []*testNode{source, destination} {
					if len(node.Node.Status().Controllers) != 0 || len(node.Node.Status().Servers) != 0 {
						t.Fatal("native scoped exchange created broad pairing")
					}
				}
				return
			} else if !errors.Is(err, os.ErrNotExist) { t.Fatal("cannot inspect native completion signal", err) }
		}
	}
}
