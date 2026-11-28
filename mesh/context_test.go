//go:build unix

package mesh

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func scopedFixture(t *testing.T, handler func(net.Conn)) (*testNode, *testNode) {
	t.Helper()
	dir := privateTemp(t)
	ingress := filepath.Join(dir, "ingress")
	listener, err := net.Listen("unix", ingress+".context")
	if err != nil { t.Fatal(err) }
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil { return }
			go func() { defer conn.Close(); handler(conn) }()
		}
	}()
	network := newNetwork()
	a := startNode(t, network, "source", "", "")
	b := startNode(t, network, "destination", "", ingress)
	r, err := a.Node.currentRun()
	if err != nil { t.Fatal(err) }
	if err := a.Node.discover(r); err != nil { t.Fatal(err) }
	return a, b
}

func scopedCall(t *testing.T, a *testNode, id string, payload string) (json.RawMessage, error) {
	t.Helper()
	value, err := a.Node.ContextRequest(context.Background(), id, json.RawMessage(payload))
	if err != nil { return nil, err }
	return value, nil
}

func TestScopedUnpairedTransportAndRPCIsolation(t *testing.T) {
	seen := make(chan string, 1)
	a, b := scopedFixture(t, func(conn net.Conn) {
		var preface struct { PeerID string `json:"peer_id"`; Payload json.RawMessage `json:"payload"` }
		if json.NewDecoder(conn).Decode(&preface) != nil { return }
		seen <- preface.PeerID
		writeJSON(conn, map[string]any{"ok": true, "value": true})
	})
	value, err := scopedCall(t, a, b.Node.id, `{"op":"check","reference_id":"ref"}`)
	if err != nil || string(value) != "true" { t.Fatalf("scoped check failed: %s %v", value, err) }
	if <-seen != a.Node.id { t.Fatal("forwarded a claimed rather than TLS identity") }
	if len(a.Node.status().Servers) != 0 || len(b.Node.status().Controllers) != 0 { t.Fatal("scoped request created broad grants") }
	if _, err := a.Node.dialTunnel(b.Node.id); err == nil { t.Fatal("unpaired RPC dial allowed") }
	r, _ := a.Node.currentRun()
	conn, err := a.Node.dialPeer(context.Background(), r, "destination", nil)
	if err != nil { t.Fatal(err) }
	defer conn.Close()
	defer a.Node.untrack(conn)
	conn.SetDeadline(time.Now().Add(2*time.Second))
	response, _, err := request(conn, "CONNECT", "/v1/rpc", nil)
	if err != nil || response.StatusCode != http.StatusForbidden { t.Fatal("unpaired inbound RPC not denied") }
}

func TestScopedValidationAndBounds(t *testing.T) {
	for _, payload := range []string{
		`{"op":"list","reference_id":"ref"}`,
		`{"op":"read","reference_id":"ref","destination":"elsewhere"}`,
		`{"op":"inspect","reference_id":"ref","limit":1}`,
		`{"op":"read","reference_id":"ref","limit":-1}`,
		`{"op":"check","reference_id":""}`,
		`{"op":"inspect","op":"read","reference_id":"ref"}`,
		`{"op":"confirm","reference_id":"ref","before":null}`,
		`{"op":"confirm","reference_id":"ref","limit":1}`,
		`{"op":"confirm","reference_id":"ref","destination":"elsewhere"}`,
		`{"op":"confirm","op":"check","reference_id":"ref"}`,
		`{"op":"read","reference_id":"one","reference_id":"two"}`,
		`{"op":"read","reference_id":"ref","before":"a","before":"b"}`,
		`{"op":"read","reference_id":"ref","limit":1,"limit":2}`,
		`{"op":"read","reference_id":"ref","before":"` + strings.Repeat("x",4097) + `"}`,
		strings.Repeat(" ", maxContextRequest+1),
	} {
		if validateContextPayload([]byte(payload)) == nil { t.Fatalf("accepted invalid narrow payload %q", payload[:min(len(payload),80)]) }
	}
	a, b := scopedFixture(t, func(conn net.Conn) {
		var preface any
		json.NewDecoder(conn).Decode(&preface)
		writeJSON(conn, map[string]any{"ok": true, "value": strings.Repeat("x", maxContextResponse)})
	})
	if _, err := scopedCall(t, a, b.Node.id, `{"op":"read","reference_id":"ref","limit":1}`); err == nil { t.Fatal("oversized endpoint response accepted") }
	r, _ := a.Node.currentRun()
	for _, body := range []string{`{"op":"mutate","reference_id":"ref"}`, strings.Repeat("x", maxContextRequest+1)} {
		conn, err := a.Node.dialPeer(context.Background(), r, "destination", nil)
		if err != nil { t.Fatal(err) }
		conn.SetDeadline(time.Now().Add(2*time.Second))
		response, _, err := request(conn, "POST", "/v1/context", []byte(body))
		conn.Close(); a.Node.untrack(conn)
		if err != nil || response.StatusCode != http.StatusBadRequest { t.Fatal("invalid incoming body not denied") }
	}
}

func TestScopedIdentityMismatchAndOffline(t *testing.T) {
	a, b := scopedFixture(t, func(conn net.Conn) { t.Error("forged/offline request reached endpoint") })
	forged := strings.Repeat("a", 64)
	a.Node.mu.Lock()
	peer := a.Node.disk.Peers["destination"]
	peer.InstanceID = forged
	a.Node.disk.Peers["destination"] = peer
	a.Node.mu.Unlock()
	if _, err := scopedCall(t, a, forged, `{"op":"check","reference_id":"ref"}`); err == nil { t.Fatal("forged discovery identity accepted") }
	if _, err := scopedCall(t, a, "127.0.0.1:1234", `{"op":"check","reference_id":"ref"}`); err == nil { t.Fatal("raw address accepted") }
	a.Node.mu.Lock()
	peer.InstanceID = b.Node.id
	peer.Online = false
	a.Node.disk.Peers["destination"] = peer
	a.Node.mu.Unlock()
	if _, err := scopedCall(t, a, b.Node.id, `{"op":"check","reference_id":"ref"}`); err == nil { t.Fatal("offline discovery accepted") }
}

func TestScopedCancellationClosesPrivateIngress(t *testing.T) {
	entered := make(chan struct{})
	closed := make(chan struct{})
	a, b := scopedFixture(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		if _, err := readLine(reader, maxControlLine); err != nil { return }
		close(entered)
		io.Copy(io.Discard, reader)
		close(closed)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := a.Node.ContextRequest(ctx, b.Node.id, json.RawMessage(`{"op":"read","reference_id":"ref"}`))
		done <- err
	}()
	select { case <-entered: case <-time.After(3*time.Second): t.Fatal("endpoint not reached") }
	cancel()
	select { case err := <-done: if err == nil { t.Fatal("cancelled request succeeded") }; case <-time.After(2*time.Second): t.Fatal("control EOF did not cancel request") }
	select { case <-closed: case <-time.After(2*time.Second): t.Fatal("cancellation did not close private ingress") }
}

func TestScopedEnvelopeErrorsAreStatic(t *testing.T) {
	for _, data := range []string{`{"ok":false,"error":"SECRET endpoint detail"}`, `{"ok":true}`, `{"ok":true,"value":1,"error":"x"}`} {
		_, err := decodeContextResponse([]byte(data))
		if err == nil || strings.Contains(err.Error(), "SECRET") { t.Fatal("invalid or secret endpoint envelope relayed") }
	}
}

func TestScopedIncomingCapacityFailsClosed(t *testing.T) {
	a, b := scopedFixture(t, func(conn net.Conn) { t.Error("saturated request reached endpoint") })
	b.Node.mu.Lock()
	b.Node.contextActive = maxContextActive
	b.Node.mu.Unlock()
	r, _ := a.Node.currentRun()
	conn, err := a.Node.dialPeer(context.Background(), r, "destination", nil)
	if err != nil { t.Fatal(err) }
	defer conn.Close()
	defer a.Node.untrack(conn)
	conn.SetDeadline(time.Now().Add(2*time.Second))
	response, _, err := request(conn, "POST", "/v1/context", []byte(`{"op":"check","reference_id":"ref"}`))
	if err != nil || response.StatusCode != http.StatusServiceUnavailable { t.Fatal("context capacity did not fail closed") }
}

func TestScopedInspectAndReadRoundtrip(t *testing.T) {
	a, b := scopedFixture(t, func(conn net.Conn) {
		var preface struct { Payload json.RawMessage `json:"payload"` }
		if json.NewDecoder(conn).Decode(&preface) != nil { return }
		writeJSON(conn, map[string]any{"ok":true,"value":json.RawMessage(`{"bounded":"history-or-grant"}`)})
	})
	for _, payload := range []string{`{"op":"inspect","reference_id":"ref"}`, `{"op":"confirm","reference_id":"ref"}`, `{"op":"read","reference_id":"ref","before":null,"limit":10}`} {
		value, err := scopedCall(t, a, b.Node.id, payload)
		if err != nil || !json.Valid(value) { t.Fatalf("narrow roundtrip failed: %v", err) }
	}
}

func TestScopedMaximumCursorAndDuplicateEnvelope(t *testing.T) {
	payload := `{"op":"read","reference_id":"ref","before":"` + strings.Repeat("x",4096) + `","limit":1}`
	if err := validateContextPayload([]byte(payload)); err != nil { t.Fatal("existing maximum cursor rejected", err) }
	for _, data := range []string{`{"ok":false,"ok":true,"value":1}`, `{"ok":true,"value":1,"value":2}`} {
		if _, err := decodeContextResponse([]byte(data)); err == nil { t.Fatal("duplicate envelope accepted") }
	}
}

func TestScopedOfflineCallbackCategoryAndConfirmValue(t *testing.T) {
	for _, category := range []string{"context request unavailable", "context request denied", "private endpoint detail"} {
		t.Run(category, func(t *testing.T) {
			a, b := scopedFixture(t, func(conn net.Conn) {
				var preface any
				if json.NewDecoder(conn).Decode(&preface) != nil { return }
				writeJSON(conn, map[string]any{"ok":false,"error":category})
			})
			_, err := scopedCall(t, a, b.Node.id, `{"op":"read","reference_id":"ref"}`)
			want := "context request denied"
			if category == "context request unavailable" { want = category }
			if err == nil || err.Error() != want { t.Fatalf("callback category lost or unsafe: %v", err) }
		})
	}
	a, b := scopedFixture(t, func(conn net.Conn) {
		var preface any
		if json.NewDecoder(conn).Decode(&preface) != nil { return }
		writeJSON(conn, map[string]any{"ok":true,"value":map[string]bool{"confirmed":true}})
	})
	value, err := scopedCall(t, a, b.Node.id, `{"op":"confirm","reference_id":"ref"}`)
	var result struct { Confirmed bool `json:"confirmed"` }
	if err != nil || json.Unmarshal(value, &result) != nil || !result.Confirmed { t.Fatalf("confirm envelope lost: %s %v",value,err) }
}
