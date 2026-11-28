//go:build unix

package mesh

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/hostinfo"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/logtail"
	"tailscale.com/logtail/filch"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logid"
)

// logCatcher is a local stand-in for log.tailscale.com that records uploads.
type logCatcher struct {
	server *httptest.Server
	mu     sync.Mutex
	bodies []string
}

func newLogCatcher(t *testing.T) *logCatcher {
	t.Helper()
	c := &logCatcher{}
	c.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.bodies = append(c.bodies, string(body))
		c.mu.Unlock()
	}))
	t.Cleanup(c.server.Close)
	return c
}

func (c *logCatcher) uploads() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.bodies...)
}

// countingBuffer records whether logtail queued anything for upload.
type countingBuffer struct {
	logtail.Buffer
	writes atomic.Int64
}

func (b *countingBuffer) Write(p []byte) (int, error) {
	b.writes.Add(1)
	return b.Buffer.Write(p)
}

// newUploader mirrors tsnet's startLogger: a node-collection logtail Logger over
// a buffer, but aimed at the local catcher through a real HTTP client. tsnet's
// own logtail transport is a no-op under NoLogsNoSupport (and under `go test`),
// so that layer is qualified by scripts/smoke/log_upload_capture.py instead.
func newUploader(t *testing.T, catcher *logCatcher, buffer logtail.Buffer) *logtail.Logger {
	t.Helper()
	id, err := logid.NewPrivateID()
	if err != nil {
		t.Fatal(err)
	}
	return logtail.NewLogger(logtail.Config{
		Collection: logtail.CollectionNode, PrivateID: id, BaseURL: catcher.server.URL,
		HTTPC: catcher.server.Client(), Buffer: buffer, Stderr: io.Discard,
		FlushDelayFn: func() time.Duration { return 0 },
	}, func(string, ...any) {})
}

func shutdownUploader(t *testing.T, lg *logtail.Logger) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Shutdown waits for the uploader goroutine, so recorded uploads are final.
	if err := lg.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestPackageInitDisablesTailscaleLogUpload(t *testing.T) {
	if !envknob.NoLogsNoSupport() {
		t.Fatal("package init did not enable Tailscale no-logs-no-support")
	}
	if !hostinfo.New().NoLogsNoSupport {
		t.Fatal("Hostinfo sent to control does not report the log opt-out")
	}
	catcher := newLogCatcher(t)
	buffer := &countingBuffer{Buffer: logtail.NewMemoryBuffer(64)}
	lg := newUploader(t, catcher, buffer)
	// The per-logger switch must not override the process-wide kill switch.
	lg.SetEnabled(true)
	for i := range 20 {
		lg.Logf("backend log line %d", i)
	}
	shutdownUploader(t, lg)
	if n := buffer.writes.Load(); n != 0 {
		t.Fatalf("logtail queued %d entries for upload despite the kill switch", n)
	}
	if uploads := catcher.uploads(); len(uploads) != 0 {
		t.Fatalf("logtail uploaded %d batches despite the kill switch", len(uploads))
	}
}

func seedStaleLogState(t *testing.T, dir string) {
	t.Helper()
	// Shapes written by releases that uploaded logs: identity plus a non-empty
	// filch buffer whose lines the next logger would drain.
	files := map[string]string{
		"tailscaled.log.conf": `{"PrivateID":"stale","PublicID":"stale","Collection":"tailnode.log.tailscale.io"}`,
		"tailscaled.log1.txt": `{"text":"stale buffered line from a previous release"}` + "\n",
		"tailscaled.log2.txt": `{"text":"older stale buffered line"}` + "\n",
		"tailscaled.state":    "node identity must survive",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStaleTailscaleLogBufferIsRemovedBeforeUpload(t *testing.T) {
	// Positive control: the kill switch only drops new entries. A logger over a
	// buffer left by an older release still sends it to a working HTTP client.
	control := t.TempDir()
	seedStaleLogState(t, control)
	buffer, err := filch.New(filepath.Join(control, "tailscaled"), filch.Options{})
	if err != nil {
		t.Fatal(err)
	}
	catcher := newLogCatcher(t)
	shutdownUploader(t, newUploader(t, catcher, buffer))
	buffer.Close()
	if uploads := catcher.uploads(); len(uploads) == 0 || !strings.Contains(strings.Join(uploads, ""), "stale buffered line") {
		t.Fatal("positive control did not observe the stale buffer upload")
	}

	dir := t.TempDir()
	seedStaleLogState(t, dir)
	if err := removeTailscaleLogState(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range tailscaleLogFiles {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s survived log state removal", name)
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, "tailscaled.state")); err != nil || string(data) != "node identity must survive" {
		t.Fatal("log state removal touched the node identity")
	}
	if err := removeTailscaleLogState(dir); err != nil {
		t.Fatal("removing already absent log state failed")
	}
	// What tsnet then does on Start: a fresh, empty filch and a new logger.
	buffer, err = filch.New(filepath.Join(dir, "tailscaled"), filch.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer buffer.Close()
	catcher = newLogCatcher(t)
	lg := newUploader(t, catcher, buffer)
	lg.Logf("new backend log line")
	shutdownUploader(t, lg)
	if uploads := catcher.uploads(); len(uploads) != 0 {
		t.Fatalf("logger uploaded %d batches after stale state removal", len(uploads))
	}
	for _, name := range []string{"tailscaled.log1.txt", "tailscaled.log2.txt"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Size() != 0 {
			t.Fatalf("%s is not an empty buffer after disabled logging", name)
		}
	}
}

func TestTailnetRequiresLogsFromNodeCapability(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status *ipnstate.Status
		want   bool
	}{
		{"cap map", &ipnstate.Status{Self: &ipnstate.PeerStatus{CapMap: tailcfg.NodeCapMap{tailcfg.CapabilityDataPlaneAuditLogs: nil}}}, true},
		{"legacy capability list", &ipnstate.Status{Self: &ipnstate.PeerStatus{Capabilities: []tailcfg.NodeCapability{tailcfg.CapabilityDataPlaneAuditLogs}}}, true},
		{"unrelated capability", &ipnstate.Status{Self: &ipnstate.PeerStatus{CapMap: tailcfg.NodeCapMap{tailcfg.CapabilityAdmin: nil}}}, false},
		{"no capabilities", &ipnstate.Status{Self: &ipnstate.PeerStatus{}}, false},
		{"no self node", &ipnstate.Status{}, false},
		{"no status", nil, false},
	} {
		if got := tailnetRequiresLogs(tc.status); got != tc.want {
			t.Errorf("%s: tailnetRequiresLogs = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// policyBackend reports what tailscaleBackend reports for an audit-log tailnet.
type policyBackend struct {
	testBackend
	starts atomic.Int64
}

func (b *policyBackend) start(_ context.Context, _ bool, update func(string, string)) error {
	b.starts.Add(1)
	update(statePolicyRequiresLogs, "")
	return nil
}

func TestPolicyRequiresLogsIsTerminalForRun(t *testing.T) {
	h, err := openHelper(filepath.Join(privateTemp(t), "state"), "policy", "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	h.mu.Lock()
	h.disk.Enabled = true
	err = h.store.save(h.disk)
	h.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	backend := &policyBackend{testBackend: testBackend{network: newNetwork(), id: "policy"}}
	h.startRun(backend, false)
	await(t, func() bool { return h.status().State == statePolicyRequiresLogs })
	s := h.status()
	if s.Error == nil || *s.Error != policyRequiresLogsMessage || s.AuthURL != nil {
		t.Fatal("policy status lacks the actionable log-policy message")
	}
	h.mu.Lock()
	run := h.run
	h.mu.Unlock()
	// Connect (automatic or interactive) must not restart into the same refusal.
	for _, interactive := range []bool{false, true} {
		if err := h.enable(interactive); err != nil {
			t.Fatal(err)
		}
	}
	h.mu.Lock()
	restarted := h.run != run
	h.mu.Unlock()
	if restarted || backend.starts.Load() != 1 || h.status().State != statePolicyRequiresLogs {
		t.Fatal("log-policy refusal restarted the embedded node")
	}
	// Background and foreground keep the refusal instead of re-running it.
	if err := h.Suspend(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := h.Resume(); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	restarted = h.run != run
	h.mu.Unlock()
	if restarted || backend.starts.Load() != 1 || h.status().State != statePolicyRequiresLogs {
		t.Fatal("suspend/resume restarted the log-policy refusal")
	}
}
