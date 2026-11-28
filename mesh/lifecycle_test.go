//go:build unix

package mesh

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// controllerBackends makes Enable/Resume of c build fresh loopback backends
// and counts them.
func controllerBackends(c *controllerNode, network *testNetwork) *atomic.Int32 {
	built := &atomic.Int32{}
	c.Node.newBackend = func() networkBackend {
		built.Add(1)
		b := &testBackend{network: network, id: c.backend.id}
		network.mu.Lock()
		network.addresses[c.backend.id] = c.address
		network.mu.Unlock()
		c.backend = b
		return b
	}
	return built
}

func TestSuspendResumeKeepsIdentityAndRechecksPins(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	built := controllerBackends(c, network)
	pairController(t, c, server)
	before := c.Node.Status()

	fd := dialFD(t, c.Node, server.Node.id)
	defer unix.Close(fd)
	if err := fdEcho(fd, []byte("before")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Node.Suspend(ctx); err != nil {
		t.Fatal(err)
	}
	fdAwaitEOF(t, fd)
	s := c.Node.Status()
	if s.State != "suspended" || !s.Enabled || s.InstanceID != before.InstanceID {
		t.Fatalf("suspended status %+v", s)
	}
	if !c.Node.disk.Enabled {
		t.Fatal("suspend persisted the mesh as turned off")
	}
	if _, err := c.Node.Dial(server.Node.id); !errors.Is(err, ErrOffline) {
		t.Fatal("dialled while suspended", err)
	}
	if err := c.Node.Suspend(ctx); err != nil || built.Load() != 0 {
		t.Fatal("second suspend", err)
	}

	if err := c.Node.Resume(); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return c.Node.Status().State == "online" })
	after := c.Node.Status()
	if built.Load() != 1 || after.InstanceID != before.InstanceID || len(after.Servers) != 1 || after.Servers[0] != before.Servers[0] {
		t.Fatalf("resume changed identity or pins: %+v", after)
	}
	fd2 := dialFD(t, c.Node, server.Node.id)
	if err := fdEcho(fd2, []byte("after")); err != nil {
		t.Fatal("dial after resume", err)
	}
	unix.Close(fd2)

	// Negative control: only the server's key changes while the phone is
	// away; the server still holds the phone's grant and would serve it.
	// Resume must not carry trust over: the next stream fails the pin.
	if err := c.Node.Suspend(ctx); err != nil {
		t.Fatal(err)
	}
	oldServer := server.Node.id
	var replacement diskState
	var err error
	if replacement.Key, replacement.Certificate, err = makeIdentity(); err != nil {
		t.Fatal(err)
	}
	newIdentity, newID, err := loadIdentity(&replacement)
	if err != nil {
		t.Fatal(err)
	}
	server.Node.mu.Lock()
	serving := server.Node.run
	server.Node.run = nil
	server.Node.identity, server.Node.id = newIdentity, newID
	server.Node.mu.Unlock()
	server.Node.stopRun(serving)
	server.backend = &testBackend{network: network, id: "server"}
	server.Node.startRun(server.backend, false)
	await(t, func() bool { return server.Node.status().State == "online" })
	// Online is published before listen registers the replacement's address.
	// Wait for transport readiness so both pin controls reach the same server.
	await(t, func() bool {
		network.mu.Lock()
		defer network.mu.Unlock()
		return network.addresses["server"] != ""
	})
	if len(server.Node.status().Controllers) != 1 {
		t.Fatal("server lost the phone's grant; the control would not isolate the pin")
	}
	if err := c.Node.Resume(); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return c.Node.Status().State == "online" })
	if conn, err := c.Node.Dial(oldServer); err == nil || errors.Is(err, ErrNotPaired) {
		if conn != nil {
			conn.Close()
		}
		t.Fatal("stream reached a server whose key changed during suspension", err)
	}
	// Positive control: with the pin moved to the new key, the same server
	// and grant serve the phone, so the refusal above was the pin alone.
	c.Node.mu.Lock()
	grant := c.Node.disk.Outgoing[oldServer]
	grant.SPKI = bytes.Clone(newIdentity.Leaf.RawSubjectPublicKeyInfo)
	c.Node.disk.Outgoing[oldServer] = grant
	c.Node.mu.Unlock()
	fd3 := dialFD(t, c.Node, oldServer)
	if err := fdEcho(fd3, []byte("re-pinned")); err != nil {
		t.Fatal("re-pinned dial", err)
	}
	unix.Close(fd3)
}

// blockingBackend's close waits for release, like a node slow to stop.
type blockingBackend struct {
	*testBackend
	release chan struct{}
	closed  atomic.Bool
}

func (b *blockingBackend) close() {
	<-b.release
	b.testBackend.close()
	b.closed.Store(true)
}

func TestSuspendIsBoundedAndNothingOverlapsTheStoppingNode(t *testing.T) {
	network := newNetwork()
	c := startController(t, network, "phone")
	slow := &blockingBackend{testBackend: &testBackend{network: network, id: "phone"}, release: make(chan struct{})}
	var releaseOnce sync.Once
	releaseSlow := func() { releaseOnce.Do(func() { close(slow.release) }) }
	t.Cleanup(releaseSlow) // runs before the node's own cleanup, even on failure
	c.Node.mu.Lock()
	r := c.Node.run
	c.Node.mu.Unlock()
	c.Node.stopRun(r)
	c.Node.startRun(slow, false)
	await(t, func() bool { return c.Node.Status().State == "online" })
	var next atomic.Pointer[testBackend]
	c.Node.newBackend = func() networkBackend {
		if !slow.closed.Load() {
			t.Error("a new node started while the suspended one was still stopping")
		}
		b := &testBackend{network: network, id: "phone"}
		next.Store(b)
		return b
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := c.Node.Suspend(ctx); !errors.Is(err, ErrSuspendIncomplete) {
		t.Fatal("suspend past its deadline", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("suspend took %v despite a 100 ms deadline", elapsed)
	}
	if c.Node.Status().State != "suspended" {
		t.Fatal("streams are not closed while the node stops")
	}
	// boundedSuspend runs Suspend with a 100 ms deadline and fails the test
	// unless it returns ErrSuspendIncomplete promptly.
	boundedSuspend := func(what string) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			done <- c.Node.Suspend(ctx)
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrSuspendIncomplete) {
				t.Errorf("%s: %v, want ErrSuspendIncomplete while the old node is still stopping", what, err)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("%s: ignored its 100 ms deadline", what)
		}
	}
	// A retry after an overrun must not report a teardown that has not
	// finished.
	boundedSuspend("repeated suspend")
	resumed := make(chan error, 1)
	go func() { resumed <- c.Node.Resume() }()
	select {
	case <-resumed:
		t.Fatal("resume did not wait for the suspended node to stop")
	case <-time.After(200 * time.Millisecond):
	}
	// Resume now holds the lifecycle waiting for the stop; a background
	// notification's Suspend must still honour its deadline.
	boundedSuspend("suspend behind a waiting resume")
	releaseSlow()
	if err := <-resumed; err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return c.Node.Status().State == "online" && next.Load() != nil })
}

// signinBackend reports a pending browser sign-in; report delivers later
// IPN transitions, as tailscaleBackend's watcher does.
type signinBackend struct {
	*testBackend
	closes atomic.Int32
	mu     sync.Mutex
	update func(string, string)
}

func (b *signinBackend) start(_ context.Context, _ bool, update func(string, string)) error {
	b.mu.Lock()
	b.update = update
	b.mu.Unlock()
	update("needs_login", "https://login.tailscale.com/a/abc123")
	return nil
}
func (b *signinBackend) close() { b.closes.Add(1) }
func (b *signinBackend) report(state string) {
	b.mu.Lock()
	update := b.update
	b.mu.Unlock()
	update(state, "")
}

// A sign-in completed in the browser while the app is still in the
// background must not start normal networking there: the node is stopped
// with its new enrolment saved, and only Resume brings it online.
func TestSigninCompletedWhileSuspendedStopsUntilResume(t *testing.T) {
	for _, outcome := range []string{"online", "needs_approval", "starting"} {
		t.Run(outcome, func(t *testing.T) {
			network := newNetwork()
			c := startController(t, network, "phone")
			c.Node.mu.Lock()
			r := c.Node.run
			c.Node.mu.Unlock()
			c.Node.stopRun(r)
			signin := &signinBackend{testBackend: &testBackend{network: network, id: "phone"}}
			c.Node.startRun(signin, true)
			await(t, func() bool { return c.Node.Status().State == "needs_login" })
			var built atomic.Int32
			c.Node.newBackend = func() networkBackend { built.Add(1); return &testBackend{network: network, id: "phone"} }
			if err := c.Node.Suspend(context.Background()); err != nil {
				t.Fatal(err)
			}
			signin.report(outcome)
			await(t, func() bool { return signin.closes.Load() == 1 })
			s := c.Node.Status()
			if s.State != "suspended" || !s.Enabled || built.Load() != 0 {
				t.Fatalf("sign-in outcome %q ran in the background: %+v built=%d", outcome, s, built.Load())
			}
			if _, err := c.Node.Dial("0000000000000000000000000000000000000000000000000000000000000001"); !errors.Is(err, ErrOffline) && !errors.Is(err, ErrNotPaired) {
				t.Fatal(err)
			}
			if err := c.Node.Resume(); err != nil {
				t.Fatal(err)
			}
			await(t, func() bool { return c.Node.Status().State == "online" && built.Load() == 1 })
		})
	}
}

func TestSuspendKeepsPendingSigninAndResumeReconciles(t *testing.T) {
	network := newNetwork()
	c := startController(t, network, "phone")
	c.Node.mu.Lock()
	r := c.Node.run
	c.Node.mu.Unlock()
	c.Node.stopRun(r)
	signin := &signinBackend{testBackend: &testBackend{network: network, id: "phone"}}
	c.Node.startRun(signin, true)
	await(t, func() bool { return c.Node.Status().State == "needs_login" })
	var built atomic.Int32
	c.Node.newBackend = func() networkBackend { built.Add(1); return &testBackend{network: network, id: "phone"} }

	if err := c.Node.Suspend(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := c.Node.Status()
	if signin.closes.Load() != 0 || s.State != "needs_login" || s.AuthURL == nil {
		t.Fatalf("suspend discarded the pending sign-in: %+v closes=%d", s, signin.closes.Load())
	}
	if err := c.Node.Resume(); err != nil {
		t.Fatal(err)
	}
	if built.Load() != 0 || signin.kicks.Load() != 1 {
		t.Fatalf("resume replaced the signing-in node (built %d) or did not have it re-read the network (kicks %d)", built.Load(), signin.kicks.Load())
	}
	// Approval completed in the browser surfaces through the same node.
	c.Node.mu.Lock()
	run := c.Node.run
	c.Node.mu.Unlock()
	if run.backend != networkBackend(signin) {
		t.Fatal("run changed")
	}
}

func TestSuspendAndResumeLeaveADisabledNodeOff(t *testing.T) {
	network := newNetwork()
	c := startController(t, network, "phone")
	built := controllerBackends(c, network)
	if err := c.Node.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if err := c.Node.Suspend(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Node.Resume(); err != nil {
		t.Fatal(err)
	}
	if s := c.Node.Status(); s.State != "disabled" || s.Enabled || built.Load() != 0 {
		t.Fatalf("resume turned a disabled mesh on: %+v", s)
	}
	// Enable after a suspend clears it; a later Resume does not restart twice.
	if err := c.Node.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return c.Node.Status().State == "online" })
	if err := c.Node.Resume(); err != nil || built.Load() != 1 {
		t.Fatal("resume of a running node", err, built.Load())
	}
	c.Node.Close()
	if err := c.Node.Suspend(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if err := c.Node.Resume(); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestWaitStatusStreamsBoundedCoalescedChanges(t *testing.T) {
	network := newNetwork()
	c := startController(t, network, "phone")
	built := controllerBackends(c, network)
	h := c.Node
	first, seq, err := h.WaitStatus(context.Background(), 0)
	if err != nil || seq == 0 || first.State != "online" {
		t.Fatal("initial snapshot", first, seq, err)
	}

	// Negative control: activity that changes nothing visible (status reads,
	// dials refused for an unknown server) is not an event.
	stop := make(chan struct{})
	var busy sync.WaitGroup
	busy.Add(1)
	go func() {
		defer busy.Done()
		for {
			select {
			case <-stop:
				return
			default:
				h.Status()
				h.Dial("0000000000000000000000000000000000000000000000000000000000000001")
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	_, _, err = h.WaitStatus(ctx, seq)
	cancel()
	close(stop)
	busy.Wait()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("event without a status change", err)
	}

	// A change wakes a waiter promptly.
	got := make(chan Status, 1)
	go func() {
		s, _, err := h.WaitStatus(context.Background(), seq)
		if err != nil {
			t.Error(err)
		}
		got <- s
	}()
	time.Sleep(50 * time.Millisecond)
	if err := h.Disconnect(); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-got:
		if s.State != "disabled" || s.Enabled {
			t.Fatalf("event %+v", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("disconnect produced no event")
	}
	_, seq, _ = h.WaitStatus(context.Background(), seq)

	// Many changes while nobody reads coalesce into one newest snapshot: no
	// backlog, so memory and wakeups stay bounded by the reader.
	for range 20 {
		if err := h.Enable(false); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return h.Status().State == "online" })
		if err := h.Disconnect(); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })
	latest, next, err := h.WaitStatus(context.Background(), seq)
	if err != nil || next != seq+1 || latest.State != "online" {
		t.Fatalf("expected one coalesced snapshot after %d: got %d %+v %v", seq, next, latest, err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
	if _, _, err := h.WaitStatus(ctx, next); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("a backlog of events was queued", err)
	}
	cancel()
	if built.Load() != 21 {
		t.Fatal("unexpected backend count", built.Load())
	}

	// A pending pairing expires on its own; the waiter sees it without any
	// other activity.
	local, remote := net.Pipe()
	defer remote.Close()
	h.mu.Lock()
	h.pairs["ab"] = &pendingPair{conn: local, view: Pairing{RequestID: "ab", Direction: "outgoing", State: "pending", Code: "1234", ExpiresMS: time.Now().Add(150 * time.Millisecond).UnixMilli()}}
	h.mu.Unlock()
	_, seq, _ = h.WaitStatus(context.Background(), next)
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	expired, _, err := h.WaitStatus(ctx, seq)
	cancel()
	if err != nil || len(expired.Pairings) != 1 || expired.Pairings[0].State != "expired" {
		t.Fatal("pairing expiry produced no event", expired.Pairings, err)
	}

	// Close wakes a waiter that waits without a deadline.
	closed := make(chan error, 1)
	_, seq, _ = h.WaitStatus(context.Background(), 0)
	go func() {
		_, _, err := h.WaitStatus(context.Background(), seq)
		closed <- err
	}()
	time.Sleep(50 * time.Millisecond)
	h.Close()
	select {
	case err := <-closed:
		if !errors.Is(err, ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("close did not wake the waiter")
	}
}

// slowSignin is a retained sign-in whose node takes a while to stop.
type slowSignin struct {
	*signinBackend
	release chan struct{}
	stopped atomic.Bool
}

func (b *slowSignin) close() {
	<-b.release
	b.stopped.Store(true)
	b.signinBackend.close()
}

// A retained sign-in that completes while the app returns to the foreground
// (or resets) must not leave its node stopping in the background while a new
// node starts, or a reset removes state, in the same directory.
func TestForegroundTransitionsNeverOverlapACompletingSignin(t *testing.T) {
	for _, transition := range []string{"resume", "enable", "logout"} {
		t.Run(transition, func(t *testing.T) {
			network := newNetwork()
			c := startController(t, network, "phone")
			c.Node.mu.Lock()
			r := c.Node.run
			c.Node.mu.Unlock()
			c.Node.stopRun(r)
			slow := &slowSignin{signinBackend: &signinBackend{testBackend: &testBackend{network: network, id: "phone"}}, release: make(chan struct{})}
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(slow.release) }) }
			t.Cleanup(release)
			c.Node.startRun(slow, true)
			await(t, func() bool { return c.Node.Status().State == "needs_login" })
			c.Node.newBackend = func() networkBackend {
				if !slow.stopped.Load() {
					t.Error("a new node started while the signed-in one was still stopping")
				}
				return &testBackend{network: network, id: "phone"}
			}
			if err := c.Node.Suspend(context.Background()); err != nil {
				t.Fatal(err)
			}
			// The sign-in completes in the gap after settle, and the old
			// node is slow to stop.
			testHookAfterSettle = func() {
				testHookAfterSettle = nil
				slow.report("online")
				time.AfterFunc(300*time.Millisecond, release)
			}
			t.Cleanup(func() { testHookAfterSettle = nil })
			var err error
			switch transition {
			case "resume":
				err = c.Node.Resume()
			case "enable":
				err = c.Node.Enable(false)
			case "logout":
				err = c.Node.Logout()
				if !slow.stopped.Load() {
					t.Error("reset returned while the signed-in node was still stopping")
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if transition != "logout" {
				await(t, func() bool { return c.Node.Status().State == "online" })
			}
		})
	}
}
