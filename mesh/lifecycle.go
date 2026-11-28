package mesh

import (
	"context"
	"sync"
)

// lifecycleLock serializes Enable, Disconnect, Logout, Close, Suspend and
// Resume. Unlike sync.Mutex, acquisition can honour a deadline: Suspend runs
// on the OS's background allowance and must return when it expires, even
// while another lifecycle call (for example a Resume waiting for a slow stop)
// holds the lock. The zero value is ready to use.
type lifecycleLock struct {
	once sync.Once
	ch   chan struct{}
}

func (l *lifecycleLock) init() { l.once.Do(func() { l.ch = make(chan struct{}, 1) }) }

func (l *lifecycleLock) Lock() {
	l.init()
	l.ch <- struct{}{}
}

func (l *lifecycleLock) lockContext(ctx context.Context) error {
	l.init()
	select {
	case l.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *lifecycleLock) Unlock() { <-l.ch }

// testHookAfterSettle runs, in tests only, right after settle, to force a
// retained sign-in to complete before the caller's transition.
var testHookAfterSettle func()

// settle leaves suspension and waits for every run stopped for it, so that
// no new run and no reset overlaps an old embedded node's use of the state
// directory. Leaving suspension and capturing the pending stop happen
// together under mu: afterwards a retained sign-in that completes is an
// ordinary update and can no longer schedule a stop the caller has not seen.
// Callers hold lifecycle and run their transition after it.
func (h *Node) settle() {
	h.mu.Lock()
	h.suspended = false
	stopping := h.stopping
	h.stopping = nil
	h.mu.Unlock()
	if stopping != nil {
		<-stopping
	}
	if testHookAfterSettle != nil {
		testHookAfterSettle()
	}
}

// stopSuspendedLocked takes r out of service and stops it in the background,
// after any stop already in progress. Callers hold mu; the returned channel
// closes once every pending stop has finished.
func (h *Node) stopSuspendedLocked(r *networkRun) chan struct{} {
	h.run, h.state, h.authURL, h.lastError = nil, "suspended", nil, nil
	h.closeConnectionsLocked()
	previous := h.stopping
	done := make(chan struct{})
	h.stopping = done
	go func() {
		defer close(done)
		if previous != nil {
			<-previous
		}
		h.stopRun(r)
	}()
	return done
}

// keepWhileSuspended reports whether a suspended node keeps run in state.
// The pending registration key of a browser sign-in lives only in the running
// node's memory (tailscale control/controlclient/direct.go, tryingNewKey): a
// new node would ask for a new sign-in. A log-policy refusal is terminal for
// its run (upstream WantRunning=false, no connections); a new run would only
// repeat it. Any other state, including the sign-in completing, ends the
// exception (onUpdateWhileSuspended).
func keepWhileSuspended(state string) bool {
	return state == "needs_login" || state == statePolicyRequiresLogs
}

// onUpdateWhileSuspendedLocked runs for every backend update of the current
// run while the app is suspended. When a kept sign-in completes (approved,
// starting, online or failed), the node would start normal networking in the
// background; it is stopped instead and Resume restarts it. Tailscale has
// already saved the new node key before reporting the transition
// (ipn/ipnlocal/local.go setControlClientStatusLocked writes prefs before the
// state machine advances), so the restart needs no new sign-in. Callers hold
// mu; it reports whether the update was consumed.
func (h *Node) onUpdateWhileSuspendedLocked(r *networkRun, state string) bool {
	if !h.suspended || h.run != r || keepWhileSuspended(state) {
		return false
	}
	h.stopSuspendedLocked(r)
	return true
}

func (h *Node) suspend(ctx context.Context) error {
	if err := h.lifecycle.lockContext(ctx); err != nil {
		return ErrSuspendIncomplete
	}
	defer h.lifecycle.Unlock()
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return ErrClosed
	}
	h.suspended = true
	r := h.run
	var done chan struct{}
	if r != nil && !keepWhileSuspended(h.state) {
		done = h.stopSuspendedLocked(r)
	} else {
		// Nothing to stop now, but an earlier Suspend may have overrun its
		// deadline: success means the old node has stopped.
		done = h.stopping
	}
	h.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ErrSuspendIncomplete
	}
}

func (h *Node) resume() error {
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.settle()
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return ErrClosed
	}
	h.suspended = false
	if r := h.run; r != nil {
		// Left running (sign-in) or never suspended: the OS may have frozen
		// it across network changes, so have it re-read the network.
		h.mu.Unlock()
		return r.backend.networkChanged()
	}
	if !h.disk.Enabled || h.disk.ResetPending {
		if h.state == "suspended" {
			h.state = "disabled"
		}
		h.mu.Unlock()
		return nil
	}
	if err := networkReady(); err != nil {
		h.mu.Unlock()
		return err
	}
	h.mu.Unlock()
	h.startRun(h.newBackend(), false)
	return nil
}
