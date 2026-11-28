package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"time"
)

// stateMutex is Node.mu. Every status-visible field is written under it, so
// waking status waiters on each Unlock observes every change without a
// notification call at each mutation site. Waiters compare snapshots, so a
// wake without a visible change costs one encoding and nothing else. The
// wake channel exists only while someone waits.
type stateMutex struct {
	sync.Mutex
	wake chan struct{}
}

func (m *stateMutex) Unlock() {
	if m.wake != nil {
		close(m.wake)
		m.wake = nil
	}
	m.Mutex.Unlock()
}

// changedLocked returns a channel closed by the next Unlock. The caller then
// releases with unlockQuiet so that its own unlock does not wake it.
func (m *stateMutex) changedLocked() <-chan struct{} {
	if m.wake == nil {
		m.wake = make(chan struct{})
	}
	return m.wake
}

func (m *stateMutex) unlockQuiet() { m.Mutex.Unlock() }

// nextPairDeadlineLocked is the next moment a pairing changes on its own
// (expires, or leaves the list), or zero when none can.
func (h *Node) nextPairDeadlineLocked() time.Time {
	var next int64
	for _, p := range h.pairs {
		at := p.view.ExpiresMS + int64(pairLifetime/time.Millisecond)
		if p.view.State == "pending" || p.view.State == "approved" {
			at = p.view.ExpiresMS
		}
		if next == 0 || at < next {
			next = at
		}
	}
	if next == 0 {
		return time.Time{}
	}
	return time.UnixMilli(next)
}

func (h *Node) waitStatus(ctx context.Context, after uint64) (Status, uint64, error) {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		h.mu.Lock()
		if h.closed {
			h.mu.unlockQuiet()
			return Status{}, 0, ErrClosed
		}
		s := h.statusLocked()
		key, err := json.Marshal(s)
		if err != nil {
			h.mu.unlockQuiet()
			return Status{}, 0, err
		}
		if !bytes.Equal(key, h.eventKey) {
			h.eventSeq++
			h.eventKey = key
		}
		if seq := h.eventSeq; seq != after {
			// A plain Unlock: other waiters behind this number must wake.
			h.mu.Unlock()
			return s, seq, nil
		}
		deadline := h.nextPairDeadlineLocked()
		changed := h.mu.changedLocked()
		h.mu.unlockQuiet()
		var expiry <-chan time.Time
		if !deadline.IsZero() {
			if timer == nil {
				timer = time.NewTimer(time.Until(deadline))
			} else {
				timer.Reset(time.Until(deadline))
			}
			expiry = timer.C
		}
		select {
		case <-changed:
		case <-expiry:
		case <-ctx.Done():
			return Status{}, 0, ctx.Err()
		}
	}
}
