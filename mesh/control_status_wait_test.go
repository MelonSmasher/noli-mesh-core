//go:build unix

package mesh

import (
	"bufio"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func statusWaitRequest(after uint64, timeoutMS int64) controlRequest {
	return controlRequest{Op: "status_wait", AfterSeq: &after, TimeoutMS: &timeoutMS}
}

// openStatusWait sends a status_wait and leaves its connection open.
func openStatusWait(t *testing.T, n *testNode, after uint64, timeoutMS int64) net.Conn {
	t.Helper()
	conn, err := net.Dial("unix", n.control)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if writeJSON(conn, statusWaitRequest(after, timeoutMS)) != nil {
		t.Fatal("control request write")
	}
	return conn
}

func readStatusWait(t *testing.T, conn net.Conn) statusWaitReply {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := readLine(bufio.NewReader(conn), maxControlLine)
	if err != nil {
		t.Fatal("status_wait gave no reply", err)
	}
	var reply struct {
		OK    bool            `json:"ok"`
		Value statusWaitReply `json:"value"`
		Error string          `json:"error"`
	}
	if json.Unmarshal(line, &reply) != nil || !reply.OK {
		t.Fatalf("status_wait reply %s", line)
	}
	return reply.Value
}

// holdStatusWait opens a long status_wait that holds a wait permit: one still
// pending after 100 ms. A wait answered at once was refused for want of a
// permit and is retried until the deadline.
func holdStatusWait(t *testing.T, n *testNode, after uint64) net.Conn {
	t.Helper()
	var held net.Conn
	await(t, func() bool {
		conn := openStatusWait(t, n, after, 25000)
		conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := readLine(bufio.NewReader(conn), maxControlLine); err == nil {
			conn.Close()
			return false
		}
		held = conn
		return true
	})
	return held
}

// settledStatus follows status_wait from snapshot 0 until the status holds
// still for 300 ms (a new node may still be finishing its start), and returns
// the last snapshot.
func settledStatus(t *testing.T, n *testNode) statusWaitReply {
	t.Helper()
	var last statusWaitReply
	mustControl(t, n, statusWaitRequest(0, 0), &last)
	if last.Status == nil || last.Seq == 0 {
		t.Fatalf("initial snapshot %+v", last)
	}
	for {
		var next statusWaitReply
		mustControl(t, n, statusWaitRequest(last.Seq, 300), &next)
		if next.Status == nil {
			return last
		}
		last = next
	}
}

func TestStatusWaitControl(t *testing.T) {
	network := newNetwork()
	n := startNode(t, network, "server", "", "")

	// Snapshot 0 is never current: the first wait answers at once.
	first := settledStatus(t, n)
	if first.Status.State != "online" {
		t.Fatalf("settled snapshot %+v", first)
	}
	// An omitted after_seq is 0 too.
	var omitted statusWaitReply
	mustControl(t, n, controlRequest{Op: "status_wait", TimeoutMS: new(int64)}, &omitted)
	if omitted.Status == nil || omitted.Seq != first.Seq {
		t.Fatalf("status_wait without after_seq %+v", omitted)
	}

	// No change: the wait ends at its timeout with a null status and the
	// caller's own number.
	started := time.Now()
	var timedOut statusWaitReply
	mustControl(t, n, statusWaitRequest(first.Seq, 150), &timedOut)
	if timedOut.Status != nil || timedOut.Seq != first.Seq {
		t.Fatalf("timed-out wait %+v", timedOut)
	}
	if elapsed := time.Since(started); elapsed < 150*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("timed-out wait took %v", elapsed)
	}

	// A change wakes a waiter promptly.
	waiter := openStatusWait(t, n, first.Seq, 25000)
	time.Sleep(50 * time.Millisecond)
	mustControl(t, n, controlRequest{Op: "disconnect"}, nil)
	woken := readStatusWait(t, waiter)
	if woken.Status == nil || woken.Status.State != "disabled" || woken.Seq <= first.Seq {
		t.Fatalf("change event %+v", woken)
	}

	// A stale number answers at once with the newest snapshot, even with a
	// timeout far above the 25 s cap.
	started = time.Now()
	var stale statusWaitReply
	mustControl(t, n, statusWaitRequest(first.Seq, 1<<62), &stale)
	if stale.Status == nil || stale.Seq != woken.Seq || stale.Status.State != "disabled" {
		t.Fatalf("stale wait %+v", stale)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("stale wait took %v", elapsed)
	}
}

func TestStatusWaitPermitsAndCancellationOnClose(t *testing.T) {
	network := newNetwork()
	n := startNode(t, network, "server", "", "")
	first := settledStatus(t, n)

	// Fill the wait pool with long waits. A zero timeout probes it without
	// becoming another long waiter.
	waiters := make([]net.Conn, maxControlWaits)
	for i := range waiters {
		waiters[i] = holdStatusWait(t, n, first.Seq)
	}
	if err := controlCall(t, n, statusWaitRequest(first.Seq, 0), nil); err == nil || err.Error() != "active status wait limit reached" {
		t.Fatal("wait pool not full", err)
	}
	// Waiters hold only their own permits: other requests still run.
	var status Status
	mustControl(t, n, controlRequest{Op: "status"}, &status)
	if status.State != "online" {
		t.Fatalf("status during waits %+v", status)
	}

	// Closing the clients cancels their waits long before the 25 s timeout
	// and returns every permit: a full pool of new long waits fits again.
	for _, conn := range waiters {
		conn.Close()
	}
	for range maxControlWaits {
		holdStatusWait(t, n, first.Seq)
	}
	if err := controlCall(t, n, statusWaitRequest(first.Seq, 0), nil); err == nil || err.Error() != "active status wait limit reached" {
		t.Fatal("wait pool not full again after reuse", err)
	}
}

// status_wait's fields are refused on any other op, as role is.
func TestStatusWaitFieldsBelongToStatusWait(t *testing.T) {
	network := newNetwork()
	n := startNode(t, network, "server", "", "")
	seq, timeout, negative := uint64(1), int64(10), int64(-1)
	for _, req := range []controlRequest{
		{Op: "status", AfterSeq: &seq},
		{Op: "status", TimeoutMS: &timeout},
		{Op: "pair_approve", RequestID: "00", TimeoutMS: &timeout},
		{Op: "status_wait", Role: RoleControl},
		{Op: "status_wait", TimeoutMS: &negative},
	} {
		if err := controlCall(t, n, req, nil); err == nil || err.Error() != "invalid control request" {
			t.Fatalf("request %+v: %v", req, err)
		}
	}
}
