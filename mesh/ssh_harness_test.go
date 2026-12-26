package mesh

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The SSH tests in this file run on every desktop platform: real pairing, TLS
// and SSH, over the loopback test network. ssh_test.go and ssh_windows_test.go
// hold what a session's processes make platform-specific.

// standardUserRun marks a test process an elevated one started again without
// its privileges (Windows CI is elevated).
const standardUserRun = "NOLI_TEST_STANDARD_USER"

func sshTestNodes(t *testing.T) (*testNode, *testNode) {
	t.Helper()
	if privilegedProcess() {
		if os.Getenv(standardUserRun) != "" {
			t.Fatal("the standard-user run is still privileged")
		}
		t.Skip("SSH intentionally refuses privileged helpers")
	}
	network := newNetwork()
	a := startNode(t, network, "ssh-a", "", "")
	b := startNode(t, network, "ssh-b", "", "")
	pairNodes(t, a, b)
	return a, b
}

func controlSSHDial(t *testing.T, n *testNode, id string) net.Conn {
	t.Helper()
	conn, err := net.Dial("unix", n.control)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := writeJSON(conn, controlRequest{Op: "ssh_dial", InstanceID: id}); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	line, err := readLine(reader, maxControlLine)
	if err != nil || !bytes.Equal(line, []byte("{\"ok\":true,\"value\":null}\n")) {
		conn.Close()
		t.Fatalf("SSH control setup failed: %v %s", err, line)
	}
	conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, reader: reader}
}

func sshTestClient(t *testing.T, a, b *testNode) *ssh.Client {
	t.Helper()
	var info SSHInfo
	mustControl(t, a, controlRequest{Op: "ssh_info", InstanceID: b.Node.id}, &info)
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(info.HostKey))
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := sshPublicKey(b.Node.identity.Leaf.RawSubjectPublicKeyInfo)
	if err != nil || !bytes.Equal(key.Marshal(), pinned.Marshal()) {
		t.Fatal("SSH host key differs from app identity")
	}
	conn := controlSSHDial(t, a, b.Node.id)
	client, channels, requests, err := ssh.NewClientConn(conn, "noli-test", &ssh.ClientConfig{User: "noli", HostKeyCallback: ssh.FixedHostKey(key)})
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	result := ssh.NewClient(client, channels, requests)
	t.Cleanup(func() { result.Close() })
	return result
}

func sshEchoListener(t *testing.T, network, address string) net.Listener {
	t.Helper()
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	return listener
}

// Loopback TCP is the only forwarding destination, in one direction.
func TestSSHForwardingPolicyAndRevocation(t *testing.T) {
	a, b := sshTestNodes(t)
	client := sshTestClient(t, a, b)
	listener := sshEchoListener(t, "tcp", "127.0.0.1:0")
	conn, err := client.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertEcho(t, conn)
	for _, address := range []string{"192.0.2.1:22", "example.com:80", "0.0.0.0:80", "[::]:80"} {
		if c, err := client.Dial("tcp", address); err == nil {
			c.Close()
			t.Fatalf("non-loopback forwarding accepted: %s", address)
		}
	}
	if l, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		l.Close()
		t.Fatal("reverse forwarding accepted")
	}
	for _, kind := range []string{"auth-agent@openssh.com", "x11", "forwarded-tcpip"} {
		if ch, _, err := client.OpenChannel(kind, nil); err == nil {
			ch.Close()
			t.Fatalf("unsupported %s accepted", kind)
		}
	}
	mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
	assertClosed(t, conn)
	if controlCall(t, a, controlRequest{Op: "ssh_info", InstanceID: b.Node.id}, nil) == nil {
		t.Fatal("revoked info accepted")
	}
	if controlCall(t, a, controlRequest{Op: "ssh_dial", InstanceID: b.Node.id}, nil) == nil {
		t.Fatal("revoked SSH accepted")
	}
}

func TestSSHDirectionUserAndChannelLimits(t *testing.T) {
	a, b := sshTestNodes(t)
	if controlCall(t, b, controlRequest{Op: "ssh_dial", InstanceID: a.Node.id}, nil) == nil {
		t.Fatal("reverse SSH accepted")
	}
	if controlCall(t, b, controlRequest{Op: "ssh_info", InstanceID: a.Node.id}, nil) == nil {
		t.Fatal("reverse info accepted")
	}
	conn := controlSSHDial(t, a, b.Node.id)
	key, _ := sshPublicKey(b.Node.identity.Leaf.RawSubjectPublicKeyInfo)
	if client, _, _, err := ssh.NewClientConn(conn, "noli-test", &ssh.ClientConfig{User: "root", HostKeyCallback: ssh.FixedHostKey(key)}); err == nil {
		client.Close()
		t.Fatal("non-noli user accepted")
	}
	conn.Close()
	client := sshTestClient(t, a, b)
	var sessions []*ssh.Session
	for range maxSSHChannelsPerTunnel {
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := session.Start(sshTestSleep); err != nil {
			t.Fatal(err)
		}
		sessions = append(sessions, session)
		defer session.Close()
	}
	if extra, err := client.NewSession(); err == nil {
		extra.Close()
		t.Fatal("channel limit not enforced")
	}
	mustControl(t, a, controlRequest{Op: "status"}, nil)
	sessions[0].Close()
	await(t, func() bool {
		b.Node.mu.Lock()
		defer b.Node.mu.Unlock()
		return b.Node.host.(*testHost).ssh.ActiveChannels() == maxSSHChannelsPerTunnel-1
	})
	if replacement, err := client.NewSession(); err != nil {
		t.Fatal(err)
	} else {
		replacement.Close()
	}
}

func TestSSHSessionSetupTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("exercises real setup deadline")
	}
	a, b := sshTestNodes(t)
	client := sshTestClient(t, a, b)
	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	go ssh.DiscardRequests(requests)
	done := make(chan error, 1)
	go func() { _, err := channel.Read(make([]byte, 1)); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("setup timeout delivered data")
		}
	case <-time.After(sshSetupTimeout + 5*time.Second):
		t.Fatal("session setup was unbounded")
	}
}

func TestSSHHandshakeTimeoutAndTunnelCapacity(t *testing.T) {
	a, b := sshTestNodes(t)
	connections := make([]net.Conn, 0, maxSSHTunnels)
	for range maxSSHTunnels {
		conn := controlSSHDial(t, a, b.Node.id)
		connections = append(connections, conn)
		defer conn.Close()
	}
	if err := controlCall(t, a, controlRequest{Op: "ssh_dial", InstanceID: b.Node.id}, nil); err == nil || err.Error() != "active tunnel limit reached" {
		t.Fatalf("SSH tunnel cap: %v", err)
	}
	mustControl(t, a, controlRequest{Op: "status"}, nil)
	mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
	for _, conn := range connections {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.Copy(io.Discard, conn); err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				t.Fatal("revoke failed to close pre-handshake tunnel")
			}
		}
	}
	if testing.Short() {
		return
	}
	a, b = sshTestNodes(t)
	conn := controlSSHDial(t, a, b.Node.id)
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(sshSetupTimeout + 5*time.Second))
	if _, err := io.Copy(io.Discard, conn); err != nil {
		if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			t.Fatal("SSH handshake deadline not enforced")
		}
	}
}

func TestSSHGlobalChannelCapacity(t *testing.T) {
	a, b := sshTestNodes(t)
	listener := sshEchoListener(t, "tcp", "127.0.0.1:0")
	var connections []net.Conn
	for range maxSSHChannels / maxSSHChannelsPerTunnel {
		client := sshTestClient(t, a, b)
		for range maxSSHChannelsPerTunnel {
			conn, err := client.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			connections = append(connections, conn)
			defer conn.Close()
		}
	}
	client := sshTestClient(t, a, b)
	if extra, err := client.Dial("tcp", listener.Addr().String()); err == nil {
		extra.Close()
		t.Fatal("global channel cap not enforced")
	}
	connections[0].Close()
	await(t, func() bool { return b.Node.host.(*testHost).ssh.ActiveChannels() == maxSSHChannels-1 })
	if replacement, err := client.Dial("tcp", listener.Addr().String()); err != nil {
		t.Fatal(err)
	} else {
		replacement.Close()
	}
	mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
	await(t, func() bool { return b.Node.host.(*testHost).ssh.ActiveChannels() == 0 })
}

func TestSSHInfoIdentityMismatch(t *testing.T) {
	a, b := sshTestNodes(t)
	r, err := b.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		key, _ := sshPublicKey(a.Node.identity.Leaf.RawSubjectPublicKeyInfo)
		writeJSON(w, SSHInfo{HostKey: string(ssh.MarshalAuthorizedKey(key))})
	})}
	t.Cleanup(func() { server.Close() })
	go server.Serve(tls.NewListener(listener, r.serverTLS()))
	b.backend.network.mu.Lock()
	b.backend.network.addresses[b.backend.id] = listener.Addr().String()
	b.backend.network.mu.Unlock()
	err = controlCall(t, a, controlRequest{Op: "ssh_info", InstanceID: b.Node.id}, nil)
	if err == nil {
		t.Fatal("mismatched SSH info accepted")
	}
	if !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("identity mismatch error unclear: %v", err)
	}
}

// A host without SSH execution, as Windows helpers before 0.2.1 are, answers 501
// to both routes. A controller names that, and not a lost pairing or an outage.
func TestSSHUnsupportedByOlderHost(t *testing.T) {
	a, b := sshTestNodes(t)
	r, err := b.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "SSH execution is unavailable on this host's operating system", http.StatusNotImplemented)
	})}
	t.Cleanup(func() { server.Close() })
	go server.Serve(tls.NewListener(listener, r.serverTLS()))
	b.backend.network.mu.Lock()
	b.backend.network.addresses[b.backend.id] = listener.Addr().String()
	b.backend.network.mu.Unlock()
	if _, err := a.Node.SSHInfo(b.Node.id); !errors.Is(err, ErrSSHUnsupported) {
		t.Fatalf("SSH info: %v", err)
	}
	if conn, err := a.Node.DialSSH(b.Node.id); !errors.Is(err, ErrSSHUnsupported) {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("SSH dial: %v", err)
	}
}

// Invoked only as a test-binary child by OpenSSH's ProxyCommand. No executable
// flag/environment hook enables the fake network in production.
func TestSSHProxyChild(t *testing.T) {
	if os.Getenv("NOLI_TEST_SSH_PROXY") != "1" {
		return
	}
	conn, err := net.Dial("unix", os.Getenv("NOLI_TEST_SSH_CONTROL"))
	if err != nil {
		os.Exit(2)
	}
	defer conn.Close()
	if writeJSON(conn, controlRequest{Op: "ssh_dial", InstanceID: os.Getenv("NOLI_TEST_SSH_INSTANCE")}) != nil {
		os.Exit(3)
	}
	reader := bufio.NewReader(conn)
	line, err := readLine(reader, maxControlLine)
	if err != nil || !bytes.Equal(line, []byte("{\"ok\":true,\"value\":null}\n")) {
		os.Exit(4)
	}
	go func() { io.Copy(conn, os.Stdin) }()
	io.Copy(os.Stdout, reader)
	os.Exit(0)
}
