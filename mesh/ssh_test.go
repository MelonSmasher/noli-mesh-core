//go:build unix

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func sshTestNodes(t *testing.T) (*testNode, *testNode) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("SSH intentionally refuses root-run helpers")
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

func TestSSHExecLifecycle(t *testing.T) {
	a, b := sshTestNodes(t)
	client := sshTestClient(t, a, b)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if session.Setenv("LD_PRELOAD", "/not-a-library") == nil {
		t.Fatal("loader env accepted")
	}
	if err := session.Setenv("LC_ALL", "C"); err != nil {
		t.Fatal(err)
	}
	var output, errors bytes.Buffer
	session.Stdout, session.Stderr = &output, &errors
	session.Stdin = strings.NewReader("stdin reached EOF\n")
	err = session.Run("cat; printf '%s' \"$LC_ALL\"; printf 'separate stderr' >&2; exit 23")
	exit, ok := err.(*ssh.ExitError)
	if !ok || exit.ExitStatus() != 23 || output.String() != "stdin reached EOF\nC" || errors.String() != "separate stderr" {
		t.Fatalf("exec/EOF/status mismatch: %v stdout=%q stderr=%q", err, output.String(), errors.String())
	}
	for _, operation := range []string{"revoke", "set_role", "forget", "disconnect", "close-channel"} {
		t.Run(operation, func(t *testing.T) {
			a, b := sshTestNodes(t)
			client := sshTestClient(t, a, b)
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			pidFile := filepath.Join(privateTemp(t), "child.pid")
			if err := session.Start("sleep 120 & child=$!; printf '%s' \"$child\" > " + sshTestQuote(pidFile) + "; wait"); err != nil {
				t.Fatal(err)
			}
			var pid int
			await(t, func() bool {
				data, err := os.ReadFile(pidFile)
				if err != nil {
					return false
				}
				pid, err = strconv.Atoi(string(data))
				return err == nil
			})
			if err := syscall.Kill(pid, 0); err != nil {
				t.Fatal("child was not running")
			}
			switch operation {
			case "revoke":
				mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
			case "set_role":
				mustControl(t, b, controlRequest{Op: "set_role", ControllerID: a.Node.id, Role: RoleControlNoSSH}, nil)
			case "forget":
				mustControl(t, a, controlRequest{Op: "forget", InstanceID: b.Node.id}, nil)
			case "disconnect":
				mustControl(t, a, controlRequest{Op: "disconnect"}, nil)
			case "close-channel":
				session.Close()
			}
			await(t, func() bool { return syscall.Kill(pid, 0) == syscall.ESRCH })
		})
	}
}

func TestSSHPTYResizeAndShell(t *testing.T) {
	a, b := sshTestNodes(t)
	client := sshTestClient(t, a, b)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{ssh.ECHO: 0, ssh.ICANON: 1}); err != nil {
		t.Fatal(err)
	}
	if err := session.WindowChange(41, 113); err != nil {
		t.Fatal(err)
	}
	output, err := session.CombinedOutput("stty size; test -t 0 && test -t 1; printf 'pty-ready'")
	if err != nil || !bytes.Contains(output, []byte("41 113")) || !bytes.Contains(output, []byte("pty-ready")) {
		t.Fatalf("PTY: %q %v", output, err)
	}
	shell, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer shell.Close()
	var text bytes.Buffer
	shell.Stdout = &text
	shell.Stdin = strings.NewReader("printf 'shell-ready\\n'\nexit\n")
	if err := shell.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := shell.Wait(); err != nil || !strings.Contains(text.String(), "shell-ready") {
		t.Fatalf("shell: %q %v", text.String(), err)
	}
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
	private := privateTemp(t)
	path := filepath.Join(private, "editor.sock")
	sshEchoListener(t, "unix", path)
	ch, requests, err := client.OpenChannel("direct-streamlocal@openssh.com", ssh.Marshal(struct {
		Path, Reserved string
		Port           uint32
	}{path, "", 0}))
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(requests)
	defer ch.Close()
	if _, err := ch.Write([]byte("socket")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 6)
	if _, err := io.ReadFull(ch, got); err != nil || string(got) != "socket" {
		t.Fatalf("Unix forwarding: %s %v", got, err)
	}
	if err := os.Chmod(private, 0755); err != nil {
		t.Fatal(err)
	}
	if forbidden, _, err := client.OpenChannel("direct-streamlocal@openssh.com", ssh.Marshal(struct {
		Path, Reserved string
		Port           uint32
	}{path, "", 0})); err == nil {
		forbidden.Close()
		t.Fatal("nonprivate socket accepted")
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
		if err := session.Start("sleep 120"); err != nil {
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

func TestSSHDetachedDescriptorDrainAndBackpressure(t *testing.T) {
	a, b := sshTestNodes(t)
	client := sshTestClient(t, a, b)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	pidFile := filepath.Join(privateTemp(t), "daemon.pid")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := "NOLI_TEST_SSH_DETACH=" + sshTestQuote(pidFile) + " " + sshTestQuote(binary) + " -test.run='^TestSSHDetachedChild$'"
	finished := make(chan error, 1)
	go func() { finished <- session.Run(command) }()
	var pid int
	await(t, func() bool {
		data, err := os.ReadFile(pidFile)
		if err != nil {
			return false
		}
		pid, err = strconv.Atoi(string(data))
		return err == nil
	})
	defer syscall.Kill(pid, syscall.SIGKILL)
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("detached inherited stdout retained session")
	}
	if syscall.Kill(pid, 0) != nil {
		t.Fatal("intentionally detached daemon was killed")
	}
	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(requests)
	if ok, err := channel.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"yes"})); err != nil || !ok {
		t.Fatal("cannot start backpressure process")
	}
	time.Sleep(100 * time.Millisecond)
	mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
	await(t, func() bool { return b.Node.host.(*testHost).ssh.ActiveChannels() == 0 })
}

func TestSSHDetachedChild(t *testing.T) {
	path := os.Getenv("NOLI_TEST_SSH_DETACH")
	if path == "" {
		return
	}
	child := exec.Command("/bin/sleep", "120")
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if child.Start() != nil {
		os.Exit(2)
	}
	if os.WriteFile(path, []byte(strconv.Itoa(child.Process.Pid)), 0600) != nil {
		os.Exit(3)
	}
	child.Process.Release()
	os.Exit(0)
}

func sshTestQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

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

func TestSSHOpenSSH(t *testing.T) {
	for _, program := range []string{"ssh", "sftp"} {
		if _, err := exec.LookPath(program); err != nil {
			t.Fatalf("required OpenSSH client %s unavailable", program)
		}
	}
	a, b := sshTestNodes(t)
	var info SSHInfo
	mustControl(t, a, controlRequest{Op: "ssh_info", InstanceID: b.Node.id}, &info)
	dir := privateTemp(t)
	known := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(known, []byte("noli-smoke "+info.HostKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	proxy := "env NOLI_TEST_SSH_PROXY=1 NOLI_TEST_SSH_CONTROL=" + sshTestQuote(a.control) + " NOLI_TEST_SSH_INSTANCE=" + sshTestQuote(b.Node.id) + " " + sshTestQuote(binary) + " -test.run='^TestSSHProxyChild$'"
	options := []string{"-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + known, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ProxyCommand=" + proxy, "-o", "User=noli", "-o", "ConnectTimeout=10"}
	run := func(program string, args []string, stdin string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, program, append(append([]string{}, options...), args...)...)
		command.Stdin = strings.NewReader(stdin)
		return command.CombinedOutput()
	}
	output, err := run("ssh", []string{"noli-smoke", "cat; printf command-ok; exit 7"}, "stdin-ok\n")
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 7 || !bytes.Contains(output, []byte("stdin-ok\ncommand-ok")) {
		t.Fatalf("OpenSSH exec: %q %v", output, err)
	}
	output, err = run("ssh", []string{"-tt", "noli-smoke", "test -t 0 && printf pty-ok"}, "")
	if err != nil || !bytes.Contains(output, []byte("pty-ok")) {
		t.Fatalf("OpenSSH PTY: %q %v", output, err)
	}
	local, remote, download := filepath.Join(dir, "upload"), filepath.Join(dir, "remote"), filepath.Join(dir, "download")
	if err := os.WriteFile(local, []byte("real OpenSSH SFTP payload\n"), 0600); err != nil {
		t.Fatal(err)
	}
	output, err = run("sftp", []string{"-b", "-", "noli-smoke"}, "put "+local+" "+remote+"\nget "+remote+" "+download+"\n")
	if err != nil {
		t.Fatalf("OpenSSH SFTP: %q %v", output, err)
	}
	data, err := os.ReadFile(download)
	if err != nil || string(data) != "real OpenSSH SFTP payload\n" {
		t.Fatalf("OpenSSH file roundtrip failed: %v", err)
	}
	listener := sshEchoListener(t, "tcp", "127.0.0.1:0")
	output, err = run("ssh", []string{"-W", listener.Addr().String(), "noli-smoke"}, "forward-ok\n")
	if err != nil || string(output) != "forward-ok\n" {
		t.Fatalf("OpenSSH forwarding: %q %v", output, err)
	}
	output, err = run("ssh", []string{"-W", "192.0.2.1:22", "noli-smoke"}, "")
	if err == nil {
		t.Fatalf("OpenSSH external forwarding accepted: %q", output)
	}
	mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
	if output, err = run("ssh", []string{"noli-smoke", "true"}, ""); err == nil {
		t.Fatalf("OpenSSH revoked access accepted: %q", output)
	}
}
