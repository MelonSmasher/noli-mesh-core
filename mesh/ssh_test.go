//go:build unix

package mesh

import (
	"bytes"
	"context"
	"io"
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

func TestSSHUnixSocketForwarding(t *testing.T) {
	a, b := sshTestNodes(t)
	client := sshTestClient(t, a, b)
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
