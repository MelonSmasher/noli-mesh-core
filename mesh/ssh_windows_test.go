//go:build windows

package mesh

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"

	"github.com/MelonSmasher/noli-mesh-core/internal/winsec/winsectest"
)

const sshTestSleep = "ping -n 120 127.0.0.1 >nul"

// The SSH tests need a process the helper would run in. Windows CI is elevated,
// where they skip, so this runs them all in one that isn't.
func TestStandardUserSSH(t *testing.T) {
	if !privilegedProcess() {
		t.Skip("not elevated: the SSH tests run directly")
	}
	winsectest.RunAsStandardUser(t, "^TestSSH", standardUserRun)
}

// sshHomeFolder is where Windows' OpenSSH finds "~".
func sshHomeFolder() (string, error) {
	return windows.GetCurrentProcessToken().GetUserProfileDirectory()
}

func sshTestSession(t *testing.T, client *ssh.Client) *ssh.Session {
	t.Helper()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func TestSSHExec(t *testing.T) {
	t.Setenv("NOLI_TEST_HELPER_SECRET", "leaked")
	a, b := sshTestNodes(t)
	client := sshTestClient(t, a, b)
	session := sshTestSession(t, client)
	if session.Setenv("PATH", `C:\not-a-path`) == nil {
		t.Fatal("PATH accepted")
	}
	if err := session.Setenv("LC_ALL", "C"); err != nil {
		t.Fatal(err)
	}
	var output, errors bytes.Buffer
	session.Stdout, session.Stderr = &output, &errors
	session.Stdin = strings.NewReader("stdin reached EOF\r\n")
	err := session.Run(`findstr "^" & echo %LC_ALL%& (echo separate stderr)1>&2& exit 23`)
	exit, ok := err.(*ssh.ExitError)
	if !ok || exit.ExitStatus() != 23 || output.String() != "stdin reached EOF\r\nC\r\n" || errors.String() != "separate stderr\r\n" {
		t.Fatalf("exec/EOF/status mismatch: %v stdout=%q stderr=%q", err, output.String(), errors.String())
	}

	// The environment is the user's own, not the helper's.
	listing, err := sshTestSession(t, client).Output("set")
	if err != nil || bytes.Contains(listing, []byte("leaked")) || !bytes.Contains(listing, []byte("USERPROFILE=")) || !bytes.Contains(listing, []byte("SystemRoot=")) {
		t.Fatalf("session environment: %v\n%s", err, listing)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	folder, err := sshTestSession(t, client).Output("cd")
	if err != nil || !strings.EqualFold(strings.TrimSpace(string(folder)), home) {
		t.Fatalf("session folder %q, want %q: %v", folder, home, err)
	}
	// Quotes in a command reach the program it names.
	quoted, err := sshTestSession(t, client).Output(`"%SystemRoot%\System32\cmd.exe" /c echo "a  b" c`)
	if err != nil || strings.TrimSpace(string(quoted)) != `"a  b" c` {
		t.Fatalf("quoted command: %q %v", quoted, err)
	}

	stopped := sshTestSession(t, client)
	if err := stopped.Start(sshTestSleep); err != nil {
		t.Fatal(err)
	}
	if err := stopped.Signal(ssh.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if exit, ok := stopped.Wait().(*ssh.ExitError); !ok || exit.Signal() != "TERM" {
		t.Fatalf("terminated session: %v", exit)
	}
}

// sshTestTree starts a session whose program starts a detached grandchild, and
// returns that grandchild. With linger the program then waits for ever.
func sshTestTree(t *testing.T, session *ssh.Session, linger bool) windows.Handle {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(privateTemp(t), "grandchild.pid")
	mode := "exit"
	if linger {
		mode = "linger"
	}
	if err := session.Start(`set "NOLI_TEST_SSH_TREE=` + pidFile + `"&& "` + binary + `" -test.run=TestSSHTreeChild ` + mode); err != nil {
		t.Fatal(err)
	}
	var process windows.Handle
	deadline := time.Now().Add(20 * time.Second)
	for process == 0 {
		if data, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(string(data)); err == nil {
				if process, err = windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid)); err != nil {
					// It may be gone already when the program doesn't linger.
					if !linger {
						return 0
					}
					t.Fatalf("grandchild: %v", err)
				}
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the session's program did not start its child")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Cleanup(func() { windows.CloseHandle(process) })
	return process
}

func assertEnded(t *testing.T, process windows.Handle) {
	t.Helper()
	if process == 0 {
		return
	}
	if event, err := windows.WaitForSingleObject(process, 10_000); err != nil || event != windows.WAIT_OBJECT_0 {
		t.Fatalf("a session process outlived its session: %d %v", event, err)
	}
}

// TestSSHTreeChild is the session program sshTestTree runs.
func TestSSHTreeChild(t *testing.T) {
	path := os.Getenv("NOLI_TEST_SSH_TREE")
	if path == "" {
		return
	}
	ping := func(flags uint32) *exec.Cmd {
		child := exec.Command("ping", "-n", "120", "127.0.0.1")
		child.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP | flags}
		return child
	}
	if escaped := ping(windows.CREATE_BREAKAWAY_FROM_JOB); escaped.Start() == nil {
		escaped.Process.Kill()
		os.Exit(2)
	}
	child := ping(0)
	if child.Start() != nil || os.WriteFile(path+".tmp", []byte(strconv.Itoa(child.Process.Pid)), 0600) != nil || os.Rename(path+".tmp", path) != nil {
		os.Exit(3)
	}
	if os.Args[len(os.Args)-1] == "linger" {
		time.Sleep(2 * time.Minute)
	}
	os.Exit(0)
}

func TestSSHSessionLeavesNoProcess(t *testing.T) {
	for _, operation := range []string{"exit", "revoke", "set_role", "forget", "disconnect", "close-channel"} {
		t.Run(operation, func(t *testing.T) {
			a, b := sshTestNodes(t)
			session := sshTestSession(t, sshTestClient(t, a, b))
			grandchild := sshTestTree(t, session, operation != "exit")
			switch operation {
			case "exit":
				if err := session.Wait(); err != nil {
					t.Fatal(err)
				}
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
			assertEnded(t, grandchild)
			if operation == "set_role" {
				if conn, err := a.Node.DialSSH(b.Node.id); err != ErrSSHNotGranted {
					if conn != nil {
						conn.Close()
					}
					t.Fatalf("chat-only SSH: %v", err)
				}
			}
		})
	}
}

func TestSSHBackpressure(t *testing.T) {
	a, b := sshTestNodes(t)
	client := sshTestClient(t, a, b)
	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(requests)
	if ok, err := channel.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"for /l %i in (0,0,1) do @echo y"})); err != nil || !ok {
		t.Fatal("cannot start backpressure process")
	}
	time.Sleep(200 * time.Millisecond)
	mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
	await(t, func() bool { return b.Node.host.(*testHost).ssh.ActiveChannels() == 0 })
}

var terminalSequence = regexp.MustCompile("\x1b\\[[0-9;:<=>?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)")

// terminalScreen collects a pseudo console's output without its control
// sequences.
type terminalScreen struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (s *terminalScreen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.text.Write(p)
}

func (s *terminalScreen) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return terminalSequence.ReplaceAllString(s.text.String(), "")
}

// await waits for text, calling retry each second.
func (s *terminalScreen) await(t *testing.T, text string, retry func()) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for next := time.Now().Add(time.Second); !strings.Contains(s.String(), text); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the terminal never showed %q:\n%q", text, s.String())
		}
		if retry != nil && time.Now().After(next) {
			next = time.Now().Add(time.Second)
			retry()
		}
	}
}

func TestSSHTerminal(t *testing.T) {
	a, b := sshTestNodes(t)
	client := sshTestClient(t, a, b)
	session := sshTestSession(t, client)
	if err := session.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		t.Fatal(err)
	}
	if err := session.WindowChange(41, 113); err != nil {
		t.Fatal(err)
	}
	screen := &terminalScreen{}
	session.Stdout = screen
	err := session.Run("mode con & echo [zażółć-日本]& exit 7")
	exit, ok := err.(*ssh.ExitError)
	text := screen.String()
	if !ok || exit.ExitStatus() != 7 || !regexp.MustCompile(`\b41\b`).MatchString(text) || !regexp.MustCompile(`\b113\b`).MatchString(text) || !strings.Contains(text, "[zażółć-日本]") {
		t.Fatalf("terminal: %v %q", err, text)
	}

	// 0x0 is what a client without a terminal of its own asks for.
	unsized := sshTestSession(t, client)
	if err := unsized.RequestPty("dumb", 0, 0, nil); err != nil {
		t.Fatal(err)
	}
	if output, err := unsized.Output("echo unsized"); err != nil || !bytes.Contains(output, []byte("unsized")) {
		t.Fatalf("unsized terminal: %q %v", output, err)
	}
}

func TestSSHInteractiveTerminal(t *testing.T) {
	a, b := sshTestNodes(t)
	session := sshTestSession(t, sshTestClient(t, a, b))
	if err := session.RequestPty("xterm-256color", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	screen := &terminalScreen{}
	session.Stdout = screen
	keys, err := session.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	enter := func(line string) {
		if _, err := io.WriteString(keys, line+"\r"); err != nil {
			t.Fatal(err)
		}
	}
	// Shown only once the shell has read and expanded what was typed.
	enter("set A=zażółć")
	enter("echo got-%A%")
	screen.await(t, "got-zażółć", nil)

	if err := session.WindowChange(37, 101); err != nil {
		t.Fatal(err)
	}
	screen.await(t, "101", func() { enter("mode con") })

	enter("ping -n 100 127.0.0.1")
	screen.await(t, "TTL=", nil)
	if _, err := io.WriteString(keys, "\x03"); err != nil {
		t.Fatal(err)
	}
	enter("echo after-%A%")
	screen.await(t, "after-zażółć", nil)

	enter("exit 9")
	finished := make(chan error, 1)
	go func() { finished <- session.Wait() }()
	select {
	case err := <-finished:
		if exit, ok := err.(*ssh.ExitError); !ok || exit.ExitStatus() != 9 {
			t.Fatalf("shell exit: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the shell's exit did not end the session")
	}
}

func TestSSHFileTransfer(t *testing.T) {
	a, b := sshTestNodes(t)
	client, err := sftp.NewClient(sshTestClient(t, a, b))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	folder, err := client.Getwd()
	if err != nil || !strings.EqualFold(folder, "/"+filepath.ToSlash(home)) {
		t.Fatalf("SFTP starts in %q, want the home folder %q: %v", folder, home, err)
	}
	dir := privateTemp(t)
	// The three ways clients write a drive's path.
	for index, name := range []string{"/" + filepath.ToSlash(dir) + "/a", filepath.ToSlash(dir) + "/b", dir + `\c`} {
		payload := []byte("payload " + strconv.Itoa(index))
		file, err := client.Create(name)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		if _, err := file.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if data, err := os.ReadFile(filepath.Join(dir, string("abc"[index]))); err != nil || !bytes.Equal(data, payload) {
			t.Fatalf("%s: %q %v", name, data, err)
		}
		if _, err := client.Stat(name); err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
	}
	if err := client.PosixRename(filepath.ToSlash(dir)+"/a", filepath.ToSlash(dir)+"/b"); err != nil {
		t.Fatalf("rename over a file: %v", err)
	}
	entries, err := client.ReadDir(filepath.ToSlash(dir))
	if err != nil || len(entries) != 2 {
		t.Fatalf("listing: %v %v", entries, err)
	}
	if err := client.Remove("/" + filepath.ToSlash(dir) + "/c"); err != nil {
		t.Fatal(err)
	}
}

func TestSSHUnixSocketForwardingIsRefused(t *testing.T) {
	a, b := sshTestNodes(t)
	client := sshTestClient(t, a, b)
	channel, _, err := client.OpenChannel("direct-streamlocal@openssh.com", ssh.Marshal(struct {
		Path, Reserved string
		Port           uint32
	}{b.control, "", 0}))
	if err == nil {
		channel.Close()
		t.Fatal("Unix socket forwarding accepted")
	}
}

// Windows' own OpenSSH clients, through a configuration laid out as Noli writes
// its own (apps/server/src/mesh/MeshSsh.ts): an Include from "~" with a wildcard,
// a quoted ProxyCommand they start without a shell, and options 8.1 doesn't know.
func TestSSHOpenSSHClients(t *testing.T) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	a, b := sshTestNodes(t)
	var info SSHInfo
	mustControl(t, a, controlRequest{Op: "ssh_info", InstanceID: b.Node.id}, &info)
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// In the home folder, for the paths from "~"; never in the user's own .ssh.
	home, err := sshHomeFolder()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(home, "noli-mesh-ssh-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	tilde := "~/" + filepath.Base(dir)
	config, managed := filepath.Join(dir, "config"), filepath.Join(dir, "one-home")
	if err := privateDir(managed); err != nil {
		t.Fatal(err)
	}
	for path, lines := range map[string][]string{
		config: {
			"Host noli-*",
			`    Include "` + tilde + `/*/hosts.conf"`,
			"Host *",
			"  StrictHostKeyChecking no",
			"  RemoteCommand not-this",
			"  User not-this",
		},
		filepath.Join(managed, "known_hosts"): {"noli-0123 " + info.HostKey},
		filepath.Join(managed, "hosts.conf"): {
			"Host noli-smoke",
			"    IgnoreUnknown *",
			"    HostName noli-0123",
			"    User noli",
			"    Port 22",
			`    ProxyCommand "` + binary + `" "-test.run=TestSSHProxyChild"`,
			"    ProxyJump none",
			"    HostKeyAlias noli-0123",
			"    HostKeyAlgorithms ssh-ed25519",
			"    StrictHostKeyChecking yes",
			`    UserKnownHostsFile "` + tilde + `/one-home/known_hosts"`,
			"    GlobalKnownHostsFile /dev/null",
			"    KnownHostsCommand none",
			"    VerifyHostKeyDNS no",
			"    CheckHostIP no",
			"    UpdateHostKeys no",
			"    CanonicalizeHostname no",
			"    BatchMode yes",
			"    PreferredAuthentications none",
			"    PubkeyAuthentication no",
			"    PasswordAuthentication no",
			"    KbdInteractiveAuthentication no",
			"    GSSAPIAuthentication no",
			"    HostbasedAuthentication no",
			"    IdentityAgent none",
			"    IdentityFile none",
			"    IdentitiesOnly yes",
			"    ForwardAgent no",
			"    ForwardX11 no",
			"    PermitLocalCommand no",
			"    LocalCommand none",
			"    RemoteCommand none",
			"    RequestTTY no",
			"    ControlMaster no",
			"    ControlPath none",
			"    ControlPersist no",
			"    ConnectTimeout 30",
		},
	} {
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(program, stdin string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, filepath.Join(system, "OpenSSH", program), append([]string{"-F", config}, args...)...)
		command.Env = append(os.Environ(), "NOLI_TEST_SSH_PROXY=1", "NOLI_TEST_SSH_CONTROL="+a.control, "NOLI_TEST_SSH_INSTANCE="+b.Node.id)
		command.Stdin = strings.NewReader(stdin)
		return command.CombinedOutput()
	}
	output, err := run("ssh.exe", "stdin-ok\r\n", "noli-smoke", `findstr "^" & echo command-ok& exit 7`)
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 7 || !bytes.Contains(output, []byte("stdin-ok\r\ncommand-ok")) {
		t.Fatalf("OpenSSH exec: %q %v", output, err)
	}
	output, err = run("ssh.exe", "", "-tt", "noli-smoke", "echo terminal-ok")
	if err != nil || !bytes.Contains(output, []byte("terminal-ok")) {
		t.Fatalf("OpenSSH terminal: %q %v", output, err)
	}
	local := filepath.Join(dir, "local")
	payload := []byte("real OpenSSH payload\n")
	if err := os.WriteFile(local, payload, 0600); err != nil {
		t.Fatal(err)
	}
	remote := func(name string) string { return filepath.ToSlash(filepath.Join(dir, name)) }
	if output, err = run("sftp.exe", "put "+remote("local")+" "+remote("sent")+"\nget /"+remote("sent")+" "+remote("back")+"\n", "-b", "-", "noli-smoke"); err != nil {
		t.Fatalf("OpenSSH SFTP: %q %v", output, err)
	}
	if output, err = run("scp.exe", "", local, "noli-smoke:"+remote("copied")); err != nil {
		t.Fatalf("OpenSSH scp: %q %v", output, err)
	}
	for _, name := range []string{"sent", "back", "copied"} {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(data, payload) {
			t.Fatalf("%s: %q %v", name, data, err)
		}
	}
	listener := sshEchoListener(t, "tcp", "127.0.0.1:0")
	if output, err = run("ssh.exe", "forward-ok\n", "-W", listener.Addr().String(), "noli-smoke"); err != nil || !bytes.Contains(output, []byte("forward-ok\n")) {
		t.Fatalf("OpenSSH forwarding: %q %v", output, err)
	}
	mustControl(t, b, controlRequest{Op: "revoke", ControllerID: a.Node.id}, nil)
	if output, err = run("ssh.exe", "", "noli-smoke", "exit 0"); err == nil {
		t.Fatalf("OpenSSH revoked access accepted: %q", output)
	}
}
