//go:build unix

package sshhost

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type sshPTYRequest struct {
	Term                         string
	Columns, Rows, Width, Height uint32
	Modes                        string
}

type sshWindow struct{ Columns, Rows, Width, Height uint32 }

type sshProcess struct {
	cmd      *exec.Cmd
	terminal *os.File
	input    io.Closer
	outputs  []io.Closer
	mu       sync.Mutex
	reaped   bool
	done     chan error
}

func sshEnvironmentAllowed(name, value string) bool {
	if len(value) > 4096 || strings.ContainsRune(value, 0) {
		return false
	}
	switch name {
	case "TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE", "LC_COLLATE", "LC_MESSAGES", "LC_MONETARY", "LC_NUMERIC", "LC_TIME":
		return true
	default:
		return false
	}
}

func sshEnvironment(requested map[string]string) []string {
	// Do not leak the helper's credentials or loader configuration to children.
	keys := []string{"HOME", "USER", "LOGNAME", "SHELL", "PATH", "TMPDIR", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "WAYLAND_DISPLAY", "LANG", "LC_ALL", "LC_CTYPE", "LC_COLLATE", "LC_MESSAGES", "LC_MONETARY", "LC_NUMERIC", "LC_TIME"}
	result := make([]string, 0, len(keys)+len(requested))
	for _, name := range keys {
		if _, overridden := requested[name]; overridden {
			continue
		}
		if value, exists := os.LookupEnv(name); exists {
			result = append(result, name+"="+value)
		}
	}
	for name, value := range requested {
		result = append(result, name+"="+value)
	}
	return result
}

func sshTerminalSize(window sshWindow) (*pty.Winsize, bool) {
	if window.Columns > 65535 || window.Rows > 65535 || window.Width > 65535 || window.Height > 65535 {
		return nil, false
	}
	return &pty.Winsize{Cols: uint16(window.Columns), Rows: uint16(window.Rows), X: uint16(window.Width), Y: uint16(window.Height)}, true
}

func sshTerminalModes(encoded string) (ssh.TerminalModes, error) {
	modes := ssh.TerminalModes{}
	data := []byte(encoded)
	for len(data) > 0 {
		opcode := data[0]
		data = data[1:]
		if opcode == 0 {
			if len(data) != 0 {
				return nil, errors.New("invalid terminal modes")
			}
			return modes, nil
		}
		if opcode >= 160 { // RFC 4254: stop at an unknown extension opcode.
			return modes, nil
		}
		if len(data) < 4 {
			return nil, errors.New("invalid terminal modes")
		}
		modes[opcode] = binary.BigEndian.Uint32(data[:4])
		data = data[4:]
	}
	return nil, errors.New("unterminated terminal modes")
}

func startSSHProcess(channel ssh.Channel, command string, shellRequest bool, terminal *sshPTYRequest, env map[string]string) (*sshProcess, error) {
	shell := os.Getenv("SHELL")
	if !filepath.IsAbs(shell) {
		shell = "/bin/sh"
	}
	cmd := exec.Command(shell, "-c", command)
	if shellRequest {
		cmd = exec.Command(shell, "-l")
	}
	cmd.Env = sshEnvironment(env)
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	cmd.Dir = home
	process := &sshProcess{cmd: cmd, done: make(chan error, 1)}
	var output sync.WaitGroup
	var inputReader io.Reader = channel
	if terminal != nil {
		master, slave, err := pty.Open()
		if err != nil {
			return nil, err
		}
		defer slave.Close()
		size, _ := sshTerminalSize(sshWindow{terminal.Columns, terminal.Rows, terminal.Width, terminal.Height})
		modes, err := sshTerminalModes(terminal.Modes)
		if err == nil {
			err = pty.Setsize(master, size)
		}
		if err == nil {
			err = setSSHTerminalModes(slave, modes)
		}
		if err == nil {
			var pollable *os.File
			pollable, err = pollableSSHMaster(master)
			if err == nil {
				master = pollable
			}
		}
		if err != nil {
			master.Close()
			return nil, err
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		if err := cmd.Start(); err != nil {
			master.Close()
			return nil, err
		}
		process.terminal, process.input = master, master
		process.outputs = []io.Closer{master}
		output.Add(1)
		go func() { defer output.Done(); io.Copy(channel, master) }()
		go func() {
			_, err := io.Copy(master, inputReader)
			if err == nil {
				// PTYs cannot be half-closed. In canonical mode, VEOF flushes a
				// partial line then delivers EOF; raw-mode programs own EOF policy.
				writeSSHTerminalEOF(master)
			}
		}()
	} else {
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		stdout, stdoutWriter, err := os.Pipe()
		if err != nil {
			stdin.Close()
			return nil, err
		}
		stderr, stderrWriter, err := os.Pipe()
		if err != nil {
			stdin.Close()
			stdout.Close()
			stdoutWriter.Close()
			return nil, err
		}
		cmd.Stdout, cmd.Stderr = stdoutWriter, stderrWriter
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		err = cmd.Start()
		stdoutWriter.Close()
		stderrWriter.Close()
		if err != nil {
			stdin.Close()
			stdout.Close()
			stderr.Close()
			return nil, err
		}
		process.input = stdin
		process.outputs = []io.Closer{stdout, stderr}
		output.Add(2)
		go func() { defer output.Done(); defer stdout.Close(); io.Copy(channel, stdout) }()
		go func() { defer output.Done(); defer stderr.Close(); io.Copy(channel.Stderr(), stderr) }()
		go func() { defer stdin.Close(); io.Copy(stdin, inputReader) }()
	}
	go func() {
		// Keep the leader unreaped (and its PID reserved) until group cleanup.
		// stop and signal share this lock, so no kill can target a reused PID.
		waitSSHProcessExit(cmd.Process.Pid)
		process.mu.Lock()
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		err := cmd.Wait()
		process.reaped = true
		process.mu.Unlock()
		drained := make(chan struct{})
		go func() { output.Wait(); close(drained) }()
		select {
		case <-drained:
		case <-time.After(2 * time.Second):
			// A detached daemon retaining inherited output must not retain this
			// SSH session forever. Close only descriptors owned by the session.
			for _, stream := range process.outputs {
				stream.Close()
			}
			select {
			case <-drained:
			case <-time.After(time.Second):
				channel.Close() // Also interrupt SSH output-window backpressure.
				<-drained
			}
		}
		if process.terminal != nil {
			process.terminal.Close()
		}
		process.done <- err
	}()
	return process, nil
}

func (p *sshProcess) stop() {
	p.signal(syscall.SIGKILL)
	p.input.Close()
	for _, stream := range p.outputs {
		stream.Close()
	}
}

func (p *sshProcess) signal(signal syscall.Signal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.reaped {
		return os.ErrProcessDone
	}
	return syscall.Kill(-p.cmd.Process.Pid, signal)
}

func sshExit(channel ssh.Channel, err error) {
	status := uint32(0)
	if err != nil {
		status = 1
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			if state, ok := exit.Sys().(syscall.WaitStatus); ok && state.Signaled() {
				name := sshSignalName(state.Signal())
				channel.SendRequest("exit-signal", false, ssh.Marshal(struct {
					Signal            string
					CoreDumped        bool
					Message, Language string
				}{name, state.CoreDump(), "", ""}))
				return
			}
			if code := exit.ExitCode(); code >= 0 {
				status = uint32(code)
			}
		}
	}
	channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
}

var sshSignals = map[string]syscall.Signal{
	"ABRT": syscall.SIGABRT, "ALRM": syscall.SIGALRM, "FPE": syscall.SIGFPE,
	"HUP": syscall.SIGHUP, "ILL": syscall.SIGILL, "INT": syscall.SIGINT,
	"KILL": syscall.SIGKILL, "PIPE": syscall.SIGPIPE, "QUIT": syscall.SIGQUIT,
	"SEGV": syscall.SIGSEGV, "TERM": syscall.SIGTERM, "USR1": syscall.SIGUSR1, "USR2": syscall.SIGUSR2,
}

func sshSignalName(signal syscall.Signal) string {
	for name, value := range sshSignals {
		if value == signal {
			return name
		}
	}
	return "TERM"
}

func serveSSHSession(ctx context.Context, incoming ssh.NewChannel) {
	if len(incoming.ExtraData()) != 0 {
		incoming.Reject(ssh.Prohibited, "invalid session")
		return
	}
	channel, requests, err := incoming.Accept()
	if err != nil {
		return
	}
	defer channel.Close()
	timer := time.NewTimer(sshSetupTimeout)
	defer timer.Stop()
	var terminal *sshPTYRequest
	env := map[string]string{}
	var process *sshProcess
	var done <-chan error
	var subsystem *sftp.Server
	defer func() {
		channel.Close()
		if process != nil {
			process.stop()
			<-process.done
		}
		if subsystem != nil {
			subsystem.Close()
			if done != nil {
				<-done
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case err := <-done:
			process = nil
			done = nil
			sshExit(channel, err)
			channel.CloseWrite()
			return
		case request, open := <-requests:
			if !open {
				return
			}
			accepted := false
			started := done != nil
			switch request.Type {
			case "env":
				var value struct{ Name, Value string }
				if !started && ssh.Unmarshal(request.Payload, &value) == nil && sshEnvironmentAllowed(value.Name, value.Value) {
					env[value.Name] = value.Value
					accepted = true
				}
			case "pty-req":
				var value sshPTYRequest
				if !started && terminal == nil && ssh.Unmarshal(request.Payload, &value) == nil && sshEnvironmentAllowed("TERM", value.Term) {
					_, sizeOK := sshTerminalSize(sshWindow{value.Columns, value.Rows, value.Width, value.Height})
					_, modeErr := sshTerminalModes(value.Modes)
					if sizeOK && modeErr == nil {
						terminal = &value
						env["TERM"] = value.Term
						accepted = true
					}
				}
			case "window-change":
				var value sshWindow
				if terminal != nil && ssh.Unmarshal(request.Payload, &value) == nil {
					if size, valid := sshTerminalSize(value); valid {
						terminal.Columns, terminal.Rows, terminal.Width, terminal.Height = value.Columns, value.Rows, value.Width, value.Height
						accepted = process == nil || resizeSSHTerminal(process.terminal, size) == nil
					}
				}
			case "shell", "exec":
				var value struct{ Command string }
				valid := request.Type == "shell" && len(request.Payload) == 0
				if request.Type == "exec" {
					valid = ssh.Unmarshal(request.Payload, &value) == nil && len(value.Command) <= 1<<20 && !strings.ContainsRune(value.Command, 0)
				}
				if !started && valid {
					process, err = startSSHProcess(channel, value.Command, request.Type == "shell", terminal, env)
					if err == nil {
						done = process.done
						timer.Stop()
						accepted = true
					}
				}
			case "subsystem":
				var value struct{ Name string }
				if !started && terminal == nil && ssh.Unmarshal(request.Payload, &value) == nil && value.Name == "sftp" {
					home, homeErr := os.UserHomeDir()
					if homeErr == nil {
						subsystem, err = sftp.NewServer(channel, sftp.WithServerWorkingDirectory(home))
						if err == nil {
							finished := make(chan error, 1)
							done = finished
							go func() {
								err := subsystem.Serve()
								if err == io.EOF {
									err = nil
								}
								finished <- err
							}()
							timer.Stop()
							accepted = true
						}
					}
				}
			case "signal":
				var value struct{ Signal string }
				if process != nil && ssh.Unmarshal(request.Payload, &value) == nil {
					if signal, ok := sshSignals[value.Signal]; ok {
						accepted = process.signal(signal) == nil
					}
				}
			}
			if request.WantReply {
				request.Reply(accepted, nil)
			}
		}
	}
}
