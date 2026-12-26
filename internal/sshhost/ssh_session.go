package sshhost

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type sshPTYRequest struct {
	Term                         string
	Columns, Rows, Width, Height uint32
	Modes                        string
}

type sshWindow struct{ Columns, Rows, Width, Height uint32 }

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
				if !started && terminal == nil && sshTerminalAvailable() && ssh.Unmarshal(request.Payload, &value) == nil && sshEnvironmentAllowed("TERM", value.Term) {
					sizeOK := sshWindowAllowed(sshWindow{value.Columns, value.Rows, value.Width, value.Height})
					_, modeErr := sshTerminalModes(value.Modes)
					if sizeOK && modeErr == nil {
						terminal = &value
						env["TERM"] = value.Term
						accepted = true
					}
				}
			case "window-change":
				var value sshWindow
				if terminal != nil && ssh.Unmarshal(request.Payload, &value) == nil && sshWindowAllowed(value) {
					terminal.Columns, terminal.Rows, terminal.Width, terminal.Height = value.Columns, value.Rows, value.Width, value.Height
					accepted = process == nil || process.resize(value) == nil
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
					home, homeErr := sshHome()
					if homeErr == nil {
						subsystem, err = sftp.NewServer(sftpStream(channel), sftp.WithServerWorkingDirectory(home))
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
					accepted = process.signalNamed(value.Signal) == nil
				}
			}
			if request.WantReply {
				request.Reply(accepted, nil)
			}
		}
	}
}
