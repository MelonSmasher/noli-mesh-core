//go:build windows

package sshhost

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// sshShell runs a session's commands: cmd.exe, unless this machine's
// administrator chose another shell for SSH in HKLM\SOFTWARE\OpenSSH, the
// setting Windows documents for it. cmd.exe is what Windows' own SSH server
// runs, so it is what clients (scp, editors' remote support) write their
// commands for, and every Windows has it. The choice needs no OpenSSH server.
type sshShell struct {
	path   string
	option string // The switch before a command; "" for the shell's usual one.
}

func configuredShell() (sshShell, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return sshShell{}, err
	}
	return chooseShell(system, openSSHSetting), nil
}

// openSSHSetting reads a string of HKLM\SOFTWARE\OpenSSH, which only an
// administrator can write; "" when there is none.
func openSSHSetting(name string) string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\OpenSSH`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer key.Close()
	value, kind, err := key.GetStringValue(name)
	if err != nil {
		return ""
	}
	if kind == registry.EXPAND_SZ {
		if value, err = registry.ExpandString(value); err != nil {
			return ""
		}
	}
	return value
}

func chooseShell(system string, setting func(name string) string) sshShell {
	if path := setting("DefaultShell"); filepath.IsAbs(path) {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return sshShell{path: path, option: strings.TrimSpace(setting("DefaultShellCommandOption"))}
		}
	}
	return sshShell{path: filepath.Join(system, "cmd.exe")}
}

func (s sshShell) interactive() string { return `"` + s.path + `"` }

// execute is the command line that runs command, as Windows' own SSH server
// builds it. cmd.exe parses its raw command line itself: it gets command
// untouched, and /s makes it drop exactly the outer quotes added here. /d skips
// AutoRun, whose output would corrupt a file copy. Other shells take one argument.
func (s sshShell) execute(command string) string {
	if strings.EqualFold(filepath.Base(s.path), "cmd.exe") {
		option := s.option
		if option == "" {
			option = "/c"
		}
		return s.interactive() + " /d /s " + option + ` "` + command + `"`
	}
	option := s.option
	if option == "" {
		option = "-c"
	}
	return s.interactive() + " " + option + " " + windows.EscapeArg(command)
}
