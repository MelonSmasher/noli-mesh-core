//go:build windows

package sshhost

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func TestShellChoice(t *testing.T) {
	existing, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const cmd = `C:\Windows\System32\cmd.exe`
	settings := func(shell, option string) func(string) string {
		return func(name string) string {
			return map[string]string{"DefaultShell": shell, "DefaultShellCommandOption": option}[name]
		}
	}
	for _, c := range []struct {
		name, shell, option string
		want                sshShell
	}{
		{"none", "", "", sshShell{path: cmd}},
		{"chosen", existing, " -c ", sshShell{path: existing, option: "-c"}},
		{"missing file", `C:\not\there\pwsh.exe`, "-c", sshShell{path: cmd}},
		{"not absolute", "pwsh.exe", "-c", sshShell{path: cmd}},
		{"a folder", `C:\Windows`, "", sshShell{path: cmd}},
	} {
		if got := chooseShell(`C:\Windows\System32`, settings(c.shell, c.option)); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestShellCommandLines(t *testing.T) {
	for _, c := range []struct {
		shell         sshShell
		command, want string
	}{
		{sshShell{path: `C:\Windows\System32\cmd.exe`}, `"C:\Program Files\x.exe" "a b" & exit 3`, `"C:\Windows\System32\cmd.exe" /d /s /c ""C:\Program Files\x.exe" "a b" & exit 3"`},
		{sshShell{path: `C:\Windows\System32\cmd.exe`}, ``, `"C:\Windows\System32\cmd.exe" /d /s /c ""`},
		{sshShell{path: `C:\Program Files\PowerShell\7\pwsh.exe`}, `echo "a b\"; exit 3`, `"C:\Program Files\PowerShell\7\pwsh.exe" -c "echo \"a b\\\"; exit 3"`},
		{sshShell{path: `C:\Tools\shell.exe`, option: "/run"}, `x`, `"C:\Tools\shell.exe" /run x`},
	} {
		if got := c.shell.execute(c.command); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", c.command, got, c.want)
		}
	}
}

func TestSessionEnvironmentIsTheUsersOwn(t *testing.T) {
	t.Setenv("NOLI_TEST_HELPER_SECRET", "leaked")
	token, err := sessionToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	entries, err := sshEnvironment(token, map[string]string{"TERM": "xterm", "LANG": "C"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(entries, "TERM=xterm") || !slices.Contains(entries, "LANG=C") {
		t.Fatalf("requested names are missing: %q", entries)
	}
	names := map[string]bool{}
	for index, entry := range entries {
		name := environmentName(entry)
		if names[name] || strings.Contains(entry, "leaked") || (index > 0 && environmentName(entries[index-1]) > name) {
			t.Fatalf("entry %q is repeated, inherited or out of order", entry)
		}
		names[name] = true
	}
	for _, required := range []string{"SYSTEMROOT", "PATH", "USERPROFILE"} {
		if !names[required] {
			t.Fatalf("%s is missing", required)
		}
	}
	if home, err := sshHome(); err != nil || !slices.ContainsFunc(entries, func(entry string) bool { return strings.EqualFold(entry, "USERPROFILE="+home) }) {
		t.Fatalf("home %q differs from USERPROFILE: %v", home, err)
	}
}
