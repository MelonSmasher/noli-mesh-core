//go:build windows

package winsectest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/MelonSmasher/noli-mesh-core/internal/winsec"
	"golang.org/x/sys/windows"
)

const (
	disableMaxPrivilege = 0x1
	luaToken            = 0x4
)

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// RunAsStandardUser runs this test binary's tests matching pattern in a process
// with a standard user's token, with mark=1 in its environment. SSH sessions
// refuse an elevated process, and CI has no other kind: the refusal stays as it
// is and the tests move to a process it admits. The output becomes t's own.
func RunAsStandardUser(t *testing.T, pattern, mark string) {
	t.Helper()
	token, err := standardUserToken()
	if err != nil {
		t.Fatalf("standard-user token: %v", err)
	}
	defer token.Close()
	if token.IsElevated() {
		t.Fatal("the restricted token is still elevated")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run="+pattern, "-test.v", "-test.timeout=7m")
	command.Dir = os.TempDir()
	command.Env = append(os.Environ(), mark+"=1")
	command.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(token)}
	output, err := command.CombinedOutput()
	t.Logf("as a standard user:\n%s", output)
	if err != nil {
		t.Fatalf("standard-user run: %v", err)
	}
}

// standardUserToken is a primary token like the one User Account Control gives
// this process's user at sign-in: no privileges, Administrators deny-only and
// medium integrity.
func standardUserToken() (windows.Token, error) {
	var current windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT, &current); err != nil {
		return 0, err
	}
	defer current.Close()
	administrators, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return 0, err
	}
	deny := windows.SIDAndAttributes{Sid: administrators}
	var token windows.Token
	if ok, _, err := procCreateRestrictedToken.Call(uintptr(current), disableMaxPrivilege|luaToken, 1, uintptr(unsafe.Pointer(&deny)), 0, 0, 0, 0, uintptr(unsafe.Pointer(&token))); ok == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", err)
	}
	if err := lowerToken(token); err != nil {
		token.Close()
		return 0, err
	}
	return token, nil
}

func lowerToken(token windows.Token) error {
	medium, err := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if err != nil {
		return err
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(token, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		return fmt.Errorf("integrity level: %w", err)
	}
	// An elevated token's objects default to Administrators, which this one no
	// longer is: without this the process couldn't open its own.
	user, err := winsec.CurrentUserSID()
	if err != nil {
		return err
	}
	descriptor, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;" + user + ")(A;;GA;;;SY)")
	if err != nil {
		return err
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	defaults := struct{ DefaultDacl *windows.ACL }{acl}
	if err := windows.SetTokenInformation(token, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&defaults)), uint32(unsafe.Sizeof(defaults))); err != nil {
		return fmt.Errorf("default DACL: %w", err)
	}
	return nil
}
