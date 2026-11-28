//go:build windows

package mesh

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/MelonSmasher/noli-mesh-core/internal/winsec"
)

func currentUser(t *testing.T) string {
	t.Helper()
	user, err := winsec.CurrentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func securityAttributes(t *testing.T, sddl string) *windows.SecurityAttributes {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
}

// sharedDir creates a directory that also grants Everyone full access.
func sharedDir(t *testing.T, path string) {
	t.Helper()
	makeDir(t, path, "D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;"+currentUser(t)+")")
}

func makeDir(t *testing.T, path, sddl string) {
	t.Helper()
	name, _ := windows.UTF16PtrFromString(path)
	if err := windows.CreateDirectory(name, securityAttributes(t, sddl)); err != nil {
		t.Fatal(err)
	}
}

// A user-owned directory whose own grant is private but which passes a grant
// to what is created inside (an inherit-only ACE), or whose DACL isn't
// protected, is refused: state written there would inherit the grant.
func TestWindowsStateRefusesInheritableGrants(t *testing.T) {
	user := currentUser(t)
	root := t.TempDir()
	for name, sddl := range map[string]string{
		"inherit-only Everyone read": "O:" + user + "D:P(A;OICI;FA;;;" + user + ")(A;OICIIO;FR;;;WD)",
		"inheritable Everyone read":  "O:" + user + "D:P(A;OICI;FA;;;" + user + ")(A;CI;FR;;;WD)",
	} {
		dir := filepath.Join(root, strings.ReplaceAll(name, " ", "-"))
		makeDir(t, dir, sddl)
		if err := privateDir(dir); err == nil {
			_, grants := handleGrants(t, dir, true)
			t.Fatalf("%s: %s was accepted: %+v", name, sddl, grants)
		}
	}
	// A DACL given at creation is protected, so unprotect an owner-only one
	// afterwards: a grant later added to the parent could then flow in.
	dir := filepath.Join(root, "unprotected")
	makeDir(t, dir, "O:"+user+"D:P(A;OICI;FA;;;"+user+")")
	descriptor, err := windows.SecurityDescriptorFromString("D:(A;OICI;FA;;;" + user + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if _, grants := handleGrants(t, dir, true); grants.Protected {
		t.Fatalf("the directory is still protected: %+v", grants)
	}
	if err := privateDir(dir); err == nil {
		t.Fatal("an unprotected directory was accepted")
	}
}

// A file written into an accepted directory gets its own protected owner-only
// DACL, not the directory's inheritable grants: here SYSTEM's, which the
// directory may pass on but the file must not carry.
func TestWindowsStateFilesHaveExplicitOwnerOnlyDACL(t *testing.T) {
	user := currentUser(t)
	dir := filepath.Join(t.TempDir(), "mesh")
	makeDir(t, dir, "O:"+user+"D:P(A;OICI;FA;;;"+user+")(A;OICI;FA;;;SY)")
	if err := privateDir(dir); err != nil {
		t.Fatalf("an owner-only directory that also lets SYSTEM in was refused: %v", err)
	}
	if err := writePrivateFile(dir, "state.json", []byte(`{}`), (*os.File).Sync); err != nil {
		t.Fatal(err)
	}
	owner, grants := handleGrants(t, filepath.Join(dir, "state.json"), false)
	if owner != user || !grants.Protected || grants.NullDACL || grants.Opaque || len(grants.Allowed) != 1 || grants.Allowed[0] != user {
		t.Fatalf("state file owner %s grants %+v, want a protected DACL granting only %s", owner, grants, user)
	}
}

func sharedFile(t *testing.T, path string, data []byte) {
	t.Helper()
	name, _ := windows.UTF16PtrFromString(path)
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, securityAttributes(t, "D:P(A;;FA;;;WD)(A;;FA;;;"+currentUser(t)+")"),
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		t.Fatal(err)
	}
}

func handleGrants(t *testing.T, path string, directory bool) (string, winsec.Grants) {
	t.Helper()
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	file, err := winsec.Open(path, windows.READ_CONTROL, windows.OPEN_EXISTING, flags, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	owner, grants, err := winsec.HandleSecurity(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT)
	if err != nil {
		t.Fatal(err)
	}
	return owner, grants
}

// A new state directory is owned by the user's SID and grants only that SID,
// and state written inside inherits the grant.
func TestWindowsStateDirectoryIsPrivate(t *testing.T) {
	user := currentUser(t)
	dir := filepath.Join(t.TempDir(), "parent", "mesh")
	if err := privateDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := privateDir(dir); err != nil {
		t.Fatalf("an existing private directory is accepted: %v", err)
	}
	owner, grants := handleGrants(t, dir, true)
	if owner != user || grants.NullDACL || grants.Opaque || len(grants.Allowed) != 1 || grants.Allowed[0] != user {
		t.Fatalf("directory owner %s grants %+v, want only %s", owner, grants, user)
	}
	if err := writePrivateFile(dir, "state.json", []byte(`{"version":1}`), (*os.File).Sync); err != nil {
		t.Fatal(err)
	}
	if _, grants := handleGrants(t, filepath.Join(dir, "state.json"), false); !grants.Protected || len(grants.Allowed) != 1 || grants.Allowed[0] != user {
		t.Fatalf("state file grants %+v", grants)
	}
	data, found, err := readPrivateFile(filepath.Join(dir, "state.json"), maxStateBytes)
	if err != nil || !found || string(data) != `{"version":1}` {
		t.Fatalf("read back %q, %v, %v", data, found, err)
	}
	if _, found, err := readPrivateFile(filepath.Join(dir, "missing.json"), maxStateBytes); found || err != nil {
		t.Fatalf("a missing file: found %v, %v", found, err)
	}
}

// A directory or file another account may open, or a junction standing in for
// the directory, is refused.
func TestWindowsStateRefusesSharedOrLinkedObjects(t *testing.T) {
	root := t.TempDir()
	shared := filepath.Join(root, "shared")
	sharedDir(t, shared)
	if err := privateDir(shared); err == nil {
		t.Fatal("a directory granting Everyone was accepted")
	}
	private := filepath.Join(root, "private")
	if err := privateDir(private); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if output, err := exec.Command("cmd", "/c", "mklink", "/J", link, private).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, output)
	}
	if err := privateDir(link); err == nil {
		t.Fatal("a junction to a private directory was accepted")
	}
	sharedFile(t, filepath.Join(private, "state.json"), []byte(`{}`))
	if _, found, err := readPrivateFile(filepath.Join(private, "state.json"), maxStateBytes); !found || !errors.Is(err, ErrStateUnreadable) {
		t.Fatalf("a state file granting Everyone: found %v, %v", found, err)
	}
	if _, err := lockFile(filepath.Join(private, "state.json")); err == nil {
		t.Fatal("a lock file granting Everyone was accepted")
	}
}

// The store lock is exclusive until its holder closes it.
func TestWindowsStoreLockIsExclusive(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mesh")
	first, err := lockStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockStore(dir); !errors.Is(err, ErrStateInUse) {
		t.Fatalf("second lock: %v, want ErrStateInUse", err)
	}
	if err := first.syncDir(); err != nil {
		t.Fatalf("directory sync: %v", err)
	}
	first.lock.Close()
	second, err := lockStore(dir)
	if err != nil {
		t.Fatalf("relock after close: %v", err)
	}
	second.lock.Close()
}
