//go:build windows

package winsec

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	systemSID         = "S-1-5-18"
	administratorsSID = "S-1-5-32-544"

	// Allow ACEs this check can't attribute to a plain SID.
	accessAllowedObjectACEType         = 5
	accessAllowedCallbackACEType       = 9
	accessAllowedCallbackObjectACEType = 11
)

// ErrNotPrivate: the object is a link, the wrong kind, owned by another SID,
// or lets another account in.
var ErrNotPrivate = errors.New("not a private object of this user")

var currentUser = sync.OnceValues(func() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
})

// CurrentUserSID is the SID of the user this process runs as. A process's user
// never changes, so it is read once.
func CurrentUserSID() (string, error) { return currentUser() }

var currentOwner = sync.OnceValues(func() (string, error) {
	token := windows.GetCurrentProcessToken()
	var length uint32
	windows.GetTokenInformation(token, windows.TokenOwner, nil, 0, &length)
	if length == 0 {
		return "", ErrNotPrivate
	}
	// TOKEN_OWNER is a SID pointer followed by the SID; uint64 storage keeps
	// the pointer aligned.
	buffer := make([]uint64, (length+7)/8)
	if err := windows.GetTokenInformation(token, windows.TokenOwner, (*byte)(unsafe.Pointer(&buffer[0])), uint32(len(buffer)*8), &length); err != nil {
		return "", err
	}
	return (*struct{ Owner *windows.SID })(unsafe.Pointer(&buffer[0])).Owner.String(), nil
})

// currentOwnerSID is the default owner of objects this process creates: the
// user, or BUILTIN\Administrators for an elevated administrator.
func currentOwnerSID() (string, error) { return currentOwner() }

// Elevated reports whether this process runs with an elevated (administrator)
// token. Unlike windows.Token.IsElevated, an unreadable token is an error, so
// callers can refuse to run rather than assume a standard token.
func Elevated() (bool, error) {
	var elevation, length uint32
	err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenElevation,
		(*byte)(unsafe.Pointer(&elevation)), uint32(unsafe.Sizeof(elevation)), &length)
	if err != nil {
		return false, err
	}
	return elevation != 0, nil
}

// KernelOwnerOnly is SDDL for a kernel object (a named pipe) that only the
// current user may open, owned by the user's SID explicitly rather than the
// token's default owner, so clients can require that owner.
func KernelOwnerOnly() (string, error) {
	user, err := CurrentUserSID()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("O:%sD:P(A;;GA;;;%s)", user, user), nil
}

// fileOwnerOnly is a protected DACL granting only the current user full access
// to a file or directory, owned by the user. inherit lets files and folders
// created inside inherit the grant.
func fileOwnerOnly(inherit bool) (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := CurrentUserSID()
	if err != nil {
		return nil, err
	}
	flags := ""
	if inherit {
		flags = "OICI"
	}
	return windows.SecurityDescriptorFromString(fmt.Sprintf("O:%sD:P(A;%s;FA;;;%s)", user, flags, user))
}

// Open is CreateFile with SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION:
// should path name a named pipe, or a link to one, its server can identify
// this process but never impersonate it. os.Open passes no quality-of-service
// flags. A non-nil descriptor applies only when the call creates the file.
// Other opens may read, write and delete alongside.
func Open(path string, access, disposition, flags uint32, descriptor *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
	return open(path, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition, flags, descriptor)
}

func open(path string, access, share, disposition, flags uint32, descriptor *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var attributes *windows.SecurityAttributes
	if descriptor != nil {
		attributes = &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	}
	handle, err := windows.CreateFile(name, access, share,
		attributes, disposition, flags|windows.FILE_ATTRIBUTE_NORMAL|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}

// Grants is who a DACL lets in, apart from denials.
type Grants struct {
	// NullDACL: no DACL at all, so everyone has full access.
	NullDACL bool
	// Allowed holds the SIDs of allow ACEs that apply to the object itself.
	Allowed []string
	// Inheritable holds the SIDs of allow ACEs that files or folders created
	// inside inherit, including inherit-only ACEs that don't apply to the
	// object itself.
	Inheritable []string
	// Opaque: an allow ACE this check can't attribute to a SID (object or
	// conditional ACEs), treated as a grant to someone else.
	Opaque bool
	// Protected: the DACL is protected from its parent's inheritable ACEs.
	Protected bool
}

func privateSID(sid, user string) bool {
	return sid == user || sid == systemSID || sid == administratorsSID
}

// OwnerOnly reports whether only user (and SYSTEM and Administrators, who can
// take any object anyway) is allowed in.
func (g Grants) OwnerOnly(user string) bool {
	if g.NullDACL || g.Opaque {
		return false
	}
	for _, sid := range g.Allowed {
		if !privateSID(sid, user) {
			return false
		}
	}
	return true
}

// OwnerOnlyInherited is OwnerOnly, and so is everything created inside: every
// inheritable grant is owner-only too, and the DACL is protected, so a grant
// added to a parent later can't flow in. Noli's fs::is_private for folders
// (noli !328) requires the same.
func (g Grants) OwnerOnlyInherited(user string) bool {
	if !g.Protected || !g.OwnerOnly(user) {
		return false
	}
	for _, sid := range g.Inheritable {
		if !privateSID(sid, user) {
			return false
		}
	}
	return true
}

func grants(dacl *windows.ACL) (Grants, error) {
	if dacl == nil {
		return Grants{NullDACL: true}, nil
	}
	var result Grants
	for index := range dacl.AceCount {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(index), &ace); err != nil {
			return Grants{}, err
		}
		applies := ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0
		inherits := ace.Header.AceFlags&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) != 0
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
			if inherits {
				result.Inheritable = append(result.Inheritable, sid)
			}
			if applies {
				result.Allowed = append(result.Allowed, sid)
			}
		case accessAllowedObjectACEType, accessAllowedCallbackACEType, accessAllowedCallbackObjectACEType:
			result.Opaque = true
		}
	}
	return result, nil
}

// HandleSecurity reads the owner SID and the grants of the object behind
// handle, which needs READ_CONTROL. Reading through the handle means swapping
// the path after the open can't redirect the check.
func HandleSecurity(handle windows.Handle, kind windows.SE_OBJECT_TYPE) (string, Grants, error) {
	descriptor, err := windows.GetSecurityInfo(handle, kind, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", Grants{}, err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", Grants{}, err
	}
	if owner == nil {
		return "", Grants{}, ErrNotPrivate
	}
	dacl, _, err := descriptor.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		// No DACL present: unrestricted, the same as a NULL DACL.
		dacl, err = nil, nil
	}
	if err != nil {
		return "", Grants{}, err
	}
	result, err := grants(dacl)
	if err != nil {
		return "", Grants{}, err
	}
	control, _, err := descriptor.Control()
	result.Protected = control&windows.SE_DACL_PROTECTED != 0
	return owner.String(), result, err
}

// HandleOwner is the owner SID of the kernel object behind handle (a named
// pipe), which needs READ_CONTROL. Unlike a server's process ID, which can be
// reused, the owner of an existing pipe can't be changed to another account.
func HandleOwner(handle windows.Handle) (string, error) {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", err
	}
	if owner == nil {
		return "", ErrNotPrivate
	}
	return owner.String(), nil
}

// checkPrivate requires the open file or directory to be the expected kind,
// not a reparse point, owned by the current user's SID (or this process's
// default owner, which is the user unless the token is elevated) and closed to
// other accounts. A directory must also pass only owner-only grants to what is
// created inside, through a protected DACL: otherwise an inherit-only grant
// (say (A;OICIIO;FR;;;WD)) would reach every file written there.
func checkPrivate(file *os.File, directory bool) error {
	handle := windows.Handle(file.Fd())
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	isDirectory := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || isDirectory != directory {
		return ErrNotPrivate
	}
	user, err := CurrentUserSID()
	if err != nil {
		return err
	}
	defaultOwner, err := currentOwnerSID()
	if err != nil {
		return err
	}
	owner, result, err := HandleSecurity(handle, windows.SE_FILE_OBJECT)
	if err != nil {
		return err
	}
	private := result.OwnerOnly(user)
	if directory {
		private = result.OwnerOnlyInherited(user)
	}
	if (owner != user && owner != defaultOwner) || !private {
		return ErrNotPrivate
	}
	return nil
}

// PrivateDir creates path (and missing parents) unless it exists, then
// requires it to be a real directory owned by and private to the current user,
// checked through one handle that never follows a link. A new directory gets a
// protected owner-only DACL that what is created inside inherits.
func PrivateDir(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	descriptor, err := fileOwnerOnly(true)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attributes := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	if err := windows.CreateDirectory(name, attributes); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	dir, err := Open(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, nil)
	if err != nil {
		return err
	}
	defer dir.Close()
	return checkPrivate(dir, true)
}

// OpenPrivateFile opens (or, per disposition, creates with an explicit
// protected owner-only DACL, never an inherited one) the regular file at path
// without following a link, and requires it to be owned by and private to the
// current user. READ_CONTROL and FILE_READ_ATTRIBUTES are added to access for
// the check.
func OpenPrivateFile(path string, access, disposition uint32) (*os.File, error) {
	return openPrivateFile(path, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition)
}

// ClaimPrivateFile creates the file at path (failing if anything is there)
// as OpenPrivateFile does, but shares no delete access: while the returned
// handle is open nobody can open the file for deletion, so the claim can't be
// removed from under its creator.
func ClaimPrivateFile(path string, access uint32) (*os.File, error) {
	return openPrivateFile(path, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.CREATE_NEW)
}

func openPrivateFile(path string, access, share, disposition uint32) (*os.File, error) {
	descriptor, err := fileOwnerOnly(false)
	if err != nil {
		return nil, err
	}
	file, err := open(path, access|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, share, disposition, windows.FILE_FLAG_OPEN_REPARSE_POINT, descriptor)
	if err != nil {
		return nil, err
	}
	if err := checkPrivate(file, false); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// CreatePrivateTemp creates a new file in dir named prefix plus a random
// suffix, with an explicit protected owner-only DACL, for writing and then
// renaming into place. Renaming keeps that DACL.
func CreatePrivateTemp(dir, prefix string) (*os.File, error) {
	for range 16 {
		var suffix [8]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return nil, err
		}
		file, err := OpenPrivateFile(filepath.Join(dir, prefix+hex.EncodeToString(suffix[:])),
			windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, windows.CREATE_NEW)
		if !errors.Is(err, os.ErrExist) {
			return file, err
		}
	}
	return nil, os.ErrExist
}

// DeleteByHandle deletes the file behind file, which needs DELETE access, so
// the file that was checked is the one removed even if its name was replaced
// since. POSIX semantics free the name at once; older systems remove it when
// the last handle closes.
func DeleteByHandle(file *os.File) error {
	handle := windows.Handle(file.Fd())
	posix := struct{ Flags uint32 }{windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS}
	err := windows.SetFileInformationByHandle(handle, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&posix)), uint32(unsafe.Sizeof(posix)))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		legacy := struct{ DeleteFile bool }{true}
		err = windows.SetFileInformationByHandle(handle, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&legacy)), uint32(unsafe.Sizeof(legacy)))
	}
	return err
}
