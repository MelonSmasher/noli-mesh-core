//go:build windows

package mesh

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/windows"

	"github.com/MelonSmasher/noli-mesh-core/internal/winsec"
)

// Windows has no mode bits: "private" means owned by the current user's SID
// with a DACL that lets no other account in (SYSTEM and Administrators can take
// any object anyway), checked through a handle that never follows a link.

// privilegedProcess: an elevated helper never executes SSH sessions, nor one
// that can't tell.
func privilegedProcess() bool {
	elevated, err := winsec.Elevated()
	return err != nil || elevated
}

func privateDir(path string) error {
	if err := winsec.PrivateDir(path); err != nil {
		return errors.New("directory must be a real directory owned by and private to this user")
	}
	return nil
}

// readPrivateFile reads a regular, user-owned, private file without following
// links. A missing file is reported as found == false.
func readPrivateFile(path string, limit int) (data []byte, found bool, err error) {
	file, err := winsec.OpenPrivateFile(path, windows.GENERIC_READ, windows.OPEN_EXISTING)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, ErrStateUnreadable
	}
	defer file.Close()
	data, err = io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, true, ErrStateUnreadable
	}
	return data, true, nil
}

// lockFile opens the store's private lock file and takes its exclusive lock,
// held until the file is closed.
func lockFile(path string) (*os.File, error) {
	lock, err := winsec.OpenPrivateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.OPEN_ALWAYS)
	if errors.Is(err, winsec.ErrNotPrivate) {
		return nil, errors.New("unsafe mesh state lock")
	}
	if err != nil {
		return nil, errors.New("cannot open mesh state lock")
	}
	if err := windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, new(windows.Overlapped)); err != nil {
		lock.Close()
		return nil, ErrStateInUse
	}
	return lock, nil
}

// openDir opens a directory for syncing its entries. FlushFileBuffers needs a
// handle with write access, which os.Open does not request.
func openDir(path string) (*os.File, error) {
	dir, err := winsec.Open(path, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, nil)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(dir.Fd()), &info); err != nil ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		dir.Close()
		return nil, errors.New("not a real directory")
	}
	return dir, nil
}

// createPrivateTemp creates a new file in dir for writePrivateFile with an
// explicit protected owner-only DACL, never one inherited from dir.
func createPrivateTemp(dir, prefix string) (*os.File, error) {
	return winsec.CreatePrivateTemp(dir, prefix)
}
