//go:build unix

package mesh

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// privilegedProcess: a root helper never executes SSH sessions.
func privilegedProcess() bool { return os.Geteuid() == 0 }

func privateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return errors.New("cannot create private directory")
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Getuid()) || st.Mode&0077 != 0 {
		return errors.New("directory must be owned by this user with mode 0700")
	}
	return nil
}

// readPrivateFile reads a regular, user-owned, mode 0600 file without
// following symlinks. A missing file is reported as found == false.
func readPrivateFile(path string, limit int) (data []byte, found bool, err error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, ErrStateUnreadable
	}
	file := os.NewFile(uintptr(fd), "mesh state")
	defer file.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Getuid()) || st.Mode&0077 != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, true, ErrStateUnreadable
	}
	data, err = io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, true, ErrStateUnreadable
	}
	return data, true, nil
}

// lockFile opens the store's private lock file and takes its exclusive lock,
// held until the file is closed.
func lockFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, errors.New("cannot open mesh state lock")
	}
	lock := os.NewFile(uintptr(fd), "mesh state lock")
	var lockStat unix.Stat_t
	if unix.Fstat(fd, &lockStat) != nil || lockStat.Uid != uint32(os.Getuid()) || lockStat.Mode&0077 != 0 || lockStat.Mode&unix.S_IFMT != unix.S_IFREG {
		lock.Close()
		return nil, errors.New("unsafe mesh state lock")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, ErrStateInUse
	}
	return lock, nil
}

// openDir opens a directory for syncing its entries.
func openDir(path string) (*os.File, error) { return os.Open(path) }

// createPrivateTemp creates a new file in dir for writePrivateFile, which
// restricts it to mode 0600 before writing.
func createPrivateTemp(dir, prefix string) (*os.File, error) { return os.CreateTemp(dir, prefix+"*") }
