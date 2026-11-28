//go:build unix

package sshhost

import (
	"os"

	"github.com/creack/pty"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

func setSSHFlag[T ~uint32 | ~uint64](field *T, flag T, value uint32) {
	if value == 0 {
		*field &^= flag
	} else {
		*field |= flag
	}
}

func setSSHTerminalModes(file *os.File, modes ssh.TerminalModes) error {
	term, err := unix.IoctlGetTermios(int(file.Fd()), sshGetTermios)
	if err != nil {
		return err
	}
	for opcode, value := range modes {
		switch opcode {
		case ssh.VINTR:
			term.Cc[unix.VINTR] = uint8(value)
		case ssh.VQUIT:
			term.Cc[unix.VQUIT] = uint8(value)
		case ssh.VERASE:
			term.Cc[unix.VERASE] = uint8(value)
		case ssh.VKILL:
			term.Cc[unix.VKILL] = uint8(value)
		case ssh.VEOF:
			term.Cc[unix.VEOF] = uint8(value)
		case ssh.VEOL:
			term.Cc[unix.VEOL] = uint8(value)
		case ssh.VEOL2:
			term.Cc[unix.VEOL2] = uint8(value)
		case ssh.VSTART:
			term.Cc[unix.VSTART] = uint8(value)
		case ssh.VSTOP:
			term.Cc[unix.VSTOP] = uint8(value)
		case ssh.VSUSP:
			term.Cc[unix.VSUSP] = uint8(value)
		case ssh.VREPRINT:
			term.Cc[unix.VREPRINT] = uint8(value)
		case ssh.VWERASE:
			term.Cc[unix.VWERASE] = uint8(value)
		case ssh.VLNEXT:
			term.Cc[unix.VLNEXT] = uint8(value)
		case ssh.IGNPAR:
			setSSHFlag(&term.Iflag, unix.IGNPAR, value)
		case ssh.PARMRK:
			setSSHFlag(&term.Iflag, unix.PARMRK, value)
		case ssh.INPCK:
			setSSHFlag(&term.Iflag, unix.INPCK, value)
		case ssh.ISTRIP:
			setSSHFlag(&term.Iflag, unix.ISTRIP, value)
		case ssh.INLCR:
			setSSHFlag(&term.Iflag, unix.INLCR, value)
		case ssh.IGNCR:
			setSSHFlag(&term.Iflag, unix.IGNCR, value)
		case ssh.ICRNL:
			setSSHFlag(&term.Iflag, unix.ICRNL, value)
		case ssh.IXON:
			setSSHFlag(&term.Iflag, unix.IXON, value)
		case ssh.IXANY:
			setSSHFlag(&term.Iflag, unix.IXANY, value)
		case ssh.IXOFF:
			setSSHFlag(&term.Iflag, unix.IXOFF, value)
		case ssh.IMAXBEL:
			setSSHFlag(&term.Iflag, unix.IMAXBEL, value)
		case ssh.ISIG:
			setSSHFlag(&term.Lflag, unix.ISIG, value)
		case ssh.ICANON:
			setSSHFlag(&term.Lflag, unix.ICANON, value)
		case ssh.ECHO:
			setSSHFlag(&term.Lflag, unix.ECHO, value)
		case ssh.ECHOE:
			setSSHFlag(&term.Lflag, unix.ECHOE, value)
		case ssh.ECHOK:
			setSSHFlag(&term.Lflag, unix.ECHOK, value)
		case ssh.ECHONL:
			setSSHFlag(&term.Lflag, unix.ECHONL, value)
		case ssh.NOFLSH:
			setSSHFlag(&term.Lflag, unix.NOFLSH, value)
		case ssh.TOSTOP:
			setSSHFlag(&term.Lflag, unix.TOSTOP, value)
		case ssh.IEXTEN:
			setSSHFlag(&term.Lflag, unix.IEXTEN, value)
		case ssh.ECHOCTL:
			setSSHFlag(&term.Lflag, unix.ECHOCTL, value)
		case ssh.ECHOKE:
			setSSHFlag(&term.Lflag, unix.ECHOKE, value)
		case ssh.OPOST:
			setSSHFlag(&term.Oflag, unix.OPOST, value)
		case ssh.ONLCR:
			setSSHFlag(&term.Oflag, unix.ONLCR, value)
		case ssh.OCRNL:
			setSSHFlag(&term.Oflag, unix.OCRNL, value)
		case ssh.ONOCR:
			setSSHFlag(&term.Oflag, unix.ONOCR, value)
		case ssh.ONLRET:
			setSSHFlag(&term.Oflag, unix.ONLRET, value)
		case ssh.CS7:
			if value != 0 {
				term.Cflag = term.Cflag&^unix.CSIZE | unix.CS7
			}
		case ssh.CS8:
			if value != 0 {
				term.Cflag = term.Cflag&^unix.CSIZE | unix.CS8
			}
		case ssh.PARENB:
			setSSHFlag(&term.Cflag, unix.PARENB, value)
		case ssh.PARODD:
			setSSHFlag(&term.Cflag, unix.PARODD, value)
		}
	}
	return unix.IoctlSetTermios(int(file.Fd()), sshSetTermios, term)
}

// Fd() switches an os.File back to blocking mode. Keep the PTY registered with
// Go's poller while using ioctls so Close can always interrupt its read pump.
func resizeSSHTerminal(master *os.File, size *pty.Winsize) error {
	raw, err := master.SyscallConn()
	if err != nil {
		return err
	}
	var ioctlErr error
	err = raw.Control(func(fd uintptr) {
		ioctlErr = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &unix.Winsize{Row: size.Rows, Col: size.Cols, Xpixel: size.X, Ypixel: size.Y})
	})
	if err != nil {
		return err
	}
	return ioctlErr
}

func pollableSSHMaster(master *os.File) (*os.File, error) {
	fd, err := unix.Dup(int(master.Fd()))
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	master.Close()
	return os.NewFile(uintptr(fd), "noli-ssh-pty"), nil
}

func writeSSHTerminalEOF(master *os.File) {
	raw, err := master.SyscallConn()
	if err != nil {
		return
	}
	var term *unix.Termios
	var ioctlErr error
	err = raw.Control(func(fd uintptr) { term, ioctlErr = unix.IoctlGetTermios(int(fd), sshGetTermios) })
	if err == nil {
		err = ioctlErr
	}
	if err == nil && term.Lflag&unix.ICANON != 0 {
		master.Write([]byte{term.Cc[unix.VEOF], term.Cc[unix.VEOF]})
	}
}
