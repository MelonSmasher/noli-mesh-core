//go:build windows

package sshhost

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"unsafe"

	"github.com/MelonSmasher/noli-mesh-core/internal/winsec"
	"golang.org/x/sys/windows"
)

const sshPipeBuffer = 64 << 10

// sshPipe is one direction of a session's stdio. This process's end is opened
// for asynchronous I/O, so closing it interrupts a pending read or write; the
// child's end is synchronous, as console programs and the pseudo console need.
// An anonymous pipe can't be both, so it is a named one: a random name, a single
// instance, no remote clients, and a DACL for this user alone.
func sshPipe(childReads bool) (ours *os.File, child windows.Handle, err error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, 0, err
	}
	name, err := windows.UTF16PtrFromString(`\\.\pipe\noli-ssh-` + hex.EncodeToString(raw[:]))
	if err != nil {
		return nil, 0, err
	}
	private, err := winsec.KernelOwnerOnly()
	if err != nil {
		return nil, 0, err
	}
	descriptor, err := windows.SecurityDescriptorFromString(private)
	if err != nil {
		return nil, 0, err
	}
	security := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	direction, access := uint32(windows.PIPE_ACCESS_INBOUND), uint32(windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES)
	if childReads {
		direction, access = windows.PIPE_ACCESS_OUTBOUND, windows.GENERIC_READ|windows.FILE_WRITE_ATTRIBUTES
	}
	server, err := windows.CreateNamedPipe(name, direction|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, sshPipeBuffer, sshPipeBuffer, 0, security)
	if err != nil {
		return nil, 0, err
	}
	child, err = windows.CreateFile(name, access, 0, nil, windows.OPEN_EXISTING, windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		windows.CloseHandle(server)
		return nil, 0, err
	}
	return os.NewFile(uintptr(server), "noli-ssh-pipe"), child, nil
}
