package sshhost

import (
	"encoding/binary"
	"io"
)

// sftpDrivePaths lets an SFTP client name a file on Windows as people write it,
// C:/Users/me or C:\Users\me, and not only as /C:/Users/me: `scp file pc:C:/tmp/`
// sends the former. pkg/sftp reads a path without a leading slash as relative to
// the home folder, so this puts the slash in front of a drive's path before the
// server sees the request. Everything else passes through untouched.
type sftpDrivePaths struct {
	io.ReadWriteCloser
	// ready is what the server reads next; body is how much of the current packet
	// then comes straight from the client.
	ready  []byte
	body   uint32
	header [5]byte
}

func newSFTPDrivePaths(stream io.ReadWriteCloser) *sftpDrivePaths {
	return &sftpDrivePaths{ReadWriteCloser: stream}
}

// Longer than any path request a real client sends; pkg/sftp's own limit is 256 KiB.
const maxSFTPPathPacket = 256 << 10

func (s *sftpDrivePaths) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(s.ready) == 0 && s.body == 0 {
		if err := s.next(); err != nil {
			return 0, err
		}
	}
	if len(s.ready) > 0 {
		n := copy(p, s.ready)
		s.ready = s.ready[n:]
		return n, nil
	}
	if uint64(len(p)) > uint64(s.body) {
		p = p[:s.body]
	}
	n, err := s.ReadWriteCloser.Read(p)
	s.body -= uint32(n)
	return n, err
}

// next reads a packet's length and type, and the rest of it when it names paths.
func (s *sftpDrivePaths) next() error {
	if _, err := io.ReadFull(s.ReadWriteCloser, s.header[:]); err != nil {
		return err
	}
	length := binary.BigEndian.Uint32(s.header[:4])
	paths := sftpPathCount(s.header[4])
	if length < 1 || length > maxSFTPPathPacket || paths == 0 {
		// A zero length is malformed: the server refuses it on reading this header.
		s.ready, s.body = s.header[:], max(length, 1)-1
		return nil
	}
	packet := make([]byte, length-1, length+1)
	if _, err := io.ReadFull(s.ReadWriteCloser, packet); err != nil {
		return err
	}
	packet = withDriveSlashes(s.header[4], packet, paths)
	ready := binary.BigEndian.AppendUint32(make([]byte, 0, len(packet)+5), uint32(len(packet)+1))
	s.ready = append(append(ready, s.header[4]), packet...)
	return nil
}

const sftpExtended = 200

// sftpPathCount is how many paths follow the request ID of a packet of this type
// (draft-ietf-secsh-filexfer-02); for an extended request, at most.
func sftpPathCount(kind byte) int {
	switch kind {
	case 3, 7, 9, 11, 13, 14, 15, 16, 17, 19: // open, lstat, setstat, opendir, remove, mkdir, rmdir, realpath, stat, readlink
		return 1
	case 18, 20, sftpExtended: // rename, symlink
		return 2
	default:
		return 0
	}
}

func withDriveSlashes(kind byte, packet []byte, paths int) []byte {
	result := make([]byte, 0, len(packet)+paths)
	take := func(n int) bool {
		if len(packet) < n {
			return false
		}
		result, packet = append(result, packet[:n]...), packet[n:]
		return true
	}
	next := func() (string, bool) {
		if len(packet) < 4 {
			return "", false
		}
		length := binary.BigEndian.Uint32(packet)
		if uint64(length) > uint64(len(packet)-4) {
			return "", false
		}
		value := string(packet[4 : 4+length])
		packet = packet[4+length:]
		return value, true
	}
	put := func(value string) {
		result = binary.BigEndian.AppendUint32(result, uint32(len(value)))
		result = append(result, value...)
	}
	if !take(4) {
		return append(result, packet...)
	}
	if kind == sftpExtended {
		name, ok := next()
		if !ok {
			return append(result, packet...)
		}
		put(name)
		switch name {
		case "posix-rename@openssh.com", "hardlink@openssh.com":
		case "statvfs@openssh.com":
			paths = 1
		default:
			return append(result, packet...)
		}
	}
	for range paths {
		path, ok := next()
		if !ok {
			break
		}
		if isDrivePath(path) {
			path = "/" + path
		}
		put(path)
	}
	return append(result, packet...)
}

// isDrivePath: "C:", "C:/x" or "C:\x". "C:x" is relative to a drive's own
// current folder, which a session doesn't have.
func isDrivePath(path string) bool {
	if len(path) < 2 || path[1] != ':' {
		return false
	}
	letter := path[0] | 0x20
	return letter >= 'a' && letter <= 'z' && (len(path) == 2 || path[2] == '/' || path[2] == '\\')
}
