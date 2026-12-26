package sshhost

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"

	"github.com/pkg/sftp"
)

type readOnlyStream struct{ io.Reader }

func (readOnlyStream) Write(p []byte) (int, error) { return len(p), nil }
func (readOnlyStream) Close() error                { return nil }

func sftpPacket(kind byte, parts ...any) []byte {
	body := []byte{kind}
	for _, part := range parts {
		switch part := part.(type) {
		case int:
			body = binary.BigEndian.AppendUint32(body, uint32(part))
		case string:
			body = append(binary.BigEndian.AppendUint32(body, uint32(len(part))), part...)
		case []byte:
			body = append(body, part...)
		}
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func TestSFTPDrivePathsGetTheirSlash(t *testing.T) {
	attributes := []byte{0, 0, 0, 0}
	cases := []struct {
		name      string
		sent, got []byte
	}{
		{"init", sftpPacket(1, 3), sftpPacket(1, 3)},
		{"open", sftpPacket(3, 7, "C:/a b", 1, attributes), sftpPacket(3, 7, "/C:/a b", 1, attributes)},
		{"backslashes", sftpPacket(17, 7, `d:\x\y`), sftpPacket(17, 7, `/d:\x\y`)},
		{"bare drive", sftpPacket(16, 7, "C:"), sftpPacket(16, 7, "/C:")},
		{"already absolute", sftpPacket(16, 7, "/C:/x"), sftpPacket(16, 7, "/C:/x")},
		{"relative", sftpPacket(17, 7, "notes/C:/x"), sftpPacket(17, 7, "notes/C:/x")},
		{"drive-relative", sftpPacket(17, 7, "C:x"), sftpPacket(17, 7, "C:x")},
		{"not a drive", sftpPacket(17, 7, "é:/x"), sftpPacket(17, 7, "é:/x")},
		{"rename", sftpPacket(18, 7, "C:/a", "b"), sftpPacket(18, 7, "/C:/a", "b")},
		{"symlink", sftpPacket(20, 7, "a", "C:/b"), sftpPacket(20, 7, "a", "/C:/b")},
		{"posix rename", sftpPacket(200, 7, "posix-rename@openssh.com", "C:/a", "C:/b"), sftpPacket(200, 7, "posix-rename@openssh.com", "/C:/a", "/C:/b")},
		{"unknown extension", sftpPacket(200, 7, "other@example.com", "C:/a"), sftpPacket(200, 7, "other@example.com", "C:/a")},
		// A handle or data that looks like a path isn't one.
		{"read", sftpPacket(5, 7, "C:/a", 0, 0, 9), sftpPacket(5, 7, "C:/a", 0, 0, 9)},
		{"write", sftpPacket(6, 7, "1", 0, 0, "C:/a"), sftpPacket(6, 7, "1", 0, 0, "C:/a")},
		{"truncated path", sftpPacket(17, 7, []byte{0, 0, 0, 99, 'C', ':'}), sftpPacket(17, 7, []byte{0, 0, 0, 99, 'C', ':'})},
		{"empty body", sftpPacket(17), sftpPacket(17)},
	}
	var sent, want []byte
	for _, c := range cases {
		got, err := io.ReadAll(newSFTPDrivePaths(readOnlyStream{bytes.NewReader(c.sent)}))
		if err != nil || !bytes.Equal(got, c.got) {
			t.Errorf("%s: %x %v, want %x", c.name, got, err, c.got)
		}
		sent, want = append(sent, c.sent...), append(want, c.got...)
	}
	// Packets arrive split and joined in any way.
	got, err := io.ReadAll(newSFTPDrivePaths(readOnlyStream{iotest.OneByteReader(bytes.NewReader(sent))}))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("byte by byte: %v", err)
	}
	for _, malformed := range [][]byte{{0, 0, 0, 0, 17}, {0, 0}, {0xff, 0xff, 0xff, 0xff, 17, 1, 2}, sent[:len(sent)-1]} {
		if _, err := io.ReadAll(newSFTPDrivePaths(readOnlyStream{bytes.NewReader(malformed)})); err != nil && err != io.ErrUnexpectedEOF {
			t.Fatalf("%x: %v", malformed, err)
		}
	}
}

// A real client and server work the same with the rewriting between them.
func TestSFTPDrivePathsCarryRealTransfers(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dir := t.TempDir()
	served := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			served <- err
			return
		}
		defer conn.Close()
		server, err := sftp.NewServer(newSFTPDrivePaths(conn), sftp.WithServerWorkingDirectory(dir))
		if err == nil {
			err = server.Serve()
		}
		served <- err
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := sftp.NewClientPipe(conn, conn)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("C:/looks/like/a/path\n"), 50_000)
	file, err := client.Create("upload")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.ReadFrom(bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(dir, "upload")); err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("upload: %d bytes, %v", len(data), err)
	}
	opened, err := client.Open("upload")
	if err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(opened); err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("download: %d bytes, %v", len(data), err)
	}
	client.Close()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}
