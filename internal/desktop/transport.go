package desktop

import (
	"bufio"
	"errors"
	"io"
	"net"
)

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func readLine(reader *bufio.Reader, limit int) ([]byte, error) {
	var result []byte
	for {
		part, err := reader.ReadSlice('\n')
		if len(result)+len(part) > limit {
			return nil, errors.New("message too large")
		}
		result = append(result, part...)
		if err == nil {
			return result, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, errors.New("incomplete message")
		}
	}
}

func bridge(left net.Conn, right net.Conn) {
	done := make(chan struct{}, 1)
	go func() { io.Copy(left, right); left.Close(); right.Close(); done <- struct{}{} }()
	io.Copy(right, left)
	left.Close()
	right.Close()
	<-done
}
