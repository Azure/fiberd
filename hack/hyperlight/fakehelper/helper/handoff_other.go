//go:build !linux

package helper

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"strings"
)

type lineReader struct {
	r *bufio.Reader
}

func newLineReader(ctl net.Conn) *lineReader {
	return &lineReader{r: bufio.NewReader(ctl)}
}

func (lr *lineReader) next() (string, *os.File, error) {
	line, err := lr.r.ReadString('\n')
	if err != nil && (len(line) == 0 || !errors.Is(err, io.EOF)) {
		return "", nil, err
	}
	if len(line) == 0 {
		return "", nil, io.EOF
	}
	return strings.TrimRight(line, "\r\n"), nil, nil
}

type handoffServer struct{}

func openHandoff(_ *os.File, _, _ string, _ int, _ []byte) (*handoffServer, error) {
	return nil, errors.New("handoff unsupported on this platform")
}

func (*handoffServer) startAccept(*sandbox) {}
func (*handoffServer) pauseAccept()         {}
func (*handoffServer) Close() error         { return nil }
