//go:build linux

package helper

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Azure/fiberd/pkg/backend"
)

type lineReader struct {
	uc  *net.UnixConn
	raw syscall.RawConn
	r   *bufio.Reader
}

func newLineReader(ctl net.Conn) *lineReader {
	if uc, ok := ctl.(*net.UnixConn); ok {
		if raw, err := uc.SyscallConn(); err == nil {
			return &lineReader{uc: uc, raw: raw}
		}
	}
	return &lineReader{r: bufio.NewReader(ctl)}
}

func (lr *lineReader) next() (string, *os.File, error) {
	if lr.uc == nil {
		line, err := lr.r.ReadString('\n')
		if err != nil && (len(line) == 0 || !errors.Is(err, io.EOF)) {
			return "", nil, err
		}
		if len(line) == 0 {
			return "", nil, io.EOF
		}
		return strings.TrimRight(line, "\r\n"), nil, nil
	}
	var lineBuf []byte
	var passed *os.File
	peekBuf := make([]byte, 4096)
	oobBuf := make([]byte, syscall.CmsgSpace(4*4))
	for {
		var peekN int
		var peekErr error
		rerr := lr.raw.Read(func(fd uintptr) bool {
			peekN, _, peekErr = syscall.Recvfrom(int(fd), peekBuf, syscall.MSG_PEEK)
			return !errors.Is(peekErr, syscall.EAGAIN) && !errors.Is(peekErr, syscall.EINTR)
		})
		if rerr != nil {
			if passed != nil {
				_ = passed.Close()
			}
			return "", nil, rerr
		}
		if peekErr != nil {
			if passed != nil {
				_ = passed.Close()
			}
			return "", nil, peekErr
		}
		if peekN == 0 {
			if len(lineBuf) == 0 {
				if passed != nil {
					_ = passed.Close()
				}
				return "", nil, io.EOF
			}
			return strings.TrimRight(string(lineBuf), "\r\n"), passed, nil
		}
		want := peekN
		if idx := bytes.IndexByte(peekBuf[:peekN], '\n'); idx >= 0 {
			want = idx + 1
		}
		chunk := make([]byte, want)
		n, oobn, _, _, err := lr.uc.ReadMsgUnix(chunk, oobBuf)
		if oobn > 0 {
			if cmsgs, cerr := syscall.ParseSocketControlMessage(oobBuf[:oobn]); cerr == nil {
				for _, cm := range cmsgs {
					if fds, ferr := syscall.ParseUnixRights(&cm); ferr == nil {
						for _, fd := range fds {
							syscall.CloseOnExec(fd)
							if passed == nil {
								passed = os.NewFile(uintptr(fd), "handoff-channel")
							} else {
								_ = syscall.Close(fd)
							}
						}
					}
				}
			}
		}
		if err != nil {
			if passed != nil {
				_ = passed.Close()
			}
			return "", nil, err
		}
		if n == 0 {
			if len(lineBuf) == 0 {
				if passed != nil {
					_ = passed.Close()
				}
				return "", nil, io.EOF
			}
			return strings.TrimRight(string(lineBuf), "\r\n"), passed, nil
		}
		lineBuf = append(lineBuf, chunk[:n]...)
		if lineBuf[len(lineBuf)-1] == '\n' {
			return strings.TrimRight(string(lineBuf), "\r\n"), passed, nil
		}
	}
}

type handoffServer struct {
	ch       *net.UnixConn
	tlsCfg   *tls.Config
	mu       sync.Mutex
	closed   bool
	loopDone chan struct{}
}

func openHandoff(chFile *os.File, wantFence, wantKind string, wantGen int, wantPayload []byte) (*handoffServer, error) {
	if chFile == nil {
		return nil, errors.New("handoff clone/resume missing channel descriptor")
	}
	conn, err := net.FileConn(chFile)
	_ = chFile.Close()
	if err != nil {
		return nil, err
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("handoff channel is not a unix socket")
	}
	recBuf := make([]byte, backend.RecordMax)
	n, _, _, _, err := uc.ReadMsgUnix(recBuf, nil)
	if err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("read incarnation record: %w", err)
	}
	inc, err := backend.ParseIncarnation(recBuf[:n])
	clear(recBuf[:n])
	if err != nil {
		_ = uc.Close()
		return nil, err
	}
	if inc.Fence != wantFence {
		_ = uc.Close()
		return nil, fmt.Errorf("incarnation fence %q != %q", inc.Fence, wantFence)
	}
	if inc.Generation != wantGen {
		_ = uc.Close()
		return nil, fmt.Errorf("incarnation generation %d != %d", inc.Generation, wantGen)
	}
	if inc.Kind != wantKind {
		_ = uc.Close()
		return nil, fmt.Errorf("incarnation kind %q != %q", inc.Kind, wantKind)
	}
	if inc.Endpoint != "handoff" {
		_ = uc.Close()
		return nil, fmt.Errorf("incarnation endpoint %q != \"handoff\"", inc.Endpoint)
	}
	if !bytes.Equal(inc.Payload, wantPayload) {
		_ = uc.Close()
		return nil, errors.New("incarnation payload does not match command")
	}
	if inc.Identity == nil {
		_ = uc.Close()
		return nil, errors.New("incarnation record missing handoff identity")
	}
	callerBlock, callerRest := pem.Decode([]byte(inc.Identity.CallerPEM))
	if callerBlock == nil || callerBlock.Type != "CERTIFICATE" || len(callerBlock.Bytes) == 0 || strings.TrimSpace(string(callerRest)) != "" {
		_ = uc.Close()
		return nil, errors.New("incarnation caller_cert_pem must contain exactly one CERTIFICATE block")
	}
	if _, err := x509.ParseCertificate(callerBlock.Bytes); err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("parse incarnation caller_cert_pem: %w", err)
	}
	callerSum := sha256.Sum256(callerBlock.Bytes)
	if gotHash := base64.RawURLEncoding.EncodeToString(callerSum[:]); gotHash != inc.Identity.Caller {
		_ = uc.Close()
		return nil, fmt.Errorf("incarnation caller_cert_pem x5t#S256 %q != %q", gotHash, inc.Identity.Caller)
	}
	wantCallerDER := append([]byte(nil), callerBlock.Bytes...)

	pair, err := tls.X509KeyPair([]byte(inc.Identity.CertPEM), []byte(inc.Identity.KeyPEM))
	if err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("load handoff keypair: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{pair},
		ClientAuth:             tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("missing caller certificate")
			}
			if !bytes.Equal(raw[0], wantCallerDER) {
				return errors.New("caller certificate does not match bound caller leaf")
			}
			return nil
		},
	}
	return &handoffServer{ch: uc, tlsCfg: tlsCfg}, nil
}

func (hs *handoffServer) startAccept(b *sandbox) {
	if hs == nil {
		return
	}
	hs.mu.Lock()
	if hs.closed || hs.loopDone != nil {
		hs.mu.Unlock()
		return
	}
	_ = hs.ch.SetReadDeadline(time.Time{})
	done := make(chan struct{})
	hs.loopDone = done
	hs.mu.Unlock()
	b.h.spawn(func() { b.serveHandoff(hs, done) })
}

func (hs *handoffServer) pauseAccept() {
	if hs == nil {
		return
	}
	hs.mu.Lock()
	done := hs.loopDone
	if done != nil {
		_ = hs.ch.SetReadDeadline(time.Unix(1, 0))
	}
	hs.mu.Unlock()
	if done != nil {
		<-done
	}
}

func (hs *handoffServer) Close() error {
	if hs == nil || hs.ch == nil {
		return nil
	}
	hs.mu.Lock()
	hs.closed = true
	err := hs.ch.Close()
	hs.mu.Unlock()
	return err
}

func (b *sandbox) serveHandoff(hs *handoffServer, done chan struct{}) {
	defer func() {
		hs.mu.Lock()
		if hs.loopDone == done {
			hs.loopDone = nil
		}
		hs.mu.Unlock()
		close(done)
	}()
	dummy := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(4*4))
	for {
		_, oobn, _, _, err := hs.ch.ReadMsgUnix(dummy, oob)
		if err != nil {
			return
		}
		var conns []net.Conn
		if oobn > 0 {
			if cmsgs, cerr := syscall.ParseSocketControlMessage(oob[:oobn]); cerr == nil {
				for _, cm := range cmsgs {
					if fds, ferr := syscall.ParseUnixRights(&cm); ferr == nil {
						for _, fd := range fds {
							syscall.CloseOnExec(fd)
							f := os.NewFile(uintptr(fd), "handoff-conn")
							c, ferr2 := net.FileConn(f)
							_ = f.Close()
							if ferr2 == nil {
								conns = append(conns, c)
							}
						}
					}
				}
			}
		}
		for _, rawConn := range conns {
			tc := tls.Server(rawConn, hs.tlsCfg)
			b.mu.Lock()
			if b.ended {
				b.mu.Unlock()
				_ = tc.Close()
				continue
			}
			b.conns[tc] = struct{}{}
			b.mu.Unlock()
			b.h.spawn(func() {
				hctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				herr := tc.HandshakeContext(hctx)
				cancel()
				if herr != nil {
					_ = tc.Close()
					b.mu.Lock()
					delete(b.conns, tc)
					b.mu.Unlock()
					return
				}
				b.client(tc)
			})
		}
	}
}
