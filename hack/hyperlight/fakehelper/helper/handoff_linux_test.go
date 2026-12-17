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
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Azure/fiberd/pkg/backend"
	"github.com/Azure/fiberd/pkg/handoff"
	"github.com/Azure/fiberd/pkg/tlsconf/tlsconftest"
)

func makeTestIdentity(t *testing.T, grantUID string) (handoff.Identity, tlsconftest.Pair, *backend.Identity) {
	t.Helper()
	id, err := handoff.Derive(bytes.Repeat([]byte{7}, 32), grantUID)
	if err != nil {
		t.Fatal(err)
	}
	caller := tlsconftest.SelfSigned(t, &x509.Certificate{})
	der := caller.TLS().Certificate[0]
	sum := sha256.Sum256(der)
	callerPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return id, caller, &backend.Identity{
		KeyPEM:    string(id.KeyPEM),
		CertPEM:   string(id.CertPEM),
		Caller:    base64.RawURLEncoding.EncodeToString(sum[:]),
		CallerPEM: string(callerPEM),
	}
}

func startFakeHelperInstance(t *testing.T) (*net.UnixConn, *bufio.Reader) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	hostF := os.NewFile(uintptr(fds[0]), "ctl-host")
	helperF := os.NewFile(uintptr(fds[1]), "ctl-helper")
	hostConn, err := net.FileConn(hostF)
	_ = hostF.Close()
	if err != nil {
		_ = helperF.Close()
		t.Fatal(err)
	}
	helperConn, err := net.FileConn(helperF)
	_ = helperF.Close()
	if err != nil {
		_ = hostConn.Close()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Serve(helperConn, io.Discard, "")
		_ = helperConn.Close()
	}()
	t.Cleanup(func() {
		_ = hostConn.Close()
		<-done
	})
	uc := hostConn.(*net.UnixConn)
	rd := bufio.NewReader(uc)
	ready, err := rd.ReadString('\n')
	if err != nil || !strings.HasPrefix(ready, "READY ") {
		t.Fatalf("READY = %q, %v", ready, err)
	}
	return uc, rd
}

func passSocketOverChannel(t *testing.T, ch *os.File) net.Conn {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	callerF := os.NewFile(uintptr(fds[0]), "caller-tcp")
	fiberF := os.NewFile(uintptr(fds[1]), "fiber-tcp")
	defer func() { _ = fiberF.Close() }()

	rc, err := ch.SyscallConn()
	if err != nil {
		_ = callerF.Close()
		t.Fatal(err)
	}
	var sendErr error
	if ctlErr := rc.Control(func(fd uintptr) {
		sendErr = syscall.Sendmsg(int(fd), []byte{0}, syscall.UnixRights(int(fiberF.Fd())), nil, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL)
	}); ctlErr != nil {
		_ = callerF.Close()
		t.Fatal(ctlErr)
	}
	if sendErr != nil {
		_ = callerF.Close()
		t.Fatal(sendErr)
	}
	c, err := net.FileConn(callerF)
	_ = callerF.Close()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func dialHandoffOverChannel(t *testing.T, ch *os.File, srvID handoff.Identity, caller tlsconftest.Pair) string {
	t.Helper()
	raw := passSocketOverChannel(t, ch)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(srvID.CertPEM) {
		t.Fatal("append server cert")
	}
	tc := tls.Client(raw, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ServerName:   "rktest00000000000000000001.fiberd",
		RootCAs:      roots,
		Certificates: []tls.Certificate{caller.TLS()},
	})
	defer func() { _ = tc.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		t.Fatalf("handoff TLS handshake failed: %v", err)
	}
	if _, err := tc.Write([]byte("fence\n")); err != nil {
		t.Fatalf("write fence command: %v", err)
	}
	reply, err := bufio.NewReader(tc).ReadString('\n')
	if err != nil {
		t.Fatalf("read fence reply: %v", err)
	}
	return strings.TrimSpace(reply)
}

func TestOpenHandoffRejectsMetadataAndCallerCertMismatches(t *testing.T) {
	_, _, baseID := makeTestIdentity(t, "g1")
	otherCaller := tlsconftest.SelfSigned(t, &x509.Certificate{})
	otherPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherCaller.TLS().Certificate[0]}))

	cases := []struct {
		name   string
		mutate func(*backend.Incarnation)
	}{
		{
			name:   "wrong_generation",
			mutate: func(inc *backend.Incarnation) { inc.Generation = 9 },
		},
		{
			name:   "wrong_kind",
			mutate: func(inc *backend.Incarnation) { inc.Kind = "resume" },
		},
		{
			name:   "wrong_endpoint",
			mutate: func(inc *backend.Incarnation) { inc.Endpoint = "/tmp/direct.sock" },
		},
		{
			name: "extra_cert_in_caller_pem",
			mutate: func(inc *backend.Incarnation) {
				cp := *inc.Identity
				cp.CallerPEM += otherPEM
				inc.Identity = &cp
			},
		},
		{
			name: "caller_pem_mismatch_x5t",
			mutate: func(inc *backend.Incarnation) {
				cp := *inc.Identity
				cp.CallerPEM = otherPEM
				inc.Identity = &cp
			},
		},
	}

	uc, rd := startFakeHelperInstance(t)
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fence := fmt.Sprintf("g1/1/%d", i+1)
			idCopy := *baseID
			inc := backend.Incarnation{
				Generation: 1,
				Kind:       "clone",
				Fence:      fence,
				Endpoint:   "handoff",
				Identity:   &idCopy,
			}
			tc.mutate(&inc)
			hostEnd, fiberEnd, err := backend.Channel(nil, inc)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hostEnd.Close() }()

			cmd := fmt.Sprintf("CLONE %s handoff 500 - 1 %s\n", fence, seed)
			_, _, wErr := uc.WriteMsgUnix([]byte(cmd), syscall.UnixRights(int(fiberEnd.Fd())), nil)
			_ = fiberEnd.Close()
			if wErr != nil {
				t.Fatal(wErr)
			}
			reply, rErr := rd.ReadString('\n')
			if rErr != nil {
				t.Fatal(rErr)
			}
			if !strings.HasPrefix(reply, "ERROR "+fence+" ") {
				t.Fatalf("for %s got %q, want ERROR %s ...", tc.name, reply, fence)
			}
		})
	}
}

func TestHandoffParkPreservesChannelOnFailureAndSyncCapture(t *testing.T) {
	srvID, caller, bid := makeTestIdentity(t, "g-park")
	uc, rd := startFakeHelperInstance(t)

	fence := "g-park/1/1"
	hostEnd, fiberEnd, err := backend.Channel(nil, backend.Incarnation{
		Generation: 1,
		Kind:       "clone",
		Fence:      fence,
		Endpoint:   "handoff",
		Identity:   bid,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hostEnd.Close() }()

	cmd := fmt.Sprintf("CLONE %s handoff 500 - 1 %s\n", fence, seed)
	_, _, err = uc.WriteMsgUnix([]byte(cmd), syscall.UnixRights(int(fiberEnd.Fd())), nil)
	_ = fiberEnd.Close()
	if err != nil {
		t.Fatal(err)
	}
	// Read CLONED + initial W.
	for range 2 {
		if _, err := rd.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
	}
	if got := dialHandoffOverChannel(t, hostEnd, srvID, caller); got != fence {
		t.Fatalf("initial handoff reply = %q, want %q", got, fence)
	}

	// 1. Failed PARK (unwritable dir under a regular file) MUST restore handoff acceptance!
	blockerFile := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blockerFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(uc, "PARK %s %s 1\n", fence, filepath.Join(blockerFile, "sub")); err != nil {
		t.Fatal(err)
	}
	parkErrLine, err := rd.ReadString('\n')
	if err != nil || !strings.HasPrefix(parkErrLine, "ERROR "+fence+" ") {
		t.Fatalf("failed PARK reply = %q, %v", parkErrLine, err)
	}
	if got := dialHandoffOverChannel(t, hostEnd, srvID, caller); got != fence {
		t.Fatalf("handoff unreachable after failed PARK: got %q, want %q", got, fence)
	}

	// 2. Successful sync PARK (sync=1) MUST keep the surviving fiber reachable on
	// the preserved channel while awaiting KILL (covering host manifest/fsync rollback)!
	syncDir := filepath.Join(t.TempDir(), "sync-park")
	if _, err := fmt.Fprintf(uc, "PARK %s %s 1\n", fence, syncDir); err != nil {
		t.Fatal(err)
	}
	parkOKLine, err := rd.ReadString('\n')
	if err != nil || !strings.HasPrefix(parkOKLine, "PARKED "+fence+" ") {
		t.Fatalf("sync PARK reply = %q, %v", parkOKLine, err)
	}
	if got := dialHandoffOverChannel(t, hostEnd, srvID, caller); got != fence {
		t.Fatalf("handoff unreachable after sync PARK while awaiting KILL: got %q, want %q", got, fence)
	}

	// 3. Subsequent KILL closes the channel and emits EXITED.
	if _, err := fmt.Fprintf(uc, "KILL %s\n", fence); err != nil {
		t.Fatal(err)
	}
	exitLine, err := rd.ReadString('\n')
	if err != nil || !strings.HasPrefix(exitLine, "EXITED "+fence+" ") {
		t.Fatalf("KILL reply = %q, %v", exitLine, err)
	}
}
