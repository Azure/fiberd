//go:build linux

package hyperlight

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
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	fakehelper "github.com/Azure/fiberd/hack/hyperlight/fakehelper/helper"
	"github.com/Azure/fiberd/pkg/backend"
	"github.com/Azure/fiberd/pkg/handoff"
	"github.com/Azure/fiberd/pkg/tlsconf/tlsconftest"
)

func handoffStarter(facts string) *fakeStarter {
	s := says(facts)
	s.version += "\n" + handoffLine
	return s
}

func testHandoffIdentity(t *testing.T, grantUID string) (handoff.Identity, tlsconftest.Pair, *backend.Identity) {
	t.Helper()
	id, err := handoff.Derive(bytes.Repeat([]byte{9}, 32), grantUID)
	if err != nil {
		t.Fatal(err)
	}
	caller := tlsconftest.SelfSigned(t, &x509.Certificate{})
	der := caller.TLS().Certificate[0]
	sum := sha256.Sum256(der)
	callerHash := base64.RawURLEncoding.EncodeToString(sum[:])
	callerPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return id, caller, &backend.Identity{
		KeyPEM:    string(id.KeyPEM),
		CertPEM:   string(id.CertPEM),
		Caller:    callerHash,
		CallerPEM: string(callerPEM),
	}
}

func deliverSocket(ch *os.File, conn *os.File) error {
	rc, err := ch.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	ctlErr := rc.Control(func(fd uintptr) {
		sendErr = syscall.Sendmsg(int(fd), []byte{0}, syscall.UnixRights(int(conn.Fd())), nil, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL)
	})
	if ctlErr != nil {
		return ctlErr
	}
	return sendErr
}

func TestHandoffCapabilityAndRefusals(t *testing.T) {
	_, _, bid := testHandoffIdentity(t, "g1")

	t.Run("advertised only when --version names handoff", func(t *testing.T) {
		if newFake(t, Options{Helper: "helper"}, says(kvmIntel)).Handoff() {
			t.Fatal("Handoff = true without capability line")
		}
		if !newFake(t, Options{Helper: "helper"}, handoffStarter(kvmIntel)).Handoff() {
			t.Fatal("Handoff = false with capability line")
		}
		if !newFake(t, Options{Helper: "helper"}, &fakeStarter{version: fakehelper.Version}).Handoff() {
			t.Fatal("fakehelper does not advertise handoff")
		}
	})

	t.Run("a helper without handoff refuses handoff clone and resume", func(t *testing.T) {
		be := newFake(t, Options{Helper: "helper"}, says(kvmIntel))
		w, err := be.Warm(warmCtx(t), warmSpec(filepath.Join(t.TempDir(), "run", "g1")))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := be.Clone(context.Background(), w.ID, backend.FiberSpec{
			Fence: "g1/1/1", Endpoint: "handoff", Generation: 1, Deadline: time.Second, Identity: bid,
		}); err == nil || !strings.Contains(err.Error(), "does not advertise handoff") {
			t.Fatalf("Clone = %v, want capability refusal", err)
		}
		if _, err := be.Resume(context.Background(), backend.ResumeSpec{
			WarmID: w.ID, Dir: t.TempDir(), Fence: "g1/1/2", Endpoint: "handoff", Generation: 2,
			Deadline: time.Second, Handoff: true, Identity: bid,
		}); err == nil || !strings.Contains(err.Error(), "does not advertise handoff") {
			t.Fatalf("Resume = %v, want capability refusal", err)
		}
	})
}

func TestHandoffCloneParkResumeEndToEnd(t *testing.T) {
	be := newFake(t, Options{Helper: "helper"}, &fakeStarter{version: fakehelper.Version})
	runDir := filepath.Join(t.TempDir(), "run", "g1")
	w, err := be.Warm(warmCtx(t), warmSpec(runDir))
	if err != nil {
		t.Fatal(err)
	}

	id, caller, bid := testHandoffIdentity(t, "g1")
	stranger := tlsconftest.SelfSigned(t, &x509.Certificate{})

	channels := map[string]*os.File{}
	router := &handoff.Router{
		Deliver: func(fiberID string, conn *os.File) error {
			ch := channels[fiberID]
			if ch == nil {
				return errors.New("unknown fiber")
			}
			return deliverSocket(ch, conn)
		},
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	router.Advertise = "tcp://" + lis.Addr().String()
	go func() { _ = router.Serve(lis) }()

	fb, err := be.Clone(context.Background(), w.ID, backend.FiberSpec{
		Fence: "g1/1/1", Endpoint: "handoff", Generation: 1, Deadline: 2 * time.Second, Identity: bid,
	})
	if err != nil {
		t.Fatal(err)
	}
	if fb.Channel == nil {
		t.Fatal("Clone returned nil Channel for handoff fiber")
	}
	t.Cleanup(func() { _ = fb.Channel.Close() })
	channels[fb.ID] = fb.Channel
	rk1, err := router.Add(fb.ID)
	if err != nil {
		t.Fatal(err)
	}

	talk := func(routingKey string, cert tls.Certificate, cmd string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		d := tls.Dialer{Config: handoff.ClientConfig(routingKey, id.KeySHA256, cert)}
		c, err := d.DialContext(ctx, "tcp", lis.Addr().String())
		if err != nil {
			return "", err
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := fmt.Fprintln(c, cmd); err != nil {
			return "", err
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		return strings.TrimSpace(line), err
	}

	if got, err := talk(rk1, caller.TLS(), "incr"); err != nil || got != "1" {
		t.Fatalf("incr = %q, %v, want 1", got, err)
	}
	if _, err := talk(rk1, stranger.TLS(), "get"); err == nil {
		t.Fatal("stranger caller certificate was accepted")
	}

	// Park writes no key material to disk; Resume under a rotated caller
	// certificate restores state and pins the new caller certificate.
	parkDir := filepath.Join(t.TempDir(), "park")
	if err := be.Park(context.Background(), fb.ID, backend.ParkSpec{Dir: parkDir, Sync: false, Channel: fb.Channel}); err != nil {
		t.Fatal(err)
	}
	router.Remove(fb.ID)
	_ = fb.Channel.Close()
	<-be.Exits()

	entries, err := os.ReadDir(parkDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		raw, rerr := os.ReadFile(filepath.Join(parkDir, ent.Name()))
		if rerr != nil {
			t.Fatal(rerr)
		}
		if bytes.Contains(raw, []byte("PRIVATE KEY")) {
			t.Fatalf("parked file %s leaked private key", ent.Name())
		}
	}

	rotated := tlsconftest.SelfSigned(t, &x509.Certificate{})
	rotDER := rotated.TLS().Certificate[0]
	rotSum := sha256.Sum256(rotDER)
	rotIdentity := &backend.Identity{
		KeyPEM:    string(id.KeyPEM),
		CertPEM:   string(id.CertPEM),
		Caller:    base64.RawURLEncoding.EncodeToString(rotSum[:]),
		CallerPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rotDER})),
	}

	resumed, err := be.Resume(context.Background(), backend.ResumeSpec{
		WarmID: w.ID, Dir: parkDir, Fence: "g1/1/2", Endpoint: "handoff",
		Generation: 2, Deadline: 2 * time.Second, Handoff: true, Identity: rotIdentity,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resumed.Channel == nil {
		t.Fatal("Resume returned nil Channel for handoff fiber")
	}
	t.Cleanup(func() { _ = resumed.Channel.Close() })
	channels[resumed.ID] = resumed.Channel
	rk2, err := router.Add(resumed.ID)
	if err != nil {
		t.Fatal(err)
	}

	if got, err := talk(rk2, rotated.TLS(), "get"); err != nil || got != "1" {
		t.Fatalf("resumed get = %q, %v, want 1", got, err)
	}
	if got, err := talk(rk2, rotated.TLS(), "generation"); err != nil || got != "2" {
		t.Fatalf("resumed generation = %q, %v, want 2", got, err)
	}
	if _, err := talk(rk2, caller.TLS(), "get"); err == nil {
		t.Fatal("superseded caller certificate was accepted after resume")
	}

	// An expired caller context on a second Clone must fail without tearing
	// down the shared warm helper or the live resumed fiber.
	expCtx, cancelExp := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExp()
	if _, err := be.Clone(expCtx, w.ID, backend.FiberSpec{
		Fence: "g1/1/3", Endpoint: "handoff", Generation: 1, Identity: rotIdentity,
	}); err == nil {
		t.Fatal("expired-context Clone unexpectedly succeeded")
	}
	if got, err := talk(rk2, rotated.TLS(), "ping"); err != nil || got != "pong" {
		t.Fatalf("live fiber broken after sibling expired-context Clone: %q, %v", got, err)
	}

	if err := be.Kill(resumed.ID); err != nil {
		t.Fatal(err)
	}
	<-be.Exits()
}

func TestHandoffSessionTicketResumptionRefused(t *testing.T) {
	be := newFake(t, Options{Helper: "helper"}, &fakeStarter{version: fakehelper.Version})
	runDir := filepath.Join(t.TempDir(), "run", "g1")
	w, err := be.Warm(warmCtx(t), warmSpec(runDir))
	if err != nil {
		t.Fatal(err)
	}
	id, caller, bid := testHandoffIdentity(t, "g1")
	fb, err := be.Clone(context.Background(), w.ID, backend.FiberSpec{
		Fence: "g1/1/1", Endpoint: "handoff", Generation: 1, Deadline: 2 * time.Second, Identity: bid,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fb.Channel.Close() })

	router := &handoff.Router{
		Deliver: func(fiberID string, conn *os.File) error {
			if fiberID != fb.ID {
				return errors.New("unknown fiber")
			}
			return deliverSocket(fb.Channel, conn)
		},
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	go func() { _ = router.Serve(lis) }()
	rk, err := router.Add(fb.ID)
	if err != nil {
		t.Fatal(err)
	}

	sessionCache := tls.NewLRUClientSessionCache(8)
	cfg1 := handoff.ClientConfig(rk, id.KeySHA256, caller.TLS())
	cfg1.ClientSessionCache = sessionCache
	c1, err := (&tls.Dialer{Config: cfg1}).DialContext(context.Background(), "tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = fmt.Fprintln(c1, "ping")
	if line, rerr := bufio.NewReader(c1).ReadString('\n'); rerr != nil || strings.TrimSpace(line) != "pong" {
		t.Fatalf("initial ping = %q, %v", line, rerr)
	}
	_ = c1.Close()

	// Attempt to reconnect using the cached TLS 1.3 session ticket WITHOUT
	// presenting the bound client certificate: MUST fail handshake/read!
	cfg2 := handoff.ClientConfig(rk, id.KeySHA256, tls.Certificate{})
	cfg2.ClientSessionCache = sessionCache
	c2, err := (&tls.Dialer{Config: cfg2}).DialContext(context.Background(), "tcp", lis.Addr().String())
	if err == nil {
		_ = c2.SetDeadline(time.Now().Add(500 * time.Millisecond))
		_, werr := fmt.Fprintln(c2, "ping")
		line, rerr := bufio.NewReader(c2).ReadString('\n')
		_ = c2.Close()
		if werr == nil && rerr == nil && strings.TrimSpace(line) == "pong" {
			t.Fatal("cached TLS 1.3 session ticket bypassed fresh client-certificate proof")
		}
	}

	_ = be.Kill(fb.ID)
	<-be.Exits()
}

func TestStalledHelperAndCanceledCloneHonorContext(t *testing.T) {
	unblockHelper := make(chan struct{})
	var sawCanceledClone bool
	var sawMu sync.Mutex
	st := handoffStarter(kvmIntel)
	st.body = func(r *fakeRun) {
		_, _ = fmt.Fprintln(r.ctl, "READY "+kvmIntel)
		rd := bufio.NewReader(r.ctl)
		// Answer Warm's probe CLONE and KILL cleanly, then stop reading until unblocked.
		for i := 0; i < 2; i++ {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			f := strings.Fields(line)
			switch f[0] {
			case "CLONE":
				_, _ = fmt.Fprintf(r.ctl, "CLONED %s\n", f[1])
			case "KILL":
				_, _ = fmt.Fprintf(r.ctl, "EXITED %s exit:0\n", f[1])
			}
		}
		<-unblockHelper
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			if strings.Contains(line, "g1/1/canceled") {
				sawMu.Lock()
				sawCanceledClone = true
				sawMu.Unlock()
			}
		}
	}

	be := newFake(t, Options{Helper: "helper"}, st)
	w, err := be.Warm(warmCtx(t), warmSpec(filepath.Join(t.TempDir(), "run", "g1")))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Pre-canceled Clone must return context.Canceled without dispatching CLONE.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := be.Clone(canceledCtx, w.ID, backend.FiberSpec{
		Fence: "g1/1/canceled", Endpoint: "/tmp/c.sock", Generation: 1, Deadline: time.Second,
	}); !errors.Is(err, context.Canceled) {
		close(unblockHelper)
		t.Fatalf("canceled Clone = %v, want context.Canceled", err)
	}

	// 2. Saturate the helper's unix socket buffer via one slow writer holding
	// the write lock, then verify a 50ms-deadline Clone fails within 250ms
	// rather than blocking behind 5-second sendTimeouts.
	be.mu.Lock()
	h := be.warms[w.ID]
	be.mu.Unlock()
	bigPayload := bytes.Repeat([]byte("A"), 2<<20)
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		slowCtx, cancelSlow := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancelSlow()
		_, _ = be.Clone(slowCtx, w.ID, backend.FiberSpec{
			Fence: "g1/1/slow", Endpoint: "/tmp/s.sock", Generation: 1, Payload: bigPayload, Deadline: 600 * time.Millisecond,
		})
	}()
	time.Sleep(30 * time.Millisecond)

	startFast := time.Now()
	fastCtx, cancelFast := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelFast()
	_, fastErr := be.Clone(fastCtx, w.ID, backend.FiberSpec{
		Fence: "g1/1/fast", Endpoint: "/tmp/f.sock", Generation: 1, Deadline: 50 * time.Millisecond,
	})
	elapsed := time.Since(startFast)
	close(unblockHelper)
	<-slowDone
	_ = h

	if !errors.Is(fastErr, context.DeadlineExceeded) || elapsed > 300*time.Millisecond {
		t.Fatalf("short-deadline Clone behind stalled helper took %s (err=%v), want <=300ms context.DeadlineExceeded", elapsed, fastErr)
	}
	sawMu.Lock()
	dispatchedCanceled := sawCanceledClone
	sawMu.Unlock()
	if dispatchedCanceled {
		t.Fatal("pre-canceled Clone was still dispatched to helper")
	}
}

func TestAbortedCloneAndResumeRetryKillPastLongWriteSemaphore(t *testing.T) {
	for _, op := range []string{"clone", "resume"} {
		t.Run(op, func(t *testing.T) {
			lineArrived := make(chan struct{})
			killArrived := make(chan struct{})
			targetFence := "g1/1/late-" + op

			st := handoffStarter(kvmIntel)
			st.body = func(r *fakeRun) {
				_, _ = fmt.Fprintln(r.ctl, "READY "+kvmIntel)
				rd := bufio.NewReader(r.ctl)
				for {
					line, err := rd.ReadString('\n')
					if err != nil {
						return
					}
					f := strings.Fields(line)
					if len(f) < 2 {
						continue
					}
					switch {
					case f[1] == "g1/probe" && f[0] == "CLONE":
						_, _ = fmt.Fprintf(r.ctl, "CLONED %s\n", f[1])
					case f[1] == "g1/probe" && f[0] == "KILL":
						_, _ = fmt.Fprintf(r.ctl, "EXITED %s exit:0\n", f[1])
					case f[1] == targetFence && (f[0] == "CLONE" || f[0] == "RESUME"):
						close(lineArrived)
						// Withhold CLONED so the caller's deadline expires after dispatch.
					case f[1] == targetFence && f[0] == "KILL":
						_, _ = fmt.Fprintf(r.ctl, "EXITED %s exit:137\n", f[1])
						close(killArrived)
					}
				}
			}

			be := newFake(t, Options{Helper: "helper"}, st)
			w, err := be.Warm(warmCtx(t), warmSpec(filepath.Join(t.TempDir(), "run", "g1")))
			if err != nil {
				t.Fatal(err)
			}
			be.mu.Lock()
			h := be.warms[w.ID]
			be.mu.Unlock()

			// Hold writeSem for 220ms (>100ms) as soon as CLONE/RESUME is dispatched!
			semReleased := make(chan struct{})
			go func() {
				<-lineArrived
				wsem := h.writeSem()
				<-wsem
				time.Sleep(220 * time.Millisecond)
				wsem <- struct{}{}
				close(semReleased)
			}()

			if op == "clone" {
				_, err = be.Clone(context.Background(), w.ID, backend.FiberSpec{
					Fence: targetFence, Endpoint: "/tmp/late.sock", Generation: 1, Deadline: 40 * time.Millisecond,
				})
			} else {
				_, err = be.Resume(context.Background(), backend.ResumeSpec{
					WarmID: w.ID, Fence: targetFence, Dir: t.TempDir(), Endpoint: "/tmp/late.sock", Generation: 2, Deadline: 40 * time.Millisecond,
				})
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s err = %v, want context.DeadlineExceeded", op, err)
			}
			<-semReleased

			select {
			case <-killArrived:
			case <-time.After(time.Second):
				t.Fatalf("timed out waiting for retried KILL of %s after write semaphore held >100ms", targetFence)
			}
		})
	}
}

func TestBlockedWriteInterruptsOnContextCancelWithoutPoisoningNextWriter(t *testing.T) {
	unblockRead := make(chan struct{})
	healthyAck := make(chan struct{})

	st := handoffStarter(kvmIntel)
	st.body = func(r *fakeRun) {
		_, _ = fmt.Fprintln(r.ctl, "READY "+kvmIntel)
		rd := bufio.NewReader(r.ctl)
		for i := 0; i < 2; i++ {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			f := strings.Fields(line)
			switch f[0] {
			case "CLONE":
				_, _ = fmt.Fprintf(r.ctl, "CLONED %s\n", f[1])
			case "KILL":
				_, _ = fmt.Fprintf(r.ctl, "EXITED %s exit:0\n", f[1])
			}
		}
		// Stop reading so the 2 MiB write blocks in the kernel socket buffer!
		<-unblockRead
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "KILL g1/1/after-cancel") {
				close(healthyAck)
			}
		}
	}

	be := newFake(t, Options{Helper: "helper"}, st)
	w, err := be.Warm(warmCtx(t), warmSpec(filepath.Join(t.TempDir(), "run", "g1")))
	if err != nil {
		t.Fatal(err)
	}
	be.mu.Lock()
	h := be.warms[w.ID]
	be.mu.Unlock()

	// Pre-fill h.ctl's kernel send buffer with harmless blank lines until EAGAIN
	// so sendCtx blocks at byte 0 (`wroteAny == false`, keeping h.ctl open!) and
	// we can verify BOTH immediate cancellation AND that the same helper's socket
	// is not poisoned for the next writer!
	rawConn, err := h.ctl.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	newlines := bytes.Repeat([]byte("\n"), 16<<10)
	if err := rawConn.Control(func(fd uintptr) {
		for {
			_, werr := syscall.Write(int(fd), newlines)
			if werr != nil {
				break
			}
		}
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, wErr := h.sendCtx(ctx, []byte("KILL g1/1/blocked\n"), nil)
		done <- wErr
	}()
	time.Sleep(40 * time.Millisecond)
	cancel()

	var gotErr error
	select {
	case gotErr = <-done:
	case <-time.After(500 * time.Millisecond):
		close(unblockRead)
		t.Fatalf("blocked sendCtx ignored ctx cancellation (still stuck after %s)", time.Since(start))
	}
	elapsed := time.Since(start)
	close(unblockRead)
	if !errors.Is(gotErr, context.Canceled) || elapsed > 500*time.Millisecond {
		t.Fatalf("canceled sendCtx = (%v, %s), want (context.Canceled, <=500ms)", gotErr, elapsed)
	}

	// Verify next writer on the SAME helper socket succeeds cleanly (`SetWriteDeadline`
	// was cleared before `wsem` was released)!
	if err := h.send([]byte("KILL g1/1/after-cancel\n"), nil); err != nil {
		t.Fatalf("subsequent send on same helper failed: %v", err)
	}
	select {
	case <-healthyAck:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for subsequent command on same helper after canceled write")
	}
}
