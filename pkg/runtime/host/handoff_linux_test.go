//go:build linux

package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/Azure/fiberd/pkg/backend"
	"github.com/Azure/fiberd/pkg/core"
)

// callerDER stands in for the DER certificate a clone arrives under in
// the tests of this package, whose fake backends never open TLS.
var callerDER = []byte("caller der")

// callerPEM is callerDER as the record carries it.
var callerPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: callerDER})

// callerCertHash is the x5t#S256 of callerDER, which a record names its
// caller by.
var callerCertHash = func() string {
	sum := sha256.Sum256(callerDER)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}()

// TestIdentityFor checks that a handoff fiber's record takes the grant's
// key and certificate, the hash of the caller's certificate and that
// certificate as PEM, as libfiberzygote parses it. The grant names the
// caller's key, which no fiber could match a certificate against. A
// clone without the caller's certificate, as one without mutual TLS,
// gets no identity, and neither does a grant whose identity was never
// prepared or names no caller.
func TestIdentityFor(t *testing.T) {
	cases := []struct {
		name       string
		prepared   bool
		caller     string
		callerCert []byte
		wantErr    string
	}{
		{name: "the record names the caller by its certificate's hash, not the grant's key thumbprint", prepared: true, caller: "jkt", callerCert: callerDER},
		{name: "no caller certificate", prepared: true, caller: "jkt", wantErr: "no caller certificate"},
		{name: "no caller", prepared: true, callerCert: callerDER, wantErr: "names no caller"},
		{name: "no identity prepared", caller: "jkt", callerCert: callerDER, wantErr: "no handoff identity prepared"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runtime{cfg: Config{HandoffKey: handoffKey}}
			if tc.prepared {
				if err := r.prepareIdentity("g1", tc.caller); err != nil {
					t.Fatal(err)
				}
			}
			id, err := r.identityFor("g1", tc.callerCert)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("identityFor = %+v, %v, want an error mentioning %q", id, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			had := r.identities["g1"].id
			if id.KeyPEM != string(had.KeyPEM) || id.CertPEM != string(had.CertPEM) || id.CallerPEM != string(callerPEM) {
				t.Fatalf("identity = %+v, want the grant's and the caller's certificate", id)
			}
			if id.Caller != callerCertHash || id.Caller == tc.caller {
				t.Fatalf("record caller = %q, want the certificate's hash %q and never the grant's %q", id.Caller, callerCertHash, tc.caller)
			}
		})
	}
}

// TestIdentityLifecycle checks that a grant's identity is held from
// PrepareTemplate until its warm instance ends, then dropped so the home does
// not keep every admitted grant's key for its lifetime. It is derived from
// the home's key, so a grant prepared again gets the same one.
func TestIdentityLifecycle(t *testing.T) {
	cases := []struct {
		name string
		// steps run in order, each "prepare" or "forget" for grant ga.
		steps []string
		// held is whether ga's identity must be in memory afterwards.
		held bool
	}{
		{name: "prepared identity is held", steps: []string{"prepare"}, held: true},
		{name: "dropped when the warm instance ends", steps: []string{"prepare", "forget"}},
		{name: "forgetting an unknown grant is harmless", steps: []string{"forget"}},
		{name: "prepared again after the drop", steps: []string{"prepare", "forget", "prepare"}, held: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runtime{cfg: Config{HandoffKey: bytes.Repeat([]byte{7}, 32)}}
			var first handoffIdentity
			for i, s := range tc.steps {
				switch s {
				case "prepare":
					if err := r.prepareIdentity("ga", "jkt"); err != nil {
						t.Fatal(err)
					}
					if i == 0 {
						first = r.identities["ga"]
					}
				case "forget":
					r.forgetIdentity("ga")
				}
			}
			got, ok := r.identities["ga"]
			if ok != tc.held {
				t.Fatalf("identity held = %v, want %v", ok, tc.held)
			}
			if ok && first.id.KeySHA256 != "" && got.id.KeySHA256 != first.id.KeySHA256 {
				t.Fatalf("identity changed across a drop: %s then %s", first.id.KeySHA256, got.id.KeySHA256)
			}
		})
	}
}

// TestCanHandoff checks that a home gives its fibers a channel when its
// backend takes one, and hands connections to them only when a router
// gives them out as well.
func TestCanHandoff(t *testing.T) {
	cases := []struct {
		name     string
		be       backend.Backend
		router   bool
		channels bool
		want     bool
	}{
		{name: "a backend without channels", be: newFakeBackend(core.TierWarm), router: true},
		{name: "a backend that says no", be: &struct {
			*fakeBackend
			handoffMixin
		}{newFakeBackend(core.TierWarm), handoffMixin{false}}, router: true},
		{name: "a channel backend without a router", be: newSandboxBackend(core.TierSnapshot), channels: true},
		{name: "a channel backend with a router", be: newSandboxBackend(core.TierSnapshot), router: true, channels: true, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runtime{be: tc.be}
			if tc.router {
				r.cfg.Handoff = handoffRouter()
			}
			if got := r.canHandoff(); got != tc.want || r.HandsOff() != tc.want {
				t.Fatalf("canHandoff = %v, HandsOff = %v, want %v", got, r.HandsOff(), tc.want)
			}
			if r.channels() != tc.channels {
				t.Fatalf("channels = %v, want %v", r.channels(), tc.channels)
			}
			if tc.want {
				return
			}
			if _, _, _, ok := r.HandoffRoute("g1/1/1"); ok {
				t.Fatal("a home without handoff routes a fiber")
			}
		})
	}
}

// recvHandoff reads one message from a handoff channel's fiber end, the
// bytes and the file descriptors passed with them.
func recvHandoff(t *testing.T, fd int) ([]byte, []int) {
	t.Helper()
	buf, oob := make([]byte, 64<<10), make([]byte, 256)
	n, oobn, _, _, err := syscall.Recvmsg(fd, buf, oob, syscall.MSG_DONTWAIT)
	if err != nil {
		t.Fatalf("recvmsg: %v", err)
	}
	var fds []int
	if oobn > 0 {
		msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range msgs {
			got, err := syscall.ParseUnixRights(&m)
			if err != nil {
				t.Fatal(err)
			}
			fds = append(fds, got...)
		}
	}
	return buf[:n], fds
}

// TestDeliver checks that a connection reaches a ready handoff fiber as one
// zero byte with the socket attached, and every other fiber or state is
// refused without blocking.
func TestDeliver(t *testing.T) {
	g := core.Grant{UID: "g1", TemplateDigest: "sha256:tmpl", WBudgetBytes: 64 << 20, Policy: core.Policy{EndpointMode: core.EndpointHandoff}, CallerThumbprint: "jkt"}
	direct := core.Grant{UID: "g2", TemplateDigest: "sha256:tmpl", WBudgetBytes: 64 << 20}
	cases := []struct {
		name string
		// target picks the fiber to deliver to and may change its state.
		target  func(t *testing.T, r *Runtime, be *sandboxBackend, handoff, direct string) string
		wantErr error
		// delivered is whether the fiber's end must hold the connection.
		delivered bool
	}{
		{name: "a ready handoff fiber takes the connection", target: func(_ *testing.T, _ *Runtime, _ *sandboxBackend, h, _ string) string { return h }, delivered: true},
		{name: "a fiber nobody knows", target: func(*testing.T, *Runtime, *sandboxBackend, string, string) string { return "g1/9/9" }, wantErr: ErrNotHandoff},
		{name: "a fiber reached directly", target: func(_ *testing.T, _ *Runtime, _ *sandboxBackend, _, d string) string { return d }, wantErr: ErrNotHandoff},
		{name: "a fiber not yet ready", target: func(_ *testing.T, r *Runtime, _ *sandboxBackend, h, _ string) string {
			r.mu.Lock()
			r.fibers[h].ready = false
			r.mu.Unlock()
			return h
		}, wantErr: ErrNotHandoff},
		{name: "a fiber whose end of the channel is gone", target: func(_ *testing.T, _ *Runtime, be *sandboxBackend, h, _ string) string {
			be.closeHandoff(h)
			return h
		}, wantErr: ErrNotHandoff},
		{name: "a fiber whose host end is closed", target: func(_ *testing.T, r *Runtime, _ *sandboxBackend, h, _ string) string {
			r.mu.Lock()
			_ = r.fibers[h].channel.Close()
			r.mu.Unlock()
			return h
		}, wantErr: ErrNotHandoff},
		{name: "a fiber that is not accepting", target: func(t *testing.T, r *Runtime, _ *sandboxBackend, h, _ string) string {
			// Fill its queue, since the kernel bounds unread SEQPACKET messages.
			conn := pipeEnd(t)
			for i := 0; i < 10000; i++ {
				if err := r.Deliver(h, conn); errors.Is(err, ErrHandoffBusy) {
					return h
				} else if err != nil {
					t.Fatalf("Deliver %d = %v", i, err)
				}
			}
			t.Fatal("the fiber's queue never filled")
			return h
		}, wantErr: ErrHandoffBusy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			be := newSandboxBackend(core.TierSnapshot)
			r := newTestRuntime(t, be, func(c *Config) { c.Handoff, c.HandoffKey = handoffRouter(), handoffKey })
			ctx := context.Background()
			for _, gr := range []core.Grant{g, direct} {
				if err := r.PrepareTemplate(ctx, gr); err != nil {
					t.Fatal(err)
				}
			}
			h, err := r.Clone(ctx, core.CloneSpec{Grant: g, Fence: core.Fence{GrantUID: "g1", Epoch: 1, Seq: 1}, CallerCert: callerDER})
			if err != nil {
				t.Fatal(err)
			}
			d, err := r.Clone(ctx, core.CloneSpec{Grant: direct, Fence: core.Fence{GrantUID: "g2", Epoch: 1, Seq: 1}})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, ok := r.HandoffRoute(d.ID); ok {
				t.Fatal("a direct fiber has a handoff route")
			}
			target := tc.target(t, r, be, h.ID, d.ID)
			conn := pipeEnd(t)
			err = r.Deliver(target, conn)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Deliver = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// The record went first, then the connection.
			ff := be.fiber(h.ID)
			msg, fds := recvHandoff(t, ff.handoff)
			if !bytes.Equal(msg, []byte{0}) || len(fds) != 1 {
				t.Fatalf("the fiber read %q with %d fds, want one zero byte with the socket", msg, len(fds))
			}
			// What arrived is the very socket, so a byte written to it is
			// read from the other end.
			if _, err := syscall.Write(fds[0], []byte("hi")); err != nil {
				t.Fatal(err)
			}
			_ = syscall.Close(fds[0])
			other := connPeer(t, conn)
			buf := make([]byte, 2)
			if n, err := other.Read(buf); err != nil || string(buf[:n]) != "hi" {
				t.Fatalf("read from the handed connection = %q %v", buf[:n], err)
			}
			// The fiber's end and its route are gone with its finish.
			if err := r.Release(ctx, h.ID, false); err != nil {
				t.Fatal(err)
			}
			if _, _, _, ok := r.HandoffRoute(h.ID); ok {
				t.Fatal("a released fiber keeps its route")
			}
			if _, ok := r.cfg.Handoff.Key(h.ID); ok {
				t.Fatal("the router keeps the released fiber's key")
			}
		})
	}
}

// pipeEnd is one end of a stream socket pair, as a caller's accepted
// connection. connPeer returns the other end of the pair made last.
var pipePeers = map[*os.File]*os.File{}

func pipeEnd(t *testing.T) *os.File {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	a, b := os.NewFile(uintptr(fds[0]), "conn"), os.NewFile(uintptr(fds[1]), "peer")
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	pipePeers[a] = b
	return a
}

func connPeer(t *testing.T, conn *os.File) *os.File {
	t.Helper()
	p, ok := pipePeers[conn]
	if !ok {
		t.Fatal("not a pipeEnd")
	}
	return p
}

func TestResumeEndpointModeMismatchRefused(t *testing.T) {
	be := newSandboxBackend(core.TierCheckpoint)
	r := newTestRuntime(t, be, func(c *Config) { c.Handoff, c.HandoffKey = handoffRouter(), handoffKey })
	ctx := context.Background()

	directG := core.Grant{
		UID: "gd", Tenant: "acme", TemplateDigest: "sha256:tmpl",
		WBudgetBytes: 64 << 20, Policy: core.Policy{EndpointMode: core.EndpointDirect},
	}
	handoffG := core.Grant{
		UID: "gh", Tenant: "acme", TemplateDigest: "sha256:tmpl",
		WBudgetBytes: 64 << 20, Policy: core.Policy{EndpointMode: core.EndpointHandoff}, CallerThumbprint: "jkt",
	}
	for _, g := range []core.Grant{directG, handoffG} {
		if err := r.PrepareTemplate(ctx, g); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Park a DIRECT fiber, then attempt to resume it under a HANDOFF grant.
	d, err := r.Clone(ctx, core.CloneSpec{Grant: directG, Fence: core.Fence{GrantUID: "gd", Epoch: 1, Seq: 1}})
	if err != nil {
		t.Fatal(err)
	}
	directRef, err := r.Park(ctx, d.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if h, err := r.Clone(ctx, core.CloneSpec{
		Grant: handoffG, Fence: core.Fence{GrantUID: "gh", Epoch: 1, Seq: 1},
		Source: core.SourceDelta, Ref: directRef, CallerCert: callerDER,
	}); err == nil {
		t.Fatalf("HANDOFF grant resumed DIRECT snapshot as %+v, want refusal", h)
	}

	// 2. Park a HANDOFF fiber, then attempt to resume it under a DIRECT grant.
	hf, err := r.Clone(ctx, core.CloneSpec{
		Grant: handoffG, Fence: core.Fence{GrantUID: "gh", Epoch: 1, Seq: 2}, CallerCert: callerDER,
	})
	if err != nil {
		t.Fatal(err)
	}
	handoffRef, err := r.Park(ctx, hf.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if h, err := r.Clone(ctx, core.CloneSpec{
		Grant: directG, Fence: core.Fence{GrantUID: "gd", Epoch: 1, Seq: 3},
		Source: core.SourceDelta, Ref: handoffRef,
	}); err == nil {
		t.Fatalf("DIRECT grant resumed HANDOFF snapshot as %+v, want refusal", h)
	}
}

func waitForExitReaped(t *testing.T, r *Runtime, fiberID string) {
	t.Helper()
	got := waitExit(t, r)
	if got.FiberID != fiberID {
		t.Fatalf("waitExit = %+v, want FiberID %q", got, fiberID)
	}
}

func assertChannelPeerClosed(t *testing.T, fd int) {
	t.Helper()
	defer func() { _ = syscall.Close(fd) }()
	var buf [8]byte
	n, _, _, _, err := syscall.Recvmsg(fd, buf[:], nil, syscall.MSG_DONTWAIT)
	if err != nil || n != 0 {
		t.Fatalf("fiber channel end recvmsg = (n=%d, err=%v), want clean EOF (0, nil) after host Channel.Close", n, err)
	}
}

func TestEarlyExitRacesCloneAndResume(t *testing.T) {
	g := core.Grant{
		UID: "gh", Tenant: "acme", TemplateDigest: "sha256:tmpl",
		WBudgetBytes: 64 << 20, Policy: core.Policy{EndpointMode: core.EndpointHandoff}, CallerThumbprint: "jkt",
	}
	for _, stage := range []string{"before_channel", "after_route"} {
		for _, op := range []string{"start", "resume"} {
			t.Run(op+"_"+stage, func(t *testing.T) {
				be := newSandboxBackend(core.TierCheckpoint)
				r := newTestRuntime(t, be, func(c *Config) { c.Handoff, c.HandoffKey = handoffRouter(), handoffKey })
				ctx := context.Background()
				if err := r.PrepareTemplate(ctx, g); err != nil {
					t.Fatal(err)
				}

				var ref string
				seq := uint64(1)
				if op == "resume" {
					born, err := r.Clone(ctx, core.CloneSpec{
						Grant: g, Fence: core.Fence{GrantUID: "gh", Epoch: 1, Seq: seq}, CallerCert: callerDER,
					})
					if err != nil {
						t.Fatal(err)
					}
					seq++
					ref, err = r.Park(ctx, born.ID, false)
					if err != nil {
						t.Fatal(err)
					}
				}

				targetFence := core.Fence{GrantUID: "gh", Epoch: 1, Seq: seq}
				targetID := targetFence.String()
				switch stage {
				case "before_channel":
					be.onBirth = func(fence string) {
						if fence == targetID {
							be.exits <- backend.Exit{FiberID: fence, Status: "exit:1"}
							waitForExitReaped(t, r, fence)
						}
					}
				case "after_route":
					r.afterRoute = func(fiberID string) {
						if fiberID == targetID {
							be.exits <- backend.Exit{FiberID: fiberID, Status: "exit:1"}
							waitForExitReaped(t, r, fiberID)
						}
					}
				}

				cloneSpec := core.CloneSpec{
					Grant: g, Fence: targetFence, CallerCert: callerDER,
				}
				if op == "resume" {
					cloneSpec.Source = core.SourceDelta
					cloneSpec.Ref = ref
				}
				handle, err := r.Clone(ctx, cloneSpec)
				if err != nil {
					t.Fatalf("Clone(%s, %s) = %v, want handle returned without error for exit replay", op, stage, err)
				}
				if handle.ID != targetID {
					t.Fatalf("handle.ID = %q, want %q", handle.ID, targetID)
				}
				if handle.Endpoint != r.cfg.Handoff.Advertise {
					t.Fatalf("handoff endpoint = %q, want %q", handle.Endpoint, r.cfg.Handoff.Advertise)
				}
				if handle.RoutingKey == "" || handle.ServerKeySHA256 == "" || handle.ServerCertDER == "" {
					t.Fatal("handoff handle lost its birth-time routing or TLS metadata")
				}
				if _, _, _, ok := r.HandoffRoute(targetID); ok {
					t.Fatalf("stale HandoffRoute remained for %s", targetID)
				}
				if _, ok := r.cfg.Handoff.Key(targetID); ok {
					t.Fatalf("stale router key remained for %s", targetID)
				}
				ff := be.fiber(targetID)
				assertChannelPeerClosed(t, ff.handoff)
			})
		}
	}
}

func TestWarmResumerRewarmsAndBindsCallerIdentityOnResume(t *testing.T) {
	base := newSandboxBackend(core.TierCheckpoint)
	be := &struct {
		*sandboxBackend
		warmResumerMixin
	}{base, warmResumerMixin{needsWarm: true}}

	r := newTestRuntime(t, be, func(c *Config) { c.Handoff, c.HandoffKey = handoffRouter(), handoffKey })
	ctx := context.Background()
	g := core.Grant{
		UID: "gh", Tenant: "acme", TemplateDigest: "sha256:tmpl",
		WBudgetBytes: 64 << 20, Policy: core.Policy{EndpointMode: core.EndpointHandoff}, CallerThumbprint: "jkt",
	}
	if err := r.PrepareTemplate(ctx, g); err != nil {
		t.Fatal(err)
	}
	born, err := r.Clone(ctx, core.CloneSpec{
		Grant: g, Fence: core.Fence{GrantUID: "gh", Epoch: 1, Seq: 1}, CallerCert: callerDER,
	})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := r.Park(ctx, born.ID, false)
	if err != nil {
		t.Fatal(err)
	}

	// Drop the warm helper (and the grant's cached handoff identity).
	r.DropTemplate(g.UID)

	// 1. Preparation failure must return ErrNotPrepared without calling Resume.
	base.mu.Lock()
	base.callOrder = nil
	base.resumeCalls = 0
	base.warmErr = errors.New("warm boom")
	base.mu.Unlock()
	if _, err := r.Clone(ctx, core.CloneSpec{
		Grant: g, Fence: core.Fence{GrantUID: "gh", Epoch: 1, Seq: 2},
		Source: core.SourceDelta, Ref: ref, CallerCert: callerDER,
	}); !errors.Is(err, ErrNotPrepared) {
		t.Fatalf("resume on failed re-warm = %v, want ErrNotPrepared", err)
	}
	base.mu.Lock()
	resCallsOnFail := base.resumeCalls
	base.warmErr = nil
	base.callOrder = nil
	base.mu.Unlock()
	if resCallsOnFail != 0 {
		t.Fatalf("Resume called %d times when PrepareTemplate failed, want 0", resCallsOnFail)
	}

	// 2. Successful re-warm runs Warm before Resume and forwards Identity
	// bound to the resuming caller's certificate.
	rotatedCallerDER := []byte("rotated caller der")
	rotSum := sha256.Sum256(rotatedCallerDER)
	wantRotHash := base64.RawURLEncoding.EncodeToString(rotSum[:])

	resumed, err := r.Clone(ctx, core.CloneSpec{
		Grant: g, Fence: core.Fence{GrantUID: "gh", Epoch: 1, Seq: 3},
		Source: core.SourceDelta, Ref: ref, CallerCert: rotatedCallerDER,
	})
	if err != nil {
		t.Fatal(err)
	}
	base.mu.Lock()
	ev := append([]string(nil), base.callOrder...)
	base.mu.Unlock()
	if len(ev) < 2 || ev[0] != "warm gh" || ev[1] != "resume gh/1/3" {
		t.Fatalf("event order = %v, want [warm gh, resume gh/1/3]", ev)
	}
	ff := base.fiber(resumed.ID)
	if ff.resume == nil || ff.resume.Identity == nil {
		t.Fatalf("resumed fiber missing Identity: %+v", ff.resume)
	}
	if ff.resume.Identity.Caller != wantRotHash {
		t.Fatalf("resumed Identity.Caller = %q, want %q", ff.resume.Identity.Caller, wantRotHash)
	}
	_ = syscall.Close(ff.handoff)
}
