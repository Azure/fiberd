package home_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Azure/fiberd/pkg/core"
	"github.com/Azure/fiberd/pkg/grant"
	"github.com/Azure/fiberd/pkg/home"
	"github.com/Azure/fiberd/pkg/home/grantdir"
	"github.com/Azure/fiberd/pkg/runtime/stub"
)

type ready struct {
	uid   string
	ready bool
}

// fakeHome hands Drive a delivery channel the test feeds and records readiness.
type fakeHome struct {
	events    chan home.GrantEvent
	eventsErr error

	mu        sync.Mutex
	published []ready
}

func (h *fakeHome) Name() string { return "fake" }
func (h *fakeHome) Grants(context.Context) (<-chan home.GrantEvent, error) {
	if h.eventsErr != nil {
		return nil, h.eventsErr
	}
	if h.events == nil {
		return nil, nil // a nil channel, not a nil-valued typed one
	}
	return h.events, nil
}
func (h *fakeHome) Health() *core.SourceHealth { return nil }
func (h *fakeHome) CgroupRoot() string         { return "" }
func (h *fakeHome) PublishReady(_ context.Context, uid string, r bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.published = append(h.published, ready{uid, r})
	return nil
}

func (h *fakeHome) publishedSlice() []ready {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.published)
}
func (h *fakeHome) Scope() []core.ScopeClaim { return nil }
func (h *fakeHome) Devices(context.Context, core.Grant) (core.DeviceChannel, func(), error) {
	return core.DeviceChannel{}, func() {}, nil
}
func (h *fakeHome) Run(context.Context) {}

func token(t *testing.T, g core.Grant) []byte {
	t.Helper()
	b, err := protojson.Marshal(grant.ToProto(g))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newCore(t *testing.T) *core.Core {
	t.Helper()
	revoked, err := core.OpenRevoked(filepath.Join(t.TempDir(), "revoked.json"), time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &core.Core{Ledger: core.NewLedger(1), RateLimit: core.NewRateLimit(100, 1<<20),
		Runtime: stub.New(), Verify: grant.InsecureJSONVerifier{}, Revoked: revoked}
}

// TestDriveEvents feeds deliveries and checks what fiberd admitted and
// what the home was told once delivery closes.
func TestDriveEvents(t *testing.T) {
	g1 := token(t, core.Grant{UID: "g1", FiberMax: 1})
	// The stub runtime offers FIBER_CHECKPOINT, so a grant needing more
	// verifies but is refused at admission.
	tooHigh := token(t, core.Grant{UID: "g2", MinTier: core.TierSnapshot})
	added := func(tok []byte) home.GrantEvent { return home.GrantEvent{Kind: home.GrantAdded, Token: tok} }
	removed := func(uid string) home.GrantEvent { return home.GrantEvent{Kind: home.GrantRemoved, UID: uid} }

	cases := []struct {
		name      string
		events    []home.GrantEvent
		admitted  []string
		published []ready
	}{
		{name: "a grant that verifies is admitted and published ready",
			events: []home.GrantEvent{added(g1)}, admitted: []string{"g1"}, published: []ready{{"g1", true}}},
		{name: "a token that does not verify is skipped",
			events: []home.GrantEvent{added([]byte("not a grant")), added(g1)}, admitted: []string{"g1"}, published: []ready{{"g1", true}}},
		{name: "a grant fiberd refuses is not published",
			events: []home.GrantEvent{added(tooHigh)}},
		{name: "a removal takes the grant away and publishes not ready",
			events: []home.GrantEvent{added(g1), removed("g1")}, published: []ready{{"g1", true}, {"g1", false}}},
		{name: "delivering a removed grant again lifts its denial",
			events:    []home.GrantEvent{added(g1), removed("g1"), added(g1)},
			admitted:  []string{"g1"},
			published: []ready{{"g1", true}, {"g1", false}, {"g1", true}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newCore(t)
			h := &fakeHome{events: make(chan home.GrantEvent)}
			done := make(chan struct{})
			go func() { defer close(done); home.Drive(context.Background(), h, a) }()
			for _, ev := range c.events {
				h.events <- ev // unbuffered, so Drive took the previous event
			}
			close(h.events)
			waitDone(t, done)

			var admitted []string
			for _, st := range a.Ledger.Statuses() {
				admitted = append(admitted, st.GrantUID)
			}
			if !slices.Equal(admitted, c.admitted) {
				t.Fatalf("admitted %v, want %v", admitted, c.admitted)
			}
			for _, uid := range c.admitted {
				if g, _ := a.Ledger.Grant(uid); g.Token != string(g1) {
					t.Fatalf("grant %s keeps token %q, want the delivered one", uid, g.Token)
				}
			}
			if !slices.Equal(h.published, c.published) {
				t.Fatalf("published %v, want %v", h.published, c.published)
			}
		})
	}
}

// TestDriveReturns checks every way delivery ends Drive.
func TestDriveReturns(t *testing.T) {
	cases := []struct {
		name   string
		home   *fakeHome
		cancel bool
	}{
		{name: "delivery fails to open", home: &fakeHome{eventsErr: errors.New("no delivery")}},
		{name: "the home delivers nothing", home: &fakeHome{}},
		{name: "the context ends while delivery is open", home: &fakeHome{events: make(chan home.GrantEvent)}, cancel: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if c.cancel {
				cancel()
			}
			a := newCore(t)
			done := make(chan struct{})
			go func() { defer close(done); home.Drive(ctx, c.home, a) }()
			waitDone(t, done)
			if len(c.home.published) != 0 {
				t.Fatalf("published %v with no events", c.home.published)
			}
		})
	}
}

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Drive did not return")
	}
}

type jwksDirHome struct {
	fakeHome
	dir   string
	cache *grant.Cache
}

func (h *jwksDirHome) Grants(ctx context.Context) (<-chan home.GrantEvent, error) {
	return grantdir.Poll(ctx, h.dir, 10*time.Millisecond)
}

func (h *jwksDirHome) Run(ctx context.Context) {
	h.cache.Run(ctx, 20*time.Millisecond)
}

func (h *jwksDirHome) hasPublished(want ready) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Contains(h.published, want)
}

type observingVerifier struct {
	inner       core.Verifier
	unavailSeen atomic.Bool
}

func (v *observingVerifier) Verify(ctx context.Context, tok []byte) (core.Grant, error) {
	g, err := v.inner.Verify(ctx, tok)
	if errors.Is(err, core.ErrVerifyUnavailable) {
		v.unavailSeen.Store(true)
	}
	return g, err
}

// TestDriveRetriesInitialJWKSFailure reproduces an initial OIDC discovery or
// JWKS fetch failure while a grant file is already in GrantsDir: once the
// Cache loads the signing key, Drive must admit the grant and publish ready
// without waiting for the grant file to be rewritten.
func TestDriveRetriesInitialJWKSFailure(t *testing.T) {
	key, err := grant.GenerateKey(jose.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	for _, failEndpoint := range []string{"discovery", "jwks"} {
		t.Run("first "+failEndpoint+" request fails", func(t *testing.T) {
			var allowRecover atomic.Bool
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					if failEndpoint == "discovery" && !allowRecover.Load() {
						http.Error(w, "unavailable", http.StatusServiceUnavailable)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer":   srv.URL,
						"jwks_uri": srv.URL + "/jwks",
					})
				case "/jwks":
					if failEndpoint == "jwks" && !allowRecover.Load() {
						http.Error(w, "unavailable", http.StatusServiceUnavailable)
						return
					}
					_ = json.NewEncoder(w).Encode(grant.PublicJWKS(key))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			tok, err := grant.Sign(core.Grant{
				UID:      "pod-1",
				Issuer:   srv.URL,
				Audience: "node-1",
				FiberMax: 1,
			}, key, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			grantsDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(grantsDir, "pod-1.jwt"), []byte(tok), 0o600); err != nil {
				t.Fatal(err)
			}

			cache := &grant.Cache{IssuerURL: srv.URL}
			obs := &observingVerifier{
				inner: &grant.Verifier{Cache: cache, Audience: "node-1", MaxStale: time.Hour},
			}
			revoked, err := core.OpenRevoked(filepath.Join(t.TempDir(), "revoked.json"), time.Hour, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			a := &core.Core{
				NodeID:    "node-1",
				Ledger:    core.NewLedger(1),
				RateLimit: core.NewRateLimit(100, 1<<20),
				Runtime:   stub.New(),
				Verify:    obs,
				Revoked:   revoked,
			}
			h := &jwksDirHome{dir: grantsDir, cache: cache}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			runDone := make(chan struct{})
			driveDone := make(chan struct{})
			go func() { defer close(runDone); h.Run(ctx) }()
			go func() { defer close(driveDone); home.Drive(ctx, h, a) }()

			waitUntil(t, "Drive observes ErrVerifyUnavailable", obs.unavailSeen.Load)
			if h.hasPublished(ready{"pod-1", true}) {
				t.Fatal("grant pod-1 published ready before JWKS recovered")
			}
			if _, ok := a.Ledger.Grant("pod-1"); ok {
				t.Fatal("grant pod-1 admitted before JWKS recovered")
			}

			allowRecover.Store(true)
			deadline := time.Now().Add(5 * time.Second)
			for !h.hasPublished(ready{"pod-1", true}) {
				if time.Now().After(deadline) {
					t.Fatalf("grant pod-1 was not admitted and published ready after JWKS recovered (lastRefresh=%v)", cache.LastRefresh())
				}
				time.Sleep(10 * time.Millisecond)
			}
			if _, ok := a.Ledger.Grant("pod-1"); !ok {
				t.Fatal("grant pod-1 not in ledger after PublishReady")
			}

			cancel()
			waitDone(t, driveDone)
			waitDone(t, runDone)
		})
	}
}

type toggleVerifier struct {
	mu           sync.Mutex
	err          error
	recoverAfter []byte
	calls        atomic.Int32
	resolved     atomic.Int32
}

func (v *toggleVerifier) setErr(err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.err = err
}

func (v *toggleVerifier) setRecoverAfter(tok []byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.recoverAfter = bytes.Clone(tok)
}

func (v *toggleVerifier) Verify(_ context.Context, tok []byte) (core.Grant, error) {
	v.calls.Add(1)
	v.mu.Lock()
	err := v.err
	if err != nil && len(v.recoverAfter) > 0 && bytes.Equal(tok, v.recoverAfter) {
		v.recoverAfter = nil
		v.err = nil
	}
	v.mu.Unlock()
	if err != nil {
		return core.Grant{}, err
	}
	g, verr := grant.InsecureJSONVerifier{}.Verify(context.Background(), tok)
	v.resolved.Add(1)
	return g, verr
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestDriveRetriesVerifyUnavailable(t *testing.T) {
	g1 := token(t, core.Grant{UID: "g1", FiberMax: 1})
	g1v2 := token(t, core.Grant{UID: "g1", FiberMax: 2})
	added := func(tok []byte) home.GrantEvent { return home.GrantEvent{Kind: home.GrantAdded, Token: tok} }
	removed := func(uid string) home.GrantEvent { return home.GrantEvent{Kind: home.GrantRemoved, UID: uid} }
	unavail := fmt.Errorf("%w: %w", core.ErrVerifyUnavailable, grant.ErrNeverLoaded)

	t.Run("recovers after verifier becomes available", func(t *testing.T) {
		v := &toggleVerifier{err: unavail}
		a := newCore(t)
		a.Verify = v
		h := &fakeHome{events: make(chan home.GrantEvent)}
		done := make(chan struct{})
		go func() { defer close(done); home.DriveWithRetry(context.Background(), h, a, 5*time.Millisecond) }()

		h.events <- added(g1)
		waitUntil(t, "retry while unavailable", func() bool { return v.calls.Load() >= 2 })
		if got := h.publishedSlice(); len(got) != 0 {
			t.Fatalf("published while unavailable: %v", got)
		}

		v.setErr(nil)
		waitUntil(t, "g1 admitted and published", func() bool {
			return slices.Equal(h.publishedSlice(), []ready{{"g1", true}})
		})
		g, ok := a.Ledger.Grant("g1")
		if !ok || !bytes.Equal([]byte(g.Token), g1) {
			t.Fatalf("ledger grant = %+v (%v), want g1", g, ok)
		}
		close(h.events)
		waitDone(t, done)
	})

	t.Run("permanent verification failure drops pending token", func(t *testing.T) {
		v := &toggleVerifier{err: unavail}
		a := newCore(t)
		a.Verify = v
		h := &fakeHome{events: make(chan home.GrantEvent)}
		done := make(chan struct{})
		go func() { defer close(done); home.DriveWithRetry(context.Background(), h, a, 5*time.Millisecond) }()

		h.events <- added([]byte("not a grant"))
		waitUntil(t, "retry while unavailable", func() bool { return v.calls.Load() >= 2 })

		v.setErr(nil)
		waitUntil(t, "permanent failure attempt", func() bool { return v.resolved.Load() >= 1 })
		time.Sleep(25 * time.Millisecond)
		after := v.calls.Load()
		time.Sleep(25 * time.Millisecond)
		if v.calls.Load() != after {
			t.Fatalf("verifier kept retrying after permanent failure: %d -> %d", after, v.calls.Load())
		}
		if got := a.Ledger.Statuses(); len(got) != 0 {
			t.Fatalf("admitted = %v, want none", got)
		}
		if got := h.publishedSlice(); len(got) != 0 {
			t.Fatalf("published = %v, want none", got)
		}
		close(h.events)
		waitDone(t, done)
	})

	t.Run("removal while unavailable prevents admission on recovery", func(t *testing.T) {
		v := &toggleVerifier{err: unavail}
		a := newCore(t)
		a.Verify = v
		h := &fakeHome{events: make(chan home.GrantEvent)}
		done := make(chan struct{})
		go func() { defer close(done); home.DriveWithRetry(context.Background(), h, a, 5*time.Millisecond) }()

		h.events <- added(g1)
		h.events <- removed("g1")
		waitUntil(t, "not-ready published", func() bool {
			return slices.Equal(h.publishedSlice(), []ready{{"g1", false}})
		})

		v.setErr(nil)
		waitUntil(t, "recovery check", func() bool { return v.resolved.Load() >= 1 })
		time.Sleep(25 * time.Millisecond)
		if got := a.Ledger.Statuses(); len(got) != 0 {
			t.Fatalf("removed grant was admitted on recovery: %v", got)
		}
		if got := h.publishedSlice(); !slices.Equal(got, []ready{{"g1", false}}) {
			t.Fatalf("published = %v, want only not-ready", got)
		}
		close(h.events)
		waitDone(t, done)
	})

	t.Run("redelivery after removal while unavailable admits on recovery", func(t *testing.T) {
		v := &toggleVerifier{err: unavail}
		a := newCore(t)
		a.Verify = v
		h := &fakeHome{events: make(chan home.GrantEvent)}
		done := make(chan struct{})
		go func() { defer close(done); home.DriveWithRetry(context.Background(), h, a, 5*time.Millisecond) }()

		h.events <- added(g1)
		h.events <- removed("g1")
		h.events <- added(g1)
		waitUntil(t, "not-ready published", func() bool {
			return slices.Equal(h.publishedSlice(), []ready{{"g1", false}})
		})

		v.setErr(nil)
		waitUntil(t, "redelivered grant admitted", func() bool {
			return slices.Equal(h.publishedSlice(), []ready{{"g1", false}, {"g1", true}})
		})
		if _, ok := a.Ledger.Grant("g1"); !ok {
			t.Fatal("redelivered grant g1 not in ledger")
		}
		close(h.events)
		waitDone(t, done)
	})

	t.Run("newer grant while unavailable wins on recovery", func(t *testing.T) {
		v := &toggleVerifier{err: unavail}
		a := newCore(t)
		a.Verify = v
		h := &fakeHome{events: make(chan home.GrantEvent)}
		done := make(chan struct{})
		go func() { defer close(done); home.DriveWithRetry(context.Background(), h, a, 5*time.Millisecond) }()

		h.events <- added(g1)
		h.events <- added(g1v2)
		waitUntil(t, "retry while unavailable", func() bool { return v.calls.Load() >= 3 })

		v.setErr(nil)
		waitUntil(t, "newer grant admitted", func() bool {
			return slices.Equal(h.publishedSlice(), []ready{{"g1", true}})
		})
		time.Sleep(25 * time.Millisecond)
		g, ok := a.Ledger.Grant("g1")
		if !ok || g.FiberMax != 2 {
			t.Fatalf("ledger grant = %+v (%v), want FiberMax=2", g, ok)
		}
		close(h.events)
		waitDone(t, done)
	})

	t.Run("mid-pass recovery after newer unavailable token defers older grant", func(t *testing.T) {
		v := &toggleVerifier{err: unavail}
		a := newCore(t)
		a.Verify = v
		h := &fakeHome{events: make(chan home.GrantEvent)}
		done := make(chan struct{})
		go func() { defer close(done); home.DriveWithRetry(context.Background(), h, a, 5*time.Millisecond) }()

		h.events <- added(g1)
		h.events <- added(g1v2)
		h.events <- removed("sync")
		waitUntil(t, "initial deliveries processed", func() bool {
			return slices.Contains(h.publishedSlice(), ready{"sync", false})
		})

		v.setRecoverAfter(g1v2)
		waitUntil(t, "newer grant admitted after mid-pass recovery", func() bool {
			return slices.Contains(h.publishedSlice(), ready{"g1", true})
		})
		time.Sleep(25 * time.Millisecond)
		g, ok := a.Ledger.Grant("g1")
		if !ok || g.FiberMax != 2 {
			t.Fatalf("ledger grant = %+v (%v), want FiberMax=2", g, ok)
		}
		close(h.events)
		waitDone(t, done)
	})

	t.Run("redelivered older token moves ahead of newer pending token (A/B/A)", func(t *testing.T) {
		v := &toggleVerifier{err: unavail}
		a := newCore(t)
		a.Verify = v
		h := &fakeHome{events: make(chan home.GrantEvent)}
		done := make(chan struct{})
		go func() { defer close(done); home.DriveWithRetry(context.Background(), h, a, 5*time.Millisecond) }()

		h.events <- added(g1)
		h.events <- added(g1v2)
		h.events <- added(g1)
		h.events <- removed("sync")
		waitUntil(t, "A/B/A deliveries processed", func() bool {
			return slices.Contains(h.publishedSlice(), ready{"sync", false})
		})

		v.setErr(nil)
		waitUntil(t, "redelivered A grant admitted", func() bool {
			return slices.Contains(h.publishedSlice(), ready{"g1", true})
		})
		time.Sleep(25 * time.Millisecond)
		g, ok := a.Ledger.Grant("g1")
		if !ok || g.FiberMax != 1 {
			t.Fatalf("ledger grant = %+v (%v), want FiberMax=1", g, ok)
		}
		close(h.events)
		waitDone(t, done)
	})
}
