// Package home defines the seam between the invariant core and the
// environment that holds a grant: a standalone host, a Kubernetes grant
// Pod, a Slurm allocation. Homes differ only in how signed grants arrive
// ahead of time, how control-plane liveness is observed, how readiness is
// published, and which cgroup subtree fiberd owns. A home is conformant
// iff grant-conform passes against it with pkg/core unmodified.
package home

import (
	"bytes"
	"context"
	"errors"
	"log"
	"slices"
	"time"

	"github.com/Azure/fiberd/pkg/core"
)

// EventKind is what the home delivered.
type EventKind int

const (
	// GrantAdded carries a signed token to pre-admit (warm the template
	// before the first Clone). fiberd verifies it like any other.
	GrantAdded EventKind = iota
	// GrantRemoved names a grant the home no longer holds. Its running
	// fibers are released and the UID is refused until every token for
	// it has expired, or the home delivers it again.
	GrantRemoved
)

type GrantEvent struct {
	Kind  EventKind
	Token []byte // GrantAdded
	UID   string // GrantRemoved
}

// Home is what cmd/fiberd wires around fiberd.
type Home interface {
	Name() string
	// Grants delivers grants ahead of traffic and removals. A home
	// that delivers nothing returns a nil channel, and grants then arrive only
	// inside Clone requests. On a home that holds a grant of its own,
	// Clone admits that grant instead of the token it carries.
	Grants(ctx context.Context) (<-chan GrantEvent, error)
	// Health is the control-plane liveness the miss codes key on.
	Health() *core.SourceHealth
	// CgroupRoot is the delegated cgroup v2 subtree the runtime may carve.
	CgroupRoot() string
	// PublishReady tells the home's control plane that the grant's
	// template is warm (a readiness gate, a status stream, nothing).
	PublishReady(ctx context.Context, grantUID string, ready bool) error
	// Scope is what this home asserts about where it runs (namespace,
	// service account, DRA claim, job). Stamped on audit records;
	// nil on a standalone host. Scope is visible, never a third validity
	// term: a home that loses it revokes fences (Core.BumpEpoch) or
	// grants (GrantRemoved), and the core keeps min(lease, fence).
	Scope() []core.ScopeClaim
	// Devices provisions the grant's device channel, the devices its
	// engine may drive, and returns how to release it: a static set here,
	// a DRA claim under Kubernetes, the allocation's GRES under Slurm.
	Devices(ctx context.Context, g core.Grant) (core.DeviceChannel, func(), error)
	// Run drives whatever the home needs in the background (issuer polls,
	// watches) until ctx ends.
	Run(ctx context.Context)
}

const defaultRetryEvery = time.Second

type pendingGrant struct {
	token  []byte
	seq    uint64
	logged bool
}

// Drive feeds the home's grant deliveries into fiberd. On GrantAdded it
// verifies, lifts any denial and admits. When the verifier cannot decide
// because key material is unavailable (core.ErrVerifyUnavailable), Drive
// holds the token and retries until verification succeeds, fails
// permanently, or a newer removal or admission supersedes it. On
// GrantRemoved it removes. It returns when delivery closes or ctx ends.
func Drive(ctx context.Context, h Home, a *core.Core) {
	drive(ctx, h, a, defaultRetryEvery)
}

func drive(ctx context.Context, h Home, a *core.Core, retryEvery time.Duration) {
	ch, err := h.Grants(ctx)
	if err != nil {
		log.Printf("home %s: grant delivery: %v", h.Name(), err)
		return
	}
	if ch == nil {
		return
	}
	if retryEvery <= 0 {
		retryEvery = defaultRetryEvery
	}

	var seq uint64
	var pending []pendingGrant
	removedSeq := map[string]uint64{}
	admittedSeq := map[string]uint64{}

	var ticker *time.Ticker
	var tickCh <-chan time.Time
	stopTicker := func() {
		if ticker != nil {
			ticker.Stop()
			ticker = nil
			tickCh = nil
		}
	}
	defer stopTicker()

	for {
		if len(pending) > 0 {
			if ticker == nil {
				ticker = time.NewTicker(retryEvery)
				tickCh = ticker.C
			}
		} else {
			stopTicker()
			clear(removedSeq)
			clear(admittedSeq)
		}
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			seq++
			switch ev.Kind {
			case GrantAdded:
				alreadyLogged := isPendingLogged(pending, ev.Token)
				if tryGrant(ctx, h, a, ev.Token, seq, removedSeq, admittedSeq, alreadyLogged) {
					pending = upsertPending(pending, ev.Token, seq)
				}
			case GrantRemoved:
				if len(pending) > 0 {
					removedSeq[ev.UID] = seq
				}
				a.Remove(ctx, ev.UID)
				_ = h.PublishReady(ctx, ev.UID, false)
			}
		case <-tickCh:
			// Walk newest to oldest so a newer token for the same grant
			// admits first and supersedes any older pending copy. Defer older
			// entries once a newer verification returns ErrVerifyUnavailable
			// so a mid-pass recovery cannot admit an older grant first.
			kept := 0
			for i := len(pending) - 1; i >= 0; i-- {
				if ctx.Err() != nil {
					return
				}
				p := pending[i]
				if tryGrant(ctx, h, a, p.token, p.seq, removedSeq, admittedSeq, p.logged) {
					pending[i].logged = true
					kept = i + 1
					break
				}
			}
			clear(pending[kept:])
			pending = pending[:kept]
		}
	}
}

func isPendingLogged(pending []pendingGrant, token []byte) bool {
	for _, p := range pending {
		if bytes.Equal(p.token, token) {
			return p.logged
		}
	}
	return false
}

func upsertPending(pending []pendingGrant, token []byte, seq uint64) []pendingGrant {
	for i := range pending {
		if bytes.Equal(pending[i].token, token) {
			tok := pending[i].token
			pending = slices.Delete(pending, i, i+1)
			return append(pending, pendingGrant{
				token:  tok,
				seq:    seq,
				logged: true,
			})
		}
	}
	return append(pending, pendingGrant{
		token:  bytes.Clone(token),
		seq:    seq,
		logged: true,
	})
}

// tryGrant verifies and admits token unless a newer removal or admission
// supersedes seq. It reports whether verification failed with
// core.ErrVerifyUnavailable and should be retried later.
func tryGrant(
	ctx context.Context,
	h Home,
	a *core.Core,
	token []byte,
	seq uint64,
	removedSeq map[string]uint64,
	admittedSeq map[string]uint64,
	alreadyLogged bool,
) bool {
	g, err := a.Verify.Verify(ctx, token)
	if err != nil {
		if errors.Is(err, core.ErrVerifyUnavailable) {
			if !alreadyLogged {
				log.Printf("home %s: verifier unavailable for a delivered grant, will retry: %v", h.Name(), err)
			}
			return true
		}
		log.Printf("home %s: a delivered grant did not verify: %v", h.Name(), err)
		return false
	}
	if removedSeq[g.UID] > seq || admittedSeq[g.UID] > seq {
		return false
	}
	admittedSeq[g.UID] = seq
	g.Token = string(token)
	a.Redeliver(ctx, g.UID)
	if code, err := a.Admit(ctx, g); err != nil {
		log.Printf("home %s: admit %s: %v (%d)", h.Name(), g.UID, err, code)
		return false
	}
	_ = h.PublishReady(ctx, g.UID, true)
	return false
}
