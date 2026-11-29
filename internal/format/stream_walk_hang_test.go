package format

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/downpipes-io/downpipe/internal/spec"
)

// gatedPlainStore is a plain ObjectStore (no context capability, so a fetch ignores the
// walk context) that parks the first gateCount shard fetches on a gate once armed.
type gatedPlainStore struct {
	inner     ObjectStore
	armed     atomic.Bool
	gateCount int32
	parked    atomic.Int32
	gate      chan struct{}
}

func (g *gatedPlainStore) Get(key string) ([]byte, error) {
	if g.armed.Load() && strings.HasSuffix(key, ".dpe") {
		if g.parked.Add(1) <= g.gateCount {
			<-g.gate
		}
	}
	return g.inner.Get(key)
}

// An interrupt that lands while the launcher is parked on the window must end the walk
// with an error. The launcher returns on the cancel; the consumer must not wait for a
// shard that will never be launched. The walk runs under a bounded wait so a hang fails
// the test instead of stalling the run.
func TestConcurrentWalkEndsAfterCancelWithPlainStore(t *testing.T) {
	const nshards = 5
	store, bgPriv, verifier, _ := buildMultiShardArchive(t, "dp_cancel_hang", nshards, nshards)
	gs := &gatedPlainStore{inner: store, gateCount: 2, gate: make(chan struct{})}
	var release sync.Once
	releaseGate := func() { release.Do(func() { close(gs.gate) }) }
	defer releaseGate()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sr, err := StreamOpenContext(ctx, gs, vecRunID, bgPriv, verifier, Options{FetchConcurrency: 2})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	gs.armed.Store(true)

	done := make(chan error, 1)
	go func() {
		done <- sr.EachRecord(func(_ spec.ShardRecord) error { return nil })
	}()

	// Shards 0 and 1 are parked in their fetch, so the launcher holds both window slots
	// and is parked on the third. Interrupt now, then let the two fetches finish.
	deadline := time.Now().Add(5 * time.Second)
	for gs.parked.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("the first two shard fetches never started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	time.Sleep(50 * time.Millisecond)
	releaseGate()

	select {
	case werr := <-done:
		if werr == nil {
			t.Fatal("a walk interrupted before its last shard must return an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the walk is still blocked 5 s after the interrupt")
	}
}
