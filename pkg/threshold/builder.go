package threshold

import (
	"sync"
	"time"

	"github.com/penguinpowernz/scanban/pkg/scan"
)

// sweepEvery is how many hits pass between sweeps for stale entries.
const sweepEvery = 1000

func New() *Threshold {
	return &Threshold{
		hits: make(map[key][]time.Time),
		now:  time.Now,
	}
}

type key struct{ scan, ip string }

// Threshold only lets a line through once its IP has hit the same scan
// max_hits times within the scan's window.
type Threshold struct {
	mu    sync.Mutex
	hits  map[key][]time.Time
	calls int
	now   func() time.Time
}

func (t *Threshold) Handle(c *scan.Context) {
	if !c.OK() {
		return
	}
	if c.Threshold <= 1 {
		return
	}

	now := t.now()
	k := key{c.Scan, c.IP}

	t.mu.Lock()
	hits := append(prune(t.hits[k], now, c.Within), now)
	met := len(hits) >= c.Threshold
	if met {
		delete(t.hits, k)
	} else {
		t.hits[k] = hits
	}

	t.calls++
	if t.calls%sweepEvery == 0 {
		t.sweep(now, c.Within)
	}
	t.mu.Unlock()

	if !met {
		c.Err("threshold not met")
	}
}

// prune drops hits older than the window. A zero window keeps everything.
func prune(hits []time.Time, now time.Time, window time.Duration) []time.Time {
	if window <= 0 {
		return hits
	}
	cutoff := now.Add(-window)
	i := 0
	for i < len(hits) && hits[i].Before(cutoff) {
		i++
	}
	return hits[i:]
}

// sweep removes entries whose newest hit is older than the window. Entries
// from scans with longer windows may be dropped early, which only makes a
// ban less likely.
func (t *Threshold) sweep(now time.Time, window time.Duration) {
	if window <= 0 {
		window = 24 * time.Hour
	}
	for k, hits := range t.hits {
		if len(hits) == 0 || now.Sub(hits[len(hits)-1]) > window {
			delete(t.hits, k)
		}
	}
}
