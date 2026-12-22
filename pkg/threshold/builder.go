package threshold

import (
	"sync"
	"time"

	"github.com/penguinpowernz/scanban/pkg/sanitize"
	"github.com/penguinpowernz/scanban/pkg/scan"
)

// sweepEvery is how many hits pass between sweeps for stale entries.
const sweepEvery = 1000

// MaxEvidence is how many log lines are kept per scan and IP.
const MaxEvidence = 5

func New() *Threshold {
	return &Threshold{
		hits:  make(map[key][]time.Time),
		lines: make(map[key][]string),
		now:   time.Now,
	}
}

type key struct{ scan, ip string }

// Threshold only lets a line through once its IP has hit the same scan
// max_hits times within the scan's window.
type Threshold struct {
	mu    sync.Mutex
	hits  map[key][]time.Time
	lines map[key][]string // log lines behind hits, aligned from the newest end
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
	lines := append(t.lines[k], sanitize.Line(c.Line, 500))
	if len(lines) > len(hits) {
		lines = lines[len(lines)-len(hits):]
	}
	if len(lines) > MaxEvidence {
		lines = lines[len(lines)-MaxEvidence:]
	}
	met := len(hits) >= c.Threshold
	if met {
		delete(t.hits, k)
		delete(t.lines, k)
		c.Evidence = append([]string(nil), lines...)
	} else {
		t.hits[k] = hits
		t.lines[k] = lines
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
			delete(t.lines, k)
		}
	}
}
