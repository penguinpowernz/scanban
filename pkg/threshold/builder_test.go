package threshold

import (
	"testing"
	"time"

	"github.com/penguinpowernz/scanban/pkg/scan"
	"github.com/stretchr/testify/assert"
)

func TestWindow(t *testing.T) {
	th := New()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	th.now = func() time.Time { return now }

	hit := func(ip, scanName string) bool {
		c := &scan.Context{IP: ip, Scan: scanName, Threshold: 3, Within: 10 * time.Minute}
		th.Handle(c)
		return c.OK()
	}

	assert.False(t, hit("1.1.1.1", "ssh"))
	now = now.Add(5 * time.Minute)
	assert.False(t, hit("1.1.1.1", "ssh"))
	assert.False(t, hit("1.1.1.1", "web"), "scans are counted separately")
	assert.True(t, hit("1.1.1.1", "ssh"), "3 hits within 10m")
	assert.False(t, hit("1.1.1.1", "ssh"), "count resets after a ban")

	// hits spread out further than the window never add up
	th = New()
	th.now = func() time.Time { return now }
	for i := 0; i < 5; i++ {
		assert.False(t, hit("2.2.2.2", "ssh"))
		now = now.Add(6 * time.Minute)
	}
}

func TestNoWindow(t *testing.T) {
	th := New()
	now := time.Now()
	th.now = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		c := &scan.Context{IP: "1.1.1.1", Threshold: 3}
		th.Handle(c)
		assert.False(t, c.OK())
		now = now.Add(24 * time.Hour)
	}
	c := &scan.Context{IP: "1.1.1.1", Threshold: 3}
	th.Handle(c)
	assert.True(t, c.OK())
}

func TestSingleHitPasses(t *testing.T) {
	c := &scan.Context{IP: "1.1.1.1", Threshold: 1}
	New().Handle(c)
	assert.True(t, c.OK())
}

func TestSweep(t *testing.T) {
	th := New()
	now := time.Now()
	th.now = func() time.Time { return now }
	th.hits[key{"s", "9.9.9.9"}] = []time.Time{now.Add(-time.Hour)}
	th.hits[key{"s", "8.8.8.8"}] = []time.Time{now}
	th.sweep(now, 10*time.Minute)
	assert.Len(t, th.hits, 1)
}

func TestEvidence(t *testing.T) {
	th := New()
	for i, l := range []string{"one", "two", "three"} {
		c := &scan.Context{IP: "1.1.1.1", Scan: "s", Threshold: 3, Line: l}
		th.Handle(c)
		if i < 2 {
			assert.Empty(t, c.Evidence)
		} else {
			assert.Equal(t, []string{"one", "two", "three"}, c.Evidence)
		}
	}
	assert.Empty(t, th.lines)
}
