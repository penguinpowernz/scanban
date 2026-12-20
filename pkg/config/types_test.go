package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestParseDuration(t *testing.T) {
	good := map[string]time.Duration{
		"30m":   30 * time.Minute,
		"24h":   24 * time.Hour,
		"7d":    7 * 24 * time.Hour,
		"2w":    14 * 24 * time.Hour,
		"1.5d":  36 * time.Hour,
		"1h30m": 90 * time.Minute,
	}
	for in, want := range good {
		d, err := ParseDuration(in)
		assert.NoError(t, err, in)
		assert.Equal(t, want, d.D, in)
		assert.True(t, d.Set)
	}

	d, err := ParseDuration("forever")
	assert.NoError(t, err)
	assert.True(t, d.Forever)

	for _, in := range []string{"", "24", "abc", "-1h", "0d", "0s"} {
		_, err := ParseDuration(in)
		assert.Error(t, err, in)
	}
}

func TestDurationString(t *testing.T) {
	for in, want := range map[string]string{
		"30m": "30m", "24h": "24h", "48h": "2d", "7d": "7d", "14d": "2w", "forever": "forever", "90m": "90m",
	} {
		assert.Equal(t, want, MustDuration(in).String(), in)
	}
}
