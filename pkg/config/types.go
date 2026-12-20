package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Duration is a TOML duration written with a unit, e.g. "30m", "24h", "7d",
// "2w", or the word "forever". Bare numbers are rejected so a value is never
// ambiguous about its unit.
type Duration struct {
	D       time.Duration
	Forever bool
	Set     bool
}

const (
	day  = 24 * time.Hour
	week = 7 * day
)

// ParseDuration parses a duration string as accepted in the config.
func ParseDuration(s string) (Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "forever" || s == "never" {
		return Duration{Forever: true, Set: true}, nil
	}
	if s == "" {
		return Duration{}, fmt.Errorf("empty duration")
	}

	// support d and w suffixes, which time.ParseDuration doesn't know
	for suffix, unit := range map[string]time.Duration{"d": day, "w": week} {
		if num, ok := strings.CutSuffix(s, suffix); ok {
			n, err := strconv.ParseFloat(num, 64)
			if err != nil || n <= 0 {
				return Duration{}, fmt.Errorf("invalid duration %q", s)
			}
			return Duration{D: time.Duration(n * float64(unit)), Set: true}, nil
		}
	}

	d, err := time.ParseDuration(s)
	if err != nil {
		return Duration{}, fmt.Errorf("invalid duration %q (use a unit, like \"30m\", \"24h\", \"7d\" or \"forever\")", s)
	}
	if d <= 0 {
		return Duration{}, fmt.Errorf("duration %q must be positive", s)
	}
	return Duration{D: d, Set: true}, nil
}

// MustDuration parses a duration and panics on failure. For built-in values only.
func MustDuration(s string) Duration {
	d, err := ParseDuration(s)
	if err != nil {
		panic(err)
	}
	return d
}

// UnmarshalTOML implements toml.Unmarshaler.
func (d *Duration) UnmarshalTOML(v interface{}) error {
	switch val := v.(type) {
	case string:
		parsed, err := ParseDuration(val)
		if err != nil {
			return err
		}
		*d = parsed
		return nil
	case int64:
		return fmt.Errorf("duration %d has no unit; write it as a string like \"%dh\"", val, val)
	default:
		return fmt.Errorf("invalid duration %v", v)
	}
}

// String formats the duration the way it would be written in the config.
func (d Duration) String() string {
	switch {
	case d.Forever:
		return "forever"
	case !d.Set:
		return ""
	case d.D >= 2*week && d.D%week == 0:
		return fmt.Sprintf("%dw", d.D/week)
	case d.D >= 2*day && d.D%day == 0:
		return fmt.Sprintf("%dd", d.D/day)
	case d.D%time.Hour == 0:
		return fmt.Sprintf("%dh", d.D/time.Hour)
	case d.D%time.Minute == 0:
		return fmt.Sprintf("%dm", d.D/time.Minute)
	}
	return d.D.String()
}

// MarshalText implements encoding.TextMarshaler so -x dumps readable values.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(d.String()), nil
}

// StringList accepts either a single string or an array of strings.
type StringList []string

// UnmarshalTOML implements toml.Unmarshaler.
func (l *StringList) UnmarshalTOML(v interface{}) error {
	switch val := v.(type) {
	case string:
		*l = StringList{val}
	case []interface{}:
		out := make(StringList, 0, len(val))
		for _, item := range val {
			s, ok := item.(string)
			if !ok {
				return fmt.Errorf("expected a list of strings, found %v", item)
			}
			out = append(out, s)
		}
		*l = out
	default:
		return fmt.Errorf("expected a string or list of strings, found %v", v)
	}
	return nil
}
