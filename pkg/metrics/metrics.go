package metrics

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/penguinpowernz/scanban/pkg/scan"
	"gopkg.in/yaml.v3"
)

// Global metrics instance
var global = New()

// Metrics holds all runtime statistics
type Metrics struct {
	mu sync.RWMutex

	// Runtime
	StartTime time.Time

	// Totals
	LinesTotal      int
	BansTotal       int // lifetime bans (seeded by Load)
	SessionBans     int // bans since this process started
	ErrorsTotal     int
	UniqueIPsSeen   map[string]bool
	UniqueIPsBanned map[string]bool

	// Per-file stats
	Files map[string]*FileStats

	// Per-rule stats
	Rules map[string]*RuleStats

	// Per-action stats
	Actions map[string]int

	// Error breakdown
	Errors *ErrorStats

	// Rate limiting
	RateLimiting *RateLimitStats

	// Top banned IPs
	IPBanCounts map[string]int
}

// FileStats tracks metrics for a single log file/container.
// Matches counts lines that matched one of the file's scan patterns, whether
// or not a ban followed (threshold not met, whitelisted, rate limited, ...).
type FileStats struct {
	Lines   int `yaml:"lines"`
	Matches int `yaml:"matches"`
	Bans    int `yaml:"bans"`
	Errors  int `yaml:"errors"`
}

// RuleStats tracks metrics for a single scan (rule).
// Matches counts pattern matches (hits) regardless of whether the line was
// later rejected; Bans counts matches that ended in a ban being actioned.
type RuleStats struct {
	Matches int `yaml:"matches"`
	Bans    int `yaml:"bans"`
}

// ErrorStats tracks different types of errors
type ErrorStats struct {
	Whitelisted         int `yaml:"whitelisted"`
	InvalidIP           int `yaml:"invalid_ip"`
	RateLimitedCooldown int `yaml:"rate_limited_cooldown"`
	RateLimitedGlobal   int `yaml:"rate_limited_global"`
	ThresholdNotMet     int `yaml:"threshold_not_met"`
	ActionFailed        int `yaml:"action_failed"`
	NoMatch             int `yaml:"no_match"`
	Other               int `yaml:"other"`
}

// RateLimitStats tracks rate limiting effectiveness
type RateLimitStats struct {
	CooldownBlocked int `yaml:"cooldown_blocked"`
	GlobalBlocked   int `yaml:"global_blocked"`
}

// StateFile represents the YAML structure written to disk.
//
// Key semantics:
//   - Files is keyed by the source string exactly as it appears in a scan's
//     `watch` list in the config (a file path, or "docker://name"). With -f the
//     key is the -f path, and "stdin" for -f -.
//   - Rules is keyed by the scan name, i.e. the <name> in `[scans.<name>]`.
//   - Matches (files and rules) = pattern hits, counted before threshold,
//     whitelist and rate-limit checks. Bans = hits that were actioned.
//   - BansTotal is the lifetime total, carried across daemon restarts.
//     SessionBans is the number since the current daemon started.
//     Lines, files, rules, actions, errors and ip_ban_counts are also lifetime.
//   - UptimeSeconds and LinesPerSecond describe the current session only.
//   - UniqueIPsSeen counts the current session only; UniqueIPsBanned is
//     lifetime (derived from IPBanCounts).
type StateFile struct {
	UpdatedAt       time.Time             `yaml:"updated_at"`
	UptimeSeconds   float64               `yaml:"uptime_seconds"`
	LinesTotal      int                   `yaml:"lines_total"`
	LinesPerSecond  float64               `yaml:"lines_per_second"`
	BansTotal       int                   `yaml:"bans_total"`
	SessionBans     int                   `yaml:"session_bans"`
	UniqueIPsSeen   int                   `yaml:"unique_ips_seen"`
	UniqueIPsBanned int                   `yaml:"unique_ips_banned"`
	Files           map[string]*FileStats `yaml:"files"`
	Rules           map[string]*RuleStats `yaml:"rules"`
	Actions         map[string]int        `yaml:"actions"`
	Errors          *ErrorStats           `yaml:"errors"`
	RateLimiting    *RateLimitStats       `yaml:"rate_limiting"`
	TopBannedIPs    []IPCount             `yaml:"top_banned_ips,omitempty"`
	// IPBanCounts is the full per-IP ban count, used to carry state across restarts.
	IPBanCounts map[string]int `yaml:"ip_ban_counts,omitempty"`
}

// ReadStateFile parses a state file written by WriteStateFile. A missing file
// returns an error wrapping os.ErrNotExist.
func ReadStateFile(path string) (*StateFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading state file: %w", err)
	}
	var st StateFile
	if err := yaml.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parsing state file %s: %w", path, err)
	}
	return &st, nil
}

// Load seeds the global metrics from an existing state file so counts are
// lifetime across restarts. A missing or corrupt file starts from zero.
func Load(path string) error { return global.Load(path) }

// Load seeds m from the state file at path. Missing file is not an error;
// a corrupt one is logged and returned, leaving m untouched.
func (m *Metrics) Load(path string) error {
	st, err := ReadStateFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		log.Printf("metrics: starting from zero: %v", err)
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.LinesTotal = st.LinesTotal
	m.BansTotal = st.BansTotal
	for k, v := range st.Files {
		if v != nil {
			c := *v
			m.Files[k] = &c
		}
	}
	for k, v := range st.Rules {
		if v != nil {
			c := *v
			m.Rules[k] = &c
		}
	}
	for k, v := range st.Actions {
		m.Actions[k] = v
	}
	if st.Errors != nil {
		*m.Errors = *st.Errors
	}
	if st.RateLimiting != nil {
		*m.RateLimiting = *st.RateLimiting
	}
	for k, v := range st.IPBanCounts {
		m.IPBanCounts[k] = v
		m.UniqueIPsBanned[k] = true
	}
	if len(st.IPBanCounts) == 0 {
		// older state files only have the top 10
		for _, ic := range st.TopBannedIPs {
			m.IPBanCounts[ic.IP] = ic.Count
			m.UniqueIPsBanned[ic.IP] = true
		}
	}
	return nil
}

// IPCount represents an IP and its ban count
type IPCount struct {
	IP    string `yaml:"ip"`
	Count int    `yaml:"count"`
}

// New creates a new Metrics instance
func New() *Metrics {
	return &Metrics{
		StartTime:       time.Now(),
		UniqueIPsSeen:   make(map[string]bool),
		UniqueIPsBanned: make(map[string]bool),
		Files:           make(map[string]*FileStats),
		Rules:           make(map[string]*RuleStats),
		Actions:         make(map[string]int),
		IPBanCounts:     make(map[string]int),
		Errors:          &ErrorStats{},
		RateLimiting:    &RateLimitStats{},
	}
}

// Handle processes a scan context and updates metrics
func Handle(c *scan.Context) {
	global.Handle(c)
}

// Handle updates metrics based on the scan context
func (m *Metrics) Handle(c *scan.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Increment line count
	m.LinesTotal++

	// Track unique IPs
	if c.IP != "" {
		m.UniqueIPsSeen[c.IP] = true
	}

	// Per-file stats
	if c.Filename != "" {
		if m.Files[c.Filename] == nil {
			m.Files[c.Filename] = &FileStats{}
		}
		m.Files[c.Filename].Lines++
	}

	// Track matches
	if c.Matched && c.RuleName != "" {
		if m.Rules[c.RuleName] == nil {
			m.Rules[c.RuleName] = &RuleStats{}
		}
		m.Rules[c.RuleName].Matches++

		if c.Filename != "" && m.Files[c.Filename] != nil {
			m.Files[c.Filename].Matches++
		}
	}

	// Track successful bans
	if c.Actioned {
		m.BansTotal++
		m.SessionBans++
		if c.IP != "" {
			m.UniqueIPsBanned[c.IP] = true
			m.IPBanCounts[c.IP]++
		}
		if c.RuleName != "" && m.Rules[c.RuleName] != nil {
			m.Rules[c.RuleName].Bans++
		}
		for _, a := range c.Actions {
			m.Actions[a]++
		}
		if c.Filename != "" && m.Files[c.Filename] != nil {
			m.Files[c.Filename].Bans++
		}
	}

	// Track errors
	if !c.OK() {
		m.ErrorsTotal++
		if c.Filename != "" && m.Files[c.Filename] != nil {
			m.Files[c.Filename].Errors++
		}

		// Categorize error types based on error message
		if err := c.GetError(); err != nil {
			errMsg := err.Error()
			switch {
			case strings.Contains(errMsg, "whitelisted"):
				m.Errors.Whitelisted++
			case strings.Contains(errMsg, "invalid") && strings.Contains(errMsg, "IP"):
				m.Errors.InvalidIP++
			case strings.Contains(errMsg, "already actioned recently"):
				m.Errors.RateLimitedCooldown++
				m.RateLimiting.CooldownBlocked++
			case strings.Contains(errMsg, "global rate limit"):
				m.Errors.RateLimitedGlobal++
				m.RateLimiting.GlobalBlocked++
			case strings.Contains(errMsg, "no match"):
				m.Errors.NoMatch++
			case strings.Contains(errMsg, "threshold"):
				m.Errors.ThresholdNotMet++
			default:
				m.Errors.Other++
			}
		}
	}
}

// WriteStateFile writes the current metrics to a YAML file
func (m *Metrics) WriteStateFile(path string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	uptime := time.Since(m.StartTime).Seconds()
	linesPerSec := 0.0
	if uptime > 0 {
		linesPerSec = float64(m.LinesTotal) / uptime
	}

	state := StateFile{
		UpdatedAt:       time.Now(),
		UptimeSeconds:   uptime,
		LinesTotal:      m.LinesTotal,
		LinesPerSecond:  linesPerSec,
		BansTotal:       m.BansTotal,
		SessionBans:     m.SessionBans,
		IPBanCounts:     m.IPBanCounts,
		UniqueIPsSeen:   len(m.UniqueIPsSeen),
		UniqueIPsBanned: len(m.UniqueIPsBanned),
		Files:           m.Files,
		Rules:           m.Rules,
		Actions:         m.Actions,
		Errors:          m.Errors,
		RateLimiting:    m.RateLimiting,
		TopBannedIPs:    m.getTopBannedIPs(10),
	}

	data, err := yaml.Marshal(&state)
	if err != nil {
		return err
	}

	return os.WriteFile(path, data, 0644)
}

// getTopBannedIPs returns the top N most banned IPs
func (m *Metrics) getTopBannedIPs(n int) []IPCount {
	counts := make([]IPCount, 0, len(m.IPBanCounts))
	for ip, count := range m.IPBanCounts {
		counts = append(counts, IPCount{IP: ip, Count: count})
	}

	sort.Slice(counts, func(i, j int) bool {
		return counts[i].Count > counts[j].Count
	})

	if len(counts) > n {
		return counts[:n]
	}
	return counts
}

// StartWriter starts a goroutine that writes metrics to file every interval
func StartWriter(ctx context.Context, path string, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			// Write final state before exiting
			global.WriteStateFile(path)
			return
		case <-ticker.C:
			global.WriteStateFile(path)
		}
	}
}

// Legacy exports for backwards compatibility
var (
	Start    time.Time
	Lines    int
	Actioned int
	Errs     int
	Duration float64
)

func Done() {
	global.mu.RLock()
	defer global.mu.RUnlock()

	Start = global.StartTime
	Lines = global.LinesTotal
	Actioned = global.BansTotal
	Errs = global.ErrorsTotal
	Duration = time.Since(global.StartTime).Seconds()
}
