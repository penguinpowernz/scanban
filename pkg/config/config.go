package config

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// Built-in defaults, used when the config doesn't set a value.
const (
	DefaultInclude   = "/etc/scanban.d"
	DefaultUnbanList = "/var/lib/scanban/unbanlist.toml"
	DefaultAction    = "ipset"
)

var (
	DefaultBanFor  = MustDuration("24h")
	DefaultWithin  = MustDuration("10m")
	DefaultMaxHits = 1
)

// Config is the whole config file, plus any drop-ins merged into it.
type Config struct {
	Defaults Defaults                 `toml:"defaults"`
	Actions  map[string]*ActionConfig `toml:"actions"`
	Scans    map[string]*ScanConfig   `toml:"scans"`
	Daemon   Daemon                   `toml:"daemon"`

	// Compiled holds the enabled scans with all inheritance resolved, sorted
	// by name. It is filled in by Compile.
	Compiled []*Scan `toml:"-"`
}

// Defaults are inherited by every scan.
type Defaults struct {
	BanFor  Duration   `toml:"ban_for,omitempty"`
	MaxHits int        `toml:"max_hits,omitzero"`
	Within  Duration   `toml:"within,omitempty"`
	Action  StringList `toml:"action,omitempty"`
	Ignore  []string   `toml:"ignore,omitempty"`
}

// ActionConfig is a pair of shell commands. Placeholders {ip}, {scan},
// {ban_for} and {source} are replaced before the command runs.
type ActionConfig struct {
	Ban   string `toml:"ban"`
	Unban string `toml:"unban,omitempty"`
	Setup string `toml:"setup,omitempty"` // runs once at startup
}

// ScanConfig describes what to watch, what to look for, and what to do.
type ScanConfig struct {
	Enabled  *bool      `toml:"enabled,omitempty"`
	Preset   string     `toml:"preset,omitempty"`
	Desc     string     `toml:"desc,omitempty"`
	Watch    []string   `toml:"watch,omitempty"`
	Match    []string   `toml:"match,omitempty"`
	Contains []string   `toml:"contains,omitempty"`
	IPAfter  string     `toml:"ip_after,omitempty"`
	BanFor   Duration   `toml:"ban_for,omitempty"`
	MaxHits  int        `toml:"max_hits,omitzero"`
	Within   Duration   `toml:"within,omitempty"`
	Action   StringList `toml:"action,omitempty"`
	Ignore   []string   `toml:"ignore,omitempty"` // added to defaults.ignore
}

// Daemon holds runtime settings.
type Daemon struct {
	Include   string `toml:"include,omitempty"`
	UnbanList string `toml:"unban_list,omitempty"`
	DryRun    bool   `toml:"dry_run,omitempty"`
	Verbose   bool   `toml:"verbose,omitempty"`
	DoBans    *bool  `toml:"do_bans,omitempty"`
	DoUnbans  *bool  `toml:"do_unbans,omitempty"`
}

// Bans reports whether ban actions should run (default true).
func (d Daemon) Bans() bool { return d.DoBans == nil || *d.DoBans }

// Unbans reports whether scheduled unbans should run (default true).
func (d Daemon) Unbans() bool { return d.DoUnbans == nil || *d.DoUnbans }

// Scan is a fully resolved scan, ready to be turned into rules.
type Scan struct {
	Name     string
	Desc     string
	Watch    []string
	Match    []string // regexes, may contain <ip>
	Contains []string // plain substrings, may contain <ip>
	IPAfter  string
	BanFor   Duration
	MaxHits  int
	Within   Duration
	Actions  []string
	Ignore   []string
}

func New() *Config {
	return &Config{
		Actions: make(map[string]*ActionConfig),
		Scans:   make(map[string]*ScanConfig),
	}
}

// LoadFile reads a config file without compiling it, so drop-ins can be
// merged in first.
func LoadFile(fn string) (*Config, error) {
	data, err := os.ReadFile(fn)
	if err != nil {
		return nil, err
	}
	cfg, err := decode(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fn, err)
	}
	return cfg, nil
}

// Decode parses and compiles a config.
func Decode(data []byte) (*Config, error) {
	cfg, err := decode(data)
	if err != nil {
		return nil, err
	}
	return cfg, cfg.Compile()
}

// v3Keys are top level keys from the old config format.
var v3Keys = map[string]bool{
	"rules": true, "files": true, "whitelist": true, "bantime": true,
	"threshold": true, "ip_regex": true, "unban_action": true, "action": true,
	"dry_run": true, "verbose": true, "do_bans": true, "do_unbans": true,
	"unban_list": true, "include": true,
}

const v3Help = "this looks like the old v3 config format; see /usr/share/scanban/etc/scanban.toml for the new format"

func decode(data []byte) (*Config, error) {
	// check for the old format first, since its keys don't fit the new types
	var raw map[string]interface{}
	if _, err := toml.Decode(string(data), &raw); err != nil {
		return nil, err
	}
	var old []string
	for k := range raw {
		if v3Keys[k] {
			old = append(old, k)
		}
	}
	if actions, ok := raw["actions"].(map[string]interface{}); ok {
		for k, v := range actions {
			if _, isString := v.(string); isString {
				old = append(old, "actions."+k)
			}
		}
	}
	if len(old) > 0 {
		sort.Strings(old)
		return nil, fmt.Errorf("unknown config keys: %s; %s", strings.Join(old, ", "), v3Help)
	}

	cfg := New()
	md, err := toml.Decode(string(data), cfg)
	if err != nil {
		return nil, err
	}

	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		var keys []string
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("unknown config keys: %s", strings.Join(keys, ", "))
	}

	if cfg.Actions == nil {
		cfg.Actions = make(map[string]*ActionConfig)
	}
	if cfg.Scans == nil {
		cfg.Scans = make(map[string]*ScanConfig)
	}
	return cfg, nil
}

// Encode writes the config as TOML. Once compiled, the enabled scans are
// written fully resolved, with presets and defaults applied, and disabled
// scans are left out.
func (c *Config) Encode(w io.Writer) error {
	if c.Compiled == nil {
		return toml.NewEncoder(w).Encode(c)
	}

	out := *c
	out.Scans = make(map[string]*ScanConfig, len(c.Compiled))
	for _, s := range c.Compiled {
		out.Scans[s.Name] = &ScanConfig{
			Desc:     s.Desc,
			Watch:    s.Watch,
			Match:    s.Match,
			Contains: s.Contains,
			IPAfter:  s.IPAfter,
			BanFor:   s.BanFor,
			MaxHits:  s.MaxHits,
			Within:   s.Within,
			Action:   s.Actions,
			Ignore:   s.Ignore,
		}
	}
	return toml.NewEncoder(w).Encode(out)
}

// MergeDropin merges every .toml file in dir into the config, in name order.
// A missing directory is not an error.
func (c *Config) MergeDropin(dir string) error {
	if dir == "" {
		return nil
	}
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}

	var files []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(path, ".toml") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(files)

	for _, fn := range files {
		c2, err := LoadFile(fn)
		if err != nil {
			return err
		}
		if c2.Defaults.BanFor.Set || c2.Defaults.Within.Set || c2.Defaults.MaxHits != 0 || len(c2.Defaults.Action) > 0 || c2.Daemon != (Daemon{}) {
			log.Printf("WARNING: %s: only [actions], [scans] and defaults.ignore are read from drop-ins", fn)
		}
		c.Merge(c2)
		log.Println("merged", fn)
	}
	return nil
}

// Merge adds the actions, scans and ignore list from cfg. Actions and scans
// with the same name replace the existing ones.
func (c *Config) Merge(cfg *Config) {
	if cfg == nil {
		return
	}
	c.Defaults.Ignore = append(c.Defaults.Ignore, cfg.Defaults.Ignore...)
	for k, v := range cfg.Actions {
		c.Actions[k] = v
	}
	for k, v := range cfg.Scans {
		c.Scans[k] = v
	}
}

var validName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Compile applies built-in defaults, presets and inheritance, and checks the
// config for mistakes. All problems are reported together.
func (c *Config) Compile() error {
	var errs []error
	fail := func(format string, args ...interface{}) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	d := c.Defaults
	if !d.BanFor.Set {
		d.BanFor = DefaultBanFor
	}
	if !d.Within.Set {
		d.Within = DefaultWithin
	}
	if d.MaxHits == 0 {
		d.MaxHits = DefaultMaxHits
	}
	if len(d.Action) == 0 {
		d.Action = StringList{DefaultAction}
	}
	if d.MaxHits < 0 {
		fail("defaults: max_hits must be 1 or more")
	}
	for _, ip := range d.Ignore {
		if !validIgnore(ip) {
			fail("defaults: ignore entry %q is not an IP address or CIDR range", ip)
		}
	}

	for name, a := range c.Actions {
		if !validName.MatchString(name) {
			fail("action %q: names may only contain letters, numbers, - and _", name)
		}
		if a.Ban == "" {
			fail("action %q: missing ban command", name)
		}
	}

	names := make([]string, 0, len(c.Scans))
	for name := range c.Scans {
		names = append(names, name)
	}
	sort.Strings(names)

	c.Compiled = nil
	for _, name := range names {
		sc := c.Scans[name]
		if sc.Enabled != nil && !*sc.Enabled {
			continue
		}
		s, scanErrs := compileScan(name, sc, d, c.Actions)
		errs = append(errs, scanErrs...)
		if s != nil {
			c.Compiled = append(c.Compiled, s)
		}
	}

	return errors.Join(errs...)
}

func compileScan(name string, sc *ScanConfig, d Defaults, actions map[string]*ActionConfig) (*Scan, []error) {
	var errs []error
	fail := func(format string, args ...interface{}) {
		errs = append(errs, fmt.Errorf("scan %q: "+format, append([]interface{}{name}, args...)...))
	}

	if !validName.MatchString(name) {
		fail("names may only contain letters, numbers, - and _")
	}

	s := &Scan{
		Name:     name,
		Desc:     sc.Desc,
		Watch:    sc.Watch,
		Match:    sc.Match,
		Contains: sc.Contains,
		IPAfter:  sc.IPAfter,
		BanFor:   sc.BanFor,
		MaxHits:  sc.MaxHits,
		Within:   sc.Within,
		Actions:  sc.Action,
		Ignore:   append(append([]string{}, d.Ignore...), sc.Ignore...),
	}

	if sc.Preset != "" {
		p, ok := Presets[sc.Preset]
		if !ok {
			fail("unknown preset %q (available: %s)", sc.Preset, strings.Join(PresetNames(), ", "))
		} else {
			if s.Desc == "" {
				s.Desc = p.Desc
			}
			if len(s.Watch) == 0 {
				s.Watch = p.Watch
			}
			// patterns come from the preset only if the scan sets none of its own
			if len(s.Match) == 0 && len(s.Contains) == 0 {
				s.Match = p.Match
				s.Contains = p.Contains
				if s.IPAfter == "" {
					s.IPAfter = p.IPAfter
				}
			}
			if s.MaxHits == 0 {
				s.MaxHits = p.MaxHits
			}
			if !s.Within.Set {
				s.Within = p.Within
			}
		}
	}

	if !s.BanFor.Set {
		s.BanFor = d.BanFor
	}
	if !s.Within.Set {
		s.Within = d.Within
	}
	if s.MaxHits == 0 {
		s.MaxHits = d.MaxHits
	}
	if len(s.Actions) == 0 {
		s.Actions = d.Action
	}

	if s.MaxHits < 0 {
		fail("max_hits must be 1 or more")
	}
	if len(s.Watch) == 0 {
		fail("nothing to watch; add watch = [\"/path/to/log\"] or a preset")
	}
	if len(s.Match) == 0 && len(s.Contains) == 0 {
		fail("nothing to look for; add match = [...] or contains = [...]")
	}
	for _, ptn := range s.Match {
		if _, err := regexp.Compile(strings.ReplaceAll(ptn, "<ip>", "x")); err != nil {
			fail("bad match pattern %q: %s", ptn, err)
		}
		if strings.Count(ptn, "<ip>") > 1 {
			fail("match pattern %q uses <ip> more than once", ptn)
		}
	}
	for _, a := range s.Actions {
		if _, ok := actions[a]; !ok {
			fail("unknown action %q", a)
		}
	}
	for _, ip := range sc.Ignore {
		if !validIgnore(ip) {
			fail("ignore entry %q is not an IP address or CIDR range", ip)
		}
	}

	return s, errs
}

func validIgnore(s string) bool {
	if strings.Contains(s, "/") {
		_, _, err := net.ParseCIDR(s)
		return err == nil
	}
	return net.ParseIP(s) != nil
}

// Sources groups the compiled scans by the log source they watch, so each
// source is only tailed once even when several scans watch it.
func (c *Config) Sources() (paths []string, scans map[string][]*Scan) {
	scans = make(map[string][]*Scan)
	for _, s := range c.Compiled {
		for _, w := range s.Watch {
			if _, ok := scans[w]; !ok {
				paths = append(paths, w)
			}
			scans[w] = append(scans[w], s)
		}
	}
	return paths, scans
}
