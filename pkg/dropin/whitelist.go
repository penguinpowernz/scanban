package dropin

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/penguinpowernz/scanban/pkg/config"
)

// WhitelistFile is the drop-in the admin tools write whitelist entries to.
// config.MergeDropin appends every drop-in's [defaults] ignore to the global
// ignore list, so the file only holds that one key.
const WhitelistFile = "whitelist.toml"

// WhitelistEntry is one ignore entry from [defaults] ignore.
type WhitelistEntry struct {
	Entry   string // IP or CIDR
	Source  string // file name relative to the drop-in dir, or "main config"
	Enabled bool   // false when the drop-in is disabled
}

// NormalizeIgnore strictly validates an IPv4/IPv6 address or CIDR range and
// returns it in canonical form. Anything else (including quotes, spaces,
// zones, host bits set in a CIDR, and /0 ranges) is rejected, which also
// rules out TOML injection.
func NormalizeIgnore(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("enter an IP address or CIDR range")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return "", fmt.Errorf("%q is not a valid CIDR range", s)
		}
		if p.Bits() == 0 {
			return "", fmt.Errorf("%q would whitelist every address", s)
		}
		if min := map[bool]int{true: 8, false: 8}[p.Addr().Is4()]; p.Bits() < min {
			return "", fmt.Errorf("%q is too broad to whitelist (minimum /%d)", s, min)
		}
		if p != p.Masked() {
			return "", fmt.Errorf("%q has host bits set; did you mean %s?", s, p.Masked())
		}
		return p.String(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", fmt.Errorf("%q is not a valid IP address", s)
	}
	return a.Unmap().String(), nil
}

// ListWhitelist returns the [defaults] ignore entries of the main config and
// of every drop-in in dir (disabled ones included, marked as such).
func ListWhitelist(cfgFile, dir string) ([]WhitelistEntry, error) {
	var out []WhitelistEntry
	if cfg, err := config.LoadFile(cfgFile); err == nil {
		for _, e := range cfg.Defaults.Ignore {
			out = append(out, WhitelistEntry{e, "main config", true})
		}
	}
	files, err := List(dir)
	if err != nil {
		return out, err
	}
	for _, f := range files {
		cfg, err := config.LoadFile(f.Path)
		if err != nil {
			continue
		}
		for _, e := range cfg.Defaults.Ignore {
			out = append(out, WhitelistEntry{e, f.Name, f.Enabled})
		}
	}
	return out, nil
}

func readWhitelist(path string) (entries []string, mode os.FileMode, exists bool, err error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0644, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	cfg, err := config.LoadFile(path)
	if err != nil {
		return nil, 0, true, err
	}
	if len(cfg.Scans) > 0 || len(cfg.Actions) > 0 {
		return nil, 0, true, fmt.Errorf("%s defines scans or actions; refusing to rewrite it", filepath.Base(path))
	}
	return cfg.Defaults.Ignore, info.Mode().Perm(), true, nil
}

func renderWhitelist(entries []string) []byte {
	var b strings.Builder
	b.WriteString("# Whitelisted IPs, managed by scanban-tui. Lines hitting these are ignored.\n[defaults]\nignore = [\n")
	for _, e := range entries {
		b.WriteString("  " + quote(e) + ",\n")
	}
	b.WriteString("]\n")
	return []byte(b.String())
}

// AddWhitelist adds entry to dir/whitelist.toml, creating it if needed. The
// write is atomic, and if it turns a config that compiled into one with
// errors, the file is rolled back. It returns the normalized entry.
func AddWhitelist(cfgFile, dir, entry string) (string, error) {
	return changeWhitelist(cfgFile, dir, entry, true)
}

// RemoveWhitelist removes entry from dir/whitelist.toml.
func RemoveWhitelist(cfgFile, dir, entry string) error {
	_, err := changeWhitelist(cfgFile, dir, entry, false)
	return err
}

func changeWhitelist(cfgFile, dir, entry string, add bool) (string, error) {
	norm, err := NormalizeIgnore(entry)
	if err != nil {
		if add {
			return "", err
		}
		// removing: allow hand-written entries that are not canonical
		norm = strings.TrimSpace(entry)
	}
	path := filepath.Join(dir, WhitelistFile)
	if _, err := os.Lstat(path + DisabledSuffix); err == nil {
		return "", fmt.Errorf("%s is disabled; enable it first", WhitelistFile)
	}
	cur, mode, exists, err := readWhitelist(path)
	if err != nil {
		return "", err
	}
	var next []string
	found := false
	for _, e := range cur {
		if e == norm {
			found = true
			if !add {
				continue
			}
		}
		next = append(next, e)
	}
	switch {
	case add && found:
		return norm, fmt.Errorf("%s is already whitelisted", norm)
	case add:
		next = append(next, norm)
	case !found:
		return norm, fmt.Errorf("%s is not in %s", norm, WhitelistFile)
	}
	sort.Strings(next)

	_, beforeErr := Check(cfgFile, dir)
	orig, _ := os.ReadFile(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	if err := replaceFile(path, renderWhitelist(next), mode); err != nil {
		return "", err
	}
	_, afterErr := Check(cfgFile, dir)
	if afterErr != nil && beforeErr == nil {
		var rerr error
		if exists {
			rerr = replaceFile(path, orig, mode)
		} else {
			rerr = os.Remove(path)
		}
		if rerr != nil {
			return "", fmt.Errorf("config check failed (%v) and rollback failed: %w", afterErr, rerr)
		}
		return "", fmt.Errorf("config check failed, reverted: %w", afterErr)
	}
	return norm, nil
}
