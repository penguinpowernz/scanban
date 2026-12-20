package dropin

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/penguinpowernz/scanban/pkg/config"
)

var (
	validName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// any table or array-of-tables header line
	headerLine = regexp.MustCompile(`^\s*\[\[?[^\[\]=]+\]\]?\s*(#.*)?$`)
	// [scans.name], [scans."name"] or [scans.'name'] (but not sub-tables)
	scanHeader = regexp.MustCompile(`^\s*\[\s*scans\s*\.\s*(?:"([^"]*)"|'([^']*)'|([A-Za-z0-9_-]+))\s*\]\s*(#.*)?$`)
	enabledKey = regexp.MustCompile(`^\s*enabled\s*=`)
)

// block is the line range [start, end) of a [scans.<name>] table, header
// included, with trailing blank lines excluded.
type block struct{ start, end int }

func splitLines(b []byte) []string {
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func findBlock(lines []string, name string) (block, bool) {
	for i, l := range lines {
		m := scanHeader.FindStringSubmatch(l)
		if m == nil || m[1]+m[2]+m[3] != name {
			continue
		}
		end := len(lines)
		for j := i + 1; j < len(lines); j++ {
			if headerLine.MatchString(lines[j]) {
				end = j
				break
			}
		}
		for end > i+1 && strings.TrimSpace(lines[end-1]) == "" {
			end--
		}
		return block{i, end}, true
	}
	return block{}, false
}

// edit applies fn to the file's lines, writes the result atomically, and
// refuses to keep a result that no longer parses.
func (f *File) edit(fn func(lines []string) ([]string, error)) error {
	orig, err := os.ReadFile(f.Path)
	if err != nil {
		return err
	}
	info, err := os.Stat(f.Path)
	if err != nil {
		return err
	}
	lines, err := fn(splitLines(orig))
	if err != nil {
		return err
	}
	out := []byte(strings.Join(lines, "\n") + "\n")

	if err := replaceFile(f.Path, out, info.Mode().Perm()); err != nil {
		return err
	}
	if _, err := config.LoadFile(f.Path); err != nil {
		if rerr := replaceFile(f.Path, orig, info.Mode().Perm()); rerr != nil {
			return fmt.Errorf("edit produced an invalid file (%v) and restoring failed: %w", err, rerr)
		}
		return fmt.Errorf("edit produced an invalid file, reverted: %w", err)
	}
	f.Reload()
	return nil
}

func replaceFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".scanban-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// SetScanEnabled sets or clears `enabled = false` in the named scan's block
// only. Turning a scan on removes the enabled line.
func (f *File) SetScanEnabled(name string, on bool) error {
	return f.edit(func(lines []string) ([]string, error) {
		b, ok := findBlock(lines, name)
		if !ok {
			return nil, fmt.Errorf("scan %q not found in %s", name, filepath.Base(f.Path))
		}
		idx := -1
		for i := b.start + 1; i < b.end; i++ {
			if enabledKey.MatchString(lines[i]) {
				idx = i
				break
			}
		}
		switch {
		case on && idx >= 0:
			lines = append(lines[:idx:idx], lines[idx+1:]...)
		case !on && idx >= 0:
			lines[idx] = "enabled = false"
		case !on:
			lines = append(lines[:b.start+1:b.start+1], append([]string{"enabled = false"}, lines[b.start+1:]...)...)
		}
		return lines, nil
	})
}

// SaveScan writes s into the file. With orig == "" a new block is appended;
// otherwise the block named orig is replaced (and renamed if s.Name differs).
// The rest of the file is left as it was. Comments inside a replaced block
// are lost; comments above it are kept.
func (f *File) SaveScan(orig string, s Scan) error {
	if err := checkName(s.Name); err != nil {
		return err
	}
	return f.edit(func(lines []string) ([]string, error) {
		if _, exists := findBlock(lines, s.Name); exists && s.Name != orig {
			return nil, fmt.Errorf("scan %q already exists in %s", s.Name, filepath.Base(f.Path))
		}
		text := strings.Split(s.render(), "\n")
		if orig == "" {
			if len(lines) > 0 {
				lines = append(lines, "")
			}
			return append(lines, text...), nil
		}
		b, ok := findBlock(lines, orig)
		if !ok {
			return nil, fmt.Errorf("scan %q not found in %s", orig, filepath.Base(f.Path))
		}
		out := append([]string{}, lines[:b.start]...)
		out = append(out, text...)
		return append(out, lines[b.end:]...), nil
	})
}

// Create makes an empty drop-in file in dir, creating dir if needed.
func Create(dir, name string) (*File, error) {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return nil, fmt.Errorf("invalid file name %q", name)
	}
	if !strings.HasSuffix(name, ".toml") {
		name += ".toml"
	}
	if name == ".toml" {
		return nil, errors.New("file name is empty")
	}
	path := filepath.Join(dir, name)
	for _, p := range []string{path, path + DisabledSuffix} {
		if _, err := os.Lstat(p); err == nil {
			return nil, fmt.Errorf("%s already exists", filepath.Base(p))
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return nil, err
	}
	if err := fh.Close(); err != nil {
		return nil, err
	}
	f := &File{Path: path, Name: name, Enabled: true}
	f.load()
	return f, nil
}

func checkName(name string) error {
	if name == "" {
		return errors.New("scan name is empty")
	}
	if !validName.MatchString(name) {
		return fmt.Errorf("scan name %q may only contain letters, numbers, - and _", name)
	}
	return nil
}

// Validate does cheap checks mirroring the config compiler. It can't check
// that action names exist, since that needs the main config.
func (s Scan) Validate() error {
	var errs []string
	add := func(format string, a ...interface{}) { errs = append(errs, fmt.Sprintf(format, a...)) }

	if err := checkName(s.Name); err != nil {
		add("%s", err)
	}
	watch, match, contains := s.Watch, s.Match, s.Contains
	if s.Preset != "" {
		p, ok := config.Presets[s.Preset]
		if !ok {
			add("unknown preset %q (available: %s)", s.Preset, strings.Join(config.PresetNames(), ", "))
		} else {
			if len(watch) == 0 {
				watch = p.Watch
			}
			if len(match) == 0 && len(contains) == 0 {
				match, contains = p.Match, p.Contains
			}
		}
	}
	if len(watch) == 0 {
		add("nothing to watch; add a watch path or a preset")
	}
	if len(match) == 0 && len(contains) == 0 {
		add("nothing to look for; add match or contains patterns")
	}
	for _, ptn := range s.Match {
		if _, err := regexp.Compile(strings.ReplaceAll(ptn, "<ip>", "x")); err != nil {
			add("bad match pattern %q: %s", ptn, err)
		}
		if strings.Count(ptn, "<ip>") > 1 {
			add("match pattern %q uses <ip> more than once", ptn)
		}
	}
	for _, d := range []struct{ k, v string }{{"ban_for", s.BanFor}, {"within", s.Within}} {
		if d.v == "" {
			continue
		}
		if _, err := config.ParseDuration(d.v); err != nil {
			add("%s: %s", d.k, err)
		}
	}
	if s.MaxHits < 0 {
		add("max_hits must be 1 or more")
	}
	for _, ip := range s.Ignore {
		ok := false
		if strings.Contains(ip, "/") {
			_, _, err := net.ParseCIDR(ip)
			ok = err == nil
		} else {
			ok = net.ParseIP(ip) != nil
		}
		if !ok {
			add("ignore entry %q is not an IP address or CIDR range", ip)
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// quote writes a TOML string, preferring a literal '...' string so regex
// backslashes need no escaping.
func quote(s string) string {
	if !strings.ContainsAny(s, "'\n\r\x00") && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }) {
		return "'" + s + "'"
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"':
			b.WriteString(`\"`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func quoteList(l []string) string {
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = quote(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// render writes the scan as a TOML table.
func (s Scan) render() string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "[scans.%s]\n", s.Name)
	str := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%s = %s\n", k, quote(v))
		}
	}
	list := func(k string, v []string) {
		if len(v) > 0 {
			fmt.Fprintf(&b, "%s = %s\n", k, quoteList(v))
		}
	}
	if !s.Enabled {
		b.WriteString("enabled = false\n")
	}
	str("desc", s.Desc)
	str("preset", s.Preset)
	list("watch", s.Watch)
	list("match", s.Match)
	list("contains", s.Contains)
	str("ip_after", s.IPAfter)
	str("ban_for", s.BanFor)
	if s.MaxHits != 0 {
		b.WriteString("max_hits = " + strconv.Itoa(s.MaxHits) + "\n")
	}
	str("within", s.Within)
	list("action", s.Action)
	list("ignore", s.Ignore)
	return strings.TrimSuffix(b.String(), "\n")
}
