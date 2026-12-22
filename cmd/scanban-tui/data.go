package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/penguinpowernz/scanban/pkg/config"
	"github.com/penguinpowernz/scanban/pkg/dropin"
	"github.com/penguinpowernz/scanban/pkg/metrics"
	"github.com/penguinpowernz/scanban/pkg/unban"
)

// banRow is one currently banned IP, with every action that banned it.
type banRow struct {
	IP      string
	Actions []string
	Expires time.Time // when the last of its unbans is due
	Lines   []string  // log lines that caused the ban
}

// groupBans folds unban entries into one row per IP, soonest expiry first.
func groupBans(entries []unban.UnbanEntry) []banRow {
	byIP := map[string]*banRow{}
	var rows []*banRow
	for _, e := range entries {
		r, ok := byIP[e.IP]
		if !ok {
			r = &banRow{IP: e.IP}
			byIP[e.IP] = r
			rows = append(rows, r)
		}
		name := e.Action
		if name == "" {
			name = "?"
		}
		dup := false
		for _, a := range r.Actions {
			dup = dup || a == name
		}
		if !dup {
			r.Actions = append(r.Actions, name)
		}
		r.Lines = mergeLines(r.Lines, e.Lines)
		if e.After.After(r.Expires) {
			r.Expires = e.After
		}
	}
	out := make([]banRow, len(rows))
	for i, r := range rows {
		sort.Strings(r.Actions)
		out[i] = *r
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Expires.Equal(out[j].Expires) {
			return out[i].Expires.Before(out[j].Expires)
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// until describes how long remains before t.
func until(t, now time.Time) string {
	d := t.Sub(now)
	if d <= 0 {
		return "due"
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// sourceRow is the activity of one monitored log source.
type sourceRow struct {
	Source  string
	Scans   []string
	Matches int
	Bans    int
	HasStat bool
}

// sourceRows merges the config's sources with the daemon's per-file stats.
// st may be nil.
func sourceRows(paths []string, scans map[string][]*config.Scan, st *metrics.StateFile) []sourceRow {
	rows := make([]sourceRow, 0, len(paths))
	for _, p := range paths {
		r := sourceRow{Source: p}
		for _, s := range scans[p] {
			r.Scans = append(r.Scans, s.Name)
		}
		sort.Strings(r.Scans)
		if st != nil {
			if fs := st.Files[p]; fs != nil {
				r.Matches, r.Bans, r.HasStat = fs.Matches, fs.Bans, true
			}
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Source < rows[j].Source })
	return rows
}

// scanStats gives the matches and bans columns for a scan: "-" if the scan
// is disabled or there are no stats.
func scanStats(st *metrics.StateFile, name string, enabled bool) (matches, bans string) {
	if !enabled || st == nil {
		return "-", "-"
	}
	rs := st.Rules[name]
	if rs == nil {
		return "0", "0"
	}
	return strconv.Itoa(rs.Matches), strconv.Itoa(rs.Bans)
}

// scanItem is one scan block of one drop-in file.
type scanItem struct {
	File *dropin.File
	Scan dropin.Scan
}

// Active reports whether the daemon will run the scan.
func (s scanItem) Active() bool { return s.File.Enabled && s.Scan.Enabled && s.File.Err == nil }

func flattenScans(files []*dropin.File) []scanItem {
	var out []scanItem
	for _, f := range files {
		for _, s := range f.Scans {
			out = append(out, scanItem{f, s})
		}
	}
	return out
}

// summaryLine builds the bans/stats header.
func summaryLine(banned int, st *metrics.StateFile, stErr error, statePath string) string {
	s := fmt.Sprintf("banned now: %d", banned)
	if st == nil {
		reason := "unavailable"
		if stErr != nil {
			reason = stErr.Error()
		}
		return s + fmt.Sprintf("  •  stats unavailable (state file %s: %s)", statePath, reason)
	}
	return s + fmt.Sprintf("  •  bans ever: %d  •  this session: %d", st.BansTotal, st.SessionBans)
}

// splitList splits s on sep, trimming and dropping empty entries.
func splitList(s, sep string) []string {
	var out []string
	for _, p := range strings.Split(s, sep) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func joinList(l []string, sep string) string {
	if sep == "," {
		sep = ", "
	}
	return strings.Join(l, sep)
}

const (
	commaSep = ","
	entrySep = ";;" // regexes and substrings may contain commas
)

// Form field indexes.
const (
	fName = iota
	fDesc
	fPreset
	fWatch
	fMatch
	fContains
	fIPAfter
	fBanFor
	fMaxHits
	fWithin
	fAction
	fIgnore
	numFields
)

type fieldSpec struct {
	label, hint string
}

var fieldSpecs = [numFields]fieldSpec{
	fName:     {"name", ""},
	fDesc:     {"desc", ""},
	fPreset:   {"preset", "e.g. ssh"},
	fWatch:    {"watch", "comma separated"},
	fMatch:    {"match", "regexes separated by ;;"},
	fContains: {"contains", "substrings separated by ;;"},
	fIPAfter:  {"ip_after", ""},
	fBanFor:   {"ban_for", "e.g. 24h, forever"},
	fMaxHits:  {"max_hits", "number"},
	fWithin:   {"within", "e.g. 10m"},
	fAction:   {"action", "comma separated"},
	fIgnore:   {"ignore", "comma separated IPs/CIDRs"},
}

// scanToFields converts a scan into the form's field values.
func scanToFields(s dropin.Scan) [numFields]string {
	var v [numFields]string
	v[fName], v[fDesc], v[fPreset] = s.Name, s.Desc, s.Preset
	v[fWatch] = joinList(s.Watch, commaSep)
	v[fMatch] = joinList(s.Match, " "+entrySep+" ")
	v[fContains] = joinList(s.Contains, " "+entrySep+" ")
	v[fIPAfter], v[fBanFor], v[fWithin] = s.IPAfter, s.BanFor, s.Within
	if s.MaxHits != 0 {
		v[fMaxHits] = strconv.Itoa(s.MaxHits)
	}
	v[fAction] = joinList(s.Action, commaSep)
	v[fIgnore] = joinList(s.Ignore, commaSep)
	return v
}

// fieldsToScan converts form values back into a scan. enabled is carried
// over from the scan being edited (true for new scans).
func fieldsToScan(v [numFields]string, enabled bool) (dropin.Scan, error) {
	s := dropin.Scan{
		Name:     strings.TrimSpace(v[fName]),
		Desc:     strings.TrimSpace(v[fDesc]),
		Preset:   strings.TrimSpace(v[fPreset]),
		Watch:    splitList(v[fWatch], commaSep),
		Match:    splitList(v[fMatch], entrySep),
		Contains: splitList(v[fContains], entrySep),
		IPAfter:  strings.TrimSpace(v[fIPAfter]),
		BanFor:   strings.TrimSpace(v[fBanFor]),
		Within:   strings.TrimSpace(v[fWithin]),
		Action:   splitList(v[fAction], commaSep),
		Ignore:   splitList(v[fIgnore], commaSep),
		Enabled:  enabled,
	}
	if h := strings.TrimSpace(v[fMaxHits]); h != "" {
		n, err := strconv.Atoi(h)
		if err != nil || n < 0 {
			return s, fmt.Errorf("max_hits must be a whole number, got %q", h)
		}
		s.MaxHits = n
	}
	return s, nil
}
