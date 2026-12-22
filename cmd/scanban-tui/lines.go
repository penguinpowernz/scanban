package main

import (
	"strings"

	"github.com/penguinpowernz/scanban/pkg/sanitize"
)

const (
	banDetailHeight = 6 // title plus up to 5 log lines
	maxBanLines     = 5
	maxBanLineLen   = 500
)

// mergeLines appends the lines in add that are not already in have,
// keeping at most the newest maxBanLines.
func mergeLines(have, add []string) []string {
	for _, l := range add {
		dup := false
		for _, h := range have {
			dup = dup || h == l
		}
		if !dup {
			have = append(have, l)
		}
	}
	if len(have) > maxBanLines {
		have = have[len(have)-maxBanLines:]
	}
	return have
}

// banDetail renders the log lines behind a ban, always banDetailHeight lines
// tall. The unban list is a file anyone with write access could edit, so the
// lines are sanitized again before they reach the terminal.
func banDetail(r banRow, width int) string {
	out := make([]string, 0, banDetailHeight)
	if len(r.Lines) == 0 {
		out = append(out, dimStyle.Render(truncate("no log lines recorded for "+r.IP, width)))
	} else {
		out = append(out, dimStyle.Render(truncate("log lines that caused the ban of "+sanitize.Line(r.IP, 64)+":", width)))
		for _, l := range r.Lines {
			out = append(out, truncate("  "+sanitize.Line(l, maxBanLineLen), width))
		}
	}
	for len(out) < banDetailHeight {
		out = append(out, "")
	}
	return strings.Join(out, "\n")
}
