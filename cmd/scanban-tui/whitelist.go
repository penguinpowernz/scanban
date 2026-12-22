package main

import (
	"fmt"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/penguinpowernz/scanban/pkg/dropin"
)

// wlForm is the small "whitelist an IP" prompt.
type wlForm struct {
	in  *input
	err error
}

func newWLForm(prefill string) *wlForm { return &wlForm{in: newInput(prefill)} }

// key handles a keypress. Enter submits, esc cancels.
func (f *wlForm) key(msg tea.KeyMsg) (save, cancel bool) {
	switch msg.String() {
	case "esc", "ctrl+c":
		return false, true
	case "enter", "ctrl+s":
		return true, false
	}
	f.in.handle(msg)
	return
}

func (f *wlForm) view(width int) string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Whitelist an IP") + "\n\n")
	b.WriteString("IP / CIDR  " + f.in.render(max(width-16, 10), true, "1.2.3.4, 2001:db8::1 or 10.0.0.0/8") + "\n\n")
	b.WriteString(dimStyle.Render("Saved to "+dropin.WhitelistFile+" in the drop-in directory. enter save • esc cancel") + "\n")
	if f.err != nil {
		for _, l := range wrap(f.err.Error(), width-6) {
			b.WriteString(offStyle.Render(l) + "\n")
		}
	}
	return boxStyle.Width(width - 2).Render(strings.TrimRight(b.String(), "\n"))
}

// wlRows turns whitelist entries into table rows: entry, source, state.
func wlRows(entries []dropin.WhitelistEntry) [][]string {
	es := sortedWhitelist(entries)
	rows := make([][]string, len(es))
	for i, e := range es {
		state := onStyle.Render("active")
		if !e.Enabled {
			state = offStyle.Render("file off")
		}
		rows[i] = []string{e.Entry, e.Source, state}
	}
	return rows
}

// sortedWhitelist orders entries the same way wlRows does, so a table row
// index maps to an entry.
func sortedWhitelist(entries []dropin.WhitelistEntry) []dropin.WhitelistEntry {
	es := append([]dropin.WhitelistEntry{}, entries...)
	sort.SliceStable(es, func(i, j int) bool { return es[i].Source < es[j].Source })
	return es
}

// openWhitelist opens the whitelist prompt, prefilled from the selected ban
// when in the Bans view.
func (m *model) openWhitelist() {
	pre := ""
	if m.view == viewBans && m.cursor[viewBans] < len(m.bans) {
		pre = m.bans[m.cursor[viewBans]].IP
	}
	m.wlForm = newWLForm(pre)
}

func (m *model) wlFormKey(msg tea.KeyMsg) {
	save, cancel := m.wlForm.key(msg)
	switch {
	case cancel:
		m.wlForm = nil
		m.setStatus(nil, "cancelled")
	case save:
		entry, err := dropin.AddWhitelist(m.cfgFile, m.dir, m.wlForm.in.String())
		if err != nil {
			m.wlForm.err = err
			return
		}
		m.wlForm = nil
		m.dirty = true
		m.reload()
		m.setStatus(nil, "whitelisted %s; press r to restart %s", entry, m.service)
	}
}

// removeWhitelist deletes the selected entry, if it lives in whitelist.toml.
func (m *model) removeWhitelist() {
	es := sortedWhitelist(m.wl)
	if m.cursor[viewWhitelist] >= len(es) {
		return
	}
	e := es[m.cursor[viewWhitelist]]
	if e.Source != dropin.WhitelistFile {
		m.setStatus(fmt.Errorf("%s is in %s; only %s entries can be removed here", e.Entry, e.Source, dropin.WhitelistFile))
		return
	}
	if err := dropin.RemoveWhitelist(m.cfgFile, m.dir, e.Entry); err != nil {
		m.setStatus(err)
		return
	}
	m.dirty = true
	m.reload()
	m.setStatus(nil, "removed %s from the whitelist; press r to restart %s", e.Entry, m.service)
}
