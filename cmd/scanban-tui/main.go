// scanban-tui is an interactive admin tool for scanban. It lists the drop-in
// config files and lets them be enabled or disabled, checks the merged config
// the way the daemon would, and restarts the service.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/penguinpowernz/scanban/pkg/config"
	"github.com/penguinpowernz/scanban/pkg/dropin"
	"github.com/penguinpowernz/scanban/pkg/metrics"
	"github.com/penguinpowernz/scanban/pkg/unban"
)

func main() {
	cfgFile := flag.String("c", "/etc/scanban.toml", "config file")
	dirFlag := flag.String("d", "", "drop-in directory (default from config, or /etc/scanban.d)")
	service := flag.String("s", "scanban", "systemd service to restart")
	unbanFlag := flag.String("u", "", "unban list (default from config daemon.unban_list)")
	stateFile := flag.String("S", "/var/run/scanban.state", "daemon state file with the stats")
	flag.Parse()

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "scanban-tui must be run as root")
		os.Exit(1)
	}

	// config.MergeDropin logs each file it merges, which would draw over the UI
	log.SetOutput(io.Discard)

	m := newModel(*cfgFile, dropin.Dir(*dirFlag, *cfgFile), *service)
	m.unbanFile = unbanPath(*unbanFlag, *cfgFile)
	m.stateFile = *stateFile
	m.refresh()
	if _, err := tea.NewProgram(m, tea.WithAltScreen()).Run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// unbanPath works out the unban list the daemon uses.
func unbanPath(flagVal, cfgFile string) string {
	if flagVal != "" {
		return flagVal
	}
	if cfg, err := config.LoadFile(cfgFile); err == nil && cfg.Daemon.UnbanList != "" {
		return cfg.Daemon.UnbanList
	}
	return config.DefaultUnbanList
}

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("12"))
	dimStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	onStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	offStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	warnStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	cursorLine = lipgloss.NewStyle().Reverse(true)
	boxStyle   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("8")).Padding(0, 1)
)

// View indexes, in tab order.
const (
	viewDropins = iota
	viewScans
	viewBans
	viewSources
	viewWhitelist
	numViews
)

var viewNames = [numViews]string{"Drop-ins", "Scans", "Bans", "Sources", "Whitelist"}

const refreshEvery = 5 * time.Second

type model struct {
	cfgFile   string
	dir       string
	service   string
	unbanFile string // empty to skip reading the unban list
	stateFile string // empty to skip reading the daemon stats

	view   int
	cursor [numViews]int
	offset [numViews]int // first visible row of each list

	files   []*dropin.File
	scans   []scanItem
	bans    []banRow
	banErr  error
	state   *metrics.StateFile
	stateEr error
	sources []sourceRow

	cfg      *config.Config
	compiled int   // scans enabled in the merged config
	checkErr error // from compiling the merged config

	form   *form // the scan editor, when open
	wl     []dropin.WhitelistEntry
	wlForm *wlForm // the whitelist prompt, when open

	dirty      bool // config changed since start or the last restart
	restarting bool
	status     string // result of the last action
	failed     bool   // whether status is an error

	confirmQuit bool
	width       int
	height      int

	now func() time.Time
}

type restartedMsg struct{ err error }
type tickMsg time.Time

func newModel(cfgFile, dir, service string) *model {
	m := &model{cfgFile: cfgFile, dir: dir, service: service, now: time.Now}
	m.reload()
	return m
}

// reload rereads the drop-in directory, rechecks the merged config and
// refreshes the stats.
func (m *model) reload() {
	files, err := dropin.List(m.dir)
	if err != nil {
		m.setStatus(err)
	}
	m.files = files
	m.scans = flattenScans(files)
	m.check()
	m.refresh()
	m.clamp()
}

func (m *model) clamp() {
	n := [numViews]int{len(m.files), len(m.scans), len(m.bans), len(m.sources), len(m.wl)}
	for i := range m.cursor {
		m.cursor[i] = min(m.cursor[i], max(0, n[i]-1))
	}
}

// refresh rereads the unban list and the daemon's state file.
func (m *model) refresh() {
	m.bans, m.banErr = nil, nil
	if m.unbanFile != "" {
		if list, err := unban.NewList(m.unbanFile, false, nil); err != nil {
			m.banErr = err
		} else {
			m.bans = groupBans(list.Entries)
		}
	}
	m.state, m.stateEr = nil, nil
	if m.stateFile != "" {
		m.state, m.stateEr = metrics.ReadStateFile(m.stateFile)
		if errors.Is(m.stateEr, os.ErrNotExist) {
			m.stateEr = errors.New("daemon not running?")
		}
		if m.stateEr != nil {
			m.state = nil
		}
	}
	m.wl, _ = dropin.ListWhitelist(m.cfgFile, m.dir)
	m.sources = nil
	if m.cfg != nil {
		paths, by := m.cfg.Sources()
		m.sources = sourceRows(paths, by, m.state)
	}
	m.clamp()
}

func (m *model) check() {
	cfg, err := dropin.Check(m.cfgFile, m.dir)
	m.cfg, m.checkErr = cfg, err
	m.compiled = 0
	if cfg != nil {
		m.compiled = len(cfg.Compiled)
	}
}

func (m *model) setStatus(err error, format ...interface{}) {
	if err != nil {
		m.status, m.failed = err.Error(), true
		return
	}
	m.status, m.failed = fmt.Sprintf(format[0].(string), format[1:]...), false
}

func tick() tea.Cmd {
	return tea.Tick(refreshEvery, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m *model) Init() tea.Cmd { return tick() }

func (m *model) listLen() int {
	return [numViews]int{len(m.files), len(m.scans), len(m.bans), len(m.sources), len(m.wl)}[m.view]
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case tickMsg:
		if m.form == nil {
			m.refresh()
		}
		return m, tick()

	case restartedMsg:
		m.restarting = false
		if msg.err != nil {
			m.setStatus(fmt.Errorf("restarting %s: %w", m.service, msg.err))
		} else {
			m.dirty = false
			m.setStatus(nil, "restarted %s", m.service)
		}
		return m, nil

	case tea.KeyMsg:
		if m.wlForm != nil {
			m.wlFormKey(msg)
			return m, nil
		}
		if m.form != nil {
			m.formKey(msg)
			return m, nil
		}
		return m.listKey(msg)
	}
	return m, nil
}

func (m *model) formKey(msg tea.KeyMsg) {
	save, cancel := m.form.key(msg)
	switch {
	case cancel:
		m.form = nil
		m.setStatus(nil, "cancelled")
	case save:
		s, _ := m.form.scan()
		if _, err := m.form.save(m.dir); err != nil {
			m.form.err = err
			return
		}
		m.form = nil
		m.dirty = true
		m.reload()
		for i, it := range m.scans {
			if it.Scan.Name == s.Name {
				m.cursor[viewScans] = i
			}
		}
		if m.checkErr != nil {
			m.setStatus(fmt.Errorf("saved %s, but the config now has errors", s.Name))
			return
		}
		m.setStatus(nil, "saved %s; press r to restart %s", s.Name, m.service)
	}
}

func (m *model) listKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if m.confirmQuit {
		m.confirmQuit = false
		if key == "y" || key == "Y" {
			return m, tea.Quit
		}
		m.status = ""
		return m, nil
	}

	cur := &m.cursor[m.view]
	switch key {
	case "q", "ctrl+c", "esc":
		if m.dirty && key != "ctrl+c" {
			m.confirmQuit = true
			return m, nil
		}
		return m, tea.Quit
	case "tab":
		m.view = (m.view + 1) % numViews
	case "shift+tab":
		m.view = (m.view + numViews - 1) % numViews
	case "1", "2", "3", "4", "5":
		m.view = int(key[0] - '1')
	case "up", "k":
		if *cur > 0 {
			*cur--
		}
	case "down", "j":
		if *cur < m.listLen()-1 {
			*cur++
		}
	case "pgup":
		*cur = max(0, *cur-10)
	case "pgdown":
		*cur = max(0, min(m.listLen()-1, *cur+10))
	case "home", "g":
		*cur = 0
	case "end", "G":
		*cur = max(0, m.listLen()-1)
	case "n":
		m.form = newForm(m.files, nil, m.defaultTarget())
	case "w":
		m.openWhitelist()
	case "x":
		if m.view == viewWhitelist {
			m.removeWhitelist()
		}
	case "u":
		if m.view == viewBans {
			m.endBan()
		}
	case "E":
		m.edit()
	case "enter":
		switch m.view {
		case viewDropins:
			m.toggle(key)
		case viewScans:
			m.edit()
		}
	case " ", "e", "d":
		switch m.view {
		case viewDropins:
			m.toggle(key)
		case viewScans:
			m.toggleScan(key)
		}
	case "R":
		m.reload()
		m.setStatus(nil, "reloaded %s", m.dir)
	case "r":
		if m.restarting {
			return m, nil
		}
		if m.checkErr != nil {
			m.setStatus(fmt.Errorf("not restarting: the config has errors"))
			return m, nil
		}
		m.restarting = true
		m.setStatus(nil, "restarting %s...", m.service)
		return m, m.restart()
	}
	return m, nil
}

// defaultTarget picks the file a new scan is added to first: the file of the
// selected scan or drop-in, else "new file...".
func (m *model) defaultTarget() int {
	var f *dropin.File
	switch {
	case m.view == viewScans && len(m.scans) > 0:
		f = m.scans[m.cursor[viewScans]].File
	case m.view == viewDropins && len(m.files) > 0:
		f = m.files[m.cursor[viewDropins]]
	}
	for i, x := range m.files {
		if x == f {
			return i
		}
	}
	return len(m.files)
}

// endBan runs the unban commands for the selected IP now and drops its
// entries from the unban list. A running daemon keeps its own copy of the
// list, so it may rerun the (harmless) unban commands when they come due.
func (m *model) endBan() {
	if m.view != viewBans || m.unbanFile == "" || len(m.bans) == 0 {
		return
	}
	ip := m.bans[m.cursor[viewBans]].IP
	list, err := unban.NewList(m.unbanFile, true, nil)
	if err != nil {
		m.setStatus(err)
		return
	}
	n, err := list.Release(ip)
	m.refresh()
	if err != nil {
		m.setStatus(fmt.Errorf("%s: released %d, %w", ip, n, err))
		return
	}
	m.setStatus(nil, "ended ban on %s (%d action(s))", ip, n)
}

func (m *model) edit() {
	if m.view != viewScans || len(m.scans) == 0 {
		return
	}
	it := m.scans[m.cursor[viewScans]]
	if it.File.Err != nil {
		return
	}
	m.form = newForm(m.files, &it, 0)
}

func (m *model) toggleScan(key string) {
	if len(m.scans) == 0 {
		return
	}
	it := m.scans[m.cursor[viewScans]]
	on := !it.Scan.Enabled
	switch key {
	case "e":
		on = true
	case "d":
		on = false
	}
	if on == it.Scan.Enabled {
		return
	}
	if err := it.File.SetScanEnabled(it.Scan.Name, on); err != nil {
		m.setStatus(err)
		return
	}
	m.afterChange(it.Scan.Name, on)
}

// afterChange marks the config dirty and rechecks it.
func (m *model) afterChange(name string, on bool) {
	cur := m.cursor
	m.dirty = true
	m.reload()
	m.cursor = cur
	m.clamp()
	verb := "disabled"
	if on {
		verb = "enabled"
	}
	if m.checkErr != nil {
		m.setStatus(fmt.Errorf("%s %s, but the config now has errors", verb, name))
		return
	}
	m.setStatus(nil, "%s %s; press r to restart %s", verb, name, m.service)
}

func (m *model) toggle(key string) {
	if len(m.files) == 0 {
		return
	}
	f := m.files[m.cursor[viewDropins]]
	on := !f.Enabled
	switch key {
	case "e":
		on = true
	case "d":
		on = false
	}
	if on == f.Enabled {
		return
	}

	if err := f.SetEnabled(on); err != nil {
		m.setStatus(err)
		return
	}
	name := f.Name
	m.afterChange(name, on)
}

func (m *model) restart() tea.Cmd {
	c := exec.Command("systemctl", "--no-ask-password", "restart", m.service)
	return func() tea.Msg {
		out, err := c.CombinedOutput()
		if err != nil && len(out) > 0 {
			err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return restartedMsg{err}
	}
}

func (m *model) View() string {
	if m.width == 0 {
		return ""
	}
	var b strings.Builder

	b.WriteString(titleStyle.Render("scanban admin"))
	b.WriteString(dimStyle.Render("  " + m.cfgFile + " + " + m.dir + "/"))
	b.WriteString("\n")
	b.WriteString(m.tabBar())
	b.WriteString("\n")
	b.WriteString(truncate(m.summary(), m.width))
	b.WriteString("\n")
	b.WriteString(m.checkLine())
	b.WriteString("\n\n")

	footer := m.footer()
	// room left for the panes, less the borders
	avail := m.height - lipgloss.Height(b.String()) - lipgloss.Height(footer) - 2
	avail = max(avail, 3)

	switch {
	case m.wlForm != nil:
		b.WriteString(m.wlForm.view(m.width))
	case m.form != nil:
		b.WriteString(m.form.view(m.width))
	case m.view == viewDropins:
		listW := min(max(m.width/3, 24), 48)
		detailW := max(m.width-listW-4, 20)
		list := boxStyle.Width(listW).Height(avail).Render(m.listView(listW-2, avail))
		detail := boxStyle.Width(detailW - 2).Height(avail).Render(m.detailView(detailW-4, avail))
		b.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, list, detail))
	default:
		b.WriteString(boxStyle.Width(m.width - 2).Height(avail).Render(m.tableView(m.width-4, avail)))
	}
	b.WriteString("\n")
	b.WriteString(footer)
	return b.String()
}

func (m *model) tabBar() string {
	var parts []string
	for i, n := range viewNames {
		s := fmt.Sprintf(" %d %s ", i+1, n)
		if i == m.view {
			s = cursorLine.Render(s)
		} else {
			s = dimStyle.Render(s)
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

func (m *model) summary() string {
	s := summaryLine(len(m.bans), m.state, m.stateEr, m.stateFile)
	if m.banErr != nil {
		s += "  •  unban list: " + m.banErr.Error()
	}
	return dimStyle.Render(s)
}

// tableView renders the scans, bans or sources view.
func (m *model) tableView(width, height int) string {
	now := m.now()
	var header []string
	var widths []int
	var rows [][]string
	switch m.view {
	case viewScans:
		header = []string{"SCAN", "FILE", "STATE", "MATCHES", "BANS"}
		widths = []int{24, 22, 12, 8, 6}
		for _, it := range m.scans {
			state := offStyle.Render("disabled")
			switch {
			case it.File.Enabled && it.Scan.Enabled:
				state = onStyle.Render("enabled")
			case it.Scan.Enabled:
				state = warnStyle.Render("file off")
			}
			mt, bn := scanStats(m.state, it.Scan.Name, it.Active())
			rows = append(rows, []string{it.Scan.Name, it.File.Name, state, mt, bn})
		}
		if len(rows) == 0 {
			return dimStyle.Render("no scans in the drop-ins; press n to add one")
		}
	case viewBans:
		header = []string{"IP", "EXPIRES IN", "ACTIONS"}
		widths = []int{40, 12}
		for _, r := range m.bans {
			rows = append(rows, []string{r.IP, until(r.Expires, now), strings.Join(r.Actions, ", ")})
		}
		if len(rows) == 0 {
			return dimStyle.Render("no IPs are currently banned\n\n") + m.foreverNote(width)
		}
		height -= 1 + banDetailHeight
	case viewWhitelist:
		header = []string{"IP / CIDR", "FROM", "STATE"}
		widths = []int{40, 24}
		rows = wlRows(m.wl)
		if len(rows) == 0 {
			return dimStyle.Render("no whitelisted IPs; press w to add one")
		}
	case viewSources:
		header = []string{"SOURCE", "MATCHES", "BANS", "SCANS"}
		widths = []int{40, 8, 6}
		for _, r := range m.sources {
			mt, bn := "-", "-"
			if r.HasStat {
				mt, bn = fmt.Sprint(r.Matches), fmt.Sprint(r.Bans)
			}
			rows = append(rows, []string{r.Source, mt, bn, strings.Join(r.Scans, ", ")})
		}
		if len(rows) == 0 {
			return dimStyle.Render("no enabled scans watch anything")
		}
	}
	out := renderTable(header, rows, widths, m.cursor[m.view], &m.offset[m.view], height-1, width)
	if m.view == viewBans {
		out += "\n" + m.foreverNote(width)
		if m.cursor[viewBans] < len(m.bans) {
			out += "\n" + banDetail(m.bans[m.cursor[viewBans]], width)
		}
	}
	return out
}

func (m *model) foreverNote(width int) string {
	return dimStyle.Render(truncate("Bans with ban_for = forever are never unbanned, so they aren't listed here.", width))
}

// renderTable draws a header and the visible window of rows. The last
// column takes the width left over.
func renderTable(header []string, rows [][]string, widths []int, cursor int, offset *int, height, width int) string {
	height = max(height, 1)
	if cursor < *offset {
		*offset = cursor
	}
	if cursor >= *offset+height {
		*offset = cursor - height + 1
	}
	line := func(cells []string) string {
		var b strings.Builder
		for i, c := range cells {
			if i < len(widths) {
				b.WriteString(padRight(truncate(c, widths[i]), widths[i]+1))
			} else {
				b.WriteString(truncate(c, max(width-b.Len(), 1)))
			}
		}
		return b.String()
	}
	out := []string{dimStyle.Render(line(header))}
	for i := *offset; i < len(rows) && i < *offset+height; i++ {
		l := line(rows[i])
		if i == cursor {
			l = cursorLine.Render(padRight(stripANSI(l), width))
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

var ansiRe = regexp.MustCompile("\x1b\\[[0-9;]*m")

func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func (m *model) footer() string {
	status := ""
	if m.confirmQuit {
		status = warnStyle.Render(m.service + " hasn't been restarted, so the changes aren't live yet. Quit anyway? (y/N)")
	} else if m.status != "" {
		if m.failed {
			status = offStyle.Render(m.status)
		} else {
			status = m.status
		}
	}
	restart := "r restart " + m.service + " • R reload • q quit"
	var help string
	switch {
	case m.form != nil:
		help = "tab/shift+tab field • ctrl+s save • esc cancel • lists: comma separated; match/contains: separated by ;;"
	case m.view == viewDropins:
		help = "tab views • ↑/↓ move • space toggle • e enable • d disable • n new scan • " + restart
	case m.view == viewScans:
		help = "tab views • ↑/↓ move • space toggle • e enable • d disable • E/enter edit • n new • " + restart
	case m.wlForm != nil:
		help = "enter save • esc cancel"
	case m.view == viewWhitelist:
		help = "tab views • ↑/↓ move • w add • x remove • " + restart
	case m.view == viewBans:
		help = "tab views • ↑/↓ move • u end ban • w whitelist IP • n new scan • " + restart
	default:
		help = "tab views • ↑/↓ move • n new scan • " + restart
	}
	return truncate(status, m.width) + "\n" + truncate(dimStyle.Render(help), m.width)
}

func (m *model) checkLine() string {
	if m.checkErr != nil {
		n := len(strings.Split(m.checkErr.Error(), "\n"))
		return offStyle.Render(fmt.Sprintf("✗ config has %d error(s)", n)) + dimStyle.Render(" (details on the right)")
	}
	s := onStyle.Render(fmt.Sprintf("✓ config OK, %d scan(s) enabled", m.compiled))
	if m.dirty {
		s += warnStyle.Render("  • changes not applied until " + m.service + " is restarted")
	}
	return s
}

func (m *model) listView(width, height int) string {
	if len(m.files) == 0 {
		return dimStyle.Render("no drop-in files in\n" + m.dir)
	}

	// keep the cursor on screen
	if m.cursor[viewDropins] < m.offset[viewDropins] {
		m.offset[viewDropins] = m.cursor[viewDropins]
	}
	if m.cursor[viewDropins] >= m.offset[viewDropins]+height {
		m.offset[viewDropins] = m.cursor[viewDropins] - height + 1
	}

	var lines []string
	for i := m.offset[viewDropins]; i < len(m.files) && i < m.offset[viewDropins]+height; i++ {
		f := m.files[i]
		mark := "[ ]"
		if f.Enabled {
			mark = "[✓]"
		}
		name := truncate(f.Name, width-4)
		if i == m.cursor[viewDropins] {
			lines = append(lines, cursorLine.Render(padRight(mark+" "+name, width)))
			continue
		}
		if f.Enabled {
			mark = onStyle.Render(mark)
		} else {
			mark = offStyle.Render(mark)
		}
		if f.Err != nil {
			name = warnStyle.Render(name)
		}
		lines = append(lines, mark+" "+name)
	}
	return strings.Join(lines, "\n")
}

func (m *model) detailView(width, height int) string {
	var lines []string
	add := func(s string) { lines = append(lines, wrap(s, width)...) }

	if len(m.files) > 0 {
		f := m.files[m.cursor[viewDropins]]
		state := offStyle.Render("disabled")
		if f.Enabled {
			state = onStyle.Render("enabled")
		}
		add(titleStyle.Render(f.Name) + "  " + state)
		add(dimStyle.Render(f.Path))
		add("")

		switch {
		case f.Err != nil:
			add(warnStyle.Render("can't parse this file:"))
			add(f.Err.Error())
		case len(f.Scans) == 0:
			add(dimStyle.Render("defines no scans (actions or ignore entries only)"))
		default:
			add(fmt.Sprintf("%d scan(s):", len(f.Scans)))
			for _, s := range f.Scans {
				head := "  " + s.Name
				if !s.Enabled {
					head += dimStyle.Render(" (enabled = false)")
				}
				if s.Preset != "" {
					head += dimStyle.Render(" preset " + s.Preset)
				}
				add(head)
				if s.Desc != "" {
					add(dimStyle.Render("    " + s.Desc))
				}
				if len(s.Watch) > 0 {
					add(dimStyle.Render("    watch " + strings.Join(s.Watch, ", ")))
				}
			}
		}
	}

	if m.checkErr != nil {
		add("")
		add(offStyle.Render("merged config errors:"))
		for _, e := range strings.Split(m.checkErr.Error(), "\n") {
			add("  " + e)
		}
	}

	if len(lines) > height {
		lines = append(lines[:height-1], dimStyle.Render("…"))
	}
	return strings.Join(lines, "\n")
}

func truncate(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= w {
		return s
	}
	return lipgloss.NewStyle().MaxWidth(w).Render(s)
}

func padRight(s string, w int) string {
	if n := w - lipgloss.Width(s); n > 0 {
		return s + strings.Repeat(" ", n)
	}
	return s
}

func wrap(s string, w int) []string {
	if w <= 0 {
		return []string{s}
	}
	return strings.Split(lipgloss.NewStyle().Width(w).Render(s), "\n")
}
