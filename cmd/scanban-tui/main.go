// scanban-tui is an interactive admin tool for scanban. It lists the drop-in
// config files and lets them be enabled or disabled, checks the merged config
// the way the daemon would, and restarts the service.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/penguinpowernz/scanban/pkg/dropin"
)

func main() {
	cfgFile := flag.String("c", "/etc/scanban.toml", "config file")
	dirFlag := flag.String("d", "", "drop-in directory (default from config, or /etc/scanban.d)")
	service := flag.String("s", "scanban", "systemd service to restart")
	flag.Parse()

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "scanban-tui must be run as root")
		os.Exit(1)
	}

	// config.MergeDropin logs each file it merges, which would draw over the UI
	log.SetOutput(io.Discard)

	m := newModel(*cfgFile, dropin.Dir(*dirFlag, *cfgFile), *service)
	if _, err := tea.NewProgram(m, tea.WithAltScreen()).Run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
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

type model struct {
	cfgFile string
	dir     string
	service string

	files  []*dropin.File
	cursor int
	offset int // first visible row of the file list

	compiled int   // scans enabled in the merged config
	checkErr error // from compiling the merged config

	dirty      bool // files toggled since start or the last restart
	restarting bool
	status     string // result of the last action
	failed     bool   // whether status is an error

	confirmQuit bool
	width       int
	height      int
}

type restartedMsg struct{ err error }

func newModel(cfgFile, dir, service string) *model {
	m := &model{cfgFile: cfgFile, dir: dir, service: service}
	m.reload()
	return m
}

// reload rereads the drop-in directory and rechecks the merged config.
func (m *model) reload() {
	files, err := dropin.List(m.dir)
	if err != nil {
		m.setStatus(err)
	}
	m.files = files
	if m.cursor >= len(m.files) {
		m.cursor = max(0, len(m.files)-1)
	}
	m.check()
}

func (m *model) check() {
	cfg, err := dropin.Check(m.cfgFile, m.dir)
	m.checkErr = err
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

func (m *model) Init() tea.Cmd { return nil }

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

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
		key := msg.String()
		if m.confirmQuit {
			m.confirmQuit = false
			if key == "y" || key == "Y" {
				return m, tea.Quit
			}
			m.status = ""
			return m, nil
		}

		switch key {
		case "q", "ctrl+c", "esc":
			if m.dirty && key != "ctrl+c" {
				m.confirmQuit = true
				return m, nil
			}
			return m, tea.Quit
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor < len(m.files)-1 {
				m.cursor++
			}
		case "home", "g":
			m.cursor = 0
		case "end", "G":
			m.cursor = max(0, len(m.files)-1)
		case " ", "enter", "e", "d":
			m.toggle(key)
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
	}
	return m, nil
}

func (m *model) toggle(key string) {
	if len(m.files) == 0 {
		return
	}
	f := m.files[m.cursor]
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
	m.dirty = true
	m.check()
	verb := "disabled"
	if on {
		verb = "enabled"
	}
	if m.checkErr != nil {
		m.setStatus(fmt.Errorf("%s %s, but the config now has errors", verb, f.Name))
		return
	}
	m.setStatus(nil, "%s %s; press r to restart %s", verb, f.Name, m.service)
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
	b.WriteString(m.checkLine())
	b.WriteString("\n\n")

	footer := m.footer()
	// room left for the panes, less the borders
	avail := m.height - lipgloss.Height(b.String()) - lipgloss.Height(footer) - 2
	avail = max(avail, 3)

	listW := min(max(m.width/3, 24), 48)
	detailW := max(m.width-listW-4, 20)
	list := boxStyle.Width(listW).Height(avail).Render(m.listView(listW-2, avail))
	detail := boxStyle.Width(detailW - 2).Height(avail).Render(m.detailView(detailW-4, avail))
	b.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, list, detail))
	b.WriteString("\n")
	b.WriteString(footer)
	return b.String()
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
	if m.cursor < m.offset {
		m.offset = m.cursor
	}
	if m.cursor >= m.offset+height {
		m.offset = m.cursor - height + 1
	}

	var lines []string
	for i := m.offset; i < len(m.files) && i < m.offset+height; i++ {
		f := m.files[i]
		mark := "[ ]"
		if f.Enabled {
			mark = "[✓]"
		}
		name := truncate(f.Name, width-4)
		if i == m.cursor {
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
		f := m.files[m.cursor]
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
	help := dimStyle.Render("↑/↓ move • space toggle • e enable • d disable • r restart " + m.service + " • R reload • q quit")
	return truncate(status, m.width) + "\n" + truncate(help, m.width)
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
