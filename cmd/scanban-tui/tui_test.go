package main

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/penguinpowernz/scanban/pkg/config"
	"github.com/penguinpowernz/scanban/pkg/dropin"
	"github.com/penguinpowernz/scanban/pkg/metrics"
	"github.com/penguinpowernz/scanban/pkg/unban"
)

func TestGroupBans(t *testing.T) {
	now := time.Now()
	rows := groupBans([]unban.UnbanEntry{
		{Action: "ipt", IP: "2.2.2.2", After: now.Add(3 * time.Hour)},
		{Action: "ipt", IP: "1.1.1.1", After: now.Add(time.Hour)},
		{Action: "mail", IP: "2.2.2.2", After: now.Add(5 * time.Hour)},
		{Action: "ipt", IP: "2.2.2.2", After: now.Add(time.Hour)},
	})
	require.Len(t, rows, 2)
	assert.Equal(t, "1.1.1.1", rows[0].IP)
	assert.Equal(t, "2.2.2.2", rows[1].IP)
	assert.Equal(t, []string{"ipt", "mail"}, rows[1].Actions)
	assert.WithinDuration(t, now.Add(5*time.Hour), rows[1].Expires, time.Second)
}

func TestUntil(t *testing.T) {
	now := time.Now()
	assert.Equal(t, "due", until(now.Add(-time.Minute), now))
	assert.Equal(t, "30s", until(now.Add(30*time.Second), now))
	assert.Equal(t, "5m", until(now.Add(5*time.Minute+time.Second), now))
	assert.Equal(t, "2h30m", until(now.Add(150*time.Minute+time.Second), now))
	assert.Equal(t, "3d", until(now.Add(73*time.Hour), now))
}

func TestSourceRowsAndScanStats(t *testing.T) {
	scans := map[string][]*config.Scan{
		"/a.log":       {{Name: "b"}, {Name: "a"}},
		"docker://web": {{Name: "c"}},
	}
	st := &metrics.StateFile{
		Files: map[string]*metrics.FileStats{"/a.log": {Matches: 5, Bans: 2}},
		Rules: map[string]*metrics.RuleStats{"a": {Matches: 4, Bans: 1}},
	}
	rows := sourceRows([]string{"/a.log", "docker://web"}, scans, st)
	require.Len(t, rows, 2)
	assert.Equal(t, sourceRow{"/a.log", []string{"a", "b"}, 5, 2, true}, rows[0])
	assert.False(t, rows[1].HasStat)
	assert.False(t, sourceRows([]string{"/a.log"}, scans, nil)[0].HasStat)

	m, b := scanStats(st, "a", true)
	assert.Equal(t, []string{"4", "1"}, []string{m, b})
	m, b = scanStats(st, "a", false)
	assert.Equal(t, []string{"-", "-"}, []string{m, b})
	m, b = scanStats(st, "zzz", true)
	assert.Equal(t, []string{"0", "0"}, []string{m, b})
	m, _ = scanStats(nil, "a", true)
	assert.Equal(t, "-", m)
}

func TestSummaryLine(t *testing.T) {
	s := summaryLine(3, &metrics.StateFile{BansTotal: 100, SessionBans: 7}, nil, "/x")
	assert.Contains(t, s, "banned now: 3")
	assert.Contains(t, s, "bans ever: 100")
	assert.Contains(t, s, "this session: 7")
	s = summaryLine(0, nil, os.ErrNotExist, "/run/s.state")
	assert.Contains(t, s, "stats unavailable (state file /run/s.state")
}

func TestListSplitting(t *testing.T) {
	assert.Equal(t, []string{"a", "b"}, splitList(" a , ,b ", ","))
	assert.Equal(t, []string{`a,b`, `c`}, splitList(`a,b ;; c ;;`, entrySep))
	assert.Nil(t, splitList("", ","))
	assert.Equal(t, "a ;; b", joinList([]string{"a", "b"}, " ;; "))
}

func TestFieldRoundTrip(t *testing.T) {
	s := dropin.Scan{
		Name: "ssh", Desc: "d", Preset: "p", Watch: []string{"/a", "/b"},
		Match: []string{`x,y\d+`, "z"}, Contains: []string{"c, d"}, IPAfter: "from",
		BanFor: "1h", Within: "10m", MaxHits: 3, Action: []string{"ipt"}, Ignore: []string{"10.0.0.0/8"},
		Enabled: true,
	}
	got, err := fieldsToScan(scanToFields(s), true)
	require.NoError(t, err)
	assert.Equal(t, s, got)

	v := scanToFields(s)
	v[fMaxHits] = "lots"
	_, err = fieldsToScan(v, true)
	assert.Error(t, err)
}

const testMain = `
[actions.echo]
ban = "echo ban {ip}"
`

func testModel(t *testing.T) (*model, string) {
	t.Helper()
	log.SetOutput(io.Discard)
	tmp := t.TempDir()
	cfg := filepath.Join(tmp, "scanban.toml")
	dir := filepath.Join(tmp, "scanban.d")
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.NoError(t, os.WriteFile(cfg, []byte(testMain), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ssh.toml"), []byte(`
[scans.ssh]
watch = ["/var/log/auth.log"]
contains = ["Failed password"]
action = "echo"
`), 0o644))
	m := newModel(cfg, dir, "scanban")
	m.unbanFile = filepath.Join(tmp, "unbanlist.toml")
	m.stateFile = filepath.Join(tmp, "missing.state")
	m.refresh()
	return m, dir
}

func press(m *model, keys ...string) {
	for _, k := range keys {
		var msg tea.KeyMsg
		switch k {
		case "tab":
			msg = tea.KeyMsg{Type: tea.KeyTab}
		case "esc":
			msg = tea.KeyMsg{Type: tea.KeyEsc}
		case "ctrl+s":
			msg = tea.KeyMsg{Type: tea.KeyCtrlS}
		case "enter":
			msg = tea.KeyMsg{Type: tea.KeyEnter}
		case "right":
			msg = tea.KeyMsg{Type: tea.KeyRight}
		default:
			msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		}
		m.Update(msg)
	}
}

func typeText(m *model, s string) {
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)})
}

func TestSmokeViews(t *testing.T) {
	m, _ := testModel(t)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	for v := 1; v <= numViews; v++ {
		press(m, string(rune('0'+v)))
		out := m.View()
		assert.Contains(t, out, viewNames[v-1])
		assert.Contains(t, out, "stats unavailable")
	}
	press(m, "2")
	assert.Contains(t, m.View(), "ssh")
	press(m, "4")
	assert.Contains(t, m.View(), "/var/log/auth.log")
	press(m, "3")
	assert.Contains(t, m.View(), "forever")
	m.Update(tickMsg(time.Now()))
	press(m, "5", "tab")
	assert.Equal(t, viewDropins, m.view)
}

func TestToggleScan(t *testing.T) {
	m, _ := testModel(t)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	press(m, "2")
	require.Len(t, m.scans, 1)
	assert.True(t, m.scans[0].Scan.Enabled)
	press(m, "d")
	assert.False(t, m.scans[0].Scan.Enabled)
	assert.True(t, m.dirty)
	assert.Equal(t, 0, m.compiled)
	press(m, "e")
	assert.True(t, m.scans[0].Scan.Enabled)
	assert.Equal(t, 1, m.compiled)
}

func TestNewAndEditScan(t *testing.T) {
	m, dir := testModel(t)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	press(m, "2", "n")
	require.NotNil(t, m.form)
	assert.Contains(t, m.View(), "New scan")

	// the selected scan's file is the default target; move to "new file..."
	press(m, "right")
	assert.True(t, m.form.newFileSelected())
	press(m, "tab")
	typeText(m, "web")
	press(m, "tab")
	typeText(m, "web")
	m.form.focus = fWatch
	typeText(m, "/var/log/web.log")
	m.form.focus = fContains
	typeText(m, "wp-login")
	m.form.focus = fAction
	typeText(m, "echo")

	// invalid first: bad max_hits is reported without losing the input
	m.form.focus = fMaxHits
	typeText(m, "x")
	press(m, "ctrl+s")
	require.NotNil(t, m.form)
	require.Error(t, m.form.err)
	assert.Equal(t, "web", m.form.inputs[fName].String())
	m.form.inputs[fMaxHits] = newInput("")

	press(m, "ctrl+s")
	require.Nil(t, m.form, "form err: %v", m.formErr())
	_, err := os.Stat(filepath.Join(dir, "web.toml"))
	require.NoError(t, err)
	assert.NoError(t, m.checkErr)
	assert.Equal(t, 2, m.compiled)
	assert.True(t, m.dirty)

	// edit it: rename and set ban_for
	for i, it := range m.scans {
		if it.Scan.Name == "web" {
			m.cursor[viewScans] = i
		}
	}
	press(m, "E")
	require.NotNil(t, m.form)
	assert.False(t, m.form.isNew)
	m.form.focus = fBanFor
	typeText(m, "2h")
	press(m, "ctrl+s")
	require.Nil(t, m.form)
	data, _ := os.ReadFile(filepath.Join(dir, "web.toml"))
	assert.True(t, strings.Contains(string(data), "2h"), string(data))

	// cancel leaves things alone
	press(m, "E", "esc")
	assert.Nil(t, m.form)
}

func (m *model) formErr() error {
	if m.form == nil {
		return nil
	}
	return m.form.err
}

func TestInputEditing(t *testing.T) {
	in := newInput("abc")
	in.handle(tea.KeyMsg{Type: tea.KeyLeft})
	in.handle(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("X")})
	assert.Equal(t, "abXc", in.String())
	in.handle(tea.KeyMsg{Type: tea.KeyBackspace})
	in.handle(tea.KeyMsg{Type: tea.KeyDelete})
	assert.Equal(t, "ab", in.String())
	in.handle(tea.KeyMsg{Type: tea.KeySpace})
	assert.Equal(t, "ab ", in.String())
}

func TestBanLines(t *testing.T) {
	now := time.Now()
	rows := groupBans([]unban.UnbanEntry{
		{Action: "a", IP: "1.1.1.1", After: now, Lines: []string{"x", "y"}},
		{Action: "b", IP: "1.1.1.1", After: now, Lines: []string{"y", "z"}},
		{Action: "a", IP: "2.2.2.2", After: now.Add(time.Hour)},
	})
	require.Len(t, rows, 2)
	assert.Equal(t, []string{"x", "y", "z"}, rows[0].Lines)

	out := banDetail(banRow{IP: "1.1.1.1", Lines: []string{"bad \x1b[31mred\x07 line"}}, 80)
	assert.NotContains(t, out, "\x07")
	assert.NotContains(t, out, "\x1b[31m")
	assert.Equal(t, banDetailHeight-1, strings.Count(out, "\n"))
	assert.Contains(t, banDetail(rows[1], 80), "no log lines")

	many := mergeLines(nil, []string{"1", "2", "3", "4", "5", "6", "7"})
	assert.Equal(t, []string{"3", "4", "5", "6", "7"}, many)
}

func TestEndBan(t *testing.T) {
	m, _ := testModel(t)
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	list := "[[entries]]\naction='a'\ncommand='true'\nip='1.2.3.4'\nafter=" + future +
		"\n[[entries]]\naction='b'\ncommand='true'\nip='5.6.7.8'\nafter=" + future + "\n"
	require.NoError(t, os.WriteFile(m.unbanFile, []byte(list), 0o600))
	m.refresh()
	require.Len(t, m.bans, 2)
	press(m, "3")
	ip := m.bans[m.cursor[viewBans]].IP
	press(m, "u")
	assert.False(t, m.failed, m.status)
	require.Len(t, m.bans, 1)
	assert.NotEqual(t, ip, m.bans[0].IP)
}
