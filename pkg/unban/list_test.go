package unban

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/penguinpowernz/scanban/pkg/config"
	"github.com/penguinpowernz/scanban/pkg/scan"
	"github.com/stretchr/testify/assert"
)

func TestScheduleAndRun(t *testing.T) {
	dir := t.TempDir()
	fn := filepath.Join(dir, "unbanlist.toml")
	out := filepath.Join(dir, "out")
	defs := map[string]*config.ActionConfig{
		"ipset": {Ban: "true", Unban: "echo unban {ip} {scan} >> " + out},
		"slack": {Ban: "true"},
	}

	list, err := NewList(fn, true, defs)
	if err != nil {
		t.Fatal(err)
	}

	c := &scan.Context{IP: "1.2.3.4", Scan: "sshd", Actions: []string{"ipset", "slack"}, Actioned: true, BanFor: time.Hour}
	list.Handle(c)
	assert.True(t, c.UnbanScheduled)
	assert.Len(t, list.Entries, 1, "only actions with an unban command are scheduled")
	assert.Equal(t, "echo unban {ip} sshd >> "+out, list.Entries[0].Command)

	// reload from disk, then make it due
	list, err = NewList(fn, true, defs)
	if err != nil {
		t.Fatal(err)
	}
	assert.Len(t, list.Entries, 1)
	list.Entries[0].After = time.Now().Add(-time.Minute)
	list.unban()
	assert.Empty(t, list.Entries)
	data, _ := os.ReadFile(out)
	assert.Equal(t, "unban 1.2.3.4 sshd\n", string(data))
}

func TestForeverAndUnactioned(t *testing.T) {
	defs := map[string]*config.ActionConfig{"ipset": {Ban: "true", Unban: "true"}}
	list, err := NewList(filepath.Join(t.TempDir(), "missing.toml"), true, defs)
	if err != nil {
		t.Fatal(err)
	}

	c := &scan.Context{IP: "1.2.3.4", Actions: []string{"ipset"}, Actioned: true, BanForever: true}
	list.Handle(c)
	assert.False(t, c.UnbanScheduled)

	c = &scan.Context{IP: "1.2.3.4", Actions: []string{"ipset"}}
	list.Handle(c)
	assert.False(t, c.UnbanScheduled)
	assert.Empty(t, list.Entries)
}

func TestV3Entries(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	e := UnbanEntry{Action: "echo old $ip > " + out, IP: "5.6.7.8"}
	assert.NoError(t, e.Cmd().Run())
	data, _ := os.ReadFile(out)
	assert.Equal(t, "old 5.6.7.8\n", string(data))
}

func TestEvidenceStored(t *testing.T) {
	fn := filepath.Join(t.TempDir(), "unbanlist.toml")
	defs := map[string]*config.ActionConfig{"ipt": {Ban: "true", Unban: "true"}}
	list, err := NewList(fn, true, defs)
	assert.NoError(t, err)

	var ev []string
	for i := 0; i < 8; i++ {
		ev = append(ev, "fail\x1b[2J "+strings.Repeat("x", 600))
	}
	list.Handle(&scan.Context{IP: "1.2.3.4", Actions: []string{"ipt"}, Actioned: true, BanFor: time.Hour, Evidence: ev})
	list.Handle(&scan.Context{IP: "5.6.7.8", Actions: []string{"ipt"}, Actioned: true, BanFor: time.Hour, Line: "single line"})

	list, err = NewList(fn, true, defs)
	assert.NoError(t, err)
	assert.Len(t, list.Entries[0].Lines, 5)
	assert.NotContains(t, list.Entries[0].Lines[0], "\x1b")
	assert.LessOrEqual(t, len(list.Entries[0].Lines[0]), 510)
	assert.Equal(t, []string{"single line"}, list.Entries[1].Lines)
}

func TestOldEntriesWithoutLines(t *testing.T) {
	fn := filepath.Join(t.TempDir(), "old.toml")
	os.WriteFile(fn, []byte("[[Entries]]\naction = \"ipt\"\nip = \"1.2.3.4\"\nafter = 2030-01-01T00:00:00Z\n"), 0o600)
	list, err := NewList(fn, true, nil)
	assert.NoError(t, err)
	assert.Len(t, list.Entries, 1)
	assert.Empty(t, list.Entries[0].Lines)
}
