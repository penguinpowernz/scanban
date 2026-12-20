package metrics

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/penguinpowernz/scanban/pkg/scan"
)

func feed(m *Metrics) {
	m.Handle(&scan.Context{Filename: "/var/log/auth.log", Matched: true, RuleName: "ssh", IP: "1.2.3.4"})
	m.Handle(&scan.Context{Filename: "/var/log/auth.log", Matched: true, RuleName: "ssh", IP: "1.2.3.4", Actioned: true, Actions: []string{"ipset"}})
	m.Handle(&scan.Context{Filename: "docker://web", IP: "5.6.7.8"})
}

func TestReadStateFileMissing(t *testing.T) {
	_, err := ReadStateFile(filepath.Join(t.TempDir(), "nope"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("want ErrNotExist, got %v", err)
	}
}

func TestRoundTripAndMatchesCountedWithoutBan(t *testing.T) {
	m := New()
	feed(m)
	p := filepath.Join(t.TempDir(), "s.state")
	if err := m.WriteStateFile(p); err != nil {
		t.Fatal(err)
	}
	st, err := ReadStateFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Rules["ssh"].Matches != 2 || st.Rules["ssh"].Bans != 1 {
		t.Fatalf("rule stats: %+v", st.Rules["ssh"])
	}
	f := st.Files["/var/log/auth.log"]
	if f.Lines != 2 || f.Matches != 2 || f.Bans != 1 {
		t.Fatalf("file stats: %+v", f)
	}
	if st.Files["docker://web"].Lines != 1 || st.BansTotal != 1 || st.SessionBans != 1 {
		t.Fatalf("unexpected state: %+v", st)
	}
}

func TestLoadSeedsLifetime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.state")
	a := New()
	feed(a)
	if err := a.WriteStateFile(p); err != nil {
		t.Fatal(err)
	}

	b := New()
	if err := b.Load(p); err != nil {
		t.Fatal(err)
	}
	feed(b)
	if b.BansTotal != 2 || b.SessionBans != 1 {
		t.Fatalf("total=%d session=%d", b.BansTotal, b.SessionBans)
	}
	if b.Rules["ssh"].Matches != 4 || b.Files["/var/log/auth.log"].Bans != 2 {
		t.Fatalf("not lifetime: %+v %+v", b.Rules["ssh"], b.Files["/var/log/auth.log"])
	}
	if b.Actions["ipset"] != 2 || b.IPBanCounts["1.2.3.4"] != 2 || len(b.UniqueIPsBanned) != 1 {
		t.Fatalf("actions/ips wrong: %v %v", b.Actions, b.IPBanCounts)
	}
}

func TestLoadMissingAndCorrupt(t *testing.T) {
	d := t.TempDir()
	m := New()
	if err := m.Load(filepath.Join(d, "none")); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(d, "bad")
	os.WriteFile(bad, []byte("files: [unclosed\n\t:::"), 0644)
	if err := m.Load(bad); err == nil {
		t.Fatal("expected error for corrupt file")
	}
	if m.BansTotal != 0 || len(m.Files) != 0 {
		t.Fatal("corrupt load must leave zero state")
	}
}
