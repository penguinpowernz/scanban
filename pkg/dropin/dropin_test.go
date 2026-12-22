package dropin

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const mainCfg = `
[actions.echo]
ban = "echo ban {ip}"
`

const sshCfg = `
[scans.ssh]
desc = "ssh brute force"
watch = ["/var/log/auth.log"]
contains = ["Failed password"]
action = "echo"

[scans.ssh-off]
enabled = false
watch = ["/var/log/auth.log"]
contains = ["Invalid user"]
action = "echo"
`

const badActionCfg = `
[scans.web]
watch = ["/var/log/nginx/access.log"]
contains = ["wp-login"]
action = "nope"
`

func write(t *testing.T, path, data string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
	require.NoError(t, os.WriteFile(path, []byte(data), 0600))
}

func setup(t *testing.T) (cfgFile, dir string) {
	t.Helper()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	root := t.TempDir()
	cfgFile = filepath.Join(root, "scanban.toml")
	dir = filepath.Join(root, "scanban.d")
	write(t, cfgFile, mainCfg)
	write(t, filepath.Join(dir, "sshd.toml"), sshCfg)
	write(t, filepath.Join(dir, "web.toml.disabled"), badActionCfg)
	write(t, filepath.Join(dir, "README"), "not a config")
	write(t, filepath.Join(dir, "broken.toml.disabled"), "[scans.x\n")
	return cfgFile, dir
}

func TestList(t *testing.T) {
	_, dir := setup(t)

	files, err := List(dir)
	require.NoError(t, err)
	require.Len(t, files, 3)

	assert.Equal(t, "broken.toml", files[0].Name)
	assert.False(t, files[0].Enabled)
	assert.Error(t, files[0].Err)

	assert.Equal(t, "sshd.toml", files[1].Name)
	assert.True(t, files[1].Enabled)
	require.NoError(t, files[1].Err)
	require.Len(t, files[1].Scans, 2)
	assert.Equal(t, "ssh", files[1].Scans[0].Name)
	assert.Equal(t, "ssh brute force", files[1].Scans[0].Desc)
	assert.True(t, files[1].Scans[0].Enabled)
	assert.False(t, files[1].Scans[1].Enabled)

	assert.Equal(t, "web.toml", files[2].Name)
	assert.False(t, files[2].Enabled)
}

func TestListMissingDir(t *testing.T) {
	files, err := List(filepath.Join(t.TempDir(), "nope"))
	require.NoError(t, err)
	assert.Empty(t, files)
}

func TestSetEnabled(t *testing.T) {
	_, dir := setup(t)
	files, err := List(dir)
	require.NoError(t, err)
	ssh := files[1]

	require.NoError(t, ssh.SetEnabled(false))
	assert.False(t, ssh.Enabled)
	assert.Equal(t, filepath.Join(dir, "sshd.toml.disabled"), ssh.Path)
	assert.NoFileExists(t, filepath.Join(dir, "sshd.toml"))
	assert.FileExists(t, ssh.Path)

	require.NoError(t, ssh.SetEnabled(true))
	assert.True(t, ssh.Enabled)
	assert.Equal(t, filepath.Join(dir, "sshd.toml"), ssh.Path)
	assert.FileExists(t, ssh.Path)

	// no-op when already in that state
	require.NoError(t, ssh.SetEnabled(true))
	assert.FileExists(t, ssh.Path)
}

func TestSetEnabledWontOverwrite(t *testing.T) {
	_, dir := setup(t)
	write(t, filepath.Join(dir, "web.toml"), "# someone else's file\n")

	files, err := List(dir)
	require.NoError(t, err)
	var web *File
	for _, f := range files {
		if f.Path == filepath.Join(dir, "web.toml.disabled") {
			web = f
		}
	}
	require.NotNil(t, web)

	assert.Error(t, web.SetEnabled(true))
	assert.False(t, web.Enabled)
	assert.FileExists(t, filepath.Join(dir, "web.toml.disabled"))
	data, _ := os.ReadFile(filepath.Join(dir, "web.toml"))
	assert.Equal(t, "# someone else's file\n", string(data))
}

func TestCheck(t *testing.T) {
	cfgFile, dir := setup(t)

	cfg, err := Check(cfgFile, dir)
	require.NoError(t, err)
	require.Len(t, cfg.Compiled, 1)
	assert.Equal(t, "ssh", cfg.Compiled[0].Name)

	// enabling the file with the bad action breaks the config
	files, err := List(dir)
	require.NoError(t, err)
	require.NoError(t, files[2].SetEnabled(true))
	_, err = Check(cfgFile, dir)
	assert.ErrorContains(t, err, `unknown action "nope"`)
}

func TestDir(t *testing.T) {
	cfgFile, _ := setup(t)
	assert.Equal(t, "/flag", Dir("/flag", cfgFile))
	assert.Equal(t, "/etc/scanban.d", Dir("", cfgFile))

	write(t, cfgFile, mainCfg+"\n[daemon]\ninclude = \"/custom\"\n")
	assert.Equal(t, "/custom", Dir("", cfgFile))
}

const commentedCfg = `# top comment
[scans.a]
# about a
watch = ["/var/log/a.log"]
contains = ["x"]

# about b
[scans."b"]
enabled = false
watch = ["/var/log/b.log"]
contains = ["y"]
mystery = 1

[scans.c]
watch = ["/var/log/c.log"]
match = ['bad <ip> \d+']
`

func loadOne(t *testing.T, content string) *File {
	t.Helper()
	log.SetOutput(io.Discard)
	dir := t.TempDir()
	p := filepath.Join(dir, "x.toml")
	write(t, p, content)
	files, err := List(dir)
	require.NoError(t, err)
	return files[0]
}

func readFile(t *testing.T, f *File) string {
	t.Helper()
	b, err := os.ReadFile(f.Path)
	require.NoError(t, err)
	return string(b)
}

func TestSetScanEnabled(t *testing.T) {
	// unknown keys make the file unparseable, so drop that line for the toggle table
	src := strings.Replace(commentedCfg, "mystery = 1\n", "", 1)
	tests := []struct {
		name, scan string
		on         bool
		wantIn     []string
		wantNot    []string
		enabled    map[string]bool
	}{
		{"disable a", "a", false, []string{"[scans.a]\nenabled = false\n# about a"}, nil, map[string]bool{"a": false, "b": false, "c": true}},
		{"enable quoted b", "b", true, []string{"# about b\n[scans.\"b\"]\nwatch"}, []string{"enabled = false"}, map[string]bool{"a": true, "b": true, "c": true}},
		{"disable c at eof", "c", false, []string{"[scans.c]\nenabled = false\nwatch", "# top comment"}, nil, map[string]bool{"a": true, "b": false, "c": false}},
		{"disable already disabled", "b", false, []string{"enabled = false"}, nil, map[string]bool{"a": true, "b": false, "c": true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := loadOne(t, src)
			require.NoError(t, f.Err)
			require.NoError(t, f.SetScanEnabled(tt.scan, tt.on))
			got := readFile(t, f)
			for _, w := range tt.wantIn {
				assert.Contains(t, got, w)
			}
			for _, w := range tt.wantNot {
				assert.NotContains(t, got, w)
			}
			assert.Equal(t, 1, strings.Count(got, "# about a"))
			for _, s := range f.Scans {
				assert.Equal(t, tt.enabled[s.Name], s.Enabled, s.Name)
			}
		})
	}

	f := loadOne(t, src)
	assert.Error(t, f.SetScanEnabled("nope", false))
}

func TestSaveScanEditRename(t *testing.T) {
	f := loadOne(t, strings.Replace(commentedCfg, "mystery = 1\n", "", 1))
	s := f.Scans[2]
	s.Name = "c2"
	s.BanFor = "7d"
	s.MaxHits = 5
	s.Action = []string{"echo"}
	s.Desc = "it's c"
	require.NoError(t, f.SaveScan("c", s))
	got := readFile(t, f)
	assert.NotContains(t, got, "[scans.c]")
	assert.Contains(t, got, "[scans.c2]")
	assert.Contains(t, got, `match = ['bad <ip> \d+']`)
	assert.Contains(t, got, `desc = "it's c"`)
	assert.Contains(t, got, "# about b")
	assert.Contains(t, got, "# about a")
	require.Len(t, f.Scans, 3)
	assert.Equal(t, "c2", f.Scans[2].Name)
	assert.Equal(t, "7d", f.Scans[2].BanFor)
	assert.Equal(t, 5, f.Scans[2].MaxHits)
	assert.Equal(t, `it's c`, f.Scans[2].Desc)

	// replace a middle block, keeping the neighbours
	s = f.Scans[1]
	s.Enabled = true
	require.NoError(t, f.SaveScan("b", s))
	got = readFile(t, f)
	assert.NotContains(t, got, "enabled = false")
	assert.Contains(t, got, "[scans.a]")
	assert.Contains(t, got, "[scans.c2]")

	// collisions and bad names
	s = f.Scans[0]
	s.Name = "c2"
	assert.ErrorContains(t, f.SaveScan("a", s), "already exists")
	s.Name = "bad name"
	assert.Error(t, f.SaveScan("a", s))
	s.Name = ""
	assert.Error(t, f.SaveScan("a", s))
	assert.Error(t, f.SaveScan("missing", f.Scans[0]))
	assert.Equal(t, got, readFile(t, f))
}

func TestSaveScanAdd(t *testing.T) {
	f := loadOne(t, "# empty\n")
	s := Scan{Name: "new", Enabled: true, Watch: []string{"/l"}, Match: []string{`x <ip>\.`}, BanFor: "forever", Within: "10m", Ignore: []string{"10.0.0.0/8"}}
	require.NoError(t, f.SaveScan("", s))
	require.NoError(t, f.SaveScan("", Scan{Name: "off", Watch: []string{"/l"}, Contains: []string{"q"}}))
	assert.ErrorContains(t, f.SaveScan("", s), "already exists")
	require.Len(t, f.Scans, 2)
	assert.Equal(t, s, f.Scans[0])
	assert.False(t, f.Scans[1].Enabled)
	assert.True(t, strings.HasPrefix(readFile(t, f), "# empty\n\n[scans.new]"))
	info, err := os.Stat(f.Path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestSaveScanDisabledFile(t *testing.T) {
	_, dir := setup(t)
	files, err := List(dir)
	require.NoError(t, err)
	var web *File
	for _, f := range files {
		if f.Name == "web.toml" {
			web = f
		}
	}
	require.NotNil(t, web)
	require.NoError(t, web.SetScanEnabled("web", false))
	assert.False(t, web.Scans[0].Enabled)
	assert.False(t, web.Enabled)
}

func TestEditRollback(t *testing.T) {
	f := loadOne(t, commentedCfg[:strings.Index(commentedCfg, "mystery")]+"\n[scans.c]\nwatch = ['/c']\ncontains = ['z']\n")
	before := readFile(t, f)
	// a value that parses as TOML but is not valid for the config (wrong type)
	err := f.SaveScan("c", Scan{Name: "c", Enabled: true, Watch: []string{"/c"}, Contains: []string{"z"}, BanFor: "bogus"})
	assert.Error(t, err)
	assert.Equal(t, before, readFile(t, f))
	entries, _ := os.ReadDir(filepath.Dir(f.Path))
	assert.Len(t, entries, 1, "no temp files left")

	// unknown keys elsewhere in the file make the result unparseable: reverted
	f = loadOne(t, "[scans.a]\nwatch=['/a']\ncontains=['x']\nmystery = 1\n")
	before = readFile(t, f)
	assert.Error(t, f.SetScanEnabled("a", false))
	assert.Equal(t, before, readFile(t, f))
}

func TestCreate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sub", "d")
	f, err := Create(dir, "mine")
	require.NoError(t, err)
	assert.Equal(t, "mine.toml", f.Name)
	assert.True(t, f.Enabled)
	assert.NoError(t, f.Err)
	assert.FileExists(t, filepath.Join(dir, "mine.toml"))

	_, err = Create(dir, "mine.toml")
	assert.ErrorContains(t, err, "already exists")
	write(t, filepath.Join(dir, "off.toml.disabled"), "")
	_, err = Create(dir, "off")
	assert.ErrorContains(t, err, "already exists")
	for _, bad := range []string{"", "a/b", "../x", "..", ".toml", `a\b`} {
		_, err = Create(dir, bad)
		assert.Error(t, err, bad)
	}

	require.NoError(t, f.SaveScan("", Scan{Name: "s", Enabled: true, Watch: []string{"/l"}, Contains: []string{"x"}}))
	require.Len(t, f.Scans, 1)
}

func TestValidate(t *testing.T) {
	ok := Scan{Name: "ok", Watch: []string{"/l"}, Match: []string{`a <ip>`}}
	tests := []struct {
		name string
		mod  func(s *Scan)
		want string
	}{
		{"ok", func(s *Scan) {}, ""},
		{"preset only", func(s *Scan) { s.Watch, s.Match, s.Preset = nil, nil, "sshd" }, ""},
		{"unknown preset", func(s *Scan) { s.Preset = "nope" }, "unknown preset"},
		{"empty name", func(s *Scan) { s.Name = "" }, "empty"},
		{"bad name", func(s *Scan) { s.Name = "a b" }, "may only contain"},
		{"no watch", func(s *Scan) { s.Watch = nil }, "nothing to watch"},
		{"no patterns", func(s *Scan) { s.Match = nil }, "nothing to look for"},
		{"bad regex", func(s *Scan) { s.Match = []string{"(<ip>"} }, "bad match pattern"},
		{"two ips", func(s *Scan) { s.Match = []string{"<ip> <ip>"} }, "more than once"},
		{"bad ban_for", func(s *Scan) { s.BanFor = "30" }, "ban_for"},
		{"bad within", func(s *Scan) { s.Within = "x" }, "within"},
		{"good durations", func(s *Scan) { s.BanFor, s.Within = "forever", "2w" }, ""},
		{"neg hits", func(s *Scan) { s.MaxHits = -1 }, "max_hits"},
		{"bad ignore", func(s *Scan) { s.Ignore = []string{"nope"} }, "ignore entry"},
		{"good ignore", func(s *Scan) { s.Ignore = []string{"1.2.3.4", "::1", "10.0.0.0/8"} }, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := ok
			tt.mod(&s)
			err := s.Validate()
			if tt.want == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tt.want)
			}
		})
	}
}

func TestNormalizeIgnore(t *testing.T) {
	for in, want := range map[string]string{
		" 1.2.3.4 ":      "1.2.3.4",
		"10.0.0.0/8":     "10.0.0.0/8",
		"2001:DB8::1":    "2001:db8::1",
		"fe80::/10":      "fe80::/10",
		"::ffff:1.2.3.4": "1.2.3.4",
	} {
		got, err := NormalizeIgnore(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got)
	}
	for _, bad := range []string{"", "  ", "abc", "1.2.3", "1.2.3.4/33", "10.0.0.1/8", "0.0.0.0/0", "::/0",
		"fe80::1%eth0", `1.2.3.4"]`, "1.2.3.4\nx = 1", "1.2.3.4 5.6.7.8", "1.2.3.4'", "1.2.3.4,5.6.7.8"} {
		_, err := NormalizeIgnore(bad)
		assert.Error(t, err, "%q", bad)
	}
}

func TestWhitelistAddRemove(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "scanban.toml")
	require.NoError(t, os.WriteFile(cfg, []byte(mainCfg+"\n[defaults]\nignore = [\"9.9.9.9\"]\n"), 0644))
	dir := filepath.Join(t.TempDir(), "d")

	n, err := AddWhitelist(cfg, dir, "192.168.1.0/24")
	require.NoError(t, err)
	assert.Equal(t, "192.168.1.0/24", n)
	_, err = AddWhitelist(cfg, dir, "2001:db8::1")
	require.NoError(t, err)
	_, err = AddWhitelist(cfg, dir, "192.168.1.0/24")
	assert.ErrorContains(t, err, "already")
	_, err = AddWhitelist(cfg, dir, `1.1.1.1"]`)
	assert.Error(t, err)

	st, err := os.Stat(filepath.Join(dir, WhitelistFile))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0644), st.Mode().Perm())

	c, err := Check(cfg, dir)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"9.9.9.9", "192.168.1.0/24", "2001:db8::1"}, c.Defaults.Ignore)

	list, err := ListWhitelist(cfg, dir)
	require.NoError(t, err)
	assert.Len(t, list, 3)
	assert.Equal(t, WhitelistEntry{"9.9.9.9", "main config", true}, list[0])
	assert.Equal(t, WhitelistFile, list[1].Source)

	require.NoError(t, RemoveWhitelist(cfg, dir, "2001:db8::1"))
	assert.Error(t, RemoveWhitelist(cfg, dir, "2001:db8::1"))
	list, _ = ListWhitelist(cfg, dir)
	assert.Len(t, list, 2)
}

func TestWhitelistRefusals(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "scanban.toml")
	require.NoError(t, os.WriteFile(cfg, []byte(mainCfg), 0644))
	dir := t.TempDir()

	// a whitelist file with scans in it is never rewritten
	p := filepath.Join(dir, WhitelistFile)
	require.NoError(t, os.WriteFile(p, []byte(sshCfg), 0644))
	_, err := AddWhitelist(cfg, dir, "1.2.3.4")
	assert.Error(t, err)
	b, _ := os.ReadFile(p)
	assert.Equal(t, sshCfg, string(b))

	// a disabled whitelist file isn't silently shadowed
	require.NoError(t, os.Remove(p))
	require.NoError(t, os.WriteFile(p+DisabledSuffix, nil, 0644))
	_, err = AddWhitelist(cfg, dir, "1.2.3.4")
	assert.ErrorContains(t, err, "disabled")
}

func TestNormalizeIgnoreRejectsBroad(t *testing.T) {
	for _, s := range []string{"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/4", "::/0", "8000::/1"} {
		if _, err := NormalizeIgnore(s); err == nil {
			t.Errorf("%s should be rejected", s)
		}
	}
	for _, s := range []string{"10.0.0.0/8", "2001:db8::/32", "1.2.3.4"} {
		if _, err := NormalizeIgnore(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}
