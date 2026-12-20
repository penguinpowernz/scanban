package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

var cfgData = `
[defaults]
ban_for  = "12h"
max_hits = 2
within   = "5m"
action   = "ipset"
ignore   = ["127.0.0.1", "192.168.1.0/24"]

[actions.ipset]
setup = "ipset create -exist scanban hash:ip"
ban   = "ipset add scanban {ip}"
unban = "ipset del scanban {ip}"

[actions.slack]
ban = "slackalert {ip}"

[scans.sshd]
preset   = "sshd"
max_hits = 5

[scans.wp]
watch   = ["/var/log/nginx/access.log", "docker://web"]
match   = ['GET /wp-admin.* from <ip>']
ban_for = "7d"
action  = ["ipset", "slack"]
ignore  = ["10.0.0.0/8"]

[scans.tripwire]
watch    = ["/var/log/kern.log"]
contains = ["tripwire "]
ip_after = "SRC="
ban_for  = "forever"
within   = "forever"

[scans.off]
enabled = false
preset  = "nope"
`

func scanByName(t *testing.T, cfg *Config, name string) *Scan {
	t.Helper()
	for _, s := range cfg.Compiled {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("scan %q not compiled", name)
	return nil
}

func TestDecodeAndInherit(t *testing.T) {
	cfg, err := Decode([]byte(cfgData))
	mustOK(t, err)

	// disabled scans are skipped entirely, even with errors in them
	assert.Len(t, cfg.Compiled, 3)

	ssh := scanByName(t, cfg, "sshd")
	assert.Equal(t, []string{"/var/log/auth.log"}, ssh.Watch, "watch comes from preset")
	assert.NotEmpty(t, ssh.Match, "patterns come from preset")
	assert.Equal(t, 5, ssh.MaxHits, "scan overrides preset")
	assert.Equal(t, 12*time.Hour, ssh.BanFor.D, "inherited from defaults")
	assert.Equal(t, 5*time.Minute, ssh.Within.D)
	assert.Equal(t, []string{"ipset"}, ssh.Actions)
	assert.Equal(t, []string{"127.0.0.1", "192.168.1.0/24"}, ssh.Ignore)

	wp := scanByName(t, cfg, "wp")
	assert.Equal(t, 7*24*time.Hour, wp.BanFor.D)
	assert.Equal(t, 2, wp.MaxHits)
	assert.Equal(t, []string{"ipset", "slack"}, wp.Actions)
	assert.Equal(t, []string{"127.0.0.1", "192.168.1.0/24", "10.0.0.0/8"}, wp.Ignore, "scan ignore adds to defaults")

	tw := scanByName(t, cfg, "tripwire")
	assert.True(t, tw.BanFor.Forever)
	assert.True(t, tw.Within.Forever)
	assert.Equal(t, "SRC=", tw.IPAfter)

	assert.Equal(t, "ipset create -exist scanban hash:ip", cfg.Actions["ipset"].Setup)
	assert.Equal(t, "", cfg.Actions["slack"].Unban)
}

func TestBuiltinDefaults(t *testing.T) {
	cfg, err := Decode([]byte(`
[actions.ipset]
ban = "x"
[scans.sshd]
preset = "sshd"
`))
	mustOK(t, err)
	s := cfg.Compiled[0]
	assert.Equal(t, 24*time.Hour, s.BanFor.D)
	assert.Equal(t, 10*time.Minute, s.Within.D)
	assert.Equal(t, 3, s.MaxHits, "from preset")
	assert.Equal(t, []string{"ipset"}, s.Actions)
	assert.True(t, cfg.Daemon.Bans())
	assert.True(t, cfg.Daemon.Unbans())
}

func TestPresetPatternsReplacedNotMerged(t *testing.T) {
	cfg, err := Decode([]byte(`
[actions.ipset]
ban = "x"
[scans.sshd]
preset = "sshd"
match  = ['only this <ip>']
`))
	mustOK(t, err)
	assert.Equal(t, []string{"only this <ip>"}, cfg.Compiled[0].Match)
}

func TestCompileErrors(t *testing.T) {
	_, err := Decode([]byte(`
[actions.empty]
unban = "x"
[scans.bad]
match  = ["foo(", "<ip> <ip>"]
action = "missing"
preset = "nope"
ignore = ["not-an-ip"]
[scans.empty]
watch = ["/x"]
`))
	mustErr(t, err)
	for _, want := range []string{
		`action "empty": missing ban command`,
		`unknown preset "nope"`,
		`bad match pattern "foo("`,
		`uses <ip> more than once`,
		`unknown action "missing"`,
		`"not-an-ip" is not an IP`,
		`scan "bad": nothing to watch`,
		`scan "empty": nothing to look for`,
	} {
		assert.Contains(t, err.Error(), want)
	}
}

func TestUnknownKeys(t *testing.T) {
	_, err := Decode([]byte("[scans.x]\nwatch = [\"/x\"]\nbann_for = \"1d\"\n"))
	mustErr(t, err)
	assert.Contains(t, err.Error(), "scans.x.bann_for")
}

func TestOldFormatDetected(t *testing.T) {
	_, err := Decode([]byte(`
bantime = 24
[actions]
ipsetblock = "ipset add scanban $ip"
[rules.ssh]
pattern = "sshd"
[[files]]
path = "/var/log/auth.log"
rules = ["ssh"]
`))
	mustErr(t, err)
	assert.Contains(t, err.Error(), "old v3 config format")
	assert.Contains(t, err.Error(), "actions.ipsetblock")
}

func TestDropins(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) {
		assert.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600))
	}
	write("a.toml", "[defaults]\nignore = [\"10.0.0.1\"]\n[scans.sshd]\npreset = \"sshd\"\n")
	write("b.toml", "[scans.sshd]\npreset = \"sshd\"\nmax_hits = 9\n[actions.extra]\nban = \"y\"\n")
	write("README", "not toml")

	cfg, err := LoadFile(writeTemp(t, "[defaults]\nignore = [\"127.0.0.1\"]\n[actions.ipset]\nban = \"x\"\n"))
	mustOK(t, err)
	mustOK(t, cfg.MergeDropin(dir))
	mustOK(t, cfg.Compile())

	assert.Len(t, cfg.Compiled, 1)
	assert.Equal(t, 9, cfg.Compiled[0].MaxHits, "later drop-in replaces scan")
	assert.Contains(t, cfg.Actions, "extra")
	assert.Equal(t, []string{"127.0.0.1", "10.0.0.1"}, cfg.Defaults.Ignore)

	assert.NoError(t, cfg.MergeDropin(filepath.Join(dir, "missing")), "missing dir is fine")
}

func TestSources(t *testing.T) {
	cfg, err := Decode([]byte(`
[actions.ipset]
ban = "x"
[scans.a]
watch = ["/var/log/auth.log"]
contains = ["a"]
[scans.b]
watch = ["/var/log/auth.log", "/var/log/kern.log"]
contains = ["b"]
`))
	mustOK(t, err)
	paths, scans := cfg.Sources()
	assert.Equal(t, []string{"/var/log/auth.log", "/var/log/kern.log"}, paths)
	assert.Len(t, scans["/var/log/auth.log"], 2)
	assert.Len(t, scans["/var/log/kern.log"], 1)
}

func TestShippedConfigs(t *testing.T) {
	root := "../../usr/share/scanban/etc"
	cfg, err := LoadFile(filepath.Join(root, "scanban.toml"))
	mustOK(t, err)
	mustOK(t, cfg.MergeDropin(filepath.Join(root, "scanban.d")))
	mustOK(t, cfg.Compile())
	assert.NotEmpty(t, cfg.Compiled)

	ex, err := LoadFile("../../scanban.v4.example.toml")
	mustOK(t, err)
	assert.NoError(t, ex.Compile())
}

func TestPresetsCompile(t *testing.T) {
	for _, name := range PresetNames() {
		cfg, err := Decode([]byte("[actions.ipset]\nban = \"x\"\n[scans.s]\npreset = \"" + name + "\"\n"))
		assert.NoError(t, err, name)
		if err == nil {
			assert.NotEmpty(t, cfg.Compiled[0].Watch, name)
		}
	}
}

func writeTemp(t *testing.T, data string) string {
	t.Helper()
	fn := filepath.Join(t.TempDir(), "scanban.toml")
	mustOK(t, os.WriteFile(fn, []byte(data), 0o600))
	return fn
}

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustErr(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
}
