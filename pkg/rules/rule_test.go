package rules

import (
	"testing"
	"time"

	"github.com/penguinpowernz/scanban/pkg/config"
	"github.com/penguinpowernz/scanban/pkg/scan"
	"github.com/stretchr/testify/assert"
)

func mkScan(name string, f func(*config.Scan)) *config.Scan {
	s := &config.Scan{
		Name:    name,
		Watch:   []string{"/x"},
		BanFor:  config.MustDuration("24h"),
		Within:  config.MustDuration("10m"),
		MaxHits: 1,
		Actions: []string{"ipset"},
	}
	f(s)
	return s
}

func TestIPPlaceholder(t *testing.T) {
	r := NewRule(mkScan("ssh", func(s *config.Scan) {
		s.Match = []string{`Failed password for .* from <ip> port`}
	}))

	tests := map[string]string{
		"sshd[1]: Failed password for root from 195.178.110.160 port 22":         "195.178.110.160",
		"sshd[1]: Failed password for root from 2001:db8::1 port 22":             "2001:db8::1",
		"sshd[1]: Failed password for root from ::ffff:10.1.2.3 port 22":         "::ffff:10.1.2.3",
		"sshd[1]: Failed password for 1.1.1.1 from 999.1.1.1 port 22":            "",
		"sshd[1]: Failed password for invalid user 1.2.3.4 from 5.6.7.8 port 22": "5.6.7.8",
	}
	for line, want := range tests {
		c := &scan.Context{Line: line}
		r.Handle(c)
		assert.True(t, c.Matched, line)
		assert.Equal(t, want, c.IP, line)
	}

	c := &scan.Context{Line: "Accepted publickey for root from 1.2.3.4 port 22"}
	r.Handle(c)
	assert.False(t, c.Matched)
}

func TestContainsWithoutIPPlaceholder(t *testing.T) {
	r := NewRule(mkScan("tripwire", func(s *config.Scan) {
		s.Contains = []string{"tripwire (", "x.y"} // regex characters are literal
		s.IPAfter = "SRC="
	}))

	c := &scan.Context{Line: "kernel: tripwire ( IN=eth0 DST=10.0.0.1 SRC=203.0.113.9 LEN=60"}
	r.Handle(c)
	assert.True(t, c.Matched)
	assert.Equal(t, "203.0.113.9", c.IP, "takes the IP after SRC=, not the first one")

	c = &scan.Context{Line: "kernel: xzy 1.2.3.4"}
	r.Handle(c)
	assert.False(t, c.Matched, "the dot in x.y is not a wildcard")

	c = &scan.Context{Line: "kernel: tripwire ( IN=eth0 no source here"}
	r.Handle(c)
	assert.True(t, c.Matched)
	assert.Equal(t, "", c.IP)
}

func TestFirstIP(t *testing.T) {
	assert.Equal(t, "8.8.8.8", FirstIP("Dec 11 12:34:56 host app: hit from 8.8.8.8."))
	assert.Equal(t, "2001:db8::2", FirstIP("Dec 11 12:34:56 client [2001:db8::2]:443"))
	assert.Equal(t, "", FirstIP("Dec 11 12:34:56 version 1.2.3 nothing here"))
}

func TestRuleSetsContext(t *testing.T) {
	r := NewRule(mkScan("wp", func(s *config.Scan) {
		s.Match = []string{`wp-admin .* <ip>`}
		s.BanFor = config.MustDuration("forever")
		s.MaxHits = 3
		s.Within = config.MustDuration("1h")
		s.Actions = []string{"ipset", "slack"}
	}))

	c := &scan.Context{Line: "GET /wp-admin from 9.9.9.9"}
	r.Handle(c)
	assert.Equal(t, "wp", c.Scan)
	assert.Equal(t, "wp", c.RuleName)
	assert.True(t, c.BanForever)
	assert.Equal(t, 3, c.Threshold)
	assert.Equal(t, time.Hour, c.Within)
	assert.Equal(t, []string{"ipset", "slack"}, c.Actions)
}

func TestRuleIgnore(t *testing.T) {
	r := NewRule(mkScan("ssh", func(s *config.Scan) {
		s.Match = []string{`from <ip>`}
		s.Ignore = []string{"10.0.0.0/8", "2001:db8::1"}
	}))

	for _, ip := range []string{"10.1.2.3", "2001:0db8:0:0:0:0:0:1"} {
		c := &scan.Context{Line: "from " + ip}
		r.Handle(c)
		assert.False(t, c.OK(), ip)
		assert.Equal(t, "ip is whitelisted", c.Error())
	}

	c := &scan.Context{Line: "from 11.1.2.3"}
	r.Handle(c)
	assert.True(t, c.OK())
}

func TestEngine(t *testing.T) {
	e := NewEngine(BuildRules([]*config.Scan{
		mkScan("a", func(s *config.Scan) { s.Match = []string{`alpha <ip>`} }),
		mkScan("b", func(s *config.Scan) { s.Contains = []string{"beta"} }),
	}))

	c := &scan.Context{Line: "beta 4.4.4.4"}
	e.Handle(c)
	assert.True(t, c.OK())
	assert.Equal(t, "b", c.Scan)
	assert.Equal(t, "4.4.4.4", c.IP)

	c = &scan.Context{Line: "gamma 4.4.4.4"}
	e.Handle(c)
	assert.Equal(t, "no match", c.Error())

	c = &scan.Context{Line: "beta nothing"}
	e.Handle(c)
	assert.Equal(t, "no ip found", c.Error())
}

func TestPresetsMatchRealLines(t *testing.T) {
	lines := map[string]string{
		"sshd":          "Jun 21 12:54:36 tunnel sshd[27262]: Invalid user root from 195.178.110.160 port 4242",
		"nginx-badbots": `203.0.113.5 - - [11/Dec/2026:10:00:00 +0000] "GET /wp-login.php HTTP/1.1" 404 153`,
		"rails-probes":  `Started GET "/index.php" for 203.0.113.6 at 2026-12-11 10:00:00 +0000`,
		"tripwire":      "Dec 11 10:00:00 gw kernel: tripwire IN=eth0 OUT= SRC=203.0.113.7 DST=10.0.0.1 PROTO=TCP DPT=445",
	}
	for name, p := range config.Presets {
		r := NewRule(mkScan(name, func(s *config.Scan) {
			s.Match, s.Contains, s.IPAfter = p.Match, p.Contains, p.IPAfter
		}))
		c := &scan.Context{Line: lines[name]}
		r.Handle(c)
		assert.True(t, c.Matched, name)
		assert.NotEmpty(t, c.IP, name)
	}
}
