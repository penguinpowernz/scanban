package firewall

import (
	"strings"
	"testing"

	"github.com/penguinpowernz/scanban/pkg/config"
)

func TestIPTables(t *testing.T) {
	cfg := &config.Config{
		Defaults: config.Defaults{Ignore: []string{"10.0.0.0/8", "::1"}},
		Actions: map[string]*config.ActionConfig{
			"ipset":    {Ban: "ipset add scanban {ip}", Setup: "ipset create -exist scanban hash:ip"},
			"iptables": {Ban: "iptables -I INPUT -s {ip} -j DROP"},
			"unused":   {Ban: "ipset add other {ip}"},
		},
		Compiled: []*config.Scan{{Name: "a", Actions: []string{"ipset", "iptables"}}},
	}
	lines := IPTables(cfg)
	joined := strings.Join(lines, "\n")
	for _, want := range []string{
		"iptables -N scanban",
		"iptables -I INPUT -m comment --comment \"scanban\" -j scanban",
		"-s 10.0.0.0/8",
		"--match-set scanban src",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "::1") || strings.Contains(joined, "other") {
		t.Errorf("unexpected content:\n%s", joined)
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "#") && !strings.Contains(l, "scanban") {
			t.Errorf("no scanban comment: %s", l)
		}
		if strings.HasPrefix(l, "iptables") && !strings.Contains(l, "-N") && !strings.Contains(l, `--comment "scanban`) {
			t.Errorf("rule lacks comment: %s", l)
		}
	}
}
