// Package firewall works out which static iptables rules a config needs, so
// they can be printed and loaded (for instance at boot) by the admin.
package firewall

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"

	"github.com/penguinpowernz/scanban/pkg/config"
)

// Chain is the iptables chain that holds every scanban rule.
const Chain = "scanban"

var ipsetName = regexp.MustCompile(`\bipset\s+(?:create|add|del|test)\s+(?:-\S+\s+)*([A-Za-z0-9_.:-]+)`)

// IPSets returns the sorted names of the ipsets used by the actions that
// enabled scans reference, found in their setup and ban commands.
func IPSets(cfg *config.Config) []string {
	seen := map[string]bool{}
	for _, name := range usedActions(cfg) {
		a := cfg.Actions[name]
		if a == nil {
			continue
		}
		for _, cmd := range []string{a.Setup, a.Ban} {
			for _, m := range ipsetName.FindAllStringSubmatch(cmd, -1) {
				seen[m[1]] = true
			}
		}
	}
	return sorted(seen)
}

func usedActions(cfg *config.Config) []string {
	seen := map[string]bool{}
	for _, s := range cfg.Compiled {
		for _, a := range s.Actions {
			seen[a] = true
		}
	}
	return sorted(seen)
}

func sorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// IPTables returns the iptables commands (one per line, no trailing newline)
// implied by the compiled config: the scanban chain, a jump to it from
// INPUT, RETURN rules for the default ignore list, and a DROP rule for each
// ipset the actions fill. Every rule carries a "scanban" comment. Lines
// starting with "#" are notes. Actions that call iptables directly add their
// rules at ban time, so there is nothing static to print for them.
func IPTables(cfg *config.Config) []string {
	cm := func(s string) string { return fmt.Sprintf(`-m comment --comment "scanban%s"`, s) }
	out := []string{
		"iptables -N " + Chain,
		fmt.Sprintf("iptables -I INPUT %s -j %s", cm(""), Chain),
	}
	for _, ip := range cfg.Defaults.Ignore {
		if _, _, err := net.ParseCIDR(ip); err != nil && net.ParseIP(ip) == nil {
			continue // never print anything that is not an IP or CIDR
		}
		if strings.Contains(ip, ":") {
			continue // IPv6 needs ip6tables
		}
		out = append(out, fmt.Sprintf("iptables -A %s -s %s %s -j RETURN", Chain, ip, cm(": ignore")))
	}
	for _, set := range IPSets(cfg) {
		out = append(out,
			fmt.Sprintf("# the ipset must exist first, scanban creates it from the action's setup command: ipset create -exist %s hash:ip", set),
			fmt.Sprintf("iptables -A %s -m set --match-set %s src %s -j DROP", Chain, set, cm(": "+set)))
	}
	return out
}
