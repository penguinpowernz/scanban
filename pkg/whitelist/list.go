package whitelist

import (
	"net"
	"strings"

	"github.com/penguinpowernz/scanban/pkg/scan"
)

// New builds a list from IP addresses and CIDR ranges. Invalid entries are skipped.
func New(entries []string) *List {
	wl := &List{}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if strings.Contains(e, "/") {
			if _, n, err := net.ParseCIDR(e); err == nil {
				wl.nets = append(wl.nets, n)
			}
			continue
		}
		if ip := net.ParseIP(e); ip != nil {
			wl.ips = append(wl.ips, ip)
		}
	}
	return wl
}

type List struct {
	ips  []net.IP
	nets []*net.IPNet
}

// Contains reports whether ip is in the list.
func (wl *List) Contains(ip string) bool {
	if wl == nil {
		return false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range wl.nets {
		if n.Contains(parsed) {
			return true
		}
	}
	for _, i := range wl.ips {
		if i.Equal(parsed) {
			return true
		}
	}
	return false
}

func (wl *List) Handle(c *scan.Context) {
	if !c.OK() {
		return
	}
	if wl.Contains(c.IP) {
		c.Err("ip is whitelisted")
	}
}
