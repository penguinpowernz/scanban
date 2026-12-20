package whitelist

import (
	"testing"

	"github.com/penguinpowernz/scanban/pkg/scan"
)

func TestNew(t *testing.T) {
	wl := New([]string{"1.2.3.4", "10.0.0.0/8", "::1", "2001:db8::/32", "  5.6.7.8  "})
	if len(wl.ips) != 3 {
		t.Errorf("expected 3 ips, got %d", len(wl.ips))
	}
	if len(wl.nets) != 2 {
		t.Errorf("expected 2 nets, got %d", len(wl.nets))
	}
	if !wl.Contains("5.6.7.8") {
		t.Error("whitespace should be trimmed")
	}

	wl = New([]string{"", "garbage", "1.2.3.999", "1.2.3.4/99", "bad/24", "1.1.1.1"})
	if len(wl.ips) != 1 || len(wl.nets) != 0 {
		t.Errorf("invalid entries should be skipped, got %d ips %d nets", len(wl.ips), len(wl.nets))
	}

	wl = New(nil)
	if wl == nil || len(wl.ips) != 0 || len(wl.nets) != 0 {
		t.Error("nil entries should give an empty list")
	}
}

func TestContains(t *testing.T) {
	var nilList *List
	if nilList.Contains("1.2.3.4") {
		t.Error("nil list should contain nothing")
	}

	wl := New([]string{"1.2.3.4", "192.168.0.0/16", "::1", "2001:db8::/32"})
	tests := []struct {
		ip   string
		want bool
	}{
		{"1.2.3.4", true},
		{"1.2.3.5", false},
		{"192.168.5.5", true},
		{"192.169.0.1", false},
		{"::1", true},
		{"::2", false},
		{"2001:db8::dead:beef", true},
		{"2001:db9::1", false},
		{"not-an-ip", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := wl.Contains(tt.ip); got != tt.want {
			t.Errorf("Contains(%q) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}

func TestHandle(t *testing.T) {
	wl := New([]string{"1.2.3.4"})

	c := &scan.Context{IP: "1.2.3.4"}
	wl.Handle(c)
	if c.OK() {
		t.Fatal("listed ip should set an error")
	}
	if c.Error() != "ip is whitelisted" {
		t.Errorf("unexpected error %q", c.Error())
	}

	c = &scan.Context{IP: "9.9.9.9"}
	wl.Handle(c)
	if !c.OK() {
		t.Errorf("unlisted ip should be a no-op, got %v", c.GetError())
	}

	c = &scan.Context{IP: "1.2.3.4"}
	c.Err("earlier error")
	wl.Handle(c)
	if c.Error() != "earlier error" {
		t.Errorf("existing error should be preserved, got %q", c.Error())
	}
}
