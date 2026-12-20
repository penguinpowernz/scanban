package scan

import (
	"regexp"
	"testing"
)

func TestFindIP(t *testing.T) {
	tests := []struct {
		name string
		re   string
		line string
		want string
	}{
		{"capture group", `from (\S+) port`, "Failed from 1.2.3.4 port 22", "1.2.3.4"},
		{"first group only", `(\d+)\.(\d+)`, "ip 10.20", "10"},
		{"no match", `from (\S+) port`, "nothing here", ""},
		{"match without capture group", `\d+\.\d+\.\d+\.\d+`, "from 1.2.3.4", ""},
		{"ipv6", `from (\S+) port`, "from ::1 port 1", "::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FindIP(regexp.MustCompile(tt.re), tt.line); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestValidIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"1.2.3.4":         true,
		"255.255.255.255": true,
		"::1":             true,
		"2001:db8::1":     true,
		"":                false,
		"1.2.3":           false,
		"1.2.3.256":       false,
		"example.com":     false,
		"1.2.3.4/24":      false,
	} {
		if got := validIP(ip); got != want {
			t.Errorf("validIP(%q) = %v, want %v", ip, got, want)
		}
	}
}
