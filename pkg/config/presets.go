package config

import "sort"

// Preset is a built-in scan definition. A scan that names a preset gets the
// preset's values for any field it leaves unset.
type Preset struct {
	Desc     string
	Watch    []string
	Match    []string
	Contains []string
	IPAfter  string
	MaxHits  int
	Within   Duration
}

// Presets are the scans that ship with scanban.
var Presets = map[string]Preset{
	"sshd": {
		Desc:  "SSH brute force and scanning",
		Watch: []string{"/var/log/auth.log"},
		Match: []string{
			`sshd.*Invalid user .* from <ip>`,
			`sshd.*User .* from <ip> not allowed because`,
			`sshd.*Did not receive identification string from <ip>`,
			`sshd.*Failed password for .* from <ip>`,
		},
		MaxHits: 3,
	},

	"nginx-badbots": {
		Desc:  "Requests for exploit paths in the nginx access log",
		Watch: []string{"/var/log/nginx/access.log"},
		Match: []string{
			`^<ip> .*"[A-Z]+ [^"]*(\.php|\.asp|\.aspx|\.cgi|/wp-admin|/wp-login|/wp-includes|/phpMyAdmin|/cgi-bin/|/boaform|/\.env|/\.git/)`,
		},
	},

	"rails-probes": {
		Desc:  "Requests a Rails app should never serve (PHP scripts, admin panels, exploit paths)",
		Watch: []string{"/var/log/rails/production.log"},
		Match: []string{
			`Started \w+ "[^"]*\.(php|pl|aspx|cgi)" for <ip>`,
			`Started \w+ "[^"]*(XDEBUG_SESSION_START=phpstorm|/cgi-bin/|/phpMyAdmin/|/webfig/|/wp-admin/|/wp-includes/|/wordpress|/boaform/|/kube-system/daemonsets/|/autodiscover/autodiscover\.json\?@zdi/Powershell|/api/sonicos/auth|/dana-na/|/\.git/)[^"]*" for <ip>`,
			`Started \w+ "[^"]*/\.env" for <ip>`,
		},
	},

	"tripwire": {
		Desc:     "iptables LOG rules with the prefix \"tripwire \"",
		Watch:    []string{"/var/log/kern.log"},
		Contains: []string{"tripwire "},
		IPAfter:  "SRC=",
	},
}

// PresetNames returns the names of the built-in presets, sorted.
func PresetNames() []string {
	names := make([]string, 0, len(Presets))
	for name := range Presets {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
