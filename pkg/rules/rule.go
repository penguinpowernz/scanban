package rules

import (
	"log"
	"net"
	"regexp"
	"strings"

	"github.com/penguinpowernz/scanban/pkg/config"
	"github.com/penguinpowernz/scanban/pkg/sanitize"
	"github.com/penguinpowernz/scanban/pkg/scan"
	"github.com/penguinpowernz/scanban/pkg/whitelist"
)

// ipGroup replaces <ip> in patterns. It matches IPv4 and IPv6 addresses;
// whatever it captures is checked with net.ParseIP afterwards.
const ipGroup = `(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4}:[0-9a-fA-F:.]*[0-9a-fA-F])`

// ipCandidate finds anything that might be an IP address, for patterns
// without <ip>.
var ipCandidate = regexp.MustCompile(`[0-9a-fA-F:.]{3,}`)

// Rule is the compiled form of one scan.
type Rule struct {
	Scan    *config.Scan
	ptns    []*regexp.Regexp
	ipAfter string
	ignore  *whitelist.List
}

// Handle sets match details on the context if the line matches.
func (r *Rule) Handle(c *scan.Context) {
	if !c.OK() {
		return
	}

	for _, ptn := range r.ptns {
		m := ptn.FindStringSubmatchIndex(c.Line)
		if m == nil {
			continue
		}

		c.Matched = true
		c.Match = ptn.String()
		c.IP = r.extractIP(ptn, m, c.Line)
		break
	}

	if !c.Matched {
		return
	}

	c.Scan = r.Scan.Name
	c.RuleName = r.Scan.Name
	c.Actions = r.Scan.Actions
	c.BanFor = r.Scan.BanFor.D
	c.BanForever = r.Scan.BanFor.Forever
	c.Threshold = r.Scan.MaxHits
	c.Within = r.Scan.Within.D
	if r.Scan.Within.Forever {
		c.Within = 0
	}

	if c.IP != "" && r.ignore.Contains(c.IP) {
		c.Err("ip is whitelisted")
	}
}

func (r *Rule) extractIP(ptn *regexp.Regexp, m []int, line string) string {
	if i := ptn.SubexpIndex("ip"); i > 0 && m[2*i] >= 0 {
		return validIP(line[m[2*i]:m[2*i+1]])
	}

	if r.ipAfter != "" {
		idx := strings.Index(line, r.ipAfter)
		if idx < 0 {
			return ""
		}
		line = line[idx+len(r.ipAfter):]
	}
	return FirstIP(line)
}

// FirstIP returns the first valid IP address found in s.
func FirstIP(s string) string {
	for _, cand := range ipCandidate.FindAllString(s, -1) {
		cand = strings.Trim(cand, ".:")
		if ip := validIP(cand); ip != "" {
			return ip
		}
	}
	return ""
}

func validIP(s string) string {
	ip := net.ParseIP(s)
	if ip == nil || ip.IsUnspecified() {
		return ""
	}
	return s
}

// ExpandPattern turns a config pattern into a regex, replacing <ip> with a
// named capture group.
func ExpandPattern(ptn string) string {
	return strings.Replace(ptn, "<ip>", ipGroup, 1)
}

// NewRule compiles a scan into a rule. Invalid patterns are skipped with a warning.
func NewRule(s *config.Scan) *Rule {
	r := &Rule{
		Scan:    s,
		ipAfter: s.IPAfter,
		ignore:  whitelist.New(s.Ignore),
	}

	raw := append([]string{}, s.Match...)
	for _, str := range s.Contains {
		raw = append(raw, regexp.QuoteMeta(str))
	}

	for _, ptn := range raw {
		if err := sanitize.ValidateRegex(ptn); err != nil {
			log.Printf("WARNING: scan %s: skipping pattern %q: %s", s.Name, ptn, err)
			continue
		}
		re, err := regexp.Compile(ExpandPattern(ptn))
		if err != nil {
			log.Printf("WARNING: scan %s: skipping pattern %q: %s", s.Name, ptn, err)
			continue
		}
		r.ptns = append(r.ptns, re)
	}

	if len(r.ptns) == 0 {
		log.Printf("WARNING: scan %s has no valid patterns and will never match", s.Name)
	}
	return r
}

// BuildRules compiles a list of scans.
func BuildRules(scans []*config.Scan) []*Rule {
	var rules []*Rule
	for _, s := range scans {
		rules = append(rules, NewRule(s))
	}
	return rules
}

// Engine runs a line through rules until one matches.
type Engine struct {
	rules []*Rule
}

func NewEngine(rules []*Rule) *Engine {
	return &Engine{rules: rules}
}

func (e *Engine) Handle(c *scan.Context) {
	if !c.OK() {
		return
	}

	for _, rule := range e.rules {
		rule.Handle(c)
		if c.Matched {
			break
		}
	}

	switch {
	case !c.OK():
		return
	case !c.Matched:
		c.Err("no match")
	case c.IP == "":
		c.Err("no ip found")
	case len(c.Actions) == 0:
		c.Err("no action to be done")
	}
}
