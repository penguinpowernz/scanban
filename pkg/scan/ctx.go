package scan

import (
	"errors"
	"time"
)

// Handler is implemented by any component that processes a scan Context.
// Stored on Context so each scanner can carry its own rule engine.
type Handler interface {
	Handle(*Context)
}

type Context struct {
	Engine         Handler       `json:"-"` // per-source rule engine, set by the scanner
	Filename       string        `json:"filename"`
	IP             string        `json:"ip"`
	Scan           string        `json:"scan"`
	Actions        []string      `json:"actions"`
	Actioned       bool          `json:"actioned"`
	BanFor         time.Duration `json:"ban_for"`
	BanForever     bool          `json:"ban_forever"`
	Threshold      int           `json:"threshold"`
	Within         time.Duration `json:"within"` // 0 means hits never expire
	UnbanScheduled bool          `json:"unban_scheduled"`
	UnbanAt        time.Time     `json:"unban_at,omitempty"`
	Matched        bool          `json:"matched"`
	Match          string        `json:"match"`
	Line           string        `json:"line"`
	Evidence       []string      `json:"evidence,omitempty"` // recent matching lines that led to the ban
	RuleName       string        `json:"rule_name"`          // label for metrics; the scan name
	Started        time.Time     `json:"started"`
	DryRun         bool
	err            error
}

func (c *Context) Error() string {
	return c.err.Error()
}

func (c *Context) Err(s string) {
	c.err = errors.New(s)
}

// OK returns true if the context has an action, i.e. a rule matched or threshold hit
func (c *Context) OK() bool {
	return c.err == nil
}

// GetError returns the error if any, or nil
func (c *Context) GetError() error {
	return c.err
}

// ReleaseTime returns when the ban ends. It is the zero time for permanent bans.
func (c *Context) ReleaseTime() time.Time {
	if c.BanForever {
		return time.Time{}
	}
	return time.Now().Add(c.BanFor)
}
