package actions

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/penguinpowernz/scanban/pkg/config"
	"github.com/penguinpowernz/scanban/pkg/ratelimit"
	"github.com/penguinpowernz/scanban/pkg/sanitize"
	"github.com/penguinpowernz/scanban/pkg/scan"
)

var (
	// Global rate limiter: 60 bans/minute sustained, burst of 10
	globalLimiter = ratelimit.New(60, 10)

	// Per-IP cooldown: prevent re-banning same IP within 1 hour
	ipCooldown = ratelimit.NewCooldown(1 * time.Hour)
)

// Actions runs the ban commands for matched lines.
//
// Handle runs bans synchronously. For the daemon, Start launches workers so
// Submit can queue bans and return straight away, keeping slow ban commands
// from pausing the reading of every log source.
type Actions struct {
	defs   map[string]*config.ActionConfig
	doBans bool

	queue chan job
	done  func(*scan.Context)
	wg    sync.WaitGroup
}

type job struct {
	c      *scan.Context
	safeIP string
}

// QueueSize is how many bans may wait for a worker before Submit blocks.
const QueueSize = 256

func BuildActions(defs map[string]*config.ActionConfig, do bool) *Actions {
	return &Actions{defs: defs, doBans: do}
}

// Start launches n workers that run queued bans. After each ban the worker
// passes the context to done, which must finish the handler chain (schedule
// the unban, log, count). done may be called from several goroutines at once.
func (a *Actions) Start(n int, done func(*scan.Context)) {
	if n < 1 {
		n = 1
	}
	a.done = done
	a.queue = make(chan job, QueueSize)
	for i := 0; i < n; i++ {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			for j := range a.queue {
				a.run(j.c, j.safeIP)
				a.done(j.c)
			}
		}()
	}
}

// Close stops accepting bans and waits for the queued ones to run and finish.
func (a *Actions) Close() {
	if a.queue == nil {
		return
	}
	close(a.queue)
	a.wg.Wait()
	a.queue = nil
}

// Submit is Handle for the main loop. It returns true if the ban was queued,
// in which case the context belongs to the worker, which hands it to the done
// func given to Start: the caller must not touch it or finish the chain
// itself. Otherwise (no ban needed, rejected, dry run, or no workers
// started) the context has been fully handled here and the caller carries on.
func (a *Actions) Submit(c *scan.Context) bool {
	safeIP, ok := a.prepare(c)
	if !ok {
		return false
	}
	if a.queue == nil {
		a.run(c, safeIP)
		return false
	}
	a.queue <- job{c, safeIP}
	return true
}

// Handle runs every action named on the context, synchronously. The rate
// limits apply once per ban, not once per action, so a scan with several
// actions runs them all.
func (a *Actions) Handle(c *scan.Context) {
	if safeIP, ok := a.prepare(c); ok {
		a.run(c, safeIP)
	}
}

// prepare validates the ban and applies the rate limits. It returns true
// when the ban commands need running. The IP's cooldown is reserved here,
// so lines arriving while a ban is queued do not queue it again.
func (a *Actions) prepare(c *scan.Context) (string, bool) {
	if !c.OK() || !a.doBans {
		return "", false
	}

	if len(c.Actions) == 0 {
		c.Err("no action to be done")
		return "", false
	}

	safeIP := sanitize.IP(c.IP)
	if safeIP == "" {
		c.Err(fmt.Sprintf("invalid or dangerous IP address: %s", c.IP))
		return "", false
	}

	if c.DryRun {
		c.Actioned = true
		return "", false
	}

	if !ipCooldown.Allow(safeIP) {
		c.Err(fmt.Sprintf("IP %s already actioned recently, skipping", safeIP))
		return "", false
	}

	if !globalLimiter.Allow() {
		c.Err(fmt.Sprintf("global rate limit exceeded, action dropped for IP %s", safeIP))
		return "", false
	}

	ipCooldown.Record(safeIP)
	return safeIP, true
}

// run executes the ban commands. If none succeed the cooldown reserved by
// prepare is released, so a later hit can try again.
func (a *Actions) run(c *scan.Context, safeIP string) {
	var failed []string
	for _, name := range c.Actions {
		def, ok := a.defs[name]
		if !ok {
			failed = append(failed, name+": not defined")
			continue
		}
		if err := Command(def.Ban, name, safeIP, c).Run(); err != nil {
			failed = append(failed, name+": "+err.Error())
			continue
		}
		c.Actioned = true
	}

	if !c.Actioned {
		ipCooldown.Forget(safeIP)
	}

	if len(failed) > 0 {
		if c.Actioned {
			log.Printf("some actions failed for %s: %s", safeIP, strings.Join(failed, "; "))
		} else {
			c.Err("action failed: " + strings.Join(failed, "; "))
		}
	}
}

// Setup runs the setup command of each named action, once.
func (a *Actions) Setup(names []string) {
	seen := map[string]bool{}
	for _, name := range names {
		def, ok := a.defs[name]
		if !ok || seen[name] || def.Setup == "" {
			continue
		}
		seen[name] = true
		log.Printf("running setup for action %s", name)
		cmd := exec.Command("/bin/bash", "-c", def.Setup)
		cmd.Env = os.Environ()
		if out, err := cmd.CombinedOutput(); err != nil {
			log.Printf("WARNING: setup for action %s failed: %s: %s", name, err, strings.TrimSpace(string(out)))
		}
	}
}

// Expand replaces the placeholders in an action command. ip must already be
// sanitized. The log line is deliberately not available as a placeholder,
// since it is attacker controlled; use $SB_LINE instead.
func Expand(command, ip string, c *scan.Context) string {
	banFor := config.Duration{D: c.BanFor, Forever: c.BanForever, Set: true}.String()
	return strings.NewReplacer(
		"{ip}", ip,
		"{scan}", c.Scan,
		"{ban_for}", banFor,
		"{source}", c.Filename,
	).Replace(command)
}

// Command builds the bash command for an action, with SB_* environment
// variables describing the ban.
func Command(command, name, ip string, c *scan.Context) *exec.Cmd {
	cmd := exec.Command("/bin/bash", "-c", Expand(command, ip, c))
	cmd.Env = append(os.Environ(),
		"SB_IP="+ip,
		"SB_SCAN="+c.Scan,
		"SB_ACTION="+name,
		"SB_BAN_FOR="+config.Duration{D: c.BanFor, Forever: c.BanForever, Set: true}.String(),
		"SB_FILENAME="+sanitize.EnvVar(c.Filename),
		"SB_LINE="+sanitize.EnvVar(c.Line),
	)
	return cmd
}
