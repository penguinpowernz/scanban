package unban

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/penguinpowernz/scanban/pkg/actions"
	"github.com/penguinpowernz/scanban/pkg/config"
	"github.com/penguinpowernz/scanban/pkg/sanitize"
	"github.com/penguinpowernz/scanban/pkg/scan"
)

// NewList opens the unban list, creating it if needed. defs are the
// configured actions, used to find each action's unban command.
func NewList(fn string, do bool, defs map[string]*config.ActionConfig) (*List, error) {
	data, err := os.ReadFile(fn)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return nil, err
	}

	list := &List{fn: fn, mu: new(sync.RWMutex), doUnbans: do, defs: defs}
	if len(data) > 0 {
		if _, err := toml.Decode(string(data), list); err != nil {
			return nil, err
		}
	}

	list.execute = func(entry UnbanEntry) bool {
		cmd := entry.Cmd()
		if cmd == nil {
			log.Printf("skipping unban for invalid IP %q", entry.IP)
			return true // remove the entry — it can never be executed safely
		}
		if err := cmd.Run(); err != nil {
			log.Printf("failed to unban %s: %s", entry.IP, err)
			return false
		}
		return true
	}

	return list, nil
}

type List struct {
	mu       *sync.RWMutex
	fn       string
	doUnbans bool
	defs     map[string]*config.ActionConfig
	execute  func(entry UnbanEntry) bool

	Entries []UnbanEntry `json:"entries"`
}

type UnbanEntry struct {
	Action  string    `toml:"action"`            // action name; a command in v3 lists
	Command string    `toml:"command,omitempty"` // unban command, {ip} still to be replaced
	IP      string    `toml:"ip"`
	After   time.Time `toml:"after"`
	Lines   []string  `toml:"lines,omitempty"` // log lines that caused the ban
}

func (entry *UnbanEntry) Cmd() *exec.Cmd {
	safeIP := sanitize.IP(entry.IP)
	if safeIP == "" {
		return nil
	}
	command := entry.Command
	if command == "" {
		command = entry.Action // v3 entries stored the command in action
	}
	command = strings.ReplaceAll(command, "{ip}", safeIP)
	command = strings.ReplaceAll(command, "$ip", safeIP)
	cmd := exec.Command("/bin/bash", "-c", command)
	cmd.Env = append(os.Environ(),
		"SB_IP="+safeIP,
		"SB_UNBANTIME="+fmt.Sprintf("%d", entry.After.Unix()),
		"SB_ACTION="+entry.Action,
	)
	return cmd
}

func (list *List) unban() {
	list.mu.Lock()
	now := time.Now()
	for i := len(list.Entries) - 1; i >= 0; i-- {
		entry := list.Entries[i]
		if now.After(entry.After) {
			log.Printf("Unbanning %s with action %s", entry.IP, entry.Action)
			if list.execute(entry) {
				list.Entries = append(list.Entries[:i], list.Entries[i+1:]...)
			}
		}
	}
	list.mu.Unlock()
}

func (list *List) Handle(c *scan.Context) {
	if !c.OK() {
		return
	}

	if !list.doUnbans || c.BanForever || !c.Actioned {
		return
	}

	safeIP := sanitize.IP(c.IP)
	if safeIP == "" {
		return
	}

	lines := evidence(c)
	var entries []UnbanEntry
	after := c.ReleaseTime()
	for _, name := range c.Actions {
		def, ok := list.defs[name]
		if !ok || def.Unban == "" {
			continue
		}
		entries = append(entries, UnbanEntry{
			Action:  name,
			Command: actions.Expand(def.Unban, "{ip}", c),
			IP:      safeIP,
			After:   after,
			Lines:   lines,
		})
	}
	if len(entries) == 0 {
		return
	}

	if !c.DryRun {
		list.mu.Lock()
		list.Entries = append(list.Entries, entries...)
		err := list.saveUnlocked()
		list.mu.Unlock()
		if err != nil {
			log.Printf("failed to save unban list: %s", err)
		}
	}

	c.UnbanScheduled = true
	c.UnbanAt = after
}

// save acquires the lock and writes the list to disk.
func (list *List) save() error {
	list.mu.Lock()
	defer list.mu.Unlock()
	return list.saveUnlocked()
}

// saveUnlocked writes the list to disk. Caller must hold list.mu.
func (list *List) saveUnlocked() error {
	f, err := os.Create(list.fn)
	if err != nil {
		return err
	}
	defer f.Close()

	if err = toml.NewEncoder(f).Encode(list); err != nil {
		return err
	}

	// protect it from external modification
	return f.Chmod(fs.FileMode(0o600))
}

const (
	maxLines   = 5
	maxLineLen = 500
)

// evidence returns the sanitized, capped log lines behind the ban.
func evidence(c *scan.Context) []string {
	src := c.Evidence
	if len(src) == 0 && c.Line != "" {
		src = []string{c.Line}
	}
	if len(src) > maxLines {
		src = src[len(src)-maxLines:]
	}
	var out []string
	for _, l := range src {
		if l = sanitize.Line(l, maxLineLen); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// Release ends the bans on ip now: it runs each entry's unban command and
// drops the entries that succeeded, then saves the list. It returns how many
// entries were released and the first failure, if any.
func (list *List) Release(ip string) (int, error) {
	list.mu.Lock()
	defer list.mu.Unlock()
	var kept []UnbanEntry
	var firstErr error
	n := 0
	for _, e := range list.Entries {
		if e.IP != ip {
			kept = append(kept, e)
			continue
		}
		if list.execute(e) {
			n++
			continue
		}
		if firstErr == nil {
			firstErr = fmt.Errorf("unban command for %s (%s) failed", e.IP, e.Action)
		}
		kept = append(kept, e)
	}
	list.Entries = kept
	if n > 0 {
		if err := list.saveUnlocked(); err != nil {
			return n, err
		}
	}
	return n, firstErr
}
