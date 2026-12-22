# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

scanban is a fail2ban alternative written in Go. It scans system logs (files and Docker containers) for patterns indicating malicious activity, extracts IP addresses, and executes ban/unban actions (typically iptables or ipset commands).

## Build and Development Commands

- **Build**: `make build` (builds `scanban` and `scanban-tui`) or `go build -o usr/bin/scanban ./cmd/scanban`
- **Run tests**: `go test ./...`
- **Run single test**: `go test -run TestName ./pkg/packagename`
- **Package**: `make pkg` (uses `ian pkg` tool)

## Testing and Debugging

- **Dry run mode**: `scanban -n -a` - shows what would happen without taking action
- **Test against specific file**: `scanban -n -f /var/log/auth.log`
- **Test with stdin**: `cat /var/log/auth.log | scanban -n -f -`
- **Dump merged config**: `scanban -x -c ./scanban.toml`
- **Test config validity**: `scanban -t -c ./scanban.toml`
- **Verbose output**: Add `-v` flag to any command

## Architecture

### Pipeline Architecture

scanban uses a **handler chain pattern** where each log line flows through multiple handlers in sequence (see the loop at the end of cmd/scanban/main.go):

1. `once.Handle()` - ensures each line is processed only once
2. `eng.Handle()` - runs line through rule engine to match patterns
   (it also rejects IPs on the scan's ignore list)
3. `thresholds.Handle()` - checks if IP has hit the scan max_hits times within its window
4. `actor.Handle()` - executes ban actions
5. `ublist.Handle()` - schedules unban actions
6. `logger.Handle()` - logs the action taken

Each handler receives a `scan.Context` (pkg/scan/ctx.go) which accumulates state as it passes through the pipeline. Handlers check `c.OK()` and return early if previous handlers set an error.

### Key Components

- **Scanner system** (pkg/scan/): Abstracts different input sources
  - File tailing (scan/tail.go, scan/file.go)
  - Docker container logs (scan/docker.go)
  - stdin (scan/stdin.go)
  - All scanners output to a unified channel of `scan.Context`

- **Rule engine** (pkg/rules/): one Rule per compiled scan
  - Patterns may contain `<ip>`, expanded to a named capture group; `contains` strings are QuoteMeta'd
  - Without `<ip>`, the first valid IP in the line (or after `ip_after`) is used
  - Sets Scan, Actions, BanFor, Threshold, Within on matched contexts

- **Threshold system** (pkg/threshold/): Sliding time window of hits per (scan, IP), with eviction

- **Actions** (pkg/actions/): Executes `[actions.*]` ban commands via `bash -c`
  - Placeholders `{ip}`, `{scan}`, `{ban_for}`, `{source}` (never the log line)
  - Environment variables: SB_IP, SB_SCAN, SB_ACTION, SB_BAN_FOR, SB_FILENAME, SB_LINE
  - Cooldown and global rate limit apply once per ban, then all of the scan's actions run

- **Firewall** (pkg/firewall/): `--iptables` prints static iptables rules implied by the config (chain, INPUT jump, ignore RETURNs, ipset DROPs), all commented "scanban", then exits

- **Admin TUI** (cmd/scanban-tui/, pkg/dropin/): Bubble Tea app, refuses to run unless euid is 0
  - Disables a drop-in by renaming `foo.toml` to `foo.toml.disabled` (MergeDropin only reads `*.toml`)
  - Rechecks the merged config after each toggle with `dropin.Check`; `r` runs `systemctl restart`
  - Views: Drop-ins, Scans (per-scan toggle via `SetScanEnabled`, stats from the state file), Bans (unban list grouped by IP), `u` ends the selected IP's ban now (`List.Release` runs its unban commands and drops the entries), Sources; `n`/`E` open a form editor (`SaveScan`, `dropin.Create`)
  - Pure logic (grouping, stat merging, form<->scan conversion) is in data.go; form.go has the tiny text input
  - Whitelist view (5) lists `[defaults] ignore` entries from the main config and drop-ins; `w` (also from Bans, prefilled with the selected IP) adds one, `x` removes one from `whitelist.toml`
  - `dropin.AddWhitelist` validates strictly (`NormalizeIgnore`), writes `whitelist.toml` atomically, rechecks the config and rolls back on a new error
  - Silences `log` output, since MergeDropin logs every file it merges
  - Dependencies are vendored; run `go mod vendor` after changing go.mod

- **Unban system** (pkg/unban/): Scheduled unbans in a TOML file
  - Entries store the action name and its unban command with `{ip}` still unexpanded
  - Old v3 entries (command stored in `action`, `$ip` placeholder) still run
  - Entries also keep `lines`: up to 5 sanitized log lines (<=500 chars) that caused the ban, taken from `scan.Context.Evidence` (filled by the threshold handler, else the matched line); optional, so old files load. The TUI Bans view shows them for the selected IP (lines.go), sanitizing again on display

### Configuration

- Main config: `/etc/scanban.toml` (or specify with `-c`)
- Drop-in configs: `/etc/scanban.d/*.toml` (or `-d`, or `daemon.include`)
- Unban list: `/var/lib/scanban/unbanlist.toml` (or `-u`, or `daemon.unban_list`)
- Annotated example of every option: `scanban.v4.example.toml`

Config structure (pkg/config/):
- `[defaults]` (ban_for, max_hits, within, action, ignore), `[actions.<name>]` (ban, unban, setup), `[scans.<name>]`, `[daemon]`
- Durations (`Duration` in types.go) must have a unit: "30m", "24h", "7d", "2w", "forever"
- Built-in presets live in presets.go
- `LoadFile` only decodes; call `MergeDropin` then `Compile`, which applies presets and defaults into `cfg.Compiled` and returns every error at once
- Unknown keys are errors; v3 keys get a specific "old format" message
- `cfg.Sources()` groups scans by watched source so each log is tailed once

### Important Patterns

- **TOML requires double escaping** in double-quoted regex: `"\\d+"` not `"\d+"`; single quotes avoid it
- Docker containers specified as: `"docker://container_name"` in a scan's `watch` list
- Ignore lists support CIDR notation and IPv6: `"192.168.1.0/24"`
- Context flows through handlers and accumulates state; handlers bail early if `!c.OK()`
