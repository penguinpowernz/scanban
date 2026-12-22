# scanban

A lightweight, fast alternative to fail2ban written in Go.

Scanban monitors system logs for patterns that indicate malicious activity (brute force attempts, exploit scanning, etc.), extracts offending IP addresses and automatically bans them for a configurable period of time. It works by tailing log files and Docker container logs in real-time, matching lines against regular expression patterns, and executing custom actions (fully configurable, typically iptables or ipset commands) to block attackers.

With the correct config you can block attackers during recon, before an attack even takes place by
assuming that if they are scanning for one exploit, they may scan for others.

## Features

- **Easy configuration** - Simple TOML format with sensible defaults
- **Regular expression based matching** - Flexible pattern matching for any log format
- **Multiple log sources** - Tail files and Docker container logs simultaneously
- **Handles log rotation** - Follows rotated files, including logrotate's `copytruncate`
- **Built-in presets** - Protect sshd, nginx, Rails or iptables tripwires with two lines of config
- **Time-based banning** - Automatically ban and unban IPs after a specified duration
- **Customizable actions** - Execute any shell command for ban/unban operations
- **Threshold support** - Require several offenses within a time window before banning
- **Ignore lists** - Never ban specific IPs or subnets (IPv4 and IPv6)
- **Dry run mode** - Test your configuration without taking any action
- **Drop-in configuration** - Modular config files in `/etc/scanban.d/`, managed with the `scanban-tui` admin tool
- **Works great with ipset** - Efficient IP blocking for high-volume scenarios
- **Security hardened** - Built-in protection against log injection attacks and rate limiting to prevent resource exhaustion

## Quickstart

### Test Against a Log File

Before running scanban as a daemon, test your configuration against existing logs:

```bash
# Dry run against a specific log file
scanban -n -f /var/log/auth.log -c /etc/scanban.toml

# Scan entire file (not just new lines) with verbose output
scanban -n -a -v -f /var/log/auth.log

# Test from stdin
cat /var/log/auth.log | scanban -n -f -
```

The dry run mode (`-n`) shows what would be banned without actually executing any actions.

### Setup as Systemd Daemon (Debian Package)

If you installed scanban from the Debian package:

1. **Configure scanban** - Edit `/etc/scanban.toml` and the drop-ins in `/etc/scanban.d/` to choose your scans and actions (see Configuration section below)

2. **Set secure permissions** - The config file contains shell commands that will be executed so ensure only root has access:
   ```bash
   sudo chmod 600 /etc/scanban.toml
   sudo chown root:root /etc/scanban.toml
   ```

3. **Enable and start the service**:
   ```bash
   sudo systemctl enable scanban
   sudo systemctl start scanban
   ```

4. **Check the status**:
   ```bash
   sudo systemctl status scanban
   ```

5. **View logs**:
   ```bash
   sudo journalctl -u scanban -f
   ```

In daemon mode, scanban continuously tails the configured log files and takes action in real-time as malicious activity is detected.

A few details of how it reads logs:

- **Rotation:** a rotated file (new inode) is reopened, and a file truncated in place by logrotate's `copytruncate` is read again from the start.
- **Long lines:** lines over 1 MiB are cut to 1 MiB and a warning is logged, so one huge line can't stop a scan or use unbounded memory.
- **Slow actions:** ban commands run on a small pool of workers (up to 4 at once), so a slow firewall command or webhook doesn't pause reading of the other logs.

## Command Line Options

```
$ scanban -h
Usage of scanban:
  -a    scan the entirety of the file, not just new lines
  -c string
        config file (default "/etc/scanban.toml")
  -d string
        drop-in directory (default from config, or /etc/scanban.d)
  -f string
        specific file to scan
  -n    dry run (show what would happen without taking action)
  -s string
        state file path for metrics (default "/var/run/scanban.state")
  -t    test complete merged config
  -u string
        unban list file (default from config, or /var/lib/scanban/unbanlist.toml)
  -v    verbose output
  -x    dump complete merged config
  -iptables
        print the iptables rules the config needs, then exit
```

**Common usage patterns:**

- **Daemon mode**: `scanban` (uses config file to tail configured logs)
- **Test configuration**: `scanban -n -a -v` (dry run against all configured files)
- **Scan specific file**: `scanban -n -f /var/log/auth.log`
- **Scan from stdin**: `cat /var/log/auth.log | scanban -n -f -`
- **Firewall rules**: `scanban --iptables` (prints the `scanban` chain, the INPUT jump, ignore-list RETURNs and a DROP per ipset; every rule is commented "scanban")
- **Debug config**: `scanban -x` (dump merged configuration)

### Admin TUI

`scanban-tui` is an interactive tool for managing the drop-ins in `/etc/scanban.d/`. It must be run as root.

```
sudo scanban-tui [-c /etc/scanban.toml] [-d /etc/scanban.d] [-s scanban] [-u unbanlist.toml] [-S /var/run/scanban.state]
```

It lists every drop-in file and the scans each one defines, and lets whole files be enabled or disabled. A disabled file is renamed to `name.toml.disabled`, so scanban skips it and its contents are left untouched. After each change the merged config is checked the same way `scanban -t` checks it, and any errors are shown. Press `r` to restart the service so the changes take effect; it won't restart while the config has errors.

It has four views, switched with `tab`/`shift+tab` or `1`-`4`: **Drop-ins** (the files), **Scans** (every scan in every drop-in, with matches and bans from the daemon's state file; toggle one scan on its own), **Bans** (currently banned IPs and when they expire; `forever` bans aren't listed) and **Sources** (matches and bans per watched log). The header shows IPs banned now, bans ever and bans this session, or "stats unavailable" if the state file (`-S`) is missing. The unban list is `-u`, defaulting to `daemon.unban_list`.

Keys: `↑`/`↓` or `j`/`k` move, `space` toggles, `e` enables, `d` disables, `E` (or `enter` on the Scans view) edits a scan, `n` adds a scan to an existing or new drop-in file, `r` restarts the service, `R` rereads everything, `q` quits. In the scan form, `tab`/`shift+tab` move between fields, `ctrl+s` saves, `esc` cancels; `watch`, `action` and `ignore` are comma separated, `match` and `contains` are separated by `;;`.

## Configuration

The main config file is `/etc/scanban.toml`. Files ending in `.toml` in `/etc/scanban.d/` are merged into it in name order, so each scan can live in its own drop-in file.

**Security note:** config files contain shell commands that run as root. Keep them `chmod 600` and `chown root:root`.

Check a config with `scanban -t`, which lists every enabled scan with its settings resolved, or `scanban -x` to dump the complete merged config. Mistakes (unknown keys, bad regexes, missing actions, durations without a unit) are all reported together, with the name of the scan they're in.

A config has four parts:

| Section | What it's for |
|---|---|
| `[defaults]` | Settings every scan inherits |
| `[actions.<name>]` | Ban/unban shell commands |
| `[scans.<name>]` | What log to watch, what to look for, and what to do |
| `[daemon]` | Runtime settings |

The smallest useful config is:

```toml
[actions.ipset]
setup = "ipset create -exist scanban hash:ip"
ban   = "ipset add -exist scanban {ip}"
unban = "ipset del -exist scanban {ip}"

[scans.sshd]
preset = "sshd"
```

### Defaults

```toml
[defaults]
ban_for  = "24h"     # how long a ban lasts: "30m", "24h", "7d", "2w" or "forever"
max_hits = 1         # hits needed to trigger a ban...
within   = "10m"     # ...inside this window. Older hits are forgotten. "forever" keeps them
action   = "ipset"   # an action name, or a list: ["ipset", "slack"]
ignore   = ["127.0.0.1", "::1", "192.168.0.0/16"]   # IPs and CIDR ranges never banned
```

Everything here is optional. The built-in defaults are `ban_for = "24h"`, `max_hits = 1`, `within = "10m"` and `action = "ipset"`.

Durations must have a unit, so `ban_for = 24` is an error rather than a guess.

### Actions

An action is a pair of commands: one to ban and one to unban. A scan names an action, and the unban runs automatically when `ban_for` runs out. Commands are run with `bash -c`.

```toml
[actions.ipset]
setup = "ipset create -exist scanban hash:ip"   # optional, runs once at startup
ban   = "ipset add -exist scanban {ip}"
unban = "ipset del -exist scanban {ip}"

[actions.iptables]
ban   = "iptables -I INPUT -s {ip} -j DROP"
unban = "iptables -D INPUT -s {ip} -j DROP"

# no unban needed for a notification
[actions.slack]
ban = "/usr/local/bin/alert-slack.sh '{scan}: banned {ip} for {ban_for}'"
```

**Placeholders:**

| Placeholder | Replaced with |
| --- | --- |
| `{ip}` | The offending IP address (validated before use) |
| `{scan}` | The name of the scan that matched |
| `{ban_for}` | The ban duration, e.g. `24h` or `forever` |
| `{source}` | The log file or `docker://` container the line came from |

The log line isn't available as a placeholder, because it is written by the attacker and can't be quoted safely into a command. Use `$SB_LINE` instead.

**Environment variables:**

| Variable | Description |
| --- | --- |
| `SB_IP` | The offending IP address |
| `SB_SCAN` | Name of the scan that matched |
| `SB_ACTION` | Name of the action being run |
| `SB_BAN_FOR` | Ban duration, e.g. `24h` or `forever` |
| `SB_FILENAME` | Log file or container where the IP was found |
| `SB_LINE` | The log line that triggered the ban (control characters removed) |

### Scans

A scan brings together what to watch, what to look for, and what to do.

| Key | Description | Example |
|---|---|---|
| `preset` | Start from a built-in scan (see below) | `preset = "sshd"` |
| `watch` | Log files and Docker containers to watch | `watch = ["/var/log/auth.log", "docker://nginx"]` |
| `match` | Regexes to look for. Write `<ip>` where the address appears | `match = ['Failed password for .* from <ip>']` |
| `contains` | Plain text to look for, no regex needed | `contains = ["tripwire "]` |
| `ip_after` | For lines without `<ip>`: take the IP after this text | `ip_after = "SRC="` |
| `ban_for`, `max_hits`, `within`, `action` | Override the defaults | `ban_for = "7d"` |
| `ignore` | More IPs never to ban, added to `defaults.ignore` | `ignore = ["10.0.0.0/8"]` |
| `enabled` | Set to `false` to turn a scan off without deleting it | `enabled = false` |
| `desc` | A description, shown by `scanban -t` | `desc = "Rails probes"` |

A scan needs something to watch and something to look for, from its own settings or its preset.

**Finding the IP:** write `<ip>` in a `match` pattern where the address appears, and scanban captures it there (IPv4 or IPv6). Without `<ip>`, scanban uses the first valid IP in the line, or the first one after `ip_after` if it's set.

**Regexes in TOML:** use single quotes (`'\d+'`) so backslashes don't need escaping. In double quotes they must be doubled (`"\\d+"`).

**Examples:**

```toml
# a built-in preset, with one setting changed
[scans.sshd]
preset   = "sshd"
max_hits = 5

# a custom scan
[scans.myapp]
watch    = ["/var/log/myapp.log", "docker://myapp"]
match    = ['login failed for user \S+ from <ip>']
max_hits = 5
within   = "1h"
ban_for  = "7d"
action   = ["ipset", "slack"]

# plain text matching for iptables LOG rules
[scans.tripwire]
watch    = ["/var/log/kern.log"]
contains = ["tripwire "]
ip_after = "SRC="
ban_for  = "forever"
```

**Built-in presets:**

| Preset | Watches | Looks for |
|---|---|---|
| `sshd` | `/var/log/auth.log` | Invalid users, failed passwords, and scanners (bans after 3 hits) |
| `nginx-badbots` | `/var/log/nginx/access.log` | Requests for `.php`, `wp-admin`, `.env`, `.git` and other exploit paths |
| `rails-probes` | `/var/log/rails/production.log` | Requests a Rails app should never serve |
| `tripwire` | `/var/log/kern.log` | iptables LOG lines with the prefix `tripwire ` |

A scan's own `watch`, `max_hits` and so on replace the preset's. Setting `match` or `contains` replaces the preset's patterns completely.

When several scans watch the same log, it is only read once and each line goes to the first scan (by name) that matches.

### Daemon

```toml
[daemon]
include    = "/etc/scanban.d"                    # drop-in directory
unban_list = "/var/lib/scanban/unbanlist.toml"   # where scheduled unbans are kept
dry_run    = false
verbose    = false
do_bans    = true    # false: match and log, but don't run ban actions
do_unbans  = true    # false: never run scheduled unbans
```

Drop-in files can add `[actions.*]` and `[scans.*]` blocks and extend `defaults.ignore`. A scan or action with the same name as an earlier one replaces it. To disable a whole drop-in, rename it to end in `.toml.disabled`, or use `scanban-tui`.

### Upgrading from v3

The v3 format (`[rules.*]`, `[[files]]`, `bantime`, `ip_regex`, `whitelist`) is no longer read. scanban refuses to start with a v3 config and says so. To convert one:

| v3 | v4 |
|---|---|
| `[rules.x]` + `[[files]] rules = ["x"]` | one `[scans.x]` block with `watch = [...]` |
| `patterns = [...]` + `ip_regex = 'from (\d+...)'` | `match = ['... from <ip>']` |
| `bantime = 24` | `ban_for = "24h"` |
| `threshold = 3` | `max_hits = 3` (plus `within`) |
| `whitelist = [...]` | `[defaults] ignore = [...]` |
| `[actions] ipsetblock = "..."` + `ipsetunblock = "..."` | `[actions.ipset] ban = "..."`, `unban = "..."` |
| `$ip` | `{ip}` |
| top-level `dry_run`, `include`, ... | `[daemon]` section |

Scheduled unbans in an existing unban list still run.

## Example Output

When running in dry run mode, scanban shows what actions would be taken:

```
$ scanban -n -f ./auth2.log -c ./scanban.toml
2026/12/11 14:56:43 loading config
2026/12/11 14:56:43 opening unban list
2026/12/11 14:56:43 selecting scanner strategy
2026/12/11 14:56:43 building line handlers
2026/12/11 14:56:43 starting scanner loop
2026/12/11 14:56:43 actioned=true scan=sshd   source=./auth2.log  ip=216.144.248.30  actions=ipset  release=2026-12-12T14:56
2026/12/11 14:56:43 actioned=true scan=sshd   source=./auth2.log  ip=80.94.95.15     actions=ipset  release=2026-12-12T14:56
2026/12/11 14:56:43 10 lines scanned in 0.00 seconds
2026/12/11 14:56:43 9 actioned, 1 rejected
2026/12/11 14:56:43 shutting down
```

Each ban shows:
- **actioned**: whether the actions ran
- **scan**: the scan that matched
- **source**: log file or container
- **ip**: banned IP address
- **actions**: actions run
- **release**: when the IP will be unbanned, or `never`

## Complete Example Configuration

See [`usr/share/scanban/etc/scanban.toml`](usr/share/scanban/etc/scanban.toml) and the drop-ins next to it, or [`scanban.v4.example.toml`](scanban.v4.example.toml) for every option in one file.

## Security Features

Scanban includes several built-in security protections that go beyond traditional fail2ban deployments:

### Input Sanitization

All IP addresses and log data are validated and sanitized before being used in shell commands to prevent log injection attacks:

- **IP validation**: Only valid IPv4/IPv6 addresses are accepted; dangerous characters like `;`, `|`, `$()`, backticks are rejected
- **Environment variable sanitization**: Control characters (null bytes, newlines, etc.) are stripped from log lines before being passed to actions
- **Regex pattern validation**: Dangerous regex patterns that could cause ReDoS (Regular Expression Denial of Service) are detected and rejected at startup

This prevents attackers from crafting malicious log entries that could execute arbitrary commands:
```
# This malicious log entry would be blocked:
Feb  2 12:34:56 host sshd[1234]: Failed password for root from 192.168.1.1; rm -rf /
```

### Rate Limiting

Scanban protects itself from being weaponized as a DoS vector through hybrid rate limiting:

- **Global rate limit**: Maximum of 60 ban actions per minute (burst of 10) to prevent resource exhaustion
- **Per-IP cooldown**: Once an IP is banned, it cannot be re-banned for 1 hour (prevents wasted actions)
- **No configuration needed**: Sensible hardcoded defaults protect your system immediately

**Attack scenarios prevented:**
- **IP spam**: Attacker floods logs with 10,000 random IPs → Only first 10 banned immediately, then throttled to 60/min
- **Duplicate spam**: Same IP appears 10,000 times in logs → Banned once, remaining 9,999 ignored (no resource cost)
- **System stability**: Even under attack, scanban won't spawn thousands of iptables processes or crash from memory exhaustion

**Dry run exemption:** Rate limiting is automatically bypassed in dry run mode (`-n` flag) so you can see all potential bans when testing configurations.

## Metrics and Monitoring

Scanban automatically tracks comprehensive runtime statistics and writes them to a state file every 5 seconds. This provides real-time visibility into what's happening on your system.

### State File Location

By default, metrics are written to `/var/run/scanban.state` in YAML format. You can customize the location:

```bash
scanban -s /var/run/scanban.state      # Default
scanban -s /tmp/scanban-metrics.yaml   # Custom location (useful for non-root)
```

### Metrics Tracked

**Overall Statistics:**
- Total lines scanned and processing rate (lines/second)
- Total bans executed
- Unique IPs seen vs. banned
- Uptime

**Per-File Breakdown:**
- Lines, matches, bans, and errors for each log file/container
- Identify which logs are noisiest

**Per-Scan Effectiveness:**
- Matches and bans for each scan, by scan name (under the `rules` key)
- Tune your scans based on real data

**Action Execution:**
- Count of each action type executed
- Track notification delivery, firewall updates, etc.

**Error Categorization:**
- IPs on an ignore list (`whitelisted`)
- Invalid IPs caught by sanitization
- Rate limiting (cooldown vs. global)
- Threshold not met
- Failed actions

**Rate Limiting Stats:**
- How many IPs were blocked by per-IP cooldown
- How many actions were throttled by global rate limit
- Indicates if you're under attack

**Top Banned IPs:**
- Top 10 most frequently banned IPs
- Identify persistent attackers

### Example State File

```yaml
updated_at: 2026-02-02T15:30:45Z
uptime_seconds: 3600.5
lines_total: 45230
lines_per_second: 12.56
bans_total: 127
unique_ips_seen: 1523
unique_ips_banned: 89

files:
  /var/log/auth.log:
    lines: 30120
    matches: 95
    bans: 78
    errors: 2
  docker://nginx:
    lines: 15110
    matches: 49
    bans: 49
    errors: 0

rules:
  sshd:
    matches: 120
    bans: 102
  nginx-badbots:
    matches: 24
    bans: 24

actions:
  ipset: 115
  slack: 12

errors:
  whitelisted: 12
  invalid_ip: 0
  rate_limited_cooldown: 38
  rate_limited_global: 15
  threshold_not_met: 45
  no_match: 5432

rate_limiting:
  cooldown_blocked: 38
  global_blocked: 15

top_banned_ips:
  - ip: 192.168.1.100
    count: 5
  - ip: 10.0.0.50
    count: 3
```

### Monitoring Integration

The state file can be easily integrated with monitoring systems:

**Prometheus/Node Exporter:**
```bash
# Use a textfile collector to expose metrics
*/5 * * * * /usr/local/bin/scanban-to-prometheus.sh
```

**Grafana/InfluxDB:**
Parse the YAML and send metrics via HTTP API

**Simple monitoring:**
```bash
# Check if under attack (high rate limiting)
watch -n 5 'yq .rate_limiting.global_blocked /var/run/scanban.state'

# Monitor specific log file
yq '.files."/var/log/auth.log"' /var/run/scanban.state
```

## Why scanban instead of fail2ban?

Scanban was created as a modern alternative to fail2ban with these goals:

- **Simpler configuration** - one block per thing you protect, built-in presets, and durations with units, instead of separate jail, filter and action files
- **Single binary** - Easy deployment with no Python dependencies
- **Performance** - Go's efficiency handles high-volume logs well
- **Docker integration** - Native support for monitoring Docker container logs
- **Modern codebase** - Easier to modify and extend
- **Security hardened** - Built-in input sanitization and rate limiting (features not present in default fail2ban)

## Contributing

Issues and pull requests welcome at https://github.com/penguinpowernz/scanban

## Future Roadmap

- [x] IPv6 support
- [ ] TCP/Unix socket for external ban tools (BYO firewall integration)
- [ ] No-op action for monitoring without banning
- [ ] More comprehensive test coverage
- [x] add a drop in for protecting a ruby on rails app
- [x] add a drop in for blocking IPs based on tripwires
- [x] add a drop in for blocking IPs based on bad SSH login attempts
- [ ] properly handle reverse DNS/PTR records based IPs
- [x] protect against log injection attacks
- [x] rate limit action execution
- [x] run ban actions without blocking log reading
- [ ] count threshold windows by the log line's timestamp, not the time it's read