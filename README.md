# capability-scanner

Linux capability scanner for processes and files. I wrote this because I kept needing to check what capabilities various processes and binaries have on my systems, and doing it manually with `getcap` and digging through `/proc` was getting tedious.

## What it does

Scans for Linux capabilities in two places:

- **Processes** - reads from `/proc/[pid]/status` to show effective, permitted, inheritable, and bounding capabilities
- **Files** - uses `getcap` to find binaries with file capabilities set

## Quick start

```bash
python3 capability_scanner.py
```

Running without arguments scans both processes and common binary paths (`/usr/bin`, `/bin`, etc).

## Usage

```bash
# Scan everything (default)
python3 capability_scanner.py

# Only scan processes
python3 capability_scanner.py -p

# Only scan files in common paths
python3 capability_scanner.py -c

# Scan a specific directory
python3 capability_scanner.py -d /opt/myapp -r

# Scan a specific process by PID
python3 capability_scanner.py --pid 1234

# Only show processes with at least 3 capabilities
python3 capability_scanner.py -p -m 3

# Verbose output (shows command lines)
python3 capability_scanner.py -v
```

## Options

| Flag | Description |
|------|-------------|
| `-p, --processes` | Scan running processes |
| `-f, --files` | Scan files (requires -d or uses common paths) |
| `-d, --directory PATH` | Directory to scan for file capabilities |
| `-r, --recursive` | Recursively scan directory |
| `-c, --common` | Scan common binary paths |
| `-m, --min-caps N` | Minimum capability count to display |
| `-v, --verbose` | Show verbose output (command lines) |
| `--pid N` | Scan specific PID only |
| `-o, --output FORMAT` | Output format: `text` (default) or `json` |

## Output

Process output shows capabilities grouped by type:

```
PID 1 (systemd)
===============
Command: /sbin/init
  Effective: CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER
  Permitted: CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_SYS_ADMIN
  Bounding: CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_NET_ADMIN
```

File output shows the path and its capabilities:

```
File: /usr/bin/ping
-------------------
  Capabilities: cap_net_raw=ep
```

JSON output provides machine-readable results:

```bash
python3 capability_scanner.py -o json
```

Example JSON output structure:

```json
{
  "processes": [
    {
      "pid": 1,
      "name": "systemd",
      "cmdline": "/sbin/init",
      "capabilities": {
        "effective": ["CAP_CHOWN", "CAP_DAC_OVERRIDE"],
        "permitted": ["CAP_CHOWN", "CAP_SYS_ADMIN"],
        "inheritable": [],
        "bounding": ["CAP_CHOWN", "CAP_NET_ADMIN"]
      },
      "cap_count": 5
    }
  ],
  "files": [],
  "common_binaries": [
    {
      "path": "/usr/bin/ping",
      "capabilities": ["cap_net_raw=ep"]
    }
  ]
}
```

## Why I care about capabilities

Linux capabilities let you give processes specific privileges without full root. This is useful for:

- **Security auditing** - find processes with `CAP_SYS_ADMIN` or `CAP_NET_RAW`
- **Debugging** - figure out why a binary can bind to port 443 without root
- **Hardening** - identify binaries that might need capability restrictions

Common ones to watch:
- `CAP_NET_RAW` - raw sockets (ping, tcpdump)
- `CAP_NET_BIND_SERVICE` - bind to ports < 1024
- `CAP_SYS_ADMIN` - basically root, be careful
- `CAP_SYS_PTRACE` - debug other processes
- `CAP_CHOWN` - change file ownership

## Dependencies

Just Python 3.6+ and the `getcap` utility (usually in `libcap2-bin` on Debian/Ubuntu).

```bash
# Debian/Ubuntu
sudo apt install libcap2-bin

# RHEL/CentOS
sudo yum install libcap
```

## Notes

- You need to run as root (or with appropriate capabilities) to see all process capabilities
- Some processes might not show up if you don't have permission to read their `/proc` entries
- File scanning depends on `getcap` being available in PATH
