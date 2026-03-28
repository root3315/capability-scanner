#!/usr/bin/env python3
"""
Linux Capability Scanner - Scans capabilities on processes and files
"""

import json
import os
import sys
import argparse
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple


CAPABILITY_NAMES = {
    0: "CAP_CHOWN",
    1: "CAP_DAC_OVERRIDE",
    2: "CAP_DAC_READ_SEARCH",
    3: "CAP_FOWNER",
    4: "CAP_FSETID",
    5: "CAP_KILL",
    6: "CAP_SETGID",
    7: "CAP_SETUID",
    8: "CAP_SETPCAP",
    9: "CAP_LINUX_IMMUTABLE",
    10: "CAP_NET_BIND_SERVICE",
    11: "CAP_NET_BROADCAST",
    12: "CAP_NET_ADMIN",
    13: "CAP_NET_RAW",
    14: "CAP_IPC_LOCK",
    15: "CAP_IPC_OWNER",
    16: "CAP_SYS_MODULE",
    17: "CAP_SYS_RAWIO",
    18: "CAP_SYS_CHROOT",
    19: "CAP_SYS_PTRACE",
    20: "CAP_SYS_PACCT",
    21: "CAP_SYS_ADMIN",
    22: "CAP_SYS_BOOT",
    23: "CAP_SYS_NICE",
    24: "CAP_SYS_RESOURCE",
    25: "CAP_SYS_TIME",
    26: "CAP_SYS_TTY_CONFIG",
    27: "CAP_MKNOD",
    28: "CAP_LEASE",
    29: "CAP_AUDIT_WRITE",
    30: "CAP_AUDIT_CONTROL",
    31: "CAP_SETFCAP",
    32: "CAP_MAC_OVERRIDE",
    33: "CAP_MAC_ADMIN",
    34: "CAP_SYSLOG",
    35: "CAP_WAKE_ALARM",
    36: "CAP_BLOCK_SUSPEND",
    37: "CAP_AUDIT_READ",
    38: "CAP_PERFMON",
    39: "CAP_BPF",
    40: "CAP_CHECKPOINT_RESTORE",
}


def parse_cap_value(cap_value: str) -> List[str]:
    """Parse a hex capability value into list of capability names."""
    try:
        cap_int = int(cap_value, 16)
    except ValueError:
        return []
    
    capabilities = []
    for bit in range(41):
        if cap_int & (1 << bit):
            capabilities.append(CAPABILITY_NAMES.get(bit, f"CAP_UNKNOWN_{bit}"))
    return capabilities


def get_process_capabilities(pid: int) -> Dict[str, List[str]]:
    """Read capabilities for a specific process from /proc."""
    caps = {"effective": [], "permitted": [], "inheritable": [], "bounding": []}
    
    status_path = Path(f"/proc/{pid}/status")
    if not status_path.exists():
        return caps
    
    try:
        with open(status_path, "r") as f:
            for line in f:
                if line.startswith("Cap"):
                    parts = line.strip().split(":")
                    if len(parts) != 2:
                        continue
                    cap_type = parts[0].replace("Cap", "").lower()
                    cap_value = parts[1].strip()
                    
                    if cap_type == "eff":
                        caps["effective"] = parse_cap_value(cap_value)
                    elif cap_type == "prm":
                        caps["permitted"] = parse_cap_value(cap_value)
                    elif cap_type == "inh":
                        caps["inheritable"] = parse_cap_value(cap_value)
                    elif cap_type == "bnd":
                        caps["bounding"] = parse_cap_value(cap_value)
    except (IOError, PermissionError):
        pass
    
    return caps


def get_process_name(pid: int) -> str:
    """Get the process name from /proc."""
    try:
        with open(f"/proc/{pid}/comm", "r") as f:
            return f.read().strip()
    except (IOError, PermissionError):
        return "unknown"


def get_process_cmdline(pid: int) -> str:
    """Get the full command line for a process."""
    try:
        with open(f"/proc/{pid}/cmdline", "r") as f:
            cmdline = f.read().replace("\x00", " ").strip()
            return cmdline if cmdline else get_process_name(pid)
    except (IOError, PermissionError):
        return get_process_name(pid)


def scan_processes(min_caps: int = 0) -> List[Dict]:
    """Scan all processes and return those with capabilities."""
    results = []
    
    proc_dir = Path("/proc")
    if not proc_dir.exists():
        return results
    
    for entry in proc_dir.iterdir():
        if not entry.name.isdigit():
            continue
        
        pid = int(entry.name)
        caps = get_process_capabilities(pid)
        
        total_caps = len(set(
            caps["effective"] + caps["permitted"] + 
            caps["inheritable"] + caps["bounding"]
        ))
        
        if total_caps >= min_caps:
            results.append({
                "pid": pid,
                "name": get_process_name(pid),
                "cmdline": get_process_cmdline(pid),
                "capabilities": caps,
                "cap_count": total_caps
            })
    
    return sorted(results, key=lambda x: x["cap_count"], reverse=True)


def scan_file_capabilities(filepath: str) -> Dict[str, List[str]]:
    """Get capabilities for a specific file using getcap."""
    try:
        result = subprocess.run(
            ["getcap", filepath],
            capture_output=True,
            text=True,
            timeout=10
        )
        
        if result.returncode != 0 or not result.stdout:
            return {}
        
        output = result.stdout.strip()
        if not output or "= " not in output:
            return {}
        
        caps_str = output.split("= ")[-1]
        cap_list = [c.strip() for c in caps_str.split(",")]
        return {"file_caps": cap_list}
    except (subprocess.TimeoutExpired, FileNotFoundError, Exception):
        return {}


def scan_directory_for_caps(directory: str, recursive: bool = True) -> List[Dict]:
    """Scan a directory for files with capabilities."""
    results = []
    search_paths = []
    
    if recursive:
        for root, dirs, files in os.walk(directory):
            for filename in files:
                filepath = os.path.join(root, filename)
                search_paths.append(filepath)
    else:
        try:
            for entry in os.listdir(directory):
                filepath = os.path.join(directory, entry)
                if os.path.isfile(filepath):
                    search_paths.append(filepath)
        except PermissionError:
            pass
    
    for filepath in search_paths:
        caps = scan_file_capabilities(filepath)
        if caps.get("file_caps"):
            results.append({
                "path": filepath,
                "capabilities": caps["file_caps"]
            })
    
    return results


def scan_common_binary_paths() -> List[Dict]:
    """Scan common binary directories for files with capabilities."""
    common_paths = [
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
    ]
    
    results = []
    for path in common_paths:
        if os.path.isdir(path):
            results.extend(scan_directory_for_caps(path, recursive=False))
    
    return results


def format_process_output(proc: Dict, verbose: bool = False) -> str:
    """Format process capability info for output."""
    lines = []
    header = f"PID {proc['pid']} ({proc['name']})"
    lines.append("=" * len(header))
    lines.append(header)
    lines.append("=" * len(header))
    
    if verbose:
        lines.append(f"Command: {proc['cmdline']}")
    
    cap_types = [
        ("Effective", proc["capabilities"]["effective"]),
        ("Permitted", proc["capabilities"]["permitted"]),
        ("Inheritable", proc["capabilities"]["inheritable"]),
        ("Bounding", proc["capabilities"]["bounding"]),
    ]
    
    for cap_type, cap_list in cap_types:
        if cap_list:
            lines.append(f"  {cap_type}: {', '.join(cap_list)}")
    
    if not any(cap_list for _, cap_list in cap_types):
        lines.append("  (no capabilities)")
    
    return "\n".join(lines)


def format_file_output(file_info: Dict) -> str:
    """Format file capability info for output."""
    lines = []
    header = f"File: {file_info['path']}"
    lines.append(header)
    lines.append("-" * len(header))
    lines.append(f"  Capabilities: {', '.join(file_info['capabilities'])}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Scan Linux capabilities on processes and files"
    )
    parser.add_argument(
        "-p", "--processes",
        action="store_true",
        help="Scan processes for capabilities"
    )
    parser.add_argument(
        "-f", "--files",
        action="store_true",
        help="Scan files for capabilities"
    )
    parser.add_argument(
        "-d", "--directory",
        type=str,
        help="Directory to scan for file capabilities"
    )
    parser.add_argument(
        "-r", "--recursive",
        action="store_true",
        help="Recursively scan directory"
    )
    parser.add_argument(
        "-c", "--common",
        action="store_true",
        help="Scan common binary paths"
    )
    parser.add_argument(
        "-m", "--min-caps",
        type=int,
        default=0,
        help="Minimum number of capabilities to show (processes)"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show verbose output"
    )
    parser.add_argument(
        "--pid",
        type=int,
        help="Scan specific PID only"
    )
    parser.add_argument(
        "-o", "--output",
        type=str,
        choices=["text", "json"],
        default="text",
        help="Output format (text or json)"
    )

    args = parser.parse_args()

    if not any([args.processes, args.files, args.directory, args.common, args.pid]):
        args.processes = True
        args.common = True

    results = {
        "processes": [],
        "files": [],
        "common_binaries": []
    }

    if args.processes or args.pid:
        if args.pid:
            caps = get_process_capabilities(args.pid)
            if any(caps.values()):
                results["processes"].append({
                    "pid": args.pid,
                    "name": get_process_name(args.pid),
                    "cmdline": get_process_cmdline(args.pid),
                    "capabilities": caps,
                    "cap_count": sum(len(v) for v in caps.values())
                })
        else:
            results["processes"] = scan_processes(args.min_caps)

    if args.files or args.directory:
        if args.directory:
            results["files"] = scan_directory_for_caps(args.directory, args.recursive)

    if args.common:
        results["common_binaries"] = scan_common_binary_paths()

    if args.output == "json":
        print(json.dumps(results, indent=2))
    else:
        if args.processes or args.pid:
            print("\n[PROCESS CAPABILITIES]")
            print("=" * 50)

            if results["processes"]:
                for proc in results["processes"]:
                    print(format_process_output(proc, args.verbose))
                    print()
            elif args.pid:
                print(f"No capabilities found for PID {args.pid}")
            else:
                print("No processes with capabilities found")

        if args.files or args.directory:
            print("\n[FILE CAPABILITIES]")
            print("=" * 50)

            if results["files"]:
                for file_info in results["files"]:
                    print(format_file_output(file_info))
                    print()
            elif args.directory:
                print(f"No files with capabilities found in {args.directory}")

        if args.common:
            print("\n[COMMON BINARY PATHS]")
            print("=" * 50)

            if results["common_binaries"]:
                for file_info in results["common_binaries"]:
                    print(format_file_output(file_info))
                    print()
            else:
                print("No files with capabilities found in common paths")

        print("\n[SCAN COMPLETE]")


if __name__ == "__main__":
    main()
