#!/usr/bin/env python3
"""
kill_chain_tracker.py — Purple Team Kill Chain Tracker

Track Red Team attacks and Blue Team detections across all 7 Kill Chain phases.
Identifies detection gaps and generates structured Markdown reports.

Usage:
  python kill_chain_tracker.py init --target raspberry-pi
  python kill_chain_tracker.py add --phase recon --red --note "nmap scan" --severity low
  python kill_chain_tracker.py add --phase recon --blue --note "no alert fired"
  python kill_chain_tracker.py status
  python kill_chain_tracker.py sync --host pi@192.168.1.x
  python kill_chain_tracker.py report --output report.md
"""

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone

PHASES = {
    "recon":    "Reconnaissance",
    "weapon":   "Weaponization",
    "delivery": "Delivery",
    "exploit":  "Exploitation",
    "install":  "Installation",
    "c2":       "Command & Control",
    "actions":  "Actions on Objectives",
}

RISK_MAP = {
    "recon":    "Attacker has visibility into exposed services and attack surface.",
    "weapon":   "Exploit or payload is prepared — attack is likely imminent.",
    "delivery": "Attacker has a vector to reach the target system.",
    "exploit":  "Code execution or privilege escalation attempted on target.",
    "install":  "Persistent access established — eviction becomes significantly harder.",
    "c2":       "Attacker has remote control — lateral movement is possible.",
    "actions":  "Attacker has achieved objectives — data loss or damage likely.",
}

DEFAULT_STATE_FILE = "incident.json"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_state() -> dict:
    return {
        "target": "unknown",
        "created": now_iso(),
        "phases": {p: {"red": [], "blue": []} for p in PHASES},
    }


def load_state(path: str) -> dict:
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return new_state()


def save_state(state: dict, path: str) -> None:
    with open(path, "w") as f:
        json.dump(state, f, indent=2)


# ── Commands ──────────────────────────────────────────────────────────────────

def cmd_init(args, state, path):
    state = new_state()
    state["target"] = args.target or "unknown"
    save_state(state, path)
    print(f"Incident initialized. Target: {state['target']}")


def cmd_add(args, state, path):
    phase = args.phase
    if phase not in PHASES:
        print(f"Unknown phase '{phase}'. Valid: {', '.join(PHASES)}")
        sys.exit(1)

    if not args.red and not args.blue:
        print("Specify --red (attack) or --blue (detection).")
        sys.exit(1)

    entry = {
        "ts": now_iso(),
        "note": args.note,
        "severity": args.severity,
    }

    if args.red:
        state["phases"][phase]["red"].append(entry)
        team = "Red"
    else:
        state["phases"][phase]["blue"].append(entry)
        team = "Blue"

    save_state(state, path)
    print(f"[{team}][{args.severity.upper()}] {PHASES[phase]}: {args.note}")


def cmd_status(args, state, path):
    target = state.get("target", "unknown")
    created = state.get("created", "")[:10]

    print(f"\n  Target : {target}")
    print(f"  Created: {created}\n")
    print(f"  {'Phase':<25} {'Red (Attack)':<8} {'Blue (Detect)':<8} {'Coverage'}")
    print("  " + "─" * 62)

    for phase_key, phase_name in PHASES.items():
        red = state["phases"][phase_key]["red"]
        blue = state["phases"][phase_key]["blue"]
        r = len(red)
        b = len(blue)

        r_str = f"{r} finding{'s' if r != 1 else ''}" if r else "—"
        b_str = f"{b} detection{'s' if b != 1 else ''}" if b else "—"

        if r > 0 and b == 0:
            status = "⚠  GAP"
        elif r > 0 and b > 0:
            status = "✓  Covered"
        elif r == 0 and b > 0:
            status = "?  FP check"
        else:
            status = "   —"

        print(f"  {phase_name:<25} {r_str:<15} {b_str:<15} {status}")

    print()

    gaps = [PHASES[p] for p in PHASES if state["phases"][p]["red"] and not state["phases"][p]["blue"]]
    if gaps:
        print(f"  ⚠  Detection gaps: {', '.join(gaps)}\n")


def cmd_report(args, state, path):
    target = state.get("target", "unknown")
    created = state.get("created", "")[:10]
    generated = now_iso()[:10]

    total_red = sum(len(state["phases"][p]["red"]) for p in PHASES)
    total_blue = sum(len(state["phases"][p]["blue"]) for p in PHASES)
    active_phases = [p for p in PHASES if state["phases"][p]["red"] or state["phases"][p]["blue"]]
    gaps = [p for p in PHASES if state["phases"][p]["red"] and not state["phases"][p]["blue"]]
    covered = [p for p in PHASES if state["phases"][p]["red"] and state["phases"][p]["blue"]]

    lines = [
        "# Kill Chain Incident Report",
        "",
        f"**Target:** {target}  ",
        f"**Created:** {created}  ",
        f"**Generated:** {generated}",
        "",
        "---",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Red Team Findings | {total_red} |",
        f"| Blue Team Detections | {total_blue} |",
        f"| Active Phases | {len(active_phases)} / {len(PHASES)} |",
        f"| Covered Phases | {len(covered)} |",
        f"| Detection Gaps | **{len(gaps)}** |",
        "",
        "---",
        "",
        "## Detailed Findings",
        "",
    ]

    for phase_key, phase_name in PHASES.items():
        red = state["phases"][phase_key]["red"]
        blue = state["phases"][phase_key]["blue"]
        if not red and not blue:
            continue

        lines.append(f"### {phase_name}")
        lines.append("")

        if red:
            lines.append("**Red Team — Attack**")
            for e in red:
                ts = e["ts"][:16].replace("T", " ")
                sev = e.get("severity", "medium").upper()
                lines.append(f"- `{ts}` `[{sev}]` {e['note']}")
            lines.append("")

        if blue:
            lines.append("**Blue Team — Detection**")
            for e in blue:
                ts = e["ts"][:16].replace("T", " ")
                sev = e.get("severity", "medium").upper()
                lines.append(f"- `{ts}` `[{sev}]` {e['note']}")
            lines.append("")

        if red and not blue:
            lines.append("> ⚠ **DETECTION GAP** — No Blue Team detection recorded for this phase.")
            lines.append("")

    lines += [
        "---",
        "",
        "## Risk Assessment",
        "",
    ]

    for phase_key, phase_name in PHASES.items():
        if not state["phases"][phase_key]["red"]:
            continue
        gap_tag = " `[DETECTION GAP]`" if phase_key in gaps else ""
        lines.append(f"- **{phase_name}**{gap_tag}: {RISK_MAP[phase_key]}")

    if not any(state["phases"][p]["red"] for p in PHASES):
        lines.append("_No Red Team activity recorded._")

    lines += [
        "",
        "---",
        "",
        "## Follow-up Checklist",
        "",
    ]

    for gap in gaps:
        lines.append(f"- [ ] Implement detection coverage for **{PHASES[gap]}** phase")
    for p in covered:
        lines.append(f"- [ ] Review and tune detection rules for **{PHASES[p]}**")
    if total_red == 0:
        lines.append("- [ ] Begin Red Team exercise — no attack findings recorded yet")
    lines.append("- [ ] Conduct after-action review with Red and Blue teams")
    lines.append("- [ ] Update threat model and detection rules based on identified gaps")
    lines.append("- [ ] Re-run exercise to validate newly added detections")

    report = "\n".join(lines)
    output_path = args.output

    with open(output_path, "w") as f:
        f.write(report)

    print(f"Report written to {output_path}")

    if getattr(args, "print_stdout", False):
        print("\n" + report)


def cmd_sync(args, state, path):
    remote = args.host
    remote_path = args.remote_path
    local_tmp = "/tmp/incident_remote_sync.json"

    print(f"Fetching {remote}:{remote_path} via SCP ...")
    result = subprocess.run(
        ["scp", f"{remote}:{remote_path}", local_tmp],
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        print(f"SCP failed:\n{result.stderr.strip()}")
        sys.exit(1)

    with open(local_tmp) as f:
        remote_state = json.load(f)

    merged = 0
    for phase_key in PHASES:
        for team in ("red", "blue"):
            remote_entries = remote_state["phases"].get(phase_key, {}).get(team, [])
            local_notes = {e["note"] for e in state["phases"][phase_key][team]}
            for entry in remote_entries:
                if entry["note"] not in local_notes:
                    state["phases"][phase_key][team].append(entry)
                    merged += 1

    save_state(state, path)
    os.remove(local_tmp)
    print(f"Sync complete — {merged} new entr{'ies' if merged != 1 else 'y'} merged.")


def cmd_reset(args, state, path):
    confirm = input("Reset incident? All data will be lost. [y/N] ")
    if confirm.strip().lower() == "y":
        save_state(new_state(), path)
        print("Incident reset.")
    else:
        print("Aborted.")


# ── CLI setup ─────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Purple Team Kill Chain Tracker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Phases: " + ", ".join(PHASES.keys()),
    )
    parser.add_argument(
        "--state",
        default=DEFAULT_STATE_FILE,
        help=f"Path to incident state file (default: {DEFAULT_STATE_FILE})",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser("init", help="Initialize a new incident")
    p_init.add_argument("--target", help="Target system name or IP")

    # add
    p_add = sub.add_parser("add", help="Add a finding to a kill chain phase")
    p_add.add_argument("--phase", required=True, choices=list(PHASES.keys()), metavar="PHASE")
    p_add.add_argument("--note", required=True, help="Finding description")
    p_add.add_argument(
        "--severity",
        choices=["low", "medium", "high", "critical"],
        default="medium",
    )
    team_group = p_add.add_mutually_exclusive_group(required=True)
    team_group.add_argument("--red", action="store_true", help="Red Team finding (attack)")
    team_group.add_argument("--blue", action="store_true", help="Blue Team finding (detection)")

    # status
    sub.add_parser("status", help="Show live coverage matrix")

    # report
    p_report = sub.add_parser("report", help="Generate Markdown report")
    p_report.add_argument("--output", default="report.md", help="Output file path")
    p_report.add_argument("--print", dest="print_stdout", action="store_true", help="Also print to stdout")

    # sync
    p_sync = sub.add_parser("sync", help="Fetch and merge state from remote machine via SCP")
    p_sync.add_argument("--host", required=True, help="Remote host, e.g. pi@192.168.1.10")
    p_sync.add_argument("--remote-path", default="incident.json", help="Remote state file path")

    # reset
    sub.add_parser("reset", help="Reset current incident (clears all data)")

    args = parser.parse_args()
    state = load_state(args.state)

    dispatch = {
        "init":   cmd_init,
        "add":    cmd_add,
        "status": cmd_status,
        "report": cmd_report,
        "sync":   cmd_sync,
        "reset":  cmd_reset,
    }
    dispatch[args.command](args, state, args.state)


if __name__ == "__main__":
    main()
