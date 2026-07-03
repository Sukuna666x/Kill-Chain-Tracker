# kill-chain-tracker

Purple Team Kill Chain Tracker — track Red Team attacks and Blue Team detections across all 7 Kill Chain phases. Identifies detection gaps and generates structured Markdown reports.

Designed for exercises where the **Pi is the target**: run the tool on your main machine (Red Team) and on the Pi (Blue Team), then sync and report.

---

## Kill Chain Phases

| Short Name | Full Name |
|---|---|
| `recon` | Reconnaissance |
| `weapon` | Weaponization |
| `delivery` | Delivery |
| `exploit` | Exploitation |
| `install` | Installation |
| `c2` | Command & Control |
| `actions` | Actions on Objectives |

---

## Quickstart

### 1. Initialize an incident

```bash
python kill_chain_tracker.py init --target raspberry-pi
```

### 2. Add Red Team findings (your machine)

```bash
python kill_chain_tracker.py add --phase recon --red --note "nmap -sV scan, Port 22/80 open" --severity low
python kill_chain_tracker.py add --phase exploit --red --note "SSH brute force attempt via hydra" --severity high
```

### 3. Add Blue Team detections (on the Pi)

```bash
python kill_chain_tracker.py add --phase recon --blue --note "no Firewall alert triggered" --severity medium
python kill_chain_tracker.py add --phase exploit --blue --note "fail2ban blocked after 5 attempts" --severity high
```

### 4. Check coverage

```bash
python kill_chain_tracker.py status
```

```
  Target : raspberry-pi
  Created: 2026-07-03

  Phase                     Red (Attack)    Blue (Detect)   Coverage
  ──────────────────────────────────────────────────────────────────
  Reconnaissance            1 finding       —               ⚠  GAP
  Weaponization             —               —                  —
  Delivery                  —               —                  —
  Exploitation              1 finding       1 detection     ✓  Covered
  ...

  ⚠  Detection gaps: Reconnaissance
```

### 5. Sync Blue Team state from Pi

```bash
python kill_chain_tracker.py sync --host pi@192.168.1.10
# optionally specify remote file: --remote-path ~/incident.json
```

### 6. Generate report

```bash
python kill_chain_tracker.py report --output report.md
```

---

## Running on the Pi

The tool is a single Python file with no external dependencies. Copy it to the Pi and run:

```bash
scp kill_chain_tracker.py pi@192.168.1.10:~/
ssh pi@192.168.1.10 "python3 kill_chain_tracker.py init --target self"
ssh pi@192.168.1.10 "python3 kill_chain_tracker.py add --phase recon --blue --note 'no alert on port scan' --severity low"
```

Then sync from your main machine:

```bash
python kill_chain_tracker.py sync --host pi@192.168.1.10
```

---

## Report format

Reports follow the 4-section SOC format:

1. **Summary** — key metrics (findings, detections, gaps)
2. **Detailed Findings** — per-phase breakdown for Red and Blue
3. **Risk Assessment** — static risk mapping per active phase
4. **Follow-up Checklist** — action items for each gap and covered phase

---

## Commands

| Command | Description |
|---|---|
| `init --target NAME` | Initialize a new incident |
| `add --phase PHASE --red/--blue --note TEXT --severity LEVEL` | Add a finding |
| `status` | Live coverage matrix |
| `sync --host USER@HOST` | Fetch and merge Blue Team state from Pi via SCP |
| `report --output FILE` | Generate Markdown report |
| `reset` | Clear all incident data |

**Severity levels:** `low`, `medium` (default), `high`, `critical`

---

## Tests

```bash
python -m unittest tests/test_tracker.py -v
```
