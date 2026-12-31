# Wall-Eyed

A config-driven, local-only **verdict tool** for a personal security stack. Wall-Eyed reads the signals a Windows machine already produces and returns one answer: **GREEN, AMBER, or RED**.

No cloud, no telemetry, no vendor lock-in, and no dependency on a particular vendor's agent. The stack mode decides where the signals come from, so the same tool runs against an osquery / Sysmon / spectraNET stack or against its own lightweight collector.

License: MIT.

## Status

v0.1.0, schema 0.1.

- **Standalone mode** — verified end to end in a Windows 11 VM (GREEN).
- **Full mode** — verified on a Windows workstation against osquery, sentinel, snetd and Docker (GREEN).
- **Native event sources** — 4688 process creation, 5156 WFP connections, 5158 WFP binds, 4104 PowerShell ScriptBlocks — the third-party-free replacement for Sysmon.
- **Network observer** — feed matching (Spamhaus DROP v4/v6, Tor exits, Feodo C2) over the 5156 connection stream, the alerting half of spectraNET's `snetd`.

## Requirements

- Windows (the collectors use `winreg`, `sc`, and the Security / PowerShell event logs).
- Python 3.8 or newer.
- `psutil` — only if you run the collectors (standalone mode): `python -m pip install psutil`
- Optional: the Docker CLI on PATH if you configure the `docker` check.
- **Elevation for the native event collectors only.** Reading the Security and PowerShell Operational logs needs an elevated (or SYSTEM) run; the verdict run itself stays unprivileged.

## Install

```powershell
cd C:\wall_eyed
python -m pip install -e .
```

This gives you the `wall-eyed` console script (on the user site's `Scripts` directory — add it to PATH or use `python -m wall_eyed`). The package can also be run from the repo root without installing.

## Quick start

### Full mode (osquery + sentinel + snetd already running)

```powershell
cd C:\wall_eyed
python -m wall_eyed --config config.example.json
```

Inventory comes from osquery's `osqueryd.snapshots.log`; the native-event checks read the collector output named by `collectors.output` (`C:\\wall_eyed\\data\\native_events.jsonl` in this preset). Run the collectors elevated once before the verdict run.

### Standalone mode (no third-party agents)

```powershell
cd C:\wall_eyed

# seed the snapshot file first (no CLI flag for collectors in v0.1)
python -c "from wall_eyed import config; from wall_eyed.collectors import loop; loop.write_once(config.load('config.standalone.example.json'))"

python -m wall_eyed --config config.standalone.example.json
```

### Windows 11 base (built-in collectors only)

```powershell
cd C:\wall_eyed
python -c "from wall_eyed import config; from wall_eyed.collectors import loop; loop.write_once(config.load('config.windows11.example.json'))"
python -m wall_eyed --config config.windows11.example.json
```


### Native event collectors (elevated)

The 4688 / 5156 / 5158 / 4104 collectors read the event logs, so they must run elevated or as SYSTEM. Their output is the same newline-delimited snapshot file the reader already understands, so the verdict run stays unprivileged:

```powershell
# elevated PowerShell
python -c "from wall_eyed import config; from wall_eyed.collectors import loop; loop.write_once(config.load('config.example.json'))"
```

Until a collector has written records the corresponding checks report `SKIP [name] no ... records`, which keeps the report honest about what is initialized.

## CLI

| flag | meaning |
|---|---|
| `--config PATH` | config file to load (default `config.json`) |
| `--check NAME` | run only this check (repeatable) |
| `--json` | emit JSON instead of the text report |
| `--no-save` | do not update the baseline file |
| exit code | 0 GREEN, 1 AMBER, 2 RED |

## Stack modes

| mode | inventory | events | network | powershell |
|---|---|---|---|---|
| `full` | osquery | sysmon | snetd | native |
| `standalone` | collector | native | native | native |
| `hybrid` | configurable per signal | | | |

Plus a `sources` matrix that can be overridden per signal (`osquery`, `sysmon`, `snetd`, `collector`, `native`, `none`). A missing source produces a `skipped` finding — never an error.

## What it checks

| check | looks at | verdict |
|---|---|---|
| `services` | watch list against the process inventory | AMBER if a watched process is missing |
| `sentinel_health` | loop errors in the current sentinel run (`sentinel.out`, sliced from the last startup banner); freshness of `watcher_state.json` | RED on loop errors; AMBER when state is older than 300 s |
| `alert_trend` | `alerts.jsonl` size delta since the last run | AMBER above the growth threshold |
| `docker` | `docker ps` against a container watch list | AMBER if a watched container is down |
| `disk` | free space on a drive and delta since the last run | AMBER when free space drops by more than 10 GB |
| `process_events` | 4688 process creation, command-line rules | AMBER on encoded commands, download cradles, LOLBins, hidden windows |
| `connection_events` | 5156 WFP permitted connections | AMBER on external inbound; on user-directory outbound |
| `bound_ports` | 5158 WFP permitted binds | AMBER on a new listener vs the baseline |
| `scriptblock_events` | 4104 PowerShell ScriptBlocks | AMBER on obfuscation, cradles, AMSI bypass, credential access, persistence |
| `network_observer` | 5156 destinations against the blocklist feeds | AMBER on a feed match; on stale feeds |
| `log_bloat` | log sizes vs thresholds | AMBER over amber_kb |
| `watermarks` | placeholder in v0.1 | always SKIP |

Checks are **default-on**: a check runs unless the config sets `enabled: false`. Unconfigured sources show up as SKIP lines, so the report doubles as a running tally of what is present versus what is not initialized yet.

## Native event sources

Four collectors fill the gap where Sysmon would normally sit. Each writes ('name': ..., 'snapshot': ...) records to the same JSONL file the osquery snapshots use:

| EID | collector | query name |
|---|---|---|
| 4688 | `collectors.events` | `process_events` |
| 5156 | `collectors.connections` | `connection_events` |
| 5158 | `collectors.binds` | `bound_ports` |
| 4104 | `collectors.powershell` | `scriptblock_events` |

They are gated by the `native_events` config block (`enabled`, `lookback_minutes`, `max_events`) and read through `wevtutil qe`.

**The network observer** (`checks/network_observer`) matches `connection_events` destinations against the spectraNET feed files in `paths.feeds_dir` — `spamhaus-drop.txt`, `spamhaus-dropv6.txt`, `tor-exits.txt`, `feodo.txt` — and also warns when the feeds are older than `thresholds.snetd_feed_stale_hours` (default 13 h).

## What the example presets assume

Wall-Eyed reads *signals*, not products. A signal is a file or an event log it can look at; the config says where that file is. Two shipped presets (`config.example.json`, `config.standalone.example.json`) point at one particular stack, and a couple of its pieces are not off-the-shelf software. The third, `config.windows11.example.json`, is the plain Windows 11 starting point: built-in collectors only, no external agents.

- **osquery** — third-party. Supplies `processes_running`, `services_inventory`, `registry_run_keys` through its snapshot log.
- **Sysmon / Windows event logs** — third-party (Sysmon) or built in (Security 4688/5156/5158, PowerShell 4104). Wall-Eyed reads both the same way: parsed events, not a vendor API.
- **sentinel** — not a product you install. It is a homegrown Python watchdog (`sentinel.py`) that tails the osquery snapshots and polls the event logs into `alerts.jsonl`, a state file (`watcher_state.json`) and a log (`sentinel.out`). Where another stack uses a different watcher, point `paths.alerts`, `paths.watcher_state` and `paths.sentinel_out` at that watcher’s output; the `sentinel_health` and `alert_trend` checks only look for loop-error lines and file growth.
- **snetd / spectraNET** — also homegrown: a network observer that matches connections against public blocklists and writes `snetd.log` plus the feed files in `paths.feeds_dir`. `network_observer` reproduces its alerting half from the same feeds, so you can run that check with or without snetd present.
- **Docker** — third-party. The `docker` check is the only place a foreign CLI is called (`docker ps`).

If your stack differs, you change `paths` and `sources` and the verdict still works; a signal you do not have reports `SKIP`, not an error. The standalone preset is the extreme case: no osquery, no sentinel, no snetd — just the built-in collectors writing to `C:\wall_eyed\data\`.


## Config

Start from one of the three example presets:

- `config.example.json` — the workstation full preset (paths — `C:\osquery-audit`, the osquery log, `snetd.log`, `feeds_dir`)
- `config.standalone.example.json` — the VM standalone preset (collector output in `C:\wall_eyed\data\`)
- `config.windows11.example.json` — the Windows 11 base preset (built-in collectors only; no external agents)

Key sections: `paths` (where the signal files live), `thresholds`, `sources`, `collectors`, `native_events`, `checks`, `output`.

Config loading is BOM-tolerant (`utf-8-sig`), because PowerShell 5.1's `Set-Content -Encoding UTF8` writes a BOM.

## Example output

Full mode on the workstation:

```
Wall-Eyed — WORKSTATION — GREEN
============================================================
OK   [services] osqueryd.exe running
OK   [services] python.exe running
OK   [services] snetd.exe running
OK   [sentinel_health] no loop errors in current run
        source: C:\osquery-audit\sentinel.out
OK   [sentinel_health] watcher_state is fresh
        source: C:\osquery-audit\watcher_state.json
OK   [alert_trend] alerts grew +1 KB since last run (now 770 KB)
        source: C:\osquery-audit\alerts.jsonl
OK   [docker] snowflake-proxy: Up About an hour
OK   [docker] searxng: Up About an hour
OK   [disk] 153.3 GB free (-0.0 GB since last run)
        source: C:
SKIP [watermarks] watermarks check not implemented in v0.1
SKIP [process_events] no process_events records
SKIP [connection_events] no connection_events records
SKIP [bound_ports] no bound_ports records
SKIP [scriptblock_events] no scriptblock_events records
SKIP [network_observer] no connection_events records
============================================================
VERDICT: GREEN
```

Standalone mode in the Windows 11 VM:

```
Wall-Eyed — vm-test — GREEN
============================================================
OK   [services] python.exe running
OK   [disk] 33.7 GB free (-0.0 GB since last run)
        source: C:
SKIP [sentinel_health] sentinel.out not found
SKIP [sentinel_health] watcher_state not found
SKIP [watermarks] watermarks check not implemented in v0.1
SKIP [alert_trend] alerts.jsonl not found
SKIP [docker] no containers configured
============================================================
VERDICT: GREEN
```

## Layout

```
C:\wall_eyed\
  config.example.json              # workstation full preset
  config.standalone.example.json   # VM preset
  config.windows11.example.json    # Windows 11 base preset
  pyproject.toml                   # packaging (console script: wall-eyed)
  wall_eyed\
    __init__.py                    # version 0.1.0
    __main__.py                    # CLI
    config.py                      # DEFAULTS, MODE_SOURCES, load, apply_mode
    report.py                      # Finding, verdict, render
    state.py                       # baseline load/save
    sources\__init__.py            # Sources facade
    sources\snapshots.py           # newline-delimited snapshot reader
    collectors\processes.py        # psutil to processes_running
    collectors\services.py         # sc query to services_inventory
    collectors\runkeys.py          # winreg HKLM Run/RunOnce to registry_run_keys
    collectors\events.py           # 4688 to process_events
    collectors\connections.py      # 5156 to connection_events
    collectors\binds.py            # 5158 to bound_ports
    collectors\powershell.py       # 4104 to scriptblock_events
    collectors\loop.py             # write_once / run
    checks\__init__.py             # CHECKS registry + enabled
    checks\services.py
    checks\sentinel_health.py
    checks\alert_trend.py
    checks\docker.py
    checks\disk.py
    checks\process_events.py
    checks\connection_events.py
    checks\bound_ports.py
    checks\scriptblock_events.py
    checks\network_observer.py
    checks\log_bloat.py
    checks\watermarks.py           # v0.1 stub
```

Runtime state (standalone) lives in `C:\wall_eyed\data\` — `snapshots.jsonl` and `baseline.json`.

## Limitations (v0.1)

- `watermarks` is a stub (always skipped).
- `collectors/services.py` leaves `path` empty (parses `sc query` for name and start type only).
- Native event checks read from a collector snapshot, not a live query — the collector must run (elevated) before the check sees data.
- The network observer matches destinations only; it does not measure bytes per application (snetd's metering half is not replicated), and it does not resolve hostnames.
- Feed matching runs over the 5156 lookback window — a long-lived connection established earlier won't re-match unless it reconnects.
- No CLI flag for collectors in v0.1; they are invoked through `collectors.loop.write_once`.

## Fidelity notes

Python can replicate spectraNET's observation layer (connection attribution via psutil or WFP 5156, the same public blocklists, the port-80 heuristic) but not packet-level plaintext proof without a capture driver. Windows-native audit events can replace Sysmon coverage at lower fidelity (polling/audit versus kernel driver). The collectors near-identically replace the surface of osquery that Wall-Eyed uses (processes, services, run keys).

## Security

See [SECURITY.md](SECURITY.md) for the trust boundary: what it reads, what it runs, and what it never does.

## License

MIT.
