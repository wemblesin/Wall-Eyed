# Wall-Eyed

A config-driven, local-only **verdict tool** for a personal security stack. Wall-Eyed reads the signals a Windows machine already produces and returns one answer: **GREEN, AMBER, or RED**.

No cloud, no telemetry, no vendor lock-in, and no dependency on a particular vendor's agent. The stack mode decides where the signals come from, so the same tool runs against an osquery / Sysmon / spectraNET stack or against its own lightweight collector.

License: MIT.

## Status

v0.2.0, schema 0.1.

- **Standalone mode** - verified end to end in a Windows 11 VM.
- **Full mode** - verified on a Windows workstation against osquery, sentinel, snetd and Docker.
- **Privacy posture** - `privacy_tweaks` reads 30 Windows privacy settings; both presets report AMBER on the 5 that are not hardened.
- **Native event sources** — 4688 process creation, 5156 WFP connections, 5158 WFP binds, 4104 PowerShell ScriptBlocks — the third-party-free replacement for Sysmon.
- **Network observer** — feed matching (Spamhaus DROP v4/v6, Tor exits, Feodo C2) over the 5156 connection stream, the alerting half of spectraNET's `snetd`.

## Requirements

- Windows (the collectors use `winreg`, `sc`, and the Security / PowerShell event logs).
- Python 3.8 or newer, declared in `pyproject.toml`; developed on 3.12.
- `psutil` — only if you run the collectors (standalone mode): `python -m pip install psutil`
- Optional: the Docker CLI if you configure the `docker` check (found automatically, or set `tools.docker`).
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

# seed the snapshot file first (no CLI flag for collectors yet)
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

Exit code: 0 GREEN, 1 AMBER, 2 RED.

## Stack modes

| mode | inventory | events | network | powershell |
|---|---|---|---|---|
| `full` | osquery | sysmon | snetd | native |
| `standalone` | collector | native | native | native |

Plus a `sources` matrix that can be overridden per signal (`osquery`, `sysmon`, `snetd`, `collector`, `native`, `none`). A missing source produces a `skipped` finding, never an error.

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
| `bound_ports` | 5158 WFP permitted binds | AMBER on a new listener vs the baseline; entries expire after the TTL |
| `scriptblock_events` | 4104 PowerShell ScriptBlocks | AMBER on obfuscation, cradles, AMSI bypass, credential access, persistence |
| `network_observer` | 5156 destinations against the blocklist feeds | AMBER on a feed match; on stale feeds |
| `log_bloat` | log sizes vs thresholds | AMBER over amber_kb |
| `watermarks` | all-time high-water of log sizes; low-water of free disk | always OK; notes when a mark is set |
| `privacy_tweaks` | read-only Windows privacy/telemetry posture: advertising ID, suggested content, tracking, inking, telemetry level, telemetry service, Delivery Optimization | AMBER where a setting is not hardened; never writes |

Checks are **default-on**: a check runs unless the config sets `enabled: false`. Unconfigured sources show up as SKIP lines, so the report doubles as a running tally of what is present versus what is not initialized yet.

## Native event sources

Four collectors fill the gap where Sysmon would normally sit. Each writes osquery-shaped records, a name plus a snapshot list, to the same JSONL file the osquery snapshots use:

| EID | collector | query name |
|---|---|---|
| 4688 | `collectors.events` | `process_events` |
| 5156 | `collectors.connections` | `connection_events` |
| 5158 | `collectors.binds` | `bound_ports` |
| 4104 | `collectors.powershell` | `scriptblock_events` |

They are gated by the `native_events` config block (`enabled`, `lookback_minutes`, `max_events`) and read through `wevtutil qe`.

**The network observer** (`checks/network_observer`) matches `connection_events` destinations against the spectraNET feed files in `paths.feeds_dir` — `spamhaus-drop.txt`, `spamhaus-dropv6.txt`, `tor-exits.txt`, `feodo.txt` — and also warns when the feeds are older than `thresholds.snetd_feed_stale_hours` (default 13 h).

## What the example presets assume

Wall-Eyed reads *signals*, not products. A signal is a file or an event log it can look at; the config says where that file is. Two shipped presets (`config.example.json`, `config.standalone.example.json`) point at one particular stack, and a couple of its pieces are not off-the-shelf software.

- **osquery** — third-party. Supplies `processes_running`, `services_inventory`, `registry_run_keys` through its snapshot log.
- **Sysmon / Windows event logs** — third-party (Sysmon) or built in (Security 4688/5156/5158, PowerShell 4104). Wall-Eyed reads both the same way: parsed events, not a vendor API.
- **sentinel** — not a product you install. It is a homegrown Python watchdog (`sentinel.py`) that tails the osquery snapshots and polls the event logs into `alerts.jsonl`, a state file (`watcher_state.json`) and a log (`sentinel.out`). Where another stack uses a different watcher, point `paths.alerts`, `paths.watcher_state` and `paths.sentinel_out` at that watcher’s output; the `sentinel_health` and `alert_trend` checks only look for loop-error lines and file growth.
- **snetd / spectraNET** — also homegrown: a network observer that matches connections against public blocklists and writes `snetd.log` plus the feed files in `paths.feeds_dir`. `network_observer` reproduces its alerting half from the same feeds, so you can run that check with or without snetd present.
- **Docker** — third-party. The `docker` check runs `docker ps`; the collectors run `sc query` and `wevtutil qe`. Those three are the only external binaries Wall-Eyed invokes. `sc` and `wevtutil` are resolved to absolute paths (SystemRoot/System32); `docker` comes from `tools.docker` or a known install location.

If your stack differs, you change `paths` and `sources` and the verdict still works; a signal you do not have reports `SKIP`, not an error. The standalone preset is the extreme case: no osquery, no sentinel, no snetd — just the built-in collectors writing to `C:\wall_eyed\data\`.

## Config

Start from one of the three example presets:

- `config.example.json`: the workstation full preset
- `config.standalone.example.json`: the VM standalone preset
- `config.windows11.example.json`: the Windows 11 base preset

Key sections: `paths` (where the signal files live), `thresholds`, `sources`, `collectors`, `native_events`, `tools`, `checks`, `output`.

Config loading is BOM-tolerant (`utf-8-sig`), because PowerShell 5.1's `Set-Content -Encoding UTF8` writes a BOM.

## Example output

Full mode, all signals initialized:

```
Wall-Eyed — workstation — AMBER
============================================================
OK   [services] osqueryd.exe running
OK   [services] python.exe running
OK   [services] snetd.exe running
OK   [sentinel_health] no loop errors in current run
        source: C:\osquery-audit\sentinel.out
OK   [sentinel_health] watcher_state is fresh
        source: C:\osquery-audit\watcher_state.json
OK   [watermarks] high-water: alerts 942 KB, sentinel_out 194 KB, snapshots 9738 KB, snetd 185 KB, disk low 169.9 GB (new this run: alerts, sentinel_out, snapshots, snetd)
OK   [alert_trend] alerts grew +1 KB since last run (now 943 KB)
        source: C:\osquery-audit\alerts.jsonl
OK   [docker] snowflake-proxy: Up 7 hours
OK   [docker] searxng: Up 7 hours
OK   [disk] 169.9 GB free (+0.0 GB since last run)
        source: C:
OK   [process_events] 500 process creation event(s) in window
OK   [process_events] no suspicious command lines
OK   [connection_events] 500 connection event(s) in window (368 inbound)
OK   [connection_events] no notable connections
OK   [bound_ports] 0 listening port(s) in window (500 ephemeral ignored)
OK   [bound_ports] no new listening ports since baseline
OK   [scriptblock_events] 362 script block(s) in window
OK   [scriptblock_events] no suspicious script blocks
OK   [network_observer] 500 connection event(s) checked against 3205 listed range(s) in 4 feed(s)
OK   [network_observer] feeds fresh: oldest 5.2 h
OK   [network_observer] no connections to listed networks
OK   [log_bloat] alerts at 942 KB
        source: C:\osquery-audit\alerts.jsonl
OK   [log_bloat] sentinel_out at 194 KB
        source: C:\osquery-audit\sentinel.out
OK   [log_bloat] snapshots at 9738 KB
        source: C:\Program Files\osquery\log\osqueryd.snapshots.log
OK   [log_bloat] snetd at 185 KB
        source: C:\ProgramData\spectraNET\snetd.log
WARN [privacy_tweaks] 25/30 privacy settings hardened, 5 open
WARN [privacy_tweaks] pre-installed app suggestions: Windows may pre-install promoted apps - hardened = 0
WARN [privacy_tweaks] OEM pre-installed app offers: vendor-flagged app offers may be delivered - hardened = 0
WARN [privacy_tweaks] location permission: apps may use device location - hardened = Deny [if hardened: apps lose location access]
WARN [privacy_tweaks] notification access: apps may read your notifications via the notification listener - hardened = Deny [if hardened: notification-listener apps lose access]
WARN [privacy_tweaks] cloud optimized content (not set): Windows may use cloud-optimized content (default when policy is not set) - hardened = 1
============================================================
VERDICT: AMBER
```

## Layout

```
C:\wall_eyed\
  config.example.json              # workstation full preset
  config.standalone.example.json   # VM preset
  config.windows11.example.json    # Windows 11 base preset
  pyproject.toml                   # packaging (console script: wall-eyed)
  wall_eyed\
    __main__.py                    # CLI
    config.py                      # DEFAULTS, MODE_SOURCES, load, apply_mode
    report.py                      # Finding, verdict, render, exit codes
    state.py                       # baseline load/save
    tools.py                       # absolute-path resolution for docker, sc, wevtutil
    sources\                      # snapshots reader + Sources facade
    collectors\                   # processes, services, runkeys, events, connections, binds, powershell, loop
    checks\                       # one module per check, registry in __init__.py
```

Runtime state (standalone) lives in `C:\wall_eyed\data\` — `snapshots.jsonl` and `baseline.json`.

## Limitations

- `collectors/services.py` reads the service list from `sc query` and enriches each name from the registry `Services` key (`ImagePath`, `Start`, `DelayedAutoStart`); a key the current user cannot read (e.g. `VMAuthdService`) leaves `path` and `start_type` blank.
- Native event checks read from a collector snapshot, not a live query — the collector must run (elevated) before the check sees data.
- The network observer matches destinations only; it does not measure bytes per application (snetd's metering half is not replicated), and it does not resolve hostnames.
- Feed matching runs over the 5156 lookback window — a long-lived connection established earlier won't re-match unless it reconnects.
- No CLI flag for collectors; they are invoked through `collectors.loop.write_once`.

## Fidelity notes

Python can replicate spectraNET's observation layer (connection attribution via psutil or WFP 5156, the same public blocklists, the port-80 heuristic) but not packet-level plaintext proof without a capture driver. Windows-native audit events can replace Sysmon coverage at lower fidelity (polling/audit versus kernel driver). The collectors near-identically replace the surface of osquery that Wall-Eyed uses (processes, services, run keys).

## Security

See [SECURITY.md](SECURITY.md) for the trust boundary: what it reads, what it runs, and what it never does.

## License

MIT.
