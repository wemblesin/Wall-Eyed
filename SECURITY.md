# Security posture

Wall-Eyed reads the signals your machine already produces and prints a verdict. This page states what it touches, what it runs, and what it deliberately does not do, so you can decide whether it belongs on a host you care about.

## Trust boundary

- **Local only.** No socket, HTTP client, or telemetry code: the import set is the Python standard library, plus optional psutil for the collectors and winreg (Windows only).
- **Read-only toward the system.** The only writes are to paths you configure: the baseline file, the collector output file, and the optional output.write_to report.
- **No code execution from data.** No eval, exec, or pickle. Snapshot lines and event XML are parsed with json.loads and ElementTree; a parse failure is skipped, not raised.
- **No shell.** subprocess is called with an argument list and no shell=True, from six fixed call sites: docker ps (docker check), sc query (services collector), and wevtutil qe (each of the four event collectors). The executable for each is an absolute path from tools.py (SystemRoot/System32 for sc and wevtutil; config tools.docker or a known install path for docker), never a bare name on PATH. The only config-derived values that reach a command line are native_events.max_events, coerced with int() and passed as /c:N, and tools.docker, an explicit path you set.
- **Bounded input.** Snapshot lines above MAX_LINE (4 MB) are skipped; malformed JSON or XML is dropped.

## Privilege

- The verdict run stays unprivileged.
- The four event collectors need elevation (or SYSTEM) because they read the Security and PowerShell Operational logs.
- Signals read: Security 4688 / 5156 / 5158, PowerShell 4104, HKLM Run / RunOnce keys (read-only winreg enumeration), the osquery snapshot log, alerts.jsonl, sentinel.out, watcher_state.json, snetd.log, and the blocklist feeds in feeds_dir.

## Data at rest

The collector output holds real event content: command lines, PowerShell script block text (up to 4000 characters per block), and connection 5-tuples. It is local, but it is sensitive. Restrict the ACL on the output directory, and rotate or delete the file like any other log.

## What it is not

- Not an enforcer. It reports a verdict; it never blocks, quarantines, or changes settings.
- No auto-update and no remote config. What you cloned is what runs.
- docker, sc, and wevtutil are resolved to absolute paths before they are invoked (see tools.py). sc and wevtutil come from SystemRoot/System32; docker comes from config tools.docker or a known install location. A bare name is used only if no absolute candidate exists.

## Reporting

Open an issue at github.com/wemblesin/Wall-Eyed. There is no bug bounty.
