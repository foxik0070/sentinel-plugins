# Sentinel Plugins

![sentinel-plugins](sentinel_plugins.png)
![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-cyan.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Detectors](https://img.shields.io/badge/detectors-10-blue)

**Optional detectors for [Sentinel Commander](https://github.com/foxik0070/Sentinel).**

Sentinel itself keeps only the base: `base.py` (the `BaseDetector`
interface) and the two detectors it makes no sense without,
`system_detector` and `services_detector`. Everything else lives here and is
deployed with the **package** `sentinel-plugins` (`.deb` / `.rpm`),
independently of Sentinel releases.

---

## Detectors

| Plugin | Input | Severity | AI | Self-resolving |
|---|---|---|---|---|
| `audit_detector` | `audit.log` | WARN / CRIT | — | — |
| `availability_detector` | `availability.log` | CRITICAL | — | ✓ STATUS:UP |
| `capacity_detector` | `capacity.log` | WARN / CRIT | — | ✓ below the threshold |
| `ha_detector` | Home Assistant JSON | TELEMETRY / CRIT | — | ✓ complete state |
| `port_detector` | `ports.log` (`ss -tuln`) | WARN / CRIT | — | ✓ stable list |
| `security_detector` | `security.log` (fail2ban) | WARNING | — | — |
| `storage_detector` | `storage.log` (ZFS) | CRITICAL | — | ✓ STATUS:HEALTHY |
| `temperature_detector` | `temperature.log` | WARN / CRIT | — | ✓ below WARN_LIMIT |
| `detector_universal_security` | `auth.log` / `syslog` | INFO–CRIT | ✓ AI queue | — |
| `detector_windows` | Windows event log | WARN / CRIT | — | — |

The log files come from [sentinel-overhealth](https://github.com/foxik0070/sentinel-overhealth)
or any other collector writing the same format (a `SERVER: <host>` header
followed by the host's lines).

---

## Installation

### Package (recommended)

```bash
# Debian / Ubuntu
apt install sentinel-plugins
# RHEL and derivatives
dnf install sentinel-plugins
```

The detectors are installed to `/opt/sentinel-plugins`. Sentinel finds them
there because `plugin_dir` may be a **list of directories**:

```yaml
plugin_dir:
  - /opt/Sentinel/sentinel/plugins   # the base shipped with Sentinel
  - /opt/sentinel-plugins            # this package
detectors:
  - plugin: port_detector
    match_pattern: ports.log
  - plugin: security_detector
    match_pattern: security.log
```

Directories are searched in the given order, so on a name clash the one
listed first wins. A single string instead of a list works as before.

The detectors are loaded at start and on hot reload; no restart is needed.

---

## Writing a detector

A detector is a file `<name>.py` with a class `Detector` that inherits from
`api.BaseDetector`. The plugin manager loads it by the name in `config.yaml`
and calls `process()` with a batch of new lines:

```python
from datetime import datetime, timezone
from sentinel import api


class Detector(api.BaseDetector):
    def __init__(self, name, config_params=None):
        super().__init__(name, config_params)

    def process(self, lines, file_path):
        if not file_path.endswith("my.log"):
            return
        host = "server1"
        for line in lines:
            key = f"MY_PROBLEM|{host}"
            if "ERROR" in line:
                api.report_problem(key, {
                    "status": "active",
                    "last_line": line.strip(),
                    "channel_type": "infra",
                    "host": host,
                    "cluster": api.get_infrastructure_label(file_path),
                    "log_file": file_path,
                    "last_seen": datetime.now(timezone.utc).isoformat(),
                    "missing_count": 0,
                })
            else:
                api.mark_resolved(key)

    def describe(self, message, lang):
        """Optional: a readable sentence for the UI in Czech or English."""
        if message.startswith("ERROR"):
            return "Chyba v my.log." if lang == "cs" else "Error in my.log."
        return None
```

How the API is used:

- **`report_problem(key, data)`** takes a **dict**, not keyword arguments.
- **The key** is the identity of the problem: the same key a second time means the same problem, not a new one.
- **`mark_resolved(key)`** is the other half of the contract: without it an issue stays open after the problem is gone.
- **`describe(message, lang)`** is optional and returns the sentence the Sentinel UI shows for a finding of this detector. Return `None` for messages it does not know.

The shortest complete example is `audit_detector.py`.

If a detector is listed in `config.yaml` but its file is not found,
Sentinel **warns** with an issue of its own (`SENTINEL|detectors_missing`,
critical). A silently missing detector once cost two days of false
"all OK".

---

## Architecture

```
log file (tail)
    │
    ▼
plugin_manager.py  — looks for <name>.py in the directories of plugin_dir
    │
    ▼
Detector.process(lines, file_path)
    │
    ▼
state.save_problem() → SQLite → Socket.IO → notifier
```

---

## Tests

```bash
SENTINEL_SRC=/path/to/Sentinel python3 -m pytest tests
```

## Related

- [Sentinel Commander](https://github.com/foxik0070/Sentinel) loads and runs these detectors.
- Detectors for a specific environment can come in a package of their own and one more directory in `plugin_dir`.

The documentation is built into Sentinel (book icon in the top bar, package `sentinel-docs`).

---

## License

[PolyForm Noncommercial 1.0.0](LICENSE). You may use, study and modify the software for any noncommercial purpose (personal use, research, education, public institutions). Commercial use, including selling it or offering it as a paid service, requires written permission from the author.

Contributions are welcome as pull requests; the author decides what is merged.

Copyright © 2026 foxik0070.
