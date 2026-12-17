"""Port detector: listening ports per host from `ss -tuln` (ports.log),
compared with a baseline; a change is reported as a security finding."""
import os
import json
from datetime import datetime, timezone
from sentinel import api
from sentinel import config

def _is_loopback(addr: str) -> bool:
    """127.0.0.0/8 and ::1, including the bracketed form and %scope."""
    a = addr.strip('[]').split('%')[0]
    if a.startswith('::ffff:'):
        a = a[7:]
    return a.startswith('127.') or a in ('::1', 'localhost')


# A baseline from the time loopback was counted would report every loopback
# port as "Removed" after the change. The old format is therefore dropped and
# the first sweep silently creates the baseline again.
_BASELINE_FORMAT = 2


def _allowed(cfg, server: str):
    """Set of allowed ports and list of ranges for a server.

    Detector parameter `allowed_ports` (config.yaml, detectors):
      allowed_ports:
        "*": [22, 443]                 # every server
        gameserver: [19132, 25575, "27000-27100"]
    Allowed ports are left out of the comparison entirely, so a legitimate
    service (e.g. a game server) does not report "Port list changed".
    """
    single, ranges = set(), []
    cfg = cfg or {}
    for key in ("*", server, (server or "").lower()):
        for v in (cfg.get(key) or []):
            v = str(v).strip()
            if "-" in v:
                a, _, b = v.partition("-")
                if a.isdigit() and b.isdigit():
                    ranges.append((int(a), int(b)))
            elif v.isdigit():
                single.add(v)
    return single, ranges


def _is_allowed(port: str, single, ranges) -> bool:
    return port in single or any(a <= int(port) <= b for a, b in ranges)


class Detector(api.BaseDetector):
    def __init__(self, name, config_params=None):
        super().__init__(name, config_params)
        self.baseline_file = os.path.join(getattr(config, 'LOG_DIR', '/var/log/sentinel/logs'), "ports_baseline.json")
        self.baselines = self._load_baselines()

    def _load_baselines(self):
        if os.path.exists(self.baseline_file):
            try:
                with open(self.baseline_file, 'r') as f:
                    data = json.load(f)
                if isinstance(data, dict) and data.get('_format') == _BASELINE_FORMAT:
                    data.pop('_format', None)
                    return data
                api.log(f"port_detector: the baseline {self.baseline_file} has an old format and is built again")
            except (OSError, ValueError) as e:
                # A baseline that cannot be read means the next sweep silently becomes the new normal.
                api.log(f"port_detector: cannot read the baseline {self.baseline_file} ({e}); it is built again")
        return {}

    def _save_baselines(self):
        try:
            with open(self.baseline_file, 'w') as f:
                json.dump({**self.baselines, '_format': _BASELINE_FORMAT}, f)
        except OSError as e:
            # Without a stored baseline a restart forgets what is normal, and a port opened before it is never reported.
            api.log(f"port_detector: cannot save the baseline {self.baseline_file} ({e})")

    def process(self, lines, file_path):
        if not file_path.endswith("ports.log") or not lines: 
            return

        active_server = None
        server_lines = []
        infra_label = api.get_infrastructure_label(file_path)
        changed = False

        def evaluate_server_ports(server, log_lines):
            nonlocal changed
            if not server or not log_lines: return
                
            # Only the local address (5th column of `ss -tuln`) and only one
            # reachable from outside. A regex used to take ports from the whole
            # line and counted loopback too: development tools and IDEs open a
            # random port on 127.0.0.1 per session and each one raised an alarm.
            ports_found = []
            allowed = _allowed(self.config_params.get('allowed_ports'), server)
            for ln in log_lines:
                cols = ln.split()
                if len(cols) < 5 or ':' not in cols[4]:
                    continue
                addr, _, port = cols[4].rpartition(':')
                if not port.isdigit() or _is_loopback(addr):
                    continue
                if _is_allowed(port, *allowed):
                    continue
                ports_found.append(port)
            current_ports = ",".join(sorted(list(set(ports_found))))
            
            if not current_ports: return

            key = f"PORTS|{server}"

            if server in self.baselines:
                old_ports = self.baselines[server]
                
                if old_ports != current_ports:
                    # Difference
                    old_set = set(old_ports.split(",")) if old_ports else set()
                    new_set = set(current_ports.split(",")) if current_ports else set()
                    
                    added = new_set - old_set
                    removed = old_set - new_set
                    
                    changes_msg = []
                    if added:
                        changes_msg.append(f"Added: {','.join(sorted(added))}")
                    if removed:
                        changes_msg.append(f"Removed: {','.join(sorted(removed))}")
                        
                    diff_str = " | ".join(changes_msg)
                    
                    # Alarm: the ports changed
                    msg = f"Security: Port list changed on {server}. {diff_str}"
                    
                    api.report_problem(key, {
                        "status": "active",
                        "last_line": msg,
                        "channel_type": "security",
                        "severity": "WARNING",
                        "host": server,
                        "cluster": infra_label,
                        "log_file": file_path,
                        "known_ports": current_ports,
                        "last_seen": datetime.now(timezone.utc).isoformat(),
                        "missing_count": 0
                    })
                    
                    self.baselines[server] = current_ports
                    changed = True
                else:
                    # Port list is stable — resolve any stale change alert
                    prev = api.get_problem(key)
                    if prev and prev.get("status") == "active":
                        api.resolve_problem(key)
            else:
                self.baselines[server] = current_ports
                changed = True

        for line in lines:
            line = line.strip()
            if not line: continue

            if line.startswith("SERVER:"):
                evaluate_server_ports(active_server, server_lines)
                active_server = line.split("SERVER:")[1].strip()
                server_lines = []
                continue

            if line.startswith("Checking node:") or line.startswith("---"): 
                continue

            if active_server:
                server_lines.append(line)

        evaluate_server_ports(active_server, server_lines)
        
        if changed:
            self._save_baselines()
