"""Temperature detector: highest thermal zone per host from temperature.log."""
import fnmatch
from datetime import datetime, timezone
from sentinel import api, config

WARN_LIMIT = 75.0       # defaults; detector parameters warn_limit and crit_limit override them
CRIT_LIMIT = 85.0

def _has_own_sensor(server: str) -> bool:
    """Is the host in `temperature_hosts`? An empty list = every host."""
    allowed = getattr(config, 'TEMPERATURE_HOSTS', None) or []
    return not allowed or any(fnmatch.fnmatch(server, p) for p in allowed)


class Detector(api.BaseDetector):
    def __init__(self, name, config_params=None):
        super().__init__(name, config_params)
        p = self.config_params
        try:
            self.warn_limit = float(p.get("warn_limit", WARN_LIMIT))
            self.crit_limit = float(p.get("crit_limit", CRIT_LIMIT))
        except (TypeError, ValueError):
            self.warn_limit, self.crit_limit = WARN_LIMIT, CRIT_LIMIT
        if self.warn_limit >= self.crit_limit:
            self.warn_limit, self.crit_limit = WARN_LIMIT, CRIT_LIMIT
            api.log("temperature_detector: warn_limit must be below crit_limit, defaults used")

    def process(self, lines, file_path):
        if not file_path.endswith("temperature.log") or not lines: 
            return

        active_server = None
        infra_label = api.get_infrastructure_label(file_path)

        for line in lines:
            line = line.strip()
            if not line: 
                continue

            if line.startswith("SERVER:"):
                active_server = line.split("SERVER:")[1].strip()
                if not _has_own_sensor(active_server):
                    # The host reads someone else's sensor (a container on a
                    # hypervisor): do not collect, and close what is left from before.
                    for k in (f"TEMP_HIGH|{active_server}",
                              f"TELEMETRY_ANOMALY|Hardware|temp.{active_server}"):
                        if api.get_problem(k):
                            api.resolve_problem(k)
                    active_server = None
                continue

            # Skip the separators written by the collector
            if line.startswith("Checking node:") or line.startswith("---"): 
                continue

            if not active_server: 
                continue

            try:
                raw_val = int(line)
                # Millidegrees Celsius (usual Linux sysfs output) to degrees
                temp_c = raw_val / 1000.0 if raw_val > 1000 else float(raw_val)
                
                # Recorded for charts and analytics
                api.save_telemetry_snapshot("Hardware", {f"temp.{active_server}": temp_c})

                key = f"TEMP_HIGH|{active_server}"
                
                if temp_c >= self.crit_limit:
                    api.report_problem(key, {
                        "status": "active",
                        "last_line": f"CRITICAL: Overheating detected: {temp_c:.1f}C",
                        "channel_type": "infra",
                        "severity": "CRITICAL",
                        "host": active_server,
                        "cluster": infra_label,
                        "log_file": file_path,
                        "last_seen": datetime.now(timezone.utc).isoformat(),
                        "missing_count": 0
                    })
                
                elif temp_c >= self.warn_limit:
                    api.report_problem(key, {
                        "status": "active",
                        "last_line": f"Warning: High temperature: {temp_c:.1f}C",
                        "channel_type": "info",
                        "severity": "WARNING",
                        "host": active_server,
                        "cluster": infra_label,
                        "log_file": file_path,
                        "last_seen": datetime.now(timezone.utc).isoformat(),
                        "missing_count": 0
                    })
                else:
                    # The temperature dropped below the limits: resolve

                    api.resolve_problem(key)

            except (ValueError, TypeError):
                continue
