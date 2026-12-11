"""Capacity detector: filesystems above the threshold from capacity.log."""
from datetime import datetime, timezone
from sentinel import api

class Detector(api.BaseDetector):
    def __init__(self, name, config_params=None):
        super().__init__(name, config_params)

    def process(self, lines, file_path):
        if not file_path.endswith("capacity.log") or not lines: 
            return

        active_server = None
        infra_label = api.get_infrastructure_label(file_path)
        # capacity.log is a full sweep per server, so a mount missing from the
        # batch is no longer over the threshold. Collected per server: the
        # reconcile then runs only for servers that were really in this batch.
        reported_by_server: dict[str, set] = {}

        for line in lines:
            line = line.strip()
            if not line or line.startswith("df:"): 
                continue

            if line.startswith("SERVER:"):
                active_server = line.split("SERVER:")[1].strip()
                # A server with no lines under its header = the sweep ran and
                # nothing is over the threshold. Without registering it the
                # reconcile would not run and an old DISK_FULL would stay open.
                reported_by_server.setdefault(active_server, set())
                continue
                
            # Skip the separators written by the collector
            if line.startswith("Checking node:") or line.startswith("---"): 
                continue

            if not active_server: 
                continue

            try:
                parts = line.split()
                # Expected df -hl format: Filesystem Size Used Avail Use% Mounted on
                mount_point = parts[-1]
                usage_pct = parts[-2]
                
                key = f"DISK_FULL|{active_server}|{mount_point}"
                reported_by_server.setdefault(active_server, set()).add(key)

                # Always report; the core updates the time and deduplicates
                api.report_problem(key, {
                    "status": "active",
                    "last_line": f"Local disk capacity warning on {mount_point}: {usage_pct} used.",
                    "channel_type": "infra",
                    "host": active_server,
                    "cluster": infra_label,
                    "log_file": file_path,
                    "last_seen": datetime.now(timezone.utc).isoformat(),
                    "missing_count": 0
                })
            except (IndexError, ValueError):
                continue

        # Mounts missing from this sweep dropped below the threshold.

        for server, keys in reported_by_server.items():
            api.reconcile_issues("DISK_FULL", keys, host=server)
