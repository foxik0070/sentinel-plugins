"""Storage detector: ZFS pool health (`zpool status -x`) from storage.log."""
from datetime import datetime, timezone
from sentinel import api

class Detector(api.BaseDetector):
    def __init__(self, name, config_params=None):
        super().__init__(name, config_params)

    def process(self, lines, file_path):
        if not file_path.endswith("storage.log") or not lines: 
            return

        active_server = None
        infra_label = api.get_infrastructure_label(file_path)
        
        # Collects the multi-line output of zpool status -x
        zfs_reports = {}

        for line in lines:
            line = line.strip()
            if not line: 
                continue

            # Context switch (the "SERVER: <hostname>" header)
            if line.startswith("SERVER:"):
                active_server = line.split("SERVER:")[1].strip()
                if active_server not in zfs_reports:
                    zfs_reports[active_server] = []
                continue

            # Skip separators written by other collector versions
            if line.startswith("Checking node:") or line.startswith("---"): 
                continue

            if not active_server: 
                continue

            # Keep the lines (either "STATUS: HEALTHY" or "pool: tank state: DEGRADED...")
            zfs_reports[active_server].append(line)

        # Evaluate each server
        for server, data_lines in zfs_reports.items():
            key = f"ZFS_ISSUE|{server}"
            
            # The collector wrote STATUS: HEALTHY: close the finding right away
            if any("STATUS: HEALTHY" in l for l in data_lines):
                api.resolve_problem(key)
            
            # Not healthy and there is data: a degraded pool
            elif data_lines:
                # Join the error lines into one readable string
                error_msg = " | ".join(data_lines)
                
                # Cap the length so it does not break the UI
                if len(error_msg) > 300:
                    error_msg = error_msg[:297] + "..."
                    
                # Report (the API handles timekeeping thanks to missing_count: 0)

                api.report_problem(key, {
                    "status": "active",
                    "last_line": f"ZFS Critical: {error_msg}",
                    "channel_type": "infra",
                    "severity": "CRITICAL",
                    "host": server,
                    "cluster": infra_label,
                    "log_file": file_path,
                    "last_seen": datetime.now(timezone.utc).isoformat(),
                    "missing_count": 0
                })
