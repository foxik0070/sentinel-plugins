"""Security detector: public addresses brute-forcing SSH that fail2ban has
not banned (secure.log / security.log)."""
import ipaddress
import os
import re
from datetime import datetime, timezone
from collections import defaultdict
from sentinel import api

_ADDR_RE = re.compile(r"[0-9A-Fa-f:.]{3,45}")


class Detector(api.BaseDetector):
    def __init__(self, name, config_params=None):
        super().__init__(name, config_params)
        try:
            self.min_attempts = max(1, int(self.config_params.get("min_attempts", 5)))
        except (TypeError, ValueError):
            self.min_attempts = 5

    @staticmethod
    def _public_ip(line):
        """The first public (globally routable) IPv4 or IPv6 address in the line, or None.

        Private ranges, loopback, link-local, carrier-grade NAT (VPNs) and documentation ranges are not attackers.
        """
        for tok in _ADDR_RE.findall(line):
            tok = tok.strip(":.")
            try:
                ip = ipaddress.ip_address(tok)
            except ValueError:
                continue
            if ip.is_global:
                return str(ip)
        return None

    def process(self, lines, file_path):
        if not lines: 
            return

        filename = os.path.basename(file_path).lower()
        if "secure" not in filename and "security" not in filename: 
            return

        server_metrics = defaultdict(lambda: defaultdict(int))
        active_server = None
        infra_label = api.get_infrastructure_label(file_path)

        for line in lines:
            line = line.strip()
            if not line: continue
            
            # Context switch (header from the collector)
            if line.startswith("SERVER:"):
                active_server = line.split("SERVER:")[1].strip()
                continue
                
            if line.startswith("Checking node:") or line.startswith("---"): 
                continue
                
            if not active_server: continue

            # Count only public attacker addresses
            ip = self._public_ip(line)
            if ip:
                server_metrics[active_server][ip] += 1

        # Evaluate what was collected
        for server, attackers in server_metrics.items():
            # Only addresses with enough attempts (not a mistyped password): parameter min_attempts, default 5
            significant = {ip: count for ip, count in attackers.items() if count >= self.min_attempts}
            
            if not significant:
                continue

            total_ips = len(significant)
            sorted_ips = sorted(significant.items(), key=lambda x: x[1], reverse=True)
            
            summary_parts = [f"{ip} ({count}x)" for ip, count in sorted_ips[:3]]
            compiled_last_line = f"{total_ips} unbanned public IPs brute-forcing SSH: " + " | ".join(summary_parts)
            
            if len(sorted_ips) > 3:
                compiled_last_line += f" ... and {len(sorted_ips) - 3} more"

            key = f"SECURE_ATTACK_UNBANNED|{server}"

            # Always report, to update last_seen and timekeeping

            api.report_problem(key, {
                "status": "active",
                "last_value": total_ips,
                "last_line": compiled_last_line,
                "channel_type": "security",
                "host": server,
                "cluster": infra_label,
                "log_file": file_path,
                "last_seen": datetime.now(timezone.utc).isoformat(),
                "missing_count": 0
            })
