"""Availability detector: ping state per host from availability.log. Hosts
that are normally off are reported when they come up instead."""
import re
from datetime import datetime, timezone
from sentinel import api, config

# Servers whose normal state is "off". Extended through config.yaml
# (lifecycle.default_down_servers); without that a retired machine would have
# to be added to the code and would alert forever until then.
DEFAULT_DOWN_SERVERS = {
    "ai", "analyzer", "F2-210", "NAS325", "NAS326",
    "proxmox03", "proxmox04", "proxmox05", "QNAP_TS_410",
    "rpi_wifi", "rpizero",
    # Retired 2026-06: no ICMP answer for over two months, the alert was only noise.
    "rpizero2", "jellyfin-zatisi", "navidrome-zatisi", "server-zatisi",
}


def _down_servers() -> set:
    extra = getattr(config, 'DEFAULT_DOWN_SERVERS', None)
    if extra:
        return DEFAULT_DOWN_SERVERS | {str(s).strip() for s in extra if str(s).strip()}
    return DEFAULT_DOWN_SERVERS

_WOKE_RE = re.compile(r"^Server (?P<h>\S+) (?:woke up unexpectedly|se necekane probudil)")


class Detector(api.BaseDetector):
    def __init__(self, name, config_params=None):
        super().__init__(name, config_params)

    def describe(self, message, lang):
        """Czech or English sentence for a message of this detector (None = unknown)."""
        m = _WOKE_RE.match(message or "")
        if not m:
            return None
        if lang == "en":
            return "Server %s, which is normally off, is up." % m.group("h")
        return "Server %s, který bývá vypnutý, je zapnutý." % m.group("h")

    popis = describe    # name used by Sentinel up to 2026.12.105

    def process(self, lines, file_path):
        if not file_path.endswith("availability.log") or not lines: 
            return

        active_server = None
        infra_label = api.get_infrastructure_label(file_path)

        for line in lines:
            line = line.strip()
            if not line: 
                continue

            if line.startswith("SERVER:"):
                active_server = line.split("SERVER:")[1].strip()
                continue

            if not active_server: 
                continue
                
            # Skip separators
            if line.startswith("Checking node:") or line.startswith("---"): 
                continue

            # --- REVERSED LOGIC FOR SERVERS THAT ARE NORMALLY OFF ---
            if active_server in _down_servers():
                key = f"UNEXPECTED_UP|{active_server}"
                
                if "STATUS: UP" in line:
                    api.report_problem(key, {
                        "status": "active",
                        "last_line": f"Server {active_server} woke up unexpectedly (it is UP).",
                        "channel_type": "info",
                        "severity": "INFO",
                        "host": active_server,
                        "cluster": infra_label,
                        "log_file": file_path,
                        "last_seen": datetime.now(timezone.utc).isoformat(),
                        "missing_count": 0
                    })
                elif "HOST_DOWN" in line:
                    # An explicit resolve is fine here, it clears faster
                    api.resolve_problem(key)

            # --- NORMAL LOGIC FOR EVERY OTHER SERVER ---

            else:
                key = f"DOWN|{active_server}"

                if "HOST_DOWN" in line:
                    api.report_problem(key, {
                        "status": "active",
                        "last_line": f"Critical: Node {active_server} is unreachable via ICMP.",
                        "channel_type": "infra",
                        "severity": "CRITICAL",
                        "host": active_server,
                        "cluster": infra_label,
                        "log_file": file_path,
                        "last_seen": datetime.now(timezone.utc).isoformat(),
                        "missing_count": 0
                    })
                elif "STATUS: UP" in line:
                    api.resolve_problem(key)
