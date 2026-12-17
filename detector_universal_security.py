"""Universal security detector: authentication failures, sudo abuse,
software installs by root and break-in attempts from auth.log / syslog.

One finding per kind of event and source (not per log line): a brute-force run of a thousand lines is one finding with a count.
The AI review and the Teams message go out once, when the finding appears; after that it is only updated. Text from the log
(a user name chosen by the attacker, a command line) is never trusted: it is escaped in the Teams message and marked as
untrusted data for the AI.
"""
import html
import ipaddress
import re
from datetime import datetime, timezone
from sentinel import api

try:
    from sentinel import ai_guard
except ImportError:            # an older Sentinel without the guard: the text is passed as it is
    ai_guard = None

_ADDR_RE = re.compile(r"[0-9A-Fa-f:.]{3,45}")
_SAMPLE_MAX = 240


def _source(line):
    """The first IP address in the line (any kind), else "-"."""
    for tok in _ADDR_RE.findall(line):
        try:
            return str(ipaddress.ip_address(tok.strip(":.")))
        except ValueError:
            continue
    return "-"


def _classify(l):
    """(severity, event type) of a log line, or None."""
    if "Failed password" in l or "Invalid user" in l or "authentication failure" in l.lower():
        return "WARNING", "Auth Failure / Brute-force"
    if "sudo" in l and "COMMAND=" in l and "incorrect password" in l:
        return "CRITICAL", "Sudo Abuse (Wrong Password)"
    # Catches apt-get install, dnf install, yum install, etc.
    if "COMMAND=" in l and ("install" in l or "remove" in l or "purge" in l) and "root" in l:
        return "INFO", "System Software Modification"
    if "POSSIBLE BREAK-IN ATTEMPT" in l:
        return "CRITICAL", "Network Break-in Attempt"
    return None


class Detector(api.BaseDetector):
    def __init__(self, name, config_params=None):
        super().__init__(name, config_params)

    def process(self, lines, file_path):
        infra_label = api.get_infrastructure_label(file_path)

        # (event type, source) -> [severity, count, last line]
        groups = {}
        for line in lines:
            l = line.strip()
            if not l:
                continue
            hit = _classify(l)
            if hit is None:
                continue
            sev, kind = hit
            g = groups.setdefault((kind, _source(l)), [sev, 0, l])
            g[1] += 1
            g[2] = l

        for (kind, src), (severity, count, sample) in groups.items():
            key = f"SEC|{infra_label}|{api.stable_key_hash(kind + '|' + src)}"
            before = api.get_problem(key)
            is_new = not (before and before.get("status") == "active")
            shown = sample[:_SAMPLE_MAX]
            api.report_problem(key, {
                "status": "active",
                "last_line": f"{kind} from {src}: {count}x in this batch. Last: {shown}",
                "last_value": count,
                "channel_type": "security",
                "severity": severity,
                "host": infra_label,
                "cluster": infra_label,
                "log_file": file_path,
                "last_seen": datetime.now(timezone.utc).isoformat(),
                "missing_count": 0
            })
            if not is_new:
                continue            # already known: update only, no new AI task and no new message

            # Send to the AI to find out what was actually installed. The line may carry text the attacker chose.
            wrapped = ai_guard.untrusted(shown, "line from auth.log") if ai_guard else shown
            api.enqueue_ai_task(f"Review this command: {wrapped}", channel="security")

            # Teams notification coloured by priority; everything from the log is escaped (the message is HTML).
            color = "#dc3545" if severity == "CRITICAL" else "#17a2b8"
            teams_msg = (f"<h3 style='color:{color}'>🛡️ {html.escape(kind)}</h3><b>Host:</b> {html.escape(infra_label)}"
                         f"<br><b>From:</b> {html.escape(src)}<br><b>Log:</b> <code>{html.escape(shown)}</code>")
            api.notify_teams(teams_msg, "security")
            api.log(f"Security event [{kind}] on {infra_label} from {src}")
