"""Home Assistant detector: updates, failed backups and numeric sensors
(batteries, disk and board temperatures, mains voltage, current, 3D print
failure) from the entity dump in homeassistant.log."""
import fnmatch
import json
import os
import re
from datetime import datetime, timezone
from sentinel import api
from sentinel import config as _cfg_mod

def _t(key, default):
    """Read a threshold from the ha_thresholds section of config.yaml, with a default."""
    return _cfg_mod.HA_THRESHOLDS.get(key, default)


def _globs(key):
    """List of glob patterns from the config (ha_thresholds), empty when missing."""
    val = _t(key, []) or []
    return [str(g).lower() for g in val] if isinstance(val, (list, tuple)) else [str(val).lower()]


def _matches(entity_id, patterns):
    return any(fnmatch.fnmatch(entity_id, g) for g in patterns)


# Message -> (Czech, English) sentence for the Sentinel UI (see describe()).
# The old Czech messages stay matched, so findings stored before the
# translation still read well.
_TEXTS = [
    (r"^(?:Update available|Dostupna aktualizace): (?P<n>.+)",
     "Dostupná aktualizace: {n}.", "Update available: {n}."),
    (r"^(?:Home Assistant backup failed|Selhani zalohovani HA): (?P<n>.+)",
     "Zálohování Home Assistantu selhalo: {n}.", "Home Assistant backup failed: {n}."),
    (r"^(?:Low battery|Slaba baterie) \((?P<v>[\d.]+)%\): (?P<n>.+)",
     "Slabá baterie ({v} %): {n}.", "Low battery ({v} %): {n}."),
    (r"^(?:Critical disk temperature|Kriticka teplota disku) \((?P<v>[\d.]+)C\): (?P<n>.+)",
     "Kritická teplota disku ({v} °C): {n}.", "Critical disk temperature ({v} °C): {n}."),
    (r"^(?:Server overheating|Prehrivani serveru) \((?P<v>[\d.]+)C\): (?P<n>.+)",
     "Přehřívání serveru ({v} °C): {n}.", "Server overheating ({v} °C): {n}."),
    (r"^(?:High board temperature|Vysoka teplota RPi desky) \((?P<v>[\d.]+)C\): (?P<n>.+)",
     "Vysoká teplota desky ({v} °C): {n}.", "High board temperature ({v} °C): {n}."),
    (r"^(?:Low voltage or power outage|Podpeti nebo vypadek v siti) \((?P<v>[\d.]+) V\): (?P<n>.+)",
     "Nízké napětí nebo výpadek v síti: {v} V ({n}).", "Low voltage or power outage: {v} V ({n})."),
    (r"^(?:High current draw|Vysoky odber proudu) \((?P<v>[\d.]+) A\): (?P<n>.+)",
     "Vysoký odběr proudu ({v} A): {n}.", "High current draw ({v} A): {n}."),
    (r"^(?:AI detected a likely 3D print failure|AI zjistila pravdepodobne selhani 3D tisku) \((?P<v>[\d.]+) %",
     "AI zjistila pravděpodobné selhání 3D tisku ({v} % jistota).",
     "AI detected a likely 3D print failure ({v} % confidence)."),
]

class Detector(api.BaseDetector):
    def __init__(self, name, config_params=None):
        super().__init__(name, config_params)
        # Highest voltage seen per entity. Without it there is no way to tell
        # "mains are down" from "the sensor measures a board rail (0-12 V)" or
        # "the machine is off and reports 0". All read 0.0 V, only the first is a fault.
        self.volt_file = os.path.join(
            getattr(_cfg_mod, 'LOG_DIR', '/var/log/sentinel/logs'), "ha_voltage_seen.json")
        self.volt_seen = self._load_volt_seen()

    def _load_volt_seen(self):
        try:
            with open(self.volt_file, 'r') as f:
                data = json.load(f)
            return {k: float(v) for k, v in data.items()} if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_volt_seen(self):
        try:
            with open(self.volt_file, 'w') as f:
                json.dump(self.volt_seen, f)
        except Exception:
            pass

    def _is_mains_voltage(self, entity_id, value):
        """Can this entity be trusted to measure mains voltage?

        A whitelist in the config decides; otherwise what the entity has
        shown before: a board rail never gets close to 230 V.
        """
        whitelist = _globs("voltage_entities")
        if whitelist:
            return _matches(entity_id, whitelist)
        floor = float(_t("voltage_mains_floor_v", 100.0))
        if value > self.volt_seen.get(entity_id, 0.0):
            self.volt_seen[entity_id] = value
        return self.volt_seen.get(entity_id, 0.0) >= floor

    def describe(self, message, lang):
        """Czech or English sentence for a message of this detector (None = unknown)."""
        for pattern, cs, en in _TEXTS:
            m = re.match(pattern, message or "")
            if m:
                return (en if lang == "en" else cs).format(**m.groupdict())
        return None

    popis = describe    # name used by Sentinel up to 2026.12.105

    def process(self, lines, file_path):
        if not file_path.endswith("homeassistant.log") or len(lines) < 2: 
            return
        
        # Find where the data starts
        start_idx = -1
        for i, line in enumerate(lines):
            if line.strip().startswith("SERVER: HomeAssistant"):
                start_idx = i
                break
                
        if start_idx == -1: 
            return

        try:
            raw_json = "".join(lines[start_idx+1:])
            entities = json.loads(raw_json)
        except json.JSONDecodeError:
            return

        telemetry_data = {}
        infra_label = api.get_infrastructure_label(file_path)
        # The entity list is complete, so after one pass we know exactly what
        # still applies: anything not in the set can be closed (battery charged,
        # temperature down, update installed). Before, such issues lingered until TTL.
        reported_keys = set()

        for entity in entities:
            entity_id = entity.get("entity_id", "").lower()
            state_val = str(entity.get("state")).lower()
            friendly_name = entity.get("attributes", {}).get("friendly_name", entity_id)
            friendly_name_lower = friendly_name.lower()
            
            # ---------------------------------------------------------
            # 1. IGNORED STATES AND SENSORS
            # ---------------------------------------------------------
            if state_val in ["unknown", "unavailable", "none", "null"]:
                continue
            if "threshold" in entity_id:
                continue
            # Own exceptions from the config, so a similar case can be
            # silenced without touching the code.
            if _matches(entity_id, _globs("ignore_entities")):
                continue

            # ---------------------------------------------------------
            # 2. TEXT STATES
            # ---------------------------------------------------------
            if entity_id.startswith("update.") and state_val == "on":
                key = f"HA_UPDATE|{entity_id}"
                reported_keys.add(key)
                api.report_problem(key, {
                    "status": "active",
                    "last_line": f"Update available: {friendly_name}",
                    "channel_type": "info",
                    "severity": "INFO",
                    "host": "HomeAssistant",
                    "cluster": infra_label,
                    "log_file": file_path,
                    "last_seen": datetime.now(timezone.utc).isoformat(),
                    "missing_count": 0
                })
                    
            elif "backup" in entity_id and state_val == "failed":
                key = f"HA_BACKUP_FAIL|{entity_id}"
                reported_keys.add(key)
                api.report_problem(key, {
                    "status": "active",
                    "last_line": f"Home Assistant backup failed: {friendly_name}",
                    "channel_type": "infra",
                    "severity": "CRITICAL",
                    "host": "HomeAssistant",
                    "cluster": infra_label,
                    "log_file": file_path,
                    "last_seen": datetime.now(timezone.utc).isoformat(),
                    "missing_count": 0
                })

            # ---------------------------------------------------------
            # 3. NUMERIC VALUES AND RULES
            # ---------------------------------------------------------
            try:
                numeric_val = float(state_val)
                telemetry_data[entity_id] = numeric_val
                
                is_problem = False
                severity = "WARNING"
                channel = "infra"
                msg = ""
                
                attrs = entity.get("attributes") or {}
                is_battery = (attrs.get("device_class") == "battery") or _matches(entity_id, _globs("battery_entities"))
                if is_battery and numeric_val < _t("battery_low_pct", 30.0):
                    is_problem, severity, msg = True, "WARNING", f"Low battery ({numeric_val}%): {friendly_name}"

                elif "temp" in entity_id and any(x in entity_id for x in ["hdd", "ssd", "nvme", "disk"]) and numeric_val > _t("disk_temp_critical_c", 70.0):
                    is_problem, severity, msg = True, "CRITICAL", f"Critical disk temperature ({numeric_val}C): {friendly_name}"

                elif "temp" in entity_id and ("proxmox" in entity_id or "nas" in entity_id) and numeric_val > _t("server_temp_critical_c", 60.0):
                    is_problem, severity, msg = True, "CRITICAL", f"Server overheating ({numeric_val}C): {friendly_name}"

                elif "temp" in entity_id and ("rpi" in entity_id or "octoprint" in entity_id) and numeric_val > _t("rpi_temp_warning_c", 60.0):
                    if "tool" not in entity_id and "bed" not in entity_id:
                        is_problem, severity, msg = True, "WARNING", f"High board temperature ({numeric_val}C): {friendly_name}"

                elif ("voltage" in entity_id or "napeti" in entity_id) and not any(x in entity_id or x in friendly_name_lower for x in ["battery", "bater"]):
                    # Only sensors that really measure the mains. Board rails
                    # (nct6683 and the like) and a machine that is off and
                    # reports 0.0 V are not a power outage.
                    if self._is_mains_voltage(entity_id, numeric_val) and (
                            numeric_val <= 0 or numeric_val < _t("voltage_min_v", 220.0)):
                        is_problem, severity, msg = True, "CRITICAL", f"Low voltage or power outage ({numeric_val} V): {friendly_name}"

                elif "current" in entity_id or "proud" in entity_id:
                    if numeric_val > _t("current_max_a", 8.0):
                        is_problem, severity, msg = True, "WARNING", f"High current draw ({numeric_val} A): {friendly_name}"

                elif "obico" in entity_id and "failure" in entity_id and numeric_val > _t("print_failure_pct", 60.0):
                    is_problem, severity, channel, msg = True, "CRITICAL", "3dprint", f"AI detected a likely 3D print failure ({numeric_val} % confidence)!"

                if is_problem:
                    key = f"HA_ALERT|{entity_id}"
                    reported_keys.add(key)
                    api.report_problem(key, {
                        "status": "active",
                        "last_line": msg,
                        "channel_type": channel,
                        "severity": severity,
                        "host": "HomeAssistant",
                        "cluster": infra_label,
                        "log_file": file_path,
                        "last_seen": datetime.now(timezone.utc).isoformat(),
                        "missing_count": 0
                    })
                        
            except ValueError:
                continue 

        # Complete state: whatever was not reported is over.
        api.reconcile_issues(["HA_ALERT", "HA_UPDATE", "HA_BACKUP_FAIL"],
                             reported_keys, host="HomeAssistant")

        self._save_volt_seen()

        if telemetry_data:
            api.save_telemetry_snapshot("HomeAssistant", telemetry_data)
