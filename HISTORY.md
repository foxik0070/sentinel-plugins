# Change history

## 2026.12.005

- **No device names in the code.** `availability_detector` had a built-in list of normally-off machines (now only `lifecycle.default_down_servers` in the config), `ha_detector` skipped one named device and recognised batteries by a private naming scheme (now `device_class: battery` plus optional `battery_entities`).
- **`detector_universal_security`: one finding per kind of event and source**, not per log line. A thousand failed logins from one address are one finding with a count; the AI task and the Teams message go out once, when it appears. The log line is escaped in the Teams message (the user name is chosen by the attacker) and passed to the AI inside the untrusted-data block.
- `temperature_detector`: `warn_limit` and `crit_limit` are parameters (75 / 85).
- `security_detector`: IPv6 and the standard `ipaddress` rules (carrier-grade NAT and documentation ranges no longer count as attackers), `min_attempts` parameter.
- `port_detector`: an unreadable or unsaveable baseline is logged instead of silently forgotten.
- `detector_windows`: only RDP (logon type 10) goes to the root audit by default (`audit_logon_types`); one malformed event no longer drops the rest of the batch.
- Tests 19 → 55: every detector, plus a check that every `api.` function the detectors call exists in Sentinel.

## 2026.12.004

- Code, comments, messages and tests in English. Detector messages (finding texts) are English; `ha_detector` and `availability_detector` supply Czech and English sentences for the UI through `describe(message, lang)`, including the old Czech messages. Keys of findings and config parameters are unchanged.
- README in English.
