# Threat Triage Playbook

A concise, one-page methodology used to separate noise from actionable risk in the OCI Cowrie-to-Splunk SOC lab.

---

## 1. Separating Volumetric Noise from Real Risk

In week one, two Telnet source IPs generated roughly **82.4%** of ~937,000+ total events. Without disciplined triage, high-volume scanning obscures quieter, higher-risk SSH activity.

| Approach | When to Use | Trade-Off |
|----------|-------------|-----------|
| **SPL Filtering** (preferred for analysis) | Exploring trends, pivoting on SSH sessions, building analyst dashboards | Keeps 100% of raw telemetry intact for historical audit and botnet clustering |
| **Upstream Firewall Block** | Protecting sensor availability (CPU, disk, bandwidth) during active floods | Permanently drops visibility into blocked sources and their payload evolution |

**Rule of Thumb:** Never blind the sensor just to clean up a dashboard. Filter noisy protocols (`dst_port!=23`) or known flood IPs (e.g., RFC 5737 placeholders `192.0.2.10`, `192.0.2.11`) inside analyst views like [`09_ssh_only_no_telnet_noise.spl`](../spl-queries/09_ssh_only_no_telnet_noise.spl), while preserving raw ingestion in `index=net_syslog`.

---

## 2. Hash vs. Behavior Detection

Static indicators (SHA-256 hashes and download URLs) are fast to check, but attackers routinely defeat them:

- **1-Byte Mutations:** Changing a single trailing byte or padding character produces an entirely new SHA-256 hash without altering malware functionality.
- **Blank-URL Drops:** Attackers frequently avoid `curl`/`wget` altogether and write ELF payloads directly to disk using shell builtins (`echo -ne "\x7f\x45\x4c\x46..." > /tmp/bin`). Cowrie records the resulting file hash with an empty download URL.

**Detection Design Principle:** Pair hash inventories with resilient behavioral rules:

- **Too Broad (Noisy):** Alerting on `busybox` alone triggers on benign system checks, reconnaissance, and unrelated shell snippets.
- **Targeted Behavior (High Signal):** Alerting on `echo -ne` (or `echo -en`) **combined with** hex escape sequences (`\x[0-9a-fA-F]{2}`) **and** output redirection (`>`) catches direct hex ELF droppers regardless of file hash, path, or filename mutation.

See [`04_malware_drops_clean.spl`](../spl-queries/04_malware_drops_clean.spl) and [`08_hex_dropper_behavior.spl`](../spl-queries/08_hex_dropper_behavior.spl).

---

## 3. Data Integrity & Sensor-Health Checks

A quiet dashboard does not mean a quiet internet—it often means a broken pipeline or a misconfigured saved search.

### Lesson Learned: Verify What a Saved Report Actually Measures
During lab review, an existing saved search titled **"Sensor Health Check"** turned out to be an unbucketed all-time malware drop summary (`05_malware_drops_alltime_legacy.spl`). Because it returned historical rows across all time, it stayed populated even if the 5-minute sync stopped running.

### Standard Integrity Checklist
1. **Check Hourly Volume:** Run [`06_real_sensor_health_hourly.spl`](../spl-queries/06_real_sensor_health_hourly.spl) (`timechart span=1h count by sourcetype`) to confirm steady ingestion and immediately spot flatline drops caused by cron failures, SSH key issues, or disk saturation.
2. **Validate Timestamp Parsing:** Compare `_time` (parsed event timestamp) against `_indextime` (when Splunk indexed the event). Large lag spikes indicate either a stalled 5-minute sync or a `TIME_FORMAT` / timezone mismatch in `props.conf`.
3. **Confirm Protocol Diversity:** Verify both SSH (`dst_port=22`) and Telnet (`dst_port=23`) events appear in the index as expected, ensuring a single listener crash does not go unnoticed.
4. **Audit Saved-Search Names:** Periodically inspect report SPL alongside report titles so documentation, alerts, and analyst expectations stay aligned.

---

## Quick Triage Workflow

```text
1. Verify Sensor Health   -> 06_real_sensor_health_hourly.spl
2. Profile Volume/Subnets -> 01_top_attackers.spl
3. Strip Telnet Noise     -> 09_ssh_only_no_telnet_noise.spl
4. Pivot Authenticated    -> 07_successful_logins.spl -> 02_top_attacker_commands.spl
5. Inspect Payloads       -> 04_malware_drops_clean.spl + 08_hex_dropper_behavior.spl
```
