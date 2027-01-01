# OCI Cowrie Honeypot & Splunk SOC Lab

A live, cloud-hosted **Cowrie SSH/Telnet honeypot** deployed on Oracle Cloud Infrastructure (OCI), piped via a **5-minute automated sync pipeline** into a local Ubuntu **Splunk Enterprise** instance (`index=net_syslog`). The sensor captured **1.22M+ real-world attacker events** during its first week of operation.

> **Sanitization Notice:** All SPL queries, host references, and examples in this repository are sanitized templates using generic placeholders (`index=net_syslog`, `sourcetype=cowrie:json`, `<SPLUNK_HOST>`, and RFC 5737 documentation IPs such as `192.0.2.x`). No raw logs, credentials, private IPs, or personal identifiers are published here.

---

## Architecture

```text
+--------------------+      +-----------------------+      +----------------------------------+
| Internet Attackers | ---> | OCI Cowrie Honeypot   | ---> | Automated Sync Pipeline          |
| (SSH / Telnet)     |      | (Cloud Sensor Node)   |      | (cron + scp/rsync pull, 5-min)   |
+--------------------+      +-----------------------+      +----------------------------------+
                                                                             |
                                                                             v
                            +-----------------------+      +----------------------------------+
                            | 9 Saved Threat        | <--- | Ubuntu Local Splunk Enterprise   |
                            | Detection Reports     |      | (index=net_syslog)               |
                            +-----------------------+      +----------------------------------+
```

---

## Real Triage Highlights

Key findings from reviewing week-one telemetry (details sanitized):

- **Volumetric Noise vs. Targeted Threats:** Just **2 Telnet source IPs** accounted for **~82.4%** of the 1.22M+ captured events. Rather than dropping telemetry upstream, SPL filtering separates high-volume scanning from lower-volume, targeted SSH intrusions.
- **Coordinated `/24` Botnet Clustering:** Grouping top offenders by `/24` subnet exposed multiple distinct IPs firing nearly identical event counts - a strong indicator of scripted, coordinated botnet activity rather than isolated opportunistic scans.
- **Classic 5-Step Mirai-Style Execution Recipe:** Captured post-authentication shell commands consistently followed a five-stage IoT malware pattern:
  1. `/proc` rival-killer loop (terminating competing malware processes)
  2. Writable-directory probes (`/tmp`, `/var/run`, `/dev/shm`, etc.)
  3. Multi-architecture loader attempts (`curl`, `wget`, `tftp`, `ftpget`)
  4. `busybox echo -ne` hex-encoded ELF dropper fallback
  5. Cleanup of temporary artifacts after execution
- **Hash vs. Behavior Detection Gap:** Several SHA-256 malware drops appeared with **blank download URLs** because attackers wrote ELF binaries directly via `echo -ne` hex redirection instead of fetching from a remote HTTP/TFTP host. Static URL/hash rules miss mutated or direct-write payloads; behavioral SPL rules catch the write pattern reliably.
- **Timestamp-Parsing & Sensor-Health Lesson:** Auditing saved searches uncovered a legacy all-time malware drop query mislabeled as a "Sensor Health Check." Because it had no time bucketing, it could not confirm ingestion continuity or catch sync stalls. It was preserved for documentation and replaced with an hourly `timechart` health monitor.

For the full methodology, see [docs/triage-playbook.md](docs/triage-playbook.md).

- **Case Study 02 (Dec 26-27, 2026 UTC):** See [docs/case-study-02-botnet-turf-war-and-staging.md](docs/case-study-02-botnet-turf-war-and-staging.md) for sanitized summary stats on rival-botnet `/proc/*/maps` & `/proc/mounts` killer loops, 7-directory `chmod 777` staging probes, 10 sample SHA-256 IOCs, MITRE ATT&CK mapping, and 3 Splunk SPL detections.

### Bonus Operational Catch: Silent-Sensor Logrotate Audit (Dec 26, 2026)

- **Observation:** During a sensor-health check, active log files (`eve.json` and `fast.log`) remained at **0 bytes** after the **00:13** midnight `logrotate` run, while rotated files **`eve.json.1` (`238M`)** and **`fast.log.1` (`238K`)** continued updating through **09:13**.
- **Root Cause & Fix:** The sensor process retained open file descriptors to the rotated `.1` files instead of reopening the newly created active paths. Issuing **`SIGHUP`** triggered an immediate log reopen so telemetry resumed writing to `eve.json` and `fast.log`.
- **SOC & ATT&CK Takeaway:** Maps to **MITRE ATT&CK `T1562` (Impair Defenses)** / sensor-health monitoring. A zero-byte active log file looks identical to a quiet network in downstream dashboards unless ingestion continuity and post-rotation log reopening are actively verified.

---

## Live Splunk Evidence

### Rival-Botnet Killer Loop Detection (96,967 Hits)
![Screenshot](assets/splunk-rival-killer-96967.png)

### Writable-Directory Dropper Probes (77,679 Hits)
![Screenshot](assets/splunk-noexec-drop-probes-77679.png)

## 9 Saved Splunk Reports

All queries live under [`spl-queries/`](spl-queries/) as sanitized, commented `.spl` templates:

| # | Report File | Purpose | Signal-to-Noise Note |
|---|-------------|---------|----------------------|
| 01 | [01_top_attackers.spl](spl-queries/01_top_attackers.spl) | Ranks source IPs by event count, sessions, ports, and `/24` subnet | High volume; quickly exposes top scanners and `/24` botnet clusters |
| 02 | [02_top_attacker_commands.spl](spl-queries/02_top_attacker_commands.spl) | Aggregates executed shell commands (`cowrie.command.input`) | High signal for surfacing Mirai-style execution recipes |
| 03 | [03_top_login_credentials.spl](spl-queries/03_top_login_credentials.spl) | Ranks attempted `username`/`password` pairs and success counts | Moderate noise; reveals brute-force dictionaries and default creds |
| 04 | [04_malware_drops_clean.spl](spl-queries/04_malware_drops_clean.spl) | Lists SHA-256 payload drops, labeling blank-URL hex writes explicitly | High signal; surfaces both remote-fetch and direct-write binaries |
| 05 | [05_malware_drops_alltime_legacy.spl](spl-queries/05_malware_drops_alltime_legacy.spl) | Documents the legacy all-time drop query formerly mislabeled "Sensor Health Check" | Audit artifact only; unbucketed all-time counts cannot verify pipeline health |
| 06 | [06_real_sensor_health_hourly.spl](spl-queries/06_real_sensor_health_hourly.spl) | Monitors hourly ingestion volume by sourcetype (`timechart span=1h`) | Essential baseline; catches 5-minute sync stalls and timestamp drift |
| 07 | [07_successful_logins.spl](spl-queries/07_successful_logins.spl) | Details authenticated honeypot sessions for post-auth pivoting | High signal; isolates interactive sessions from failed brute force |
| 08 | [08_hex_dropper_behavior.spl](spl-queries/08_hex_dropper_behavior.spl) | Detects `echo -ne` + hex byte escapes + output redirect behavior | Very high signal; avoids noisy false positives from matching `busybox` alone |
| 09 | [09_ssh_only_no_telnet_noise.spl](spl-queries/09_ssh_only_no_telnet_noise.spl) | Isolates SSH activity (`dst_port=22`) while excluding Telnet flood noise | High signal; keeps the ~82.4% Telnet noise from masking SSH threats |

---

## Threat-Hunt Card (CS0-004 1.1, 1.3, 1.4, 1.5)

| Field | Value |
| --- | --- |
| **Hypothesis** | Attackers write ELF payloads directly via shell hex redirection (`echo -ne`) to evade URL and static hash detections. |
| **Data Source** | `index=net_syslog sourcetype=cowrie:json` (`<SPLUNK_HOST>`, sanitized lab sensor logs) |
| **ATT&CK Technique ID** | `T1059` (Execution) / `T1105` (Command and Control) |
| **Confidence Level** | `High` (hex byte writes with output redirect rarely occur in normal admin traffic) |

```spl
index=net_syslog sourcetype=cowrie:json eventid="cowrie.command.input"
| where match(input, "echo\\s+-n?e") AND match(input, "\\\\x[0-9a-fA-F]{2}") AND match(input, ">")
| stats count AS hits dc(session) AS sessions by src_ip
| sort -hits
```

**Ingestion & Rule Validation Notes:**
- **`props.conf`:** Set `TRUNCATE=65536` on the Cowrie JSON source stanza so long encoded shell payloads parse intact instead of truncating at Splunk's 10,000-byte default.
- **Wazuh Verification:** Validate parallel Wazuh XML rules offline with `/var/ossec/bin/wazuh-logtest` against sanitized sample events before reloading `<WAZUH_HOST>`.

---

## Future Improvements

- **MITRE ATT&CK Tagging:** Map high-confidence Cowrie events and command signatures (e.g., brute force, ingress tool transfer, command execution) to ATT&CK technique IDs in Splunk macros.
- **Threat-Intel Lookups:** Add automated CSV/KV-store Splunk Lookups for ASN, GeoIP, and abuse-reputation enrichment at search time.
- **Automated IOC Extraction:** Schedule a nightly job to parse unique SHA-256 hashes, C2 URLs, and repeat `/24` subnets into structured, defanged indicator lists.

---

## Contact

LinkedIn: [https://www.linkedin.com/in/kodyluckow](https://www.linkedin.com/in/kodyluckow)

---

## Live Splunk Telemetry (Updated Jan 1, 2027)

Fresh All-Time telemetry captured directly from Splunk (`index=net_syslog`): **1,226,946 total events**, **1,184,664 Cowrie events**, **605,950 attacker commands**, and **403 unique malware payload hashes** (live drops continuing into Jan 1, 2027).

### Total Event & Sourcetype Summary (1,226,946 events)
All-time index=net_syslog breakdown: _json (1,186,031), linux_ufw (29,403), syslog (11,512).

![Total Event & Sourcetype Summary (1,226,946 events)](assets/splunk-sourcetype-totals-1.22m.png)

### Cowrie Kill-Chain Event Funnel (1,184,664 events)
Full Cowrie eventid distribution across connects (45,971), logins (41,007), commands (605,950), file downloads (80,703), and direct-tcpip requests (2,253).

![Cowrie Kill-Chain Event Funnel (1,184,664 events)](assets/splunk-kill-chain-events-1.18m.png)

### Top Attacker Shell Commands (605,950 events)
Rival-botnet killers scanning /proc maps and mounts, deleted-binary hunters, recon, and writable-directory staging probes.

![Top Attacker Shell Commands (605,950 events)](assets/splunk-top-commands-605k.png)

### Top SSH Client Banners (24,492 events)
SSH-2.0-Go accounts for 20,951 (~85.5%) of banners, alongside Nmap, ZGrab, Fingerprintx, Paramiko, and HTTP scanners.

![Top SSH Client Banners (24,492 events)](assets/splunk-ssh-client-banners-24k.png)

### Malware Drops Volume Overview (403 unique hashes)
Zoomed-out view showing the breadth of 403 unique SHA-256 payload hashes across 24,799 download events.

![Malware Drops Volume Overview (403 unique hashes)](assets/splunk-malware-drops-volume.png)

### Malware Drops Top Hashes & Multi-Arch Loaders (24,799 events)
Top payload hits (5,061 hits across 13 IPs) and multi-arch loaders (arm5, arm7, mips, mipsel, x86_64).

![Malware Drops Top Hashes & Multi-Arch Loaders (24,799 events)](assets/splunk-malware-drops-top-hashes.png)

### Malware Drops Lower Slice (Live 01/01/2027 Activity)
IP- and URL-clean lower slice capturing an active 11-IP payload drop at 01:50 AM on Jan 1, 2027.

![Malware Drops Lower Slice (Live 01/01/2027 Activity)](assets/splunk-malware-drops-lower-slice.png)
