# Case Study 02: Botnet Turf War, Staging Probes & Payload Telemetry (Dec 26-27, 2026 UTC)

A sanitized, summary-statistics-only analysis of live attacker activity captured on the OCI **Cowrie SSH/Telnet honeypot** during **December 26-27, 2026 UTC**. No raw `cowrie.json` logs, attacker source IPs, plaintext credentials, or clickable/raw malicious URLs are included in this document.

---

## 1. Capture Summary & Protocol Split

| Metric | Verified Count | Analyst Note |
| :--- | ---: | :--- |
| Log Volume / Events | `13M` / `15,793+` events | Single UTC day (`2026-12-27`) capture snapshot |
| Unique Attacker IPs | `39` | Distinct external sources interacting with the sensor |
| Unique Credential Strings Tested | `67` | Automated dictionary and IoT default auth values |
| Successful Logins | `404` | Post-authentication interactive/scripted sessions |
| Executed Commands | `9,803` | Heavy automated post-auth shell activity |
| `file_download` Events | `476` | Mixed remote fetch (HTTP/FTP) and direct hex/script drops |
| Telnet Connects (`dst_port=2223`) | `424` | Dominant campaign vector (~5.1x higher than SSH) |
| SSH Connects (`dst_port=2222`) | `83` | Lower-volume targeted SSH probes |

*Scanner Noise Note:* Automated web crawlers occasionally hit the exposed Telnet/SSH listener and submitted **`GET / HTTP/1.0`** verbatim as a username string. Separating accidental HTTP noise from authentic credential spraying keeps brute-force metrics clean.

---

## 2. Top Targeted Usernames

| Rank | Username | Attempts | Typical Device / Campaign Context |
| :---: | :--- | ---: | :--- |
| 1 | `root` | `160` | Universal default Linux/IoT privileged target |
| 2 | `admin` | `94` | Routers, DVRs, IP cameras, and SOHO gateways |
| 3 | `usradmin` | `38` | Embedded ISP/CPE router management account |
| 4 | `support_gp` | `37` | GPON/optical router vendor support profile |
| 5 | `supportadmin` | `36` | Embedded network appliance support login |
| 6 | `1111` | `36` | Default numeric vendor/factory login pattern |

---

## 3. Rival-Botnet Turf War (Process Killer Loops)

Captured post-auth sessions spent thousands of commands hunting and terminating competing IoT malware families before staging their own payloads:

1. **Static-Binary `/proc/*/maps` Hunter (`1,625` hits):** Enumerated memory mappings across active PIDs, targeting running processes that lacked `/lib/`, `/lib64/`, or `.so` shared-library paths (a strong fingerprint of statically linked rival botnet binaries) and issuing `kill -9`.
2. **`/proc/mounts` Bind-Mount Process-Hiding Killer (`1,623` hits):** Parsed mounted filesystems to detect rival malware abusing bind mounts over `/proc` paths to conceal active PIDs from standard tools.
3. **`/proc/self/cmdline` Self-Protection Check (`328` hits):** Inspected the running shell/process command line so the killer loop avoided terminating its own loader session mid-execution.

---

## 4. 7-Directory Writable & Executable Staging Probe

Before attempting download or execution, automated loaders probed seven common Linux directories for write and execute permissions using the pattern **`> /dir/0 && chmod 777 /dir/0 && /dir/0`**:

| Directory | Probe Hits | Security Implication |
| :--- | ---: | :--- |
| `/tmp` | `293` | Default world-writable staging folder; often left executable |
| `/var` | `288` | Persistent runtime/log tree; should not allow arbitrary user exec |
| `/var/tmp` | `286` | Survives reboots unlike some `/tmp` tmpfs mounts |
| `/var/run` | `264` | Runtime PID/socket location (`tmpfs`); high-value for loaders |
| `/dev` | `249` | Device node directory; writable only by misconfigured or root shells |
| `/dev/shm` | `230` | Shared-memory RAM disk; popular for fileless/disk-avoidant execution |
| `/etc` | `213` | Writable only in privileged contexts; also targeted for persistence |

---

## 5. Payload Telemetry & Sample SHA-256 IOCs

- **Unique Payloads:** `55` unique SHA-256 hashes observed across the capture window.
- **Transport Breakdown:** Cleartext **HTTP** (`228` fetches) and cleartext **FTP** (`130` fetches).
- **Payload Types:** `299` **`.sh`** shell loader scripts and `193` **extensionless binaries** (typical multi-architecture ELF botnet drops).

Ten verified sample SHA-256 indicators (non-clickable plain text; zero source URLs or domains published):

| # | SHA-256 Hash | Delivery / File Type |
| :---: | :--- | :--- |
| 01 | `5719bf7113fb6d32a1d54a8b2acb325775e1b775acd7d122a4022bd71ce61394` | HTTP / `.sh` script |
| 02 | `dec90188c022f8be762d1019613d9c1bf25beba5583e8ad1699aad59f763add2` | FTP / `.sh` script |
| 03 | `f533f666179c215da97d8154ecb73df394eccc2a8edbb21b6f14d31b4fc75d77` | HTTP / `.sh` script |
| 04 | `b77903876f2576f16e26ea5c4f3d0fc25df203993022688d9b1e37ac55a99df5` | HTTP/FTP / extensionless binary |
| 05 | `64477778e68be75255eae6240a770baf3d535bbd4ddf94d2166a250e85afbedc` | Direct write / extensionless binary |
| 06 | `407f61453ab3f6382b270c02db950539f506aa2a2020da92be273e6c2d029a4d` | Direct write / extensionless binary |
| 07 | `dea6ea54f93fc253cf4eae6c18e9b212a1884bfc905ac48e1b1b8d2db11dfefa` | HTTP/FTP / extensionless binary |
| 08 | `5ab565ab4e4eae7a899a764ad2f7d696d099573a8a3f2ca344b1068dd3cae19d` | HTTP/FTP / extensionless binary |
| 09 | `6c3e6b81a0fff18deefa8f56bed54bfc16b4f6cc4338eb2b8370505e10bcb564` | Direct write / extensionless binary |
| 10 | `dc2b0d7ec0ca49ffa9b9863711d6ef2cc149e6ae850543f1f857dbab7d82caa7` | Direct write / extensionless binary |

---

## 6. MITRE ATT&CK Mapping

| Technique ID | Name | Observed Honeypot Behavior |
| :--- | :--- | :--- |
| **`T1110`** | Brute Force | `67` unique credential strings across `root`, `admin`, `usradmin`, `support_gp`, `supportadmin`, and `1111` yielding `404` logins. |
| **`T1057`** | Process Discovery | Enumeration of `/proc/*/maps` (`1,625` hits) and `/proc/self/cmdline` (`328` hits) to identify competing processes. |
| **`T1562` / `T1564`** | Impair Defenses / Hide Artifacts (Hidden Processes) | Rival-botnet `kill -9` sweeps and `/proc/mounts` checks (`1,623` hits) targeting bind-mounted hidden processes. |
| **`T1083`** | File and Directory Discovery | Automated probing of 7 system paths (`/tmp`, `/var`, `/var/tmp`, `/var/run`, `/dev`, `/dev/shm`, `/etc`) for writable execution. |
| **`T1105`** | Ingress Tool Transfer | `476` `file_download` events pulling `.sh` scripts and extensionless binaries over cleartext HTTP (`228`) and FTP (`130`). |

---

## 7. Blue-Team Hardening Takeaways

- **Mount Staging Directories `noexec,nosuid,nodev`:** Apply strict mount flags on `/tmp`, `/var/tmp`, and `/dev/shm` so even a writable drop (`chmod 777`) cannot execute ELF binaries directly from common staging paths.
- **Restrict Egress Cleartext HTTP/FTP from Servers:** Block outbound `TCP/80` and `TCP/20-21` from Linux servers and IoT/OT appliances by default; route approved patching strictly through an authenticated proxy or repository mirror.
- **Disable Telnet Permanently:** Replace exposed Telnet (`23`/`2223`) with SSHv2 enforcing key-based authentication, `PermitRootLogin no`, rate limiting, and centralized Syslog/SIEM monitoring.

---

## 8. Copy-Ready Behavioral Splunk SPL Detection Queries

### Query 1: Rival-Botnet `/proc/*/maps` & `/proc/mounts` Killer Loops
```spl
index=net_syslog sourcetype=cowrie:json eventid="cowrie.command.input"
| where match(input, "/proc/.*/maps|/proc/mounts|/proc/self/cmdline|kill\s+-9")
| eval indicator=case(
    match(input, "/proc/.*/maps"), "proc_maps_static_hunter",
    match(input, "/proc/mounts"), "proc_mounts_hiding_check",
    match(input, "/proc/self/cmdline"), "proc_self_cmdline_guard",
    true(), "kill_9_sweep"
  )
| stats count as hits dc(src_ip) as unique_src_ips dc(session) as sessions by indicator
| sort -hits
```

### Query 2: Writable-Directory `chmod 777` Staging Probes
```spl
index=net_syslog sourcetype=cowrie:json eventid="cowrie.command.input"
| where match(input, "chmod\s+777") AND match(input, "/(tmp|var/tmp|var/run|var|dev/shm|dev|etc)/")
| rex field=input "(?<probe_dir>/(?:var/tmp|var/run|dev/shm|tmp|var|dev|etc))/"
| stats count as probes dc(src_ip) as unique_src_ips values(session) as sample_sessions by probe_dir
| sort -probes
```

### Query 3: Hourly Telnet (`2223`) vs. SSH (`2222`) Connection Spikes
```spl
index=net_syslog sourcetype=cowrie:json eventid="cowrie.session.connect" dst_port IN (2222, 2223)
| eval proto=if(dst_port=2223, "Telnet_2223", "SSH_2222")
| timechart span=1h count by proto
```

---

## Addendum: All-Time Splunk Validation & TRUNCATE=65536 Fix (Dec 26, 2026)

Extended all-time Splunk queries (`index=net_syslog sourcetype=_json`) across the full ingested dataset confirmed both the rival-botnet killer loop evolution and the complete 13-directory writable-staging fallback order, while exposing a silent event-truncation issue in `splunkd.log`. No raw attacker IP addresses are listed inline below.

### All-Time Query #1: Rival-Botnet Killer Loops (`96,967` Events)
- **Volume Concentration:** **`96,967`** matching events total. A single attacker source IP accounted for **`48,534`** `/proc/*/maps` hits plus **`48,402`** `/proc/mounts` hits (**`96,936`** combined).
- **Evolved Second Variant:** Across **6 additional source IPs**, a newer loop inspected `/proc/$pid/comm` and explicitly whitelisted `"ash"|"sh"|"telnetd"` so the killer avoids terminating its own active shell session.

![All-Time Splunk Rival-Killer Query 96967 Events](../assets/splunk-rival-killer-96967.png)

### All-Time Query #2: `chmod 777` Drop Probes (`77,679` Events)
Across **`77,679`** matching events, automated loaders followed an exact descending **13-directory** fallback chain:

| Rank | Target Directory | Event Count |
| :---: | :--- | ---: |
| 1 | `/tmp` | `9,036` |
| 2 | `/var` | `8,899` |
| 3 | `/var/tmp` | `8,746` |
| 4 | `/var/run` | `7,992` |
| 5 | `/dev` | `7,094` |
| 6 | `/dev/shm` | `6,375` |
| 7 | `/etc` | `5,805` |
| 8 | `/mnt` | `5,332` |
| 9 | `/usr` | `4,997` |
| 10 | `/boot` | `4,706` |
| 11 | `/home` | `4,459` |
| 12 | `/root` | `4,237` |
| 13 | `/data` | `1` |

![All-Time Splunk Drop Probe Query 77679 Events](../assets/splunk-noexec-drop-probes-77679.png)

### Live Splunk Engineering Fix: `TRUNCATE = 65536`
- **Root Cause:** Auditing `splunkd.log` revealed `LineBreakingProcessor` silently truncating **`22,560+`-byte** attacker command payloads at Splunk's default **`10,000`-byte** line limit, risking partial JSON parses and missed indicators.
- **Remediation:** Added a scoped `props.conf` stanza `[source::/var/log/oci-cowrie/cowrie.json]` setting **`TRUNCATE = 65536`** under non-root `splunk:splunk` ownership, followed by a verified clean Splunk restart.
