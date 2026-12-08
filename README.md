# TRACE v2.0 — Threat Reconstruction and Analysis of Compromised Environments

Lightweight, cross-platform (Linux, Windows, macOS) Digital Forensics and Incident Response (DFIR) CLI utility.

## Key Capabilities
- **Stage 1 (Live Read-Only & Opt-In Containment)**: Zero-bloat CLI acquisition (`trace scan`) and explicit opt-in containment (`trace contain --confirm`) with process suspension (`SIGSTOP`/`NtSuspendProcess`), host firewall IP blocking (`iptables`/`nftables`/`netsh`/`pfctl`), and Fernet-encrypted quarantine vaulting.
- **Stage 2 (Export Analysis & Offline Reporting)**: Modular parsers for Linux (`journald`, `syslog`, `auth.log`, `auditd`), Windows (`.evtx`, XML/JSON Event Logs, `.wer`, `.dmp`), macOS (Unified Logging, `.ips`/`.crash`, `launchd` `.plist`), and Network/DNS logs.
- **Zero-Execution Static Analysis**: SHA-256/SHA-1/MD5 hashing, Shannon entropy, and PE/ELF/Mach-O header inspection without executing binaries.
- **Deterministic Correlation & MITRE ATT&CK**: Crash-to-execution correlation, suspicious parent-child lineage, auth brute-force detection, persistence detection, and 12-tactic ATT&CK matrix with calibrated confidence labels.
- **Fast JSON & Self-Contained Offline HTML IR Report**: Embedded JSON payload (`orjson`/`ujson`/stdlib `json`) powering an interactive dark-mode Incident Response dashboard with zero external CDN dependencies and zero placeholders.

## Quick Start

```bash
pip install -e .
trace version

# Stage 1: Live read-only scan
trace scan --export ./investigation-001/ --report ./live_ir.html

# Stage 2: Analyze an exported evidence bundle (Linux/Windows/macOS)
trace analyze --source ./examples/sample_incident/ --report ./ir_report.html --json ./ir_report.json --txt ./ir_report.txt

# Static executable inspection (zero execution)
trace inspect ./examples/sample_incident/files/payload.elf

# Run test suite
python3 -m unittest discover -s tests -v
```
