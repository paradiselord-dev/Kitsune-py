# Changelog

All notable changes to **Kitsune-py** (`kitsune-nids`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **Local PCAP/PCAPNG Sanitizer (`SPEC-SANITIZE-01`, `src/kitsune/sanitize.py`, `src/kitsune/cli.py`):**
  - Added stdlib-only streaming anonymizer/pseudonymizer supporting classic `.pcap` (LE/BE, µs/ns) and homogeneous Ethernet `.pcapng` (`SHB`/`IDB`/`EPB`) normalized to canonical little-endian `.pcap`.
  - Implemented Crypto-PAn `/24` prefix-preserving IPv4 projection into `100.64.0.0/10` (RFC 6598, `16,384` `/24` slots with linear 22-bit fallback; specials intact), bijective IEEE 802 LAA MAC rewriting (`0x02`, preserving null/broadcast/multicast), and bijective `802.1Q`/QinQ VLAN remapping (`100..4094`, opt-out `--preserve-vlan`).
  - Closed secondary leaks by default: zeroed L7 payloads (`--payload-mode zero`, or `ot-headers` retaining Modbus/TCP `502` MBAP + FC), cleared IPv4 options, TCP `TSval`/`TSecr`, ICMP error bodies (`3,4,5,11,12`), and Ethernet padding (*EtherLeak*), recalculating IPv4/TCP/UDP/ICMP checksums.
  - Added synthetic timestamp shifting (`t0 -> 2020-01-01T00:00:00Z`, opt-out `--preserve-timestamps`), unsupported EtherType dropping with `--strict` abort, automatic JSON custody manifest (`anonymized` vs. `pseudonymized`), fail-closed post-write `verify_no_leaks()` (deletes output and exits `2` on match), and optional `--map-out` (`0600` on POSIX).
  - Certified DoD 1–8 across `12` new unit/CLI/integration tests (`81` deterministic tests passing locally), including `AfterImage` $\mathbb{R}^{100}$ and `KitNET` RMSE invariance (`rtol=1e-12`) with `--preserve-timestamps` plus exact integer $\Delta t$ preservation on shifted traces.
- **NIC Edge-Drop Visibility (`BK-4B-06`, `src/kitsune/features/live.py`, `src/kitsune/siem.py`, `src/kitsune/cli.py`):**
  - Added portable `sysfs` `rx_dropped` counter reading (`read_interface_rx_dropped`) with safe reset clamping (`max(0, end - start)`) and `None`/`N/A` fallback on non-Linux hosts.
  - Exposed `nic_rx_dropped_delta` in closing `session_summary` (`NDJSON v1.0`) and `KITSUNE-HEALTH-001` (`CEF:0` `cs4` / `cs4Label=NicRxDroppedDelta`, intermediate severity `3` preserving `tx_delta` and `kernel_drops` precedence).
  - Added an explicit CLI warning in `kitsune live` when `nic_rx_dropped_delta > 0` while `kernel_drops == 0` to surface hypervisor/NIC/vSwitch edge drops automatically (`69` deterministic tests).
- **Local PCAP Sanitizer Specification (`docs/SPEC-SANITIZE-01.md`):**
  - Published the formal `v0.7.0` design specification for `kitsune sanitize` aligned with IETF RFC 6235/6598, IEEE 802 LAA, ISO/IEC 20889/27037, NIST SP 800-86, GDPR/ENISA, and NIS2/IEC 62443, defining exact `AfterImage`/`KitNET` RMSE invariance criteria and *fail-closed* `leak_check` verification.

---

## [0.6.0] - 2026-12-20

### Added
- **Block 4B Passive SPAN Field Validation & Governance Docs (`docs/acta-bloque-4b.md`, `docs/lessons-learned-and-backlog.md`, `docs/DOC-OPS-KITSUNE-FIELD-01.md`):**
  - Certified end-to-end hardware SPAN capture on `LAB-KITSUNE-01` (`ens192`, `802.1Q` + Modbus/TCP) with zero transmitted packets (`tx_delta: 0`, `nic_tx_delta: 0`, `passive_silence_ok: true`) and `kernel_drops: 0`.
  - Recorded SHA-256 chain of custody for post-grace anomaly detection (`9,005` frames, `4,226` alerts, `tau: 0.141685`) and 300s soak telemetry (`4,686` frames, `15.84 fps`, steady-state RSS plateau at `~161.4 MiB`).
  - Documented ESXi `vSwitch` uplink binding checks, `systemd` `AF_NETLINK` + quoted `--bpf` requirements, L2/STP SPAN filtering rules, and prioritized pre-`v0.6.0` backlog (`BK-4B-01` to `BK-4B-06`).
- **Low-Variance Calibration Guard (`src/kitsune/threshold.py`, `kitsune live`):**
  - Added `--min-sigma-log` CLI floor option and `assess_baseline_variance()` with automatic warning when calibrated `sigma_log < 0.15`, mitigating jitter false positives on hyper-periodic SCADA polling baselines.
- **SIEM Telemetry & Audit Formatters (`src/kitsune/siem.py`, `kitsune live`):**
  - Added normalized `NDJSON v1.0` schema (`probe_id`, `timestamp_iso`, `snr`, `severity`, `baseline` metadata, and closing `session_summary` passive-silence record).
  - Added ArcSight `CEF:0` export (`--format cef`, `--probe-id`) with `KITSUNE-ANOM-001`, `KITSUNE-TEL-001`, and `KITSUNE-HEALTH-001` events plus automatic severity escalation on `tx_delta > 0` or `kernel_drops > 0`.
- **Kernel-Space BPF Filtering (`src/kitsune/features/bpf.py`, `kitsune live --bpf`):**
  - Added zero-dependency cBPF compilation via `ctypes`/`libpcap` (`compile_bpf`) and kernel socket attachment via `SO_ATTACH_FILTER` (`attach_bpf`) executed strictly before `bind()` in `AFPacketCapture`.
  - Added line-buffered telemetry output (`buffering=1`) on `kitsune live --out` for immediate SIEM alert flushing in `--alerts-only` mode.
- **Least-Privilege Sensor Deployment & Soak Telemetry (`deploy/`, `scripts/soak_telemetry.py`):**
  - Added hardened `systemd` unit (`deploy/kitsune-sensor.service`) and environment template (`deploy/kitsune-sensor.env.example`) using `AmbientCapabilities=CAP_NET_RAW`, `RestrictAddressFamilies=AF_PACKET AF_NETLINK ...`, `ProtectSystem=strict`, `MemoryMax=1536M`, and graceful `SIGTERM` summary flushing (`BK-4B-01`).
  - Added stdlib-only soak-test collector (`scripts/soak_telemetry.py`) auditing `/proc` (`VmRSS`, `VmHWM`, global & post-`--warmup-sec` steady-state OLS RSS slope in KB/h, CPU %), `sysfs` passive silence (`nic_tx_delta == 0`), and self-contained closing `soak_summary` NDJSON persistence (`BK-4B-03`, `BK-4B-04`).
- **Deterministic Test Coverage Expansion (`65` tests, portable Linux & Windows CI):**
  - Added portable unit suites (`test_bpf.py`, `test_siem.py`, `test_threshold_guard.py`, `test_cli_live.py`, `test_cli_batch.py`, `test_live_afpacket.py`, `test_soak_telemetry.py`), including quoted `--bpf`/`--format`/`--out` CLI help verification (`BK-4B-05`).

### Changed
- Upgraded GitHub Actions CI workflow (`.github/workflows/ci.yml`) to `actions/checkout@v7` and `astral-sh/setup-uv@v9.0.0`, removing Node.js 20 deprecation warnings and cleaning duplicate CLI entrypoint checks.

### Planned
- Physical `802.1Q` / Modbus `FC 0x06` cold-baseline validation and 24/7 soak-test certification on `LAB-KITSUNE-01` (`LAB-IND-01`, ESXi 2 GB passive appliance) for `v0.6.0`.

---

## [0.5.0] - 2026-12-08

### Added
- **`kitsune live` Passive SPAN/TAP Sensor (`src/kitsune/features/live.py`):**
  - Pure-Python Linux `AF_PACKET` (`ETH_P_ALL`) live L2 packet ingestion with zero intermediate PCAP files and zero `pandas` overhead.
  - Native Ethernet, `802.1Q` VLAN, IPv4, and ARP decoding with raw L2 fallback.
  - Full online lifecycle phases (`FM_GRACE`, `AD_GRACE`, `BURN_IN`, `CALIBRATION`, `EXEC_MONITOR`) with automated log-normal threshold (`tau`) calibration and manual `--tau` override.
  - Kernel integrity telemetry via `PACKET_STATISTICS` (`rx_packets`, `kernel_drops`, `tx_delta`) and streaming `NDJSON`/`CSV` output (`--alerts-only`).
- **Physical 3-Node SPAN & OT/SCADA Modbus/TCP Benchmarks:**
  - Certified hardware passive validation (`0 TX`, `0 drops`) across `LAB-ATK-01` -> FortiGate 30E `sw0` SPAN -> `LAB-LNX-02` (`enp3s0`) for Mirai Live Baseline (`0.000%` FPR), Modbus/TCP Rogue Station (`AUC = 1.0000`, `TPR = 99.86%`), and Stealth HMI Spoofing (`AUC = 0.9975`, `TPR = 100.00%` on direct writes).
- **Operational Tooling & Documentation:**
  - Passive SPAN interface verification script (`scripts/verify_span.sh`).
  - Step-by-step packet processing pipeline guide, offline Suricata 8.0.3 vs Kitsune `v0.4.0` contrast on `mirai.pcap`, and pedagogical guide with canonical index for the 100 `AfterImage` features.

### Changed
- Documented `kitsune live` SPAN sensor capabilities and OT/SCADA Modbus/TCP benchmarks in `README.md`.
- Added `kitsune live --help` verification to the cross-platform CI matrix.

### Fixed
- Stripped ANSI escape sequences in the `kitsune live --help` CLI test to ensure deterministic assertions on Linux CI.
- Set `NO_COLOR: "1"` and `TERM: "dumb"` in GitHub Actions job `env:` for Windows PowerShell compatibility.

---

## [0.4.0] - 2026-12-02

### Added
- **Canonical Package Layout & Entrypoints:**
  - Migrated flat modules to the canonical `src/kitsune/` layout and added `python -m kitsune` (`__main__.py`) execution support.
  - Established unified Typer CLI entrypoint and integrated `--skip-grace` aligned with the NDSS 2018 Mirai split.
- **Reproducible Tooling & Cross-Platform CI:**
  - Migrated dependency management to Astral `uv` (`uv.lock`, `.python-version` pinned to `3.11`) and expanded GitHub Actions CI matrix across `ubuntu-24.04` and `windows-latest` (`Python 3.10–3.12`) with CLI smoke checks.
  - Added regression tests for Windows `cp1252` stdout encoding and module entrypoint execution.
- **Full-Trace Mirai Validation & Benchmarks:**
  - Added L2 virtual bus harness, full 764k-packet Mirai trace telemetry (`docs/mirai_full_rmse.png`), empirical Kitsune vs Suricata 8.0.8 benchmark report (`BENCH-03`), and canonical forensic evaluation reports.
  - Added 1-click Google Colab Mirai quickstart notebook and updated `TECH_MEMO` specifications to `v0.4.0`.

### Changed
- Modernized `pyproject.toml`, license metadata, and `requires-python` constraints (`3.10–3.12`).
- Organized artifact generation scripts under `scripts/` and aligned `README.md` to the canonical NDSS 2018 baseline.

### Fixed
- Added defensive clipping (`[-1.0, 2.0]`) to `dA` normalization to prevent RMSE explosion.
- Enforced UTF-8 stream encoding (`reconfigure(encoding="utf-8", errors="replace")`) placed after `from __future__ import annotations` for Windows consoles and CI runners.
- Resolved case-sensitive Linux import targets, `GITHUB_PATH` CLI resolution on Windows, Matplotlib LaTeX rendering in Colab, and UTF-8 mojibake / `0xA0` artifacts in documentation.

---

## [0.3.1] - 2026-10-18

### Added
- Deterministic `AfterImage` `R^100` vector tests, `corClust` upper-bound (`m <= 10`) assertions, and `KitNET` signature parity tests.
- Synthetic OS scan benchmark trace, bilingual architecture whitepapers, and Core Engineering Specifications (CES, GRD/EQF 7).
- Automated multi-OS GitHub Actions test pipeline with concurrency controls, explicit permissions, coverage targeting, and 10-minute job timeouts.

### Changed
- Harmonized asymptotic complexity math and documentation across `README.md` and CES specs to reflect empirical `R^100` dimensionality and KaTeX-compatible `\mathrm` notation.
- Updated persistent NDSS 2018 DOI link and streamlined README badges.

### Fixed
- Fixed raw string escape path for the `tshark` executable in `FeatureExtractor`.
- Injected `Cython` dependency in CI to resolve `pyximport` build failures.

---

## [0.3.0] - 2026-10-07

### Added
- **Periodic `O(1)` State-Pruning:** Implemented bounded state pruning in `AfterImage` (`incStatDB`) to prevent memory exhaustion under DoS / high-cardinality traffic (NDSS Sec. VI).
- **NDSS 2018 Sec. V-C Metrics & Dynamic Thresholding:** Added log-normal dynamic threshold (`tau`) calibration, statistical evaluation engine (`metrics.py`), and `kitsune eval` CLI command.
- **Initial Test Suite & Field Guides:** Implemented `pytest` suite for `AfterImage` and `KitNET` with multi-OS CI (`libpcap` + `PYTHONPATH`), semilog Mirai benchmark plot, and practical field guides in Spanish and English.

---

## [0.2.0] - 2026-09-27

### Added
- Modernized packaging with `pyproject.toml`, initial CLI interface, safe iterative pipeline, automated anomaly visualization, and evaluation scripts.
- Pedagogical presentations for Kitsune, AfterImage, and KitNET, plus `.gitignore` rules for local caches and PCAP artifacts.

### Fixed
- Updated deprecated NumPy aliases for Python 3.11 and NumPy 2.x compatibility.

---

[Unreleased]: https://github.com/kitsune-research/Kitsune-py/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/kitsune-research/Kitsune-py/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/kitsune-research/Kitsune-py/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/kitsune-research/Kitsune-py/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/kitsune-research/Kitsune-py/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/kitsune-research/Kitsune-py/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/kitsune-research/Kitsune-py/releases/tag/v0.2.0
