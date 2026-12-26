# Kitsune NIDS (v0.6.0)
### Unsupervised Online Network Intrusion Detection via Ensembles of Autoencoders

[![Kitsune NIDS Core CI](https://github.com/kitsune-research/Kitsune-py/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kitsune-research/Kitsune-py/actions/workflows/ci.yml)
[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://www.python.org/)
[![uv](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/uv/main/assets/badge/v0.json)](https://github.com/astral-sh/uv)
[![NumPy 2.x](https://img.shields.io/badge/NumPy-2.x%20Ready-013243.svg?logo=numpy&logoColor=white)](https://numpy.org/)
[![Paper: NDSS 2018](https://img.shields.io/badge/Paper-NDSS%202018-red.svg)](https://doi.org/10.14722/ndss.2018.23204)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Changelog](https://img.shields.io/badge/Changelog-v0.6.0-brightgreen.svg)](CHANGELOG.md)

*Plug-and-play network anomaly detector executing incremental feature extraction in `O(1)` and ensemble inference bounded by `O(k^2)`.*

---

A modern, reproducible, and production-ready Python 3 implementation of **Kitsune**, an unsupervised online Network Intrusion Detection System (NIDS) powered by an ensemble of autoencoders (KitNET).

Based on the foundational research paper:

> Y. Mirsky, T. Doitshman, Y. Elovici, and A. Shabtai, *"Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection"*, **Network and Distributed System Security Symposium (NDSS 2018)**.  
> https://dx.doi.org/10.14722/ndss.2018.23204

> **What's New in `v0.6.0`:** Kernel-space cBPF filtering (`kitsune live --bpf`), low-variance calibration guard (`--min-sigma-log`), normalized SIEM `NDJSON v1.0` / ArcSight `CEF:0` telemetry, hardened least-privilege `systemd` deployment (`CAP_NET_RAW` + `AF_NETLINK`), self-contained soak-test auditing (`--warmup-sec` + NDJSON `soak_summary`), and Block 4B passive SPAN field certification (`0 TX`, `0 kernel_drops`, SHA-256 chain of custody). See the full release history in [CHANGELOG.md](CHANGELOG.md).

---

## Purpose & Positioning

Kitsune is designed for resource-constrained network edge devices (e.g., IoT gateways, industrial OT/SCADA perimeters, embedded routers) requiring real-time, online anomaly detection without external GPU offloading, DPI signatures, or manual label curation.

This modernized repository addresses structural limitations of the legacy academic release:
* **Canonical `src-layout` Package Architecture:** Cleanly decoupled modular hierarchy under `src/kitsune/` (`__main__.py`, `cli.py`, `engine.py`, `metrics.py`, `siem.py`, `threshold.py`, `features/`, `model/`), exposing `from kitsune import Kitsune` as an installable core library ready for service wrappers.
* **Deterministic Dependency Resolution (`uv.lock`):** Reproducible cross-platform dependency graph managed with **Astral `uv`** (PEP 621 / PEP 735), pinned local runtime (`.python-version` on `3.11`), and CI verification across Python `3.10`–`3.12` on Linux and Windows.
* **Zero-Friction CLI & Live Passive Sensor:** Native subcommands powered by Typer and Rich (`kitsune` and `python -m kitsune`) for live L2 `AF_PACKET` SPAN ingestion (`kitsune live`), offline streaming (`kitsune run`), visual demonstrations (`kitsune demo`), and automated forensic evaluation (`kitsune eval`).
* **Zero-Copy Pure-Python Live Capture (`src/kitsune/features/live.py`):** Direct Linux `AF_PACKET` raw Ethernet ingestion (supporting 802.1Q VLAN tags, IPv4, ARP, and raw L2 fallback) with kernel `PACKET_STATISTICS` drop telemetry, `0 TX` passive silence audits, and streaming `NDJSON v1.0`, ArcSight `CEF:0`, and `CSV` export.
* **Defensive Numerical Normalization:** Hardened `src/kitsune/model/da.py` against gradient saturation on unobserved packet bursts via bounded clipping (`clip(x, -1.0, 2.0)`), eliminating catastrophic RMSE explosions (reducing peak baseline residue from `681.91` down to `0.9595`).
* **State-Exhaustion DoS Resilience (NDSS Sec. VI):** Amortized `O(1)` pruning within `src/kitsune/features/afterimage.py` (`incStatDB`) to purge stale flow states (`w_i < epsilon`), bounding memory footprint under spoofed IP floods.
* **Analytical Dynamic Thresholding:** Parametric baseline fitting (`3-sigma` and log-normal `tau = exp(mu_log + k * max(sigma_log, min_sigma_log))` in `src/kitsune/threshold.py`) with low-variance SCADA polling guard (`--min-sigma-log`, warning below `sigma_log < 0.15`), neutralizing SGD initial convergence artifacts.
* **NDSS 2018 Forensic Metrics Engine:** Built-in evaluation module (`src/kitsune/metrics.py` and `scripts/cross_benchmark_eval.py`) providing ROC AUC, Equal Error Rate (EER), and True Positive Rate (TPR) / False Negative Rate (FNR) constrained at ultra-low False Positive Rates (`FPR <= 0.001`) strictly in execution mode (`--skip-grace`).

---

## Architectural Blueprint

Kitsune processes unlabelled packet streams in constant time and memory `O(1)` through four sequential stages:

1. **Feature Extractor (`src/kitsune/features/`):** 100 continuous 1D/2D statistics across 5 damped windows (`lambda`: 100ms to 1min). Damped decay factor: `d_lambda(t) = 2^(-lambda * dt)`. `O(1)` state-pruning for memory exhaustion defense (NDSS Sec. VI), fed by either offline traces (`extractor.py`) or live Linux `AF_PACKET` sockets (`live.py`).
2. **Feature Mapper (`src/kitsune/model/corclust.py`):** Incremental correlation distance clustering: `D_ij = 1 - (C_ij / sqrt(c_rs^(i) * c_rs^(j)))`. Dendrogram partitioned to bound sub-autoencoder size to `max_ae` (`m <= 10`).
3. **Ensemble Layer (`src/kitsune/model/kitnet.py` L1):** `k` independent 3-layer autoencoders (compression ratio `beta = 0.75`). 1-pass online SGD training (`max_iter = 1`) over benign traffic. Min-max normalization defensively saturated in `[-1.0, 2.0]`.
4. **Output Layer (`KitNET` L2) & Forensic Thresholding:** Single integrator autoencoder scoring non-linear relationships across subspace RMSEs. Analytical dynamic threshold calibration over benign execution floor.

### Repository Layout

```text
Kitsune-py/
├── src/kitsune/
│   ├── __init__.py            # Public package interface (Kitsune, __version__)
│   ├── __main__.py            # Module execution entrypoint (python -m kitsune)
│   ├── cli.py                 # Unified CLI entrypoint (kitsune demo, run, eval, live, sanitize)
│   ├── engine.py              # Core streaming orchestrator
│   ├── metrics.py             # NDSS 2018 forensic metrics (AUC, EER, TPR@FPR)
│   ├── sanitize.py            # Stdlib PCAP/PCAPNG anonymizer (SPEC-SANITIZE-01)
│   ├── siem.py                # SIEM NDJSON v1.0 & ArcSight CEF:0 event/health formatters
│   ├── threshold.py           # Log-normal thresholding & low-variance SCADA guard
│   ├── features/
│   │   ├── afterimage.py      # Damped incremental statistics & O(1) state pruning
│   │   ├── extractor.py       # Offline packet parser & R^100 feature vector builder
│   │   ├── bpf.py             # Zero-dep cBPF compiler (libpcap/ctypes) & SO_ATTACH_FILTER
│   │   ├── live.py            # Pure-Python Linux AF_PACKET L2 sensor & kernel drop telemetry
│   │   └── netstat.py         # MAC/IP/Socket channel state tracker
│   └── model/
│       ├── corclust.py        # Incremental Pearson correlation clustering (m <= 10)
│       ├── da.py              # 3-layer denoising autoencoder with bounded clipping
│       ├── kitnet.py          # Two-layer O(k^2) online autoencoder ensemble
│       └── utils.py           # Numerical activations & helper routines
├── deploy/                    # Hardened systemd unit (CAP_NET_RAW) & sensor env template
├── tests/                     # 81 deterministic unit, BPF, SIEM, soak, live-capture, sanitize & CLI tests
├── scripts/                   # Cross-engine benchmarks, SPAN/soak audit & OT Modbus/TCP tools
├── docs/                      # Architecture memos, GRD/EQF-7 corpus & live SPAN benchmarks
├── CHANGELOG.md               # Release history from v0.2.0 through v0.6.0
├── pyproject.toml             # PEP 621 / PEP 735 build & dependency specification
└── uv.lock                    # Cross-platform deterministic dependency lockfile
```

### Architectural Note: Feature Space Dimensionality (115 vs. 100)

Engineers comparing this implementation against the foundational NDSS 2018 paper may notice a deliberate divergence in feature dimensionality:
* **The Theoretical Formulation (`R^115`):** The paper (Table II) defines 115 features by extracting 23 statistical metrics across 5 damped time windows.
* **The Implementation Reality (`R^100`):** This production repository operates strictly in a 100-dimensional continuous space (20 metrics x 5 windows).
* **The Rationale:** The 15 omitted features correspond to channel jitter (inter-packet delay) statistics. Bypassing them in the continuous streaming loop avoids redundant timestamp diffing and optimizes packet ingestion throughput while preserving full anomaly detection fidelity.

---

## Documentation & Architecture Guides

### Canonical Release Specifications (v0.4.0 Engineering Baseline)
* [Technical Memorandum: Engine Architecture v0.4.0 (`docs/TECH_MEMO_v0.4.0_ARCHITECTURE.md`)](docs/TECH_MEMO_v0.4.0_ARCHITECTURE.md): Canonical memorandum formalizing AfterImage `O(1)` damped moments, `R^100` topology, KitNET agglomerative clustering (`m <= 10`), `O(k^2)` asymptotic complexity proof, and state-exhaustion pruning.
* [Memorando Técnico: Arquitectura del Motor v0.4.0 (`docs/TECH_MEMO_v0.4.0_ARCHITECTURE_ES.md`)](docs/TECH_MEMO_v0.4.0_ARCHITECTURE_ES.md): Especificación canónica en español con deducciones matemáticas íntegras y mecanismos de defensa frente a saturación de estado.

### Core Engineering Specifications (Corpus Técnico GRD / EQF 7)
* [`PED-01`: Manual Pedagógico Interno y Guía de Taller](docs/DOC-GRD-KITSUNE-PED-01.md): Deconstrucción de física de colas en el Edge, modelos mecánicos de AfterImage (`O(1)`) y KitNET (`O(k^2)`), calibración analítica y banco de evaluación para Blue Teams y SOC.
* [`ARCH-02`: Especificación Formal de Arquitectura y Diseño](docs/DOC-GRD-KITSUNE-ARCH-02.md): Formulación matemática de tuplas estadísticas continuas, decaimiento exponencial `d_lambda(t) = 2^(-lambda * dt)`, clustering incremental corClust y reducción cuadrática.
* [`BENCH-03`: Evaluación Empírica y Confrontación Arquitectónica (Kitsune vs. Suricata)](docs/DOC-GRD-KITSUNE-BENCH-03.md): Validación empírica sobre las 764.137 tramas de Mirai Botnet en bus virtual L2 frente a Suricata 8.0.8 (53.495 reglas ET Open), matriz de confusión y huella de memoria RSS.
* [`PROD-04`: Guía de Despliegue en Producción y Gobernanza BCP](docs/DOC-GRD-KITSUNE-PROD-04.md): Patrones de ingesta pasiva fuera de banda (SPAN, TAP físico y VPC Mirroring), integración SIEM en formato CEF/JSON, mitigación de baseline poisoning y plantillas de servicio.
* [`SPAN-05`: Certificación Física en Banco Hardware SPAN de 3 Nodos](docs/physical_span_testbed.md): Validación sobre FortiGate 30E (`sw0`), silencio pasivo (`0 TX`), fidelidad 1:1 Mirai (`r = 0.7175`) y scripts [`scripts/verify_span.sh`](scripts/verify_span.sh) y [`scripts/prep_injector.sh`](scripts/prep_injector.sh).
* [`OT-06`: Validación Live SPAN (`kitsune live`) y Benchmark OT/SCADA Modbus/TCP](docs/live_span_ot_benchmark.md): Ingesta pasiva en vivo por `AF_PACKET` (`0 drops`, `0 TX`), detección de intrusión Modbus/TCP (`AUC = 1.0000`) y prueba de frontera sigilosa con suplantación MAC/IP de HMI (`AUC = 0.9975`).
* [`FIELD-01`: Manual Práctico de Campo (`LAB-LNX-02`, SPAN Pasivo y Gobernanza CI)](docs/DOC-OPS-KITSUNE-FIELD-01.md): Runbook operativo consolidado de interfaz promiscua `0 TX`, disciplina `uv`, calibración `kitsune live` y flujo dual `origin`/`upstream`.
* [`ACTA-4B`: Acta de Validación de Campo — Bloque 4B (SPAN Pasivo + Soak Test)](docs/acta-bloque-4b.md): Certificación extremo a extremo en `LAB-KITSUNE-01` (`ens192`, `802.1Q` + Modbus/TCP, `0 TX`, `kernel_drops: 0`), custodia SHA-256 y *soak* de 300 s (`~161.4 MiB` RSS).
* [`BACKLOG-4B`: Lecciones Aprendidas y Backlog Técnico (Pre-`v0.6.0`)](docs/lessons-learned-and-backlog.md): Análisis de causa raíz de campo (ESXi `vSwitch`, `AF_NETLINK`, ruido L2/STP, `nic_rx_dropped` vs. `kernel_drops`, *warm-up* RSS) y parches priorizados (`BK-4B-01`–`BK-4B-06`).
* [`SPEC-SANITIZE-01`: Especificación Técnica de `kitsune sanitize` (Implementado `v0.7.0-dev`)](docs/SPEC-SANITIZE-01.md): Diseño de anonimización/seudonimización local de PCAPs alineado con RFC 6235/6598, IEEE 802 LAA, ISO/IEC 20889/27037, NIST SP 800-86, RGPD/ENISA y NIS2, con invariancia matemática sobre `AfterImage`/`KitNET`.

---

## Quickstart & Installation

### Recommended: Deterministic Setup with Astral `uv`

Clone the repository and synchronize the locked environment (`uv.lock`) in seconds:

```bash
git clone https://github.com/kitsune-research/Kitsune-py.git
cd Kitsune-py

# Synchronize exact locked dependencies and install kitsune-nids in editable mode
uv sync --locked

# Verify test suite and CLI / module entrypoints
uv run pytest -v tests/
uv run kitsune --help
uv run python -m kitsune --help
```

*(Active development mirror: `https://github.com/paradiselord-dev/Kitsune-py.git`)*

### Alternative: Standard `pip` Editable Install

If you prefer managing your own virtual environment manually:

```bash
python -m venv .venv

# Windows (PowerShell)
.venv\Scripts\Activate.ps1

# Linux / macOS
source .venv/bin/activate

pip install --upgrade pip
pip install -e .
```

---

## Command Line Interface (CLI)

The unified CLI (`kitsune.cli:main`, also invocable via `python -m kitsune`) provides four subcommands for interactive demos, offline streaming, forensic evaluation, and live passive SPAN monitoring:

### 1. Interactive Demonstration (`kitsune demo`)
Executes an end-to-end unsupervised pipeline over the canonical Mirai botnet evaluation capture, fits the decision boundary, and renders an anomaly score plot:

```bash
uv run kitsune demo --limit 25000 --plot --plot-path docs/demo_plot.png
```

### 2. High-Throughput Stream Processing (`kitsune run`)
Ingests arbitrary network traces (PCAP, PCAPNG, or TSV) in continuous streaming mode with bounded `O(1)` memory:

```bash
uv run kitsune run -i traffic.pcap -o scores.csv -f csv --fm-grace 2000 --ad-grace 5000 -m 10
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-i, --input` | `Path` | *Required* | Path to input `.pcap`, `.pcapng`, or `.tsv` trace |
| `-o, --out` | `Path` | `output_scores.csv` | Destination path for the exported anomaly score trajectory |
| `-f, --format` | `str` | `csv` | Serialization format: `csv` or `ndjson` |
| `-n, --limit` | `int` | `0` | Maximum packets to process (use `0` for uncapped stream) |
| `--fm-grace` | `int` | `2000` | Packet budget for online feature mapping (`corClust`) |
| `--ad-grace` | `int` | `5000` | Packet budget for baseline autoencoder training (`KitNET` SGD) |
| `-m, --max-ae` | `int` | `10` | Maximum input dimension bound (`m <= 10`) per autoencoder |

### 3. Forensic Evaluation & Benchmarking (`kitsune eval`)
Audits raw anomaly scores against ground truth labels following the experimental design of NDSS 2018 (Section V-C & Figure 9). The `--skip-grace` flag ensures that metrics reflect purely the steady-state execution mode (`exec-mode`), excluding the initial training transient:

```bash
uv run kitsune eval -s scores.csv -l labels.csv -g 2000 -j docs/forensic_report_canonical.json
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-s, --scores` | `Path` | *Required* | Path to anomaly scores file (CSV with `rmse` column or raw values) |
| `-l, --labels` | `Path` | *Required* | Path to ground truth binary labels file (`0` benign, `1` anomaly) |
| `-g, --skip-grace` | `int` | `2000` | Packets to exclude from evaluation (`FM_grace` + `AD_grace`) |
| `-j, --json` | `Path` | `None` | Optional destination path to export structured JSON metrics |

### 4. Live Passive SPAN Sensor (`kitsune live`)
Attaches directly to a Linux passive SPAN/TAP interface via raw `AF_PACKET` sockets (zero intermediate PCAP, `O(1)` memory), performs online log-normal threshold calibration, audits `TX Delta` / kernel `PACKET_STATISTICS` drops, and streams structured telemetry or alerts:

```bash
sudo .venv/bin/kitsune live \
  --interface enp3s0 \
  --fm-grace 500 \
  --ad-grace 1500 \
  --calib-pkts 1500 \
  --burn-in 200 \
  --format ndjson \
  --out /tmp/live_span_telemetry.ndjson
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-i, --interface` | `str` | *Required* | Passive SPAN network interface (e.g., `enp3s0`). Requires Linux `AF_PACKET` (`root` or `CAP_NET_RAW`) |
| `-n, --limit` | `int` | `0` | Maximum packets to process (`0` = stream continuously until `Ctrl+C`) |
| `-o, --out` | `Path` | `None` | Optional output file for streaming telemetry/alerts (`ndjson`, `cef`, or `csv`) |
| `-f, --format` | `str` | `ndjson` | Output serialization format: `ndjson` (v1.0), `cef` (ArcSight CEF:0), or `csv` |
| `--alerts-only` | `bool` | `False` | Write only packets exceeding calibrated threshold `tau` (24/7 sensor mode) |
| `--probe-id` | `str` | hostname | Sensor identifier embedded in SIEM telemetry (`NDJSON` & `CEF`) |
| `--fm-grace` | `int` | `1000` | Feature Mapper clustering grace window (`corClust`) |
| `--ad-grace` | `int` | `2000` | Anomaly Detector baseline training grace window (`KitNET` SGD) |
| `--calib-pkts` | `int` | `1000` | Post-grace benign packets used to fit log-normal cutoff `tau` (ignored if `--tau` is set) |
| `--burn-in` | `int` | `200` | Initial calibration samples discarded to skip SGD convergence transients |
| `--k-risk` | `float` | `3.0902` | Log-normal tail multiplier `k` (`3.0902` targets `FPR <= 10^-3`) |
| `--min-sigma-log` | `float` | `0.0` | Optional lower floor for `sigma_log` to prevent jitter FPs on hyper-periodic SCADA traffic (e.g. `0.15`) |
| `--bpf` | `str` | `None` | Optional kernel-space cBPF filter via `SO_ATTACH_FILTER`; quote in shell/systemd (e.g. `"(tcp port 502) or (vlan and tcp port 502)"`) |
| `--tau` | `float` | `None` | Optional fixed RMSE alert threshold (skips automatic calibration) |
| `-m, --max-ae` | `int` | `10` | `corClust` maximum subspace dimension bound (`m <= 10`) |

### 5. Local PCAP/PCAPNG Sanitizer (`kitsune sanitize`)
Anonymizes or pseudonymizes classic `.pcap` and homogeneous Ethernet `.pcapng` captures **locally** (stdlib-only, zero new dependencies) before sharing traces for remote audit (`SPEC-SANITIZE-01`):

```bash
uv run kitsune sanitize \
  --input planta_raw.pcap \
  --out planta_anon.pcap \
  --payload-mode zero \
  --manifest planta_anon.manifest.json
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-i, --input` | `Path` | *Required* | Input `.pcap` or homogeneous Ethernet `.pcapng` capture |
| `-o, --out` | `Path` | *Required* | Destination path for the sanitized canonical `.pcap` (LE) |
| `--payload-mode` | `str` | `zero` | `zero` (full L7 wipe) or `ot-headers` (retain Modbus/TCP `502` MBAP + FC) |
| `--preserve-timestamps` | `bool` | `False` | Keep original timestamps instead of shifting `t0` to `2020-01-01T00:00:00Z` |
| `--preserve-vlan` | `bool` | `False` | Keep original `802.1Q` VIDs instead of bijective remapping (`100..4094`) |
| `--key-file` | `Path` | `None` | Local 32-byte raw or 64-hex key file (sets `pseudonymized`) |
| `--manifest` | `Path` | `<out>.manifest.json` | Auditable JSON chain-of-custody manifest (SHA-256, counts, `leak_check`) |
| `--map-out` | `Path` | `None` | Optional local reversible map (`0600` on POSIX; sets `pseudonymized`) |
| `--strict` | `bool` | `False` | Abort with exit code `2` on unsupported EtherTypes instead of dropping |
| `-f, --force` | `bool` | `False` | Overwrite output PCAP if it already exists |

> **Runtime note:** Every run executes a post-write fail-closed `leak_check` (deleting the output and exiting `2` on any IPv4/MAC match). In `extractor.py`, Epoch timestamp parsing currently uses IEEE 754 `float64` (~238.4 ns ULP around 2020–2026); `AfterImage`/`KitNET` `< 1e-12` invariance is verified with `--preserve-timestamps`, while default shifted traces preserve exact integer $\Delta t$ values on disk.

---

## Empirical Benchmarks: Mirai Botnet & Live OT/SCADA Detection

### 1. Full-Trace Head-to-Head Confrontation: Kitsune NIDS vs. Suricata 8.0.8 (`764,137` Frames)

Evaluated against the canonical **Mirai Botnet** IoT dataset (`764,137` L2–L4 frames, `118.9` minutes duration) over an isolated Layer-2 virtual bus (`veth-inj` <-> `veth-nids` at `5,000 pps`, hardware offloading disabled), comparing unsupervised online learning (`k = 16` autoencoders, `m <= 10`, `R^100`) against **Suricata 8.0.8** loaded with `53,495` active **Emerging Threats Open** rules (`AF_PACKET`). Full forensic report: [`docs/DOC-GRD-KITSUNE-BENCH-03.md`](docs/DOC-GRD-KITSUNE-BENCH-03.md).

| Engine / Operating Point | Paradigm & Knowledge Base | TPR (Detection) | FPR (False Alarms) | Resident Memory (RSS) |
| :--- | :--- | :---: | :---: | :---: |
| **Kitsune NIDS (`tau_0.001 = 0.302031`)** | Unsupervised online (`20k` benign grace, `max_iter=1`) | **88.22%** (`566,520` TP) | **0.10%** (`102` FP) | **~85 MB** |
| **Kitsune NIDS (`tau_3sigma = 0.114134`)** | Unsupervised online (`3-sigma` statistical cutoff) | **88.45%** (`567,987` TP) | **2.05%** (`2,096` FP) | **~85 MB** |
| **Suricata 8.0.8 IDS (`AF_PACKET`)** | Signature-based (`53,495` ET Open rules) | **0.00%** (`0` Mirai hits)* | `4,533` decoder alerts | **475.26 MB** (`486,668 KB`) |

*\*Suricata decoded `762,701` / `764,137` frames (`0.19%` kernel drops) and emitted `4,533` generic L2/L4 decoder alerts (`4,380` `Ethertype unknown`, `148` `UDPv4 invalid checksum`, `5` `STREAM 3way handshake`), triggering **zero** Mirai-specific malware or Telnet brute-force signatures.*

Reproduce the full-trace trajectory and cross-engine correlation audit locally:

```bash
uv run kitsune run --input mirai.pcap.tsv --limit 0 --out docs/mirai_full_scores.csv
uv run python scripts/cross_benchmark_eval.py
```

### 2. Isolated Infected-Host Sub-Trace Audit (`exec-mode` Window)

| Benchmark Metric | NDSS 2018 Criterion | Empirical Result |
| :--- | :--- | :--- |
| **Total Packets Evaluated** | Stream Length (`exec-mode`) | 118,000 |
| **Class Distribution** | Positives / Negatives | 10,555 (1) / 107,445 (0) |
| **Area Under Curve (AUC)** | Overall Ranking Quality (Higher is better) | **0.8614** |
| **Equal Error Rate (EER)** | Equilibrium where FPR == FNR (Lower is better) | **0.2067** (at `tau = 0.3040`) |
| **Operating Threshold** | Calibrated at `FPR <= 0.001` | `tau = 0.5113` |
| **Streaming Throughput** | Single Logical Core (Windows 11 / Py 3.11) | **885.9 pkts/s** (25,000 pkts in 28.22s) |

> **Forensic Audit Trace:** The machine-readable evaluation report is tracked in [`docs/forensic_report_canonical.json`](docs/forensic_report_canonical.json).

### 3. Full-Trace Streaming Validation on `LAB-LNX-02` (`mirai.pcap.tsv`, `764,136` Packets)

Executed end-to-end in continuous streaming mode (`FM_grace = 2,000`, `AD_grace = 5,000`, `m <= 10` yielding `k = 14` sub-autoencoders, `290.2 pkt/s` sustained throughput):
* **Bounded Peak Residue:** `Max RMSE = 0.7904` | `Median exec-mode RMSE = 0.6521`.
* **Analytical Thresholds (calibrated over benign `exec-mode` window `7,000..85,381`):** `tau_lognorm = 0.271600` (`567,415` alerts / `74.94%`) and `tau_3sigma = 0.152767` (`569,470` alerts / `75.21%`).

![Kitsune NIDS Full Mirai RMSE Trajectory](docs/mirai_full_rmse.png)

### Forensic Phase Analysis & Kinematics
* **Temporal Transition Boundary (`t = 52.00 min`):** Consistent with NDSS 2018 Table III, the first 52 minutes capture idle benign traffic across all 9 IoT devices, crossing deterministically into the Mirai scanning phase at **packet 85,381**.
* **Infected Host Isolation (`192.168.2.108`):** During the active attack, the remaining 8 IoT devices continue legitimate background communication. Isolating the compromised camera flows raises AUC cleanly to **0.8614**, with optimal EER equilibrium at `tau = 0.3040`.
* **NDSS 2018 Figure 9 Alignment:** With `m = 10`, the paper reports `TPR @ FPR=0 = 9.4 x 10^-5` on Mirai. Over a bounded early-scan window of `10,555` attack frames, that probability corresponds to fewer than 1 detection, matching the empirical `0.00%` observed at strict zero false alarm.

### 4. Hardware Port Mirroring (SPAN) 3-Node Physical Validation (`0 TX`)

Validated over a physical 3-node out-of-band testbed (`LAB-ATK-01` -> **FortiGate 30E `sw0`** `lan2 -> lan4`, `span-direction rx` -> `LAB-LNX-02` `enp3s0`). Full report: [`docs/physical_span_testbed.md`](docs/physical_span_testbed.md).

| Physical Audit & Fidelity Metric | Empirical Result | Operational Significance |
| :--- | :---: | :--- |
| **Passive L2 Silence (`TX delta` on `enp3s0`)** | **`0 packets`** | Zero network footprint (`PROMISC=ON`, no IP stack) |
| **Kernel Ring Buffer Integrity** | **`0 packets dropped`** | Lossless capture across 60,114 stress & 30,156 Mirai frames |
| **Deterministic SYN Flood Separation** | **`+119.1%` mean RMSE** | Benign floor `0.1633` (`0.00%` FP at `tau_3sigma = 0.8126`) -> `0.3579` |
| **1:1 Temporal Fidelity vs. Offline Mirai (`15k` RX)** | **`r = 0.7175` (`MAE = 0.1486`)** | Reproduces offline anomaly trajectory across physical ASIC |

![Physical SPAN Testbed Validation](docs/physical_span_validation.png)

### 5. Live `AF_PACKET` SPAN Sensor & OT/SCADA Modbus/TCP Benchmarks (`kitsune live`)

Validated live on `enp3s0` (`PROMISC=ON`, no IP, `span-direction rx`) without intermediate PCAP files against benign IoT traffic (`mirai.pcap`) and two industrial **Modbus/TCP (port 502)** scenarios (rogue station writes and constant-cadence HMI MAC/IP/port spoofing). Full report: [`docs/live_span_ot_benchmark.md`](docs/live_span_ot_benchmark.md).

| Live Hardware Scenario (`kitsune live`) | Frames | Kernel RX / Drops | `TX Delta` | Calibrated `tau` | FPR (Benign) | TPR (Attack) | SNR (Med / Peak) | NDSS 2018 ROC (`EXEC_MONITOR`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **1. Mirai Live Baseline** (`1,000 pkt/s`) | 15,000 | `16,325 / 0` | `0 pkts` | `0.9197` | **`0.000%`** (`0` FP) | N/A | Peak `0.7055 < tau` | Zero false alarms |
| **2. Modbus/TCP Rogue Node** (`10.10.1.99 -> PLC`) | 6,000 | `0 drops` | `0 pkts` | `0.9507` | **`0.000%`** (`0/1,028`) | **`99.86%`** (`+3` pkts onset) | `2.09x` / `2.21x` | **`AUC = 1.0000`**, `EER = 0.0000`, `TPR@FPR=0 = 100.00%` |
| **3. Modbus/TCP Stealth Spoofing** (HMI `10.10.1.5`) | 6,000 | `6,000 / 0` | `0 pkts` | `0.5278` | `15.30%`* | **`100.00%`** direct writes (`294/294`) | `2.76x` / `2.78x` | **`AUC = 0.9975`**, `EER = 0.0060`, `TPR@FPR=0 = 99.39%` |

*\*Scenario 3 isolates the physical boundary of signatureless behavioral detection under identical MAC, IP, TCP source port, and `500 pkt/s` cadence; the `157` Phase 1 alerts reflect transient scheduling drift against an overly tight synthetic calibration (`sigma_log = 0.1312`), while the benign ceiling (`0.6338`) and attack floor (`1.2039`) remain cleanly separated (`AUC = 0.9975`).*

![Live SPAN & OT/SCADA Validation](docs/live_span_ot_validation.png)

---

## Testing & CI Pipeline

The automated test suite (`81` deterministic tests) covers incremental damped statistics, correlation clustering, stochastic autoencoder training, log-normal calibration and low-variance guards, kernel cBPF compilation and `SO_ATTACH_FILTER` attachment, SIEM `NDJSON v1.0`/`CEF:0` formatting, memory pruning, forensic metrics, live `AF_PACKET`/L2/802.1Q parsing, RFC 6598/LAA/PCAPNG sanitization with fail-closed leak checks and RMSE invariance, soak-test telemetry (`soak_telemetry.py`), and Windows/Linux CLI portability (`cp1252` & ANSI-safe output):

```bash
uv run pytest tests/ -v --tb=short --cov=kitsune --cov-report=term-missing
```

Field validation and OT/SCADA scripts under `scripts/`:
* **SPAN Hardware & Soak Audit:** [`scripts/verify_span.sh`](scripts/verify_span.sh) (passive L2 sensor check), [`scripts/prep_injector.sh`](scripts/prep_injector.sh) (isolated replay node setup), and [`scripts/soak_telemetry.py`](scripts/soak_telemetry.py) (stdlib-only RSS/CPU/passive-silence soak collector with `--warmup-sec` and NDJSON `soak_summary`).
* **OT/SCADA Modbus/TCP Benchmarks:** [`scripts/ot_modbus_injector.py`](scripts/ot_modbus_injector.py), [`scripts/ot_modbus_stealth_injector.py`](scripts/ot_modbus_stealth_injector.py), [`scripts/audit_ot_modbus.py`](scripts/audit_ot_modbus.py), [`scripts/audit_ot_stealth.py`](scripts/audit_ot_stealth.py), and [`scripts/plot_live_span_ot.py`](scripts/plot_live_span_ot.py).

All pull requests and commits to `main` must pass the multi-platform matrix CI workflow (`.github/workflows/ci.yml`), powered by `actions/checkout@v7`, `astral-sh/setup-uv@v9.0.0`, `uv sync --locked`, and automated CLI/module entrypoint verification (`kitsune --help`, `python -m kitsune --help`, and `kitsune live --help`):
* **Operating Systems:** Ubuntu 24.04, Windows Latest.
* **Python Runtimes:** 3.10, 3.11, 3.12.

---

## References

* Y. Mirsky, T. Doitshman, Y. Elovici, and A. Shabtai, *"Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection"*, in **Proceedings of the Network and Distributed System Security Symposium (NDSS 2018)**, San Diego, CA, USA.
* NDSS 2018 Paper: https://dx.doi.org/10.14722/ndss.2018.23204

---

## Contact & Research Inquiries

This project is maintained under the **Kitsune Research Group** umbrella. For academic inquiries, architectural discussions, or enterprise deployments, please use the official channels:

* **Bug Reports & Code Architecture:** Open a formal [GitHub Issue](https://github.com/kitsune-research/Kitsune-py/issues).
* **Feature Requests & Q&A:** Utilize the [GitHub Discussions](https://github.com/kitsune-research/Kitsune-py/discussions) board.
* **Professional Network:** Connect with the maintainer on [LinkedIn](https://linkedin.com/in/davidsorianosanchez76a2461b7).

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
