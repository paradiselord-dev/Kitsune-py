"""
Kitsune NIDS: Unified Command-Line Interface (CLI).
Production-grade entry point powered by Typer and Rich.

Implements:
- 'kitsune demo': End-to-end interactive demonstration on the Mirai trace.
- 'kitsune run' : Production streaming engine for arbitrary PCAP/TSV files.
- 'kitsune eval': NDSS 2018 Sec. V-C & Fig. 9 forensic benchmarking.

Architect: Tamamo-no-Mae (kitsune-research core)
"""
from __future__ import annotations

import sys
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")


import json
import os
import sys
import time
import zipfile
from pathlib import Path
from typing import Optional

import numpy as np
import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

# Resilient imports for root-level and packaged execution
try:
    from kitsune.engine import Kitsune
except ImportError:
    try:
        from kitsune.core import Kitsune  # type: ignore
    except ImportError:
        Kitsune = None

try:
    from kitsune.metrics import compute_roc_metrics
except ImportError:
    compute_roc_metrics = None

app = typer.Typer(
    name="kitsune",
    help="🦊 Kitsune NIDS: Online Network Anomaly Detection via Autoencoder Ensembles (NDSS 2018).",
    add_completion=False,
    no_args_is_help=True,
)

console = Console()

# Constante canónica extraída empíricamente de mirai.pcap.tsv (NDSS 2018 Tab. III: t = 52.0 min)
MIRAI_CANONICAL_ATTACK_PKT = 85381


def _ensure_mirai_dataset(target_pcap: Path) -> Path:
    """Verifies existence of mirai.pcap/mirai.pcap.tsv or autonomously extracts it."""
    tsv_candidate = target_pcap.with_suffix(".pcap.tsv")
    if tsv_candidate.exists():
        return tsv_candidate
    if target_pcap.exists():
        return target_pcap

    local_zip = target_pcap.with_suffix(".zip")
    if local_zip.exists():
        console.print(f"[yellow][*] Extracting local archive '{local_zip.name}'...[/yellow]")
        with zipfile.ZipFile(local_zip, "r") as z:
            z.extractall(target_pcap.parent)
        if tsv_candidate.exists():
            return tsv_candidate
        return target_pcap

    upstream_url = "https://github.com/kitsune-research/Kitsune-py/raw/main/mirai.zip"
    console.print("[cyan][*] Downloading evaluation trace from upstream...[/cyan]")
    import urllib.request

    urllib.request.urlretrieve(upstream_url, local_zip)
    with zipfile.ZipFile(local_zip, "r") as z:
        z.extractall(target_pcap.parent)

    if tsv_candidate.exists():
        return tsv_candidate
    return target_pcap


# =====================================================================
# SUBCOMANDO: kitsune demo
# =====================================================================
@app.command(name="demo")
def demo_command(
    limit: int = typer.Option(
        25000,
        "--limit",
        "-n",
        help="Maximum packets to process (use 0 for all 764k).",
    ),
    save_plot: bool = typer.Option(
        True,
        "--plot/--no-plot",
        help="Generate and save the forensic semi-logarithmic anomaly plot.",
    ),
    plot_path: Path = typer.Option(
        Path("docs/demo_plot.png"),
        "--plot-path",
        help="Destination path for the rendered anomaly curve.",
    ),
    out_scores: Path = typer.Option(
        Path("demo_scores.csv"),
        "--out",
        "-o",
        help="Destination path for the exported anomaly scores.",
    ),
) -> None:
    """
    Run an end-to-end unsupervised anomaly detection demonstration on the Mirai trace.
    """
    console.print(
        Panel.fit(
            "[bold white]🦊 Kitsune NIDS: Interactive Anomaly Detection Demo[/bold white]\n"
            "[dim]NDSS 2018 | AfterImage O(1) Feature Extraction + KitNET O(k²) Ensemble[/dim]",
            border_style="cyan",
        )
    )

    if Kitsune is None:
        console.print("[red][!] Error: Kitsune engine core could not be imported.[/red]")
        raise typer.Exit(code=1)

    pcap_path = _ensure_mirai_dataset(Path("mirai.pcap"))
    effective_limit = np.inf if limit <= 0 else limit

    fm_grace = 500
    ad_grace = 1500
    total_grace = fm_grace + ad_grace
    max_ae = 10

    console.print(f"[dim]• Dataset        :[/dim] [green]{pcap_path.resolve()}[/green]")
    console.print(f"[dim]• Ingestion Cap  :[/dim] [cyan]{'All (~764k)' if limit <= 0 else f'{limit:,}'}[/cyan] pkts")
    console.print(f"[dim]• Architecture   :[/dim] corClust (m≤{max_ae}) | FM Grace: {fm_grace} | AD Grace: {ad_grace}\n")

    k_engine = Kitsune(
        file_path=str(pcap_path),
        limit=effective_limit,
        max_autoencoder_size=max_ae,
        FM_grace_period=fm_grace,
        AD_grace_period=ad_grace,
    )

    rmse_scores: list[float] = []
    start_time = time.perf_counter()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(complete_style="cyan", finished_style="green"),
        TaskProgressColumn(),
        TextColumn("• Ingested: [bold cyan]{task.fields[ingested]}[/bold cyan]"),
        TextColumn("• RMSE: [bold yellow]{task.fields[rmse]:.4f}[/bold yellow]"),
        TextColumn("• [bold magenta]{task.fields[fps]:.1f}[/bold magenta] pkt/s"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task_total = limit if limit > 0 else 764137
        task = progress.add_task(
            "Streaming packets...",
            total=task_total,
            ingested=0,
            rmse=0.0,
            fps=0.0,
        )

        count = 0
        while True:
            rmse = k_engine.proc_next_packet()
            if rmse == -1:
                break
            rmse_scores.append(rmse)
            count += 1

            if count % 1000 == 0 or count == 1:
                elapsed = time.perf_counter() - start_time
                fps = count / elapsed if elapsed > 0 else 0.0
                progress.update(task, completed=min(count, task_total), ingested=count, rmse=rmse, fps=fps)

        elapsed_total = time.perf_counter() - start_time
        final_fps = count / elapsed_total if elapsed_total > 0 else 0.0
        progress.update(task, completed=task_total, ingested=count, rmse=rmse_scores[-1] if rmse_scores else 0.0, fps=final_fps)

    console.print(f"\n[green][✓] Ingestion complete:[/green] {count:,} packets processed in {elapsed_total:.2f}s ({final_fps:.1f} pkt/s)")

    # Guardar scores CSV
    out_scores.parent.mkdir(parents=True, exist_ok=True)
    np.savetxt(out_scores, np.array(rmse_scores), delimiter=",", fmt="%.6f", header="rmse", comments="")
    console.print(f"[dim]• Anomaly scores :[/dim] [cyan]{out_scores.resolve()}[/cyan]")

    # Calibración Manifold Log-Normal (Fase benigna post-gracia)
    attack_start = MIRAI_CANONICAL_ATTACK_PKT
    benign_end = min(attack_start, len(rmse_scores))
    baseline_slice = [s for s in rmse_scores[total_grace:benign_end] if s > 0]

    if len(baseline_slice) > 100:
        log_base = np.log(baseline_slice)
        mu_log = float(np.mean(log_base))
        sigma_log = float(np.std(log_base))
        k_risk = 3.0902  # Corresponde a FPR <= 0.001 en distribución normal estándar
        tau = float(np.exp(mu_log + k_risk * sigma_log))
    else:
        tau = 0.3021
        mu_log, sigma_log = -3.1304, 0.6256

    attack_scores = np.array(rmse_scores[attack_start:]) if len(rmse_scores) > attack_start else np.array([])
    baseline_scores = np.array(baseline_slice) if len(baseline_slice) > 0 else np.array([0.04])

    table = Table(title="Kitsune NIDS: Forensic Telemetry & Separation Summary", border_style="cyan")
    table.add_column("Forensic Metric", style="dim")
    table.add_column("Empirical Value", justify="right", style="bold green")

    table.add_row("Baseline Mean ln(RMSE)", f"{mu_log:.4f}")
    table.add_row("Baseline StdDev ln(RMSE)", f"{sigma_log:.4f}")
    table.add_row("Decision Cutoff (tau, FPR <= 10^-3)", f"{tau:.4f}")

    if len(attack_scores) > 0:
        detected = int(np.sum(attack_scores > tau))
        det_ratio = (detected / len(attack_scores)) * 100
        snr_median = float(np.median(attack_scores) / np.median(baseline_scores))
        snr_peak = float(np.max(attack_scores) / np.median(baseline_scores))

        table.add_row("Attack Packets Evaluated", f"{len(attack_scores):,}")
        table.add_row("Anomalies Flagged (> tau)", f"{detected:,} ({det_ratio:.2f}%)")
        table.add_row("Median SNR Separation", f"{snr_median:.2f}x")
        table.add_row("Peak Anomaly / Noise Floor", f"{snr_peak:.2f}x")

    console.print(table)

    if save_plot and len(rmse_scores) > 1000:
        _render_plot(rmse_scores, tau, fm_grace, ad_grace, attack_start, plot_path)


# =====================================================================
# SUBCOMANDO: kitsune run
# =====================================================================
@app.command(name="run")
def run_command(
    input_file: Path = typer.Option(
        ...,
        "--input",
        "-i",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="Path to the PCAP, PCAPNG, or pre-extracted TSV trace.",
    ),
    limit: int = typer.Option(
        0,
        "--limit",
        "-n",
        help="Maximum packets to process (use 0 for all packets in trace).",
    ),
    out_file: Path = typer.Option(
        Path("output_scores.csv"),
        "--out",
        "-o",
        help="Destination path for the anomaly score trajectory.",
    ),
    out_format: str = typer.Option(
        "csv",
        "--format",
        "-f",
        help="Output serialisation format: 'csv' or 'ndjson'.",
    ),
    fm_grace: int = typer.Option(
        2000,
        "--fm-grace",
        help="Feature Mapper clustering grace window (packets for corClust).",
    ),
    ad_grace: int = typer.Option(
        5000,
        "--ad-grace",
        help="Anomaly Detector baseline training grace window (packets for KitNET SGD).",
    ),
    max_ae: int = typer.Option(
        10,
        "--max-ae",
        "-m",
        help="corClust maximum subspace dimension bound (m <= 10).",
    ),
) -> None:
    """
    Ingest and process arbitrary network packet captures in streaming mode (O(1) memory).
    """
    if Kitsune is None:
        console.print("[red][!] Error: Kitsune engine core could not be imported.[/red]")
        raise typer.Exit(code=1)

    out_format = out_format.lower().strip()
    if out_format not in {"csv", "ndjson"}:
        console.print("[red][!] Invalid format. Must be either 'csv' or 'ndjson'.[/red]")
        raise typer.Exit(code=1)

    effective_limit = np.inf if limit <= 0 else limit

    console.print(
        Panel.fit(
            f"[bold white]🦊 Kitsune NIDS: Stream Processing Pipeline[/bold white]\n"
            f"[dim]Input: {input_file.resolve()} | Format: {out_format.upper()}[/dim]",
            border_style="blue",
        )
    )

    console.print(f"[dim]• Ingestion Cap   :[/dim] [cyan]{'Uncapped (EOF)' if limit <= 0 else f'{limit:,}'}[/cyan] pkts")
    console.print(f"[dim]• Grace Windows   :[/dim] FM={fm_grace:,} pkts | AD={ad_grace:,} pkts")
    console.print(f"[dim]• corClust Bound  :[/dim] m ≤ {max_ae}\n")

    k_engine = Kitsune(
        file_path=str(input_file),
        limit=effective_limit,
        max_autoencoder_size=max_ae,
        FM_grace_period=fm_grace,
        AD_grace_period=ad_grace,
    )

    out_file.parent.mkdir(parents=True, exist_ok=True)
    f_out = open(out_file, "w", encoding="utf-8")
    if out_format == "csv":
        f_out.write("packet_idx,rmse\n")

    count = 0
    start_time = time.perf_counter()
    rmse_last = 0.0

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(complete_style="blue", finished_style="green"),
        TaskProgressColumn(),
        TextColumn("• Ingested: [bold cyan]{task.fields[ingested]}[/bold cyan]"),
        TextColumn("• RMSE: [bold yellow]{task.fields[rmse]:.4f}[/bold yellow]"),
        TextColumn("• [bold magenta]{task.fields[fps]:.1f}[/bold magenta] pkt/s"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task_total = limit if limit > 0 else None
        task = progress.add_task(
            "Ingesting packet stream...",
            total=task_total,
            ingested=0,
            rmse=0.0,
            fps=0.0,
        )

        while True:
            rmse = k_engine.proc_next_packet()
            if rmse == -1:
                break
            count += 1
            rmse_last = rmse

            if out_format == "csv":
                f_out.write(f"{count},{rmse:.6f}\n")
            else:
                f_out.write(json.dumps({"packet_idx": count, "rmse": float(rmse)}) + "\n")

            if count % 2500 == 0 or count == 1:
                elapsed = time.perf_counter() - start_time
                fps = count / elapsed if elapsed > 0 else 0.0
                progress.update(task, completed=count if task_total else None, ingested=count, rmse=rmse, fps=fps)

        elapsed_total = time.perf_counter() - start_time
        final_fps = count / elapsed_total if elapsed_total > 0 else 0.0
        progress.update(task, completed=count if task_total else None, ingested=count, rmse=rmse_last, fps=final_fps)

    f_out.close()
    console.print(f"\n[green][✓] Execution finished:[/green] {count:,} packets processed in {elapsed_total:.2f}s ({final_fps:.1f} pkt/s)")
    console.print(f"[dim]• Output payload  :[/dim] [cyan]{out_file.resolve()}[/cyan]\n")


# =====================================================================
# SUBCOMANDO: kitsune eval
# =====================================================================
@app.command(name="eval")
def eval_command(
    scores_file: Path = typer.Option(
        ...,
        "--scores",
        "-s",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="Path to the anomaly scores file (CSV with 'rmse' column or raw values).",
    ),
    labels_file: Path = typer.Option(
        ...,
        "--labels",
        "-l",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="Path to ground truth labels file (CSV/TXT with 0 for benign, 1 for anomaly).",
    ),
    skip_grace: int = typer.Option(
        2000,
        "--skip-grace",
        "-g",
        help="Number of initial packets to exclude from evaluation (FM + AD grace periods).",
    ),
    out_json: Optional[Path] = typer.Option(
        None,
        "--json",
        "-j",
        help="Optional destination path to export forensic metrics as structured JSON.",
    ),
) -> None:
    """
    Audit anomaly scores against ground truth labels according to NDSS 2018 (Sec. V-C & Fig. 9).
    """
    if compute_roc_metrics is None:
        console.print("[red][!] Error: 'metrics.py' could not be imported.[/red]")
        raise typer.Exit(code=1)

    console.print(
        Panel.fit(
            "[bold white]🦊 Kitsune NIDS: Forensic Benchmarking Engine[/bold white]\n"
            "[dim]NDSS 2018 Section V-C | AUC, EER and Zero-False-Alarm Operating Points[/dim]",
            border_style="magenta",
        )
    )

    console.print(f"[dim]• Scores Path    :[/dim] [cyan]{scores_file.resolve()}[/cyan]")
    console.print(f"[dim]• Labels Path    :[/dim] [cyan]{labels_file.resolve()}[/cyan]")
    if skip_grace > 0:
        console.print(f"[dim]• Grace Offset   :[/dim] [yellow]Excluding first {skip_grace:,} pkts (evaluating strictly in exec-mode)[/yellow]\n")
    else:
        console.print()

    # Carga robusta de scores
    with console.status("[bold cyan]Loading scores and labels into memory...[/bold cyan]"):
        try:
            scores_raw = np.genfromtxt(scores_file, delimiter=",", skip_header=0, comments="#", dtype=np.float64)
            if scores_raw.ndim > 1:
                # Si tiene formato index,rmse o similar, tomar la última columna
                y_scores = scores_raw[:, -1]
            else:
                y_scores = scores_raw
            # Eliminar posibles NaNs residuales de encabezados de texto no comentados
            y_scores = y_scores[~np.isnan(y_scores)]
        except Exception as e:
            console.print(f"[red][!] Error parsing scores file: {e}[/red]")
            raise typer.Exit(code=1)

        try:
            labels_raw = np.genfromtxt(labels_file, delimiter=",", skip_header=0, comments="#", dtype=np.float64)
            if labels_raw.ndim > 1:
                y_true = labels_raw[:, -1].astype(np.int32)
            else:
                y_true = labels_raw.astype(np.int32)
            y_true = y_true[~np.isnan(y_true)]
        except Exception as e:
            console.print(f"[red][!] Error parsing labels file: {e}[/red]")
            raise typer.Exit(code=1)

    # Validar alineación dimensional antes de saltar la gracia
    min_len = min(len(y_scores), len(y_true))
    if len(y_scores) != len(y_true):
        console.print(
            f"[yellow][!] Dimension mismatch: {len(y_scores):,} scores vs {len(y_true):,} labels. "
            f"Truncating evaluation to the first {min_len:,} instances.[/yellow]\n"
        )
        y_scores = y_scores[:min_len]
        y_true = y_true[:min_len]

    # Aplicar corte metodológico de periodo de gracia (NDSS 2018 Sec. IV-A / V-C)
    if skip_grace > 0:
        if len(y_scores) > skip_grace:
            y_scores = y_scores[skip_grace:]
            y_true = y_true[skip_grace:]
        else:
            console.print(f"[red][!] Error: Evaluated stream length ({len(y_scores):,}) is shorter than skip_grace ({skip_grace:,}).[/red]")
            raise typer.Exit(code=1)

    # Ejecutar motor de métricas
    with console.status("[bold magenta]Computing ROC curve, AUC, EER and operational operating points...[/bold magenta]"):
        try:
            report = compute_roc_metrics(y_true, y_scores)
        except ValueError as err:
            console.print(f"[red][!] Evaluation failed: {err}[/red]")
            raise typer.Exit(code=1)

    # Tabla de presentación NDSS 2018 (Figura 9)
    table = Table(
        title="NDSS 2018 Intrusion Detection Benchmark (Sec. V-C & Fig. 9)",
        border_style="magenta",
        show_lines=True,
    )
    table.add_column("Benchmark Metric", style="cyan", no_wrap=True)
    table.add_column("NDSS 2018 Criterion", style="dim")
    table.add_column("Empirical Result", justify="right", style="bold green")

    table.add_row(
        "Total Packets Evaluated",
        "Stream Length (Exec-mode)",
        f"{report['n_packets']:,}",
    )
    table.add_row(
        "Class Distribution",
        "Positives / Negatives",
        f"{report['n_pos']:,} (1) / {report['n_neg']:,} (0)",
    )
    table.add_row(
        "Area Under Curve (AUC)",
        "Overall Ranking Quality (Higher is better)",
        f"{report['auc']:.4f}",
    )
    table.add_row(
        "Equal Error Rate (EER)",
        "Equilibrium where FPR == FNR (Lower is better)",
        f"{report['eer']:.4f} (at τ={report['eer_threshold']:.4f})",
    )
    table.add_row(
        "TPR @ FPR = 0",
        "Zero False Alarms (Fig. 9 Top)",
        f"{report['tpr_at_fpr_0']*100:.2f}% ({report['tp_at_fpr_0']:,} pkts)",
    )
    table.add_row(
        "FNR @ FPR = 0",
        "Missed Attacks at Zero FP (Fig. 9 Top)",
        f"{report['fnr_at_fpr_0']*100:.2f}% (at τ={report['thresh_at_fpr_0']:.4f})",
    )
    table.add_row(
        "TPR @ FPR ≤ 0.001",
        "Operational Threshold (Fig. 9 Middle)",
        f"{report['tpr_at_fpr_001']*100:.2f}% ({report['tp_at_fpr_001']:,} pkts)",
    )
    table.add_row(
        "FNR @ FPR ≤ 0.001",
        "Missed Attacks at Max 0.1% FP (Fig. 9 Middle)",
        f"{report['fnr_at_fpr_001']*100:.2f}% (at τ={report['thresh_at_fpr_001']:.4f})",
    )

    console.print(table)

    if out_json:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        console.print(f"\n[green][✓] Forensic benchmark JSON exported to:[/green] [cyan]{out_json.resolve()}[/cyan]")



# =====================================================================
# SUBCOMANDO: kitsune live
# =====================================================================
@app.command(name="live")
def live_command(
    interface: str = typer.Option(
        ...,
        "--interface",
        "-i",
        help="Passive SPAN network interface (e.g. 'enp3s0'). Requires Linux AF_PACKET.",
    ),
    limit: int = typer.Option(
        0,
        "--limit",
        "-n",
        help="Maximum packets to process (0 = stream continuously until Ctrl+C).",
    ),
    out_file: Optional[Path] = typer.Option(
        None,
        "--out",
        "-o",
        help="Optional output file for streaming telemetry/alerts (pair with --format ndjson|cef|csv).",
    ),
    out_format: str = typer.Option(
        "ndjson",
        "--format",
        "-f",
        help="Output serialisation format for --out: 'ndjson', 'cef', or 'csv'.",
    ),
    alerts_only: bool = typer.Option(
        False,
        "--alerts-only",
        help="Write only packets exceeding calibrated threshold tau (24/7 sensor mode).",
    ),
    probe_id: Optional[str] = typer.Option(
        None,
        "--probe-id",
        help="Sensor identifier embedded in SIEM telemetry (defaults to system hostname).",
    ),
    fm_grace: int = typer.Option(
        1000,
        "--fm-grace",
        help="Feature Mapper clustering grace window (packets for corClust).",
    ),
    ad_grace: int = typer.Option(
        2000,
        "--ad-grace",
        help="Anomaly Detector baseline training grace window (packets for KitNET SGD).",
    ),
    calib_pkts: int = typer.Option(
        1000,
        "--calib-pkts",
        help="Post-grace benign packets used to fit log-normal cutoff tau (ignored if --tau set).",
    ),
    burn_in: int = typer.Option(
        200,
        "--burn-in",
        help="Initial calibration samples discarded to skip SGD convergence transients.",
    ),
    k_risk: float = typer.Option(
        3.0902,
        "--k-risk",
        help="Log-normal tail multiplier k (3.0902 => FPR <= 10^-3).",
    ),
    min_sigma_log: float = typer.Option(
        0.0,
        "--min-sigma-log",
        help="Optional floor for baseline sigma_log to avoid jitter FPs on hyper-periodic SCADA traffic (e.g. 0.15).",
    ),
    tau_override: Optional[float] = typer.Option(
        None,
        "--tau",
        help="Optional fixed RMSE alert threshold (skips automatic log-normal calibration).",
    ),
    max_ae: int = typer.Option(
        10,
        "--max-ae",
        "-m",
        help="corClust maximum subspace dimension bound (m <= 10).",
    ),
    bpf_filter: Optional[str] = typer.Option(
        None,
        "--bpf",
        help='Optional kernel-space BPF filter; quote in shell/systemd (e.g. --bpf "(tcp port 502) or (vlan and tcp port 502)").',
    ),
) -> None:
    """
    Live passive SPAN network sensor via Linux AF_PACKET (zero intermediate PCAP, O(1) memory).
    """
    import signal
    import socket

    from kitsune.features.live import (
        AFPacketCapture,
        LiveKitsune,
        read_interface_rx_dropped,
        read_interface_tx_packets,
    )
    from kitsune.siem import (
        build_ndjson_event,
        build_ndjson_summary,
        format_cef_event,
        format_cef_summary,
        format_ndjson,
    )
    from kitsune.threshold import (
        assess_baseline_variance,
        calculate_lognormal_threshold,
        fit_lognormal_baseline,
    )

    out_format = out_format.lower().strip()
    if out_format not in {"csv", "ndjson", "cef"}:
        console.print("[red][!] Invalid format. Must be 'ndjson', 'cef', or 'csv'.[/red]")
        raise typer.Exit(code=1)

    if min_sigma_log < 0.0:
        console.print("[red][!] Error: --min-sigma-log must be non-negative.[/red]")
        raise typer.Exit(code=1)

    if tau_override is None and calib_pkts <= burn_in:
        console.print("[red][!] Error: --calib-pkts must be strictly greater than --burn-in.[/red]")
        raise typer.Exit(code=1)

    resolved_probe_id = (probe_id or socket.gethostname()).strip() or "kitsune-probe"
    cleaned_bpf = (bpf_filter or "").strip() or None
    total_grace = fm_grace + ad_grace
    tx_before = read_interface_tx_packets(interface)
    rx_dropped_before = read_interface_rx_dropped(interface)

    console.print(
        Panel.fit(
            f"[bold white]🦊 Kitsune NIDS: Live Passive SPAN Sensor[/bold white]\n"
            f"[dim]Probe: {resolved_probe_id} | Interface: {interface} | Format: {out_format.upper()} | "
            f"Mode: {'Alerts Only' if alerts_only else 'Full Telemetry'}[/dim]",
            border_style="green",
        )
    )
    console.print(f"[dim]• Grace Windows   :[/dim] FM={fm_grace:,} | AD={ad_grace:,} | Total={total_grace:,} pkts")
    if tau_override is not None:
        console.print(f"[dim]• Alert Threshold :[/dim] [cyan]Fixed tau = {tau_override:.4f}[/cyan]")
    else:
        floor_note = f", min_sigma_log={min_sigma_log:.4f}" if min_sigma_log > 0 else ""
        console.print(
            f"[dim]• Auto-Threshold  :[/dim] [cyan]Log-normal fit over {calib_pkts:,} post-grace pkts "
            f"(burn-in={burn_in}, k={k_risk}{floor_note})[/cyan]"
        )
    if cleaned_bpf is not None:
        console.print(f"[dim]• Kernel BPF      :[/dim] [cyan]{cleaned_bpf}[/cyan]")
    console.print(f"[dim]• Packet Cap      :[/dim] [cyan]{'Continuous (Ctrl+C to stop)' if limit <= 0 else f'{limit:,} pkts'}[/cyan]\n")

    engine = LiveKitsune(
        max_autoencoder_size=max_ae,
        FM_grace_period=fm_grace,
        AD_grace_period=ad_grace,
    )

    f_out = None
    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        f_out = open(out_file, "w", encoding="utf-8", buffering=1)
        if out_format == "csv":
            f_out.write("packet_idx,timestamp,src_ip,src_proto,dst_ip,dst_proto,frame_len,rmse,alert\n")

    stop_requested = False

    def _handle_signal(signum, frame) -> None:
        nonlocal stop_requested
        stop_requested = True

    prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
    prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)

    tau: Optional[float] = tau_override
    mu_log: Optional[float] = None
    raw_sigma_log: Optional[float] = None
    effective_sigma_log: Optional[float] = None
    low_variance_baseline: bool = False
    calib_buffer: list[float] = []

    count = 0
    alert_count = 0
    max_rmse = 0.0
    last_rmse = 0.0
    kernel_pkts = 0
    kernel_drops = 0
    bpf_insns = 0
    tx_delta_int: Optional[int] = None
    nic_rx_dropped_delta_int: Optional[int] = None
    start_time = time.perf_counter()

    try:
        with AFPacketCapture(interface=interface, bpf_filter=cleaned_bpf) as cap:
            bpf_insns = int(getattr(cap, "bpf_insn_count", 0))
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                TextColumn("• Pkts: [bold cyan]{task.fields[ingested]}[/bold cyan]"),
                TextColumn("• Phase: [bold blue]{task.fields[phase]}[/bold blue]"),
                TextColumn("• RMSE: [bold yellow]{task.fields[rmse]:.4f}[/bold yellow]"),
                TextColumn("• Alerts: [bold red]{task.fields[alerts]}[/bold red]"),
                TextColumn("• [bold magenta]{task.fields[fps]:.1f}[/bold magenta] pkt/s"),
                TimeElapsedColumn(),
                console=console,
            ) as progress:
                task = progress.add_task(
                    f"Listening on {interface}...",
                    total=limit if limit > 0 else None,
                    ingested=0,
                    phase="FM_GRACE",
                    rmse=0.0,
                    alerts=0,
                    fps=0.0,
                )

                for raw_frame, ts in cap.packets():
                    if stop_requested:
                        break
                    if not raw_frame:
                        continue

                    result = engine.process_frame(raw_frame, ts)
                    if result is None:
                        continue

                    rmse, pkt = result
                    count += 1
                    last_rmse = rmse
                    if count > total_grace and rmse > max_rmse:
                        max_rmse = rmse

                    if count <= fm_grace:
                        phase = "FM_GRACE"
                    elif count <= total_grace:
                        phase = "AD_GRACE"
                    elif tau is None:
                        phase = "CALIBRATING"
                        calib_buffer.append(rmse)
                        if len(calib_buffer) >= calib_pkts:
                            mu_log, raw_sigma_log = fit_lognormal_baseline(
                                np.array(calib_buffer, dtype=np.float64),
                                burn_in=burn_in,
                            )
                            var_info = assess_baseline_variance(
                                raw_sigma_log,
                                min_sigma_log=min_sigma_log,
                            )
                            effective_sigma_log = var_info["effective_sigma_log"]
                            low_variance_baseline = bool(var_info["low_variance"])
                            tau = calculate_lognormal_threshold(
                                mu_log,
                                raw_sigma_log,
                                k=k_risk,
                                min_sigma_log=min_sigma_log,
                            )
                            calib_buffer.clear()  # Preserve O(1) memory bound
                            sigma_display = (
                                f"sigma_log={raw_sigma_log:.4f} (floor -> {effective_sigma_log:.4f})"
                                if var_info["clamped"]
                                else f"sigma_log={raw_sigma_log:.4f}"
                            )
                            progress.console.print(
                                f"[green][✓] Log-normal baseline calibrated at pkt #{count:,}:[/green] "
                                f"mu_log={mu_log:.4f}, {sigma_display} -> [bold red]tau={tau:.4f}[/bold red]"
                            )
                            if var_info["warning"]:
                                progress.console.print(f"[yellow][!] {var_info['warning']}[/yellow]")
                            phase = "EXEC_MONITOR"
                    else:
                        phase = "EXEC_MONITOR"

                    is_alert = bool(tau is not None and count > total_grace and rmse > tau)
                    if is_alert:
                        alert_count += 1

                    if f_out is not None and (not alerts_only or is_alert):
                        if out_format == "csv":
                            f_out.write(
                                f"{count},{pkt.timestamp:.6f},{pkt.src_ip},{pkt.src_proto},"
                                f"{pkt.dst_ip},{pkt.dst_proto},{pkt.frame_len},{rmse:.6f},{int(is_alert)}\n"
                            )
                        elif out_format == "cef":
                            f_out.write(
                                format_cef_event(
                                    packet_idx=count,
                                    timestamp=pkt.timestamp,
                                    src_mac=pkt.src_mac,
                                    dst_mac=pkt.dst_mac,
                                    src_ip=pkt.src_ip,
                                    src_proto=pkt.src_proto,
                                    dst_ip=pkt.dst_ip,
                                    dst_proto=pkt.dst_proto,
                                    frame_len=pkt.frame_len,
                                    rmse=rmse,
                                    tau=tau,
                                    is_alert=is_alert,
                                    phase=phase,
                                    probe_id=resolved_probe_id,
                                    interface=interface,
                                    effective_sigma_log=effective_sigma_log,
                                )
                                + "\n"
                            )
                        else:
                            event = build_ndjson_event(
                                packet_idx=count,
                                timestamp=pkt.timestamp,
                                src_mac=pkt.src_mac,
                                dst_mac=pkt.dst_mac,
                                src_ip=pkt.src_ip,
                                src_proto=pkt.src_proto,
                                dst_ip=pkt.dst_ip,
                                dst_proto=pkt.dst_proto,
                                frame_len=pkt.frame_len,
                                rmse=rmse,
                                tau=tau,
                                is_alert=is_alert,
                                phase=phase,
                                probe_id=resolved_probe_id,
                                interface=interface,
                                mu_log=mu_log,
                                raw_sigma_log=raw_sigma_log,
                                effective_sigma_log=effective_sigma_log,
                                min_sigma_log=min_sigma_log,
                                low_variance=low_variance_baseline,
                                fm_grace=fm_grace,
                                ad_grace=ad_grace,
                                calib_pkts=calib_pkts,
                            )
                            f_out.write(format_ndjson(event) + "\n")

                    if count % 250 == 0 or count == 1 or is_alert:
                        elapsed = time.perf_counter() - start_time
                        fps = count / elapsed if elapsed > 0 else 0.0
                        progress.update(
                            task,
                            completed=count if limit > 0 else None,
                            ingested=count,
                            phase=phase,
                            rmse=rmse,
                            alerts=alert_count,
                            fps=fps,
                        )

                    if limit > 0 and count >= limit:
                        break

                kernel_pkts, kernel_drops = cap.get_kernel_stats()
                elapsed_final = time.perf_counter() - start_time
                fps_final = count / elapsed_final if elapsed_final > 0 else 0.0
                progress.update(
                    task,
                    completed=count if limit > 0 else None,
                    ingested=count,
                    phase="STOPPED",
                    rmse=last_rmse,
                    alerts=alert_count,
                    fps=fps_final,
                )

        tx_after = read_interface_tx_packets(interface)
        if tx_before is not None and tx_after is not None:
            tx_delta_int = tx_after - tx_before
        rx_dropped_after = read_interface_rx_dropped(interface)
        if rx_dropped_before is not None and rx_dropped_after is not None:
            nic_rx_dropped_delta_int = max(0, rx_dropped_after - rx_dropped_before)

        if f_out is not None:
            elapsed_close = time.perf_counter() - start_time
            fps_close = count / elapsed_close if elapsed_close > 0 else 0.0
            if out_format == "ndjson":
                summary_rec = build_ndjson_summary(
                    probe_id=resolved_probe_id,
                    interface=interface,
                    frames_ingested=count,
                    alerts_flagged=alert_count,
                    max_rmse=max_rmse,
                    tau=tau,
                    mu_log=mu_log,
                    raw_sigma_log=raw_sigma_log,
                    effective_sigma_log=effective_sigma_log,
                    min_sigma_log=min_sigma_log,
                    low_variance=low_variance_baseline,
                    kernel_pkts=kernel_pkts,
                    kernel_drops=kernel_drops,
                    nic_rx_dropped_delta=nic_rx_dropped_delta_int,
                    tx_delta=tx_delta_int,
                    elapsed_sec=elapsed_close,
                    effective_fps=fps_close,
                )
                f_out.write(format_ndjson(summary_rec) + "\n")
            elif out_format == "cef":
                f_out.write(
                    format_cef_summary(
                        probe_id=resolved_probe_id,
                        interface=interface,
                        frames_ingested=count,
                        alerts_flagged=alert_count,
                        max_rmse=max_rmse,
                        tau=tau,
                        effective_sigma_log=effective_sigma_log,
                        low_variance=low_variance_baseline,
                        kernel_pkts=kernel_pkts,
                        kernel_drops=kernel_drops,
                        nic_rx_dropped_delta=nic_rx_dropped_delta_int,
                        tx_delta=tx_delta_int,
                    )
                    + "\n"
                )
    except PermissionError:
        console.print(
            f"[red][!] Permission denied opening AF_PACKET on '{interface}'.[/red] "
            "Run with root privileges (e.g., 'sudo .venv/bin/kitsune live -i ...') or grant CAP_NET_RAW."
        )
        raise typer.Exit(code=1)
    except ValueError as err:
        console.print(f"[red][!] Invalid BPF filter: {err}[/red]")
        raise typer.Exit(code=1)
    except (OSError, RuntimeError) as err:
        console.print(f"[red][!] Live capture error on '{interface}': {err}[/red]")
        raise typer.Exit(code=1)
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)
        if f_out is not None:
            f_out.close()

    tx_delta = f"{tx_delta_int}" if tx_delta_int is not None else "N/A"
    elapsed_total = time.perf_counter() - start_time
    final_fps = count / elapsed_total if elapsed_total > 0 else 0.0

    summary = Table(title=f"Kitsune Live SPAN Telemetry ({interface})", border_style="green")
    summary.add_column("Metric", style="dim")
    summary.add_column("Measured Value", justify="right", style="bold cyan")
    summary.add_row("Probe ID", resolved_probe_id)
    if cleaned_bpf is not None:
        bpf_cell = f"{cleaned_bpf} ({bpf_insns} insns)" if bpf_insns > 0 else cleaned_bpf
        summary.add_row("Kernel BPF Filter", bpf_cell)
    summary.add_row("Frames Ingested (User-space)", f"{count:,}")
    summary.add_row("Effective Throughput", f"{final_fps:.1f} pkt/s ({elapsed_total:.2f}s)")
    nic_rx_dropped_str = (
        f"{nic_rx_dropped_delta_int:,} pkts"
        if nic_rx_dropped_delta_int is not None
        else "N/A"
    )
    summary.add_row("Kernel RX / Drops (PACKET_STATISTICS)", f"{kernel_pkts:,} / {kernel_drops:,}")
    summary.add_row("NIC RX Dropped (sysfs)", nic_rx_dropped_str)
    summary.add_row("Passive Silence Audit (TX Delta)", f"{tx_delta} pkts")
    summary.add_row("Calibrated Threshold (tau)", f"{tau:.4f}" if tau is not None else "Not reached")
    if raw_sigma_log is not None and effective_sigma_log is not None:
        sigma_cell = (
            f"{raw_sigma_log:.4f} -> {effective_sigma_log:.4f} (floor)"
            if effective_sigma_log > raw_sigma_log
            else f"{raw_sigma_log:.4f}"
        )
        summary.add_row("Baseline sigma_log", sigma_cell)
    summary.add_row("Peak Post-Grace RMSE", f"{max_rmse:.4f}")
    summary.add_row("Anomalies Flagged (> tau)", f"{alert_count:,}")
    console.print(summary)

    if (
        nic_rx_dropped_delta_int is not None
        and nic_rx_dropped_delta_int > 0
        and kernel_drops == 0
    ):
        console.print(
            f"[yellow][!] WARNING: NIC/driver reported {nic_rx_dropped_delta_int:,} rx_dropped packets "
            "(sysfs) while AF_PACKET kernel_drops=0. Inspect NIC ring buffers (ethtool -g/-S), "
            "vSwitch/SPAN trunk config, or L2/802.1Q edge drops.[/yellow]"
        )

    if out_file is not None:
        console.print(f"[dim]• Telemetry saved :[/dim] [cyan]{out_file.resolve()}[/cyan]\n")

# =====================================================================
# SUBCOMANDO: kitsune sanitize
# =====================================================================
@app.command(name="sanitize")
def sanitize_command(
    input_pcap: Path = typer.Option(
        ...,
        "--input",
        "-i",
        exists=True,
        readable=True,
        dir_okay=False,
        help="Input .pcap or .pcapng file (homogeneous Ethernet linktype).",
    ),
    output_pcap: Path = typer.Option(
        ...,
        "--out",
        "-o",
        help="Destination path for the sanitized classic .pcap file.",
    ),
    payload_mode: str = typer.Option(
        "zero",
        "--payload-mode",
        help="L7 payload policy: 'zero' (full wipe) or 'ot-headers' (keep Modbus/TCP MBAP+FC).",
    ),
    preserve_timestamps: bool = typer.Option(
        False,
        "--preserve-timestamps",
        help="Keep original timestamps instead of shifting t0 to 2020-01-01T00:00:00Z.",
    ),
    preserve_vlan: bool = typer.Option(
        False,
        "--preserve-vlan",
        help="Keep original 802.1Q VLAN IDs instead of bijective remapping (100..4094).",
    ),
    key_file: Optional[Path] = typer.Option(
        None,
        "--key-file",
        exists=True,
        readable=True,
        dir_okay=False,
        help="Optional local 32-byte raw or 64-hex key file for consistent pseudonymization.",
    ),
    manifest: Optional[Path] = typer.Option(
        None,
        "--manifest",
        help="JSON chain-of-custody manifest path (defaults to <out>.manifest.json).",
    ),
    map_out: Optional[Path] = typer.Option(
        None,
        "--map-out",
        help="Optional local reversible map path (chmod 0600 on POSIX; sets pseudonymized).",
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Fail with exit code != 0 on unsupported EtherTypes instead of dropping them.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        "-f",
        help="Overwrite output PCAP if it already exists.",
    ),
) -> None:
    """Anonymize/pseudonymize PCAP/PCAPNG traces locally per SPEC-SANITIZE-01."""
    from kitsune.sanitize import SanitizeLeakError, sanitize_pcap

    if payload_mode not in ("zero", "ot-headers"):
        console.print(
            f"[red][!] Invalid --payload-mode '{payload_mode}'. Use 'zero' or 'ot-headers'.[/red]"
        )
        raise typer.Exit(code=2)

    src_resolved = input_pcap.resolve()
    dst_resolved = output_pcap.resolve()
    manifest_path = manifest if manifest is not None else Path(f"{output_pcap}.manifest.json")

    if src_resolved == dst_resolved:
        console.print("[red][!] Error: input and output PCAP paths must differ.[/red]")
        raise typer.Exit(code=2)

    if map_out is not None and map_out.resolve() in {
        src_resolved,
        dst_resolved,
        manifest_path.resolve(),
    }:
        console.print(
            "[red][!] Error: --map-out must point to a distinct local file path.[/red]"
        )
        raise typer.Exit(code=2)

    if output_pcap.exists() and not force:
        console.print(
            f"[red][!] Error: output file '{output_pcap}' already exists. "
            "Use --force to overwrite.[/red]"
        )
        raise typer.Exit(code=2)

    t0 = time.perf_counter()
    try:
        report = sanitize_pcap(
            input_pcap,
            output_pcap,
            payload_mode=payload_mode,  # type: ignore[arg-type]
            preserve_timestamps=preserve_timestamps,
            preserve_vlan=preserve_vlan,
            key_file=key_file,
            manifest_path=manifest_path,
            map_out=map_out,
            strict_mode=strict,
        )
    except SanitizeLeakError as exc:
        console.print(f"[red][!] FAIL-CLOSED: {exc}[/red]")
        raise typer.Exit(code=2)
    except ValueError as exc:
        console.print(f"[red][!] Sanitization failed: {exc}[/red]")
        raise typer.Exit(code=2)

    elapsed = time.perf_counter() - t0
    c = report.counters

    summary = Table(
        title="Kitsune PCAP Sanitization Audit (SPEC-SANITIZE-01)",
        show_header=True,
        header_style="bold cyan",
    )
    summary.add_column("Metric", style="bold")
    summary.add_column("Value")
    summary.add_row("Classification", report.classification)
    summary.add_row("Packets Read / Written", f"{c.packets_read:,} / {c.packets_written:,}")
    summary.add_row("Packets Dropped (Unsupported)", f"{c.packets_dropped_unsupported:,}")
    summary.add_row("Unique IPv4 Rewritten (100.64.0.0/10)", f"{c.unique_ipv4_rewritten:,}")
    summary.add_row("Unique MAC Rewritten (IEEE 802 LAA)", f"{c.unique_mac_rewritten:,}")
    summary.add_row("Payload Mode", report.payload_mode)
    summary.add_row("Timestamps Shifted", "Yes (2020-01-01Z)" if report.timestamps_shifted else "No")
    summary.add_row("VLAN 802.1Q Remapped", "Yes (100..4094)" if report.vlan_remapped else "No")
    summary.add_row("Key Mode", report.key_mode)
    summary.add_row("Post-Write leak_check", "PASS (0 leaks)" if report.leak_check_passed else "FAIL")
    summary.add_row("Input SHA-256", report.input_sha256)
    summary.add_row("Output SHA-256", report.output_sha256)
    summary.add_row("Elapsed Time", f"{elapsed:.3f} s")
    console.print(summary)

    if map_out is not None:
        console.print(
            "[yellow][!] WARNING: CONFIDENTIAL LOCAL MAPPING ONLY - "
            "DO NOT UPLOAD TO CLOUD OR THIRD PARTIES.[/yellow]"
        )
        if os.name == "nt":
            console.print(
                "[yellow][!] Windows note: verify restrictive NTFS ACLs on --map-out.[/yellow]"
            )

    console.print(f"[green][✓] Sanitized PCAP saved:[/green] [cyan]{dst_resolved}[/cyan]")
    console.print(f"[green][✓] Audit manifest saved:[/green] [cyan]{manifest_path.resolve()}[/cyan]\n")

def _render_plot(
    scores: list[float],
    tau: float,
    fm_grace: int,
    ad_grace: int,
    attack_start: int,
    out_path: Path,
) -> None:
    """Generates the canonical dark-mode forensic plot."""
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        console.print("[yellow][!] Matplotlib not available; skipping plot generation.[/yellow]")
        return

    out_path.parent.mkdir(parents=True, exist_ok=True)
    plt.figure(figsize=(13, 5), dpi=140)
    plt.style.use("dark_background")

    x = np.arange(len(scores))
    plt.plot(x, scores, color="#38bdf8", lw=1.1, label="KitNET RMSE Residue", alpha=0.9)
    plt.axhline(
        y=tau,
        color="#f43f5e",
        ls="--",
        lw=1.6,
        label=rf"Decision Cutoff $\tau = {tau:.4f}$ (FPR $\leq 10^{{-3}}$)",
    )

    plt.axvspan(0, fm_grace, color="#64748b", alpha=0.25, label="corClust Feature Mapping")
    plt.axvspan(fm_grace, fm_grace + ad_grace, color="#eab308", alpha=0.15, label="Online SGD Calibration")
    if len(scores) > attack_start:
        plt.axvspan(attack_start, len(scores), color="#ef4444", alpha=0.20, label="Mirai Active Attack Phase")

    plt.yscale("log")
    plt.title("Kitsune NIDS: Online Streaming Anomaly Detection (Mirai Botnet Trace)", fontsize=12, pad=10)
    plt.xlabel("Ingested Packets (Continuous Stream)", fontsize=9)
    plt.ylabel("RMSE Reconstruction Error (Log Scale)", fontsize=9)
    plt.grid(True, which="both", ls=":", alpha=0.25)
    plt.legend(loc="upper left", framealpha=0.85)
    plt.tight_layout()
    plt.savefig(out_path)
    plt.close()
    console.print(f"[green][✓] Forensic plot rendered at:[/green] [cyan]{out_path.resolve()}[/cyan]\n")


def main() -> None:
    app()


if __name__ == "__main__":
    main()