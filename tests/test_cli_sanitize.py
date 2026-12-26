from __future__ import annotations

import ipaddress
import json
import re
import struct
from pathlib import Path

from typer.testing import CliRunner

from kitsune.cli import app
from kitsune.sanitize import _ones_complement_checksum

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_CLEAN_ENV = {"NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "120"}


def _clean_output(text: str) -> str:
    stripped = _ANSI_RE.sub("", text)
    return "\n".join(line.strip(" │|") for line in stripped.splitlines())


def _write_mixed_pcap(path: Path, *, include_ipv6_lldp: bool = False) -> None:
    src_mac = b"\x00\x1b\x1b\x01\x02\x03"
    dst_mac = b"\x00\x1b\x1b\x04\x05\x06"
    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    payload = b"OT-AUDIT"
    udp_hdr = struct.pack("!HHHH", 50000, 502, 8 + len(payload), 0)
    ip_hdr = bytearray(
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(udp_hdr) + len(payload),
            1,
            0,
            64,
            17,
            0,
            ipaddress.IPv4Address("192.168.50.10").packed,
            ipaddress.IPv4Address("192.168.50.20").packed,
        )
    )
    struct.pack_into("!H", ip_hdr, 10, _ones_complement_checksum(bytes(ip_hdr)))
    frames = [eth + bytes(ip_hdr) + udp_hdr + payload]
    if include_ipv6_lldp:
        frames.append(dst_mac + src_mac + struct.pack("!H", 0x86DD) + b"\x60" + b"\x00" * 39)
        frames.append(b"\x01\x80\xc2\x00\x00\x0e" + src_mac + struct.pack("!H", 0x88CC) + b"\x00" * 16)

    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with path.open("wb") as f:
        f.write(ghdr)
        for i, frame in enumerate(frames):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)))
            f.write(frame)


def test_cli_sanitize_help_renders_cleanly() -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["sanitize", "--help"], env=_CLEAN_ENV)
    assert res.exit_code == 0
    clean = _clean_output(res.output)
    for flag in (
        "--input",
        "--out",
        "--payload-mode",
        "--preserve-timestamps",
        "--preserve-vlan",
        "--key-file",
        "--manifest",
        "--map-out",
        "--strict",
        "--force",
    ):
        assert flag in clean


def test_cli_sanitize_end_to_end_and_default_manifest(tmp_path: Path) -> None:
    src = tmp_path / "plant_capture.pcap"
    dst = tmp_path / "plant_anon.pcap"
    _write_mixed_pcap(src, include_ipv6_lldp=True)

    runner = CliRunner()
    res = runner.invoke(app, ["sanitize", "-i", str(src), "-o", str(dst)], env=_CLEAN_ENV)
    assert res.exit_code == 0, res.output

    manifest_path = Path(f"{dst}.manifest.json")
    assert dst.exists() and manifest_path.exists()
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert data["classification"] == "anonymized"
    assert data["verification"]["leak_check_passed"] is True
    assert data["counters"]["packets_read"] == 3
    assert data["counters"]["packets_written"] == 1
    assert data["counters"]["dropped_by_ethertype"] == {"0x86dd": 1, "0x88cc": 1}


def test_cli_sanitize_strict_aborts_on_ipv6_lldp(tmp_path: Path) -> None:
    src = tmp_path / "mixed.pcap"
    dst = tmp_path / "strict_out.pcap"
    _write_mixed_pcap(src, include_ipv6_lldp=True)

    runner = CliRunner()
    res = runner.invoke(
        app, ["sanitize", "-i", str(src), "-o", str(dst), "--strict"], env=_CLEAN_ENV
    )
    assert res.exit_code == 2
    assert "0x86dd" in _clean_output(res.output)
    assert not dst.exists()


def test_cli_sanitize_refuses_overwrite_and_same_path(tmp_path: Path) -> None:
    src = tmp_path / "in.pcap"
    dst = tmp_path / "out.pcap"
    _write_mixed_pcap(src)
    dst.write_bytes(b"existing")

    runner = CliRunner()
    res_exist = runner.invoke(app, ["sanitize", "-i", str(src), "-o", str(dst)], env=_CLEAN_ENV)
    assert res_exist.exit_code == 2
    assert "--force" in _clean_output(res_exist.output)

    res_same = runner.invoke(
        app, ["sanitize", "-i", str(src), "-o", str(src), "--force"], env=_CLEAN_ENV
    )
    assert res_same.exit_code == 2

    res_force = runner.invoke(
        app, ["sanitize", "-i", str(src), "-o", str(dst), "--force"], env=_CLEAN_ENV
    )
    assert res_force.exit_code == 0