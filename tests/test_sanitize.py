from __future__ import annotations

import ipaddress
import json
import os
import stat
import struct
from pathlib import Path

import numpy as np
import pytest

from kitsune.engine import Kitsune
from kitsune.sanitize import (
    MacAddressMapper,
    PrefixPreservingIPv4Mapper,
    SanitizeLeakError,
    _ones_complement_checksum,
    sanitize_pcap,
    verify_no_leaks,
)

_RFC6598_NET = ipaddress.IPv4Network("100.64.0.0/10")
_SYNTHETIC_EPOCH_SEC = 1577836800


def _common_prefix_len(ip_a: str, ip_b: str) -> int:
    a = int(ipaddress.IPv4Address(ip_a))
    b = int(ipaddress.IPv4Address(ip_b))
    xor = a ^ b
    return 32 if xor == 0 else 32 - xor.bit_length()


def _build_eth_ipv4_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    l4_proto: int,
    l4_bytes: bytes,
    *,
    vlan_id: int | None = None,
    ip_options: bytes = b"",
    eth_padding: bytes = b"",
) -> bytes:
    eth = dst_mac + src_mac
    if vlan_id is not None:
        eth += struct.pack("!HHH", 0x8100, (0x2000 | (vlan_id & 0x0FFF)), 0x0800)
    else:
        eth += struct.pack("!H", 0x0800)

    assert len(ip_options) % 4 == 0
    ihl_words = 5 + (len(ip_options) // 4)
    ip_total = ihl_words * 4 + len(l4_bytes)
    ip_hdr = bytearray(
        struct.pack(
            "!BBHHHBBH4s4s",
            (4 << 4) | ihl_words,
            0,
            ip_total,
            7,
            0,
            64,
            l4_proto,
            0,
            ipaddress.IPv4Address(src_ip).packed,
            ipaddress.IPv4Address(dst_ip).packed,
        )
    )
    ip_hdr.extend(ip_options)
    struct.pack_into("!H", ip_hdr, 10, _ones_complement_checksum(bytes(ip_hdr)))
    return eth + bytes(ip_hdr) + l4_bytes + eth_padding


def _build_tcp_segment(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    *,
    tcp_options: bytes = b"",
) -> bytes:
    assert len(tcp_options) % 4 == 0
    data_off_words = 5 + (len(tcp_options) // 4)
    tcp_hdr = bytearray(
        struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            1000,
            2000,
            data_off_words << 4,
            0x18,
            4096,
            0,
            0,
        )
    )
    tcp_hdr.extend(tcp_options)
    pseudo = (
        ipaddress.IPv4Address(src_ip).packed
        + ipaddress.IPv4Address(dst_ip).packed
        + struct.pack("!BBH", 0, 6, len(tcp_hdr) + len(payload))
    )
    struct.pack_into("!H", tcp_hdr, 16, _ones_complement_checksum(pseudo + bytes(tcp_hdr) + payload))
    return bytes(tcp_hdr) + payload


def _build_udp_datagram(
    src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes
) -> bytes:
    udp_len = 8 + len(payload)
    udp_hdr = bytearray(struct.pack("!HHHH", src_port, dst_port, udp_len, 0))
    pseudo = (
        ipaddress.IPv4Address(src_ip).packed
        + ipaddress.IPv4Address(dst_ip).packed
        + struct.pack("!BBH", 0, 17, udp_len)
    )
    ck = _ones_complement_checksum(pseudo + bytes(udp_hdr) + payload)
    struct.pack_into("!H", udp_hdr, 6, 0xFFFF if ck == 0 else ck)
    return bytes(udp_hdr) + payload


def _build_icmp_error(embedded_ipv4: bytes) -> bytes:
    body = struct.pack("!BBHI", 3, 1, 0, 0) + embedded_ipv4
    buf = bytearray(body)
    struct.pack_into("!H", buf, 2, _ones_complement_checksum(bytes(buf)))
    return bytes(buf)


def _build_arp_request(src_mac: bytes, src_ip: str, target_ip: str, *, padding: bytes = b"") -> bytes:
    eth = b"\xff" * 6 + src_mac + struct.pack("!H", 0x0806)
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        0x0800,
        6,
        4,
        1,
        src_mac,
        ipaddress.IPv4Address(src_ip).packed,
        b"\x00" * 6,
        ipaddress.IPv4Address(target_ip).packed,
    )
    return eth + arp + padding


def _write_pcap_timed(path: Path, timed_frames: list[tuple[int, int, bytes]]) -> None:
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with path.open("wb") as f:
        f.write(ghdr)
        for ts_sec, ts_usec, frame in timed_frames:
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
            f.write(frame)


def _read_pcap_records(path: Path) -> list[tuple[int, int, int, bytes]]:
    raw = path.read_bytes()
    offset = 24
    records: list[tuple[int, int, int, bytes]] = []
    while offset < len(raw):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from("<IIII", raw, offset)
        offset += 16
        records.append((ts_sec, ts_usec, orig_len, raw[offset : offset + incl_len]))
        offset += incl_len
    return records


def _write_pcapng_simple(path: Path, timed_frames: list[tuple[int, int, bytes]]) -> None:
    def _wrap(btype: bytes, body: bytes) -> bytes:
        total = 12 + len(body)
        return btype + struct.pack("<I", total) + body + struct.pack("<I", total)

    # SHB con opción shb_os secreta que debe desaparecer en la salida
    os_opt = b"SECRET-PLANT-HOST"
    os_pad = os_opt + b"\x00" * ((4 - (len(os_opt) % 4)) % 4)
    shb_body = (
        b"\x4d\x3c\x2b\x1a"
        + struct.pack("<HHq", 1, 0, -1)
        + struct.pack("<HH", 3, len(os_opt))
        + os_pad
        + struct.pack("<HH", 0, 0)
    )
    idb_body = struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HHBxxx", 9, 1, 6) + struct.pack("<HH", 0, 0)
    blocks = [_wrap(b"\x0a\x0d\x0d\x0a", shb_body), _wrap(struct.pack("<I", 1), idb_body)]
    for ts_sec, ts_usec, frame in timed_frames:
        ticks = ts_sec * 1_000_000 + ts_usec
        pad = b"\x00" * ((4 - (len(frame) % 4)) % 4)
        epb_body = (
            struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), len(frame))
            + frame
            + pad
        )
        blocks.append(_wrap(struct.pack("<I", 6), epb_body))
    path.write_bytes(b"".join(blocks))


def _run_kitsune_trace(pcap_path: Path, total_packets: int) -> tuple[list[np.ndarray], list[float]]:
    np.random.seed(1337)
    engine = Kitsune(
        str(pcap_path),
        limit=total_packets,
        max_autoencoder_size=10,
        FM_grace_period=10,
        AD_grace_period=20,
    )
    vectors: list[np.ndarray] = []
    rmses: list[float] = []
    while True:
        vec = engine.FE.get_next_vector()
        if len(vec) == 0:
            break
        vectors.append(np.asarray(vec, dtype=np.float64).copy())
        rmses.append(float(engine.AnomDetector.process(vec)))
    return vectors, rmses


def test_dod1_ipv4_prefix_rfc6598_and_specials() -> None:
    mapper = PrefixPreservingIPv4Mapper(b"\x11" * 32)
    m1 = mapper.map_ip("192.168.10.1")
    m2 = mapper.map_ip("192.168.10.2")
    m3 = mapper.map_ip("192.168.20.1")

    for mapped in (m1, m2, m3):
        assert ipaddress.IPv4Address(mapped) in _RFC6598_NET

    assert ipaddress.IPv4Network(f"{m1}/24", strict=False) == ipaddress.IPv4Network(
        f"{m2}/24", strict=False
    )
    assert _common_prefix_len(m1, m2) == _common_prefix_len("192.168.10.1", "192.168.10.2")
    assert ipaddress.IPv4Network(f"{m1}/24", strict=False) != ipaddress.IPv4Network(
        f"{m3}/24", strict=False
    )
    for special in ("0.0.0.0", "255.255.255.255", "127.0.0.1", "224.0.0.1"):
        assert mapper.map_ip(special) == special


def test_dod2_mac_laa_specials_and_arp_coherence(tmp_path: Path) -> None:
    mac_mapper = MacAddressMapper(b"\x22" * 32)
    mapped = mac_mapper.map_mac("00:1B:1B:01:02:03")
    first_octet = int(mapped.split(":")[0], 16)
    assert (first_octet & 0x02) == 0x02
    assert (first_octet & 0x01) == 0x00
    assert mac_mapper.map_mac("ff:ff:ff:ff:ff:ff") == "ff:ff:ff:ff:ff:ff"
    assert mac_mapper.map_mac("00:00:00:00:00:00") == "00:00:00:00:00:00"
    assert mac_mapper.map_mac("01:80:c2:00:00:00") == "01:80:c2:00:00:00"

    src_pcap = tmp_path / "arp_tcp.pcap"
    dst_pcap = tmp_path / "arp_tcp_san.pcap"
    hmi_mac = b"\x00\x1b\x1b\xaa\xbb\xcc"
    plc_mac = b"\x00\x1b\x1b\xdd\xee\xff"
    tcp_seg = _build_tcp_segment("10.20.30.10", "10.20.30.20", 51234, 502, b"ABCDEFGH")
    f_tcp = _build_eth_ipv4_frame(hmi_mac, plc_mac, "10.20.30.10", "10.20.30.20", 6, tcp_seg)
    f_arp = _build_arp_request(hmi_mac, "10.20.30.10", "10.20.30.20", padding=b"LEAK!")
    _write_pcap_timed(src_pcap, [(1700000000, 0, f_tcp), (1700000000, 5000, f_arp)])

    sanitize_pcap(src_pcap, dst_pcap)
    recs = _read_pcap_records(dst_pcap)
    out_tcp, out_arp = recs[0][3], recs[1][3]

    assert out_arp[0:6] == b"\xff" * 6
    assert out_arp[14 + 8 : 14 + 14] == out_tcp[6:12]  # SHA == Ethernet src MAC
    assert out_arp[14 + 14 : 14 + 18] == out_tcp[26:30]  # SPA == IPv4 src
    assert out_arp[14 + 18 : 14 + 24] == b"\x00" * 6  # THA intact
    assert out_arp[14 + 24 : 14 + 28] == out_tcp[30:34]  # TPA == IPv4 dst
    assert out_arp.endswith(b"\x00" * 5)  # EtherLeak padding borrado


def test_dod3_secondary_leaks_closed_and_checksums_valid(tmp_path: Path) -> None:
    src_pcap = tmp_path / "leaks.pcap"
    dst_pcap = tmp_path / "leaks_san.pcap"
    hmi_mac = b"\x00\x1b\x1b\x11\x22\x33"
    plc_mac = b"\x00\x1b\x1b\x44\x55\x66"

    ip_opts = b"\x07\x07\x04\x0a\x0a\x0a\x01\x00"  # Record Route (8 bytes)
    tcp_ts_opt = b"\x01\x01\x08\x0a\x12\x34\x56\x78\x9a\xbc\xde\xf0"  # NOP+NOP+TS (12 bytes)
    tcp_seg = _build_tcp_segment(
        "10.1.1.10", "10.1.1.20", 40000, 80, b"SECRET-L7-DATA!", tcp_options=tcp_ts_opt
    )
    f_tcp = _build_eth_ipv4_frame(
        hmi_mac,
        plc_mac,
        "10.1.1.10",
        "10.1.1.20",
        6,
        tcp_seg,
        ip_options=ip_opts,
        eth_padding=b"ETHLEAK",
    )
    udp_seg = _build_udp_datagram("10.1.1.10", "10.1.1.20", 5000, 5001, b"SECRET-UDP")
    f_udp = _build_eth_ipv4_frame(hmi_mac, plc_mac, "10.1.1.10", "10.1.1.20", 17, udp_seg)
    embedded = f_tcp[14:42]
    f_icmp = _build_eth_ipv4_frame(
        plc_mac, hmi_mac, "10.1.1.20", "10.1.1.10", 1, _build_icmp_error(embedded)
    )

    _write_pcap_timed(
        src_pcap,
        [(1700000010, 0, f_tcp), (1700000010, 1000, f_udp), (1700000010, 2000, f_icmp)],
    )
    sanitize_pcap(src_pcap, dst_pcap, payload_mode="zero")
    recs = _read_pcap_records(dst_pcap)

    # orig_len idéntico en las tres tramas
    assert [r[2] for r in recs] == [len(f_tcp), len(f_udp), len(f_icmp)]

    out_tcp, out_udp, out_icmp = recs[0][3], recs[1][3], recs[2][3]
    assert b"SECRET-L7-DATA!" not in out_tcp
    assert b"ETHLEAK" not in out_tcp
    assert b"SECRET-UDP" not in out_udp
    assert out_tcp[34:42] == b"\x00" * 8  # opciones IPv4 borradas
    assert out_tcp[64:66] == b"\x08\x0a"  # Kind=8 (TS), Len=10 preservados
    assert out_tcp[66:74] == b"\x00" * 8  # TSval/TSecr puestos a cero
    assert out_tcp.endswith(b"\x00" * 7)  # EtherLeak borrado
    assert out_icmp[42:] == b"\x00" * len(embedded)  # cuerpo ICMP de error borrado

    # Checksums IPv4 / TCP / UDP / ICMP válidos
    assert _ones_complement_checksum(out_tcp[14:42]) == 0
    tcp_seg_out = out_tcp[42:-7]
    tcp_pseudo = out_tcp[26:30] + out_tcp[30:34] + struct.pack("!BBH", 0, 6, len(tcp_seg_out))
    assert _ones_complement_checksum(tcp_pseudo + tcp_seg_out) == 0

    assert _ones_complement_checksum(out_udp[14:34]) == 0
    udp_seg_out = out_udp[34:]
    udp_pseudo = out_udp[26:30] + out_udp[30:34] + struct.pack("!BBH", 0, 17, len(udp_seg_out))
    assert _ones_complement_checksum(udp_pseudo + udp_seg_out) == 0

    assert _ones_complement_checksum(out_icmp[14:34]) == 0
    assert _ones_complement_checksum(out_icmp[34:]) == 0


def test_dod4_ot_headers_modbus_502_only(tmp_path: Path) -> None:
    src_pcap = tmp_path / "ot_hdr.pcap"
    dst_pcap = tmp_path / "ot_hdr_san.pcap"
    hmi_mac = b"\x00\x1b\x1b\x01\x01\x01"
    plc_mac = b"\x00\x1b\x1b\x02\x02\x02"

    modbus_payload = b"\x00\x05\x00\x00\x00\x06\x01\x03\x12\x34\x00\x02"
    f_modbus = _build_eth_ipv4_frame(
        hmi_mac,
        plc_mac,
        "10.50.0.10",
        "10.50.0.20",
        6,
        _build_tcp_segment("10.50.0.10", "10.50.0.20", 51000, 502, modbus_payload),
    )
    f_http = _build_eth_ipv4_frame(
        hmi_mac,
        plc_mac,
        "10.50.0.10",
        "10.50.0.30",
        6,
        _build_tcp_segment("10.50.0.10", "10.50.0.30", 51001, 80, b"GET /admin HTTP/1.1"),
    )
    _write_pcap_timed(src_pcap, [(1700000100, 0, f_modbus), (1700000100, 2000, f_http)])

    report = sanitize_pcap(src_pcap, dst_pcap, payload_mode="ot-headers")
    assert report.classification == "pseudonymized"

    out_modbus, out_http = [r[3] for r in _read_pcap_records(dst_pcap)]
    assert out_modbus[54:62] == modbus_payload[:8]  # MBAP (7B) + FC 0x03 (1B)
    assert out_modbus[62:] == b"\x00" * 4  # dirección/valores puestos a cero
    assert out_http[54:] == b"\x00" * len(b"GET /admin HTTP/1.1")


def test_dod5_timestamp_shifting_and_preserve(tmp_path: Path) -> None:
    src_pcap = tmp_path / "ts.pcap"
    dst_shift = tmp_path / "ts_shift.pcap"
    dst_keep = tmp_path / "ts_keep.pcap"
    f = _build_eth_ipv4_frame(
        b"\x00\x1b\x1b\x01\x02\x03",
        b"\x00\x1b\x1b\x04\x05\x06",
        "192.168.1.10",
        "192.168.1.20",
        17,
        _build_udp_datagram("192.168.1.10", "192.168.1.20", 1234, 5678, b"PING"),
        vlan_id=100,
    )
    t0 = (1700001234, 250_000)
    t1 = (1700001235, 750_000)
    _write_pcap_timed(src_pcap, [(t0[0], t0[1], f), (t1[0], t1[1], f)])

    sanitize_pcap(src_pcap, dst_shift)
    shifted = _read_pcap_records(dst_shift)
    assert (shifted[0][0], shifted[0][1]) == (_SYNTHETIC_EPOCH_SEC, 0)
    assert (shifted[1][0], shifted[1][1]) == (_SYNTHETIC_EPOCH_SEC + 1, 500_000)
    # VLAN 100 remapeado por defecto al rango 100..4094
    assert 100 <= (struct.unpack_from("!H", shifted[0][3], 14)[0] & 0x0FFF) <= 4094

    sanitize_pcap(src_pcap, dst_keep, preserve_timestamps=True, preserve_vlan=True)
    kept = _read_pcap_records(dst_keep)
    assert (kept[0][0], kept[0][1]) == t0
    assert (kept[1][0], kept[1][1]) == t1
    assert (struct.unpack_from("!H", kept[0][3], 14)[0] & 0x0FFF) == 100


def test_dod6_classification_map_permissions_and_fail_closed_leak_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src_pcap = tmp_path / "cls.pcap"
    dst_anon = tmp_path / "anon.pcap"
    dst_pseudo = tmp_path / "pseudo.pcap"
    key_file = tmp_path / "secret.key"
    map_out = tmp_path / "local_map.json"
    key_file.write_text("ab" * 32, encoding="utf-8")

    f = _build_eth_ipv4_frame(
        b"\x00\x1b\x1b\xaa\x00\x01",
        b"\x00\x1b\x1b\xaa\x00\x02",
        "10.10.20.30",
        "10.10.20.40",
        17,
        _build_udp_datagram("10.10.20.30", "10.10.20.40", 9000, 9001, b"DATA"),
    )
    _write_pcap_timed(src_pcap, [(1700000000, 0, f)])

    r_anon = sanitize_pcap(src_pcap, dst_anon)
    assert r_anon.classification == "anonymized"
    assert r_anon.leak_check_passed is True
    assert Path(f"{dst_anon}.manifest.json").exists()

    r_pseudo = sanitize_pcap(src_pcap, dst_pseudo, key_file=key_file, map_out=map_out)
    assert r_pseudo.classification == "pseudonymized"
    assert r_pseudo.key_mode == "key_file"
    assert r_pseudo.map_exported is True
    map_data = json.loads(map_out.read_text(encoding="utf-8"))
    assert "CONFIDENTIAL" in map_data["warning"]
    if os.name != "nt":
        assert stat.S_IMODE(map_out.stat().st_mode) == 0o600

    # Fuga inyectada -> fail-closed borra salida y lanza SanitizeLeakError
    dst_leak = tmp_path / "leak_fail.pcap"
    _write_pcap_timed(dst_leak, [(1700000000, 0, f)])
    passed, ip_hits, mac_hits = verify_no_leaks(
        dst_leak,
        orig_ipv4_bytes={ipaddress.IPv4Address("10.10.20.30").packed},
        mapped_ipv4_bytes=set(),
        orig_mac_bytes={b"\x00\x1b\x1b\xaa\x00\x01"},
        mapped_mac_bytes=set(),
    )
    assert not passed and ip_hits >= 1 and mac_hits >= 1

    import kitsune.sanitize as san_mod

    monkeypatch.setattr(san_mod, "verify_no_leaks", lambda *a, **kw: (False, 1, 0))
    with pytest.raises(SanitizeLeakError):
        sanitize_pcap(src_pcap, dst_leak)
    assert not dst_leak.exists()


def test_dod7_kitsune_rmse_invariance_multiflow_ot(tmp_path: Path) -> None:
    src_pcap = tmp_path / "ot_original.pcap"
    anon_pcap = tmp_path / "ot_sanitized.pcap"

    hmi_mac = b"\x00\x1b\x1b\x10\x20\x30"
    plc_mac = b"\x00\x1b\x1b\x40\x50\x60"
    hmi_ip, plc_ip = "10.42.10.15", "10.42.10.100"

    timed_frames: list[tuple[int, int, bytes]] = []
    base_sec = 1700001000
    t_usec = 0

    for i in range(60):
        is_anomaly = i >= 45
        t_usec += 2_000 if is_anomaly else 120_000 + (i % 5) * 15_000
        ts_sec = base_sec + (t_usec // 1_000_000)
        ts_rem = t_usec % 1_000_000

        if i == 5:
            frame = _build_arp_request(hmi_mac, hmi_ip, plc_ip)
        elif i % 3 == 0:
            payload = b"\x00\x01\x00\x00\x00\x06\x01\x03" + b"A" * (180 if is_anomaly else 4 + (i % 3))
            frame = _build_eth_ipv4_frame(
                hmi_mac,
                plc_mac,
                hmi_ip,
                plc_ip,
                6,
                _build_tcp_segment(hmi_ip, plc_ip, 51234, 502, payload),
                vlan_id=100,
            )
        elif i % 3 == 1:
            payload = b"U" * (120 if is_anomaly else 8 + (i % 4))
            frame = _build_eth_ipv4_frame(
                plc_mac,
                hmi_mac,
                plc_ip,
                hmi_ip,
                17,
                _build_udp_datagram(plc_ip, hmi_ip, 50000, 50001, payload),
                vlan_id=100,
            )
        else:
            payload = b"\x00\x01\x00\x00\x00\x05\x01\x03" + b"B" * (140 if is_anomaly else 5 + (i % 4))
            frame = _build_eth_ipv4_frame(
                plc_mac,
                hmi_mac,
                plc_ip,
                hmi_ip,
                6,
                _build_tcp_segment(plc_ip, hmi_ip, 502, 51234, payload),
                vlan_id=100,
            )
        timed_frames.append((ts_sec, ts_rem, frame))

    _write_pcap_timed(src_pcap, timed_frames)
    # Invariancia exacta (< 1e-12) sin cuantización float64 del Epoch en extractor.py
    report = sanitize_pcap(src_pcap, anon_pcap, preserve_timestamps=True)
    assert report.counters.packets_written == 60
    assert report.counters.arp_packets == 1

    vecs_orig, rmse_orig = _run_kitsune_trace(src_pcap, len(timed_frames))
    vecs_anon, rmse_anon = _run_kitsune_trace(anon_pcap, len(timed_frames))

    assert len(vecs_orig) == len(vecs_anon)
    assert any(score > 0.0 for score in rmse_orig[30:])
    np.testing.assert_allclose(vecs_orig, vecs_anon, rtol=1e-12, atol=1e-12)
    np.testing.assert_allclose(rmse_orig, rmse_anon, rtol=1e-12, atol=1e-12)

    # Verifica además que el desplazamiento por defecto preserva deltas enteros exactos en disco
    shifted_pcap = tmp_path / "ot_shifted.pcap"
    report_shifted = sanitize_pcap(src_pcap, shifted_pcap)
    assert report_shifted.timestamps_shifted is True
    orig_ts = [r[0] * 1_000_000 + r[1] for r in _read_pcap_records(src_pcap)]
    shift_ts = [r[0] * 1_000_000 + r[1] for r in _read_pcap_records(shifted_pcap)]
    assert [b - a for a, b in zip(orig_ts, orig_ts[1:])] == [
        b - a for a, b in zip(shift_ts, shift_ts[1:])
    ]


def test_pcapng_epb_conversion_strips_metadata(tmp_path: Path) -> None:
    src_ng = tmp_path / "plant.pcapng"
    dst_pcap = tmp_path / "plant_san.pcap"
    f = _build_eth_ipv4_frame(
        b"\x00\x1b\x1b\x01\x02\x03",
        b"\x00\x1b\x1b\x04\x05\x06",
        "10.0.0.10",
        "10.0.0.20",
        17,
        _build_udp_datagram("10.0.0.10", "10.0.0.20", 4000, 4001, b"NG-PAYLOAD"),
    )
    _write_pcapng_simple(src_ng, [(1700000500, 123_000, f)])

    report = sanitize_pcap(src_ng, dst_pcap)
    assert report.counters.packets_read == 1
    assert report.counters.packets_written == 1
    raw_out = dst_pcap.read_bytes()
    assert raw_out[:4] == b"\xd4\xc3\xb2\xa1"  # salida canónica .pcap LE
    assert b"SECRET-PLANT-HOST" not in raw_out
    assert b"NG-PAYLOAD" not in raw_out