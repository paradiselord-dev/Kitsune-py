from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any, Iterator, Literal

_PCAP_MAGICS: dict[bytes, tuple[str, int]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),  # little-endian, microsegundos
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),  # big-endian, microsegundos
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),  # little-endian, nanosegundos
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),  # big-endian, nanosegundos
}
_PCAPNG_SHB_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BOM_LE = b"\x4d\x3c\x2b\x1a"
_PCAPNG_BOM_BE = b"\x1a\x2b\x3c\x4d"
_PCAPNG_IDB = 0x00000001
_PCAPNG_SPB = 0x00000003
_PCAPNG_EPB = 0x00000006

_SYNTHETIC_EPOCH_SEC = 1577836800  # 2020-01-01T00:00:00Z
_RFC6598_BASE = 0x64400000  # 100.64.0.0/10
_RFC6598_HOST_MASK = 0x003FFFFF
_RFC6598_NET24_MASK = 0x3FFF  # 14 bits -> 16,384 subredes /24

_LINKTYPE_ETHERNET = 1
_ETHERTYPE_IPV4 = 0x0800
_ETHERTYPE_ARP = 0x0806
_ETHERTYPE_VLAN_TAGS = {0x8100, 0x88A8}
_ICMP_ERROR_TYPES = {3, 4, 5, 11, 12}

_VLAN_MIN_REMAPPED = 100
_VLAN_MAX_REMAPPED = 4094
_VLAN_POOL_SIZE = _VLAN_MAX_REMAPPED - _VLAN_MIN_REMAPPED + 1  # 3,995

_STANDARDS_ALIGNMENT = [
    "IETF-RFC-6235",
    "IETF-RFC-6598",
    "IEEE-802-LAA",
    "ISO-IEC-20889",
    "ISO-IEC-27037",
    "NIST-SP-800-86",
]
_RESIDUAL_RISK_NOTE = (
    "L4 ports, frame lengths, and inter-arrival times are intentionally preserved "
    "for NDSS 2018 behavioral fidelity."
)
_MAP_WARNING = "CONFIDENTIAL LOCAL MAPPING ONLY - DO NOT UPLOAD TO CLOUD OR THIRD PARTIES"

PayloadMode = Literal["zero", "ot-headers"]


class SanitizeLeakError(RuntimeError):
    """Raised when post-write fail-closed leak_check detects unredacted identifiers."""


def _kitsune_version() -> str:
    try:
        return version("kitsune-nids")
    except PackageNotFoundError:
        return "0.7.0-dev"


def load_key_file(path: str | Path) -> bytes:
    """Carga una clave maestra de 32 bytes (raw binario o 64 caracteres hexadecimales)."""
    raw = Path(path).read_bytes()
    if len(raw) == 32:
        return raw
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("El archivo de clave debe contener 32 bytes raw o 64 hex.") from exc
    if len(text) == 64:
        try:
            return bytes.fromhex(text)
        except ValueError as exc:
            raise ValueError("Contenido hexadecimal inválido en el archivo de clave.") from exc
    raise ValueError("El archivo de clave debe contener exactamente 32 bytes raw o 64 hex.")


def _derive_subkeys(master_key: bytes) -> tuple[bytes, bytes, bytes]:
    k_ip = hmac.new(master_key, b"kitsune-sanitize:ipv4:v1", hashlib.sha256).digest()
    k_mac = hmac.new(master_key, b"kitsune-sanitize:mac:v1", hashlib.sha256).digest()
    k_vlan = hmac.new(master_key, b"kitsune-sanitize:vlan:v1", hashlib.sha256).digest()
    return k_ip, k_mac, k_vlan


def _is_special_ipv4(ip_int: int) -> bool:
    """Preserva 0.0.0.0, 255.255.255.255, 127.0.0.0/8 y 224.0.0.0/4."""
    return (
        ip_int == 0
        or ip_int == 0xFFFFFFFF
        or (ip_int >> 24) == 127
        or (ip_int >> 28) == 0xE
    )


def _normalize_ipv4(addr: str | ipaddress.IPv4Address) -> ipaddress.IPv4Address:
    return addr if isinstance(addr, ipaddress.IPv4Address) else ipaddress.IPv4Address(addr)


def _normalize_mac(mac: str) -> bytes:
    cleaned = mac.strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        raise ValueError(f"Dirección MAC inválida: {mac!r}")
    return bytes.fromhex("".join(parts))


def _mac_bytes_to_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _ones_complement_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


class PrefixPreservingIPv4Mapper:
    """Anonimizador Crypto-PAn IPv4 proyectado biyectivamente en 100.64.0.0/10 (RFC 6598)."""

    def __init__(self, key: bytes) -> None:
        self._key = key
        self._cache: dict[int, int] = {}
        self._reverse: dict[int, int] = {}
        self._net24_map: dict[int, int] = {}
        self._used_net24: set[int] = set()

    def _pad_bit(self, ip_int: int, prefix_len: int) -> int:
        if prefix_len == 0:
            prefix_bits = 0
        else:
            shift = 32 - prefix_len
            prefix_bits = (ip_int >> shift) << shift
        msg = prefix_len.to_bytes(1, "big") + prefix_bits.to_bytes(4, "big")
        digest = hmac.new(self._key, msg, hashlib.sha256).digest()
        return digest[0] & 1

    def _cryptopan_raw(self, ip_int: int) -> int:
        flip_mask = 0
        for prefix_len in range(32):
            if self._pad_bit(ip_int, prefix_len):
                flip_mask |= 1 << (31 - prefix_len)
        return ip_int ^ flip_mask

    def map_int(self, ip_int: int) -> int:
        if _is_special_ipv4(ip_int):
            return ip_int

        cached = self._cache.get(ip_int)
        if cached is not None:
            return cached

        raw_mapped = self._cryptopan_raw(ip_int)
        orig_net24 = ip_int >> 8
        host_byte = raw_mapped & 0xFF

        mapped_net24 = self._net24_map.get(orig_net24)
        if mapped_net24 is None and len(self._used_net24) < (_RFC6598_NET24_MASK + 1):
            cand_net = (raw_mapped >> 8) & _RFC6598_NET24_MASK
            while cand_net in self._used_net24:
                cand_net = (cand_net + 1) & _RFC6598_NET24_MASK
            self._net24_map[orig_net24] = cand_net
            self._used_net24.add(cand_net)
            mapped_net24 = cand_net

        if mapped_net24 is not None:
            cand = _RFC6598_BASE | (mapped_net24 << 8) | host_byte
        else:
            # Fallback lineal sobre los 22 bits completos si se superan 16,384 subredes /24
            offset = raw_mapped & _RFC6598_HOST_MASK
            cand = _RFC6598_BASE | offset
            tries = 0
            while cand in self._reverse:
                tries += 1
                if tries > _RFC6598_HOST_MASK:
                    raise RuntimeError("Se agotó el espacio biyectivo 100.64.0.0/10.")
                offset = (offset + 1) & _RFC6598_HOST_MASK
                cand = _RFC6598_BASE | offset

        self._cache[ip_int] = cand
        self._reverse[cand] = ip_int
        return cand

    def map_bytes(self, raw: bytes) -> bytes:
        ip_int = int.from_bytes(raw, "big")
        return self.map_int(ip_int).to_bytes(4, "big")

    def map_ip(self, addr: str | ipaddress.IPv4Address) -> str:
        return str(ipaddress.IPv4Address(self.map_int(int(_normalize_ipv4(addr)))))

    @property
    def mapping_count(self) -> int:
        return len(self._cache)

    @property
    def orig_bytes_set(self) -> set[bytes]:
        return {k.to_bytes(4, "big") for k in self._cache}

    @property
    def mapped_bytes_set(self) -> set[bytes]:
        return {v.to_bytes(4, "big") for v in self._cache.values()}

    @property
    def str_mapping(self) -> dict[str, str]:
        return {
            str(ipaddress.IPv4Address(k)): str(ipaddress.IPv4Address(v))
            for k, v in self._cache.items()
        }


class MacAddressMapper:
    """Anonimizador biyectivo de MAC EUI-48 forzando bit LAA (IEEE 802: U/L=1, I/G=0)."""

    def __init__(self, key: bytes) -> None:
        self._key = key
        self._cache: dict[bytes, bytes] = {}
        self._reverse: set[bytes] = set()

    @staticmethod
    def _is_special_mac(raw: bytes) -> bool:
        return (
            raw == b"\x00\x00\x00\x00\x00\x00"
            or raw == b"\xff\xff\xff\xff\xff\xff"
            or (raw[0] & 0x01) == 1
        )

    def map_bytes(self, raw: bytes) -> bytes:
        if len(raw) != 6:
            raise ValueError(f"Se esperaban 6 bytes de MAC, recibidos {len(raw)}.")
        if self._is_special_mac(raw):
            return raw

        cached = self._cache.get(raw)
        if cached is not None:
            return cached

        counter = 0
        while True:
            msg = raw + counter.to_bytes(4, "big")
            digest = hmac.new(self._key, msg, hashlib.sha256).digest()
            first_byte = (digest[0] | 0x02) & 0xFE  # U/L=1 (LAA), I/G=0 (unicast)
            cand = bytes([first_byte]) + digest[1:6]
            if cand != raw and cand not in self._reverse:
                break
            counter += 1

        self._cache[raw] = cand
        self._reverse.add(cand)
        return cand

    def map_mac(self, mac: str) -> str:
        return _mac_bytes_to_str(self.map_bytes(_normalize_mac(mac)))

    @property
    def mapping_count(self) -> int:
        return len(self._cache)

    @property
    def orig_bytes_set(self) -> set[bytes]:
        return set(self._cache.keys())

    @property
    def mapped_bytes_set(self) -> set[bytes]:
        return set(self._reverse)

    @property
    def str_mapping(self) -> dict[str, str]:
        return {_mac_bytes_to_str(k): _mac_bytes_to_str(v) for k, v in self._cache.items()}


class VlanIdMapper:
    """Remapeador biyectivo de VLAN ID 802.1Q hacia el rango 100..4094 (VID 0 intacto)."""

    def __init__(self, key: bytes) -> None:
        self._key = key
        self._cache: dict[int, int] = {}
        self._used: set[int] = set()

    def map_vid(self, vid: int) -> int:
        vid &= 0x0FFF
        if vid == 0:
            return 0
        cached = self._cache.get(vid)
        if cached is not None:
            return cached

        if len(self._used) >= _VLAN_POOL_SIZE:
            raise ValueError("Se agotó el rango biyectivo de VID 100..4094.")

        digest = hmac.new(self._key, vid.to_bytes(2, "big"), hashlib.sha256).digest()
        slot = int.from_bytes(digest[:4], "big") % _VLAN_POOL_SIZE
        cand = _VLAN_MIN_REMAPPED + slot
        while cand in self._used:
            slot = (slot + 1) % _VLAN_POOL_SIZE
            cand = _VLAN_MIN_REMAPPED + slot

        self._cache[vid] = cand
        self._used.add(cand)
        return cand

    @property
    def str_mapping(self) -> dict[str, int]:
        return {str(k): v for k, v in self._cache.items()}


@dataclass(slots=True)
class SanitizeCounters:
    packets_read: int = 0
    packets_written: int = 0
    packets_dropped_unsupported: int = 0
    dropped_by_ethertype: dict[str, int] = field(default_factory=dict)
    ipv4_packets: int = 0
    arp_packets: int = 0
    vlan_8021q_packets: int = 0
    unique_ipv4_rewritten: int = 0
    unique_mac_rewritten: int = 0


@dataclass(slots=True)
class SanitizeReport:
    schema_version: str
    kitsune_version: str
    timestamp_utc: str
    classification: Literal["anonymized", "pseudonymized"]
    input_filename: str
    input_size_bytes: int
    input_sha256: str
    output_filename: str
    output_size_bytes: int
    output_sha256: str
    payload_mode: PayloadMode
    timestamps_shifted: bool
    vlan_remapped: bool
    strict_mode: bool
    key_mode: Literal["ephemeral_ram", "key_file"]
    map_exported: bool
    counters: SanitizeCounters
    leak_check_executed: bool
    leak_check_passed: bool
    leaked_ipv4_matches: int
    leaked_mac_matches: int

    def to_manifest_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": "kitsune-sanitize",
            "kitsune_version": self.kitsune_version,
            "timestamp_utc": self.timestamp_utc,
            "classification": self.classification,
            "standards_alignment": list(_STANDARDS_ALIGNMENT),
            "input": {
                "filename": self.input_filename,
                "size_bytes": self.input_size_bytes,
                "sha256": self.input_sha256,
            },
            "output": {
                "filename": self.output_filename,
                "size_bytes": self.output_size_bytes,
                "sha256": self.output_sha256,
                "ipv4_target_cidr": "100.64.0.0/10",
            },
            "policy": {
                "payload_mode": self.payload_mode,
                "timestamps_shifted": self.timestamps_shifted,
                "vlan_remapped": self.vlan_remapped,
                "strict_mode": self.strict_mode,
                "key_mode": self.key_mode,
                "map_exported": self.map_exported,
            },
            "counters": {
                "packets_read": self.counters.packets_read,
                "packets_written": self.counters.packets_written,
                "packets_dropped_unsupported": self.counters.packets_dropped_unsupported,
                "dropped_by_ethertype": dict(sorted(self.counters.dropped_by_ethertype.items())),
                "ipv4_packets": self.counters.ipv4_packets,
                "arp_packets": self.counters.arp_packets,
                "vlan_8021q_packets": self.counters.vlan_8021q_packets,
                "unique_ipv4_rewritten": self.counters.unique_ipv4_rewritten,
                "unique_mac_rewritten": self.counters.unique_mac_rewritten,
            },
            "verification": {
                "leak_check_executed": self.leak_check_executed,
                "leak_check_passed": self.leak_check_passed,
                "leaked_ipv4_matches": self.leaked_ipv4_matches,
                "leaked_mac_matches": self.leaked_mac_matches,
                "residual_risk_note": _RESIDUAL_RISK_NOTE,
            },
        }


def _parse_pcapng_tsresol(options: bytes, endian: str) -> int:
    pos = 0
    while pos + 4 <= len(options):
        opt_code, opt_len = struct.unpack_from(f"{endian}HH", options, pos)
        pos += 4
        if opt_code == 0:  # opt_endofopt
            break
        if pos + opt_len > len(options):
            break
        if opt_code == 9 and opt_len == 1:
            val = options[pos]
            return (2 ** (val & 0x7F)) if (val & 0x80) else (10**val)
        pad = (4 - (opt_len % 4)) % 4
        pos += opt_len + pad
    return 1_000_000


class PcapStreamReader:
    """Lector en streaming O(1) para .pcap clásico y .pcapng homogéneo (DLT_EN10MB)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._fh: Any = None
        self._hasher = hashlib.sha256()
        self.input_format: Literal["pcap", "pcapng"] = "pcap"
        self.endian: str = "<"
        self.ts_scale: int = 1_000_000
        self.snaplen: int = 65535
        self._first_magic: bytes = b""

    def __enter__(self) -> PcapStreamReader:
        self._fh = self.path.open("rb")
        self._first_magic = self._read_raw(4)
        if len(self._first_magic) < 4:
            raise ValueError(f"Archivo de captura vacío o truncado: {self.path}")
        if self._first_magic == _PCAPNG_SHB_MAGIC:
            self.input_format = "pcapng"
        elif self._first_magic in _PCAP_MAGICS:
            self.input_format = "pcap"
            self.endian, self.ts_scale = _PCAP_MAGICS[self._first_magic]
        else:
            raise ValueError(f"Magic number PCAP/PCAPNG no reconocido: {self._first_magic.hex()}")
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def _read_raw(self, n: int) -> bytes:
        data = self._fh.read(n)
        if data:
            self._hasher.update(data)
        return data

    def _read_exact(self, n: int) -> bytes:
        data = self._read_raw(n)
        if len(data) < n:
            raise ValueError(f"Archivo truncado al leer {n} bytes en {self.path}")
        return data

    @property
    def sha256(self) -> str:
        return self._hasher.hexdigest()

    def _iter_pcap(self) -> Iterator[tuple[int, int, int, bytes]]:
        rest_hdr = self._read_exact(20)
        snaplen, linktype = struct.unpack_from(f"{self.endian}II", rest_hdr, 12)
        if linktype != _LINKTYPE_ETHERNET:
            raise ValueError(f"Solo se soporta DLT_EN10MB (1); recibido: {linktype}")
        self.snaplen = max(65535, snaplen)

        pkt_fmt = f"{self.endian}IIII"
        while True:
            pkt_hdr = self._read_raw(16)
            if not pkt_hdr:
                break
            if len(pkt_hdr) < 16:
                raise ValueError(f"Cabecera de paquete truncada en {self.path}")
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(pkt_fmt, pkt_hdr)
            raw_pkt = self._read_exact(incl_len)
            yield ts_sec, ts_sub, orig_len, raw_pkt

    def _iter_pcapng(self) -> Iterator[tuple[int, int, int, bytes]]:
        interfaces: list[tuple[int, int]] = []
        endian = "<"
        out_scale_locked = False
        pending_magic: bytes | None = self._first_magic

        while True:
            if pending_magic is not None:
                btype_bytes = pending_magic
                pending_magic = None
                raw_len = self._read_exact(4)
            else:
                hdr = self._read_raw(8)
                if not hdr:
                    break
                if len(hdr) < 8:
                    raise ValueError(f"Cabecera de bloque PCAPNG truncada en {self.path}")
                btype_bytes, raw_len = hdr[:4], hdr[4:8]

            if btype_bytes == _PCAPNG_SHB_MAGIC:
                bom = self._read_exact(4)
                if bom == _PCAPNG_BOM_LE:
                    endian = "<"
                elif bom == _PCAPNG_BOM_BE:
                    endian = ">"
                else:
                    raise ValueError(f"Byte-Order Magic PCAPNG inválido: {bom.hex()}")
                total_len = struct.unpack(f"{endian}I", raw_len)[0]
                if total_len < 28 or total_len % 4 != 0:
                    raise ValueError(f"Longitud SHB PCAPNG inválida: {total_len}")
                rest = self._read_exact(total_len - 12)
                if struct.unpack_from(f"{endian}I", rest, len(rest) - 4)[0] != total_len:
                    raise ValueError("Longitud final SHB PCAPNG inconsistente.")
                interfaces = []
                continue

            btype = struct.unpack(f"{endian}I", btype_bytes)[0]
            total_len = struct.unpack(f"{endian}I", raw_len)[0]
            if total_len < 12 or total_len % 4 != 0:
                raise ValueError(f"Longitud de bloque PCAPNG inválida: {total_len}")
            rest = self._read_exact(total_len - 8)
            if struct.unpack_from(f"{endian}I", rest, len(rest) - 4)[0] != total_len:
                raise ValueError("Longitud final de bloque PCAPNG inconsistente.")
            body = rest[:-4]

            if btype == _PCAPNG_IDB:
                if len(body) < 8:
                    raise ValueError("Bloque IDB PCAPNG truncado.")
                linktype, _, snaplen = struct.unpack_from(f"{endian}HHI", body, 0)
                if linktype != _LINKTYPE_ETHERNET:
                    raise ValueError(f"Solo se soporta PCAPNG Ethernet (1); recibido: {linktype}")
                if_scale = _parse_pcapng_tsresol(body[8:], endian)
                if interfaces and interfaces[0] != (linktype, if_scale):
                    raise ValueError(
                        "Solo se soporta PCAPNG con interfaces homogéneas (mismo linktype/resolución)."
                    )
                interfaces.append((linktype, if_scale))
                if not out_scale_locked:
                    self.ts_scale = 1_000_000_000 if if_scale == 1_000_000_000 else 1_000_000
                    out_scale_locked = True
                self.snaplen = max(self.snaplen, snaplen)
            elif btype == _PCAPNG_EPB:
                if len(body) < 20:
                    raise ValueError("Bloque EPB PCAPNG truncado.")
                iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack_from(
                    f"{endian}IIIII", body, 0
                )
                if iface_id >= len(interfaces):
                    raise ValueError(f"EPB referencia interfaz inexistente: {iface_id}")
                if 20 + cap_len > len(body):
                    raise ValueError("Datos de paquete EPB truncados.")
                _, if_scale = interfaces[iface_id]
                raw_ticks = (ts_high << 32) | ts_low
                out_ticks = (
                    raw_ticks
                    if if_scale == self.ts_scale
                    else (raw_ticks * self.ts_scale) // if_scale
                )
                ts_sec, ts_sub = divmod(out_ticks, self.ts_scale)
                yield ts_sec, ts_sub, orig_len, body[20 : 20 + cap_len]
            elif btype == _PCAPNG_SPB:
                raise ValueError(
                    "Bloque SPB PCAPNG (sin timestamps) no soportado; convierta a EPB o PCAP clásico."
                )
            # NRB, ISB y bloques de metadatos/comentarios se descartan intencionadamente

    def __iter__(self) -> Iterator[tuple[int, int, int, bytes]]:
        if self.input_format == "pcapng":
            yield from self._iter_pcapng()
        else:
            yield from self._iter_pcap()


class PcapStreamWriter:
    """Escritor canónico .pcap little-endian DLT_EN10MB sin metadatos de host."""

    def __init__(self, path: str | Path, *, ts_scale: int = 1_000_000, snaplen: int = 65535) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._magic = 0xA1B23C4D if ts_scale == 1_000_000_000 else 0xA1B2C3D4
        self._snaplen = max(65535, snaplen)
        self._fh: Any = None
        self._hasher = hashlib.sha256()
        self.bytes_written: int = 0

    def __enter__(self) -> PcapStreamWriter:
        self._fh = self.path.open("wb")
        ghdr = struct.pack("<IHHiIII", self._magic, 2, 4, 0, 0, self._snaplen, _LINKTYPE_ETHERNET)
        self._fh.write(ghdr)
        self._hasher.update(ghdr)
        self.bytes_written += len(ghdr)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def write_packet(self, ts_sec: int, ts_sub: int, orig_len: int, frame: bytes) -> None:
        hdr = struct.pack("<IIII", ts_sec, ts_sub, len(frame), orig_len)
        self._fh.write(hdr)
        self._fh.write(frame)
        self._hasher.update(hdr)
        self._hasher.update(frame)
        self.bytes_written += len(hdr) + len(frame)

    @property
    def sha256(self) -> str:
        return self._hasher.hexdigest()


def _sanitize_tcp_options(frame: bytearray, opt_start: int, opt_end: int) -> None:
    """Preserva MSS/WScale/SACK-Perm, pone a cero TSval/TSecr y reemplaza el resto con NOP."""
    pos = opt_start
    while pos < opt_end:
        kind = frame[pos]
        if kind == 0:  # EOL
            if pos + 1 < opt_end:
                frame[pos + 1 : opt_end] = b"\x00" * (opt_end - pos - 1)
            break
        if kind == 1:  # NOP
            pos += 1
            continue
        if pos + 1 >= opt_end:
            frame[pos:opt_end] = b"\x01" * (opt_end - pos)
            break
        opt_len = frame[pos + 1]
        if opt_len < 2 or pos + opt_len > opt_end:
            frame[pos:opt_end] = b"\x01" * (opt_end - pos)
            break
        if kind == 8 and opt_len == 10:  # TCP Timestamp Option
            frame[pos + 2 : pos + 10] = b"\x00" * 8
        elif kind not in (2, 3, 4):
            frame[pos : pos + opt_len] = b"\x01" * opt_len
        pos += opt_len


def _apply_l7_policy(
    frame: bytearray,
    payload_off: int,
    payload_len: int,
    *,
    proto: int,
    src_port: int,
    dst_port: int,
    payload_mode: PayloadMode,
) -> None:
    if payload_len <= 0:
        return
    if payload_mode == "ot-headers" and proto == 6 and (src_port == 502 or dst_port == 502):
        # Conserva cabecera MBAP (7 bytes) + Function Code PDU (1 byte)
        if payload_len >= 8:
            frame[payload_off + 8 : payload_off + payload_len] = b"\x00" * (payload_len - 8)
            return
    frame[payload_off : payload_off + payload_len] = b"\x00" * payload_len


def _record_drop(counters: SanitizeCounters, label: str, strict_mode: bool) -> None:
    counters.packets_dropped_unsupported += 1
    counters.dropped_by_ethertype[label] = counters.dropped_by_ethertype.get(label, 0) + 1
    if strict_mode:
        raise ValueError(f"Trama no soportada en modo --strict: {label}")


def sanitize_packet(
    raw_pkt: bytes,
    *,
    ipv4_mapper: PrefixPreservingIPv4Mapper,
    mac_mapper: MacAddressMapper,
    vlan_mapper: VlanIdMapper,
    counters: SanitizeCounters,
    payload_mode: PayloadMode = "zero",
    preserve_vlan: bool = False,
    strict_mode: bool = False,
) -> bytes | None:
    """Transforma una trama Ethernet II in-place según SPEC-SANITIZE-01.

    Devuelve la trama sanitizada o None si fue descartada por EtherType/formato no soportado.
    """
    if len(raw_pkt) < 14:
        _record_drop(counters, "truncated_l2", strict_mode)
        return None

    frame = bytearray(raw_pkt)
    offset = 12
    ethertype = struct.unpack_from("!H", frame, offset)[0]
    offset += 2

    vlan_tci_positions: list[int] = []
    while ethertype in _ETHERTYPE_VLAN_TAGS:
        if offset + 4 > len(frame):
            _record_drop(counters, "truncated_vlan", strict_mode)
            return None
        vlan_tci_positions.append(offset)
        ethertype = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4

    if ethertype == _ETHERTYPE_IPV4:
        if offset + 20 > len(frame):
            _record_drop(counters, f"0x{ethertype:04x}_truncated", strict_mode)
            return None
        ver_ihl = frame[offset]
        version_num = ver_ihl >> 4
        ihl = (ver_ihl & 0x0F) * 4
        total_len = struct.unpack_from("!H", frame, offset + 2)[0]
        if version_num != 4 or ihl < 20 or offset + ihl > len(frame) or total_len < ihl:
            _record_drop(counters, f"0x{ethertype:04x}_malformed", strict_mode)
            return None

        ip_end = offset + total_len
        is_complete = ip_end <= len(frame)
        eff_end = min(ip_end, len(frame))

        # Capa L2 y etiquetas VLAN
        frame[0:6] = mac_mapper.map_bytes(bytes(frame[0:6]))
        frame[6:12] = mac_mapper.map_bytes(bytes(frame[6:12]))
        if vlan_tci_positions:
            counters.vlan_8021q_packets += 1
            if not preserve_vlan:
                for tci_off in vlan_tci_positions:
                    tci = struct.unpack_from("!H", frame, tci_off)[0]
                    vid = tci & 0x0FFF
                    if vid != 0:
                        new_tci = (tci & 0xF000) | vlan_mapper.map_vid(vid)
                        struct.pack_into("!H", frame, tci_off, new_tci)

        # Reescritura IPv4 y borrado de opciones IPv4
        new_src = ipv4_mapper.map_bytes(bytes(frame[offset + 12 : offset + 16]))
        new_dst = ipv4_mapper.map_bytes(bytes(frame[offset + 16 : offset + 20]))
        frame[offset + 12 : offset + 16] = new_src
        frame[offset + 16 : offset + 20] = new_dst
        if ihl > 20:
            frame[offset + 20 : offset + ihl] = b"\x00" * (ihl - 20)

        # Capa L4 y payload L7
        proto = frame[offset + 9]
        flags_frag = struct.unpack_from("!H", frame, offset + 6)[0]
        frag_offset = (flags_frag & 0x1FFF) * 8
        is_more_frags = (flags_frag & 0x2000) != 0
        l4_off = offset + ihl

        if frag_offset == 0:
            if proto == 6 and l4_off + 20 <= eff_end:
                src_port, dst_port = struct.unpack_from("!HH", frame, l4_off)
                data_off = ((frame[l4_off + 12] >> 4) & 0x0F) * 4
                if 20 <= data_off and l4_off + data_off <= eff_end:
                    if data_off > 20:
                        _sanitize_tcp_options(frame, l4_off + 20, l4_off + data_off)
                    payload_off = l4_off + data_off
                    _apply_l7_policy(
                        frame,
                        payload_off,
                        eff_end - payload_off,
                        proto=6,
                        src_port=src_port,
                        dst_port=dst_port,
                        payload_mode=payload_mode,
                    )
                    if is_complete and not is_more_frags:
                        frame[l4_off + 16 : l4_off + 18] = b"\x00\x00"
                        seg_len = eff_end - l4_off
                        pseudo = new_src + new_dst + struct.pack("!BBH", 0, 6, seg_len)
                        ck = _ones_complement_checksum(pseudo + bytes(frame[l4_off:eff_end]))
                        struct.pack_into("!H", frame, l4_off + 16, ck)
            elif proto == 17 and l4_off + 8 <= eff_end:
                src_port, dst_port, udp_len, _ = struct.unpack_from("!HHHH", frame, l4_off)
                udp_end = min(eff_end, l4_off + udp_len) if udp_len >= 8 else eff_end
                payload_off = l4_off + 8
                _apply_l7_policy(
                    frame,
                    payload_off,
                    max(0, udp_end - payload_off),
                    proto=17,
                    src_port=src_port,
                    dst_port=dst_port,
                    payload_mode=payload_mode,
                )
                if udp_end < eff_end:
                    frame[udp_end:eff_end] = b"\x00" * (eff_end - udp_end)
                if is_complete and not is_more_frags:
                    frame[l4_off + 6 : l4_off + 8] = b"\x00\x00"
                    seg_len = udp_end - l4_off
                    pseudo = new_src + new_dst + struct.pack("!BBH", 0, 17, seg_len)
                    ck = _ones_complement_checksum(pseudo + bytes(frame[l4_off:udp_end]))
                    struct.pack_into("!H", frame, l4_off + 6, 0xFFFF if ck == 0 else ck)
            elif proto == 1 and l4_off + 8 <= eff_end:
                icmp_type = frame[l4_off]
                if icmp_type in _ICMP_ERROR_TYPES or payload_mode == "zero":
                    if eff_end > l4_off + 8:
                        frame[l4_off + 8 : eff_end] = b"\x00" * (eff_end - (l4_off + 8))
                if is_complete and not is_more_frags:
                    frame[l4_off + 2 : l4_off + 4] = b"\x00\x00"
                    ck = _ones_complement_checksum(bytes(frame[l4_off:eff_end]))
                    struct.pack_into("!H", frame, l4_off + 2, ck)
            else:
                if eff_end > l4_off and payload_mode == "zero":
                    frame[l4_off:eff_end] = b"\x00" * (eff_end - l4_off)
        elif eff_end > l4_off and payload_mode == "zero":
            frame[l4_off:eff_end] = b"\x00" * (eff_end - l4_off)

        # Cierre de relleno Ethernet (EtherLeak)
        if len(frame) > ip_end:
            frame[ip_end:] = b"\x00" * (len(frame) - ip_end)

        # Recálculo checksum cabecera IPv4
        frame[offset + 10 : offset + 12] = b"\x00\x00"
        ip_cksum = _ones_complement_checksum(bytes(frame[offset : offset + ihl]))
        struct.pack_into("!H", frame, offset + 10, ip_cksum)

        counters.ipv4_packets += 1
        return bytes(frame)

    if ethertype == _ETHERTYPE_ARP:
        if offset + 28 > len(frame):
            _record_drop(counters, f"0x{ethertype:04x}_truncated", strict_mode)
            return None
        htype, ptype, hlen, plen = struct.unpack_from("!HHBB", frame, offset)
        if htype != 1 or ptype != _ETHERTYPE_IPV4 or hlen != 6 or plen != 4:
            _record_drop(counters, f"0x{ethertype:04x}_non_ipv4", strict_mode)
            return None

        frame[0:6] = mac_mapper.map_bytes(bytes(frame[0:6]))
        frame[6:12] = mac_mapper.map_bytes(bytes(frame[6:12]))
        if vlan_tci_positions:
            counters.vlan_8021q_packets += 1
            if not preserve_vlan:
                for tci_off in vlan_tci_positions:
                    tci = struct.unpack_from("!H", frame, tci_off)[0]
                    vid = tci & 0x0FFF
                    if vid != 0:
                        new_tci = (tci & 0xF000) | vlan_mapper.map_vid(vid)
                        struct.pack_into("!H", frame, tci_off, new_tci)

        frame[offset + 8 : offset + 14] = mac_mapper.map_bytes(bytes(frame[offset + 8 : offset + 14]))
        frame[offset + 14 : offset + 18] = ipv4_mapper.map_bytes(bytes(frame[offset + 14 : offset + 18]))
        frame[offset + 18 : offset + 24] = mac_mapper.map_bytes(bytes(frame[offset + 18 : offset + 24]))
        frame[offset + 24 : offset + 28] = ipv4_mapper.map_bytes(bytes(frame[offset + 24 : offset + 28]))

        if len(frame) > offset + 28:
            frame[offset + 28 :] = b"\x00" * (len(frame) - (offset + 28))

        counters.arp_packets += 1
        return bytes(frame)

    _record_drop(counters, f"0x{ethertype:04x}", strict_mode)
    return None


def verify_no_leaks(
    output_path: str | Path,
    *,
    orig_ipv4_bytes: set[bytes],
    mapped_ipv4_bytes: set[bytes],
    orig_mac_bytes: set[bytes],
    mapped_mac_bytes: set[bytes],
) -> tuple[bool, int, int]:
    """Re-escaneo fail-closed post-escritura verificando cero fugas IPv4/MAC."""
    forbidden_ip_raw = orig_ipv4_bytes - mapped_ipv4_bytes
    forbidden_ip_ascii = {
        ipaddress.IPv4Address(b).compressed.encode("ascii") for b in forbidden_ip_raw
    }
    forbidden_mac_raw = orig_mac_bytes - mapped_mac_bytes

    leaked_ip = 0
    leaked_mac = 0
    with PcapStreamReader(output_path) as reader:
        for _, _, _, raw_pkt in reader:
            for pat in forbidden_ip_raw:
                if pat in raw_pkt:
                    leaked_ip += 1
            for pat in forbidden_ip_ascii:
                if pat in raw_pkt:
                    leaked_ip += 1
            for pat in forbidden_mac_raw:
                if pat in raw_pkt:
                    leaked_mac += 1

    return (leaked_ip == 0 and leaked_mac == 0), leaked_ip, leaked_mac


def _write_restricted_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    if os.name != "nt":
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, serialized)
        finally:
            os.close(fd)
        os.chmod(path, 0o600)
    else:
        path.write_bytes(serialized)


def sanitize_pcap(
    input_path: str | Path,
    output_path: str | Path,
    *,
    payload_mode: PayloadMode = "zero",
    preserve_timestamps: bool = False,
    preserve_vlan: bool = False,
    key_file: str | Path | None = None,
    manifest_path: str | Path | None = None,
    map_out: str | Path | None = None,
    strict_mode: bool = False,
) -> SanitizeReport:
    """Orquesta la sanitización en streaming, el leak_check fail-closed y los artefactos."""
    if payload_mode not in ("zero", "ot-headers"):
        raise ValueError(f"payload_mode inválido: {payload_mode!r}")

    src = Path(input_path)
    dst = Path(output_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    manifest_dst = Path(manifest_path) if manifest_path is not None else Path(f"{dst}.manifest.json")
    map_dst = Path(map_out) if map_out is not None else None

    if key_file is not None:
        master_key = load_key_file(key_file)
        key_mode: Literal["ephemeral_ram", "key_file"] = "key_file"
    else:
        master_key = secrets.token_bytes(32)
        key_mode = "ephemeral_ram"

    k_ip, k_mac, k_vlan = _derive_subkeys(master_key)
    ipv4_mapper = PrefixPreservingIPv4Mapper(k_ip)
    mac_mapper = MacAddressMapper(k_mac)
    vlan_mapper = VlanIdMapper(k_vlan)
    counters = SanitizeCounters()

    t0_ticks: int | None = None
    out_bytes = 0
    out_sha256 = ""
    in_sha256 = ""

    with PcapStreamReader(src) as reader:
        writer: PcapStreamWriter | None = None
        try:
            for ts_sec, ts_sub, orig_len, raw_pkt in reader:
                counters.packets_read += 1
                sanitized = sanitize_packet(
                    raw_pkt,
                    ipv4_mapper=ipv4_mapper,
                    mac_mapper=mac_mapper,
                    vlan_mapper=vlan_mapper,
                    counters=counters,
                    payload_mode=payload_mode,
                    preserve_vlan=preserve_vlan,
                    strict_mode=strict_mode,
                )
                if sanitized is None:
                    continue

                if writer is None:
                    writer = PcapStreamWriter(
                        dst, ts_scale=reader.ts_scale, snaplen=reader.snaplen
                    )
                    writer.__enter__()

                if preserve_timestamps:
                    out_sec, out_sub = ts_sec, ts_sub
                else:
                    cur_ticks = ts_sec * reader.ts_scale + ts_sub
                    if t0_ticks is None:
                        t0_ticks = cur_ticks
                    delta_ticks = max(0, cur_ticks - t0_ticks)
                    shifted_ticks = _SYNTHETIC_EPOCH_SEC * reader.ts_scale + delta_ticks
                    out_sec, out_sub = divmod(shifted_ticks, reader.ts_scale)

                writer.write_packet(out_sec, out_sub, orig_len, sanitized)
                counters.packets_written += 1

            if writer is None:
                writer = PcapStreamWriter(dst, ts_scale=reader.ts_scale, snaplen=reader.snaplen)
                writer.__enter__()
        except BaseException:
            if writer is not None:
                writer.__exit__(None, None, None)
            dst.unlink(missing_ok=True)
            raise
        else:
            writer.__exit__(None, None, None)
            out_bytes = writer.bytes_written
            out_sha256 = writer.sha256
        in_sha256 = reader.sha256

    counters.unique_ipv4_rewritten = ipv4_mapper.mapping_count
    counters.unique_mac_rewritten = mac_mapper.mapping_count

    passed, leaked_ip, leaked_mac = verify_no_leaks(
        dst,
        orig_ipv4_bytes=ipv4_mapper.orig_bytes_set,
        mapped_ipv4_bytes=ipv4_mapper.mapped_bytes_set,
        orig_mac_bytes=mac_mapper.orig_bytes_set,
        mapped_mac_bytes=mac_mapper.mapped_bytes_set,
    )
    if not passed:
        dst.unlink(missing_ok=True)
        raise SanitizeLeakError(
            f"leak_check falló (fail-closed): leaked_ipv4_matches={leaked_ip}, "
            f"leaked_mac_matches={leaked_mac}. Archivo de salida eliminado."
        )

    classification: Literal["anonymized", "pseudonymized"] = (
        "anonymized"
        if (map_dst is None and key_file is None and payload_mode == "zero")
        else "pseudonymized"
    )

    report = SanitizeReport(
        schema_version="1.0",
        kitsune_version=_kitsune_version(),
        timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        classification=classification,
        input_filename=src.name,
        input_size_bytes=src.stat().st_size,
        input_sha256=in_sha256,
        output_filename=dst.name,
        output_size_bytes=out_bytes,
        output_sha256=out_sha256,
        payload_mode=payload_mode,
        timestamps_shifted=not preserve_timestamps,
        vlan_remapped=not preserve_vlan,
        strict_mode=strict_mode,
        key_mode=key_mode,
        map_exported=map_dst is not None,
        counters=counters,
        leak_check_executed=True,
        leak_check_passed=passed,
        leaked_ipv4_matches=leaked_ip,
        leaked_mac_matches=leaked_mac,
    )

    manifest_dst.parent.mkdir(parents=True, exist_ok=True)
    manifest_dst.write_text(json.dumps(report.to_manifest_dict(), indent=2) + "\n", encoding="utf-8")

    if map_dst is not None:
        map_payload: dict[str, Any] = {
            "warning": _MAP_WARNING,
            "ipv4": ipv4_mapper.str_mapping,
            "mac": mac_mapper.str_mapping,
            "vlan": vlan_mapper.str_mapping,
        }
        _write_restricted_json(map_dst, map_payload)

    return report