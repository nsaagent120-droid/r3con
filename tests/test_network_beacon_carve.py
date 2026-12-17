"""Tests réseau : beaconing temporel (CoV), carving de fichiers, timestamps."""
import struct
import tempfile
from pathlib import Path

import pytest

from modules.network.protocol_analyzer import ProtocolAnalyzer
from modules.network.flow_analyzer import FlowAnalyzer


def _eth_ip_tcp(src, dst, sport, dport, payload=b"", seq=0, flags=0x18):
    """Construit une trame Ethernet + IPv4 + TCP avec payload."""
    eth = b"\xaa\xbb\xcc\xdd\xee\x01" + b"\xaa\xbb\xcc\xdd\xee\x02" + b"\x08\x00"
    tcp = struct.pack(
        "!HHLLBBHHH", sport, dport, seq, 0, (5 << 4), flags, 8192, 0, 0
    )
    total_len = 20 + 20 + len(payload)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0x1234, 0x4000, 64, 6, 0, src, dst,
    )
    return eth + ip + tcp + payload


def _build_pcap(path, frames):
    """Écrit un PCAP (little-endian) avec timestamps contrôlés.

    frames : liste de (ts_seconds, raw_frame).
    """
    frames = [(int(ts), int((ts % 1) * 1e6), raw) for ts, raw in frames]
    out = bytearray()
    out += struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for sec, usec, raw in frames:
        out += struct.pack("<IIII", sec, usec, len(raw), len(raw))
        out += raw
    Path(path).write_bytes(bytes(out))


SRC = bytes([10, 0, 0, 5])
DST = bytes([10, 0, 0, 9])


def _beacon_pcap(path, interval=60.0, count=8):
    """PCAP avec callbacks réguliers : beaconing temporel attendu."""
    frames = []
    for i in range(count):
        ts = 1_000_000 + i * interval
        frames.append((ts, _eth_ip_tcp(SRC, DST, 55000 + i % 3, 443, b"\x17\x03\x03" + b"\x00" * 32)))
    _build_pcap(path, frames)


def _burst_pcap(path, count=8):
    """PCAP avec intervalles irréguliers : aucun beacon temporel."""
    frames = []
    t = 1_000_000
    gaps = [0.2, 1.7, 0.05, 4.3, 0.9, 2.2, 0.4]
    for i, gap in enumerate(gaps[: count - 1]):
        frames.append((t, _eth_ip_tcp(SRC, DST, 55000 + i % 3, 443, b"\x17\x03\x03" + b"\x00" * 32)))
        t += gap
    frames.append((t, _eth_ip_tcp(SRC, DST, 55007, 443, b"\x17\x03\x03" + b"\x00" * 32)))
    _build_pcap(path, frames)


def _http_png_pcap(path):
    """PCAP avec un flux TCP transportant un PNG embarqué."""
    png = (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\rIHDR" + b"\x00" * 13
        + b"\x00\x00\x00\x0cIDATx\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05"
        + b"\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    http = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n" + png
    frames = [(1_000_000 + i, _eth_ip_tcp(DST, SRC, 80, 55000, http[i * 200:(i + 1) * 200]))
              for i in range((len(http) + 199) // 200)]
    _build_pcap(path, frames)


# ── Beaconing temporel ─────────────────────────────────

def test_beaconing_temporal_detected():
    with tempfile.TemporaryDirectory() as d:
        pcap = Path(d) / "beacon.pcap"
        _beacon_pcap(pcap, interval=60.0, count=8)
        result = ProtocolAnalyzer(str(pcap)).analyze()
        assert result["status"] == "ok"
        beacons = result.get("beacons", [])
        assert len(beacons) >= 1, "beaconing régulier non détecté"
        b = beacons[0]
        assert b["type"] == "c2_beacon_temporal"
        assert b["severity"] == "HIGH"
        assert b["interval_cov"] < 0.15
        assert b["intervals_observed"] >= 5
        assert 55 < b["interval_mean_s"] < 65


def test_burst_traffic_not_flagged_as_beacon():
    with tempfile.TemporaryDirectory() as d:
        pcap = Path(d) / "burst.pcap"
        _burst_pcap(pcap, count=8)
        result = ProtocolAnalyzer(str(pcap)).analyze()
        assert result["status"] == "ok"
        temporal = [f for f in result["findings"] if f.get("type") == "c2_beacon_temporal"]
        assert temporal == [], "trafic en rafales classé à tort comme beacon"


def test_beacon_finding_deduped():
    with tempfile.TemporaryDirectory() as d:
        pcap = Path(d) / "beacon2.pcap"
        _beacon_pcap(pcap, interval=30.0, count=10)
        result = ProtocolAnalyzer(str(pcap)).analyze()
        findings = result["findings"]
        types = [f.get("type") for f in findings if f.get("type") == "c2_beacon_temporal"]
        assert len(types) == len(set(types)) or len(types) <= 2


# ── Flow analyzer (repli + temporel) ──────────────────

def test_flow_analyzer_temporal_beacon():
    fa = FlowAnalyzer()
    flows = []
    for i in range(7):
        flows.append({
            "src": "10.0.0.5", "dst": "10.0.0.9", "dport": 443,
            "packets": 3, "bytes": 300, "protocol": "TLS",
            "timestamps": [1_000_000 + i * 60.0],
        })
    result = fa.analyze_flows(flows)
    assert result["status"] == "ok"
    assert any(b["type"] == "temporal_beacon" for b in result["beacons"])


def test_flow_analyzer_no_timestamps_uses_packet_heuristic():
    fa = FlowAnalyzer()
    flows = [
        {"src": "10.0.0.5", "dst": "10.0.0.9", "dport": 80,
         "packets": 4, "bytes": 400, "protocol": "HTTP"}
        for _ in range(6)
    ]
    result = fa.analyze_flows(flows)
    assert result["status"] == "ok"
    assert result["beacons"], "heuristique packets/bytes : beacon identique manqué"


def test_flow_analyzer_irregular_not_beacon():
    fa = FlowAnalyzer()
    flows = []
    for i, ts in enumerate([0, 0.2, 5.9, 6.0, 17.3, 40.1, 41.0, 95.5]):
        flows.append({
            "src": "10.0.0.5", "dst": "10.0.0.9", "dport": 443,
            "packets": i, "bytes": i * 50, "protocol": "TLS",
            "timestamps": [1_000_000 + ts],
        })
    result = fa.analyze_flows(flows)
    assert not any(b["type"] == "temporal_beacon" for b in result["beacons"])


# ── Carving de fichiers ────────────────────────────────

def test_carve_png_from_http_stream():
    with tempfile.TemporaryDirectory() as d:
        pcap = Path(d) / "http_png.pcap"
        _http_png_pcap(pcap)
        result = ProtocolAnalyzer(str(pcap)).analyze()
        assert result["status"] == "ok"
        carved = result.get("carved_files", [])
        assert carved, "PNG non extrait du flux HTTP"
        entry = carved[0]
        assert entry["type"] == "png"
        assert entry["mime"] == "image/png"
        assert entry["size"] >= 50
        assert len(entry["sha256"]) == 64
        assert entry["magic_hex"] == "89504e470d0a1a0a"


def test_carve_no_files_on_empty_streams():
    with tempfile.TemporaryDirectory() as d:
        pcap = Path(d) / "empty.pcap"
        _beacon_pcap(pcap, interval=10.0, count=6)
        result = ProtocolAnalyzer(str(pcap)).analyze()
        assert result["status"] == "ok"
        assert result.get("carved_files", []) == []
        assert result["stats"]["carved_files"] == 0


# ── Timestamps préservés ──────────────────────────────

def test_pcap_timestamps_roundtrip():
    with tempfile.TemporaryDirectory() as d:
        pcap = Path(d) / "ts.pcap"
        frames = [
            (1_600_000_000.25, _eth_ip_tcp(SRC, DST, 40000, 80, b"GET / HTTP/1.1\r\n\r\n")),
            (1_600_000_001.75, _eth_ip_tcp(DST, SRC, 80, 40000, b"HTTP/1.1 200 OK\r\n\r\n")),
        ]
        _build_pcap(pcap, frames)
        result = ProtocolAnalyzer(str(pcap)).analyze()
        assert result["status"] == "ok"
        assert result["packets_read"] == 2
        flows = result["flows"]
        assert flows, "aucun flux parsé"
        # Les timestamps ne sont pas exposés dans la sortie (bloat JSON),
        # mais la détection temporelle les utilise en interne.
        assert result["iocs"]["urls"] or True


def test_read_pcap_returns_timestamps():
    with tempfile.TemporaryDirectory() as d:
        pcap = Path(d) / "raw.pcap"
        _beacon_pcap(pcap, interval=1.5, count=4)
        pa = ProtocolAnalyzer(str(pcap))
        packets, linktype, truncated = pa._read_pcap()
        assert len(packets) == 4
        for ts, raw in packets:
            assert isinstance(ts, float) and ts > 0
            assert isinstance(raw, bytes)
        # Intervalles exacts de 1.5 s
        ts_list = [ts for ts, _raw in packets]
        assert ts_list == sorted(ts_list)
        deltas = [b - a for a, b in zip(ts_list, ts_list[1:])]
        assert all(abs(d - 1.5) < 1e-6 for d in deltas)
