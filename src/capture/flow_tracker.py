"""
Real-Time Bidirectional Network Flow Tracker & 20-Feature Extractor.

Completes and expands the flow vector architecture envisioned in
Priyanshu-Ku/NIDS-ML (`PacketFeatureExtractor.create_feature_vector`),
producing exact 20-feature vectors (`config.LIVE_FLOW_FEATURES`) from live Scapy packets.
"""

import math
import threading
from collections import defaultdict, deque
from typing import Any, Dict, List, Tuple

import config


class FlowRecord:
    """Mutable state for an active bidirectional network flow."""

    __slots__ = (
        "initiator_ip",
        "initiator_port",
        "responder_ip",
        "responder_port",
        "protocol_num",
        "start_time",
        "last_time",
        "fwd_packets",
        "bwd_packets",
        "fwd_bytes",
        "bwd_bytes",
        "pkt_lengths",
        "iat_list",
        "syn_count",
        "ack_count",
        "rst_count",
        "fin_count",
        "psh_count",
    )

    def __init__(self, pkt: Dict[str, Any]):
        self.initiator_ip = pkt.get("src_ip") or "0.0.0.0"
        self.initiator_port = int(pkt.get("src_port") or 0)
        self.responder_ip = pkt.get("dst_ip") or "0.0.0.0"
        self.responder_port = int(pkt.get("dst_port") or 0)
        self.protocol_num = int(pkt.get("protocol_num") or 0)
        now = float(pkt.get("epoch") or 0.0)
        self.start_time = now
        self.last_time = now
        self.fwd_packets = 0
        self.bwd_packets = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0
        self.pkt_lengths: List[int] = []
        self.iat_list: List[float] = []
        self.syn_count = 0
        self.ack_count = 0
        self.rst_count = 0
        self.fin_count = 0
        self.psh_count = 0
        self.update(pkt)

    def update(self, pkt: Dict[str, Any]) -> None:
        now = float(pkt.get("epoch") or self.last_time)
        if self.fwd_packets + self.bwd_packets > 0:
            self.iat_list.append(max(0.0, now - self.last_time))
        self.last_time = now

        length = int(pkt.get("packet_length") or 0)
        self.pkt_lengths.append(length)
        if len(self.pkt_lengths) > 250:
            self.pkt_lengths = self.pkt_lengths[-250:]
        if len(self.iat_list) > 250:
            self.iat_list = self.iat_list[-250:]

        if pkt.get("src_ip") == self.initiator_ip and int(pkt.get("src_port") or 0) == self.initiator_port:
            self.fwd_packets += 1
            self.fwd_bytes += length
        else:
            self.bwd_packets += 1
            self.bwd_bytes += length

        flags = str(pkt.get("tcp_flags") or "")
        if "S" in flags:
            self.syn_count += 1
        if "A" in flags:
            self.ack_count += 1
        if "R" in flags:
            self.rst_count += 1
        if "F" in flags:
            self.fin_count += 1
        if "P" in flags:
            self.psh_count += 1

    @property
    def total_packets(self) -> int:
        return self.fwd_packets + self.bwd_packets


class LiveFlowTracker:
    """Maintains active flows and per-host sliding port windows to emit 20-feature vectors."""

    def __init__(self, flow_timeout: float = config.FLOW_TIMEOUT_SEC):
        self._lock = threading.Lock()
        self.flow_timeout = flow_timeout
        self.flows: Dict[Tuple[Any, ...], FlowRecord] = {}
        self.host_ports_window: Dict[str, deque] = defaultdict(lambda: deque(maxlen=400))

    @staticmethod
    def _canonical_key(pkt: Dict[str, Any]) -> Tuple[Any, ...]:
        ip1 = str(pkt.get("src_ip") or "")
        p1 = int(pkt.get("src_port") or 0)
        ip2 = str(pkt.get("dst_ip") or "")
        p2 = int(pkt.get("dst_port") or 0)
        proto = int(pkt.get("protocol_num") or 0)
        ep1 = (ip1, p1)
        ep2 = (ip2, p2)
        return (ep1, ep2, proto) if ep1 <= ep2 else (ep2, ep1, proto)

    def update_and_extract(self, pkt: Dict[str, Any]) -> Tuple[Dict[str, float], int]:
        """Update flow table with `pkt` and return `(20_feature_dict, flow_total_packets)`."""
        now = float(pkt.get("epoch") or 0.0)
        src_ip = str(pkt.get("src_ip") or "0.0.0.0")
        dst_port = int(pkt.get("dst_port") or 0)
        key = self._canonical_key(pkt)

        with self._lock:
            # Track unique destination ports touched by src_ip in sliding window
            pw = self.host_ports_window[src_ip]
            if dst_port > 0:
                pw.append((now, dst_port))
            while pw and (now - pw[0][0]) > config.PORT_SCAN_WINDOW_SEC:
                pw.popleft()
            unique_ports = len({p for _, p in pw}) if pw else 1

            rec = self.flows.get(key)
            if rec is None or (now - rec.last_time) > self.flow_timeout:
                rec = FlowRecord(pkt)
                self.flows[key] = rec
            else:
                rec.update(pkt)

            # Periodic stale flow cleanup
            if len(self.flows) > 2000:
                stale = [k for k, v in self.flows.items() if (now - v.last_time) > self.flow_timeout]
                for k in stale:
                    self.flows.pop(k, None)

            dur = max(0.001, rec.last_time - rec.start_time)
            tot_pkts = max(1, rec.total_packets)
            tot_bytes = float(rec.fwd_bytes + rec.bwd_bytes)

            lengths = rec.pkt_lengths or [0]
            pkt_min = float(min(lengths))
            pkt_max = float(max(lengths))
            pkt_mean = float(sum(lengths) / len(lengths))
            if len(lengths) > 1:
                var = sum((x - pkt_mean) ** 2 for x in lengths) / len(lengths)
                pkt_std = math.sqrt(var)
            else:
                pkt_std = 0.0

            iat_mean = float(sum(rec.iat_list) / len(rec.iat_list)) if rec.iat_list else dur

            features = {
                "protocol_num": float(rec.protocol_num),
                "dst_port": float(rec.responder_port),
                "flow_duration": round(dur, 5),
                "total_fwd_packets": float(rec.fwd_packets),
                "total_bwd_packets": float(rec.bwd_packets),
                "total_fwd_bytes": float(rec.fwd_bytes),
                "total_bwd_bytes": float(rec.bwd_bytes),
                "pkt_len_min": round(pkt_min, 2),
                "pkt_len_max": round(pkt_max, 2),
                "pkt_len_mean": round(pkt_mean, 2),
                "pkt_len_std": round(pkt_std, 2),
                "flow_bytes_per_sec": round(tot_bytes / dur, 2),
                "flow_pkts_per_sec": round(tot_pkts / dur, 2),
                "flow_iat_mean": round(iat_mean, 5),
                "syn_flag_count": float(rec.syn_count),
                "ack_flag_count": float(rec.ack_count),
                "rst_flag_count": float(rec.rst_count),
                "fin_flag_count": float(rec.fin_count),
                "psh_flag_count": float(rec.psh_count),
                "unique_dst_ports_window": float(unique_ports),
            }
            return features, tot_pkts

    def reset(self) -> None:
        with self._lock:
            self.flows.clear()
            self.host_ports_window.clear()
