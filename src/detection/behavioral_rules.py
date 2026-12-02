"""
Cross-Platform Behavioral & Sliding-Window Intrusion Detectors.

Adapted and expanded from MIT-licensed ARGUS (`detection/port_scan.py`, `detection/syn_flood.py`),
with Windows-compatible network-flow brute-force, DDoS, and suspicious TCP flag detection:
1. Port Scanning (unique destination ports per source IP within sliding window)
2. DoS-like Traffic (high-rate single-source SYN / UDP / ICMP packet burst)
3. DDoS-like Traffic Pattern (high-rate multi-source packet flood against single target IP)
4. Brute-Force-like Connection Pattern (rapid repeated TCP connection attempts to auth ports)
5. Suspicious Connection Attempts (malformed TCP flag combinations & known backdoor ports)
"""

import threading
from collections import defaultdict, deque
from typing import Any, Dict, List, Tuple

import config


class BehavioralRuleAnalyzer:
    """Evaluates live parsed packets against stateful sliding-window cybersecurity heuristics."""

    def __init__(self):
        self._lock = threading.Lock()
        # src_ip -> deque of (epoch, dst_port, dst_ip)
        self.port_scan_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=600))
        # (src_ip, dst_ip) -> deque of epoch
        self.dos_history: Dict[Tuple[str, str], deque] = defaultdict(lambda: deque(maxlen=2000))
        # dst_ip -> deque of (epoch, src_ip)
        self.ddos_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=4000))
        # (src_ip, dst_ip, dst_port) -> deque of epoch
        self.brute_history: Dict[Tuple[str, str, int], deque] = defaultdict(lambda: deque(maxlen=500))
        # (src_ip, attack_type) -> last_alert_epoch
        self.last_alert_time: Dict[Tuple[str, str], float] = {}

    def _can_alert(self, key_ip: str, attack_type: str, now: float) -> bool:
        k = (key_ip, attack_type)
        prev = self.last_alert_time.get(k, 0.0)
        if (now - prev) >= config.ALERT_COOLDOWN_SEC:
            self.last_alert_time[k] = now
            return True
        return False

    def inspect_packet(self, pkt: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Return zero or more behavioral detections triggered by `pkt`."""
        src_ip = pkt.get("src_ip")
        dst_ip = pkt.get("dst_ip")
        if not src_ip or not dst_ip:
            return []

        proto = pkt.get("protocol", "OTHER")
        dst_port = pkt.get("dst_port")
        flags = str(pkt.get("tcp_flags") or "")
        now = float(pkt.get("epoch") or 0.0)
        findings: List[Dict[str, Any]] = []

        with self._lock:
            # 1. Suspicious TCP Flag Combinations / Backdoor Ports
            if proto == "TCP":
                has_fin = "F" in flags
                has_syn = "S" in flags
                has_rst = "R" in flags
                has_psh = "P" in flags
                has_urg = "U" in flags

                malformed_reason = None
                if flags == "":
                    malformed_reason = "TCP NULL scan packet (no flags set)"
                elif has_fin and has_psh and has_urg:
                    malformed_reason = f"TCP XMAS scan packet (flags={flags})"
                elif has_syn and has_fin:
                    malformed_reason = f"Malformed SYN+FIN probe (flags={flags})"
                elif has_syn and has_rst:
                    malformed_reason = f"Malformed SYN+RST probe (flags={flags})"

                if malformed_reason and self._can_alert(src_ip, "Suspicious", now):
                    findings.append(
                        {
                            "attack_type": "Suspicious",
                            "severity": "MEDIUM",
                            "confidence": 0.92,
                            "packet_count": 1,
                            "description": f"{malformed_reason} from {src_ip} to {dst_ip}:{dst_port}",
                        }
                    )

            if dst_port in config.SUSPICIOUS_PORTS and (proto != "TCP" or "S" in flags):
                if self._can_alert(src_ip, "Suspicious", now):
                    findings.append(
                        {
                            "attack_type": "Suspicious",
                            "severity": "MEDIUM",
                            "confidence": 0.88,
                            "packet_count": 1,
                            "description": f"Suspicious connection attempt to high-risk port {dst_port} ({proto})",
                        }
                    )

            # 2. Port Scan Detection (TCP SYN or UDP probes across distinct destination ports)
            is_probe_candidate = (
                dst_port is not None
                and dst_port > 0
                and ((proto == "TCP" and flags == "S") or proto == "UDP")
            )
            if is_probe_candidate:
                ps_q = self.port_scan_history[src_ip]
                ps_q.append((now, int(dst_port), dst_ip))
                while ps_q and (now - ps_q[0][0]) > config.PORT_SCAN_WINDOW_SEC:
                    ps_q.popleft()

                unique_ports = {p for _, p, _ in ps_q}
                if len(unique_ports) >= config.PORT_SCAN_PORT_THRESHOLD:
                    if self._can_alert(src_ip, "PortScan", now):
                        sample_ports = sorted(unique_ports)[:8]
                        findings.append(
                            {
                                "attack_type": "PortScan",
                                "severity": "MEDIUM",
                                "confidence": round(min(0.99, 0.75 + len(unique_ports) * 0.015), 4),
                                "packet_count": len(ps_q),
                                "description": (
                                    f"Port scan detected: {src_ip} probed {len(unique_ports)} unique ports "
                                    f"within {config.PORT_SCAN_WINDOW_SEC:.0f}s (e.g., {sample_ports})"
                                ),
                            }
                        )

            # 3. Brute-Force Connection Burst on Authentication Ports
            if (
                proto == "TCP"
                and dst_port in config.AUTH_SENSITIVE_PORTS
                and flags == "S"
            ):
                bf_key = (src_ip, dst_ip, int(dst_port))
                bf_q = self.brute_history[bf_key]
                bf_q.append(now)
                while bf_q and (now - bf_q[0]) > config.BRUTE_FORCE_WINDOW_SEC:
                    bf_q.popleft()

                if len(bf_q) >= config.BRUTE_FORCE_ATTEMPT_THRESHOLD:
                    if self._can_alert(src_ip, "BruteForce", now):
                        findings.append(
                            {
                                "attack_type": "BruteForce",
                                "severity": "HIGH",
                                "confidence": round(min(0.98, 0.78 + len(bf_q) * 0.015), 4),
                                "packet_count": len(bf_q),
                                "description": (
                                    f"Brute-force connection pattern: {len(bf_q)} rapid TCP SYN attempts "
                                    f"from {src_ip} to auth service {dst_ip}:{dst_port} in {config.BRUTE_FORCE_WINDOW_SEC:.0f}s"
                                ),
                            }
                        )

            # 4. Single-Source DoS Flood Detection (SYN flood / UDP flood / ICMP flood)
            if (proto == "TCP" and "S" in flags and "A" not in flags) or proto in ("UDP", "ICMP"):
                dos_key = (src_ip, dst_ip)
                dos_q = self.dos_history[dos_key]
                dos_q.append(now)
                while dos_q and (now - dos_q[0]) > config.DOS_WINDOW_SEC:
                    dos_q.popleft()

                if len(dos_q) >= config.DOS_PACKET_THRESHOLD:
                    # Only emit single-source DoS if not part of a broader port scan across dozens of ports
                    recent_ps = self.port_scan_history.get(src_ip)
                    uniq_p_cnt = len({p for _, p, _ in recent_ps}) if recent_ps else 1
                    if uniq_p_cnt < config.PORT_SCAN_PORT_THRESHOLD and self._can_alert(src_ip, "DoS", now):
                        rate = len(dos_q) / max(1.0, config.DOS_WINDOW_SEC)
                        findings.append(
                            {
                                "attack_type": "DoS",
                                "severity": "HIGH",
                                "confidence": round(min(0.99, 0.80 + (len(dos_q) / 500.0)), 4),
                                "packet_count": len(dos_q),
                                "description": (
                                    f"DoS flood pattern ({proto}): {len(dos_q)} packets ({rate:.1f} pkt/s) "
                                    f"from {src_ip} targeting {dst_ip}"
                                ),
                            }
                        )

                # 5. Multi-Source DDoS Pattern Detection
                ddos_q = self.ddos_history[dst_ip]
                ddos_q.append((now, src_ip))
                while ddos_q and (now - ddos_q[0][0]) > config.DDOS_WINDOW_SEC:
                    ddos_q.popleft()

                if len(ddos_q) >= config.DDOS_TOTAL_PKT_THRESHOLD:
                    unique_sources = {s for _, s in ddos_q}
                    if len(unique_sources) >= config.DDOS_UNIQUE_SRC_THRESHOLD:
                        if self._can_alert(dst_ip, "DDoS", now):
                            findings.append(
                                {
                                    "attack_type": "DDoS",
                                    "severity": "CRITICAL",
                                    "confidence": 0.96,
                                    "packet_count": len(ddos_q),
                                    "description": (
                                        f"Distributed DoS pattern: {len(ddos_q)} flood packets from "
                                        f"{len(unique_sources)} distinct source IPs targeting {dst_ip}"
                                    ),
                                }
                            )

        return findings

    def reset(self) -> None:
        with self._lock:
            self.port_scan_history.clear()
            self.dos_history.clear()
            self.ddos_history.clear()
            self.brute_history.clear()
            self.last_alert_time.clear()
