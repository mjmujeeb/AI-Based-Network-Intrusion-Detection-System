"""
Unified Hybrid Intrusion Detection Engine for SentinelAI NIDS.

Coordinates:
1. Live Scapy Packet Capture (`PacketSnifferManager`)
2. Real-Time 20-Feature Flow Aggregation (`LiveFlowTracker`)
3. Stateful Sliding-Window Behavioral Rules (`BehavioralRuleAnalyzer`)
4. Supervised ML Classification (Random Forest / Decision Tree / XGBoost)
   + Unsupervised Isolation Forest Anomaly Scoring (`NIDSPredictor`)
5. Persistent SQLite Alert & Detection Logging (`DatabaseManager`)

Clearly distinguishes between `LIVE` packet monitoring and `DATASET` offline analysis.
"""

import logging
import threading
import time
from collections import deque
from typing import Any, Dict, List, Optional

import config
from src.capture.flow_tracker import LiveFlowTracker
from src.capture.sniffer import PacketSnifferManager
from src.database.db_manager import DatabaseManager
from src.detection.behavioral_rules import BehavioralRuleAnalyzer
from src.ml.predictor import NIDSPredictor

logger = logging.getLogger(__name__)


class HybridIntrusionEngine:
    """Central orchestrator connecting Scapy capture, ML inference, behavioral rules, and SQLite."""

    def __init__(self, db: DatabaseManager, predictor: NIDSPredictor):
        self.db = db
        self.predictor = predictor
        self.flow_tracker = LiveFlowTracker()
        self.rule_analyzer = BehavioralRuleAnalyzer()
        self.sniffer = PacketSnifferManager(packet_handler=self.process_live_packet)

        self._lock = threading.RLock()
        self.live_packet_feed: deque = deque(maxlen=config.MAX_PACKET_BUFFER)
        self._ml_alert_cooldown: Dict[tuple, float] = {}

    def _can_emit_ml_alert(self, src_ip: str, attack_type: str, now: float) -> bool:
        key = (src_ip, attack_type)
        last = self._ml_alert_cooldown.get(key, 0.0)
        if (now - last) >= config.ALERT_COOLDOWN_SEC:
            self._ml_alert_cooldown[key] = now
            return True
        return False

    def process_live_packet(self, pkt: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze a single parsed live packet through:
        1) Behavioral sliding-window detectors
        2) 20-feature FlowTracker + ML / Isolation Forest classifier
        3) Persist packet log and any security alerts to SQLite
        """
        flow_features, flow_pkt_count = self.flow_tracker.update_and_extract(pkt)
        rule_findings = self.rule_analyzer.inspect_packet(pkt)

        ml_result: Dict[str, Any] = {
            "classification": "Normal",
            "confidence": None,
            "anomaly_score": None,
            "is_anomaly": False,
            "model_used": "FlowWaiting",
        }

        # Run ML inference on flow milestones or whenever multiple ports/packets accumulate
        should_score_ml = (
            flow_pkt_count == 3
            or (flow_pkt_count % config.FLOW_ML_EVAL_PACKET_INTERVAL == 0)
            or flow_features.get("unique_dst_ports_window", 1.0) >= 5.0
        )
        if should_score_ml and self.predictor.is_flow_model_ready():
            ml_result = self.predictor.predict_live_flow(flow_features)

        # Combine Behavioral Rules + ML Classifier into unified verdict
        classification = "Normal"
        confidence: Optional[float] = ml_result.get("confidence")
        anomaly_score: Optional[float] = ml_result.get("anomaly_score")
        detection_method = "ML_CLASSIFIER"
        details_msg = "Normal live network traffic"

        if rule_findings:
            primary = rule_findings[0]
            classification = primary["attack_type"]
            confidence = primary["confidence"]
            detection_method = (
                "HYBRID"
                if ml_result.get("classification") not in ("Normal", None)
                else "BEHAVIORAL_RULE"
            )
            details_msg = primary["description"]

            for finding in rule_findings:
                self.db.insert_alert(
                    {
                        "timestamp": pkt["timestamp"],
                        "source_mode": "LIVE",
                        "src_ip": pkt.get("src_ip"),
                        "dst_ip": pkt.get("dst_ip"),
                        "src_port": pkt.get("src_port"),
                        "dst_port": pkt.get("dst_port"),
                        "protocol": pkt.get("protocol"),
                        "attack_type": finding["attack_type"],
                        "severity": finding["severity"],
                        "confidence": finding["confidence"],
                        "anomaly_score": anomaly_score,
                        "detection_method": detection_method,
                        "packet_count": finding["packet_count"],
                        "description": finding["description"],
                    }
                )
        elif ml_result.get("classification") and ml_result["classification"] != "Normal":
            classification = ml_result["classification"]
            detection_method = (
                "ISOLATION_FOREST" if classification == "Anomaly" else "ML_CLASSIFIER"
            )
            details_msg = (
                f"Live Flow {detection_method} ({ml_result.get('model_used')}) flagged "
                f"{classification} (conf={confidence}, iso={anomaly_score})"
            )
            now = float(pkt.get("epoch") or time.time())
            src_ip_str = str(pkt.get("src_ip") or "unknown")
            if self._can_emit_ml_alert(src_ip_str, classification, now):
                self.db.insert_alert(
                    {
                        "timestamp": pkt["timestamp"],
                        "source_mode": "LIVE",
                        "src_ip": pkt.get("src_ip"),
                        "dst_ip": pkt.get("dst_ip"),
                        "src_port": pkt.get("src_port"),
                        "dst_port": pkt.get("dst_port"),
                        "protocol": pkt.get("protocol"),
                        "attack_type": classification,
                        "severity": config.SEVERITY_BY_CATEGORY.get(classification, "MEDIUM"),
                        "confidence": confidence,
                        "anomaly_score": anomaly_score,
                        "detection_method": detection_method,
                        "packet_count": flow_pkt_count,
                        "description": details_msg,
                    }
                )

        is_malicious = classification != "Normal"
        severity = config.SEVERITY_BY_CATEGORY.get(classification, "INFO")

        log_entry = {
            "timestamp": pkt["timestamp"],
            "source_mode": "LIVE",
            "src_ip": pkt.get("src_ip"),
            "dst_ip": pkt.get("dst_ip"),
            "src_port": pkt.get("src_port"),
            "dst_port": pkt.get("dst_port"),
            "protocol": pkt.get("protocol"),
            "packet_length": pkt.get("packet_length", 0),
            "tcp_flags": pkt.get("tcp_flags") or None,
            "classification": classification,
            "is_malicious": is_malicious,
            "confidence": confidence,
            "anomaly_score": anomaly_score,
            "severity": severity,
            "details": details_msg,
        }

        self.db.insert_packet_log(log_entry)
        with self._lock:
            self.live_packet_feed.appendleft(log_entry)

        return log_entry

    def start_monitoring(self, interface: Optional[str] = None, bpf_filter: Optional[str] = None) -> Dict[str, Any]:
        return self.sniffer.start(interface=interface, bpf_filter=bpf_filter)

    def stop_monitoring(self) -> Dict[str, Any]:
        return self.sniffer.stop()

    def get_recent_live_packets(self, limit: int = 60) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self.live_packet_feed)[:limit]
        if items:
            return items
        # Fallback to persisted LIVE logs from SQLite across restarts
        return self.db.query_logs(source_mode="LIVE", limit=limit)
