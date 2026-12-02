"""
Thread-Safe SQLite Database Manager for SentinelAI NIDS.

Adapted and upgraded from MIT-licensed ARGUS (database/db_manager.py):
- Enables WAL mode for concurrent packet capture writes + Flask API reads
- Stores security alerts, packet/detection logs, model training runs, and batch runs
- Supports rich filtering (date range, IP, attack type, source mode, search query)
- Supports streaming CSV export for compliance and college demonstration reports
"""

import contextlib
import csv
import io
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import config


class DatabaseManager:
    """Centralized thread-safe SQLite manager for alerts, detection logs, and ML runs."""

    _init_lock = threading.Lock()

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path or config.DATABASE_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        try:
            yield conn
        finally:
            conn.close()

    def _ensure_schema(self) -> None:
        with self._init_lock:
            schema_sql = config.SCHEMA_PATH.read_text(encoding="utf-8")
            with self._connect() as conn:
                conn.executescript(schema_sql)
                conn.commit()

    # -------------------------------------------------------------------------
    # Alerts CRUD
    # -------------------------------------------------------------------------
    def insert_alert(self, alert: Dict[str, Any]) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    timestamp, source_mode, src_ip, dst_ip, src_port, dst_port,
                    protocol, attack_type, severity, confidence, anomaly_score,
                    detection_method, packet_count, description
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.get("timestamp"),
                    alert.get("source_mode", "LIVE"),
                    alert.get("src_ip"),
                    alert.get("dst_ip"),
                    alert.get("src_port"),
                    alert.get("dst_port"),
                    alert.get("protocol"),
                    alert.get("attack_type", "Suspicious"),
                    alert.get("severity", "MEDIUM"),
                    alert.get("confidence"),
                    alert.get("anomaly_score"),
                    alert.get("detection_method", "HYBRID"),
                    int(alert.get("packet_count", 1)),
                    alert.get("description", ""),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def fetch_alerts(
        self,
        limit: int = 100,
        severity: Optional[str] = None,
        attack_type: Optional[str] = None,
        source_mode: Optional[str] = None,
        ip_query: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses = ["1=1"]
        params: List[Any] = []

        if severity and severity.upper() != "ALL":
            clauses.append("UPPER(severity) = ?")
            params.append(severity.upper())
        if attack_type and attack_type.upper() != "ALL":
            clauses.append("LOWER(attack_type) = ?")
            params.append(attack_type.lower())
        if source_mode and source_mode.upper() != "ALL":
            clauses.append("UPPER(source_mode) = ?")
            params.append(source_mode.upper())
        if ip_query:
            clauses.append("(src_ip LIKE ? OR dst_ip LIKE ? OR description LIKE ?)")
            q = f"%{ip_query.strip()}%"
            params.extend([q, q, q])

        params.append(int(limit))
        sql = f"""
            SELECT * FROM alerts
            WHERE {' AND '.join(clauses)}
            ORDER BY id DESC
            LIMIT ?
        """
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    # -------------------------------------------------------------------------
    # Packet / Detection History Logs
    # -------------------------------------------------------------------------
    def insert_packet_log(self, entry: Dict[str, Any]) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO packet_logs (
                    timestamp, source_mode, src_ip, dst_ip, src_port, dst_port,
                    protocol, packet_length, tcp_flags, classification,
                    is_malicious, confidence, anomaly_score, severity, details
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.get("timestamp"),
                    entry.get("source_mode", "LIVE"),
                    entry.get("src_ip"),
                    entry.get("dst_ip"),
                    entry.get("src_port"),
                    entry.get("dst_port"),
                    entry.get("protocol"),
                    int(entry.get("packet_length") or 0),
                    entry.get("tcp_flags"),
                    entry.get("classification", "Normal"),
                    1 if entry.get("is_malicious") else 0,
                    entry.get("confidence"),
                    entry.get("anomaly_score"),
                    entry.get("severity", "INFO"),
                    entry.get("details", ""),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def insert_packet_logs_bulk(self, entries: List[Dict[str, Any]]) -> int:
        if not entries:
            return 0
        payload = [
            (
                e.get("timestamp"),
                e.get("source_mode", "DATASET"),
                e.get("src_ip"),
                e.get("dst_ip"),
                e.get("src_port"),
                e.get("dst_port"),
                e.get("protocol"),
                int(e.get("packet_length") or 0),
                e.get("tcp_flags"),
                e.get("classification", "Normal"),
                1 if e.get("is_malicious") else 0,
                e.get("confidence"),
                e.get("anomaly_score"),
                e.get("severity", "INFO"),
                e.get("details", ""),
            )
            for e in entries
        ]
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO packet_logs (
                    timestamp, source_mode, src_ip, dst_ip, src_port, dst_port,
                    protocol, packet_length, tcp_flags, classification,
                    is_malicious, confidence, anomaly_score, severity, details
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                payload,
            )
            conn.commit()
            return len(payload)

    def query_logs(
        self,
        search: Optional[str] = None,
        ip_filter: Optional[str] = None,
        attack_type: Optional[str] = None,
        source_mode: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        only_threats: bool = False,
        limit: int = 250,
    ) -> List[Dict[str, Any]]:
        clauses = ["1=1"]
        params: List[Any] = []

        if search:
            q = f"%{search.strip()}%"
            clauses.append(
                "(src_ip LIKE ? OR dst_ip LIKE ? OR protocol LIKE ? OR classification LIKE ? OR details LIKE ?)"
            )
            params.extend([q, q, q, q, q])

        if ip_filter:
            ip_q = f"%{ip_filter.strip()}%"
            clauses.append("(src_ip LIKE ? OR dst_ip LIKE ?)")
            params.extend([ip_q, ip_q])

        if attack_type and attack_type.upper() != "ALL":
            clauses.append("LOWER(classification) = ?")
            params.append(attack_type.strip().lower())

        if source_mode and source_mode.upper() != "ALL":
            clauses.append("UPPER(source_mode) = ?")
            params.append(source_mode.strip().upper())

        if date_from:
            clauses.append("timestamp >= ?")
            params.append(date_from.strip())

        if date_to:
            # Include entire end date if YYYY-MM-DD provided
            dt = date_to.strip()
            if len(dt) == 10:
                dt = f"{dt} 23:59:59"
            clauses.append("timestamp <= ?")
            params.append(dt)

        if only_threats:
            clauses.append("is_malicious = 1")

        params.append(int(limit))
        sql = f"""
            SELECT * FROM packet_logs
            WHERE {' AND '.join(clauses)}
            ORDER BY id DESC
            LIMIT ?
        """
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def export_logs_csv(
        self,
        search: Optional[str] = None,
        ip_filter: Optional[str] = None,
        attack_type: Optional[str] = None,
        source_mode: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        limit: int = 10000,
    ) -> str:
        rows = self.query_logs(
            search=search,
            ip_filter=ip_filter,
            attack_type=attack_type,
            source_mode=source_mode,
            date_from=date_from,
            date_to=date_to,
            limit=limit,
        )
        fieldnames = [
            "id",
            "timestamp",
            "source_mode",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "protocol",
            "packet_length",
            "tcp_flags",
            "classification",
            "is_malicious",
            "confidence",
            "anomaly_score",
            "severity",
            "details",
        ]
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
        return buf.getvalue()

    # -------------------------------------------------------------------------
    # Analytics & Dashboard Summary Aggregations
    # -------------------------------------------------------------------------
    def get_dashboard_summary(self) -> Dict[str, Any]:
        with self._connect() as conn:
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_packets,
                    SUM(CASE WHEN classification = 'Normal' THEN 1 ELSE 0 END) AS normal_count,
                    SUM(CASE WHEN classification IN ('Suspicious', 'Anomaly', 'PortScan') THEN 1 ELSE 0 END) AS suspicious_count,
                    SUM(CASE WHEN is_malicious = 1 THEN 1 ELSE 0 END) AS malicious_count,
                    SUM(CASE WHEN source_mode = 'LIVE' THEN 1 ELSE 0 END) AS live_packets,
                    SUM(CASE WHEN source_mode = 'DATASET' THEN 1 ELSE 0 END) AS dataset_records
                FROM packet_logs
                """
            ).fetchone()

            alert_counts = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_alerts,
                    SUM(CASE WHEN severity IN ('HIGH', 'CRITICAL') THEN 1 ELSE 0 END) AS critical_high_alerts
                FROM alerts
                """
            ).fetchone()

            attack_dist = conn.execute(
                """
                SELECT classification AS label, COUNT(*) AS count
                FROM packet_logs
                WHERE is_malicious = 1
                GROUP BY classification
                ORDER BY count DESC
                """
            ).fetchall()

            protocol_dist = conn.execute(
                """
                SELECT COALESCE(protocol, 'OTHER') AS protocol, COUNT(*) AS count
                FROM packet_logs
                GROUP BY COALESCE(protocol, 'OTHER')
                ORDER BY count DESC
                """
            ).fetchall()

            suspicious_ips = conn.execute(
                """
                SELECT
                    src_ip,
                    COUNT(*) AS alert_count,
                    MAX(severity) AS max_severity,
                    GROUP_CONCAT(DISTINCT attack_type) AS attack_types,
                    MAX(timestamp) AS last_seen
                FROM alerts
                WHERE src_ip IS NOT NULL AND src_ip != ''
                GROUP BY src_ip
                ORDER BY alert_count DESC
                LIMIT 10
                """
            ).fetchall()

            timeline = conn.execute(
                """
                SELECT
                    SUBSTR(timestamp, 1, 16) AS bucket,
                    SUM(CASE WHEN is_malicious = 0 THEN 1 ELSE 0 END) AS normal,
                    SUM(CASE WHEN is_malicious = 1 THEN 1 ELSE 0 END) AS malicious
                FROM packet_logs
                GROUP BY SUBSTR(timestamp, 1, 16)
                ORDER BY bucket DESC
                LIMIT 24
                """
            ).fetchall()

        timeline_ordered = [dict(r) for r in reversed(timeline)]
        return {
            "total_packets": int(totals["total_packets"] or 0),
            "normal_traffic": int(totals["normal_count"] or 0),
            "suspicious_traffic": int(totals["suspicious_count"] or 0),
            "detected_attacks": int(totals["malicious_count"] or 0),
            "live_packets": int(totals["live_packets"] or 0),
            "dataset_records": int(totals["dataset_records"] or 0),
            "total_alerts": int(alert_counts["total_alerts"] or 0),
            "critical_high_alerts": int(alert_counts["critical_high_alerts"] or 0),
            "attack_distribution": [dict(r) for r in attack_dist],
            "protocol_distribution": [dict(r) for r in protocol_dist],
            "suspicious_ips": [dict(r) for r in suspicious_ips],
            "traffic_timeline": timeline_ordered,
        }

    # -------------------------------------------------------------------------
    # Model & Detection Run Persistence
    # -------------------------------------------------------------------------
    def save_model_run(self, record: Dict[str, Any]) -> int:
        with self._connect() as conn:
            if record.get("is_active"):
                conn.execute(
                    "UPDATE model_runs SET is_active = 0 WHERE schema_type = ?",
                    (record.get("schema_type", "FLOW"),),
                )
            cur = conn.execute(
                """
                INSERT INTO model_runs (
                    trained_at, dataset_name, schema_type, model_name,
                    num_train_rows, num_test_rows, num_features,
                    accuracy, precision_score, recall_score, f1_score, roc_auc,
                    metrics_json, is_active
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["trained_at"],
                    record["dataset_name"],
                    record["schema_type"],
                    record["model_name"],
                    int(record["num_train_rows"]),
                    int(record["num_test_rows"]),
                    int(record["num_features"]),
                    float(record["accuracy"]),
                    float(record["precision_score"]),
                    float(record["recall_score"]),
                    float(record["f1_score"]),
                    record.get("roc_auc"),
                    json.dumps(record.get("metrics_detail", {})),
                    1 if record.get("is_active") else 0,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def fetch_model_runs(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM model_runs ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["metrics_detail"] = json.loads(d.pop("metrics_json", "{}"))
                except Exception:
                    d["metrics_detail"] = {}
                out.append(d)
            return out

    def save_detection_run(self, run_info: Dict[str, Any]) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO detection_runs (
                    executed_at, dataset_name, model_used,
                    total_records, normal_count, suspicious_count, malicious_count,
                    attack_breakdown_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_info["executed_at"],
                    run_info["dataset_name"],
                    run_info["model_used"],
                    int(run_info["total_records"]),
                    int(run_info["normal_count"]),
                    int(run_info["suspicious_count"]),
                    int(run_info["malicious_count"]),
                    json.dumps(run_info.get("attack_breakdown", {})),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)
