"""
Complete REST API & Dashboard Routes for SentinelAI NIDS.

Implements working endpoints for every required dashboard section & control:
- Dashboard Overview & Live Status (`GET /api/overview`)
- Start Monitoring (`POST /api/monitoring/start`)
- Stop Monitoring (`POST /api/monitoring/stop`)
- List Network Interfaces (`GET /api/interfaces`)
- Live Packet Feed (`GET /api/live/packets`)
- Controlled Safe Localhost Demo Traffic (`POST /api/demo/local-traffic`)
- List Available Datasets (`GET /api/datasets`)
- Upload Dataset & Inspect Preprocessing (`POST /api/datasets/upload`)
- Train ML + Anomaly Models (`POST /api/model/train`)
- Get Model Metrics & Evaluation Plots (`GET /api/model/metrics`, `GET /models/plots/<filename>`)
- Run Offline Dataset Detection (`POST /api/detection/run`)
- View & Filter Security Alerts (`GET /api/alerts`)
- View, Search & Filter Detection Logs (`GET /api/logs`)
- Export Logs & Reports to CSV / JSON (`GET /api/logs/export`, `GET /api/reports/export`)
"""

import io
import json
import logging
import socket
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from flask import (
    Blueprint,
    Response,
    current_app,
    jsonify,
    render_template,
    request,
    send_from_directory,
)
from werkzeug.utils import secure_filename

import config
from src.capture.sniffer import PacketSnifferManager
from src.ml.preprocessor import load_and_inspect_csv
from src.ml.trainer import train_and_evaluate_pipeline

logger = logging.getLogger(__name__)
bp = Blueprint("nids", __name__)

ALLOWED_EXTENSIONS = {".csv", ".txt"}


def _db():
    return current_app.extensions["nids_db"]


def _predictor():
    return current_app.extensions["nids_predictor"]


def _engine():
    return current_app.extensions["nids_engine"]


def _resolve_dataset_path(dataset_ref: str) -> Path:
    """Safely resolve dataset filename inside `data/uploads` or `data/datasets`."""
    if not dataset_ref or not dataset_ref.strip():
        raise ValueError("Please select or upload a dataset file first.")
    safe_name = Path(dataset_ref.strip()).name
    cand_upload = (config.UPLOADS_DIR / safe_name).resolve()
    cand_builtin = (config.DATASETS_DIR / safe_name).resolve()

    if cand_upload.exists() and cand_upload.parent == config.UPLOADS_DIR.resolve():
        return cand_upload
    if cand_builtin.exists() and cand_builtin.parent == config.DATASETS_DIR.resolve():
        return cand_builtin
    raise FileNotFoundError(f"Dataset '{safe_name}' was not found in uploads or built-in datasets.")


# =============================================================================
# Main Dashboard UI & Static Plot Serving
# =============================================================================
@bp.route("/")
def index():
    return render_template("index.html")


@bp.route("/models/plots/<path:filename>")
def serve_model_plot(filename: str):
    safe = secure_filename(filename)
    return send_from_directory(str(config.PLOTS_DIR), safe)


# =============================================================================
# Overview, Health, Interfaces & Live Monitoring Controls
# =============================================================================
@bp.route("/api/overview", methods=["GET"])
def api_overview():
    try:
        summary = _db().get_dashboard_summary()
        mon_status = _engine().sniffer.status()
        caps = PacketSnifferManager.environment_capabilities()
        eval_rep = _predictor().get_active_evaluation()
        recent_alerts = _db().fetch_alerts(limit=12)
        recent_live = _engine().get_recent_live_packets(limit=35)

        return jsonify(
            {
                "ok": True,
                "monitoring": mon_status,
                "capabilities": caps,
                "summary": summary,
                "active_model": {
                    "loaded": eval_rep is not None,
                    "model_name": eval_rep.get("active_model") if eval_rep else None,
                    "schema_type": eval_rep.get("schema_type") if eval_rep else None,
                    "dataset_name": eval_rep.get("dataset_name") if eval_rep else None,
                    "metrics": eval_rep.get("active_metrics") if eval_rep else None,
                },
                "recent_alerts": recent_alerts,
                "recent_packets": recent_live,
            }
        )
    except Exception as exc:
        logger.exception("Overview endpoint error")
        return jsonify({"ok": False, "error": str(exc)}), 500


@bp.route("/api/interfaces", methods=["GET"])
def api_interfaces():
    return jsonify(
        {
            "ok": True,
            "interfaces": PacketSnifferManager.list_interfaces(),
            "capabilities": PacketSnifferManager.environment_capabilities(),
        }
    )


@bp.route("/api/monitoring/start", methods=["POST"])
def api_start_monitoring():
    payload = request.get_json(silent=True) or {}
    iface = payload.get("interface")
    bpf_filter = payload.get("bpf_filter")
    try:
        status = _engine().start_monitoring(interface=iface, bpf_filter=bpf_filter)
        return jsonify(
            {
                "ok": True,
                "message": f"Live packet monitoring started on {', '.join(status['active_interfaces'])}.",
                "monitoring": status,
            }
        )
    except Exception as exc:
        logger.error("Failed to start monitoring: %s", exc)
        return jsonify({"ok": False, "error": str(exc)}), 400


@bp.route("/api/monitoring/stop", methods=["POST"])
def api_stop_monitoring():
    try:
        status = _engine().stop_monitoring()
        return jsonify(
            {
                "ok": True,
                "message": "Live packet monitoring stopped cleanly.",
                "monitoring": status,
            }
        )
    except Exception as exc:
        logger.error("Failed to stop monitoring: %s", exc)
        return jsonify({"ok": False, "error": str(exc)}), 400


@bp.route("/api/live/packets", methods=["GET"])
def api_live_packets():
    limit = min(int(request.args.get("limit", 80)), 300)
    return jsonify(
        {
            "ok": True,
            "monitoring": _engine().sniffer.status(),
            "packets": _engine().get_recent_live_packets(limit=limit),
        }
    )


# =============================================================================
# Safe Isolated Localhost (127.0.0.1) Test Traffic Generator for Live Demo
# =============================================================================
def _run_safe_localhost_traffic(mode: str) -> int:
    """
    Generate strictly local loopback (127.0.0.1) socket traffic for safe academic verification.
    Never sends packets to any external IP or network interface.
    """
    sent = 0
    target_host = "127.0.0.1"

    if mode == "normal":
        # Open an ephemeral local TCP echo server and exchange normal request/response payloads
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind((target_host, 0))
        srv.listen(5)
        port = srv.getsockname()[1]

        def _accept_worker():
            for _ in range(4):
                try:
                    srv.settimeout(1.5)
                    conn, _ = srv.accept()
                    data = conn.recv(512)
                    if data:
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nHello Normal")
                    conn.close()
                except Exception:
                    break
            srv.close()

        t = threading.Thread(target=_accept_worker, daemon=True)
        t.start()
        for i in range(4):
            try:
                c = socket.create_connection((target_host, port), timeout=1.0)
                c.sendall(f"GET /health?seq={i} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode("utf-8"))
                c.recv(256)
                c.close()
                sent += 1
                time.sleep(0.08)
            except Exception:
                pass
        t.join(timeout=2.0)

    elif mode == "portscan":
        # Probe 14 closed ephemeral ports on 127.0.0.1 only (triggers TCP SYN -> RST on loopback)
        for p in range(39100, 39114):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.04)
            try:
                s.connect_ex((target_host, p))
                sent += 1
            except Exception:
                pass
            finally:
                s.close()

    elif mode == "bruteforce":
        # Rapid repeated TCP connection attempts to localhost port 22 (SSH)
        for _ in range(11):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.04)
            try:
                s.connect_ex((target_host, 22))
                sent += 1
            except Exception:
                pass
            finally:
                s.close()

    elif mode == "dos":
        # Controlled burst of 75 small UDP datagrams strictly to 127.0.0.1:39999
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        payload = b"LOCAL_DOS_SIM_TEST_PACKET" * 3
        try:
            for _ in range(75):
                s.sendto(payload, (target_host, 39999))
                sent += 1
        finally:
            s.close()

    return sent


@bp.route("/api/demo/local-traffic", methods=["POST"])
def api_demo_local_traffic():
    payload = request.get_json(silent=True) or {}
    mode = str(payload.get("mode", "normal")).lower().strip()
    if mode not in ("normal", "portscan", "bruteforce", "dos"):
        return jsonify({"ok": False, "error": "Unsupported simulation mode."}), 400

    count = _run_safe_localhost_traffic(mode)
    return jsonify(
        {
            "ok": True,
            "mode": mode,
            "connections_or_packets_generated": count,
            "target": "127.0.0.1 (Isolated Localhost Loopback Only)",
            "monitoring_active": _engine().sniffer.is_running,
            "message": (
                f"Generated {count} controlled '{mode}' test event(s) on 127.0.0.1 loopback."
                + (
                    ""
                    if _engine().sniffer.is_running
                    else " Note: Monitoring is currently STOPPED, so no live packets were captured."
                )
            ),
        }
    )


# =============================================================================
# Datasets, Upload & Preprocessing Verification
# =============================================================================
@bp.route("/api/datasets", methods=["GET"])
def api_list_datasets():
    items = []
    for folder, source_tag in ((config.DATASETS_DIR, "built-in"), (config.UPLOADS_DIR, "uploaded")):
        for f in sorted(folder.glob("*")):
            if f.suffix.lower() in ALLOWED_EXTENSIONS and not f.name.startswith("_"):
                items.append(
                    {
                        "name": f.name,
                        "source": source_tag,
                        "size_kb": round(f.stat().st_size / 1024.0, 1),
                        "modified_at": datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                    }
                )
    return jsonify({"ok": True, "datasets": items})


@bp.route("/api/datasets/upload", methods=["POST"])
def api_upload_dataset():
    if "file" not in request.files:
        return jsonify({"ok": False, "error": "No dataset file part provided in request."}), 400

    file = request.files["file"]
    if not file or not file.filename:
        return jsonify({"ok": False, "error": "Please choose a valid .csv or .txt network dataset."}), 400

    ext = Path(file.filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return jsonify(
            {"ok": False, "error": f"Unsupported file extension '{ext}'. Only .csv and .txt are allowed."}
        ), 400

    safe_name = secure_filename(file.filename)
    dest = config.UPLOADS_DIR / safe_name
    file.save(str(dest))

    try:
        df, summary = load_and_inspect_csv(dest)
        preview = df.head(5).fillna("").to_dict(orient="records")
        return jsonify(
            {
                "ok": True,
                "message": (
                    f"Uploaded '{safe_name}' ({summary['rows']} rows, {summary['columns']} columns, "
                    f"detected schema: {summary['schema_type']})."
                ),
                "dataset": summary,
                "preview": preview,
            }
        )
    except Exception as exc:
        dest.unlink(missing_ok=True)
        return jsonify({"ok": False, "error": f"Dataset validation failed: {exc}"}), 400


# =============================================================================
# Model Training, Selection & Evaluation Metrics
# =============================================================================
@bp.route("/api/model/metrics", methods=["GET"])
def api_model_metrics():
    schema_req = request.args.get("schema_type")
    eval_rep = _predictor().get_active_evaluation(schema_type=schema_req)
    flow_rep = _predictor().get_active_evaluation(schema_type="FLOW")
    nsl_rep = _predictor().get_active_evaluation(schema_type="NSL_KDD")
    history = _db().fetch_model_runs(limit=15)

    return jsonify(
        {
            "ok": True,
            "active_evaluation": eval_rep,
            "schemas": {
                "FLOW": flow_rep,
                "NSL_KDD": nsl_rep,
            },
            "training_history": history,
        }
    )


@bp.route("/api/model/train", methods=["POST"])
def api_train_model():
    payload = request.get_json(silent=True) or {}
    dataset_name = payload.get("dataset_name") or "cic_flow_training.csv"
    selected_model = payload.get("classifier") or "Random Forest"

    try:
        ds_path = _resolve_dataset_path(dataset_name)
        report = train_and_evaluate_pipeline(ds_path, selected_model=selected_model)
        _predictor().reload_models()

        active_m = report["active_metrics"]
        _db().save_model_run(
            {
                "trained_at": report["trained_at"],
                "dataset_name": report["dataset_name"],
                "schema_type": report["schema_type"],
                "model_name": report["active_model"],
                "num_train_rows": report["num_train_rows"],
                "num_test_rows": report["num_test_rows"],
                "num_features": report["num_features_raw"],
                "accuracy": active_m["accuracy"],
                "precision_score": active_m["precision"],
                "recall_score": active_m["recall"],
                "f1_score": active_m["f1_score"],
                "roc_auc": active_m.get("roc_auc"),
                "metrics_detail": report,
                "is_active": True,
            }
        )
        return jsonify(
            {
                "ok": True,
                "message": (
                    f"Trained {report['active_model']} + Isolation Forest on '{ds_path.name}' "
                    f"(Accuracy: {active_m['accuracy']*100:.2f}%, F1: {active_m['f1_score']*100:.2f}%)."
                ),
                "evaluation": report,
            }
        )
    except Exception as exc:
        logger.exception("Model training failed")
        return jsonify({"ok": False, "error": str(exc)}), 400


# =============================================================================
# Offline Batch Dataset Intrusion Detection
# =============================================================================
@bp.route("/api/detection/run", methods=["POST"])
def api_run_detection():
    payload = request.get_json(silent=True) or {}
    dataset_name = payload.get("dataset_name")
    classifier = payload.get("classifier")
    max_rows = min(int(payload.get("max_rows", 1000)), 5000)

    try:
        ds_path = _resolve_dataset_path(dataset_name)
        result = _predictor().predict_dataset(
            dataset_path=ds_path,
            classifier_override=classifier,
            max_rows=max_rows,
        )

        # Persist batch detection logs to SQLite
        all_records = result.pop("all_records", [])
        _db().insert_packet_logs_bulk(all_records)

        # Generate aggregated dataset-mode alerts per detected attack type so live alert table stays clean
        for atk_type, count in result["attack_breakdown"].items():
            if atk_type == "Normal" or count <= 0:
                continue
            matching = [r for r in all_records if r["classification"] == atk_type]
            avg_conf = (
                round(sum(r["confidence"] or 0 for r in matching) / len(matching), 4)
                if matching
                else None
            )
            sample_src = matching[0]["src_ip"] if matching else "dataset-batch"
            sample_dst = matching[0]["dst_ip"] if matching else "dataset-target"
            _db().insert_alert(
                {
                    "timestamp": result["executed_at"],
                    "source_mode": "DATASET",
                    "src_ip": sample_src,
                    "dst_ip": sample_dst,
                    "src_port": matching[0].get("src_port") if matching else None,
                    "dst_port": matching[0].get("dst_port") if matching else None,
                    "protocol": matching[0].get("protocol") if matching else "TCP",
                    "attack_type": atk_type,
                    "severity": config.SEVERITY_BY_CATEGORY.get(atk_type, "MEDIUM"),
                    "confidence": avg_conf,
                    "anomaly_score": matching[0].get("anomaly_score") if matching else None,
                    "detection_method": "ML_CLASSIFIER",
                    "packet_count": count,
                    "description": (
                        f"Offline dataset analysis on '{ds_path.name}' ({result['model_used']}): "
                        f"{count} record(s) classified as {atk_type}."
                    ),
                }
            )

        _db().save_detection_run(result)
        return jsonify(
            {
                "ok": True,
                "message": (
                    f"Analyzed {result['total_records']} records in '{ds_path.name}': "
                    f"{result['normal_count']} Normal, {result['malicious_count']} Malicious/Anomalous."
                ),
                "result": result,
            }
        )
    except Exception as exc:
        logger.exception("Dataset detection run failed")
        return jsonify({"ok": False, "error": str(exc)}), 400


# =============================================================================
# Security Alerts, Detection Logs & CSV/Report Exports
# =============================================================================
@bp.route("/api/alerts", methods=["GET"])
def api_alerts():
    limit = min(int(request.args.get("limit", 150)), 500)
    severity = request.args.get("severity")
    attack_type = request.args.get("attack_type")
    source_mode = request.args.get("source_mode")
    ip_query = request.args.get("ip")
    alerts = _db().fetch_alerts(
        limit=limit,
        severity=severity,
        attack_type=attack_type,
        source_mode=source_mode,
        ip_query=ip_query,
    )
    return jsonify({"ok": True, "count": len(alerts), "alerts": alerts})


@bp.route("/api/logs", methods=["GET"])
def api_logs():
    logs = _db().query_logs(
        search=request.args.get("search"),
        ip_filter=request.args.get("ip"),
        attack_type=request.args.get("attack_type"),
        source_mode=request.args.get("source_mode"),
        date_from=request.args.get("date_from"),
        date_to=request.args.get("date_to"),
        only_threats=request.args.get("only_threats", "").lower() in ("1", "true", "yes"),
        limit=min(int(request.args.get("limit", 250)), 1000),
    )
    return jsonify({"ok": True, "count": len(logs), "logs": logs})


@bp.route("/api/logs/export", methods=["GET"])
def api_export_logs_csv():
    csv_data = _db().export_logs_csv(
        search=request.args.get("search"),
        ip_filter=request.args.get("ip"),
        attack_type=request.args.get("attack_type"),
        source_mode=request.args.get("source_mode"),
        date_from=request.args.get("date_from"),
        date_to=request.args.get("date_to"),
        limit=min(int(request.args.get("limit", 10000)), 50000),
    )
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=nids_detection_logs_{ts}.csv"},
    )


@bp.route("/api/reports/export", methods=["GET"])
def api_export_security_report():
    """Export comprehensive Security & ML Evaluation Report (JSON or Markdown summary)."""
    fmt = request.args.get("format", "markdown").lower()
    summary = _db().get_dashboard_summary()
    eval_rep = _predictor().get_active_evaluation() or {}
    recent_alerts = _db().fetch_alerts(limit=50)
    mon = _engine().sniffer.status()
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if fmt == "json":
        payload: Dict[str, Any] = {
            "generated_at": generated_at,
            "monitoring_status": mon,
            "traffic_summary": summary,
            "model_evaluation": eval_rep,
            "recent_alerts": recent_alerts,
        }
        return Response(
            json.dumps(payload, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=nids_security_report.json"},
        )

    active_m = eval_rep.get("active_metrics", {})
    lines = [
        "# AI-Based Network Intrusion Detection System — Security Report",
        f"**Generated At:** {generated_at}",
        f"**Monitoring Status:** {mon['status_text']} (Session Packets: {mon['session_captured_packets']})",
        "",
        "## 1. Traffic & Threat Summary",
        f"- **Total Records/Packets Analyzed:** {summary['total_packets']}",
        f"- **Live Packets Analyzed:** {summary['live_packets']}",
        f"- **Offline Dataset Records Analyzed:** {summary['dataset_records']}",
        f"- **Normal Traffic:** {summary['normal_traffic']}",
        f"- **Suspicious / Reconnaissance Events:** {summary['suspicious_traffic']}",
        f"- **Total Malicious / Attack Detections:** {summary['detected_attacks']}",
        f"- **Security Alerts Logged:** {summary['total_alerts']} ({summary['critical_high_alerts']} High/Critical)",
        "",
        "## 2. Active Machine Learning Model Performance",
        f"- **Active Classifier:** {eval_rep.get('active_model', 'N/A')} ({eval_rep.get('schema_type', 'N/A')})",
        f"- **Training Dataset:** {eval_rep.get('dataset_name', 'N/A')}",
        f"- **Accuracy:** {active_m.get('accuracy', 0) * 100:.2f}%",
        f"- **Precision:** {active_m.get('precision', 0) * 100:.2f}%",
        f"- **Recall:** {active_m.get('recall', 0) * 100:.2f}%",
        f"- **F1-Score:** {active_m.get('f1_score', 0) * 100:.2f}%",
        "",
        "## 3. Recent Security Alerts (Top 20)",
        "| ID | Timestamp | Mode | Source IP | Dest IP | Attack Type | Severity | Confidence |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for a in recent_alerts[:20]:
        conf_str = f"{a['confidence']*100:.1f}%" if a.get("confidence") is not None else "N/A"
        lines.append(
            f"| {a['id']} | {a['timestamp']} | {a['source_mode']} | {a.get('src_ip') or '-'} | "
            f"{a.get('dst_ip') or '-'} | {a['attack_type']} | {a['severity']} | {conf_str} |"
        )

    md_body = "\n".join(lines) + "\n"
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return Response(
        md_body,
        mimetype="text/markdown",
        headers={"Content-Disposition": f"attachment; filename=nids_security_report_{ts}.md"},
    )
