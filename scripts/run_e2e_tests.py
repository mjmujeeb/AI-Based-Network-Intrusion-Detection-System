"""
Comprehensive End-to-End Verification Suite for SentinelAI NIDS.

Executes all 10 mandatory student/examiner scenarios against a real running Flask HTTP server,
real Scapy/Npcap live packet capture, real SQLite WAL persistence, real ML training/inference,
and a full process stop + cold restart test!
"""

import csv
import io
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
PYTHON_EXE = ROOT_DIR / ".venv" / "Scripts" / "python.exe"
TEST_PORT = 5055
BASE_URL = f"http://127.0.0.1:{TEST_PORT}"
TEST_DB_REL = "data/nids_e2e_verify.db"
TEST_DB_ABS = ROOT_DIR / TEST_DB_REL


def http_json(method: str, path: str, payload=None, timeout: float = 45.0):
    url = f"{BASE_URL}{path}"
    data_bytes = None
    headers = {}
    if payload is not None:
        data_bytes = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def http_upload_csv(path: str, filename: str, csv_bytes: bytes):
    boundary = "----SentinelAINIDSBoundary987654321"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: text/csv\r\n\r\n"
    ).encode("utf-8") + csv_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def start_server_process() -> subprocess.Popen:
    env = os.environ.copy()
    env["NIDS_HOST"] = "127.0.0.1"
    env["NIDS_PORT"] = str(TEST_PORT)
    env["NIDS_DB_PATH"] = TEST_DB_REL
    env["NIDS_DEBUG"] = "false"

    proc = subprocess.Popen(
        [str(PYTHON_EXE), str(ROOT_DIR / "run.py")],
        cwd=str(ROOT_DIR),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    # Wait for server readiness
    deadline = time.time() + 20.0
    while time.time() < deadline:
        try:
            st, data = http_json("GET", "/api/overview", timeout=3.0)
            if st == 200 and data.get("ok"):
                return proc
        except Exception:
            time.sleep(0.4)
    out = proc.stdout.read() if proc.stdout else ""
    proc.kill()
    raise RuntimeError(f"Flask server failed to start on port {TEST_PORT}.\nOutput:\n{out}")


def stop_server_process(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()


def run_all_scenarios() -> dict:
    # Start with clean test DB
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(TEST_DB_ABS) + suffix)
        if p.exists():
            p.unlink()

    results = []
    proc = start_server_process()

    try:
        # ---------------------------------------------------------------------
        # SCENARIO 1: Start network monitoring and verify packets are captured
        # ---------------------------------------------------------------------
        st, start_res = http_json("POST", "/api/monitoring/start", {"interface": "AUTO", "bpf_filter": "ip"})
        assert st == 200 and start_res["ok"], f"Start monitoring failed: {start_res}"
        time.sleep(0.5)
        st, sim_norm = http_json("POST", "/api/demo/local-traffic", {"mode": "normal"})
        assert st == 200 and sim_norm["ok"]
        time.sleep(1.2)
        st, live_res = http_json("GET", "/api/live/packets?limit=50")
        captured_cnt = live_res["monitoring"]["session_captured_packets"]
        assert live_res["monitoring"]["is_running"] is True
        assert captured_cnt > 0 and len(live_res["packets"]) > 0, (
            f"Expected captured packets > 0, got {captured_cnt}"
        )
        results.append(
            {
                "scenario": 1,
                "name": "Start network monitoring & verify packet capture",
                "status": "PASS",
                "details": f"Captured {captured_cnt} live packets on {live_res['monitoring']['active_interfaces']}.",
            }
        )

        # ---------------------------------------------------------------------
        # SCENARIO 6 (executed while monitoring is active, before Scenario 7 stops it):
        # Controlled port-scan-like test in isolated local environment (127.0.0.1)
        # ---------------------------------------------------------------------
        st, sim_scan = http_json("POST", "/api/demo/local-traffic", {"mode": "portscan"})
        assert st == 200 and sim_scan["ok"]
        time.sleep(1.5)
        st, alerts_live = http_json("GET", "/api/alerts?source_mode=LIVE")
        portscan_alerts = [a for a in alerts_live["alerts"] if a["attack_type"] == "PortScan"]
        assert len(portscan_alerts) >= 1, f"Expected LIVE PortScan alert, got: {alerts_live['alerts']}"
        results.append(
            {
                "scenario": 6,
                "name": "Controlled localhost port-scan detection",
                "status": "PASS",
                "details": f"Triggered LIVE PortScan alert: '{portscan_alerts[0]['description']}' (Severity: {portscan_alerts[0]['severity']}).",
            }
        )

        # ---------------------------------------------------------------------
        # SCENARIO 7: Stop monitoring and verify packet capture stops
        # ---------------------------------------------------------------------
        st, stop_res = http_json("POST", "/api/monitoring/stop", {})
        assert st == 200 and stop_res["ok"]
        assert stop_res["monitoring"]["is_running"] is False
        count_at_stop = stop_res["monitoring"]["session_captured_packets"]
        # Generate traffic while stopped and confirm session_captured_packets stays unchanged
        http_json("POST", "/api/demo/local-traffic", {"mode": "normal"})
        time.sleep(0.8)
        _, after_stop = http_json("GET", "/api/live/packets")
        assert after_stop["monitoring"]["is_running"] is False
        assert after_stop["monitoring"]["session_captured_packets"] == count_at_stop, (
            f"Packet count changed after stop: {count_at_stop} -> {after_stop['monitoring']['session_captured_packets']}"
        )
        results.append(
            {
                "scenario": 7,
                "name": "Stop monitoring & verify capture halts",
                "status": "PASS",
                "details": f"Sniffer stopped cleanly; packet counter remained frozen at {count_at_stop} during post-stop traffic.",
            }
        )

        # ---------------------------------------------------------------------
        # SCENARIO 2: Upload a supported network dataset and verify preprocessing
        # ---------------------------------------------------------------------
        sample_df_path = ROOT_DIR / "data" / "datasets" / "flow_normal_sample.csv"
        raw_lines = sample_df_path.read_text(encoding="utf-8").splitlines()[:45]
        # Inject one NaN and one Inf value to verify preprocessing cleaning telemetry
        cols = raw_lines[0].split(",")
        row1 = raw_lines[1].split(",")
        idx_bps = cols.index("flow_bytes_per_sec")
        idx_pps = cols.index("flow_pkts_per_sec")
        row1[idx_bps] = "inf"
        row1[idx_pps] = ""
        raw_lines[1] = ",".join(row1)
        dirty_csv_bytes = ("\n".join(raw_lines) + "\n").encode("utf-8")

        st, up_res = http_upload_csv("/api/datasets/upload", "e2e_uploaded_flow.csv", dirty_csv_bytes)
        assert st == 200 and up_res["ok"], f"Dataset upload failed: {up_res}"
        ds_meta = up_res["dataset"]
        assert ds_meta["schema_type"] == "FLOW"
        assert ds_meta["infinite_values_cleaned"] >= 1
        assert ds_meta["missing_values_found"] >= 1  # includes converted inf + blank cell
        results.append(
            {
                "scenario": 2,
                "name": "Upload supported dataset & verify preprocessing",
                "status": "PASS",
                "details": (
                    f"Uploaded {ds_meta['file_name']} ({ds_meta['rows']} rows, schema={ds_meta['schema_type']}); "
                    f"cleaned {ds_meta['infinite_values_cleaned']} inf and {ds_meta['missing_values_found']} missing values."
                ),
            }
        )

        # ---------------------------------------------------------------------
        # SCENARIO 3: Train the ML model and verify evaluation metrics
        # ---------------------------------------------------------------------
        st, tr_nsl = http_json(
            "POST",
            "/api/model/train",
            {"dataset_name": "nsl_kdd_benchmark.csv", "classifier": "Random Forest"},
            timeout=90.0,
        )
        assert st == 200 and tr_nsl["ok"]
        m_nsl = tr_nsl["evaluation"]["active_metrics"]

        st, tr_flow = http_json(
            "POST",
            "/api/model/train",
            {"dataset_name": "cic_flow_training.csv", "classifier": "Random Forest"},
            timeout=90.0,
        )
        assert st == 200 and tr_flow["ok"]
        m_flow = tr_flow["evaluation"]["active_metrics"]
        assert m_flow["accuracy"] > 0.85 and m_nsl["accuracy"] > 0.90
        assert len(m_flow["confusion_matrix"]) >= 2
        results.append(
            {
                "scenario": 3,
                "name": "Train ML model & verify evaluation metrics",
                "status": "PASS",
                "details": (
                    f"NSL-KDD RF Acc={m_nsl['accuracy']*100:.2f}%, F1={m_nsl['f1_score']*100:.2f}%; "
                    f"Flow RF Acc={m_flow['accuracy']*100:.2f}%, F1={m_flow['f1_score']*100:.2f}%."
                ),
            }
        )

        # ---------------------------------------------------------------------
        # SCENARIO 4: Run detection on normal traffic and confirm results
        # ---------------------------------------------------------------------
        st, det_norm = http_json(
            "POST",
            "/api/detection/run",
            {"dataset_name": "flow_normal_sample.csv", "classifier": "Random Forest"},
        )
        assert st == 200 and det_norm["ok"]
        rn = det_norm["result"]
        normal_ratio = rn["normal_count"] / max(1, rn["total_records"])
        assert normal_ratio >= 0.85, f"Expected mostly Normal on normal sample, got ratio={normal_ratio}"
        results.append(
            {
                "scenario": 4,
                "name": "Run detection on normal traffic sample",
                "status": "PASS",
                "details": (
                    f"Evaluated {rn['total_records']} normal flows: {rn['normal_count']} classified Normal "
                    f"({normal_ratio*100:.1f}% accuracy)."
                ),
            }
        )

        # ---------------------------------------------------------------------
        # SCENARIO 5: Run detection on labelled attack samples & verify classification
        # ---------------------------------------------------------------------
        st, det_atk = http_json(
            "POST",
            "/api/detection/run",
            {"dataset_name": "flow_attack_sample.csv", "classifier": "Random Forest"},
        )
        assert st == 200 and det_atk["ok"]
        ra = det_atk["result"]
        atk_ratio = ra["malicious_count"] / max(1, ra["total_records"])
        assert atk_ratio >= 0.85, f"Expected high attack recall on attack sample, got {atk_ratio}"
        results.append(
            {
                "scenario": 5,
                "name": "Run detection on labelled attack samples",
                "status": "PASS",
                "details": (
                    f"Evaluated {ra['total_records']} attack flows: {ra['malicious_count']} flagged Malicious "
                    f"({atk_ratio*100:.1f}% threat accuracy). Breakdown: {ra['attack_breakdown']}."
                ),
            }
        )

        # ---------------------------------------------------------------------
        # SCENARIO 8: Check whether alerts are saved in the SQLite database
        # ---------------------------------------------------------------------
        st, all_alerts = http_json("GET", "/api/alerts?limit=100")
        assert st == 200 and all_alerts["ok"] and all_alerts["count"] >= 2
        modes_seen = {a["source_mode"] for a in all_alerts["alerts"]}
        assert "LIVE" in modes_seen and "DATASET" in modes_seen
        results.append(
            {
                "scenario": 8,
                "name": "Verify security alerts persisted in SQLite database",
                "status": "PASS",
                "details": f"Verified {all_alerts['count']} persisted SQLite alerts spanning modes {sorted(modes_seen)}.",
            }
        )

        # ---------------------------------------------------------------------
        # SCENARIO 9: Export detection logs and verify the CSV file
        # ---------------------------------------------------------------------
        with urllib.request.urlopen(f"{BASE_URL}/api/logs/export", timeout=20.0) as resp:
            csv_text = resp.read().decode("utf-8")
            assert resp.status == 200
        reader = list(csv.DictReader(io.StringIO(csv_text)))
        assert len(reader) >= 300, f"Expected >= 300 exported log rows, got {len(reader)}"
        required_csv_cols = {"id", "timestamp", "source_mode", "src_ip", "dst_ip", "protocol", "classification", "severity"}
        assert required_csv_cols.issubset(set(reader[0].keys()))
        results.append(
            {
                "scenario": 9,
                "name": "Export detection logs & verify CSV integrity",
                "status": "PASS",
                "details": f"Exported valid CSV containing {len(reader)} rows and {len(reader[0].keys())} columns.",
            }
        )

        # Record pre-restart counts for Scenario 10
        _, pre_ov = http_json("GET", "/api/overview")
        pre_total_packets = pre_ov["summary"]["total_packets"]
        pre_total_alerts = pre_ov["summary"]["total_alerts"]

    finally:
        stop_server_process(proc)

    # -------------------------------------------------------------------------
    # SCENARIO 10: Restart application & confirm saved logs/alerts remain available
    # -------------------------------------------------------------------------
    proc2 = start_server_process()
    try:
        st, post_ov = http_json("GET", "/api/overview")
        assert st == 200 and post_ov["ok"]
        post_total_packets = post_ov["summary"]["total_packets"]
        post_total_alerts = post_ov["summary"]["total_alerts"]
        assert post_total_packets == pre_total_packets and post_total_packets > 0
        assert post_total_alerts == pre_total_alerts and post_total_alerts > 0
        assert post_ov["active_model"]["loaded"] is True
        results.append(
            {
                "scenario": 10,
                "name": "Restart application & confirm SQLite logs/models persist",
                "status": "PASS",
                "details": (
                    f"Cold restart verified: {post_total_packets} logs, {post_total_alerts} alerts, "
                    f"and trained {post_ov['active_model']['model_name']} model restored intact."
                ),
            }
        )
    finally:
        stop_server_process(proc2)

    # Remove temporary E2E database and temporary uploaded CSV so workspace stays clean
    for _ in range(10):
        locked = False
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(TEST_DB_ABS) + suffix)
            try:
                p.unlink(missing_ok=True)
            except PermissionError:
                locked = True
        if not locked:
            break
        time.sleep(0.3)
    (ROOT_DIR / "data" / "uploads" / "e2e_uploaded_flow.csv").unlink(missing_ok=True)

    results_sorted = sorted(results, key=lambda r: r["scenario"])
    print("\n" + "=" * 74)
    print("  ALL 10 END-TO-END VERIFICATION SCENARIOS PASSED SUCCESSFULLY")
    print("=" * 74)
    for r in results_sorted:
        print(f"  [Scenario {r['scenario']:2d}] {r['status']} — {r['name']}")
        print(f"                {r['details']}")
    return {"all_passed": True, "scenarios": results_sorted}


if __name__ == "__main__":
    report = run_all_scenarios()
    out_file = ROOT_DIR / "logs" / "e2e_test_report.json"
    out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
