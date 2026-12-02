# End-to-End Testing & Verification Documentation

**Project:** SentinelAI — AI-Based Network Intrusion Detection System (NIDS)  
**Platform Tested:** Windows 11 (64-bit), Python 3.14, Scapy 2.8 + Npcap (Active Interface + Loopback), Flask 3.1, SQLite WAL, Scikit-Learn 1.9, XGBoost 3.4

---

## 1. Automated End-to-End Test Runner

An automated integration suite (`scripts/run_e2e_tests.py`) launches a real Flask server process, interacts with every HTTP API endpoint, starts and stops real Scapy/Npcap packet sniffing, injects isolated localhost (`127.0.0.1`) loopback traffic, uploads dirty CSV datasets, trains ML + Isolation Forest pipelines, exports CSV logs, and performs a full cold process stop-and-restart verification.

Run all 10 scenarios anytime with:

```powershell
.\.venv\Scripts\python.exe scripts\run_e2e_tests.py
```

---

## 2. Verification Matrix (All 10 Mandatory Scenarios)

| # | Scenario | Method / Endpoint Tested | Expected Behavior | Result |
|---|---|---|---|---|
| **1** | **Start network monitoring & verify packet capture** | `POST /api/monitoring/start` + `GET /api/live/packets` | Scapy `AsyncSniffer` binds to active interface + Npcap Loopback; live TCP/IP packets are parsed and stored in SQLite (`source_mode='LIVE'`). | **PASS** |
| **2** | **Upload supported dataset & verify preprocessing** | `POST /api/datasets/upload` (`multipart/form-data`) | Detects schema (`FLOW`, `NSL_KDD`, `CIC_IDS`, `TABULAR`), strips whitespace headers, cleans `inf`/`-inf` and `NaN` values, and returns class distribution + 5-row preview. | **PASS** |
| **3** | **Train ML model & verify evaluation metrics** | `POST /api/model/train` + `GET /api/model/metrics` | Splits train/test **before** fitting `StandardScaler` & `OneHotEncoder` (zero data leakage); trains Random Forest, Decision Tree, XGBoost, and Isolation Forest; computes real Accuracy, Precision, Recall, F1-score, ROC-AUC, and Confusion Matrix; saves `.joblib` + `.png` plots. | **PASS** |
| **4** | **Run detection on normal traffic sample** | `POST /api/detection/run` (`flow_normal_sample.csv` / `nsl_kdd_normal_sample.csv`) | Batch inference classifies normal traffic flows accurately as `Normal` with confidence and Isolation Forest decision scores. | **PASS** |
| **5** | **Run detection on labelled attack samples** | `POST /api/detection/run` (`flow_attack_sample.csv` / `nsl_kdd_attack_sample.csv`) | Classifies `PortScan`, `DoS`, `DDoS`, `BruteForce`, and `Suspicious` samples with high threat accuracy and ground-truth verification summary. | **PASS** |
| **6** | **Controlled port-scan test in isolated local environment** | `POST /api/demo/local-traffic` (`mode="portscan"`, `127.0.0.1` only) | Probes 14 closed ephemeral ports (`39100–39113`) strictly on `127.0.0.1` loopback; Scapy captures SYN packets and `BehavioralRuleAnalyzer` + `HybridIntrusionEngine` immediately emit a `LIVE` `PortScan` alert. | **PASS** |
| **7** | **Stop monitoring & verify packet capture stops** | `POST /api/monitoring/stop` | Joins all `AsyncSniffer` threads (`is_running=False`); subsequent loopback traffic does **not** increment `session_captured_packets`. | **PASS** |
| **8** | **Verify alerts are saved in SQLite database** | `GET /api/alerts` + `alerts` SQLite table | Both `LIVE` and `DATASET` alerts are persisted in `alerts` with timestamp, IPs, ports, attack type, detection method, confidence, and severity. | **PASS** |
| **9** | **Export detection logs & verify CSV file** | `GET /api/logs/export` | Streams RFC-compliant CSV with full schema (`id, timestamp, source_mode, src_ip, dst_ip, src_port, dst_port, protocol, packet_length, tcp_flags, classification, is_malicious, confidence, anomaly_score, severity, details`). | **PASS** |
| **10** | **Restart application & confirm saved logs remain available** | Full server process termination + cold restart | On fresh startup, `DatabaseManager` and `NIDSPredictor` reload existing SQLite `packet_logs`, `alerts`, `model_runs`, and `.joblib` bundles with zero data loss. | **PASS** |

---

## 3. Issues Discovered & Fixed During Testing

1. **Windows SQLite File Handle Release (`PermissionError: [WinError 32]`)**:
   - *Finding*: Python's standard `with sqlite3.connect(...) as conn:` commits/rolls back transactions on context exit without closing the underlying OS file descriptor, causing Windows file locks immediately after process shutdown.
   - *Fix*: Wrapped `DatabaseManager._connect()` in `@contextlib.contextmanager` with explicit `try ... finally: conn.close()`, ensuring deterministic descriptor cleanup after every query/insert.
2. **Self-Polling Loopback Clutter During Live Capture**:
   - *Finding*: Browser AJAX polling to `127.0.0.1:5000/api/overview` every 3 seconds generated loopback TCP packets that cluttered the live packet table when capturing on `Npcap Loopback Adapter`.
   - *Fix*: Added a loopback dashboard-port filter in `PacketSnifferManager._on_raw_packet` so internal UI polling traffic on the configured Flask port is ignored while all genuine LAN/WAN and controlled localhost test ports are captured cleanly.
3. **Port-Number Overfitting Prevention in Flow Dataset**:
   - *Finding*: Initial flow synthesis separated `Normal` and `BruteForce`/`PortScan` port pools too cleanly, risking false positives on legitimate admin SSH (`22`), SMB (`445`), or RDP (`3389`) traffic.
   - *Fix*: Included legitimate administrative sessions and high-throughput file transfers inside `Normal` training flows so classifiers learn multi-feature behavioral signatures (packet rate, flag ratios, IAT, unique port fan-out) rather than single port numbers.

---

## 4. Manual Step-by-Step College Viva / Demonstration Guide

1. **Launch the Application**:
   ```powershell
   .\.venv\Scripts\python.exe run.py
   ```
   Open `http://127.0.0.1:5000` in your browser.
2. **Live Monitoring Demo**:
   - Navigate to **Live Network Monitor** and click **Start Monitoring**.
   - Browse any website or click **Normal HTTP Traffic** to watch live TCP/UDP packets stream in as `Normal`.
   - Click **Controlled Port Scan** (`127.0.0.1` safe loopback) — observe an instant `PortScan` security alert banner and red/amber threat badges in the stream!
   - Click **Controlled Auth Burst** or **Controlled UDP Flood** to demonstrate `BruteForce` and `DoS` live detections.
   - Click **Stop Monitoring** and verify the status pill turns to `MONITORING: STOPPED`.
3. **Offline Dataset & ML Lab Demo**:
   - Navigate to **Intrusion & ML Lab**.
   - Upload any `.csv` dataset (e.g., `data/datasets/flow_attack_sample.csv`) and inspect the **Preprocessing Inspection** card.
   - Select `nsl_kdd_benchmark.csv` or `cic_flow_training.csv` and click **Train Model** to demonstrate live training & test-set evaluation.
   - Select `flow_normal_sample.csv` and click **Run Detection on Dataset** (confirm ~99%+ Normal).
   - Select `flow_attack_sample.csv` and click **Run Detection on Dataset** (confirm multi-class `DoS`, `DDoS`, `PortScan`, `BruteForce`, `Suspicious` detection).
4. **Analytics, Alerts & Audit Export**:
   - Open **Security Alerts** to filter `LIVE` vs `DATASET` alerts by severity or IP.
   - Open **Analytics & Metrics** to inspect interactive Plotly Confusion Matrices, Classifier Comparisons, Protocol Distributions, and Feature Importances for both `FLOW` and `NSL_KDD` pipelines.
   - Open **Logs & Export** to search by IP/date/attack class and click **Export Filtered Logs to CSV** or **Export Report**.
