# SentinelAI — AI-Based Network Intrusion Detection System (NIDS)

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Backend-Flask%203.1-000000?logo=flask)](https://flask.palletsprojects.com/)
[![Scikit-Learn](https://img.shields.io/badge/ML-Scikit--Learn%20%7C%20XGBoost-F7931E?logo=scikitlearn&logoColor=white)](https://scikit-learn.org/)
[![Scapy](https://img.shields.io/badge/Packet%20Capture-Scapy%20%2B%20Npcap-0ea5e9)](https://scapy.net/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

An intelligent, hybrid **AI-Based Network Intrusion Detection System (NIDS)** designed as a complete academic minor project. **SentinelAI NIDS** combines **passive real-time packet sniffing (Scapy + Npcap)**, **stateful sliding-window behavioral traffic analysis**, **supervised multi-class Machine Learning (Random Forest, XGBoost, Decision Tree)**, and **unsupervised anomaly detection (Isolation Forest)** inside a modern **Flask + Bootstrap 5 + Plotly** cybersecurity SOC dashboard backed by **SQLite WAL persistence**.

> **Safety & Ethics Notice:** All packet capture in this system is strictly **passive and read-only**. It never modifies firewall rules, drops packets, or transmits traffic to external hosts. Built-in live traffic verification runs exclusively over isolated localhost loopback (`127.0.0.1`).

---

## Live Dashboard Preview & Architecture

### SOC Dashboard Overview
![SentinelAI NIDS Dashboard Overview](docs/screenshots/dashboard_overview.png)

### System Architecture
![SentinelAI NIDS Architecture](docs/architecture.svg)

```mermaid
flowchart LR
    subgraph Sources["Traffic & Data Sources"]
        A["Live Network Adapter + Npcap Loopback"]
        B["Benchmark & Uploaded CSVs (NSL-KDD / CIC-IDS / Flow)"]
    end

    subgraph Engine["Hybrid Detection & ML Pipeline"]
        C["Scapy Packet Parser & 20-Feature FlowTracker"]
        D["Behavioral Sliding-Window Rules (PortScan, DoS, DDoS, BruteForce)"]
        E["Pre-Split Preprocessor (Imputer + StandardScaler + OneHot)"]
        F["Supervised Classifiers (Random Forest / XGBoost / Decision Tree)"]
        G["Unsupervised Anomaly Engine (Isolation Forest)"]
    end

    subgraph StorageUI["Persistence & SOC Web Interface"]
        H[("SQLite WAL Database (alerts, packet_logs, model_runs)")]
        I["Flask REST API + Bootstrap 5 / Plotly SOC Dashboard"]
    end

    A --> C
    C --> D
    C --> F
    C --> G
    B --> E
    E --> F
    E --> G
    D --> H
    F --> H
    G --> H
    H --> I
```

---

## Open-Source Foundation & Attribution

Rather than reinventing boilerplate from scratch, this project inspected existing MIT-licensed open-source NIDS repositories, selected the strongest complementary foundations, fixed their architectural gaps, and unified them into a cross-platform Windows/Linux system:

1. **[Priyanshu-Ku/NIDS-ML](https://github.com/Priyanshu-Ku/NIDS-ML)** *(MIT License, Copyright (c) 2025 Priyanshu Kumar)* — Provided the conceptual foundation for multi-model ML training and Scapy real-time detection structure. We completed its unfinished real-time flow feature vector (`create_feature_vector`) and intrusion logging (`log_intrusion`), eliminated data leakage via strict pre-split scaling/encoding, added Isolation Forest anomaly scoring, and replaced its Streamlit script with a full multi-view Flask SOC web application.
2. **[jalibsyeed/ARGUS](https://github.com/jalibsyeed/ARGUS)** *(MIT License, Copyright (c) 2026 Jalib Syed)* — Provided clean packet parsing, sliding-window SYN scan/flood heuristics, and SQLite alert storage concepts. We replaced its Linux-only `journalctl` SSH log watcher with cross-platform network-flow brute-force detection that runs natively on **Windows 11 + Npcap**, added multi-source DDoS and malformed TCP flag detection, upgraded SQLite to concurrent WAL mode, and added interactive Start/Stop monitoring, dataset upload, and CSV/Report exports.

Full license texts and attributions are preserved in [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## Key Capabilities

| Module | Features Implemented |
|---|---|
| **1. Dashboard Overview** | Real-time KPIs (Total Analyzed with `LIVE` vs `DATASET` split, Normal Traffic, Suspicious Traffic, Detected Attacks, Active ML Engine), Traffic Activity timeline, Top Attack Categories donut chart, Recent Alerts, and Top Suspicious Source IPs. |
| **2. Live Network Monitor** | Start / Stop Scapy `AsyncSniffer` controls, automatic active adapter + Npcap Loopback binding, BPF capture filter support, live packet feed, and a safe **127.0.0.1 Localhost Simulator** (Normal HTTP, Port Scan, Auth Burst, UDP Flood). |
| **3. Intrusion & ML Lab** | Upload `.csv`/`.txt` datasets (`CIC-IDS2017`, `NSL-KDD`, `UNSW-NB15`, or `20-Feature Flow`), automatic schema detection & `inf`/`NaN` cleaning telemetry, live **Train Model** button, and **Run Detection** batch inference with ground-truth accuracy verification. |
| **4. Security Alerts** | Real-time toast banners when live attacks occur, filterable by Severity (`CRITICAL`, `HIGH`, `MEDIUM`), Mode (`LIVE` vs `DATASET`), and IP/keyword. |
| **5. Analytics & Metrics** | Interactive Plotly charts for Protocol Distribution, Normal vs Malicious ratio, Multi-Model Comparison (`Random Forest` vs `XGBoost` vs `Decision Tree`), Test-Set Confusion Matrix, and Top Predictive Feature Importances. |
| **6. Audit Logs & Export** | Searchable persistent SQLite history with Date range, IP, and Attack class filters + one-click **CSV Export** and **Security Report Export** (`.md` / `.json`). |

---

## Machine Learning Pipeline & Genuine Evaluation Results

All supervised models follow strict **pre-split featurization**: datasets are stratified-split (`80%` train / `20%` held-out test) **before** fitting `SimpleImputer`, `StandardScaler`, and `OneHotEncoder` inside a `ColumnTransformer`. Simultaneously, an unsupervised **Isolation Forest** is fitted exclusively on `Normal` training flows to flag anomalous outliers.

### Verified Held-Out Test Set Performance

| Pipeline / Dataset | Classifier | Train / Test Rows | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
|---|---|---:|---:|---:|---:|---:|---:|
| **NSL-KDD Benchmark** (`nsl_kdd_benchmark.csv`) | **Random Forest** | 4,656 / 1,164 | **99.23%** | **99.05%** | **99.23%** | **99.13%** | **99.99%** |
| **NSL-KDD Benchmark** (`nsl_kdd_benchmark.csv`) | XGBoost | 4,656 / 1,164 | 99.05% | 98.96% | 99.05% | 99.00% | 99.98% |
| **NSL-KDD Benchmark** (`nsl_kdd_benchmark.csv`) | Decision Tree | 4,656 / 1,164 | 97.94% | 97.76% | 97.94% | 97.85% | 98.60% |
| **20-Feature Network Flow** (`cic_flow_training.csv`) | **Random Forest** | 3,320 / 830 | **99.40%** | **99.42%** | **99.40%** | **99.40%** | **99.97%** |
| **20-Feature Network Flow** (`cic_flow_training.csv`) | XGBoost | 3,320 / 830 | 99.76% | 99.76% | 99.76% | 99.76% | 99.99% |
| **20-Feature Network Flow** (`cic_flow_training.csv`) | Decision Tree | 3,320 / 830 | 98.92% | 98.92% | 98.92% | 98.92% | 99.21% |

### Saved Evaluation Plots

| Confusion Matrix (NSL-KDD) | Multi-Model Comparison (Flow) | Top Predictive Features (Flow) |
|---|---|---|
| ![Confusion Matrix NSL-KDD](models/plots/confusion_matrix_nsl_kdd.png) | ![Model Comparison Flow](models/plots/model_comparison_flow.png) | ![Feature Importance Flow](models/plots/feature_importance_flow.png) |

---

## Project Folder Structure

```text
AI-Based-Network-Intrusion-Detection-System/
├── app/
│   ├── __init__.py                 # Flask app factory & extension wiring
│   ├── routes.py                   # REST API endpoints, validation, CSV & report exports
│   ├── static/
│   │   ├── css/dashboard.css       # Dark cyber-SOC responsive theme
│   │   └── js/dashboard.js         # Live polling, Plotly charts, ML & log controls
│   └── templates/
│       └── index.html              # 6-section Bootstrap 5 SOC interface
├── src/
│   ├── capture/
│   │   ├── packet_parser.py        # Scapy IPv4/IPv6/TCP/UDP/ICMP/ARP header parser
│   │   ├── flow_tracker.py         # Real-time 5-tuple & 20-feature flow aggregator
│   │   └── sniffer.py              # Thread-safe Scapy AsyncSniffer Start/Stop manager
│   ├── detection/
│   │   ├── behavioral_rules.py     # Sliding-window PortScan, DoS, DDoS, BruteForce, Flag rules
│   │   └── engine.py               # Hybrid orchestrator fusing Rules + ML + Isolation Forest
│   ├── ml/
│   │   ├── preprocessor.py         # Multi-schema detector & leakage-free ColumnTransformer
│   │   ├── trainer.py              # RF / DT / XGBoost + Isolation Forest trainer & plot exporter
│   │   └── predictor.py            # Live single-flow & batch CSV inference engine
│   └── database/
│       ├── schema.sql              # SQLite schema (alerts, packet_logs, model_runs, detection_runs)
│       └── db_manager.py           # Context-managed WAL SQLite persistence & CSV exporter
├── scripts/
│   ├── prepare_datasets.py         # Downloads NSL-KDD & builds 20-feature flow CSVs
│   ├── train_models.py             # CLI script to train & evaluate all ML bundles
│   ├── simulate_traffic.py         # Safe 127.0.0.1 loopback test traffic generator
│   └── run_e2e_tests.py            # Automated 10-scenario end-to-end verification suite
├── data/datasets/                  # Ready-to-run NSL-KDD & Flow training/test CSV files
├── models/                         # Persisted .joblib ML bundles, JSON metrics, and PNG plots
├── docs/                           # Architecture diagram & working application screenshots
├── config.py                       # Centralized environment-configurable settings
├── run.py                          # Main web server entrypoint
├── requirements.txt                # Pinned Python package dependencies
├── .env.example                    # Sample configuration template
├── TESTING.md                      # Detailed verification report for all 10 test scenarios
├── THIRD_PARTY_NOTICES.md          # Open-source attributions & dataset citations
└── LICENSE                         # MIT License
```

---

## Installation & Execution (Windows 10/11 & Linux)

### Prerequisites
1. **Python 3.10+**
2. **Npcap** (on Windows, for live Scapy packet capture): Install from [https://npcap.com/](https://npcap.com/) with *"Install Npcap in WinPcap API-compatible Mode"* and *"Support loopback traffic"* enabled. *(Wireshark installs Npcap automatically).*

### Quick Start (Windows PowerShell)

```powershell
# 1. Clone the repository
git clone https://github.com/mjmujeeb/AI-Based-Network-Intrusion-Detection-System.git
cd AI-Based-Network-Intrusion-Detection-System

# 2. Create and use a local virtual environment
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

# 3. (Optional) Re-build datasets and re-train ML models from CLI
.\.venv\Scripts\python.exe scripts\prepare_datasets.py
.\.venv\Scripts\python.exe scripts\train_models.py

# 4. Start the SentinelAI NIDS Web Application
.\.venv\Scripts\python.exe run.py
```

Then open **`http://127.0.0.1:5000`** in your browser!

---

## Running the 10-Scenario End-to-End Test Suite

To verify live packet capture, controlled localhost port-scan detection, dataset upload/cleaning, ML training, normal vs. attack classification, SQLite persistence, CSV export, and cold-restart recovery automatically:

```powershell
.\.venv\Scripts\python.exe scripts\run_e2e_tests.py
```

See [TESTING.md](TESTING.md) for the complete verification matrix and step-by-step college viva demonstration guide.

---

## License

Released under the **MIT License**. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full details.
