"""
Central Configuration Module for SentinelAI NIDS
(AI-Based Network Intrusion Detection System)

Adapted and extended from MIT-licensed foundations:
- Priyanshu-Ku/NIDS-ML (src/config.py)
- jalibsyeed/ARGUS (config.py)
"""

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

# Directory structure
DATA_DIR = BASE_DIR / "data"
DATASETS_DIR = DATA_DIR / "datasets"
UPLOADS_DIR = DATA_DIR / "uploads"
MODELS_DIR = BASE_DIR / "models"
PLOTS_DIR = MODELS_DIR / "plots"
LOGS_DIR = BASE_DIR / "logs"
DOCS_DIR = BASE_DIR / "docs"

for _dir in (DATA_DIR, DATASETS_DIR, UPLOADS_DIR, MODELS_DIR, PLOTS_DIR, LOGS_DIR, DOCS_DIR):
    _dir.mkdir(parents=True, exist_ok=True)

# Keep placeholder files so empty runtime folders stay tracked cleanly
for _keep in (UPLOADS_DIR / ".gitkeep", LOGS_DIR / ".gitkeep"):
    if not _keep.exists():
        _keep.write_text("", encoding="utf-8")

# Server settings
HOST = os.getenv("NIDS_HOST", "127.0.0.1")
PORT = int(os.getenv("NIDS_PORT", "5000"))
DEBUG = os.getenv("NIDS_DEBUG", "false").lower() in ("1", "true", "yes")

# Database path
DB_REL_PATH = os.getenv("NIDS_DB_PATH", "data/nids_runtime.db")
DATABASE_PATH = (BASE_DIR / DB_REL_PATH).resolve()
SCHEMA_PATH = BASE_DIR / "src" / "database" / "schema.sql"

# Capture configuration (passive read-only packet sniffing; never blocks traffic)
CAPTURE_INTERFACE = os.getenv("NIDS_INTERFACE", "").strip() or None
CAPTURE_BPF_FILTER = os.getenv("NIDS_BPF_FILTER", "ip").strip() or None
MAX_PACKET_BUFFER = 500
FLOW_TIMEOUT_SEC = 15.0
FLOW_ML_EVAL_PACKET_INTERVAL = 6  # Run ML flow inference every N packets in an active flow

# Sliding-window behavioral detection thresholds
PORT_SCAN_WINDOW_SEC = float(os.getenv("NIDS_PORT_SCAN_WINDOW_SEC", "10"))
PORT_SCAN_PORT_THRESHOLD = int(os.getenv("NIDS_PORT_SCAN_PORT_THRESHOLD", "8"))

DOS_WINDOW_SEC = float(os.getenv("NIDS_DOS_WINDOW_SEC", "5"))
DOS_PACKET_THRESHOLD = int(os.getenv("NIDS_DOS_PACKET_THRESHOLD", "60"))

DDOS_WINDOW_SEC = float(os.getenv("NIDS_DDOS_WINDOW_SEC", "5"))
DDOS_TOTAL_PKT_THRESHOLD = int(os.getenv("NIDS_DDOS_TOTAL_PKT_THRESHOLD", "100"))
DDOS_UNIQUE_SRC_THRESHOLD = int(os.getenv("NIDS_DDOS_UNIQUE_SRC_THRESHOLD", "4"))

BRUTE_FORCE_WINDOW_SEC = float(os.getenv("NIDS_BRUTE_FORCE_WINDOW_SEC", "15"))
BRUTE_FORCE_ATTEMPT_THRESHOLD = int(os.getenv("NIDS_BRUTE_FORCE_ATTEMPT_THRESHOLD", "8"))
AUTH_SENSITIVE_PORTS = {21, 22, 23, 25, 110, 143, 445, 1433, 3306, 3389, 5432, 5900, 8080, 8443}
SUSPICIOUS_PORTS = {4444, 1337, 31337, 6667, 6697, 5555, 9001, 2323}

ALERT_COOLDOWN_SEC = float(os.getenv("NIDS_ALERT_COOLDOWN_SEC", "8"))

# Machine Learning settings
DEFAULT_CLASSIFIER = os.getenv("NIDS_DEFAULT_CLASSIFIER", "Random Forest")
ML_CONFIDENCE_THRESHOLD = float(os.getenv("NIDS_ML_CONFIDENCE_THRESHOLD", "0.65"))
ISOLATION_CONTAMINATION = float(os.getenv("NIDS_ISOLATION_CONTAMINATION", "0.08"))
RANDOM_STATE = 42
TEST_SIZE = 0.20
MAX_UPLOAD_SIZE_MB = 64

# Canonical 20 Flow Features shared between Live Scapy Flow Tracker and Flow ML Model
LIVE_FLOW_FEATURES = [
    "protocol_num",
    "dst_port",
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "pkt_len_min",
    "pkt_len_max",
    "pkt_len_mean",
    "pkt_len_std",
    "flow_bytes_per_sec",
    "flow_pkts_per_sec",
    "flow_iat_mean",
    "syn_flag_count",
    "ack_flag_count",
    "rst_flag_count",
    "fin_flag_count",
    "psh_flag_count",
    "unique_dst_ports_window",
]

# Standard NSL-KDD 41 feature names + label + difficulty_level
NSL_KDD_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate", "label", "difficulty_level"
]

# Mapping of granular NSL-KDD / CIC-IDS2017 attack names to canonical NIDS attack categories
ATTACK_CATEGORY_MAP = {
    # Normal / Benign
    "normal": "Normal",
    "benign": "Normal",
    "0": "Normal",
    # Port Scanning / Reconnaissance (Probe)
    "portsweep": "PortScan",
    "nmap": "PortScan",
    "satan": "PortScan",
    "ipsweep": "PortScan",
    "mscan": "PortScan",
    "saint": "PortScan",
    "portscan": "PortScan",
    "port_scan": "PortScan",
    "probe": "PortScan",
    "reconnaissance": "PortScan",
    # DoS
    "neptune": "DoS",
    "smurf": "DoS",
    "back": "DoS",
    "teardrop": "DoS",
    "pod": "DoS",
    "land": "DoS",
    "apache2": "DoS",
    "udpstorm": "DoS",
    "processtable": "DoS",
    "worm": "DoS",
    "mailbomb": "DoS",
    "dos": "DoS",
    "dos hulk": "DoS",
    "dos goldeneye": "DoS",
    "dos slowloris": "DoS",
    "dos slowhttptest": "DoS",
    "syn_flood": "DoS",
    # DDoS
    "ddos": "DDoS",
    # Brute Force / R2L
    "guess_passwd": "BruteForce",
    "ftp_write": "BruteForce",
    "imap": "BruteForce",
    "phf": "BruteForce",
    "multihop": "BruteForce",
    "warezmaster": "BruteForce",
    "warezclient": "BruteForce",
    "spy": "BruteForce",
    "xlock": "BruteForce",
    "xsnoop": "BruteForce",
    "snmpguess": "BruteForce",
    "snmpgetattack": "BruteForce",
    "httptunnel": "BruteForce",
    "sendmail": "BruteForce",
    "named": "BruteForce",
    "ftp-patator": "BruteForce",
    "ssh-patator": "BruteForce",
    "web attack – brute force": "BruteForce",
    "web attack - brute force": "BruteForce",
    "bruteforce": "BruteForce",
    "brute_force": "BruteForce",
    # Suspicious / Exploits / U2R / Bot / Web Attacks
    "buffer_overflow": "Suspicious",
    "loadmodule": "Suspicious",
    "perl": "Suspicious",
    "rootkit": "Suspicious",
    "sqlattack": "Suspicious",
    "xterm": "Suspicious",
    "ps": "Suspicious",
    "bot": "Suspicious",
    "infiltration": "Suspicious",
    "heartbleed": "Suspicious",
    "web attack – xss": "Suspicious",
    "web attack - xss": "Suspicious",
    "web attack – sql injection": "Suspicious",
    "web attack - sql injection": "Suspicious",
    "suspicious": "Suspicious",
    "anomaly": "Anomaly",
}

SEVERITY_BY_CATEGORY = {
    "Normal": "INFO",
    "PortScan": "MEDIUM",
    "Suspicious": "MEDIUM",
    "Anomaly": "MEDIUM",
    "BruteForce": "HIGH",
    "DoS": "HIGH",
    "DDoS": "CRITICAL",
}

LOG_LEVEL = os.getenv("NIDS_LOG_LEVEL", "INFO").upper()
