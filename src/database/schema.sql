-- ============================================================================
-- SentinelAI NIDS — SQLite Schema
-- Adapted and expanded from MIT-licensed ARGUS (database/schema.sql)
-- ============================================================================

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_mode TEXT NOT NULL DEFAULT 'LIVE', -- 'LIVE' or 'DATASET'
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT,
    attack_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL,
    anomaly_score REAL,
    detection_method TEXT NOT NULL, -- 'ML_CLASSIFIER', 'ISOLATION_FOREST', 'BEHAVIORAL_RULE', 'HYBRID'
    packet_count INTEGER DEFAULT 1,
    description TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_attack_type ON alerts(attack_type);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

CREATE TABLE IF NOT EXISTS packet_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_mode TEXT NOT NULL DEFAULT 'LIVE', -- 'LIVE' or 'DATASET'
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT,
    packet_length INTEGER DEFAULT 0,
    tcp_flags TEXT,
    classification TEXT NOT NULL DEFAULT 'Normal', -- 'Normal', 'PortScan', 'DoS', 'DDoS', 'BruteForce', 'Suspicious', 'Anomaly'
    is_malicious INTEGER NOT NULL DEFAULT 0,
    confidence REAL,
    anomaly_score REAL,
    severity TEXT DEFAULT 'INFO',
    details TEXT
);

CREATE INDEX IF NOT EXISTS idx_packet_logs_timestamp ON packet_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_packet_logs_classification ON packet_logs(classification);
CREATE INDEX IF NOT EXISTS idx_packet_logs_src_ip ON packet_logs(src_ip);

CREATE TABLE IF NOT EXISTS model_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trained_at TEXT NOT NULL,
    dataset_name TEXT NOT NULL,
    schema_type TEXT NOT NULL,
    model_name TEXT NOT NULL,
    num_train_rows INTEGER NOT NULL,
    num_test_rows INTEGER NOT NULL,
    num_features INTEGER NOT NULL,
    accuracy REAL NOT NULL,
    precision_score REAL NOT NULL,
    recall_score REAL NOT NULL,
    f1_score REAL NOT NULL,
    roc_auc REAL,
    metrics_json TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS detection_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    executed_at TEXT NOT NULL,
    dataset_name TEXT NOT NULL,
    model_used TEXT NOT NULL,
    total_records INTEGER NOT NULL,
    normal_count INTEGER NOT NULL,
    suspicious_count INTEGER NOT NULL,
    malicious_count INTEGER NOT NULL,
    attack_breakdown_json TEXT NOT NULL
);
