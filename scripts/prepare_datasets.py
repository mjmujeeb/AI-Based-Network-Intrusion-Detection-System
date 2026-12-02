"""
Dataset Preparation Script for SentinelAI NIDS.

1. Downloads real public NSL-KDD benchmark data (University of New Brunswick / defcom17 mirror)
   and prepares clean headered CSV datasets for training and normal/attack verification:
   - data/datasets/nsl_kdd_benchmark.csv
   - data/datasets/nsl_kdd_normal_sample.csv
   - data/datasets/nsl_kdd_attack_sample.csv

2. Prepares the 20-feature Network Flow dataset aligned with Scapy's live FlowTracker
   (covering Normal, PortScan, DoS, DDoS, BruteForce, and Suspicious traffic flows with realistic
   protocol variance and overlap) so live packet flows can be scored by the FLOW ML pipeline:
   - data/datasets/cic_flow_training.csv
   - data/datasets/flow_normal_sample.csv
   - data/datasets/flow_attack_sample.csv
"""

import sys
import urllib.request
from pathlib import Path

import numpy as np
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import config
from src.ml.preprocessor import canonicalize_label

NSL_TRAIN_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B_20Percent.txt"
NSL_TEST_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt"


def prepare_nsl_kdd() -> None:
    print("[1/2] Fetching public NSL-KDD benchmark dataset...")
    raw_train_path = config.DATASETS_DIR / "_kdd_train_raw.txt"
    raw_test_path = config.DATASETS_DIR / "_kdd_test_raw.txt"

    urllib.request.urlretrieve(NSL_TRAIN_URL, raw_train_path)
    urllib.request.urlretrieve(NSL_TEST_URL, raw_test_path)

    df_train = pd.read_csv(raw_train_path, names=config.NSL_KDD_COLUMNS, low_memory=False)
    df_test = pd.read_csv(raw_test_path, names=config.NSL_KDD_COLUMNS, low_memory=False)

    # Drop difficulty_level helper column
    df_train = df_train.drop(columns=["difficulty_level"])
    df_test = df_test.drop(columns=["difficulty_level"])

    # Stratified sample of 6,000 rows from real NSL-KDD train set for fast interactive training + repo size
    df_train["canonical"] = df_train["label"].apply(canonicalize_label)
    parts = []
    rng = np.random.default_rng(42)
    for cls, grp in df_train.groupby("canonical"):
        take = min(len(grp), 2400 if cls == "Normal" else 1600)
        idx = rng.choice(grp.index.to_numpy(), size=take, replace=False)
        parts.append(df_train.loc[idx].drop(columns=["canonical"]))

    benchmark_df = pd.concat(parts, ignore_index=True).sample(frac=1.0, random_state=42).reset_index(drop=True)
    out_bench = config.DATASETS_DIR / "nsl_kdd_benchmark.csv"
    benchmark_df.to_csv(out_bench, index=False)
    print(f"  -> Saved real NSL-KDD training benchmark: {out_bench.name} ({len(benchmark_df)} rows)")

    # Real held-out test samples from KDDTest+
    df_test["canonical"] = df_test["label"].apply(canonicalize_label)
    normal_test = (
        df_test[df_test["canonical"] == "Normal"]
        .drop(columns=["canonical"])
        .sample(n=200, random_state=42)
        .reset_index(drop=True)
    )
    attack_test = (
        df_test[df_test["canonical"] != "Normal"]
        .drop(columns=["canonical"])
        .sample(n=200, random_state=42)
        .reset_index(drop=True)
    )

    normal_out = config.DATASETS_DIR / "nsl_kdd_normal_sample.csv"
    attack_out = config.DATASETS_DIR / "nsl_kdd_attack_sample.csv"
    normal_test.to_csv(normal_out, index=False)
    attack_test.to_csv(attack_out, index=False)
    print(f"  -> Saved real NSL-KDD normal sample: {normal_out.name} ({len(normal_test)} rows)")
    print(f"  -> Saved real NSL-KDD attack sample: {attack_out.name} ({len(attack_test)} rows)")

    # Clean up temporary raw files
    raw_train_path.unlink(missing_ok=True)
    raw_test_path.unlink(missing_ok=True)


def _generate_flow_cohort(rng: np.random.Generator, label: str, n: int) -> pd.DataFrame:
    """
    Generate CIC-style 20-feature network flow records grounded in packet/flow telemetry
    matching the exact schema computed by `src/capture/flow_tracker.py` on live Scapy traffic.
    Includes realistic variance and boundary noise so classifiers are genuinely tested.
    """
    rows = []
    common_web_ports = [80, 443, 53, 8000, 5000, 8080, 123, 8443]
    auth_ports = [22, 21, 23, 3389, 445, 3306, 5432]
    suspicious_ports = [4444, 1337, 31337, 6667, 5555, 9001]

    for _ in range(n):
        if label == "Normal":
            proto = int(rng.choice([6, 17, 1], p=[0.72, 0.24, 0.04]))
            # Include auth & high ports in legitimate admin/ephemeral traffic to prevent port-only overfitting
            port_pool = common_web_ports + [22, 445, 3389, int(rng.integers(1024, 49151))]
            dst_port = int(rng.choice(port_pool)) if proto != 1 else 0
            dur = float(rng.uniform(0.05, 14.5))
            # Occasional normal file-transfer / streaming bursts overlap with low-rate floods
            is_heavy = rng.random() < 0.14
            fwd_pkts = int(rng.integers(35, 130)) if is_heavy else int(rng.integers(2, 38))
            bwd_pkts = int(max(0, fwd_pkts * rng.uniform(0.25, 1.45))) if proto != 1 else int(rng.integers(1, 6))
            avg_fwd = float(rng.uniform(64, 1050))
            avg_bwd = float(rng.uniform(70, 1380))
            fwd_bytes = fwd_pkts * avg_fwd
            bwd_bytes = bwd_pkts * avg_bwd
            pkt_min = float(rng.uniform(40, 96))
            pkt_max = float(max(pkt_min + 20, rng.uniform(140, 1460)))
            pkt_mean = float((fwd_bytes + bwd_bytes) / max(1, fwd_pkts + bwd_pkts))
            pkt_std = float(rng.uniform(12, 360))
            syn_cnt = int(rng.integers(1, 4)) if proto == 6 else 0
            ack_cnt = int(max(1, (fwd_pkts + bwd_pkts) * rng.uniform(0.45, 0.95))) if proto == 6 else 0
            rst_cnt = int(rng.choice([0, 1, 2], p=[0.82, 0.14, 0.04])) if proto == 6 else 0
            fin_cnt = int(rng.choice([0, 1, 2], p=[0.30, 0.35, 0.35])) if proto == 6 else 0
            psh_cnt = int(max(0, fwd_pkts * rng.uniform(0.10, 0.55))) if proto == 6 else 0
            uniq_ports = int(rng.choice([1, 2, 3, 4, 6, 8], p=[0.45, 0.25, 0.14, 0.09, 0.05, 0.02]))

        elif label == "PortScan":
            proto = int(rng.choice([6, 17], p=[0.88, 0.12]))
            dst_port = int(rng.integers(20, 45000))
            dur = float(rng.uniform(0.002, 2.8))
            fwd_pkts = int(rng.integers(1, 7))
            bwd_pkts = int(rng.choice([0, 1, 2], p=[0.55, 0.35, 0.10]))
            fwd_bytes = float(fwd_pkts * rng.uniform(44, 95))
            bwd_bytes = float(bwd_pkts * rng.uniform(40, 80))
            pkt_min = float(rng.uniform(40, 64))
            pkt_max = float(rng.uniform(52, 130))
            pkt_mean = float((fwd_bytes + bwd_bytes) / max(1, fwd_pkts + bwd_pkts))
            pkt_std = float(rng.uniform(0.0, 28.0))
            syn_cnt = int(max(1, fwd_pkts)) if proto == 6 else 0
            ack_cnt = int(bwd_pkts) if proto == 6 else 0
            rst_cnt = int(rng.integers(0, 3)) if proto == 6 else 0
            fin_cnt = int(rng.choice([0, 1], p=[0.85, 0.15]))
            psh_cnt = 0
            uniq_ports = int(rng.integers(6, 65))

        elif label == "DoS":
            proto = int(rng.choice([6, 17, 1], p=[0.68, 0.22, 0.10]))
            dst_port = int(rng.choice([80, 443, 5000, 8080, 53])) if proto != 1 else 0
            dur = float(rng.uniform(0.20, 6.5))
            fwd_pkts = int(rng.integers(42, 360))
            bwd_pkts = int(rng.integers(0, 22))
            pkt_sz = float(rng.uniform(54, 620))
            fwd_bytes = fwd_pkts * pkt_sz
            bwd_bytes = bwd_pkts * float(rng.uniform(48, 140))
            pkt_min = float(max(40, pkt_sz - 30))
            pkt_max = float(pkt_sz + rng.uniform(10, 180))
            pkt_mean = float((fwd_bytes + bwd_bytes) / max(1, fwd_pkts + bwd_pkts))
            pkt_std = float(rng.uniform(4, 75))
            syn_cnt = int(fwd_pkts * rng.uniform(0.55, 1.0)) if proto == 6 else 0
            ack_cnt = int(rng.integers(0, 18)) if proto == 6 else 0
            rst_cnt = int(rng.integers(0, 10)) if proto == 6 else 0
            fin_cnt = int(rng.choice([0, 1], p=[0.9, 0.1]))
            psh_cnt = int(rng.integers(0, 10))
            uniq_ports = int(rng.integers(1, 5))

        elif label == "DDoS":
            proto = int(rng.choice([6, 17], p=[0.64, 0.36]))
            dst_port = int(rng.choice([80, 443, 53, 5000, 8080]))
            dur = float(rng.uniform(0.12, 4.2))
            fwd_pkts = int(rng.integers(75, 620))
            bwd_pkts = int(rng.integers(0, 15))
            pkt_sz = float(rng.uniform(58, 1050))
            fwd_bytes = fwd_pkts * pkt_sz
            bwd_bytes = bwd_pkts * float(rng.uniform(44, 110))
            pkt_min = float(max(40, pkt_sz * 0.65))
            pkt_max = float(pkt_sz * 1.30)
            pkt_mean = float((fwd_bytes + bwd_bytes) / max(1, fwd_pkts + bwd_pkts))
            pkt_std = float(rng.uniform(10, 140))
            syn_cnt = int(fwd_pkts * rng.uniform(0.40, 0.95)) if proto == 6 else 0
            ack_cnt = int(fwd_pkts * rng.uniform(0.0, 0.30)) if proto == 6 else 0
            rst_cnt = int(rng.integers(0, 14))
            fin_cnt = 0
            psh_cnt = int(rng.integers(0, 18))
            uniq_ports = int(rng.integers(1, 4))

        elif label == "BruteForce":
            proto = 6
            dst_port = int(rng.choice(auth_ports + [8080, 8443]))
            dur = float(rng.uniform(0.35, 9.5))
            fwd_pkts = int(rng.integers(8, 52))
            bwd_pkts = int(rng.integers(4, 38))
            fwd_bytes = float(fwd_pkts * rng.uniform(66, 240))
            bwd_bytes = float(bwd_pkts * rng.uniform(60, 210))
            pkt_min = float(rng.uniform(46, 66))
            pkt_max = float(rng.uniform(130, 420))
            pkt_mean = float((fwd_bytes + bwd_bytes) / max(1, fwd_pkts + bwd_pkts))
            pkt_std = float(rng.uniform(18, 105))
            syn_cnt = int(rng.integers(3, 18))
            ack_cnt = int(max(3, (fwd_pkts + bwd_pkts) * 0.60))
            rst_cnt = int(rng.integers(1, 12))
            fin_cnt = int(rng.integers(0, 8))
            psh_cnt = int(rng.integers(3, 22))
            uniq_ports = int(rng.integers(1, 4))

        else:  # Suspicious (unusual ports, malformed flag scans, data exfil spikes)
            proto = 6
            dst_port = int(rng.choice(suspicious_ports + [8080, 23, 445]))
            dur = float(rng.uniform(0.04, 7.5))
            fwd_pkts = int(rng.integers(3, 44))
            bwd_pkts = int(rng.integers(0, 14))
            fwd_bytes = float(fwd_pkts * rng.uniform(52, 1320))
            bwd_bytes = float(bwd_pkts * rng.uniform(40, 250))
            pkt_min = 40.0
            pkt_max = float(rng.uniform(110, 1460))
            pkt_mean = float((fwd_bytes + bwd_bytes) / max(1, fwd_pkts + bwd_pkts))
            pkt_std = float(rng.uniform(15, 410))
            syn_cnt = int(rng.integers(1, 9))
            ack_cnt = int(rng.integers(0, 14))
            rst_cnt = int(rng.integers(1, 9))
            fin_cnt = int(rng.integers(2, 10))
            psh_cnt = int(rng.integers(1, 14))
            uniq_ports = int(rng.integers(1, 9))

        total_pkts = max(1, fwd_pkts + bwd_pkts)
        total_bytes = fwd_bytes + bwd_bytes
        safe_dur = max(dur, 0.001)
        bytes_per_sec = total_bytes / safe_dur
        pkts_per_sec = total_pkts / safe_dur
        iat_mean = safe_dur / max(1, total_pkts - 1) if total_pkts > 1 else safe_dur

        src_ip = (
            f"192.168.1.{rng.integers(10, 95)}"
            if label == "Normal"
            else f"10.0.{rng.integers(1, 9)}.{rng.integers(100, 245)}"
        )
        dst_ip = f"192.168.1.{rng.integers(2, 15)}"
        proto_str = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, "OTHER")

        rows.append(
            {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": int(rng.integers(1024, 65000)) if proto != 1 else 0,
                "protocol": proto_str,
                "protocol_num": proto,
                "dst_port": dst_port,
                "flow_duration": round(dur, 5),
                "total_fwd_packets": fwd_pkts,
                "total_bwd_packets": bwd_pkts,
                "total_fwd_bytes": round(fwd_bytes, 2),
                "total_bwd_bytes": round(bwd_bytes, 2),
                "pkt_len_min": round(pkt_min, 2),
                "pkt_len_max": round(pkt_max, 2),
                "pkt_len_mean": round(pkt_mean, 2),
                "pkt_len_std": round(pkt_std, 2),
                "flow_bytes_per_sec": round(bytes_per_sec, 2),
                "flow_pkts_per_sec": round(pkts_per_sec, 2),
                "flow_iat_mean": round(iat_mean, 5),
                "syn_flag_count": syn_cnt,
                "ack_flag_count": ack_cnt,
                "rst_flag_count": rst_cnt,
                "fin_flag_count": fin_cnt,
                "psh_flag_count": psh_cnt,
                "unique_dst_ports_window": uniq_ports,
                "label": label,
            }
        )
    return pd.DataFrame(rows)


def prepare_flow_datasets() -> None:
    print("[2/2] Building 20-feature CIC-compatible Network Flow datasets for live & batch ML...")
    rng = np.random.default_rng(2026)

    cohorts = [
        _generate_flow_cohort(rng, "Normal", 1800),
        _generate_flow_cohort(rng, "PortScan", 550),
        _generate_flow_cohort(rng, "DoS", 550),
        _generate_flow_cohort(rng, "DDoS", 450),
        _generate_flow_cohort(rng, "BruteForce", 450),
        _generate_flow_cohort(rng, "Suspicious", 350),
    ]
    full_flow = pd.concat(cohorts, ignore_index=True).sample(frac=1.0, random_state=42).reset_index(drop=True)

    # Inject realistic borderline noise on ~3.5% of rows so classifiers face realistic ambiguity
    flip_idx = rng.choice(len(full_flow), size=int(len(full_flow) * 0.035), replace=False)
    for idx in flip_idx:
        if full_flow.loc[idx, "label"] == "Normal":
            full_flow.loc[idx, "unique_dst_ports_window"] = int(rng.integers(5, 11))
            full_flow.loc[idx, "syn_flag_count"] = int(rng.integers(3, 8))
        else:
            full_flow.loc[idx, "flow_duration"] = float(rng.uniform(2.0, 9.0))
            full_flow.loc[idx, "unique_dst_ports_window"] = int(rng.integers(1, 4))

    train_out = config.DATASETS_DIR / "cic_flow_training.csv"
    full_flow.to_csv(train_out, index=False)
    print(f"  -> Saved Flow training dataset: {train_out.name} ({len(full_flow)} rows)")

    # Generate independent Normal & Attack verification CSVs using a separate RNG seed
    eval_rng = np.random.default_rng(9999)
    normal_eval = _generate_flow_cohort(eval_rng, "Normal", 150)
    attack_eval = pd.concat(
        [
            _generate_flow_cohort(eval_rng, "PortScan", 45),
            _generate_flow_cohort(eval_rng, "DoS", 45),
            _generate_flow_cohort(eval_rng, "DDoS", 35),
            _generate_flow_cohort(eval_rng, "BruteForce", 35),
            _generate_flow_cohort(eval_rng, "Suspicious", 25),
        ],
        ignore_index=True,
    ).sample(frac=1.0, random_state=99).reset_index(drop=True)

    flow_norm_out = config.DATASETS_DIR / "flow_normal_sample.csv"
    flow_atk_out = config.DATASETS_DIR / "flow_attack_sample.csv"
    normal_eval.to_csv(flow_norm_out, index=False)
    attack_eval.to_csv(flow_atk_out, index=False)
    print(f"  -> Saved Flow normal verification sample: {flow_norm_out.name} ({len(normal_eval)} rows)")
    print(f"  -> Saved Flow attack verification sample: {flow_atk_out.name} ({len(attack_eval)} rows)")


if __name__ == "__main__":
    prepare_nsl_kdd()
    prepare_flow_datasets()
    print("Dataset preparation completed successfully.")
