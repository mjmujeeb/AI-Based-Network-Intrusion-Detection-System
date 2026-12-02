"""
Network Traffic Preprocessing & Schema Detection Module.

Adapted and enhanced from MIT-licensed Priyanshu-Ku/NIDS-ML (src/data_preprocessing.py)
following strict ML best practices:
- Automatic schema detection (Live Flow 20-feature CSV, NSL-KDD, CIC-IDS2017, UNSW-NB15, Generic CSV)
- Cleaning of inf/-inf, duplicate rows, whitespace-padded headers, and missing values
- Strict train/test split BEFORE fitting imputers, encoders, and StandardScaler (zero data leakage)
"""

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

import config

logger = logging.getLogger(__name__)

# Metadata columns kept for UI/logging context, excluded from ML feature matrix X
METADATA_COLS_LOWER = {
    "id",
    "flow id",
    "flow_id",
    "src_ip",
    "source ip",
    "src ip",
    "dst_ip",
    "destination ip",
    "dst ip",
    "src_port",
    "source port",
    "timestamp",
    "time",
    "stime",
    "ltime",
    "difficulty_level",
    "difficulty",
    "attack_cat",  # UNSW-NB15 secondary label column when 'label' also exists
}

LABEL_CANDIDATES_LOWER = [
    "label",
    "attack_type",
    "attack_cat",
    "attack",
    "class",
    "classification",
    "category",
    "target",
]


def canonicalize_label(raw_val: Any) -> str:
    """Map dataset-specific attack names (NSL-KDD, CIC-IDS2017, UNSW-NB15) to canonical NIDS classes."""
    if pd.isna(raw_val):
        return "Normal"
    s = str(raw_val).strip().lower()
    # Strip trailing dots occasionally present in KDD files (e.g. 'normal.')
    s = s.rstrip(".")
    if s in config.ATTACK_CATEGORY_MAP:
        return config.ATTACK_CATEGORY_MAP[s]
    if s == "1":
        return "Suspicious"
    if "ddos" in s:
        return "DDoS"
    if "dos" in s or "flood" in s or "hulk" in s or "slow" in s or "neptune" in s or "smurf" in s:
        return "DoS"
    if "scan" in s or "sweep" in s or "probe" in s or "recon" in s or "nmap" in s or "satan" in s:
        return "PortScan"
    if "brute" in s or "patator" in s or "passwd" in s or "ssh" in s or "ftp" in s:
        return "BruteForce"
    if "benign" in s or "normal" in s:
        return "Normal"
    return "Suspicious"


def load_and_inspect_csv(file_path: Path) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """
    Load a network traffic CSV/TXT file, detect its schema (FLOW, NSL_KDD, CIC_IDS, TABULAR),
    normalize headers, and clean invalid numeric entries (inf/-inf).
    """
    file_path = Path(file_path)
    if not file_path.exists():
        raise FileNotFoundError(f"Dataset file not found: {file_path}")

    # Peek first line to check headerless NSL-KDD format
    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        first_line = f.readline().strip()

    first_tokens = [t.strip() for t in first_line.split(",")]
    is_headerless_nsl = (
        len(first_tokens) in (41, 42, 43)
        and first_tokens[0].replace(".", "", 1).isdigit()
        and first_tokens[1].lower() in ("tcp", "udp", "icmp")
    )

    if is_headerless_nsl:
        col_names = config.NSL_KDD_COLUMNS[: len(first_tokens)]
        df = pd.read_csv(file_path, names=col_names, low_memory=False)
    else:
        df = pd.read_csv(file_path, low_memory=False)

    if df.empty:
        raise ValueError("Uploaded dataset is empty (0 rows).")

    # Clean whitespace around column names (common in CIC-IDS2017)
    df.columns = [str(c).strip() for c in df.columns]
    initial_rows = len(df)
    initial_cols = len(df.columns)

    # Replace +/-inf with NaN so they are counted and imputed cleanly
    inf_count = 0
    num_cols_raw = df.select_dtypes(include=[np.number]).columns
    if len(num_cols_raw) > 0:
        inf_mask = np.isinf(df[num_cols_raw].to_numpy(dtype=float, na_value=0.0))
        inf_count = int(inf_mask.sum())
        df[num_cols_raw] = df[num_cols_raw].replace([np.inf, -np.inf], np.nan)

    missing_before = int(df.isna().sum().sum())
    duplicate_rows = int(df.duplicated().sum())

    # Detect schema type
    col_set = set(df.columns)
    col_lower_map = {c.lower(): c for c in df.columns}

    if set(config.LIVE_FLOW_FEATURES).issubset(col_set):
        schema_type = "FLOW"
    elif {"protocol_type", "service", "flag", "src_bytes", "dst_bytes"}.issubset(set(col_lower_map.keys())):
        schema_type = "NSL_KDD"
    elif {"destination port", "flow duration", "total fwd packets"}.issubset(set(col_lower_map.keys())):
        schema_type = "CIC_IDS"
    else:
        schema_type = "TABULAR"

    # Identify label column if present
    label_col: Optional[str] = None
    # Prefer attack_cat over binary label for UNSW-NB15 multi-class richness
    if "attack_cat" in col_lower_map and df[col_lower_map["attack_cat"]].notna().sum() > 0:
        label_col = col_lower_map["attack_cat"]
    else:
        for cand in LABEL_CANDIDATES_LOWER:
            if cand in col_lower_map:
                label_col = col_lower_map[cand]
                break

    label_distribution: Dict[str, int] = {}
    if label_col is not None:
        mapped = df[label_col].apply(canonicalize_label)
        label_distribution = {str(k): int(v) for k, v in mapped.value_counts().items()}

    summary = {
        "file_name": file_path.name,
        "file_path": str(file_path),
        "schema_type": schema_type,
        "rows": initial_rows,
        "columns": initial_cols,
        "column_names": list(df.columns),
        "has_labels": label_col is not None,
        "label_column": label_col,
        "label_distribution": label_distribution,
        "missing_values_found": missing_before,
        "infinite_values_cleaned": inf_count,
        "duplicate_rows_found": duplicate_rows,
    }
    return df, summary


def prepare_features_and_labels(
    df: pd.DataFrame,
    schema_type: str,
    label_col: Optional[str] = None,
    drop_duplicates: bool = True,
) -> Tuple[pd.DataFrame, Optional[pd.Series], pd.DataFrame, Dict[str, Any]]:
    """
    Clean dataset and separate feature matrix X, canonical target y (if labeled),
    and context metadata DataFrame (IPs, ports, protocol, timestamps).
    """
    work_df = df.copy()
    rows_before = len(work_df)

    if drop_duplicates and label_col is not None:
        # Only deduplicate during training so inference preserves 1-to-1 row alignment
        work_df = work_df.drop_duplicates().reset_index(drop=True)

    rows_after_dedup = len(work_df)

    y: Optional[pd.Series] = None
    if label_col and label_col in work_df.columns:
        # Drop rows where target itself is missing
        valid_mask = work_df[label_col].notna()
        work_df = work_df.loc[valid_mask].reset_index(drop=True)
        y = work_df[label_col].apply(canonicalize_label)

    # Extract context metadata for UI display if present
    meta = pd.DataFrame(index=work_df.index)
    col_lower = {c.lower(): c for c in work_df.columns}

    for target_key, aliases in [
        ("src_ip", ["src_ip", "source ip", "src ip"]),
        ("dst_ip", ["dst_ip", "destination ip", "dst ip"]),
        ("src_port", ["src_port", "source port", "sport"]),
        ("dst_port", ["dst_port", "destination port", "dport"]),
        ("protocol", ["protocol", "protocol_type", "proto"]),
        ("packet_length", ["packet_length", "total_fwd_bytes", "src_bytes", "sbytes"]),
        ("timestamp", ["timestamp", "time"]),
    ]:
        found = None
        for a in aliases:
            if a in col_lower:
                found = col_lower[a]
                break
        if found is not None:
            meta[target_key] = work_df[found]

    # Select feature columns X
    if schema_type == "FLOW":
        X = work_df[config.LIVE_FLOW_FEATURES].copy()
    else:
        exclude = set()
        if label_col:
            exclude.add(label_col)
        for c in work_df.columns:
            if c.lower() in METADATA_COLS_LOWER or c.lower() in LABEL_CANDIDATES_LOWER:
                exclude.add(c)
        feature_cols = [c for c in work_df.columns if c not in exclude]
        if not feature_cols:
            raise ValueError("No usable feature columns found in dataset after excluding metadata/labels.")
        X = work_df[feature_cols].copy()

    # Coerce object columns that are actually numeric
    for col in X.columns:
        if X[col].dtype == object:
            converted = pd.to_numeric(X[col], errors="coerce")
            if converted.notna().mean() > 0.85:
                X[col] = converted

    # Replace any remaining infinities with NaN (handled downstream by SimpleImputer fitted only on train)
    num_cols = X.select_dtypes(include=[np.number]).columns.tolist()
    cat_cols = [c for c in X.columns if c not in num_cols]
    if num_cols:
        X[num_cols] = X[num_cols].replace([np.inf, -np.inf], np.nan)

    prep_stats = {
        "rows_before_cleaning": rows_before,
        "rows_after_dedup": rows_after_dedup,
        "final_rows": len(X),
        "numeric_features": num_cols,
        "categorical_features": cat_cols,
        "total_features": len(X.columns),
    }
    return X, y, meta, prep_stats


def build_column_transformer(numeric_cols: List[str], categorical_cols: List[str]) -> ColumnTransformer:
    """
    Construct a leakage-free scikit-learn ColumnTransformer that imputes and normalizes
    numeric features and one-hot encodes nominal categorical features.
    """
    transformers = []
    if numeric_cols:
        num_pipe = Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler()),
            ]
        )
        transformers.append(("num", num_pipe, numeric_cols))

    if categorical_cols:
        cat_pipe = Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="most_frequent")),
                ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
            ]
        )
        transformers.append(("cat", cat_pipe, categorical_cols))

    return ColumnTransformer(transformers=transformers, remainder="drop")
