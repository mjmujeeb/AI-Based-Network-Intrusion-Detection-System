"""
Model Inference Engine for Live Network Flows & Offline Uploaded Datasets.

Loads saved scikit-learn / XGBoost + Isolation Forest bundles from `models/`
and runs genuine predictions with probability confidence and anomaly scores.
"""

import json
import logging
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

import config
from src.ml.preprocessor import (
    canonicalize_label,
    load_and_inspect_csv,
    prepare_features_and_labels,
)

logger = logging.getLogger(__name__)


class NIDSPredictor:
    """Thread-safe ML + Anomaly inference manager supporting both Live Flows and Dataset CSVs."""

    def __init__(self):
        self._lock = threading.RLock()
        self.bundles: Dict[str, Dict[str, Any]] = {}
        self.reload_models()

    def reload_models(self) -> Dict[str, str]:
        """Load all persisted model bundles from `models/` directory."""
        with self._lock:
            loaded: Dict[str, str] = {}
            for bundle_file in config.MODELS_DIR.glob("nids_*_bundle.joblib"):
                try:
                    b = joblib.load(bundle_file)
                    st = b.get("schema_type", "TABULAR")
                    self.bundles[st] = b
                    loaded[st] = b.get("active_model_name", "Random Forest")
                except Exception as exc:
                    logger.warning("Failed to load bundle %s: %s", bundle_file.name, exc)

            latest_file = config.MODELS_DIR / "latest_active_bundle.joblib"
            if latest_file.exists():
                try:
                    b = joblib.load(latest_file)
                    self.bundles["LATEST"] = b
                    loaded["LATEST"] = f"{b.get('active_model_name')} ({b.get('schema_type')})"
                except Exception as exc:
                    logger.warning("Failed to load latest bundle: %s", exc)
            return loaded

    def is_flow_model_ready(self) -> bool:
        with self._lock:
            return "FLOW" in self.bundles

    def get_active_evaluation(self, schema_type: Optional[str] = None) -> Optional[Dict[str, Any]]:
        with self._lock:
            if schema_type and schema_type in self.bundles:
                return self.bundles[schema_type].get("evaluation_report")
            if "LATEST" in self.bundles:
                return self.bundles["LATEST"].get("evaluation_report")
            if "FLOW" in self.bundles:
                return self.bundles["FLOW"].get("evaluation_report")
        latest_json = config.MODELS_DIR / "latest_evaluation.json"
        if latest_json.exists():
            try:
                return json.loads(latest_json.read_text(encoding="utf-8"))
            except Exception:
                return None
        return None

    def set_preferred_classifier(self, model_name: str, schema_type: Optional[str] = None) -> bool:
        """Switch active classifier (e.g., Random Forest, Decision Tree, XGBoost) without retraining."""
        with self._lock:
            updated = False
            targets = [schema_type] if schema_type else list(self.bundles.keys())
            for key in targets:
                b = self.bundles.get(key)
                if b and model_name in b.get("classifiers", {}):
                    b["active_model_name"] = model_name
                    rep = b.get("evaluation_report", {})
                    if model_name in rep.get("model_comparison", {}):
                        rep["active_model"] = model_name
                        rep["active_metrics"] = rep["model_comparison"][model_name]
                    updated = True
            return updated

    # -------------------------------------------------------------------------
    # Live Flow Single-Record Inference
    # -------------------------------------------------------------------------
    def predict_live_flow(self, flow_features: Dict[str, float]) -> Dict[str, Any]:
        """
        Classify a single 20-feature live network flow using the trained FLOW model
        and Isolation Forest anomaly detector.
        """
        with self._lock:
            bundle = self.bundles.get("FLOW")
            if not bundle:
                return {
                    "classification": "Normal",
                    "confidence": None,
                    "anomaly_score": None,
                    "is_anomaly": False,
                    "model_used": "BehavioralOnly",
                }

            row = {col: float(flow_features.get(col, 0.0)) for col in config.LIVE_FLOW_FEATURES}
            X_df = pd.DataFrame([row], columns=config.LIVE_FLOW_FEATURES)
            X_trans = bundle["preprocessor"].transform(X_df)

            model_name = bundle["active_model_name"]
            clf = bundle["classifiers"][model_name]
            le = bundle["label_encoder"]
            iso = bundle["isolation_forest"]

            pred_idx = int(clf.predict(X_trans)[0])
            pred_label = str(le.inverse_transform([pred_idx])[0])

            confidence: Optional[float] = None
            if hasattr(clf, "predict_proba"):
                probs = clf.predict_proba(X_trans)[0]
                confidence = round(float(np.max(probs)), 4)

            # Isolation Forest: decision_function < 0 => anomalous
            raw_iso_score = float(iso.decision_function(X_trans)[0])
            is_anomaly = bool(raw_iso_score < -0.05)

            # If supervised classifier says Normal with low confidence OR strong outlier score, flag Anomaly
            final_class = pred_label
            if pred_label != "Normal" and confidence is not None and confidence < config.ML_CONFIDENCE_THRESHOLD:
                final_class = "Normal"
            elif final_class == "Normal" and raw_iso_score < -0.14:
                final_class = "Anomaly"

            return {
                "classification": final_class,
                "supervised_label": pred_label,
                "confidence": confidence,
                "anomaly_score": round(raw_iso_score, 4),
                "is_anomaly": is_anomaly,
                "model_used": model_name,
            }

    # -------------------------------------------------------------------------
    # Offline Batch Dataset Inference
    # -------------------------------------------------------------------------
    def predict_dataset(
        self,
        dataset_path: Path,
        classifier_override: Optional[str] = None,
        max_rows: int = 5000,
    ) -> Dict[str, Any]:
        """
        Run genuine ML + Isolation Forest detection on an uploaded or sample CSV dataset.
        If ground-truth labels exist in the dataset, also computes ground-truth verification metrics!
        """
        df, ds_summary = load_and_inspect_csv(dataset_path)
        if len(df) > max_rows:
            df = df.head(max_rows).copy()

        schema_type = ds_summary["schema_type"]
        with self._lock:
            bundle = self.bundles.get(schema_type) or self.bundles.get("LATEST")
            if not bundle:
                raise RuntimeError("No trained ML model is loaded. Please train a model first.")

            expected_cols = bundle["raw_feature_columns"]
            X, y_true, meta, _ = prepare_features_and_labels(
                df,
                schema_type=bundle["schema_type"],
                label_col=ds_summary["label_column"],
                drop_duplicates=False,
            )

            # Verify feature alignment
            missing_cols = [c for c in expected_cols if c not in X.columns]
            if missing_cols:
                raise ValueError(
                    f"Dataset schema mismatch for '{bundle['schema_type']}' model. "
                    f"Missing {len(missing_cols)} required feature column(s), e.g.: {missing_cols[:5]}. "
                    f"Tip: Click 'Train Model' on this dataset first to train a matching schema pipeline."
                )

            X_aligned = X[expected_cols].copy()
            X_trans = bundle["preprocessor"].transform(X_aligned)

            model_name = (
                classifier_override
                if classifier_override and classifier_override in bundle["classifiers"]
                else bundle["active_model_name"]
            )
            clf = bundle["classifiers"][model_name]
            le = bundle["label_encoder"]
            iso = bundle["isolation_forest"]

            pred_indices = clf.predict(X_trans)
            pred_labels = le.inverse_transform(pred_indices)

            if hasattr(clf, "predict_proba"):
                probs = clf.predict_proba(X_trans)
                confidences = np.max(probs, axis=1)
            else:
                confidences = np.ones(len(X_aligned))

            iso_scores = iso.decision_function(X_trans)

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        records: List[Dict[str, Any]] = []
        breakdown: Dict[str, int] = {}
        normal_count = 0
        suspicious_count = 0
        malicious_count = 0

        proto_num_map = {6: "TCP", 17: "UDP", 1: "ICMP"}

        for i in range(len(X_aligned)):
            cls_name = str(pred_labels[i])
            conf = round(float(confidences[i]), 4)
            anom = round(float(iso_scores[i]), 4)

            if cls_name == "Normal" and anom < -0.15:
                cls_name = "Anomaly"

            is_mal = cls_name != "Normal"
            if cls_name == "Normal":
                normal_count += 1
            else:
                malicious_count += 1
                if cls_name in ("Suspicious", "Anomaly", "PortScan"):
                    suspicious_count += 1

            breakdown[cls_name] = breakdown.get(cls_name, 0) + 1
            severity = config.SEVERITY_BY_CATEGORY.get(cls_name, "MEDIUM" if is_mal else "INFO")

            # Extract row context or synthesize clear dataset row identifier
            src_ip = str(meta["src_ip"].iloc[i]) if "src_ip" in meta.columns else f"dataset-row-{i+1}"
            dst_ip = str(meta["dst_ip"].iloc[i]) if "dst_ip" in meta.columns else "dataset-target"
            src_port = int(meta["src_port"].iloc[i]) if "src_port" in meta.columns and pd.notna(meta["src_port"].iloc[i]) else None
            dst_port = int(meta["dst_port"].iloc[i]) if "dst_port" in meta.columns and pd.notna(meta["dst_port"].iloc[i]) else (
                int(X_aligned["dst_port"].iloc[i]) if "dst_port" in X_aligned.columns and pd.notna(X_aligned["dst_port"].iloc[i]) else None
            )

            if "protocol" in meta.columns and pd.notna(meta["protocol"].iloc[i]):
                proto_val = str(meta["protocol"].iloc[i]).upper()
            elif "protocol_num" in X_aligned.columns:
                proto_val = proto_num_map.get(int(X_aligned["protocol_num"].iloc[i]), "OTHER")
            else:
                proto_val = "TCP"

            pkt_len = (
                int(float(meta["packet_length"].iloc[i]))
                if "packet_length" in meta.columns and pd.notna(meta["packet_length"].iloc[i])
                else 0
            )
            true_lbl = str(y_true.iloc[i]) if y_true is not None else None

            records.append(
                {
                    "row_index": i + 1,
                    "timestamp": str(meta["timestamp"].iloc[i]) if "timestamp" in meta.columns else now_str,
                    "source_mode": "DATASET",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": proto_val,
                    "packet_length": pkt_len,
                    "tcp_flags": None,
                    "classification": cls_name,
                    "ground_truth": true_lbl,
                    "is_malicious": is_mal,
                    "confidence": conf,
                    "anomaly_score": anom,
                    "severity": severity,
                    "details": f"Offline dataset inference ({dataset_path.name}) via {model_name}"
                    + (f" [True: {true_lbl}]" if true_lbl else ""),
                }
            )

        # Compute verification accuracy if ground-truth labels were present in the uploaded CSV
        verification: Optional[Dict[str, Any]] = None
        if y_true is not None and len(y_true) == len(records):
            y_true_arr = y_true.to_numpy(dtype=str)
            y_pred_arr = np.array([r["classification"] for r in records], dtype=str)
            # Treat Anomaly on attack sample as attack match in binary check, plus exact multi-class accuracy
            exact_acc = float((y_true_arr == y_pred_arr).mean())
            bin_true = y_true_arr != "Normal"
            bin_pred = y_pred_arr != "Normal"
            bin_acc = float((bin_true == bin_pred).mean())
            verification = {
                "has_ground_truth": True,
                "exact_multiclass_accuracy": round(exact_acc, 4),
                "binary_threat_accuracy": round(bin_acc, 4),
                "ground_truth_distribution": {
                    str(k): int(v) for k, v in pd.Series(y_true_arr).value_counts().items()
                },
            }

        return {
            "executed_at": now_str,
            "dataset_name": dataset_path.name,
            "schema_type": bundle["schema_type"],
            "model_used": model_name,
            "total_records": len(records),
            "normal_count": normal_count,
            "suspicious_count": suspicious_count,
            "malicious_count": malicious_count,
            "attack_breakdown": breakdown,
            "verification": verification,
            "sample_predictions": records[:100],
            "all_records": records,
        }
