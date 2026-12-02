"""
Standalone Model Training & Evaluation CLI Script for SentinelAI NIDS.

Trains both:
1. Live/Batch 20-Feature Network Flow ML Bundle (`nids_flow_bundle.joblib`)
2. Real NSL-KDD Benchmark ML Bundle (`nids_nsl_kdd_bundle.joblib`)

Also records model evaluation metrics in SQLite (`model_runs` table) and exports plots.
"""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import config
from src.database.db_manager import DatabaseManager
from src.ml.trainer import train_and_evaluate_pipeline


def main() -> None:
    db = DatabaseManager()

    datasets_to_train = [
        config.DATASETS_DIR / "nsl_kdd_benchmark.csv",
        config.DATASETS_DIR / "cic_flow_training.csv",
    ]

    for ds_path in datasets_to_train:
        if not ds_path.exists():
            print(f"[WARN] Dataset missing: {ds_path}. Run `scripts/prepare_datasets.py` first.")
            continue

        print(f"\n{'=' * 68}")
        print(f"Training ML + Isolation Forest Pipeline on: {ds_path.name}")
        print(f"{'=' * 68}")
        report = train_and_evaluate_pipeline(ds_path, selected_model="Random Forest")

        active_m = report["active_metrics"]
        print(f"Schema Type   : {report['schema_type']}")
        print(f"Active Model  : {report['active_model']}")
        print(f"Train / Test  : {report['num_train_rows']} / {report['num_test_rows']} rows")
        print(f"Accuracy      : {active_m['accuracy'] * 100:.2f}%")
        print(f"Precision     : {active_m['precision'] * 100:.2f}%")
        print(f"Recall        : {active_m['recall'] * 100:.2f}%")
        print(f"F1-Score      : {active_m['f1_score'] * 100:.2f}%")
        if active_m.get("roc_auc") is not None:
            print(f"ROC-AUC       : {active_m['roc_auc'] * 100:.2f}%")

        print("\nAll Compared Classifiers:")
        for m_name, m_vals in report["model_comparison"].items():
            print(
                f"  - {m_name:<15} | Acc: {m_vals['accuracy']*100:6.2f}% | "
                f"Prec: {m_vals['precision']*100:6.2f}% | Rec: {m_vals['recall']*100:6.2f}% | "
                f"F1: {m_vals['f1_score']*100:6.2f}%"
            )

        db.save_model_run(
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


if __name__ == "__main__":
    main()
