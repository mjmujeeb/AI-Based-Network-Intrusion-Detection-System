"""
Genuine Machine Learning Training, Anomaly Detection & Evaluation Module.

Adapted and expanded from MIT-licensed Priyanshu-Ku/NIDS-ML (src/model_training.py):
- Strict train/test split BEFORE fitting ColumnTransformer (zero data leakage)
- Trains & compares Random Forest, Decision Tree, and XGBoost classifiers
- Trains Isolation Forest unsupervised anomaly detector on Benign/Normal traffic
- Computes real Accuracy, Precision, Recall, F1-score, ROC-AUC, Confusion Matrix, and Feature Importance
- Generates Matplotlib evaluation plots and persists model bundles with joblib
"""

import json
import logging
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, label_binarize
from sklearn.tree import DecisionTreeClassifier

try:
    from xgboost import XGBClassifier
    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False

import config
from src.ml.preprocessor import (
    build_column_transformer,
    load_and_inspect_csv,
    prepare_features_and_labels,
)

logger = logging.getLogger(__name__)


def _save_evaluation_plots(
    cm: np.ndarray,
    class_names: List[str],
    comparison_metrics: Dict[str, Dict[str, float]],
    feature_importances: List[Dict[str, Any]],
    schema_tag: str,
) -> Dict[str, str]:
    """Render dark-themed Matplotlib charts for Confusion Matrix, Model Comparison, and Feature Importance."""
    plt.style.use("dark_background")
    saved_paths: Dict[str, str] = {}

    # 1. Confusion Matrix Plot
    fig, ax = plt.subplots(figsize=(7, 5.5), dpi=130)
    fig.patch.set_facecolor("#0b1220")
    ax.set_facecolor("#0f172a")
    im = ax.imshow(cm, interpolation="nearest", cmap="Blues")
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.ax.yaxis.set_tick_params(color="#cbd5e1")
    ax.set_xticks(np.arange(len(class_names)))
    ax.set_yticks(np.arange(len(class_names)))
    ax.set_xticklabels(class_names, rotation=30, ha="right", color="#e2e8f0", fontsize=9)
    ax.set_yticklabels(class_names, color="#e2e8f0", fontsize=9)
    ax.set_xlabel("Predicted Class", color="#94a3b8", fontsize=10)
    ax.set_ylabel("True Class", color="#94a3b8", fontsize=10)
    ax.set_title(f"Confusion Matrix ({schema_tag} Dataset)", color="#f8fafc", fontsize=12, pad=12)

    thresh = cm.max() / 2.0 if cm.size > 0 else 0
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(
                j,
                i,
                f"{cm[i, j]}",
                ha="center",
                va="center",
                color="#0f172a" if cm[i, j] > thresh else "#f8fafc",
                fontsize=9,
                fontweight="bold",
            )
    fig.tight_layout()
    cm_file = config.PLOTS_DIR / f"confusion_matrix_{schema_tag.lower()}.png"
    fig.savefig(cm_file)
    plt.close(fig)
    saved_paths["confusion_matrix_plot"] = f"/models/plots/{cm_file.name}"

    # 2. Model Comparison Plot
    models = list(comparison_metrics.keys())
    metric_keys = ["accuracy", "precision", "recall", "f1_score"]
    metric_labels = ["Accuracy", "Precision", "Recall", "F1-Score"]
    colors = ["#38bdf8", "#818cf8", "#34d399", "#f472b6"]

    x = np.arange(len(models))
    width = 0.18
    fig, ax = plt.subplots(figsize=(7.5, 4.8), dpi=130)
    fig.patch.set_facecolor("#0b1220")
    ax.set_facecolor("#0f172a")
    for idx, (m_key, m_lbl, col) in enumerate(zip(metric_keys, metric_labels, colors)):
        vals = [comparison_metrics[m][m_key] * 100.0 for m in models]
        ax.bar(x + (idx - 1.5) * width, vals, width, label=m_lbl, color=col, edgecolor="#1e293b")

    ax.set_ylim(0, 108)
    ax.set_ylabel("Score (%)", color="#94a3b8")
    ax.set_title(f"Classifier Performance Comparison ({schema_tag})", color="#f8fafc", fontsize=12)
    ax.set_xticks(x)
    ax.set_xticklabels(models, color="#e2e8f0", fontsize=10)
    ax.legend(frameon=True, facecolor="#1e293b", edgecolor="#334155")
    ax.grid(axis="y", linestyle="--", alpha=0.25)
    fig.tight_layout()
    comp_file = config.PLOTS_DIR / f"model_comparison_{schema_tag.lower()}.png"
    fig.savefig(comp_file)
    plt.close(fig)
    saved_paths["model_comparison_plot"] = f"/models/plots/{comp_file.name}"

    # 3. Top Feature Importances Plot
    if feature_importances:
        top_feats = feature_importances[:12][::-1]
        fig, ax = plt.subplots(figsize=(7.5, 4.8), dpi=130)
        fig.patch.set_facecolor("#0b1220")
        ax.set_facecolor("#0f172a")
        names = [f["feature"] for f in top_feats]
        scores = [f["importance"] for f in top_feats]
        ax.barh(names, scores, color="#22d3ee", edgecolor="#0891b2")
        ax.set_xlabel("Relative Importance", color="#94a3b8")
        ax.set_title(f"Top Predictive Traffic Features ({schema_tag})", color="#f8fafc", fontsize=12)
        ax.grid(axis="x", linestyle="--", alpha=0.25)
        fig.tight_layout()
        fi_file = config.PLOTS_DIR / f"feature_importance_{schema_tag.lower()}.png"
        fig.savefig(fi_file)
        plt.close(fig)
        saved_paths["feature_importance_plot"] = f"/models/plots/{fi_file.name}"

    return saved_paths


def train_and_evaluate_pipeline(
    dataset_path: Path,
    selected_model: Optional[str] = None,
    test_size: float = config.TEST_SIZE,
    random_state: int = config.RANDOM_STATE,
) -> Dict[str, Any]:
    """
    End-to-end training & evaluation pipeline:
    1. Load and inspect dataset CSV
    2. Clean invalid/missing entries and extract X, y
    3. Stratified train/test split BEFORE fitting preprocessor (zero leakage)
    4. Fit ColumnTransformer on X_train only; transform X_train and X_test
    5. Train Random Forest, Decision Tree, and XGBoost classifiers + Isolation Forest anomaly model
    6. Evaluate all models honestly on held-out X_test
    7. Save bundle (.joblib), JSON report, and Matplotlib charts to models/
    """
    df, ds_summary = load_and_inspect_csv(dataset_path)
    if not ds_summary["has_labels"] or not ds_summary["label_column"]:
        raise ValueError(
            f"Dataset '{dataset_path.name}' does not contain a target label column "
            f"(expected one of: label, attack_type, class, attack_cat)."
        )

    schema_type = ds_summary["schema_type"]
    X, y, _, prep_stats = prepare_features_and_labels(
        df, schema_type=schema_type, label_col=ds_summary["label_column"], drop_duplicates=True
    )

    if y is None or y.nunique() < 2:
        raise ValueError(
            "Training requires at least 2 distinct traffic classes (e.g., Normal and at least one Attack type)."
        )

    # Filter out ultra-rare classes (< 2 samples) that cannot be stratified
    class_counts = y.value_counts()
    rare_classes = class_counts[class_counts < 2].index.tolist()
    if rare_classes:
        keep_mask = ~y.isin(rare_classes)
        X = X.loc[keep_mask].reset_index(drop=True)
        y = y.loc[keep_mask].reset_index(drop=True)

    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y)
    class_names = list(label_encoder.classes_)

    # STRICT PRE-SPLIT ORDERING: Split BEFORE fitting imputer/scaler/encoder
    X_train_raw, X_test_raw, y_train, y_test = train_test_split(
        X,
        y_encoded,
        test_size=test_size,
        random_state=random_state,
        stratify=y_encoded,
    )

    preprocessor = build_column_transformer(
        prep_stats["numeric_features"], prep_stats["categorical_features"]
    )
    X_train = preprocessor.fit_transform(X_train_raw)
    X_test = preprocessor.transform(X_test_raw)

    try:
        transformed_feature_names = [
            n.replace("num__", "").replace("cat__", "")
            for n in preprocessor.get_feature_names_out()
        ]
    except Exception:
        transformed_feature_names = [f"feature_{i}" for i in range(X_train.shape[1])]

    # Candidate supervised classifiers
    candidates: Dict[str, Any] = {
        "Random Forest": RandomForestClassifier(
            n_estimators=140,
            max_depth=18,
            min_samples_split=3,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=random_state,
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=14,
            min_samples_split=4,
            class_weight="balanced",
            random_state=random_state,
        ),
    }

    if HAS_XGBOOST:
        xgb_params: Dict[str, Any] = {
            "n_estimators": 140,
            "max_depth": 7,
            "learning_rate": 0.1,
            "subsample": 0.85,
            "colsample_bytree": 0.85,
            "eval_metric": "mlogloss" if len(class_names) > 2 else "logloss",
            "random_state": random_state,
            "n_jobs": -1,
        }
        candidates["XGBoost"] = XGBClassifier(**xgb_params)

    trained_classifiers: Dict[str, Any] = {}
    comparison_metrics: Dict[str, Dict[str, Any]] = {}

    for name, clf in candidates.items():
        t0 = time.perf_counter()
        clf.fit(X_train, y_train)
        train_sec = round(time.perf_counter() - t0, 3)

        y_pred = clf.predict(X_test)
        acc = float(accuracy_score(y_test, y_pred))
        prec = float(precision_score(y_test, y_pred, average="weighted", zero_division=0))
        rec = float(recall_score(y_test, y_pred, average="weighted", zero_division=0))
        f1 = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))

        roc_auc: Optional[float] = None
        if hasattr(clf, "predict_proba"):
            try:
                y_prob = clf.predict_proba(X_test)
                if len(class_names) == 2:
                    roc_auc = float(roc_auc_score(y_test, y_prob[:, 1]))
                else:
                    y_bin = label_binarize(y_test, classes=np.arange(len(class_names)))
                    roc_auc = float(roc_auc_score(y_bin, y_prob, average="weighted", multi_class="ovr"))
            except Exception:
                roc_auc = None

        cm = confusion_matrix(y_test, y_pred, labels=np.arange(len(class_names)))
        cls_rep = classification_report(
            y_test, y_pred, target_names=class_names, output_dict=True, zero_division=0
        )

        trained_classifiers[name] = clf
        comparison_metrics[name] = {
            "accuracy": round(acc, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
            "training_time_sec": train_sec,
            "confusion_matrix": cm.tolist(),
            "per_class_metrics": {
                cls: {
                    "precision": round(float(cls_rep[cls]["precision"]), 4),
                    "recall": round(float(cls_rep[cls]["recall"]), 4),
                    "f1_score": round(float(cls_rep[cls]["f1-score"]), 4),
                    "support": int(cls_rep[cls]["support"]),
                }
                for cls in class_names
                if cls in cls_rep
            },
        }

    # Select active classifier (either user-requested if valid, or highest F1-score)
    if selected_model and selected_model in trained_classifiers:
        active_model_name = selected_model
    else:
        active_model_name = max(
            comparison_metrics.keys(), key=lambda k: comparison_metrics[k]["f1_score"]
        )

    active_clf = trained_classifiers[active_model_name]
    active_metrics = comparison_metrics[active_model_name]

    # Train Isolation Forest on Normal traffic from X_train for unsupervised anomaly detection
    normal_idx = None
    if "Normal" in class_names:
        normal_code = int(label_encoder.transform(["Normal"])[0])
        normal_mask = y_train == normal_code
        if normal_mask.sum() >= 20:
            normal_idx = normal_mask

    iso_train_data = X_train[normal_idx] if normal_idx is not None else X_train
    isolation_forest = IsolationForest(
        n_estimators=120,
        contamination=config.ISOLATION_CONTAMINATION,
        random_state=random_state,
        n_jobs=-1,
    )
    isolation_forest.fit(iso_train_data)

    # Evaluate Isolation Forest anomaly detection rate on test set
    iso_preds = isolation_forest.predict(X_test)  # -1 = anomaly, 1 = normal
    if "Normal" in class_names:
        normal_code = int(label_encoder.transform(["Normal"])[0])
        true_is_attack = (y_test != normal_code).astype(int)
        pred_is_anomaly = (iso_preds == -1).astype(int)
        iso_attack_recall = float(recall_score(true_is_attack, pred_is_anomaly, zero_division=0))
    else:
        iso_attack_recall = 0.0

    # Extract feature importances from active classifier (or Random Forest fallback)
    imp_clf = active_clf if hasattr(active_clf, "feature_importances_") else trained_classifiers["Random Forest"]
    importances_arr = getattr(imp_clf, "feature_importances_", np.zeros(len(transformed_feature_names)))
    feature_importances = sorted(
        [
            {"feature": str(fname), "importance": round(float(val), 5)}
            for fname, val in zip(transformed_feature_names, importances_arr)
        ],
        key=lambda d: d["importance"],
        reverse=True,
    )[:20]

    # Save plots
    plot_paths = _save_evaluation_plots(
        cm=np.array(active_metrics["confusion_matrix"]),
        class_names=class_names,
        comparison_metrics=comparison_metrics,
        feature_importances=feature_importances,
        schema_tag=schema_type,
    )

    trained_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    evaluation_report = {
        "trained_at": trained_at,
        "dataset_name": dataset_path.name,
        "schema_type": schema_type,
        "active_model": active_model_name,
        "available_models": list(trained_classifiers.keys()),
        "num_train_rows": int(len(X_train)),
        "num_test_rows": int(len(X_test)),
        "num_features_raw": int(X.shape[1]),
        "num_features_encoded": int(X_train.shape[1]),
        "class_names": class_names,
        "dataset_summary": ds_summary,
        "preprocessing_stats": {
            "rows_before_cleaning": prep_stats["rows_before_cleaning"],
            "rows_after_dedup": prep_stats["rows_after_dedup"],
            "final_rows": prep_stats["final_rows"],
            "numeric_feature_count": len(prep_stats["numeric_features"]),
            "categorical_feature_count": len(prep_stats["categorical_features"]),
        },
        "active_metrics": active_metrics,
        "model_comparison": comparison_metrics,
        "isolation_forest": {
            "contamination": config.ISOLATION_CONTAMINATION,
            "trained_on_normal_samples": int(len(iso_train_data)),
            "test_anomaly_flag_rate": round(float((iso_preds == -1).mean()), 4),
            "unsupervised_attack_recall": round(iso_attack_recall, 4),
        },
        "feature_importances": feature_importances,
        "plots": plot_paths,
    }

    bundle = {
        "schema_type": schema_type,
        "raw_feature_columns": list(X.columns),
        "numeric_features": prep_stats["numeric_features"],
        "categorical_features": prep_stats["categorical_features"],
        "preprocessor": preprocessor,
        "label_encoder": label_encoder,
        "classifiers": trained_classifiers,
        "active_model_name": active_model_name,
        "isolation_forest": isolation_forest,
        "evaluation_report": evaluation_report,
    }

    bundle_path = config.MODELS_DIR / f"nids_{schema_type.lower()}_bundle.joblib"
    joblib.dump(bundle, bundle_path)

    # Also save as latest_active_bundle.joblib for general dataset inference
    joblib.dump(bundle, config.MODELS_DIR / "latest_active_bundle.joblib")

    report_path = config.MODELS_DIR / f"evaluation_{schema_type.lower()}.json"
    report_path.write_text(json.dumps(evaluation_report, indent=2), encoding="utf-8")
    (config.MODELS_DIR / "latest_evaluation.json").write_text(
        json.dumps(evaluation_report, indent=2), encoding="utf-8"
    )

    logger.info(
        "Trained %s (%s) — Accuracy=%.4f, F1=%.4f, saved to %s",
        active_model_name,
        schema_type,
        active_metrics["accuracy"],
        active_metrics["f1_score"],
        bundle_path.name,
    )
    return evaluation_report
