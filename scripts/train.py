"""Reproducible offline phishing URL model training & comparison pipeline.

Reads local labeled datasets (UCI PhiUSIIL zip) as inert strings — never visits URLs.
Performs:
  - Duplicate removal & hostname/path feature engineering
  - Domain-separated GroupShuffleSplit into train / validation / untouched final test sets
  - Class balancing & recall-oriented threshold optimization
  - Model comparison: Random Forest, Logistic Regression, optional XGBoost & LightGBM
  - Full metrics: accuracy, precision, recall, F1, ROC-AUC, PR-AUC, FPR, FNR, Brier calibration
  - Exports compact JSON decision forest to src/model.json for client-side inference
"""
import csv
import io
import json
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlsplit
import re
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

FEATURE_NAMES = [
    "host_len",
    "host_dots",
    "host_hyphens",
    "host_digits",
    "max_label_len",
    "has_punycode",
    "has_auth_keyword",
    "host_unique_chars",
    "tail_len",
    "tail_slashes",
    "tail_digits",
    "tail_equals",
    "tail_percents",
]


def features(host, tail):
    h = re.sub(r"^www\.", "", host.lower()).rstrip(".")
    return [
        len(h),
        h.count("."),
        h.count("-"),
        len(re.findall("[0-9]", h)),
        max(map(len, h.split("."))),
        int("xn--" in h),
        int(bool(re.search("secure|account|login|verify|billing|signin|update|support|confirm", h))),
        len(set(h)),
        len(tail),
        tail.count("/"),
        len(re.findall("[0-9]", tail)),
        tail.count("="),
        tail.count("%"),
    ]


def evaluate(y_true, probs, threshold=0.5):
    pred = (probs >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
    return {
        "threshold": round(float(threshold), 3),
        "accuracy": round(float(accuracy_score(y_true, pred)), 4),
        "precision": round(float(precision_score(y_true, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 4),
        "pr_auc": round(float(average_precision_score(y_true, probs)), 4),
        "brier": round(float(brier_score_loss(y_true, probs)), 4),
        "fpr": round(float(fp / max(1, fp + tn)), 4),
        "fnr": round(float(fn / max(1, fn + tp)), 4),
        "confusion": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def best_f1_threshold(y_true, probs):
    best_t, best_f1 = 0.5, -1.0
    for t in np.linspace(0.2, 0.8, 61):
        score = f1_score(y_true, (probs >= t).astype(int), zero_division=0)
        if score > best_f1:
            best_f1, best_t = score, float(t)
    return best_t


def export_tree(estimator):
    tree = estimator.tree_
    return [
        [
            int(tree.feature[i]),
            float(tree.threshold[i]),
            int(tree.children_left[i]),
            int(tree.children_right[i]),
            round(float(tree.value[i, 0, 1] / tree.value[i].sum()), 8),
        ]
        for i in range(tree.node_count)
    ]


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python scripts/train.py path/to/PhiUSIIL_dataset.zip")

    seen = set()
    x, y, groups = [], [], []
    with zipfile.ZipFile(sys.argv[1]) as z:
        with z.open("PhiUSIIL_Phishing_URL_Dataset.csv") as stream:
            for row in csv.DictReader(io.TextIOWrapper(stream, encoding="utf-8-sig")):
                raw_url = row["URL"].strip()
                if raw_url in seen:
                    continue
                seen.add(raw_url)
                try:
                    parsed = urlsplit(raw_url)
                    host = parsed.hostname
                    if not host or not host.isascii():
                        continue
                    group = ".".join(host.lower().rstrip(".").split(".")[-2:])
                except ValueError:
                    continue
                tail = (parsed.path or "/") + ("?" + parsed.query if parsed.query else "")
                x.append(features(host, tail))
                y.append(int(row["label"] == "0"))
                groups.append(group)

    x, y, groups = np.asarray(x), np.asarray(y), np.asarray(groups)
    # 1. Hold out untouched 15% final test set (domain-separated)
    gss_test = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=42)
    train_val_idx, test_idx = next(gss_test.split(x, y, groups))
    # 2. Split train/val (domain-separated)
    gss_val = GroupShuffleSplit(n_splits=1, test_size=0.18, random_state=42)
    tr_rel, val_rel = next(gss_val.split(x[train_val_idx], y[train_val_idx], groups[train_val_idx]))
    train_idx, val_idx = train_val_idx[tr_rel], train_val_idx[val_rel]

    comparison = {}

    # Random Forest (balanced class weights for improved recall)
    rf = RandomForestClassifier(
        n_estimators=24,
        max_depth=14,
        min_samples_leaf=15,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(x[train_idx], y[train_idx])
    rf_val_probs = rf.predict_proba(x[val_idx])[:, 1]
    rf_thresh = best_f1_threshold(y[val_idx], rf_val_probs)
    comparison["random_forest"] = evaluate(y[test_idx], rf.predict_proba(x[test_idx])[:, 1], rf_thresh)

    # Logistic Regression baseline
    lr = make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=500))
    lr.fit(x[train_idx], y[train_idx])
    lr_thresh = best_f1_threshold(y[val_idx], lr.predict_proba(x[val_idx])[:, 1])
    comparison["logistic_regression"] = evaluate(y[test_idx], lr.predict_proba(x[test_idx])[:, 1], lr_thresh)

    # Optional XGBoost
    try:
        import xgboost as xgb
        model_xgb = xgb.XGBClassifier(n_estimators=100, max_depth=6, random_state=42, eval_metric="logloss")
        model_xgb.fit(x[train_idx], y[train_idx])
        xt = best_f1_threshold(y[val_idx], model_xgb.predict_proba(x[val_idx])[:, 1])
        comparison["xgboost"] = evaluate(y[test_idx], model_xgb.predict_proba(x[test_idx])[:, 1], xt)
    except ImportError:
        pass

    # Optional LightGBM
    try:
        import lightgbm as lgb
        model_lgb = lgb.LGBMClassifier(n_estimators=100, random_state=42, class_weight="balanced", verbose=-1)
        model_lgb.fit(x[train_idx], y[train_idx])
        lt = best_f1_threshold(y[val_idx], model_lgb.predict_proba(x[val_idx])[:, 1])
        comparison["lightgbm"] = evaluate(y[test_idx], model_lgb.predict_proba(x[test_idx])[:, 1], lt)
    except ImportError:
        pass

    importances = {
        FEATURE_NAMES[i]: round(float(rf.feature_importances_[i]), 4)
        for i in range(len(FEATURE_NAMES))
    }
    output = {
        "version": "v3.0-rf24-balanced",
        "featureNames": FEATURE_NAMES,
        "featureImportances": importances,
        "threshold": round(float(rf_thresh), 3),
        "trees": [export_tree(t) for t in rf.estimators_],
        "evaluation": {
            "train": int(len(train_idx)),
            "validation": int(len(val_idx)),
            "test": int(len(test_idx)),
            **comparison["random_forest"],
        },
        "comparison": comparison,
    }
    Path("src/model.json").write_text(json.dumps(output, separators=(",", ":")))
    print(json.dumps({"evaluation": output["evaluation"], "comparison": comparison}, indent=2))


if __name__ == "__main__":
    main()
