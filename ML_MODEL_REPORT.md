# ML Model Report — CyberNexus v3.0.0

## Current Embedded Model (`src/model.json`)
- **Dataset:** UCI PhiUSIIL Phishing URL Dataset (Arvind Prasad & Shalini Chandra, 2024, CC BY 4.0) — processed strictly as inert strings; no URL is ever visited.
- **Split strategy:** Domain-separated `GroupShuffleSplit` (last two hostname labels, seed 42) to reduce domain leakage across train/validation splits.
- **Architecture:** 16-tree Random Forest (`max_depth=12`, `min_samples_leaf=20`) exported as compact JSON for zero-latency client-side inference.
- **Features (13 lexical features):** `host_len`, `host_dots`, `host_hyphens`, `host_digits`, `max_label_len`, `has_punycode`, `has_auth_keyword`, `host_unique_chars`, `tail_len`, `tail_slashes`, `tail_digits`, `tail_equals`, `tail_percents`.

## Observed Validation Metrics (Existing Artifact)
| Metric | Value |
| --- | --- |
| Training rows | 196,423 |
| Validation rows | 39,372 |
| True Positives (TP) | 6,686 |
| False Positives (FP) | 685 |
| True Negatives (TN) | 25,697 |
| False Negatives (FN) | 6,304 |
| Precision (@ 0.50 cutoff) | **90.7%** |
| Recall (@ 0.50 cutoff) | **51.5%** |

*(Displayed directly in **Administration → ML Evaluation**.)*

## Upgraded Training Pipeline (`scripts/train.py`)
Version 3.0.0 upgrades `scripts/train.py` with:
- Duplicate URL removal
- 3-way domain-separated split: **Train / Validation / Untouched Final Test Set** (15% holdout)
- Balanced class weights (`class_weight="balanced"`) to improve recall
- Threshold optimization maximizing F1 on the validation split
- Multi-model comparison: **Random Forest** (24 trees, depth 14), **Logistic Regression**, plus optional **XGBoost** & **LightGBM** when installed
- Expanded metrics: Accuracy, Precision, Recall, F1, ROC-AUC, PR-AUC, Brier calibration score, FPR, FNR, Confusion Matrix, and feature importances

## Limitations
- Retraining with the upgraded `scripts/train.py` requires downloading the local UCI PhiUSIIL zip (not bundled in this repo) and running Python with `scikit-learn` + `numpy`.
- No updated recall metrics are claimed until you run `python scripts/train.py path/to/PhiUSIIL.zip`.
- Do **not** automate blocking solely from lexical ML scores; treat output as a triage signal alongside rules and reputation checks.
