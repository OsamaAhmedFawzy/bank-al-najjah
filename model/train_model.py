"""
Bank Al-Najjah - AI-based attack detection model
================================================

Graduation project: "Bank Al-Najjah, Secure Bank Network with AI-Based Attack
Detection", Qena University, Faculty of Computer Science and Information
Technology, academic year 2025/2026.

What this script does
---------------------
Loads a labelled flow dataset, cleans it, trains three classifiers that label a
network flow as normal (0) or as IP spoofing / DoS (1), compares them, and
saves the figures used in the project README.

Dataset
-------
data/expanded_ip_spoofing_dataset.csv - 1000 labelled flows, 500 normal and
500 attack rows. Columns:

    Source_IP         source address (an identifier, never used as a feature)
    Packet_Count      packets in the flow
    Avg_Packet_Size   mean packet size in bytes
    Flow_Duration     flow duration (milliseconds, as stored)
    Req_Frequency     requests per unit time
    Payload_Entropy   Shannon entropy of the payload
    Label             0 = normal, 1 = IP spoofing / DoS

About the noise step (section 4 below)
--------------------------------------
Before splitting, the script adds Gaussian noise to every feature
(sigma = NOISE_LEVEL x the feature's standard deviation) and flips
LABEL_FLIP_RATE of the labels at random. This is part of the script as it was
written for the project. It makes the data deliberately noisy, so every score
printed here is measured on that degraded copy, not on the clean labels.
With 8% of labels flipped, the best accuracy any model can reach is about 92%.
Set NOISE_LEVEL = 0.0 and LABEL_FLIP_RATE = 0.0 to score the clean dataset.

Usage
-----
    pip install -r requirements.txt
    python model/train_model.py

All figures are written to outputs/ next to this script's parent folder.
"""

from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")  # write PNGs without needing a display

import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import cross_val_score, train_test_split
from sklearn.preprocessing import StandardScaler

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = BASE_DIR / "data" / "expanded_ip_spoofing_dataset.csv"
OUTPUT_DIR = BASE_DIR / "outputs"

FEATURE_COLS = [
    "Packet_Count",
    "Avg_Packet_Size",
    "Flow_Duration",
    "Req_Frequency",
    "Payload_Entropy",
]
TARGET_COL = "Label"

RANDOM_STATE = 42
TEST_SIZE = 0.2

# Deliberate degradation of the data before training - see the note in the
# module docstring. Keep both at 0.0 to train on the clean dataset.
NOISE_LEVEL = 0.5
LABEL_FLIP_RATE = 0.08


# ---------------------------------------------------------------------------
# 1. Load
# ---------------------------------------------------------------------------
def load_data(path: Path) -> pd.DataFrame:
    print("=" * 55)
    print("  IP Spoofing Detection - AI Model")
    print("=" * 55)

    df = pd.read_csv(path)
    print(f"\n[+] Dataset loaded: {df.shape[0]} rows x {df.shape[1]} cols")
    print(df.head())
    return df


# ---------------------------------------------------------------------------
# 2. Clean
# ---------------------------------------------------------------------------
def clean_data(df: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Fix dtypes, fill gaps, drop duplicates, cap outliers. Returns the frame
    and a per-feature count of the outliers that were capped."""

    # 2.1 Force numeric dtypes; anything unparsable becomes NaN.
    for col in FEATURE_COLS:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    # 2.2 Fill gaps with the median (features) / mode (label).
    for col in FEATURE_COLS:
        if df[col].isnull().any():
            df[col] = df[col].fillna(df[col].median())

    if df[TARGET_COL].isnull().any():
        df[TARGET_COL] = df[TARGET_COL].fillna(df[TARGET_COL].mode()[0])

    # 2.3 Drop duplicate rows.
    df = df.drop_duplicates().reset_index(drop=True)

    # 2.4 Cap outliers with IQR winsorisation: anything beyond
    #     Q1 - 1.5*IQR / Q3 + 1.5*IQR is pulled back to that fence.
    outlier_report = {}
    for col in FEATURE_COLS:
        q1, q3 = df[col].quantile(0.25), df[col].quantile(0.75)
        iqr = q3 - q1
        lower, upper = q1 - 1.5 * iqr, q3 + 1.5 * iqr
        outlier_report[col] = int(((df[col] < lower) | (df[col] > upper)).sum())
        df[col] = df[col].clip(lower=lower, upper=upper)

    # 2.5 Keep only the two valid labels.
    df = df[df[TARGET_COL].isin([0, 1])].reset_index(drop=True)

    print(f"[+] After cleaning: {df.shape[0]} rows x {df.shape[1]} cols")
    return df, outlier_report


def plot_cleaning_summary(df: pd.DataFrame, outlier_report: dict) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    fig.suptitle("Data Cleaning Summary", fontsize=14, fontweight="bold")

    colors = ["#e74c3c" if v > 0 else "#2ecc71" for v in outlier_report.values()]
    axes[0].bar(outlier_report.keys(), outlier_report.values(), color=colors)
    axes[0].set_title("Outliers Detected per Feature (before capping)")
    axes[0].set_xlabel("Feature")
    axes[0].set_ylabel("Outlier Count")
    axes[0].tick_params(axis="x", rotation=20)

    # This dataset has no IQR outliers, so every bar is zero. Without a fixed
    # upper limit the labels sit far above the axes and bbox_inches="tight"
    # stretches the saved canvas into a mostly blank page.
    top = max(outlier_report.values()) or 1
    axes[0].set_ylim(0, top * 1.18)
    for i, value in enumerate(outlier_report.values()):
        axes[0].text(i, value + top * 0.03, str(value), ha="center", fontsize=10)

    # Drawn with matplotlib rather than pandas' DataFrame.boxplot: on an
    # existing Axes, pandas' version plus bbox_inches="tight" blew the saved
    # canvas up to a mostly blank 1775 x 3081 px.
    axes[1].boxplot(
        [df[col].values for col in FEATURE_COLS],
        patch_artist=True,
        boxprops=dict(facecolor="#3498db", color="#2c3e50"),
        medianprops=dict(color="red", linewidth=2),
    )
    axes[1].set_xticklabels(FEATURE_COLS, rotation=20)
    axes[1].set_title("Feature Distribution After Cleaning")
    axes[1].tick_params(axis="x", rotation=20)

    fig.subplots_adjust(left=0.06, right=0.98, top=0.86, bottom=0.2, wspace=0.22)
    plt.savefig(OUTPUT_DIR / "data_cleaning.png", dpi=150, bbox_inches="tight")
    plt.close(fig)
    print("[+] Saved: outputs/data_cleaning.png")


# ---------------------------------------------------------------------------
# 3. Exploratory plots
# ---------------------------------------------------------------------------
def plot_eda(df: pd.DataFrame) -> None:
    print(f"\nLabel Distribution:\n{df[TARGET_COL].value_counts()}")
    print(f"\n{df.describe()}")

    fig, axes = plt.subplots(2, 3, figsize=(15, 9), constrained_layout=True)
    fig.suptitle(
        "Feature Distributions - IP Spoofing Dataset",
        fontsize=14,
        fontweight="bold",
    )

    for i, feature in enumerate(FEATURE_COLS):
        ax = axes[i // 3][i % 3]
        df.groupby(TARGET_COL)[feature].plot(
            kind="hist", alpha=0.6, bins=30, legend=True, ax=ax
        )
        ax.set_title(feature)
        ax.legend(["Normal (0)", "IP Spoofing (1)"])

    ax_corr = axes[1][2]
    sns.heatmap(
        df[FEATURE_COLS + [TARGET_COL]].corr(),
        annot=True,
        fmt=".2f",
        cmap="coolwarm",
        ax=ax_corr,
        linewidths=0.5,
    )
    ax_corr.set_title("Correlation Heatmap")

    plt.savefig(OUTPUT_DIR / "eda_plots.png", dpi=150, bbox_inches="tight")
    plt.close(fig)
    print("[+] Saved: outputs/eda_plots.png")


# ---------------------------------------------------------------------------
# 4. Prepare (noise + label flip + split + scaling)
# ---------------------------------------------------------------------------
def prepare_data(df: pd.DataFrame):
    X = df[FEATURE_COLS].copy()
    y = df[TARGET_COL].copy()

    np.random.seed(RANDOM_STATE)

    # Additive Gaussian noise, sigma proportional to each feature's spread.
    for col in FEATURE_COLS:
        X[col] += np.random.normal(0, X[col].std() * NOISE_LEVEL, size=len(X))

    # Flip a share of the labels so some rows are deliberately wrong.
    flip_idx = np.random.choice(
        len(y), size=int(LABEL_FLIP_RATE * len(y)), replace=False
    )
    y.iloc[flip_idx] = 1 - y.iloc[flip_idx]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=TEST_SIZE, random_state=RANDOM_STATE, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    print(f"\n[+] Train: {X_train.shape[0]} | Test: {X_test.shape[0]}")
    return X_train, X_test, y_train, y_test, X_train_scaled, X_test_scaled, scaler


# ---------------------------------------------------------------------------
# 5. Train and compare
# ---------------------------------------------------------------------------
def build_models() -> dict:
    return {
        "Logistic Regression": LogisticRegression(
            max_iter=1000, random_state=RANDOM_STATE
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=100, random_state=RANDOM_STATE
        ),
        "Gradient Boosting": GradientBoostingClassifier(
            n_estimators=100, random_state=RANDOM_STATE
        ),
    }


def train_models(models, X_train, y_train, X_test, y_test, X_train_scaled, X_test_scaled):
    results = {}
    print("\n[+] Training models...\n")

    for name, model in models.items():
        # Only the linear model needs standardised inputs.
        uses_scaling = name == "Logistic Regression"
        X_tr = X_train_scaled if uses_scaling else X_train
        X_te = X_test_scaled if uses_scaling else X_test

        model.fit(X_tr, y_train)
        y_pred = model.predict(X_te)
        y_pred_prob = model.predict_proba(X_te)[:, 1]

        accuracy = accuracy_score(y_test, y_pred)
        auc = roc_auc_score(y_test, y_pred_prob)
        cv_accuracy = cross_val_score(
            model, X_tr, y_train, cv=5, scoring="accuracy"
        ).mean()

        results[name] = {
            "model": model,
            "y_pred": y_pred,
            "y_pred_prob": y_pred_prob,
            "accuracy": accuracy,
            "auc": auc,
            "cv_accuracy": cv_accuracy,
        }

        print(f"  {'-' * 45}")
        print(f"  {name}")
        print(f"     Accuracy    : {accuracy:.4f} ({accuracy * 100:.2f}%)")
        print(f"     ROC-AUC     : {auc:.4f}")
        print(f"     CV Accuracy : {cv_accuracy:.4f}")

    return results


# ---------------------------------------------------------------------------
# 6. Evaluation figures
# ---------------------------------------------------------------------------
def plot_evaluation(results: dict, best_name: str, y_test) -> None:
    best = results[best_name]

    fig, axes = plt.subplots(1, 3, figsize=(18, 5))
    fig.suptitle(
        f"Model Evaluation - Best: {best_name}", fontsize=13, fontweight="bold"
    )

    cm = confusion_matrix(y_test, best["y_pred"])
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        ax=axes[0],
        xticklabels=["Normal", "IP Spoofing"],
        yticklabels=["Normal", "IP Spoofing"],
    )
    axes[0].set_title("Confusion Matrix")
    axes[0].set_ylabel("Actual")
    axes[0].set_xlabel("Predicted")

    for name, res in results.items():
        fpr, tpr, _ = roc_curve(y_test, res["y_pred_prob"])
        axes[1].plot(fpr, tpr, label=f"{name} (AUC={res['auc']:.3f})")
    axes[1].plot([0, 1], [0, 1], "k--")
    axes[1].set_title("ROC Curves")
    axes[1].set_xlabel("False Positive Rate")
    axes[1].set_ylabel("True Positive Rate")
    axes[1].legend(fontsize=8)

    best_model = best["model"]
    if hasattr(best_model, "feature_importances_"):
        weights = best_model.feature_importances_
        colour = "steelblue"
        title = "Feature Importance"
    else:
        weights = np.abs(best_model.coef_[0])
        colour = "coral"
        title = "Feature Coefficients (LR)"

    order = np.argsort(weights)[::-1]
    axes[2].bar(range(len(FEATURE_COLS)), weights[order], color=colour)
    axes[2].set_xticks(range(len(FEATURE_COLS)))
    axes[2].set_xticklabels(
        [FEATURE_COLS[i] for i in order], rotation=20, ha="right"
    )
    axes[2].set_title(title)

    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / "model_evaluation.png", dpi=150, bbox_inches="tight")
    plt.close(fig)
    print("[+] Saved: outputs/model_evaluation.png")


def plot_model_comparison(results: dict) -> None:
    """Side-by-side bars of the three headline metrics per model."""
    names = list(results)
    accuracy = [results[n]["accuracy"] for n in names]
    auc = [results[n]["auc"] for n in names]
    cv = [results[n]["cv_accuracy"] for n in names]

    x = np.arange(len(names))
    width = 0.26

    fig, ax = plt.subplots(figsize=(10, 5))
    ax.bar(x - width, accuracy, width, label="Test accuracy", color="#2e86de")
    ax.bar(x, auc, width, label="ROC-AUC", color="#10ac84")
    ax.bar(x + width, cv, width, label="5-fold CV accuracy", color="#ee5253")

    for i in range(len(names)):
        for offset, values in ((-width, accuracy), (0, auc), (width, cv)):
            ax.text(
                i + offset,
                values[i] + 0.005,
                f"{values[i]:.3f}",
                ha="center",
                fontsize=8,
            )

    ax.set_xticks(x)
    ax.set_xticklabels(names)
    ax.set_ylim(0, 1.08)  # bars start at zero, so the lengths are honest
    ax.set_ylabel("Score")
    ax.set_title("Model Comparison (measured on the noisy test split)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3,
              fontsize=9, frameon=False)
    ax.grid(axis="y", alpha=0.3)

    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / "model_comparison.png", dpi=150, bbox_inches="tight")
    plt.close(fig)
    print("[+] Saved: outputs/model_comparison.png")


# ---------------------------------------------------------------------------
# 7. Single-flow prediction - this is the shape a firewall hook would call
# ---------------------------------------------------------------------------
def predict_flow(model, scaler, name, packet_count, avg_packet_size,
                 flow_duration, req_frequency, payload_entropy):
    features = pd.DataFrame(
        [[packet_count, avg_packet_size, flow_duration, req_frequency, payload_entropy]],
        columns=FEATURE_COLS,
    )
    if name == "Logistic Regression":
        features = scaler.transform(features)

    prediction = model.predict(features)[0]
    attack_probability = model.predict_proba(features)[0][1]

    label = "ATTACK - IP Spoofing/DoS" if prediction == 1 else "NORMAL"
    print(f"\n[*] Result   : {label}")
    print(f"[*] P(attack): {attack_probability * 100:.1f}%")
    return prediction, attack_probability


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    df = load_data(DATA_PATH)
    df, outlier_report = clean_data(df)
    plot_cleaning_summary(df, outlier_report)
    plot_eda(df)

    (X_train, X_test, y_train, y_test,
     X_train_scaled, X_test_scaled, scaler) = prepare_data(df)

    results = train_models(
        build_models(), X_train, y_train, X_test, y_test,
        X_train_scaled, X_test_scaled,
    )

    # Pick the model with the highest ROC-AUC on the held-out split.
    best_name = max(results, key=lambda k: results[k]["auc"])
    best = results[best_name]

    print(f"\n[+] Best Model: {best_name}  (AUC = {best['auc']:.4f})")
    print("\nClassification Report:")
    print(
        classification_report(
            y_test, best["y_pred"], target_names=["Normal", "IP Spoofing/DoS"]
        )
    )

    plot_evaluation(results, best_name, y_test)
    plot_model_comparison(results)

    print("\n" + "=" * 55)
    print("  Example Predictions")
    print("=" * 55)
    predict_flow(best["model"], scaler, best_name, 3500, 900, 450, 0.75, 1.3)
    predict_flow(best["model"], scaler, best_name, 120, 150, 300, 5.2, 4.1)

    print(f"\n[+] Done! Best Model: {best_name}")
    print(f"    Accuracy : {best['accuracy'] * 100:.2f}%")
    print(f"    ROC-AUC  : {best['auc']:.4f}")


if __name__ == "__main__":
    main()
