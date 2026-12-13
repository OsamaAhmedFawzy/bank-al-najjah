"""
Bank Al-Najjah - AI security dashboard
======================================

A Streamlit dashboard that implements the three traffic states of the final
project report (chapter 8):

  1. Trusted Internal Network - the source address belongs to the bank's own
     subnets, so the flow is trusted and the model is not called at all.
  2. Normal Traffic - the trained model reads the flow as ordinary traffic.
  3. Attack Detected - the trained model reads the flow as IP spoofing / DoS.

The trust check is a rule on Source_IP, not a third class of the model. The
model is binary: 0 = normal, 1 = malicious (report section 7.2.3).

    streamlit run app/streamlit_app.py

The model is trained when the app starts (cached afterwards) with the same
pipeline, seed and settings as model/train_model.py, so the numbers in the
"Model results" tab are the numbers the script prints.
"""

import html
import ipaddress
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from model import train_model as tm  # noqa: E402

OUTPUTS = ROOT / "outputs"

# ---------------------------------------------------------------------------
# Internal bank network - report section 5.3. Every internal subnet sits behind
# the BaNk (port2) interface of the FortiGate, so an address in one of these
# ranges is an internal host and needs no model inspection.
# ---------------------------------------------------------------------------
INTERNAL_SUBNETS = [
    ("192.168.30.0/24", "Branch 1 - primary user network"),
    ("192.168.40.0/24", "Branch 1 - secondary network segment"),
    ("192.168.10.0/24", "Branch 2 - primary network segment"),
    ("192.168.20.0/24", "Branch 2 - secondary network segment"),
]
INTERNAL_NETWORKS = [(ipaddress.ip_network(cidr), label) for cidr, label in INTERNAL_SUBNETS]

TRUSTED = "Trusted Internal"
NORMAL = "Normal"
ATTACK = "Attack Detected"

STATE_STYLE = {
    TRUSTED: {"colour": "#1c6dd0", "tint": "#e9f1fc"},
    NORMAL: {"colour": "#1a7f4b", "tint": "#e8f6ee"},
    ATTACK: {"colour": "#c62828", "tint": "#fdeceb"},
}

FEATURE_HELP = {
    "Packet_Count": "Packets in the flow",
    "Avg_Packet_Size": "Mean packet size in bytes",
    "Flow_Duration": "Flow duration in milliseconds",
    "Req_Frequency": "Requests per unit time",
    "Payload_Entropy": "Shannon entropy of the payload",
}

# Typical values, only used to prefill the form.
PRESETS = {
    "Internal host (trusted)": {
        "Source_IP": "192.168.30.100",
        "Packet_Count": 130,
        "Avg_Packet_Size": 780,
        "Flow_Duration": 1900,
        "Req_Frequency": 0.5,
        "Payload_Entropy": 4.0,
    },
    "Normal flow (external)": {
        "Source_IP": "203.0.113.44",
        "Packet_Count": 115,
        "Avg_Packet_Size": 810,
        "Flow_Duration": 2050,
        "Req_Frequency": 0.4,
        "Payload_Entropy": 4.1,
    },
    "Attack flow (external)": {
        "Source_IP": "45.155.205.233",
        "Packet_Count": 3100,
        "Avg_Packet_Size": 68,
        "Flow_Duration": 280,
        "Req_Frequency": 520.0,
        "Payload_Entropy": 1.3,
    },
}

CSS = """
<style>
.state-card {
    border-radius: 10px;
    padding: 18px 22px 16px 22px;
    margin-bottom: 6px;
}
.state-tag {
    font-size: 0.78rem;
    font-weight: 700;
    letter-spacing: 0.09em;
    text-transform: uppercase;
}
.state-title {
    font-size: 1.65rem;
    font-weight: 700;
    margin: 2px 0 2px 0;
}
.state-ip {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.92rem;
    opacity: 0.85;
    margin-bottom: 12px;
}
.state-row {
    font-size: 0.95rem;
    margin: 5px 0;
}
.state-label {
    font-weight: 600;
}
.state-rec {
    margin-top: 12px;
    padding-top: 10px;
    border-top: 1px solid rgba(0,0,0,0.10);
    font-size: 0.95rem;
}
.idle-card {
    border: 1px dashed #b9c2cf;
    border-radius: 10px;
    padding: 26px 22px;
    color: #5b6572;
    font-size: 0.95rem;
}
</style>
"""


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------
@st.cache_resource(show_spinner="Training the model on the dataset...")
def load_pipeline():
    """Train once per server process and keep the artefacts in memory."""
    df = tm.load_data(tm.DATA_PATH)
    df, _ = tm.clean_data(df)
    (X_train, X_test, y_train, y_test,
     X_train_scaled, X_test_scaled, scaler) = tm.prepare_data(df)

    results = tm.train_models(
        tm.build_models(), X_train, y_train, X_test, y_test,
        X_train_scaled, X_test_scaled,
    )
    best_name = max(results, key=lambda k: results[k]["auc"])
    return best_name, results, scaler, y_test


def predict(model, scaler, best_name, values):
    """Run one flow through the trained model. Mirrors tm.predict_flow()."""
    row = pd.DataFrame([values], columns=tm.FEATURE_COLS)
    if best_name == "Logistic Regression":
        row = scaler.transform(row)
    label = int(model.predict(row)[0])
    probability = float(model.predict_proba(row)[0][1])
    return label, probability


# ---------------------------------------------------------------------------
# Three-state logic
# ---------------------------------------------------------------------------
def internal_zone(ip):
    """Return the internal subnet an address belongs to, or None."""
    address = ipaddress.ip_address(ip)
    for network, label in INTERNAL_NETWORKS:
        if address in network:
            return f"{network} ({label})"
    return None


def risk_level(state, p_attack):
    if state == TRUSTED:
        return "None - internal host, not inspected"
    if state == NORMAL:
        return "Low" if p_attack < 0.20 else "Low, but the flow sits near the decision boundary"
    return "High" if p_attack >= 0.80 else "Elevated"


def recommendation(state):
    if state == TRUSTED:
        return (
            "Source address is inside the bank network. The firewall policy for that "
            "subnet covers it, so the flow is trusted without a model call."
        )
    if state == NORMAL:
        return (
            "Allow the flow. It matches the normal traffic profile in the training "
            "data, so the firewall would let it through."
        )
    return (
        "Block the source address at the firewall and review its recent sessions. "
        "In this repository the block is only a recommendation: there is no "
        "firewall hook wired up."
    )


def run_scan(ip, values, model, scaler, best_name):
    zone = internal_zone(ip)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if zone is not None:
        return {
            "time": stamp,
            "Source_IP": ip,
            "state": TRUSTED,
            "confidence": None,
            "p_attack": None,
            "risk": risk_level(TRUSTED, None),
            "decision": "rule on Source_IP",
            "zone": zone,
            "values": values,
        }

    label, p_attack = predict(model, scaler, best_name, [values[c] for c in tm.FEATURE_COLS])
    state = ATTACK if label == 1 else NORMAL
    confidence = p_attack if label == 1 else 1.0 - p_attack

    return {
        "time": stamp,
        "Source_IP": ip,
        "state": state,
        "confidence": confidence,
        "p_attack": p_attack,
        "risk": risk_level(state, p_attack),
        "decision": best_name,
        "zone": "external to the bank network",
        "values": values,
    }


def render_card(result):
    style = STATE_STYLE[result["state"]]
    confidence = (
        "not computed - the model was not called"
        if result["confidence"] is None
        else f"{result['confidence'] * 100:.1f}%"
    )
    p_attack = (
        "not computed"
        if result["p_attack"] is None
        else f"{result['p_attack'] * 100:.1f}%"
    )

    st.markdown(
        f"""
<div class="state-card" style="background:{style['tint']};border-left:8px solid {style['colour']};">
  <div class="state-title" style="color:{style['colour']};">{html.escape(result['state'])}</div>
  <div class="state-ip">Source_IP {html.escape(result['Source_IP'])}</div>
  <div class="state-row"><span class="state-label">Confidence:</span> {confidence}</div>
  <div class="state-row"><span class="state-label">P(attack):</span> {p_attack}</div>
  <div class="state-row"><span class="state-label">Risk level:</span> {html.escape(result['risk'])}</div>
  <div class="state-row"><span class="state-label">Zone:</span> {html.escape(result['zone'])}</div>
  <div class="state-row"><span class="state-label">Decision by:</span> {html.escape(result['decision'])}</div>
  <div class="state-rec">{html.escape(recommendation(result['state']))}</div>
</div>
""",
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Form state
# ---------------------------------------------------------------------------
def init_state():
    if "scan_history" not in st.session_state:
        st.session_state.scan_history = []
    if "last_result" not in st.session_state:
        st.session_state.last_result = None
    defaults = PRESETS["Internal host (trusted)"]
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def apply_preset():
    preset = PRESETS[st.session_state.preset_choice]
    for key, value in preset.items():
        st.session_state[key] = value


# ---------------------------------------------------------------------------
# Tabs
# ---------------------------------------------------------------------------
def dashboard_tab(best_name, results, scaler):
    best = results[best_name]
    history = st.session_state.scan_history
    counts = Counter(item["state"] for item in history)

    st.subheader("Scan a traffic flow")
    st.caption(
        "Enter the source address of the flow and the five traffic features from "
        "report chapter 7. An address inside the bank subnets is trusted on the "
        "spot; anything else goes to the trained model."
    )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Scans in this session", len(history))
    m2.metric("Trusted internal", counts.get(TRUSTED, 0))
    m3.metric("Normal", counts.get(NORMAL, 0))
    m4.metric("Attack detected", counts.get(ATTACK, 0))

    left, right = st.columns([1.0, 1.1], gap="large")

    with left:
        st.radio(
            "Prefill the form with",
            list(PRESETS),
            horizontal=True,
            key="preset_choice",
            on_change=apply_preset,
        )

        with st.form("scan_form"):
            st.text_input(
                "Source_IP",
                key="Source_IP",
                help="Source address of the flow. Checked against the bank subnets first.",
            )
            col_a, col_b = st.columns(2)
            with col_a:
                st.number_input("Packet_Count", min_value=0, max_value=100000,
                                step=1, key="Packet_Count",
                                help=FEATURE_HELP["Packet_Count"])
                st.number_input("Flow_Duration", min_value=0, max_value=1000000,
                                step=1, key="Flow_Duration",
                                help=FEATURE_HELP["Flow_Duration"])
                st.number_input("Payload_Entropy", min_value=0.0, max_value=8.0,
                                step=0.1, key="Payload_Entropy",
                                help=FEATURE_HELP["Payload_Entropy"])
            with col_b:
                st.number_input("Avg_Packet_Size", min_value=0, max_value=65000,
                                step=1, key="Avg_Packet_Size",
                                help=FEATURE_HELP["Avg_Packet_Size"])
                st.number_input("Req_Frequency", min_value=0.0, max_value=100000.0,
                                step=0.1, key="Req_Frequency",
                                help=FEATURE_HELP["Req_Frequency"])
            submitted = st.form_submit_button("Scan flow", type="primary", width="stretch")

        if submitted:
            ip = (st.session_state.Source_IP or "").strip()
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                st.error(f"'{ip}' is not a valid IPv4 or IPv6 address.")
            else:
                values = {c: st.session_state[c] for c in tm.FEATURE_COLS}
                result = run_scan(ip, values, best["model"], scaler, best_name)
                st.session_state.last_result = result
                st.session_state.scan_history.insert(0, result)
                # Re-render so the counters above and the card both show this scan.
                st.rerun()

    with right:
        if st.session_state.last_result is None:
            st.markdown(
                '<div class="idle-card">No scan yet. Pick a preset and press '
                '<b>Scan flow</b> to see the three states: trusted internal (blue), '
                'normal (green) and attack detected (red).</div>',
                unsafe_allow_html=True,
            )
        else:
            render_card(st.session_state.last_result)
            st.caption(
                "Confidence is the probability of the class that was chosen. The "
                "model is binary; the trust check above it is a rule on Source_IP, "
                "not a third class."
            )

    st.divider()
    st.subheader("Scan history")
    if not history:
        st.caption("Nothing scanned yet.")
        return

    table = pd.DataFrame(
        [
            {
                "Time": item["time"],
                "Source_IP": item["Source_IP"],
                "State": item["state"],
                "Confidence": (
                    "-" if item["confidence"] is None
                    else f"{item['confidence'] * 100:.1f}%"
                ),
                "P(attack)": (
                    "-" if item["p_attack"] is None
                    else f"{item['p_attack'] * 100:.1f}%"
                ),
                "Risk level": item["risk"],
                "Decision by": item["decision"],
            }
            for item in history
        ]
    )
    st.dataframe(table, hide_index=True, width="stretch")

    with st.expander("Feature values behind each scan"):
        detail = pd.DataFrame(
            [
                {"Time": item["time"], "Source_IP": item["Source_IP"], **item["values"]}
                for item in history
            ]
        )
        st.dataframe(detail, hide_index=True, width="stretch")

    if st.button("Clear history"):
        st.session_state.scan_history = []
        st.session_state.last_result = None
        st.rerun()

def results_tab(best_name, results, y_test):
    best = results[best_name]

    st.subheader("What this training run produced")
    st.caption(
        "Same pipeline, seed and split as model/train_model.py: 800 training rows, "
        "200 test rows, 8% of labels flipped at random before the split."
    )

    table = pd.DataFrame(
        {
            "Model": list(results),
            "Test accuracy": [results[n]["accuracy"] for n in results],
            "ROC-AUC": [results[n]["auc"] for n in results],
            "5-fold CV accuracy": [results[n]["cv_accuracy"] for n in results],
        }
    )
    st.dataframe(
        table.style.format(
            {"Test accuracy": "{:.4f}", "ROC-AUC": "{:.4f}",
             "5-fold CV accuracy": "{:.4f}"}
        ),
        hide_index=True,
        width="stretch",
    )

    st.markdown(f"**Selected model:** {best_name} (highest ROC-AUC)")

    raw = tm.classification_report(
        y_test, best["y_pred"],
        target_names=["Normal", "IP Spoofing/DoS"],
        output_dict=True,
    )

    rows = []
    for name in ["Normal", "IP Spoofing/DoS", "macro avg", "weighted avg"]:
        entry = raw[name]
        rows.append(
            {
                "Class": name,
                "Precision": f"{entry['precision']:.2f}",
                "Recall": f"{entry['recall']:.2f}",
                "F1": f"{entry['f1-score']:.2f}",
                "Support": f"{int(entry['support'])}",
            }
        )
    st.markdown(f"**Accuracy on the test split:** {raw['accuracy']:.2f}")
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")

    for figure, caption in (
        ("model_evaluation.png", "Confusion matrix, ROC curves and feature weights"),
        ("model_comparison.png", "The three models side by side"),
    ):
        path = OUTPUTS / figure
        if path.exists():
            st.image(str(path), caption=caption)


def data_tab():
    st.subheader("The dataset and what the numbers mean")
    st.markdown(
        """
**The data is generated, not captured.** The two CSV files in `data/` hold the
same 1,000 rows (500 normal, 500 attack) and carry no source, capture method or
generation script. Each feature is drawn from a range that depends on the label,
and the classes barely overlap, which is what synthetic traffic data looks like.

**The headline accuracy is measured on degraded labels.** `model/train_model.py`
adds Gaussian noise and flips 8% of the labels before it splits the data, so 92%
is a score against rows that were deliberately mislabelled. With clean labels
all three models reach 1.000, which says the five features separate this dataset
almost perfectly - a property of the data, not a real-world detection rate.
"""
    )

    st.markdown("**Same seed, same split, different degradation settings:**")
    st.dataframe(
        pd.DataFrame(
            [
                {"Noise": "0.5 (default)", "Label flips": "8% (default)",
                 "Logistic Regression": "0.9200", "Random Forest": "0.9200",
                 "Gradient Boosting": "0.9100"},
                {"Noise": "0.0", "Label flips": "8%",
                 "Logistic Regression": "0.9200", "Random Forest": "0.9200",
                 "Gradient Boosting": "0.9200"},
                {"Noise": "0.5", "Label flips": "0%",
                 "Logistic Regression": "1.0000", "Random Forest": "1.0000",
                 "Gradient Boosting": "0.9950"},
                {"Noise": "0.0", "Label flips": "0%",
                 "Logistic Regression": "1.0000", "Random Forest": "1.0000",
                 "Gradient Boosting": "1.0000"},
            ]
        ),
        hide_index=True,
        width="stretch",
    )

    st.markdown(
        f"""
**Internal subnets used for the trust rule** (report section 5.3, all behind the
FortiGate's BaNk port2 interface):

| Subnet | Segment |
| --- | --- |
"""
        + "\n".join(f"| `{cidr}` | {label} |" for cidr, label in INTERNAL_SUBNETS)
        + """

The trust check is a rule on `Source_IP`. It is not a third class of the model:
the model has two outputs, 0 = normal and 1 = malicious.
"""
    )


# ---------------------------------------------------------------------------
def main():
    st.set_page_config(
        page_title="Bank Al-Najjah - AI Security Dashboard",
        page_icon=":material/security:",
        layout="wide",
    )
    st.markdown(CSS, unsafe_allow_html=True)
    init_state()

    best_name, results, scaler, y_test = load_pipeline()

    st.title("Bank Al-Najjah - AI Security Dashboard")
    st.caption(
        "Graduation project, Qena University, Faculty of Computer Science and "
        "Information Technology, 2025/2026. Three traffic states from the final "
        "report: trusted internal, normal, attack detected."
    )

    st.warning(
        "**Read this before you trust the numbers.** The dataset is generated, not "
        "captured from bank traffic. The 92% accuracy is measured after the training "
        "script deliberately adds noise and flips 8% of the labels; on clean labels "
        "all three models score 1.000, so the data is trivially separable and 92% is "
        "not a real-world detection rate. This app also has no firewall hook: an "
        "attack verdict is a recommendation, not a block."
    )

    dashboard, model_tab, data = st.tabs(["Dashboard", "Model results", "Dataset & limits"])
    with dashboard:
        dashboard_tab(best_name, results, scaler)
    with model_tab:
        results_tab(best_name, results, y_test)
    with data:
        data_tab()


if __name__ == "__main__":
    main()
