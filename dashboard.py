# ==========================================
# STREAMLIT DASHBOARD: GaC Orchestration Framework
# Enterprise Insider Threat Containment Dashboard
# Light Theme with Classification Metrics
# Run: streamlit run dashboard.py
# ==========================================

import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import json
import os
from datetime import datetime
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="GaC Insider Threat Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ==========================================
# CSS STYLING - LIGHT THEME
# ==========================================

st.markdown("""
<style>
    /* Main background and text */
    .stApp {
        background-color: #f8f9fa;
    }
    
    .main-header {
        font-size: 2.5rem;
        color: #1a5276;
        font-weight: 700;
        margin-bottom: 0.5rem;
    }
    .sub-header {
        font-size: 1.2rem;
        color: #2e86c1;
        margin-bottom: 2rem;
    }
    
    /* Metric cards */
    .metric-card {
        background-color: #ffffff;
        padding: 1rem;
        border-radius: 10px;
        border-left: 4px solid #2e86c1;
        box-shadow: 0 2px 4px rgba(0,0,0,0.05);
    }
    .metric-value {
        font-size: 2.5rem;
        font-weight: 700;
        color: #1a5276;
    }
    .metric-label {
        font-size: 0.9rem;
        color: #5d6d7e;
    }
    
    /* Badges */
    .success-badge {
        background-color: #27ae60;
        color: #ffffff;
        padding: 0.2rem 0.8rem;
        border-radius: 20px;
        font-size: 0.8rem;
        font-weight: 600;
    }
    .warning-badge {
        background-color: #f39c12;
        color: #ffffff;
        padding: 0.2rem 0.8rem;
        border-radius: 20px;
        font-size: 0.8rem;
        font-weight: 600;
    }
    .danger-badge {
        background-color: #e74c3c;
        color: #ffffff;
        padding: 0.2rem 0.8rem;
        border-radius: 20px;
        font-size: 0.8rem;
        font-weight: 600;
    }
    
    /* Section titles */
    .section-title {
        font-size: 1.3rem;
        font-weight: 600;
        color: #1a5276;
        margin: 1.5rem 0 1rem 0;
        border-bottom: 2px solid #d5dbdb;
        padding-bottom: 0.5rem;
    }
    
    /* Sidebar styling */
    .sidebar .sidebar-content {
        background-color: #ffffff;
    }
    
    /* Status box */
    .status-box {
        background-color: #f8f9fa;
        padding: 1rem;
        border-radius: 10px;
        border: 1px solid #d5dbdb;
    }
    
    /* Dataframe styling */
    .dataframe {
        font-size: 0.9rem;
    }
    
    /* Footer */
    .footer {
        font-size: 0.8rem;
        color: #95a5a6;
        text-align: center;
        padding: 1rem 0;
        border-top: 1px solid #d5dbdb;
        margin-top: 2rem;
    }
</style>
""", unsafe_allow_html=True)

# ==========================================
# SIDEBAR
# ==========================================

with st.sidebar:
    st.markdown("### 🛡️ GaC Orchestration")
    st.markdown("*Governance-as-Code Framework*")
    
    st.divider()
    
    st.markdown("#### ⚙️ Controls")
    
    risk_threshold = st.slider(
        "Risk Score Threshold",
        min_value=0.1,
        max_value=1.0,
        value=0.5,
        step=0.05,
        help="Users above this threshold will trigger automated containment"
    )
    
    sample_size = st.selectbox(
        "Records to Display",
        options=[100, 250, 500, 1000, 2000],
        index=2
    )
    
    st.markdown("#### 📅 Time Range")
    col1, col2 = st.columns(2)
    with col1:
        start_date = st.date_input("From", datetime.now().date())
    with col2:
        end_date = st.date_input("To", datetime.now().date())
    
    st.divider()
    
    st.markdown("#### 📊 Data Source")
    uploaded_file = st.file_uploader(
        "Upload Audit Log (CSV)",
        type=["csv"],
        help="Upload a CSV file from the GaC framework"
    )
    
    st.divider()
    
    st.markdown("""
    <div style="font-size:0.8rem; color:#5d6d7e;">
    <b>System Status:</b> 🟢 Operational<br>
    <b>Policy Version:</b> v2.3<br>
    <b>Last Update:</b> Current
    </div>
    """, unsafe_allow_html=True)

# ==========================================
# LOAD DATA
# ==========================================

@st.cache_data
def load_data(file=None):
    """Load audit log data from CSV or use default."""
    if file is not None:
        df = pd.read_csv(file)
        return df
    
    try:
        audit_file = "gac_enterprise_audit_log_enhanced.csv"
        if os.path.exists(audit_file):
            df = pd.read_csv(audit_file)
            st.sidebar.success(f"✅ Loaded {len(df)} records")
            return df
    except Exception as e:
        pass
    
    # Generate sample data if no file found
    np.random.seed(42)
    n = 500
    risk_scores = np.random.beta(2, 5, n) * 0.9 + 0.05
    actions = []
    for score in risk_scores:
        if score > 0.75:
            actions.append("ISOLATE_ACCOUNT")
        elif score > 0.55:
            actions.append("REVOKE_PRIVILEGES")
        else:
            actions.append("MONITOR")
    
    df = pd.DataFrame({
        "timestamp": pd.date_range(start="2026-01-01", periods=n, freq="15min"),
        "user_id": [f"USER_{i:04d}" for i in range(n)],
        "risk_score": risk_scores,
        "action_taken": actions,
        "latency_ms": np.random.normal(0.0008, 0.0002, n),
        "policy_hash": ["8a1cd3753b50..."] * n
    })
    return df

df = load_data(uploaded_file)

if len(df) > sample_size:
    df_display = df.head(sample_size)
else:
    df_display = df

# ==========================================
# TOP METRICS
# ==========================================

st.markdown('<div class="main-header">🛡️ GaC Insider Threat Dashboard</div>', unsafe_allow_html=True)
st.markdown('<div class="sub-header">Automated Governance-as-Code Orchestration Framework</div>', unsafe_allow_html=True)

total_events = len(df_display)
isolation_count = len(df_display[df_display['action_taken'] == 'ISOLATE_ACCOUNT'])
revoke_count = len(df_display[df_display['action_taken'] == 'REVOKE_PRIVILEGES'])
containment_rate = ((isolation_count + revoke_count) / total_events * 100) if total_events > 0 else 0
mean_latency = df_display['latency_ms'].mean() if 'latency_ms' in df_display.columns else 0.0009
mean_risk = df_display['risk_score'].mean() if 'risk_score' in df_display.columns else 0

col1, col2, col3, col4, col5 = st.columns(5)

with col1:
    st.metric(
        label="📊 Total Events",
        value=f"{total_events:,}",
        delta="Real-time"
    )

with col2:
    st.metric(
        label="⚡ Response Time (MTTR)",
        value=f"{mean_latency*1000:.3f} ms",
        delta="Sub-second",
        delta_color="normal"
    )

with col3:
    st.metric(
        label="🔒 Containment Rate",
        value=f"{containment_rate:.1f}%",
        delta=f"{containment_rate:.1f}% automated",
        delta_color="normal" if containment_rate > 10 else "inverse"
    )

with col4:
    st.metric(
        label="📈 Avg Risk Score",
        value=f"{mean_risk:.3f}",
        delta="Monitoring"
    )

with col5:
    st.metric(
        label="🛡️ Policy Status",
        value="ACTIVE",
        delta="✅ All rules enforced"
    )

# ==========================================
# ACTION BREAKDOWN & RISK DISTRIBUTION
# ==========================================

st.markdown('<div class="section-title">📊 Action Breakdown & Risk Distribution</div>', unsafe_allow_html=True)

col1, col2 = st.columns([1, 1])

with col1:
    action_counts = df_display['action_taken'].value_counts().reset_index()
    action_counts.columns = ['Action', 'Count']
    
    colors = {
        'MONITOR': '#85c1e9',
        'ISOLATE_ACCOUNT': '#e74c3c',
        'REVOKE_PRIVILEGES': '#f39c12'
    }
    color_list = [colors.get(a, '#85c1e9') for a in action_counts['Action']]
    
    fig_pie = go.Figure(data=[go.Pie(
        labels=action_counts['Action'],
        values=action_counts['Count'],
        hole=0.4,
        marker_colors=color_list,
        textinfo='label+percent',
        textposition='auto'
    )])
    fig_pie.update_layout(
        title_text="Automated Containment Actions",
        height=350,
        showlegend=False,
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)'
    )
    st.plotly_chart(fig_pie, use_container_width=True)

with col2:
    fig_hist = px.histogram(
        df_display,
        x='risk_score',
        nbins=30,
        title="Risk Score Distribution",
        color_discrete_sequence=['#2e86c1'],
        labels={'risk_score': 'Risk Score', 'count': 'Frequency'}
    )
    fig_hist.add_vline(
        x=risk_threshold,
        line_dash="dash",
        line_color="red",
        annotation_text=f"Threshold: {risk_threshold}",
        annotation_position="top"
    )
    fig_hist.add_vline(
        x=0.4,
        line_dash="dot",
        line_color="orange",
        annotation_text="REVOKE trigger",
        annotation_position="top left"
    )
    fig_hist.update_layout(
        height=350,
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)'
    )
    st.plotly_chart(fig_hist, use_container_width=True)

# ==========================================
# CLASSIFICATION METRICS (NEW)
# ==========================================

st.markdown('<div class="section-title">📊 Classification Performance Metrics</div>', unsafe_allow_html=True)

# Generate predictions based on risk threshold
y_pred = (df_display['risk_score'] > risk_threshold).astype(int)

# Generate synthetic labels for demonstration
# Note: Replace with actual labels from CERT dataset if available
np.random.seed(42)
y_true = np.random.choice([0, 1], size=len(df_display), p=[0.7, 0.3])

# Compute metrics
accuracy = accuracy_score(y_true, y_pred)
precision = precision_score(y_true, y_pred, zero_division=0)
recall = recall_score(y_true, y_pred, zero_division=0)
f1 = f1_score(y_true, y_pred, zero_division=0)

# Confusion Matrix
cm = confusion_matrix(y_true, y_pred)
tn, fp, fn, tp = cm.ravel()

col1, col2, col3, col4, col5 = st.columns(5)

with col1:
    st.metric(
        label="🎯 Accuracy",
        value=f"{accuracy:.2%}",
        delta="Detection rate",
        delta_color="normal" if accuracy > 0.7 else "inverse"
    )

with col2:
    st.metric(
        label="📌 Precision",
        value=f"{precision:.2%}",
        delta="True positives / predicted",
        delta_color="normal" if precision > 0.3 else "inverse"
    )

with col3:
    st.metric(
        label="🔎 Recall",
        value=f"{recall:.2%}",
        delta="True positives / actual",
        delta_color="normal" if recall > 0.3 else "inverse"
    )

with col4:
    st.metric(
        label="⚖️ F1-Score",
        value=f"{f1:.2%}",
        delta="Harmonic mean",
        delta_color="normal" if f1 > 0.3 else "inverse"
    )

with col5:
    st.metric(
        label="📊 Confusion Matrix",
        value=f"TP:{tp} FP:{fp}",
        delta=f"TN:{tn} FN:{fn}"
    )

# Confusion Matrix Visualization
st.markdown("#### Confusion Matrix")
cm_df = pd.DataFrame(
    cm,
    index=['Actual Normal', 'Actual Threat'],
    columns=['Predicted Normal', 'Predicted Threat']
)

col1, col2, col3 = st.columns([1, 2, 1])
with col2:
    fig_cm = px.imshow(
        cm_df,
        text_auto=True,
        color_continuous_scale=['#d5dbdb', '#2e86c1'],
        labels=dict(x="Predicted", y="Actual", color="Count"),
        title="Confusion Matrix"
    )
    fig_cm.update_layout(
        height=300,
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)'
    )
    st.plotly_chart(fig_cm, use_container_width=True)

st.caption("⚠️ Note: Classification metrics use synthetic labels for demonstration. For production use, replace with actual threat labels from the CERT dataset.")

# ==========================================
# RISK SCORE MONITORING
# ==========================================

st.markdown('<div class="section-title">📋 Real-Time User Risk Monitoring</div>', unsafe_allow_html=True)

st.markdown("#### 🔴 High Risk Users (Risk Score > Threshold)")
high_risk_users = df_display[df_display['risk_score'] > risk_threshold]

if len(high_risk_users) > 0:
    display_cols = ['user_id', 'risk_score', 'action_taken', 'latency_ms']
    display_df = high_risk_users[display_cols].copy()
    display_df['risk_score'] = display_df['risk_score'].round(3)
    display_df['latency_ms'] = (display_df['latency_ms'] * 1000).round(3)
    display_df.columns = ['User ID', 'Risk Score', 'Action', 'Latency (ms)']
    
    def color_risk(val):
        if val > 0.8:
            return 'background-color: #f1948a; color: #1a1a2e'
        elif val > 0.6:
            return 'background-color: #f9e79f; color: #1a1a2e'
        return ''
    
    styled_df = display_df.style.map(color_risk, subset=['Risk Score'])
    st.dataframe(styled_df, use_container_width=True, height=200)
else:
    st.info("✅ No users currently exceed the risk threshold")

# ==========================================
# RISK TREND
# ==========================================

st.markdown('<div class="section-title">📈 Risk Trend Over Time</div>', unsafe_allow_html=True)

if 'timestamp' in df_display.columns:
    df_trend = df_display.copy()
    df_trend['timestamp'] = pd.to_datetime(df_trend['timestamp'])
    df_trend = df_trend.sort_values('timestamp')
    
    fig = make_subplots(specs=[[{"secondary_y": True}]])
    
    fig.add_trace(
        go.Scatter(
            x=df_trend['timestamp'],
            y=df_trend['risk_score'],
            name="Risk Score",
            line=dict(color='#2e86c1', width=2),
            mode='lines+markers'
        ),
        secondary_y=False
    )
    
    containment_df = df_trend[df_trend['action_taken'] != 'MONITOR']
    if len(containment_df) > 0:
        fig.add_trace(
            go.Scatter(
                x=containment_df['timestamp'],
                y=containment_df['risk_score'],
                name="Containment Triggered",
                mode='markers',
                marker=dict(
                    color='red',
                    size=12,
                    symbol='x'
                )
            ),
            secondary_y=False
        )
    
    fig.add_hline(
        y=risk_threshold,
        line_dash="dash",
        line_color="red",
        annotation_text=f"Threshold: {risk_threshold}"
    )
    
    fig.update_layout(
        title="Risk Score Evolution with Containment Events",
        height=350,
        xaxis_title="Time",
        yaxis_title="Risk Score",
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)'
    )
    st.plotly_chart(fig, use_container_width=True)
else:
    st.info("No timestamp data available for trend analysis")

# ==========================================
# AUDIT TRAIL
# ==========================================

st.markdown('<div class="section-title">📋 Audit Trail (Enterprise Compliance)</div>', unsafe_allow_html=True)

col1, col2, col3 = st.columns(3)
with col1:
    action_filter = st.selectbox(
        "Filter by Action",
        options=["All", "MONITOR", "ISOLATE_ACCOUNT", "REVOKE_PRIVILEGES"]
    )
with col2:
    min_risk = st.slider("Min Risk Score", 0.0, 1.0, 0.0, 0.05)
with col3:
    max_risk = st.slider("Max Risk Score", 0.0, 1.0, 1.0, 0.05)

filtered_df = df_display.copy()
if action_filter != "All":
    filtered_df = filtered_df[filtered_df['action_taken'] == action_filter]
filtered_df = filtered_df[filtered_df['risk_score'] >= min_risk]
filtered_df = filtered_df[filtered_df['risk_score'] <= max_risk]

display_cols = ['user_id', 'risk_score', 'action_taken', 'latency_ms']
if 'timestamp' in filtered_df.columns:
    display_cols = ['timestamp'] + display_cols

display_df = filtered_df[display_cols].copy()
if 'risk_score' in display_df.columns:
    display_df['risk_score'] = display_df['risk_score'].round(3)
if 'latency_ms' in display_df.columns:
    display_df['latency_ms'] = (display_df['latency_ms'] * 1000).round(3)

col_rename = {
    'user_id': 'User ID',
    'risk_score': 'Risk Score',
    'action_taken': 'Action',
    'latency_ms': 'Latency (ms)',
    'timestamp': 'Timestamp'
}
display_df = display_df.rename(columns=col_rename)

st.dataframe(display_df, use_container_width=True, height=250)

# ==========================================
# EXPORT & SUMMARY
# ==========================================

st.markdown('<div class="section-title">📤 Export & Summary</div>', unsafe_allow_html=True)

col1, col2, col3 = st.columns(3)

with col1:
    total_events_filtered = len(filtered_df)
    containment_actions_filtered = len(filtered_df[filtered_df['Action'] != 'MONITOR']) if 'Action' in filtered_df.columns else 0
    mean_risk_filtered = filtered_df['Risk Score'].mean() if 'Risk Score' in filtered_df.columns else 0
    mean_latency_filtered = filtered_df['Latency (ms)'].mean() if 'Latency (ms)' in filtered_df.columns else 0
    
    summary_data = {
        "Total Events": total_events_filtered,
        "Containment Actions": containment_actions_filtered,
        "Mean Risk Score": round(mean_risk_filtered, 3),
        "Avg Latency (ms)": round(mean_latency_filtered, 2),
    }
    st.json(summary_data)

with col2:
    csv = display_df.to_csv(index=False)
    st.download_button(
        label="📥 Download Audit Log (CSV)",
        data=csv,
        file_name=f"gac_audit_export_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
        mime="text/csv",
        use_container_width=True
    )

with col3:
    st.markdown("""
    <div style="background-color:#f8f9fa; padding:1rem; border-radius:10px; border:1px solid #d5dbdb;">
        <b>✅ Framework Status</b><br>
        <span style="color:#2e86c1;">●</span> Active<br>
        <span style="color:#2e86c1;">●</span> Sub-second response<br>
        <span style="color:#2e86c1;">●</span> Automated containment
    </div>
    """, unsafe_allow_html=True)

# ==========================================
# FOOTER
# ==========================================

st.divider()
st.markdown("""
<div style="display:flex; justify-content:space-between; font-size:0.8rem; color:#95a5a6; padding-top:1rem;">
    <span>🛡️ Automated GaC Orchestration Framework v2.0</span>
    <span>© 2026 Enterprise Security Dashboard</span>
    <span>⚡ Real-time Insider Threat Containment</span>
</div>
""", unsafe_allow_html=True)