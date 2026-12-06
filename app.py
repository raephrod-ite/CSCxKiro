import streamlit as st
import pandas as pd
import plotly.express as px

st.set_page_config(
    page_title="RestoreSafe",
    page_icon="🛡️",
    layout="wide"
)

@st.cache_data
def load_data():
    df = pd.read_csv("backups.csv")
    df["timestamp"] = pd.to_datetime(
        df["timestamp"], utc=True
    )
    return df

df = load_data()

ATTACKER_ENTRY = pd.Timestamp("2024-02-14T03:17:00Z")
ATTACKER_ENCRYPT = pd.Timestamp("2024-03-01T14:02:00Z")

df["is_compromised"] = (
    (df["malware_scan"] != "CLEAN") |
    (df["restore_test"] != "PASS")
)

df["safe_to_restore"] = (
    ~df["is_compromised"] &
    (df["timestamp"] < ATTACKER_ENTRY)
)

df["requires_validation"] = (
    ~df["is_compromised"] &
    ~df["safe_to_restore"]
)

safe_df = df[df["safe_to_restore"]]
unsafe_df = df[df["is_compromised"]]
review_df = df[df["requires_validation"]]

safe_before = safe_df[
    safe_df["timestamp"] < ATTACKER_ENTRY
]

restore_point = (
    safe_before["timestamp"].max()
    if len(safe_before) else None
)

recommended = (
    safe_before.sort_values("timestamp").iloc[-1]
    if len(safe_before) else None
)

restore_point_text = (
    restore_point.strftime("%b %d, %Y %H:%M")
    if restore_point is not None else "N/A"
)

count = int((~df["scanning_supported"]).sum())

if "revealed" not in st.session_state:
    st.session_state["revealed"] = False

st.title("🛡️ RestoreSafe")

st.caption(
    "AWS tells you if the backup succeeded. "
    "We tell you if it's safe to restore from — "
    "across every resource type, correlated with "
    "the incident timeline."
)

st.markdown("**SIGNAL IN THE NOISE | RANSOMWARE RECOVERY INTELLIGENCE**")

if st.button(
    "🔍 Check Restore Safety",
    type="primary",
    use_container_width=True
):
    st.session_state["revealed"] = True

revealed = st.session_state["revealed"]

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Backups", len(df))

col2.metric(
    "✅ Safe",
    len(safe_df) if revealed else "—"
)

col3.metric(
    "🚨 Compromised",
    len(unsafe_df) if revealed else "—",
    delta=f"-{len(unsafe_df)} unsafe" if revealed else None,
    delta_color="off"
)

col4.metric(
    "Safe Restore Point",
    restore_point_text if revealed else "Unknown"
)

st.divider()

st.warning(
    f"**⚠️ Coverage Gap**\n\n"
    f"GuardDuty Malware Protection for Backup only scans "
    f"S3, EC2, and EBS. RDS, DynamoDB, and EFS backups "
    f"have no native malware scanning through this feature. "
    f"In our dataset, {count} backups are outside AWS's "
    f"scan coverage. We address this gap by correlating "
    f"simulated validation results and restore tests "
    f"with the incident timeline."
)

if revealed:
    st.error(
        f"⚠️ {len(unsafe_df)} backups are flagged as compromised. "
        f"Restoring from them could re-infect your environment. "
        f"Safe restore point: {restore_point_text} UTC."
    )

    st.warning(
        f"🔶 {len(review_df)} additional backups require validation. "
        f"They passed simulated checks but were created after "
        f"the attacker entered the environment."
    )

    df["label"] = "🔶 Requires Validation"

    df.loc[
        df["safe_to_restore"], "label"
    ] = "✅ Safe"

    df.loc[
        df["is_compromised"], "label"
    ] = "🚨 Compromised"

    fig = px.scatter(
        df,
        x="timestamp",
        y="resource_type",
        color="label",
        symbol="scanning_supported",
        symbol_map={
            True: "circle",
            False: "diamond"
        },
        color_discrete_map={
            "✅ Safe": "#2ecc71",
            "🚨 Compromised": "#e74c3c",
            "🔶 Requires Validation": "#f39c12"
        },
        category_orders={
            "label": [
                "✅ Safe",
                "🔶 Requires Validation",
                "🚨 Compromised"
            ]
        },
        hover_data=[
            "backup_id",
            "resource_arn",
            "status",
            "malware_scan",
            "restore_test"
        ],
        title=(
            "Backup Timeline — Green = Safe, "
            "Red = Compromised, Orange = Requires Validation"
        ),
        labels={
            "timestamp": "Backup Time (UTC)",
            "resource_type": "Resource Type",
            "label": "Restore Status",
            "scanning_supported": "AWS Scan Supported"
        }
    )

    fig.update_traces(
        marker=dict(size=9, opacity=0.75)
    )

    fig.update_traces(
        marker=dict(
            size=18,
            opacity=1,
            line=dict(width=2, color="#ffffff")
        ),
        selector=dict(
            legendgroup="🚨 Compromised, True"
        )
    )

    for trace in fig.data:
        if "Compromised" in trace.name:
            trace.marker.size = 18
            trace.marker.opacity = 1
            trace.marker.line.width = 2
            trace.marker.line.color = "#ffffff"

    fig.add_vrect(
        x0=ATTACKER_ENTRY.isoformat(),
        x1=ATTACKER_ENCRYPT.isoformat(),
        fillcolor="red",
        opacity=0.07,
        line_width=0,
        layer="below"
    )

    fig.add_vline(
        x=ATTACKER_ENTRY.isoformat(),
        line_dash="dash",
        line_color="orange"
    )

    fig.add_annotation(
        x=ATTACKER_ENTRY.isoformat(),
        y=1.08,
        yref="paper",
        text="Attacker enters",
        showarrow=False,
        font=dict(color="#f39c12")
    )

    fig.add_vline(
        x=ATTACKER_ENCRYPT.isoformat(),
        line_dash="dash",
        line_color="red"
    )

    fig.add_annotation(
        x=ATTACKER_ENCRYPT.isoformat(),
        y=1.08,
        yref="paper",
        text="Ransomware detonates",
        showarrow=False,
        xanchor="right",
        font=dict(color="#e74c3c")
    )

    if restore_point is not None:
        fig.add_vline(
            x=restore_point.isoformat(),
            line_dash="dot",
            line_color="green",
            line_width=3
        )

        fig.add_annotation(
            x=restore_point.isoformat(),
            y=-0.18,
            yref="paper",
            text="Safe restore point",
            showarrow=False,
            xanchor="right",
            font=dict(color="#2ecc71")
        )

    fig.update_layout(
        height=550,
        margin=dict(t=110, b=100),
        legend_title="Restore Safety / Scan Coverage"
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

    st.caption(
        "● Circle = AWS malware scanning supported | "
        "◆ Diamond = Outside AWS malware scan coverage"
    )

    st.divider()

    st.subheader("🚨 Compromised Backups — Do NOT Restore")

    display_columns = [
        "backup_id",
        "resource_type",
        "resource_arn",
        "timestamp",
        "malware_scan",
        "restore_test",
        "scanning_supported"
    ]

    st.dataframe(
        unsafe_df[display_columns],
        use_container_width=True,
        hide_index=True
    )

    with st.expander(
        f"🔶 Backups Requiring Validation ({len(review_df)})"
    ):
        st.dataframe(
            review_df[display_columns],
            use_container_width=True,
            hide_index=True
        )

    st.divider()

    st.subheader("✅ Recovery Recommendation")

    if recommended is not None:
        st.success(
            f"Select validated backups at or before "
            f"{restore_point_text} UTC.\n\n"
            f"- Safe backup candidates available: "
            f"{len(safe_before)}\n"
            f"- Latest safe candidate: "
            f"{recommended['backup_id']} "
            f"({recommended['timestamp'].strftime('%b %d, %Y')})\n"
            f"- Backups to avoid: {len(unsafe_df)} "
            f"(flagged during attacker dwell time)\n"
            f"- Backups requiring further validation: "
            f"{len(review_df)}"
        )

        st.markdown("#### Recommended Restore Point by Resource")

        recovery_plan = (
            safe_before
            .sort_values("timestamp")
            .groupby("resource_arn", group_keys=False)
            .tail(1)
            .sort_values("resource_type")
        )

        st.dataframe(
            recovery_plan[[
                "resource_type",
                "resource_arn",
                "backup_id",
                "timestamp",
                "restore_test",
                "scanning_supported"
            ]],
            use_container_width=True,
            hide_index=True
        )

        dwell_time = ATTACKER_ENCRYPT - ATTACKER_ENTRY

        rollback_time = ATTACKER_ENCRYPT - restore_point

        col5, col6, col7 = st.columns(3)

        col5.metric(
            "Attacker Dwell Time",
            f"{dwell_time.days} days"
        )

        col6.metric(
            "Estimated Rollback Window",
            f"{rollback_time.total_seconds() / 3600:.1f} hours"
        )

        col7.metric(
            "Resources With Recovery Candidates",
            f"{len(recovery_plan)}/{df['resource_arn'].nunique()}"
        )

        st.download_button(
            label="📥 Export Recovery Plan",
            data=recovery_plan.to_csv(index=False),
            file_name="restoresafe_recovery_plan.csv",
            mime="text/csv",
            use_container_width=True
        )

    else:
        st.error(
            "No safe restore point identified. "
            "Manual forensic investigation is required."
        )

    st.caption(
        "Hackathon simulation. Recovery recommendations "
        "require independent forensic validation before "
        "production restoration."
    )

    if st.button(
        "🔄 Reset Demo",
        use_container_width=True
    ):
        st.session_state["revealed"] = False
        st.rerun()

else:
    st.info(
        "👆 Click Check Restore Safety to analyze backups. "
        "Currently showing the AWS Backup view: "
        "all 500 backups report SUCCESS."
    )

    fig2 = px.scatter(
        df,
        x="timestamp",
        y="resource_type",
        color_discrete_sequence=["#2ecc71"],
        title="AWS Backup View — All 500 Backups Report SUCCESS",
        labels={
            "timestamp": "Backup Time (UTC)",
            "resource_type": "Resource Type"
        },
        hover_data=[
            "backup_id",
            "resource_arn",
            "status"
        ]
    )

    fig2.update_traces(
        marker=dict(
            size=10,
            opacity=0.8
        )
    )

    fig2.update_layout(
        height=550,
        showlegend=False
    )

    st.plotly_chart(
        fig2,
        use_container_width=True
    )

    st.success(
        "✅ 500/500 backups completed successfully. "
        "No backup job failures detected."
    )

    st.markdown(
        "### Everything looks safe. But is it?"
    )

st.divider()

st.caption(
    "RestoreSafe | Signal in the Noise | "
    "Ransomware Recovery Decision Engine"
)