"""Plotly figure builders. Each function takes plain DataFrames/Alerts and returns a Figure."""
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from config.settings import SEVERITY_COLORS, SEVERITY_ORDER
from detection.rules import Alert

STATUS_COLORS = {"failure": "#ff6b6b", "success": "#3fb950"}


def _style(fig: go.Figure, height: int = 320) -> go.Figure:
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=10, r=10, t=40, b=10),
        height=height,
        legend_title_text="",
    )
    return fig


def severity_donut(df: pd.DataFrame) -> go.Figure:
    fig = px.pie(df, names="severity", values="count", hole=0.55,
                 color="severity", color_discrete_map=SEVERITY_COLORS,
                 category_orders={"severity": SEVERITY_ORDER},
                 title="Alerts by severity")
    fig.update_traces(sort=False, textinfo="value")
    return _style(fig)


def rule_bar(df: pd.DataFrame) -> go.Figure:
    fig = px.bar(df, x="count", y="rule", orientation="h", title="Alerts by rule")
    fig.update_traces(marker_color="#00d4ff")
    fig.update_yaxes(autorange="reversed", title="")
    fig.update_xaxes(title="Alerts", dtick=1)
    return _style(fig)


def top_ips_bar(df: pd.DataFrame) -> go.Figure:
    fig = px.bar(df, x="failures", y="source_ip", orientation="h",
                 hover_data=["distinct_users"], title="Top source IPs by failed logins")
    fig.update_traces(marker_color="#ff6b6b")
    fig.update_yaxes(autorange="reversed", title="", type="category")
    fig.update_xaxes(title="Failed logins")
    return _style(fig)


def events_bar(df: pd.DataFrame, bucket_label: str) -> go.Figure:
    fig = px.bar(df, x="time", y="count", color="status",
                 color_discrete_map=STATUS_COLORS,
                 title=f"Login events over time ({bucket_label} buckets)")
    fig.update_xaxes(title="")
    fig.update_yaxes(title="Events")
    return _style(fig, height=340)


def alert_scatter(alerts: list[Alert]) -> go.Figure:
    """One marker per alert, placed at its first-seen time; marker size scales with event count."""
    fig = go.Figure()
    for severity in SEVERITY_ORDER:
        subset = [a for a in alerts if a.severity == severity]
        if not subset:
            continue
        fig.add_trace(go.Scatter(
            x=[a.first_seen for a in subset],
            y=[f"{a.rule_id} {a.rule_name}" for a in subset],
            mode="markers",
            name=severity,
            marker=dict(color=SEVERITY_COLORS[severity], line=dict(width=1, color="#0d1117"),
                        size=[min(10 + a.event_count * 1.5, 40) for a in subset]),
            text=[a.description for a in subset],
            hovertemplate="%{text}<br>First seen: %{x}<extra></extra>",
        ))
    fig.update_layout(title="Alerts over time (marker size = events involved)")
    fig.update_yaxes(title="", autorange="reversed")
    fig.update_xaxes(title="")
    return _style(fig, height=300)


def alerts_by_log_bar(df: pd.DataFrame) -> go.Figure:
    """Stacked bars: alerts per saved log, split by severity."""
    fig = px.bar(df, x="log", y="count", color="severity",
                 color_discrete_map=SEVERITY_COLORS,
                 category_orders={"severity": SEVERITY_ORDER},
                 title="Alerts per saved analysis")
    fig.update_xaxes(title="")
    fig.update_yaxes(title="Alerts", dtick=1)
    return _style(fig)
