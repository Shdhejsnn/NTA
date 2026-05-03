"""
Web UI + API for live packet capture, incident triage, host inventory, and reporting.
"""

from time import time

from flask import Flask, jsonify, render_template, request

from analysis.engine import analyze_current_flows, calculate_risk_from_alerts, risk_level_for_score
from capture.controller import get_status, reset_runtime_state, restart_capture, start_capture, stop_capture
from detection.ml_based import MIN_TRAIN_SAMPLES
from preprocessing.feature_extractor import FEATURE_WINDOW
from preprocessing.flow_builder import TIME_WINDOW
from storage.database import (
    build_report_summary,
    clear_packets_and_alerts,
    fetch_alert_by_id,
    fetch_alert_status_breakdown,
    fetch_alert_timeline,
    fetch_alerts,
    fetch_dashboard_summary,
    fetch_host_details,
    fetch_host_inventory,
    fetch_domain_risk,
    fetch_live_risk_metrics,
    fetch_protocol_mix,
    fetch_recent_packets,
    fetch_top_domains,
    fetch_traffic_timeline,
    initialize_database,
    reset_runtime_capture_data,
    update_alert,
    upsert_domain_risk,
    upsert_host_profile,
)


app = Flask(__name__, template_folder="templates", static_folder="static")
initialize_database()

LIVE_RISK_CURRENT_PACKETS = 30
LIVE_RISK_BASELINE_PACKETS = 90
_LAST_LIVE_RISK_SCORE = None
_LAST_LIVE_RISK_AT = 0.0
_LAST_LIVE_RISK_PAYLOAD = None
_TRAFFIC_SPIKE_STREAK = 0
_LAST_TRAFFIC_SPIKE_BUCKET = None


def _range_seconds(default=3600):
    try:
        return max(int(request.args.get("range", default)), 300)
    except (TypeError, ValueError):
        return default


def _limit(default=50, maximum=10000):
    try:
        return min(max(int(request.args.get("limit", default)), 1), maximum)
    except (TypeError, ValueError):
        return default


def _bucket_for_range(range_seconds):
    if range_seconds <= 3600:
        return 60
    if range_seconds <= 6 * 3600:
        return 300
    if range_seconds <= 24 * 3600:
        return 900
    return 3600


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/analysis")
def analysis_page():
    return render_template("analysis.html")


@app.route("/api/status")
def status():
    return jsonify(get_status())


@app.route("/api/start", methods=["POST"])
def api_start():
    started = start_capture()
    return jsonify({"started": started, "status": get_status()})


@app.route("/api/stop", methods=["POST"])
def api_stop():
    stopped = stop_capture()
    return jsonify({"stopped": stopped, "status": get_status()})


@app.route("/api/restart", methods=["POST"])
def api_restart():
    payload = request.get_json(silent=True) or {}
    running = restart_capture(clear_history=bool(payload.get("clear_history")))
    return jsonify({"running": running, "status": get_status()})


@app.route("/api/history/reset", methods=["POST"])
def api_reset_history():
    payload = request.get_json(silent=True) or {}
    clear_packets_and_alerts(clear_features=bool(payload.get("clear_features")))
    reset_runtime_state()
    return jsonify({"cleared": True, "status": get_status()})


@app.route("/api/packets")
def packets():
    return jsonify(
        fetch_recent_packets(
            limit=_limit(default=60, maximum=60),
            range_seconds=_range_seconds(),
            query=request.args.get("query"),
            protocol=request.args.get("protocol"),
        )
    )


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    result = analyze_current_flows(store_alerts=True)
    result["parameters"] = [
        {"id": 1, "name": "Flow Time Window (seconds)", "value": TIME_WINDOW},
        {"id": 2, "name": "Feature Window (seconds)", "value": FEATURE_WINDOW},
        {"id": 3, "name": "ML Min Training Samples", "value": MIN_TRAIN_SAMPLES},
    ]
    result["capture_status"] = get_status()
    return jsonify(result)


@app.route("/api/dashboard")
def api_dashboard():
    range_seconds = _range_seconds()
    query = request.args.get("query")
    protocol = request.args.get("protocol")
    severity = request.args.get("severity")
    alert_status = request.args.get("alert_status")
    capture_status = get_status()

    live_analysis = analyze_current_flows(
        store_alerts=False,
        persist_features_for_ml=False,
        auto_train_ml=False,
    )
    summary = fetch_dashboard_summary(
        range_seconds,
        query=query,
        protocol=protocol,
        status=alert_status,
        severity=severity,
    )
    live_risk_metrics = fetch_live_risk_metrics(
        current_packet_count=LIVE_RISK_CURRENT_PACKETS,
        baseline_packet_count=LIVE_RISK_BASELINE_PACKETS,
    )
    visible_alerts = fetch_alerts(
        limit=_limit(default=100, maximum=500),
        range_seconds=range_seconds,
        status=alert_status,
        severity=severity,
        query=query,
    )
    risk_alerts = _recent_risk_alerts(
        _dedupe_risk_alerts(live_analysis["rule_alerts"] + live_analysis["stat_alerts"]),
        60,
    )
    if capture_status.get("running"):
        risk_score, risk_level, risk_breakdown = _calculate_live_dashboard_risk(
            live_risk_metrics,
            risk_alerts,
        )
    else:
        risk_score, risk_level, risk_breakdown = _frozen_live_dashboard_risk()
    domain_intelligence = (
        _log_domain_risk_intelligence(live_risk_metrics, risk_score, risk_breakdown)
        if capture_status.get("running")
        else []
    )
    domain_warning = _domain_warning_for_current_target(risk_breakdown.get("top_target"))
    return jsonify(
        {
            "status": capture_status,
            "range_seconds": range_seconds,
            "summary": summary,
            "risk": {
                "score": risk_score,
                "level": risk_level,
                "detector_breakdown": risk_breakdown,
                "current_packets": LIVE_RISK_CURRENT_PACKETS,
                "baseline_packets": LIVE_RISK_BASELINE_PACKETS,
                "domain_intelligence": domain_intelligence,
                "domain_warning": domain_warning,
                "threat_insights": live_analysis["threat_insights"],
            },
            "alerts": visible_alerts[:20],
            "status_breakdown": fetch_alert_status_breakdown(
                range_seconds,
                query=query,
                severity=severity,
            ),
            "hosts": fetch_host_inventory(
                range_seconds=range_seconds,
                limit=_limit(default=12, maximum=100),
                query=query,
                protocol=protocol,
            ),
            "packets": fetch_recent_packets(
                limit=_limit(default=50, maximum=10000),
                range_seconds=range_seconds,
                query=query,
                protocol=protocol,
            ),
            "traffic_timeline": fetch_traffic_timeline(
                range_seconds=range_seconds,
                bucket_seconds=_bucket_for_range(range_seconds),
                query=query,
                protocol=protocol,
            ),
            "alert_timeline": fetch_alert_timeline(
                range_seconds=range_seconds,
                bucket_seconds=_bucket_for_range(range_seconds),
                query=query,
                status=alert_status,
                severity=severity,
            ),
            "protocol_mix": fetch_protocol_mix(range_seconds, query=query, protocol=protocol),
            "top_domains": fetch_top_domains(range_seconds, limit=8, query=query, protocol=protocol),
        }
    )


def _dedupe_risk_alerts(alerts):
    seen = set()
    deduped = []
    for alert in alerts:
        key = (
            alert.get("type"),
            alert.get("src_ip"),
            alert.get("dst_ip"),
            alert.get("time_window") or alert.get("last_seen") or alert.get("timestamp"),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(alert)
    return deduped


def _recent_risk_alerts(alerts, window_seconds):
    cutoff = time() - window_seconds
    recent = []
    for alert in alerts:
        seen_at = alert.get("last_seen") or alert.get("timestamp") or alert.get("time_window") or 0
        try:
            if float(seen_at) >= cutoff:
                recent.append(alert)
        except (TypeError, ValueError):
            continue
    return recent


def _calculate_live_dashboard_risk(metrics, alerts):
    global _LAST_LIVE_RISK_PAYLOAD

    alert_score, _alert_level, breakdown = calculate_risk_from_alerts(alerts)
    traffic_score, traffic_breakdown = _traffic_risk_score(metrics)

    raw_score = traffic_score + (alert_score * 0.55)
    score = _smooth_live_risk(raw_score)

    score = int(min(round(score), 100))
    breakdown["alert_score"] = int(round(alert_score))
    breakdown["traffic_score"] = int(round(traffic_score))
    breakdown["raw_score"] = int(round(min(raw_score, 100)))
    breakdown.update(traffic_breakdown)
    _LAST_LIVE_RISK_PAYLOAD = (score, risk_level_for_score(score), dict(breakdown))
    return score, risk_level_for_score(score), breakdown


def _frozen_live_dashboard_risk():
    if _LAST_LIVE_RISK_PAYLOAD is None:
        return 0, "Low", {
            "alert_score": 0,
            "traffic_score": 0,
            "raw_score": 0,
            "capture_running": False,
            "risk_frozen": True,
        }

    score, level, breakdown = _LAST_LIVE_RISK_PAYLOAD
    frozen_breakdown = dict(breakdown)
    frozen_breakdown["capture_running"] = False
    frozen_breakdown["risk_frozen"] = True
    return score, level, frozen_breakdown


def _log_domain_risk_intelligence(metrics, risk_score, breakdown):
    current = metrics["current"]
    top_targets = current.get("top_targets") or []
    logged = []

    for item in top_targets:
        target = item.get("target")
        if not target or target == "unknown":
            continue

        target_score = _score_target_risk(item, risk_score, breakdown)
        if target_score < 25:
            continue
        category = _category_for_domain_score(target_score)
        reason = _domain_risk_reason(item, target_score, breakdown)
        record = upsert_domain_risk(target, category, target_score, reason)
        if record:
            logged.append(record)

    return logged


def _score_target_risk(item, live_score, breakdown):
    share = float(item.get("share") or 0)
    count = float(item.get("count") or 0)
    surge = float(breakdown.get("packet_rate_ratio") or 0)
    byte_surge = float(breakdown.get("byte_rate_ratio") or 0)
    concentration = min(share * 35, 35)
    volume = min(count * 1.0, 20)
    surge_score = min(max(surge - 1, 0) * 9, 16)
    byte_surge_score = min(max(byte_surge - 1, 0) * 6, 10)
    live_pressure = min(float(live_score or 0) * 0.2, 15)
    return int(min(round(concentration + volume + surge_score + byte_surge_score + live_pressure), 100))


def _category_for_domain_score(score):
    if score >= 70:
        return "high"
    if score >= 40:
        return "moderate"
    return "safe"


def _domain_risk_reason(item, score, breakdown):
    target = item.get("target") or "target"
    share = int(round(float(item.get("share") or 0) * 100))
    count = int(item.get("count") or 0)
    packet_ratio = breakdown.get("packet_rate_ratio", 0)
    byte_ratio = breakdown.get("byte_rate_ratio", 0)
    return (
        f"{target} handled {share}% of the latest packet group "
        f"({count} packets); packet surge x{packet_ratio}, byte surge x{byte_ratio}; "
        f"domain score {score}."
    )


def _domain_warning_for_current_target(target):
    record = fetch_domain_risk(target)
    if not record or record.get("category") != "high":
        return None
    return {
        "target": record["target"],
        "category": record["category"],
        "risk_score": record["risk_score"],
        "reason": record["reason"],
        "last_seen": record["last_seen"],
        "event_count": record["event_count"],
        "message": f"{record['target']} was previously classified as high risk.",
    }


def _smooth_live_risk(raw_score):
    global _LAST_LIVE_RISK_SCORE, _LAST_LIVE_RISK_AT

    now = time()
    raw_score = min(max(float(raw_score), 0.0), 100.0)
    if _LAST_LIVE_RISK_SCORE is None or (now - _LAST_LIVE_RISK_AT) > 30:
        _LAST_LIVE_RISK_SCORE = raw_score
    elif raw_score >= _LAST_LIVE_RISK_SCORE:
        _LAST_LIVE_RISK_SCORE = (_LAST_LIVE_RISK_SCORE * 0.25) + (raw_score * 0.75)
    else:
        _LAST_LIVE_RISK_SCORE = (_LAST_LIVE_RISK_SCORE * 0.55) + (raw_score * 0.45)

    _LAST_LIVE_RISK_AT = now
    return _LAST_LIVE_RISK_SCORE


def _traffic_risk_score(metrics):
    global _TRAFFIC_SPIKE_STREAK, _LAST_TRAFFIC_SPIKE_BUCKET

    current = metrics["current"]
    baseline = metrics["baseline"]
    baseline_ready = bool(metrics.get("baseline_ready"))

    packet_rate = float(current.get("packet_rate") or 0)
    byte_rate = float(current.get("byte_rate") or 0)
    packet_ratio = float(current.get("packet_rate_ratio") or 0)
    byte_ratio = float(current.get("byte_rate_ratio") or 0)
    top_target_share = float(current.get("top_target_share") or 0)
    top_target_ratio = float(current.get("top_target_ratio") or 0)
    unique_targets = float(current.get("unique_targets") or 0)
    syn_count = float(current.get("syn_count") or 0)
    rst_count = float(current.get("rst_count") or 0)
    newest_packet_age = current.get("newest_packet_age")
    newest_timestamp = float(current.get("newest_timestamp") or 0)

    packet_count = float(current.get("packet_count") or 0)
    sample_confidence = min(packet_count / LIVE_RISK_CURRENT_PACKETS, 1.0)
    freshness_factor = 1.0
    if newest_packet_age is None:
        freshness_factor = 0.0
    elif newest_packet_age > 120:
        freshness_factor = 0.15
    elif newest_packet_age > 30:
        freshness_factor = 0.5

    activity_component = min(packet_rate * 0.4 + byte_rate * 0.2, 20)
    surge_component = min(max(packet_ratio - 5, 0) * 10, 20) if baseline_ready else 0
    byte_surge_component = min(byte_ratio * 7 * 0.6, 15) if baseline_ready else 0
    concentration_component = min(max(top_target_share - 0.35, 0) * 28, 14)
    target_surge_component = min(max(top_target_ratio - 1.2, 0) * 7, 14) if baseline_ready else 0
    same_target_pressure = (
        top_target_share > 0.6
        and packet_count >= LIVE_RISK_CURRENT_PACKETS
        and packet_rate >= 20
    )
    traffic_spike_seen = (baseline_ready and packet_ratio > 5) or same_target_pressure
    traffic_bucket = int(newest_timestamp // TIME_WINDOW) if newest_timestamp else None
    if traffic_bucket is None:
        _TRAFFIC_SPIKE_STREAK = 0
        _LAST_TRAFFIC_SPIKE_BUCKET = None
    elif traffic_bucket != _LAST_TRAFFIC_SPIKE_BUCKET:
        if traffic_spike_seen:
            if _LAST_TRAFFIC_SPIKE_BUCKET is not None and traffic_bucket == _LAST_TRAFFIC_SPIKE_BUCKET + 1:
                _TRAFFIC_SPIKE_STREAK += 1
            else:
                _TRAFFIC_SPIKE_STREAK = 1
        else:
            _TRAFFIC_SPIKE_STREAK = 0
        _LAST_TRAFFIC_SPIKE_BUCKET = traffic_bucket

    if _TRAFFIC_SPIKE_STREAK >= 3:
        spike_ramp_factor = 1.0
    elif _TRAFFIC_SPIKE_STREAK == 2:
        spike_ramp_factor = 0.65
    elif _TRAFFIC_SPIKE_STREAK == 1:
        spike_ramp_factor = 0.35
    else:
        spike_ramp_factor = 0.2

    persistence_component = 25 if same_target_pressure and _TRAFFIC_SPIKE_STREAK >= 3 else 0
    spread_component = min(unique_targets * 1.5, 8)
    tcp_signal_component = min((syn_count * 1.2) + (rst_count * 0.8), 10)

    score = (
        activity_component
        + surge_component
        + byte_surge_component
        + concentration_component
        + target_surge_component
        + persistence_component
        + spread_component
        + tcp_signal_component
    )

    score *= sample_confidence * freshness_factor
    score *= spike_ramp_factor

    return min(score, 60), {
        "packet_count": int(current.get("packet_count") or 0),
        "baseline_packet_count": int(baseline.get("packet_count") or 0),
        "baseline_ready": baseline_ready,
        "sample_confidence": round(sample_confidence, 2),
        "freshness_factor": round(freshness_factor, 2),
        "total_bytes": int(current.get("total_bytes") or 0),
        "packet_rate": round(packet_rate, 3),
        "baseline_packet_rate": round(float(baseline.get("packet_rate") or 0), 3),
        "packet_rate_ratio": round(packet_ratio, 2),
        "byte_rate": round(byte_rate, 1),
        "baseline_byte_rate": round(float(baseline.get("byte_rate") or 0), 1),
        "byte_rate_ratio": round(byte_ratio, 2),
        "top_target": current.get("top_target"),
        "top_target_share": round(top_target_share, 2),
        "top_target_ratio": round(top_target_ratio, 2),
        "traffic_spike_seen": traffic_spike_seen,
        "same_target_pressure": same_target_pressure,
        "traffic_spike_streak": _TRAFFIC_SPIKE_STREAK,
        "traffic_spike_ramp_factor": round(spike_ramp_factor, 2),
        "unique_targets": int(unique_targets),
        "syn_count": int(syn_count),
        "rst_count": int(rst_count),
        "newest_packet_age": round(newest_packet_age, 1) if newest_packet_age is not None else None,
        "traffic_activity_score": int(round(activity_component)),
        "traffic_surge_score": int(round(surge_component)),
        "traffic_byte_surge_score": int(round(byte_surge_component)),
        "traffic_concentration_score": int(round(concentration_component)),
        "traffic_target_surge_score": int(round(target_surge_component)),
        "traffic_persistence_score": int(round(persistence_component)),
        "traffic_spread_score": int(round(spread_component)),
        "traffic_tcp_signal_score": int(round(tcp_signal_component)),
    }


@app.route("/api/alerts")
def api_alerts():
    return jsonify(
        fetch_alerts(
            limit=_limit(default=100, maximum=500),
            range_seconds=_range_seconds(default=24 * 3600),
            status=request.args.get("status"),
            severity=request.args.get("severity"),
            query=request.args.get("query"),
        )
    )


@app.route("/api/alerts/<int:alert_id>")
def api_alert_detail(alert_id):
    alert = fetch_alert_by_id(alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    return jsonify(alert)


@app.route("/api/alerts/<int:alert_id>", methods=["PATCH"])
def api_update_alert(alert_id):
    payload = request.get_json(silent=True) or {}
    alert = update_alert(
        alert_id,
        status=payload.get("status"),
        owner=payload.get("owner"),
        notes=payload.get("notes"),
        resolution=payload.get("resolution"),
    )
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    return jsonify(alert)


@app.route("/api/hosts")
def api_hosts():
    return jsonify(
        fetch_host_inventory(
            range_seconds=_range_seconds(default=24 * 3600),
            limit=_limit(default=100, maximum=500),
            query=request.args.get("query"),
        )
    )


@app.route("/api/hosts/<path:host_ip>")
def api_host_detail(host_ip):
    return jsonify(fetch_host_details(host_ip, range_seconds=_range_seconds(default=24 * 3600)))


@app.route("/api/hosts/<path:host_ip>", methods=["PATCH"])
def api_host_update(host_ip):
    payload = request.get_json(silent=True) or {}
    profile = upsert_host_profile(
        host_ip,
        display_name=payload.get("display_name", ""),
        role=payload.get("role", ""),
        owner=payload.get("owner", ""),
        notes=payload.get("notes", ""),
        is_allowlisted=bool(payload.get("is_allowlisted")),
    )
    return jsonify(profile)


@app.route("/api/trends")
def api_trends():
    range_seconds = _range_seconds(default=24 * 3600)
    bucket_seconds = _bucket_for_range(range_seconds)
    return jsonify(
        {
            "range_seconds": range_seconds,
            "traffic_timeline": fetch_traffic_timeline(range_seconds, bucket_seconds),
            "alert_timeline": fetch_alert_timeline(range_seconds, bucket_seconds),
            "protocol_mix": fetch_protocol_mix(range_seconds),
            "top_domains": fetch_top_domains(range_seconds, limit=10),
            "status_breakdown": fetch_alert_status_breakdown(range_seconds),
        }
    )


@app.route("/api/report/summary")
def api_report_summary():
    return jsonify(build_report_summary(range_seconds=_range_seconds(default=24 * 3600)))


if __name__ == "__main__":
    reset_runtime_capture_data()
    app.run(host="127.0.0.1", port=5000, debug=True)
