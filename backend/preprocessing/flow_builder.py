"""
Module: flow_builder.py

Responsibility:
- Read packet data from database
- Group packets into time windows (flows)
- Generate behavior summaries for analysis

This module does NOT perform detection.
"""

from time import time

from storage.database import get_connection
from collections import Counter, defaultdict


TIME_WINDOW = 5  # seconds


def fetch_packets(since=None):
    """
    Fetch packets from database, optionally bounded by an epoch cutoff.
    """
    conn = get_connection()
    cursor = conn.cursor()

    sql = """
        SELECT timestamp, src_ip, dst_ip, dst_port, protocol, tcp_flags, domain
        FROM packets
    """
    params = []
    if since is not None:
        sql += " WHERE timestamp >= ?"
        params.append(float(since))
    sql += " ORDER BY timestamp"

    cursor.execute(sql, params)

    rows = cursor.fetchall()
    conn.close()
    return rows


def build_flows(lookback_seconds=None):
    """
    Groups packets into flows based on time windows.
    """
    since = time() - lookback_seconds if lookback_seconds else None
    packets = fetch_packets(since=since)

    flows = defaultdict(lambda: {
        "packet_count": 0,
        "ports": set(),
        "syn_count": 0,
        "ack_count": 0,
        "rst_count": 0,
        "domains": Counter(),
        "start_time": None,
        "end_time": None
    })

    for timestamp, src_ip, dst_ip, dst_port, protocol, tcp_flags, domain in packets:
        window_start = int(timestamp // TIME_WINDOW) * TIME_WINDOW
        key = (src_ip, dst_ip, window_start)

        flow = flows[key]
        flow["packet_count"] += 1
        flow["ports"].add(dst_port)
        if domain:
            flow["domains"][domain] += 1

        if protocol == "TCP" and tcp_flags:
            flags = set(str(tcp_flags))
            flow["syn_count"] += 1 if "S" in flags else 0
            flow["ack_count"] += 1 if "A" in flags else 0
            flow["rst_count"] += 1 if "R" in flags else 0

        if flow["start_time"] is None:
            flow["start_time"] = window_start

        flow["end_time"] = window_start + TIME_WINDOW

    for flow in flows.values():
        top_domain = flow["domains"].most_common(1)
        flow["top_domain"] = top_domain[0][0] if top_domain else None

    return flows
