#!/usr/bin/env python3
"""Deterministic incident grouping for SOC audit events."""

import hashlib
import ipaddress
from collections import Counter
from datetime import datetime, timedelta

_SEVERITY_BY_ACTION = {
    "BAN_AUTO": "CRITIQUE",
    "BAN_OLLAMA": "CRITIQUE",
    "BAN_AUTO_REGLE": "CRITIQUE",
    "BAN_GEO": "CRITIQUE",
    "BAN_SUBNET24": "CRITIQUE",
    "BAN_ECHEC": "CRITIQUE",
    "HONEYPOT": "CRITIQUE",
    "BAN_TEMP": "AVERTISSEMENT",
    "DRYRUN_BAN": "AVERTISSEMENT",
    "DRYRUN_BAN_TEMP": "AVERTISSEMENT",
    "LOW_SLOW": "AVERTISSEMENT",
}
_SEVERITY_RANK = {"INFO": 0, "AVERTISSEMENT": 1, "CRITIQUE": 2}


def _parse_timestamp(value):
    try:
        return datetime.fromisoformat(str(value)[:26])
    except (TypeError, ValueError):
        return None


def _score(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def group_audit_events(events, gap_minutes=60):
    """Group valid audit events by IP until an inactivity gap exceeds the limit."""
    if not isinstance(gap_minutes, int) or not 1 <= gap_minutes <= 1440:
        raise ValueError("gap_minutes must be between 1 and 1440")

    normalized = []
    for row in events:
        try:
            ip = str(ipaddress.ip_address(str(row.get("ip", "")).strip()))
        except ValueError:
            continue
        timestamp = _parse_timestamp(row.get("ts", row.get("timestamp")))
        if timestamp is None:
            continue
        normalized.append({**row, "ip": ip, "_datetime": timestamp})

    normalized.sort(key=lambda row: (row["_datetime"], int(row.get("id", 0) or 0)))
    groups_by_ip = {}
    all_groups = []
    max_gap = timedelta(minutes=gap_minutes)

    for event in normalized:
        ip = event["ip"]
        current = groups_by_ip.get(ip)
        if current is None or event["_datetime"] - current["_last_datetime"] > max_gap:
            first_event_id = str(event.get("id", event.get("ts", event.get("timestamp", ""))))
            incident_seed = f"{ip}:{first_event_id}".encode("utf-8")
            current = {
                "incident_id": hashlib.sha256(incident_seed).hexdigest()[:24],
                "ip": ip,
                "first_timestamp": event.get("ts", event.get("timestamp", "")),
                "last_timestamp": event.get("ts", event.get("timestamp", "")),
                "count": 0,
                "score_max": 0,
                "score_breakdown": None,
                "severity": "INFO",
                "events": [],
                "_last_datetime": event["_datetime"],
            }
            groups_by_ip[ip] = current
            all_groups.append(current)

        clean_event = {key: value for key, value in event.items() if key != "_datetime"}
        current["events"].append(clean_event)
        current["count"] += 1
        current["last_timestamp"] = event.get("ts", event.get("timestamp", ""))
        event_score = _score(event.get("score"))
        if event_score > current["score_max"]:
            current["score_max"] = event_score
            current["score_breakdown"] = event.get("score_breakdown")
        action = str(event.get("action", "EVENT"))
        severity = _SEVERITY_BY_ACTION.get(action.upper(), "INFO")
        if _SEVERITY_RANK[severity] > _SEVERITY_RANK[current["severity"]]:
            current["severity"] = severity
        current["_last_datetime"] = event["_datetime"]

    for incident in all_groups:
        action_counts = Counter(str(event.get("action", "EVENT")) for event in incident["events"])
        incident["action_summary"] = [
            {"action": action, "count": count}
            for action, count in sorted(action_counts.items())
        ]
        incident.pop("_last_datetime", None)

    return sorted(all_groups, key=lambda incident: incident["last_timestamp"], reverse=True)
