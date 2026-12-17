#!/usr/bin/env python3
"""Detection logic for the three home-lab SOC investigations.

Each function implements the detection described in the writeups so the
logic can be tested offline against the labelled sample data in ../data/.
Time windows are enforced with sliding-window logic, Suricata alerts are
grouped by source and destination, and PowerShell process, ScriptBlock,
and network events are correlated by host and time.
"""
import base64, json, os, re
from collections import defaultdict
from datetime import datetime, timedelta

DATA = os.path.join(os.path.dirname(__file__), "..", "data")

def load(name):
    with open(os.path.join(DATA, name)) as f:
        return [json.loads(line) for line in f if line.strip()]

def parse_time(value):
    """Parse ISO timestamps with or without a timezone offset."""
    return datetime.fromisoformat(value)

def best_window(events, window):
    """Return the densest inclusive sliding window of sorted events.

    Events must carry a parsed ``_dt``. A window includes events whose
    timestamps span at most ``window`` (a timedelta), so an event exactly
    ``window`` after the first event in the window still counts.
    """
    best = []
    left = 0
    for right, event in enumerate(events):
        while event["_dt"] - events[left]["_dt"] > window:
            left += 1
        if right - left + 1 > len(best):
            best = events[left:right + 1]
    return best

def detect_auth(events, fail_threshold=10, window_min=10):
    """4625 burst per source inside window_min minutes; escalate on success.

    Only failures inside the densest ``window_min`` sliding window count
    toward the threshold. A 4624 success from the same source within
    30 minutes after the last failure in that window raises severity.
    """
    fails = [dict(e, _dt=parse_time(e["time"]))
             for e in events if e["event_id"] == 4625]
    by_src = defaultdict(list)
    for e in fails:
        by_src[e["src_ip"]].append(e)
    findings = []
    for src, evs in by_src.items():
        evs.sort(key=lambda e: e["_dt"])
        window_events = best_window(evs, timedelta(minutes=window_min))
        if len(window_events) < fail_threshold:
            continue
        users = sorted({e["user"] for e in window_events})
        last_fail = window_events[-1]["_dt"]
        success_after = [
            e for e in events
            if e["event_id"] == 4624 and e["src_ip"] == src
            and last_fail < parse_time(e["time"]) <= last_fail + timedelta(minutes=30)
        ]
        findings.append({
            "src_ip": src,
            "failures": len(window_events),
            "distinct_users": users,
            "pattern": "password spray" if len(users) >= 3 else "brute force",
            "window_start": window_events[0]["time"],
            "window_end": window_events[-1]["time"],
            "window_min": window_min,
            "success_after_failures": [s["user"] for s in success_after],
            "severity": "high" if success_after else "medium",
        })
    return findings

PS_SIGNALS = [
    ("encoded_command", re.compile(r"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}", re.I), 30),
    ("hidden_window", re.compile(r"-w(indowstyle)?\s+hidden", re.I), 20),
    ("download_cradle", re.compile(r"(DownloadString|DownloadFile|IEX|Invoke-Expression)", re.I), 30),
    ("execution_policy_bypass", re.compile(r"-ExecutionPolicy\s+Bypass", re.I), 10),
    ("no_profile", re.compile(r"-nop(rofile)?\b", re.I), 5),
]
OFFICE_PARENTS = ("WINWORD.EXE", "EXCEL.EXE", "OUTLOOK.EXE", "POWERPNT.EXE")

def _ps_signals(event):
    text = event.get("command_line", "") + " " + event.get("script_block", "")
    hits, score = [], 0
    for name, rx, pts in PS_SIGNALS:
        if rx.search(text):
            hits.append(name)
            score += pts
    parent = event.get("parent_image", "")
    if any(p in parent for p in OFFICE_PARENTS):
        hits.append("office_parent_process")
        score += 25
    return hits, score

def _decoded_sample(text):
    m = re.search(r"-enc\s+([A-Za-z0-9+/=]+)", text, re.I)
    if not m:
        return None
    try:
        return base64.b64decode(m.group(1)).decode("utf-16-le", "replace")
    except Exception:
        return None

def detect_powershell(events, score_threshold=50, correlation_window_sec=120):
    """Score PowerShell activity, correlating events by host and time.

    A Sysmon Event 1 process creation anchors a finding. ScriptBlock
    4104 and Sysmon Event 3 network events on the same host (and same
    user, when present) within ``correlation_window_sec`` after the
    anchor are attached as correlated evidence, and their signals add
    to the score once. A 4104 with no anchor in the window is scored
    on its own, so a lone download cradle still stays below threshold.
    """
    parsed = [dict(e, _dt=parse_time(e["time"])) for e in events]
    anchors = [e for e in parsed if e["event_id"] == 1]
    scriptblocks = [e for e in parsed if e["event_id"] == 4104]
    network = [e for e in parsed if e["event_id"] == 3]
    window = timedelta(seconds=correlation_window_sec)
    findings = []
    correlated_ids = set()

    def correlates(anchor, other):
        if other["host"] != anchor["host"]:
            return False
        if other.get("user") and anchor.get("user") and other["user"] != anchor["user"]:
            return False
        return anchor["_dt"] <= other["_dt"] <= anchor["_dt"] + window

    for anchor in anchors:
        hits, score = _ps_signals(anchor)
        correlated = []
        for other in scriptblocks + network:
            if not correlates(anchor, other):
                continue
            correlated_ids.add(id(other))
            entry = {"event_id": other["event_id"], "time": other["time"]}
            if other["event_id"] == 3:
                entry["dest_ip"] = other.get("dest_ip")
                entry["dest_port"] = other.get("dest_port")
            correlated.append(entry)
            if other["event_id"] == 4104:
                for name, pts in ((n, p) for n, rx, p in PS_SIGNALS
                                  if rx.search(other.get("script_block", ""))):
                    if name not in hits:
                        hits.append(name)
                        score += pts
        if score >= score_threshold:
            findings.append({
                "host": anchor["host"],
                "user": anchor["user"],
                "time": anchor["time"],
                "score": score,
                "signals": hits,
                "decoded_sample": _decoded_sample(anchor.get("command_line", "")),
                "correlated_events": sorted(correlated, key=lambda c: c["time"]),
                "correlation_window_sec": correlation_window_sec,
            })

    for sb in scriptblocks:
        if id(sb) in correlated_ids:
            continue
        hits, score = _ps_signals(sb)
        if score >= score_threshold:
            findings.append({
                "host": sb["host"],
                "user": sb.get("user"),
                "time": sb["time"],
                "score": score,
                "signals": hits,
                "decoded_sample": None,
                "correlated_events": [],
                "correlation_window_sec": correlation_window_sec,
            })
    return findings

def detect_suricata(events, syn_threshold=100, scan_port_threshold=15,
                    window_sec=60):
    """SYN flood burst in one minute per source/destination, plus scan.

    Sid 1000003 alerts are grouped by (src_ip, dest_ip) and only alerts
    inside the densest ``window_sec`` sliding window count toward the
    threshold. Port scan flow records are grouped by the same pair.
    """
    findings = []
    syn = [dict(e, _dt=parse_time(e["timestamp"]))
           for e in events if e.get("alert", {}).get("signature_id") == 1000003]
    by_pair = defaultdict(list)
    for e in syn:
        by_pair[(e["src_ip"], e["dest_ip"])].append(e)
    for (src, dest), evs in by_pair.items():
        evs.sort(key=lambda e: e["_dt"])
        window_events = best_window(evs, timedelta(seconds=window_sec))
        if len(window_events) >= syn_threshold:
            findings.append({
                "type": "syn_flood_alert_burst",
                "src_ip": src,
                "dest": dest,
                "alerts": len(window_events),
                "window_start": window_events[0]["timestamp"],
                "window_end": window_events[-1]["timestamp"],
                "window_sec": window_sec,
                "severity": "high",
            })
    ports = defaultdict(set)
    for e in events:
        if e["event_type"] == "flow" and e.get("flow", {}).get("pkts_toclient") == 0:
            ports[(e["src_ip"], e["dest_ip"])].add(e["dest_port"])
    for (src, dest), ps in ports.items():
        if len(ps) >= scan_port_threshold:
            findings.append({
                "type": "port_scan_pattern",
                "src_ip": src,
                "dest": dest,
                "distinct_dest_ports": len(ps),
                "severity": "medium",
            })
    return findings

if __name__ == "__main__":
    print("AUTH:", json.dumps(detect_auth(load("sample_windows_auth.jsonl")), indent=1))
    print("POWERSHELL:", json.dumps(detect_powershell(load("sample_sysmon_powershell.jsonl")), indent=1))
    print("SURICATA:", json.dumps(detect_suricata(load("sample_suricata_eve.jsonl")), indent=1))
