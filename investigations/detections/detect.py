#!/usr/bin/env python3
"""Detection logic for the three home-lab SOC investigations.

Each function mirrors the SPL/KQL in the writeups so the logic can be
tested offline against the labelled sample data in ../data/.
"""
import base64, json, os, re
from collections import Counter, defaultdict
from datetime import datetime

DATA = os.path.join(os.path.dirname(__file__), "..", "data")

def load(name):
    with open(os.path.join(DATA, name)) as f:
        return [json.loads(line) for line in f if line.strip()]

def detect_auth(events, fail_threshold=10, window_min=10):
    """4625 burst per source + distinct users; escalate if 4624 success follows."""
    fails = [e for e in events if e["event_id"] == 4625]
    by_src = defaultdict(list)
    for e in fails: by_src[e["src_ip"]].append(e)
    findings = []
    for src, evs in by_src.items():
        users = sorted({e["user"] for e in evs})
        if len(evs) >= fail_threshold:
            last_fail = max(e["time"] for e in evs)
            success_after = [e for e in events if e["event_id"] == 4624
                             and e["src_ip"] == src and e["time"] > last_fail]
            findings.append({"src_ip": src, "failures": len(evs), "distinct_users": users,
                             "pattern": "password spray" if len(users) >= 3 else "brute force",
                             "success_after_failures": [s["user"] for s in success_after],
                             "severity": "high" if success_after else "medium"})
    return findings

PS_SIGNALS = [
    ("encoded_command", re.compile(r"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}", re.I), 30),
    ("hidden_window", re.compile(r"-w(indowstyle)?\s+hidden", re.I), 20),
    ("download_cradle", re.compile(r"(DownloadString|DownloadFile|IEX|Invoke-Expression)", re.I), 30),
    ("execution_policy_bypass", re.compile(r"-ExecutionPolicy\s+Bypass", re.I), 10),
    ("no_profile", re.compile(r"-nop(rofile)?\b", re.I), 5),
]
OFFICE_PARENTS = ("WINWORD.EXE", "EXCEL.EXE", "OUTLOOK.EXE", "POWERPNT.EXE")

def detect_powershell(events, score_threshold=50):
    findings = []
    for e in events:
        if e["event_id"] not in (1, 4104): continue
        text = e.get("command_line", "") + " " + e.get("script_block", "")
        hits, score = [], 0
        for name, rx, pts in PS_SIGNALS:
            if rx.search(text): hits.append(name); score += pts
        parent = e.get("parent_image", "")
        if any(p in parent for p in OFFICE_PARENTS):
            hits.append("office_parent_process"); score += 25
        decoded = None
        m = re.search(r"-enc\s+([A-Za-z0-9+/=]+)", text, re.I)
        if m:
            try: decoded = base64.b64decode(m.group(1)).decode("utf-16-le", "replace")
            except Exception: decoded = None
        if score >= score_threshold:
            findings.append({"host": e["host"], "user": e["user"], "time": e["time"],
                             "score": score, "signals": hits, "decoded_sample": decoded})
    return findings

def detect_suricata(events, syn_threshold=100, scan_port_threshold=15):
    findings = []
    syn = [e for e in events if e.get("alert", {}).get("signature_id") == 1000003]
    by_src = Counter(e["src_ip"] for e in syn)
    for src, n in by_src.items():
        if n >= syn_threshold:
            findings.append({"type": "syn_flood_alert_burst", "src_ip": src, "alerts": n,
                             "dest": syn[0]["dest_ip"], "severity": "high"})
    ports = defaultdict(set)
    for e in events:
        if e["event_type"] == "flow" and e.get("flow", {}).get("pkts_toclient") == 0:
            ports[e["src_ip"]].add(e["dest_port"])
    for src, ps in ports.items():
        if len(ps) >= scan_port_threshold:
            findings.append({"type": "port_scan_pattern", "src_ip": src,
                             "distinct_dest_ports": len(ps), "severity": "medium"})
    return findings

if __name__ == "__main__":
    print("AUTH:", json.dumps(detect_auth(load("sample_windows_auth.jsonl")), indent=1))
    print("POWERSHELL:", json.dumps(detect_powershell(load("sample_sysmon_powershell.jsonl")), indent=1))
    print("SURICATA:", json.dumps(detect_suricata(load("sample_suricata_eve.jsonl")), indent=1))
