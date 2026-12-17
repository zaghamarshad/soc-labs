#!/usr/bin/env python3
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "detections"))
from detect import load, detect_auth, detect_powershell, detect_suricata

def test_auth_fires_on_spray_with_success():
    f = detect_auth(load("sample_windows_auth.jsonl"))
    assert len(f) == 1 and f[0]["src_ip"] == "192.168.96.50"
    assert f[0]["failures"] == 27 and f[0]["pattern"] == "password spray"
    assert f[0]["success_after_failures"] == ["lab.user2"] and f[0]["severity"] == "high"

def test_auth_ignores_single_fat_finger():
    f = detect_auth(load("sample_windows_auth.jsonl"))
    assert all(x["src_ip"] != "192.168.56.22" for x in f)

def test_powershell_fires_on_office_encoded_download():
    f = detect_powershell(load("sample_sysmon_powershell.jsonl"))
    assert any(x["host"] == "LAB-WS02" and x["score"] >= 50 for x in f)
    assert any("office_parent_process" in x["signals"] for x in f)

def test_powershell_ignores_admin_and_backup():
    f = detect_powershell(load("sample_sysmon_powershell.jsonl"))
    assert all(x["host"] != "LAB-WS01" for x in f)

def test_suricata_fires_syn_and_scan():
    f = detect_suricata(load("sample_suricata_eve.jsonl"))
    types = {x["type"] for x in f}
    assert types == {"syn_flood_alert_burst", "port_scan_pattern"}

def test_suricata_ignores_normal_icmp():
    f = detect_suricata(load("sample_suricata_eve.jsonl"))
    assert all(x["src_ip"] != "192.168.96.198" for x in f)

if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t(); print("PASS", t.__name__)
    print(f"{len(tests)}/{len(tests)} tests passed")
