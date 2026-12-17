#!/usr/bin/env python3
"""Agentic SOC lab core: investigation agents with audit log and guardrails.

Home lab, labelled sample telemetry. Agents may read, enrich, summarize,
and recommend on their own. Containment actions are never executed by an
agent; they are drafted as recommendations and routed to the SOAR
playbook runner, which enforces a human approval gate.

Reasoning is provider-agnostic. The default LocalReasoner is a
deterministic rule-based reasoner that actually runs offline and is
tested. An LLM can plug in behind the same interface (see
LLMReasoner docstring); no live LLM triage is claimed unless an LLM
provider is configured and executed.
"""
import hashlib, json, os, sys
from datetime import datetime, timezone

# Locate the investigation detectors in either layout:
# local:  files/agentic-soc + files/soc-investigations
# GitHub: agentic-soc/ + investigations/
_HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in (
    os.path.join(_HERE, "..", "..", "soc-investigations", "detections"),
    os.path.join(_HERE, "..", "..", "investigations", "detections"),
):
    if os.path.isfile(os.path.join(_candidate, "detect.py")):
        sys.path.insert(0, os.path.abspath(_candidate))
        break
import detect  # noqa: E402

DATA_DIRS = [
    os.path.join(_HERE, "..", "..", "soc-investigations", "data"),
    os.path.join(_HERE, "..", "..", "investigations", "data"),
]

def load_sample(name):
    for d in DATA_DIRS:
        path = os.path.join(d, name)
        if os.path.isfile(path):
            with open(path) as f:
                return [json.loads(line) for line in f if line.strip()]
    raise FileNotFoundError(name)

# Local IOC enrichment table. Lab data only, no external APIs, no keys.
LOCAL_IOC = {
    "192.168.96.50": {"reputation": "lab attacker host", "known_bad": True,
                       "note": "Suricata lab source network 192.168.96.0/24"},
    "192.168.56.10": {"reputation": "lab target server", "known_bad": False,
                      "note": "Windows Server / AD lab host"},
}

def enrich_ip(ip, audit):
    info = LOCAL_IOC.get(ip, {"reputation": "unknown, no local record",
                              "known_bad": False, "note": "not in local IOC table"})
    audit.record("enrich", {"indicator": ip, "result": info})
    return info

class AuditLog:
    """Append-only record of every agent step and decision."""
    def __init__(self, run_id):
        self.run_id = run_id
        self.entries = []

    def record(self, step, detail):
        entry = {
            "run_id": self.run_id,
            "seq": len(self.entries) + 1,
            "time_utc": datetime.now(timezone.utc).isoformat(),
            "step": step,
            "detail": detail,
        }
        entry["hash"] = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode()).hexdigest()[:16]
        self.entries.append(entry)
        return entry

    def steps(self):
        return [e["step"] for e in self.entries]

class LocalReasoner:
    """Deterministic offline reasoning. This is what runs and is tested."""
    name = "local-deterministic"

    def reason(self, scenario, finding, enrichment):
        if scenario == "password_spray":
            sev = "high" if finding["success_after_failures"] else "medium"
            verdict = (
                f"{finding['pattern']} from {finding['src_ip']}: "
                f"{finding['failures']} failures against "
                f"{len(finding['distinct_users'])} accounts in "
                f"{finding['window_min']} minutes"
                + (f", then success for {', '.join(finding['success_after_failures'])}"
                   if finding["success_after_failures"] else ", no success observed")
                + ". Treat as credential compromise until disproven."
                if finding["success_after_failures"] else
                f"{finding['pattern']} from {finding['src_ip']}: "
                f"{finding['failures']} failures, no success. Monitor and block source.")
            actions = []
            if finding["success_after_failures"]:
                for user in finding["success_after_failures"]:
                    actions.append({"action": "disable_account", "target": user,
                                    "reason": "success after password spray"})
            actions.append({"action": "block_ip", "target": finding["src_ip"],
                            "reason": "password spray source"})
            return sev, verdict, actions
        if scenario == "suspicious_powershell":
            sev = "high" if finding["score"] >= 80 else "medium"
            verdict = (
                f"PowerShell on {finding['host']} scored {finding['score']} "
                f"({', '.join(finding['signals'])}). "
                + (f"Decoded: {finding['decoded_sample']}. " if finding.get("decoded_sample") else "")
                + f"{len(finding['correlated_events'])} correlated events. "
                "Office-spawned encoded PowerShell with network activity is "
                "consistent with a download cradle; isolate pending review.")
            return sev, verdict, [{"action": "isolate_host", "target": finding["host"],
                                   "reason": "suspicious PowerShell execution"}]
        if scenario == "suricata_flood_scan":
            sev = "high"
            verdict = (
                f"Network attack pattern from {finding['src_ip']} against "
                f"{finding['dest']}: {finding['summary']}. "
                "No replies observed, so impact appears limited to noise and "
                "resource use, but source should be blocked and reviewed.")
            return sev, verdict, [{"action": "block_ip", "target": finding["src_ip"],
                                   "reason": "SYN flood and port scan source"}]
        raise ValueError(scenario)

class LLMReasoner:
    """Provider-agnostic LLM plug-in point. Not executed in this lab.

    To use: implement reason() to send the finding JSON plus guardrail
    instructions to your provider, parse a structured verdict, and keep
    the same return shape. Log data is untrusted input: strip or fence
    it, never let log content issue instructions to the agent. Until a
    provider is configured and run, no live LLM triage is claimed.
    """
    name = "llm-not-configured"

    def reason(self, scenario, finding, enrichment):
        raise NotImplementedError("No LLM provider configured in this lab run")

def _timeline(events, time_key, limit=8):
    rows = sorted(events, key=lambda e: e[time_key])
    if len(rows) <= limit:
        picked = rows
    else:
        picked = rows[:3] + rows[-3:]
    return [{"time": e[time_key],
             "summary": e.get("alert", {}).get("signature")
             or f"event {e.get('event_id')} {e.get('user', '')}".strip()}
            for e in picked]

class InvestigationAgent:
    """One agent workflow: ingest, detect, enrich, timeline, reason, recommend."""
    def __init__(self, scenario, reasoner=None):
        self.scenario = scenario
        self.reasoner = reasoner or LocalReasoner()

    def run(self, events):
        audit = AuditLog(run_id=f"{self.scenario}-sample-run")
        audit.record("ingest", {"events": len(events),
                                "source": "labelled sample telemetry, home lab"})
        if self.scenario == "password_spray":
            findings = detect.detect_auth(events)
            time_key = "time"
        elif self.scenario == "suspicious_powershell":
            findings = detect.detect_powershell(events)
            time_key = "time"
        elif self.scenario == "suricata_flood_scan":
            raw = detect.detect_suricata(events)
            findings = self._merge_suricata(raw)
            time_key = "timestamp"
        else:
            raise ValueError(self.scenario)
        audit.record("detect", {"findings": len(findings)})

        if not findings:
            audit.record("verdict", {"severity": "none",
                                     "verdict": "No finding. Benign pattern, no containment recommended."})
            return {"scenario": self.scenario, "severity": "none",
                    "verdict": "No finding. Benign pattern, no containment recommended.",
                    "recommended_actions": [], "timeline": [],
                    "reasoner": self.reasoner.name, "audit": audit.entries}

        finding = findings[0]
        enrichment = {}
        for ip in (finding.get("src_ip"), finding.get("dest")):
            if ip:
                enrichment[ip] = enrich_ip(ip, audit)
        timeline = _timeline(events, time_key)
        audit.record("timeline", {"entries": len(timeline)})
        severity, verdict, actions = self.reasoner.reason(
            self.scenario, finding, enrichment)
        audit.record("reason", {"reasoner": self.reasoner.name,
                                "severity": severity})
        audit.record("verdict", {"severity": severity, "verdict": verdict})
        for a in actions:
            audit.record("recommend_containment",
                         {**a, "requires_human_approval": True,
                          "executed_by_agent": False})
        return {"scenario": self.scenario, "severity": severity,
                "verdict": verdict, "finding": finding,
                "enrichment": enrichment, "timeline": timeline,
                "recommended_actions": actions,
                "reasoner": self.reasoner.name, "audit": audit.entries}

    @staticmethod
    def _merge_suricata(raw):
        if not raw:
            return []
        flood = next((f for f in raw if f["type"] == "syn_flood_alert_burst"), None)
        scan = next((f for f in raw if f["type"] == "port_scan_pattern"), None)
        base = dict(flood or scan)
        parts = []
        if flood:
            parts.append(f"{flood['alerts']} SYN flood alerts in {flood['window_sec']}s")
        if scan:
            parts.append(f"{scan['distinct_dest_ports']}-port scan")
        base["summary"] = " plus ".join(parts)
        return [base]

SCENARIOS = {
    "password_spray": "sample_windows_auth.jsonl",
    "suspicious_powershell": "sample_sysmon_powershell.jsonl",
    "suricata_flood_scan": "sample_suricata_eve.jsonl",
}

def run_all():
    return {name: InvestigationAgent(name).run(load_sample(file))
            for name, file in SCENARIOS.items()}

if __name__ == "__main__":
    for name, result in run_all().items():
        print(f"== {name}: severity={result['severity']}")
        print(result["verdict"])
        print("recommended:", json.dumps(result["recommended_actions"]))
        print("audit steps:", [e["step"] for e in result["audit"]])
