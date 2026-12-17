#!/usr/bin/env python3
"""Tests: agent verdicts, approval gate, benign silence, audit completeness."""
import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from agents.core import InvestigationAgent, load_sample, run_all
from playbooks.runner import run_playbook

class TestAgents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_all()

    def test_password_spray_verdict(self):
        r = self.results["password_spray"]
        self.assertEqual(r["severity"], "high")
        self.assertIn("password spray", r["verdict"])
        self.assertIn("lab.user2", r["verdict"])
        actions = {(a["action"], a["target"]) for a in r["recommended_actions"]}
        self.assertIn(("disable_account", "lab.user2"), actions)

    def test_powershell_verdict(self):
        r = self.results["suspicious_powershell"]
        self.assertEqual(r["severity"], "high")
        self.assertIn("LAB-WS02", r["verdict"])
        self.assertIn("IEX", r["verdict"])
        actions = {(a["action"], a["target"]) for a in r["recommended_actions"]}
        self.assertIn(("isolate_host", "LAB-WS02"), actions)

    def test_suricata_verdict(self):
        r = self.results["suricata_flood_scan"]
        self.assertEqual(r["severity"], "high")
        self.assertIn("140 SYN flood", r["verdict"])
        self.assertIn("24-port scan", r["verdict"])
        actions = {(a["action"], a["target"]) for a in r["recommended_actions"]}
        self.assertIn(("block_ip", "192.168.96.50"), actions)

    def test_agent_never_executes_containment(self):
        for r in self.results.values():
            for e in r["audit"]:
                if e["step"] == "recommend_containment":
                    self.assertFalse(e["detail"]["executed_by_agent"])
                    self.assertTrue(e["detail"]["requires_human_approval"])

    def test_audit_completeness(self):
        for r in self.results.values():
            steps = [e["step"] for e in r["audit"]]
            for required in ("ingest", "detect", "timeline", "reason", "verdict"):
                self.assertIn(required, steps)
            seqs = [e["seq"] for e in r["audit"]]
            self.assertEqual(seqs, list(range(1, len(seqs) + 1)))
            self.assertTrue(all(e["hash"] for e in r["audit"]))

    def test_benign_no_containment(self):
        benign_auth = [{"time": "2026-12-16T09:00:00", "event_id": 4624,
                        "user": "z.arshad", "src_ip": "192.168.56.21",
                        "logon_type": 2, "workstation": "LAB-WS01", "sample": True}]
        r = InvestigationAgent("password_spray").run(benign_auth)
        self.assertEqual(r["severity"], "none")
        self.assertEqual(r["recommended_actions"], [])

    def test_benign_powershell_no_containment(self):
        events = [e for e in load_sample("sample_sysmon_powershell.jsonl")
                  if e.get("host") == "LAB-WS01"]
        r = InvestigationAgent("suspicious_powershell").run(events)
        self.assertEqual(r["severity"], "none")
        self.assertEqual(r["recommended_actions"], [])

class TestPlaybookGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_all()

    def test_containment_blocked_without_approval(self):
        for name, r in self.results.items():
            out = run_playbook(name, r)  # default deny
            executed = {s["action"] for s in out["executed"]}
            self.assertTrue(executed <= {"create_ticket", "notify"})
            self.assertTrue(out["blocked"], name)
            for e in out["audit"]:
                if e["step"] == "blocked_no_approval":
                    self.assertFalse(e["detail"]["real_action_taken"])

    def test_containment_executes_only_with_approval(self):
        r = self.results["password_spray"]
        approvals = {("disable_account", "lab.user2")}
        out = run_playbook("password_spray", r, approvals)
        executed = {(s["action"], s.get("target")) for s in out["executed"]}
        self.assertIn(("disable_account", "lab.user2"), executed)
        blocked = {(s["action"], s.get("target")) for s in out["blocked"]}
        self.assertTrue(any(a == "block_ip" for a, _ in blocked))

    def test_shuffle_definitions_valid(self):
        base = os.path.join(os.path.dirname(__file__), "..", "playbooks")
        for name in ("password_spray", "suspicious_powershell", "suricata_flood_scan"):
            with open(os.path.join(base, f"{name}.shuffle.json")) as f:
                doc = json.load(f)
            self.assertTrue(doc["shuffle_compatible"])
            containment = [a for a in doc["actions"]
                           if a["action"] in ("disable_account", "isolate_host", "block_ip")]
            self.assertTrue(containment)
            self.assertTrue(all(a["requires_human_approval"] for a in containment))

if __name__ == "__main__":
    unittest.main(verbosity=2)
