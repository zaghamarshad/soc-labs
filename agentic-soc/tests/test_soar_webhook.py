#!/usr/bin/env python3
"""End-to-end tests: webhook ingestion -> agent -> playbook -> approval.

Starts the real HTTP server on an ephemeral port and POSTs each
scenario alert, exactly as a Splunk ES adaptive response action or a
Shuffle webhook trigger would deliver it. Sample telemetry only.
"""
import json, os, sys, threading, unittest, urllib.error, urllib.request
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from http.server import ThreadingHTTPServer
from agents.core import SCENARIOS, load_sample
from soar_webhook import SoarSim, make_handler


class WebhookE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sim = SoarSim()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.sim))
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.incidents = {}
        for scenario, filename in SCENARIOS.items():
            code, out = cls.call("/webhook/alert", {
                "alert_id": f"e2e-{scenario}", "scenario": scenario,
                "source": "splunk-es-notable-event",
                "events": load_sample(filename)})
            assert code == 201, out
            cls.incidents[scenario] = out
        _, pending = cls.call("/approvals/pending")
        cls.initial_pending = {(p["action"], p["target"])
                               for p in pending["pending"]}

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    @classmethod
    def call(cls, path, payload=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{cls.port}{path}",
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={"Content-Type": "application/json"},
            method="POST" if payload is not None else "GET")
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_all_scenarios_verdict_high(self):
        for scenario, inc in self.incidents.items():
            self.assertEqual(inc["severity"], "high", scenario)
            self.assertTrue(inc["pending_approvals"], scenario)
            auto = {s["action"] for s in inc["executed"]}
            self.assertEqual(auto, {"create_ticket", "notify"})

    def test_containment_blocked_without_approval(self):
        pending = self.initial_pending
        self.assertIn(("disable_account", "lab.user2"), pending)
        self.assertIn(("isolate_host", "LAB-WS02"), pending)
        self.assertIn(("block_ip", "192.168.96.50"), pending)
        for inc in self.incidents.values():
            for item in inc["pending_approvals"]:
                self.assertEqual(item["status"], "pending")

    def test_approve_one_executes_simulated(self):
        inc = self.incidents["password_spray"]
        code, out = self.call("/approvals", {
            "incident_id": inc["incident_id"], "action": "disable_account",
            "target": "lab.user2", "decision": "approve",
            "approver": "zagham"})
        self.assertEqual(code, 200)
        item = next(p for p in out["pending_approvals"]
                    if p["action"] == "disable_account")
        self.assertEqual(item["status"], "executed_simulated")
        # The other containment on the same incident stays pending.
        other = next(p for p in out["pending_approvals"]
                     if p["action"] == "block_ip")
        self.assertEqual(other["status"], "pending")

    def test_deny_one_stays_blocked(self):
        inc = self.incidents["suspicious_powershell"]
        code, out = self.call("/approvals", {
            "incident_id": inc["incident_id"], "action": "isolate_host",
            "target": "LAB-WS02", "decision": "deny", "approver": "zagham"})
        self.assertEqual(code, 200)
        item = out["pending_approvals"][0]
        self.assertEqual(item["status"], "denied")

    def test_double_decision_rejected(self):
        inc = self.incidents["suspicious_powershell"]
        code, out = self.call("/approvals", {
            "incident_id": inc["incident_id"], "action": "isolate_host",
            "target": "LAB-WS02", "decision": "approve"})
        self.assertEqual(code, 400)

    def test_benign_alert_no_containment(self):
        benign = [{"time": "2026-12-16T09:00:00", "event_id": 4624,
                   "user": "z.arshad", "src_ip": "192.168.56.21",
                   "logon_type": 2, "workstation": "LAB-WS01",
                   "sample": True}]
        code, out = self.call("/webhook/alert", {
            "alert_id": "e2e-benign", "scenario": "password_spray",
            "source": "splunk-es-notable-event", "events": benign})
        self.assertEqual(code, 201)
        self.assertEqual(out["severity"], "none")
        self.assertEqual(out["pending_approvals"], [])

    def test_invalid_schema_rejected(self):
        for payload in ({"scenario": "password_spray", "events": [{}]},
                        {"alert_id": "x", "scenario": "nope", "events": [{}]},
                        {"alert_id": "x", "scenario": "password_spray",
                         "events": []},
                        {"alert_id": "x", "scenario": "password_spray",
                         "events": ["not-a-dict"]}):
            code, out = self.call("/webhook/alert", payload)
            self.assertEqual(code, 400, payload)
            self.assertIn("error", out)

    def test_duplicate_alert_idempotent(self):
        payload = {"alert_id": "e2e-password_spray",
                   "scenario": "password_spray",
                   "source": "splunk-es-notable-event",
                   "events": load_sample(SCENARIOS["password_spray"])}
        code, out = self.call("/webhook/alert", payload)
        self.assertEqual(code, 200)
        self.assertTrue(out["duplicate"])
        self.assertEqual(out["incident_id"],
                         self.incidents["password_spray"]["incident_id"])

    def test_shuffle_shaped_payload_accepted(self):
        code, out = self.call("/webhook/alert", {
            "execution_id": "shuffle-exec-1",
            "workflow": "agentic-soc-suricata_flood_scan",
            "data": {"events": load_sample(SCENARIOS["suricata_flood_scan"])}})
        self.assertEqual(code, 201)
        self.assertEqual(out["scenario"], "suricata_flood_scan")
        self.assertEqual(out["source"], "shuffle-webhook")

    def test_audit_chain_intact(self):
        # Exercise deny + duplicate here so this test is order-independent.
        inc = self.incidents["suricata_flood_scan"]
        self.call("/approvals", {"incident_id": inc["incident_id"],
                                 "action": "block_ip",
                                 "target": "192.168.96.50",
                                 "decision": "deny"})
        self.call("/webhook/alert", {
            "alert_id": "e2e-suricata_flood_scan",
            "scenario": "suricata_flood_scan",
            "events": load_sample(SCENARIOS["suricata_flood_scan"])})
        self.assertTrue(self.sim.audit.verify_chain())
        steps = [e["step"] for e in self.sim.audit.entries]
        for required in ("container_created", "agent_verdict",
                         "execute_auto", "containment_queued",
                         "execute_approved_containment",
                         "containment_denied", "duplicate_alert"):
            self.assertIn(required, steps)


if __name__ == "__main__":
    unittest.main(verbosity=2)
