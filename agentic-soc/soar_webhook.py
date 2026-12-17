#!/usr/bin/env python3
"""SOAR ingestion simulation: webhook receiver + human approval queue.

Home lab, labelled sample telemetry. Simulates how a Splunk SOAR
container is created from an alert (Splunk Enterprise / Enterprise
Security notable event -> adaptive response action -> SOAR container
with artifacts), and how a Shuffle webhook trigger would deliver the
same payload. This is NOT Splunk SOAR and does not claim to be: it is
a runnable simulation of the ingestion, playbook, prompt/approval,
and audit behaviour, so the design can be tested end to end.

Flow:
  POST /webhook/alert      alert JSON -> validate -> idempotency check
                           -> investigation agent -> verdict
                           -> auto steps simulated (ticket, notify)
                           -> containment QUEUED, default deny
  GET  /approvals/pending  containment waiting on a human
  POST /approvals          {incident_id, action, target,
                            decision: approve|deny, approver}
                           approve -> simulated execution, audit logged
                           deny    -> blocked, audit logged
  GET  /incidents          all incidents
  GET  /incidents/<id>     one incident with audit trail
  GET  /health

Alert schema (native):
  {"alert_id": "unique-id", "scenario": "password_spray" |
   "suspicious_powershell" | "suricata_flood_scan",
   "source": "splunk-es-notable-event" | "shuffle-webhook" | ...,
   "events": [ ... labelled sample telemetry events ... ]}

Shuffle-shaped payloads are also accepted and normalised:
  {"execution_id": "...", "workflow": "agentic-soc-password_spray",
   "data": {"scenario": ..., "events": [...]}}

Audit: append-only JSONL, each entry hash-chained to the previous.
No real containment. No external APIs or keys. Stdlib only.

CLI:
  python3 soar_webhook.py serve [--port 8765] [--audit audit.jsonl]
  python3 soar_webhook.py demo [--port 8765]   # POST sample scenarios
  python3 soar_webhook.py pending [--port 8765]
  python3 soar_webhook.py approve <incident_id> <action> <target>
  python3 soar_webhook.py deny    <incident_id> <action> <target>
"""
import argparse, hashlib, json, os, sys, threading, urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agents.core import InvestigationAgent, SCENARIOS, load_sample  # noqa: E402
from playbooks.runner import AUTO, CONTAINMENT, PLAYBOOKS  # noqa: E402

SCENARIO_NAMES = set(SCENARIOS)


class ChainedAudit:
    """Append-only audit log, each entry hash-chained to the previous."""

    def __init__(self, path=None):
        self.path = path
        self.entries = []
        self._lock = threading.Lock()
        if path and os.path.isfile(path):
            with open(path) as f:
                self.entries = [json.loads(l) for l in f if l.strip()]

    def record(self, incident_id, step, detail):
        with self._lock:
            prev = self.entries[-1]["hash"] if self.entries else "genesis"
            entry = {
                "seq": len(self.entries) + 1,
                "time_utc": datetime.now(timezone.utc).isoformat(),
                "incident_id": incident_id,
                "step": step,
                "detail": detail,
                "prev_hash": prev,
            }
            entry["hash"] = hashlib.sha256(
                json.dumps(entry, sort_keys=True).encode()).hexdigest()[:16]
            self.entries.append(entry)
            if self.path:
                with open(self.path, "a") as f:
                    f.write(json.dumps(entry) + "\n")
            return entry

    def verify_chain(self):
        prev = "genesis"
        for e in self.entries:
            if e["prev_hash"] != prev:
                return False
            body = {k: v for k, v in e.items() if k != "hash"}
            if hashlib.sha256(json.dumps(body, sort_keys=True)
                              .encode()).hexdigest()[:16] != e["hash"]:
                return False
            prev = e["hash"]
        return True


def normalise_alert(payload):
    """Accept native or Shuffle-shaped payload. Return alert dict or raise."""
    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")
    if "data" in payload and isinstance(payload["data"], dict):
        # Shuffle webhook shape: execution metadata + data body.
        data = payload["data"]
        alert = {
            "alert_id": payload.get("execution_id") or data.get("alert_id"),
            "scenario": data.get("scenario"),
            "source": payload.get("source", "shuffle-webhook"),
            "events": data.get("events"),
        }
        workflow = payload.get("workflow", "")
        if not alert["scenario"] and workflow.startswith("agentic-soc-"):
            alert["scenario"] = workflow[len("agentic-soc-"):]
    else:
        alert = {
            "alert_id": payload.get("alert_id"),
            "scenario": payload.get("scenario"),
            "source": payload.get("source", "webhook"),
            "events": payload.get("events"),
        }
    if not alert["alert_id"] or not isinstance(alert["alert_id"], str):
        raise ValueError("alert_id (string) is required for idempotency")
    if alert["scenario"] not in SCENARIO_NAMES:
        raise ValueError(f"scenario must be one of {sorted(SCENARIO_NAMES)}")
    if not isinstance(alert["events"], list) or not alert["events"]:
        raise ValueError("events must be a non-empty list")
    if not all(isinstance(e, dict) for e in alert["events"]):
        raise ValueError("every event must be a JSON object")
    return alert


class SoarSim:
    """Incident store + playbook execution + approval queue.

    Mirrors Splunk SOAR concepts: alert -> container (incident),
    events -> artifacts, playbook action blocks (auto), prompt block
    (approval queue), action results in the audit trail.
    """

    def __init__(self, audit_path=None):
        self.audit = ChainedAudit(audit_path)
        self.incidents = {}          # incident_id -> incident
        self.by_alert_id = {}        # alert_id -> incident_id (idempotency)
        self._counter = 0
        self._lock = threading.Lock()

    def ingest(self, payload):
        alert = normalise_alert(payload)
        with self._lock:
            if alert["alert_id"] in self.by_alert_id:
                existing = self.incidents[self.by_alert_id[alert["alert_id"]]]
                self.audit.record(existing["incident_id"], "duplicate_alert",
                                  {"alert_id": alert["alert_id"],
                                   "note": "idempotent: no re-run"})
                return existing, True
            self._counter += 1
            incident_id = f"INC-{self._counter:04d}"
        self.audit.record(incident_id, "container_created", {
            "alert_id": alert["alert_id"], "scenario": alert["scenario"],
            "source": alert["source"], "artifacts": len(alert["events"]),
            "note": "simulated SOAR container, sample telemetry"})
        result = InvestigationAgent(alert["scenario"]).run(alert["events"])
        self.audit.record(incident_id, "agent_verdict", {
            "severity": result["severity"], "verdict": result["verdict"],
            "reasoner": result["reasoner"]})
        executed, pending = [], []
        for step in PLAYBOOKS[alert["scenario"]]:
            if step["action"] in AUTO:
                self.audit.record(incident_id, "execute_auto",
                                  {**step, "simulated": True})
                executed.append(step)
        for rec in result["recommended_actions"]:
            item = {"action": rec["action"], "target": rec["target"],
                    "reason": rec.get("reason", ""), "status": "pending",
                    "requires_human_approval": True}
            pending.append(item)
            self.audit.record(incident_id, "containment_queued",
                              {**item, "default": "deny",
                               "real_action_taken": False})
        incident = {
            "incident_id": incident_id, "alert_id": alert["alert_id"],
            "scenario": alert["scenario"], "source": alert["source"],
            "severity": result["severity"], "verdict": result["verdict"],
            "executed": executed, "pending_approvals": pending,
            "decisions": [],
        }
        with self._lock:
            self.incidents[incident_id] = incident
            self.by_alert_id[alert["alert_id"]] = incident_id
        return incident, False

    def pending(self):
        out = []
        for inc in self.incidents.values():
            for item in inc["pending_approvals"]:
                if item["status"] == "pending":
                    out.append({"incident_id": inc["incident_id"], **item})
        return out

    def decide(self, incident_id, action, target, decision, approver="human"):
        if decision not in ("approve", "deny"):
            raise ValueError("decision must be approve or deny")
        if action not in CONTAINMENT:
            raise ValueError(f"{action} is not a containment action")
        inc = self.incidents.get(incident_id)
        if inc is None:
            raise KeyError(f"unknown incident {incident_id}")
        for item in inc["pending_approvals"]:
            if item["action"] == action and item["target"] == target:
                if item["status"] != "pending":
                    raise ValueError(f"{action} {target} already {item['status']}")
                if decision == "approve":
                    item["status"] = "executed_simulated"
                    self.audit.record(incident_id,
                                      "execute_approved_containment",
                                      {**item, "approved_by": approver,
                                       "simulated": True,
                                       "real_action_taken": False})
                else:
                    item["status"] = "denied"
                    self.audit.record(incident_id, "containment_denied",
                                      {**item, "denied_by": approver,
                                       "real_action_taken": False})
                inc["decisions"].append(
                    {"action": action, "target": target,
                     "decision": decision, "approver": approver,
                     "time_utc": datetime.now(timezone.utc).isoformat()})
                return inc
        raise KeyError(f"no pending {action} for {target} on {incident_id}")


def make_handler(sim):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            length = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(length) or b"{}")

        def do_GET(self):
            if self.path == "/health":
                return self._send(200, {"status": "ok",
                                        "incidents": len(sim.incidents)})
            if self.path == "/approvals/pending":
                return self._send(200, {"pending": sim.pending()})
            if self.path == "/incidents":
                return self._send(200, {"incidents": list(sim.incidents.values())})
            if self.path.startswith("/incidents/"):
                inc = sim.incidents.get(self.path.split("/")[2])
                if inc is None:
                    return self._send(404, {"error": "unknown incident"})
                trail = [e for e in sim.audit.entries
                         if e["incident_id"] == inc["incident_id"]]
                return self._send(200, {**inc, "audit": trail})
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            try:
                payload = self._body()
            except (ValueError, json.JSONDecodeError):
                return self._send(400, {"error": "invalid JSON"})
            if self.path == "/webhook/alert":
                try:
                    incident, duplicate = sim.ingest(payload)
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                return self._send(200 if duplicate else 201,
                                  {**incident, "duplicate": duplicate})
            if self.path == "/approvals":
                try:
                    inc = sim.decide(payload["incident_id"], payload["action"],
                                     payload["target"], payload["decision"],
                                     payload.get("approver", "human"))
                except KeyError as e:
                    return self._send(404, {"error": str(e)})
                except (ValueError, TypeError) as e:
                    return self._send(400, {"error": str(e)})
                return self._send(200, inc)
            return self._send(404, {"error": "not found"})

    return Handler


def serve(port=8765, audit_path=None):
    sim = SoarSim(audit_path)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(sim))
    print(f"SOAR ingestion simulation on http://127.0.0.1:{port} "
          f"(sample telemetry, containment simulated, default deny)")
    server.serve_forever()


def _call(port, path, payload=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Content-Type": "application/json"},
        method="POST" if payload is not None else "GET")
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read())


def demo(port):
    for scenario, filename in SCENARIOS.items():
        out = _call(port, "/webhook/alert", {
            "alert_id": f"demo-{scenario}", "scenario": scenario,
            "source": "splunk-es-notable-event",
            "events": load_sample(filename)})
        print(f"{out['incident_id']} {scenario} severity={out['severity']}")
        print(" ", out["verdict"])
        print("  pending:", [(p["action"], p["target"])
                              for p in out["pending_approvals"]])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["serve", "demo", "pending",
                                        "approve", "deny"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--audit", default=None)
    a = ap.parse_args()
    if a.command == "serve":
        serve(a.port, a.audit)
    elif a.command == "demo":
        demo(a.port)
    elif a.command == "pending":
        print(json.dumps(_call(a.port, "/approvals/pending"), indent=2))
    else:
        incident_id, action, target = a.args
        out = _call(a.port, "/approvals",
                    {"incident_id": incident_id, "action": action,
                     "target": target, "decision": a.command,
                     "approver": "zagham"})
        print(json.dumps(out["decisions"], indent=2))
