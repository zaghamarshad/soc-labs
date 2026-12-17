#!/usr/bin/env python3
"""SOAR playbook runner with human approval gate. Simulation only.

Containment actions (disable_account, isolate_host, block_ip) never
execute without explicit human approval. Default is deny. Approved
actions are simulated and audit logged; no real account, host, or IP
is touched. Non-containment actions (create_ticket, notify) may run
automatically.
"""
import json, os, sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from agents.core import AuditLog  # noqa: E402

CONTAINMENT = {"disable_account", "isolate_host", "block_ip"}
AUTO = {"create_ticket", "notify"}

PLAYBOOKS = {
    "password_spray": [
        {"action": "create_ticket", "title": "Password spray investigation"},
        {"action": "notify", "channel": "soc-lab", "message": "Password spray verdict ready"},
        # containment actions are injected from agent recommendations
    ],
    "suspicious_powershell": [
        {"action": "create_ticket", "title": "Suspicious PowerShell investigation"},
        {"action": "notify", "channel": "soc-lab", "message": "PowerShell verdict ready"},
    ],
    "suricata_flood_scan": [
        {"action": "create_ticket", "title": "Suricata flood/scan investigation"},
        {"action": "notify", "channel": "soc-lab", "message": "Network attack verdict ready"},
    ],
}

def run_playbook(scenario, agent_result, approvals=None):
    """approvals: set of (action, target) a human approved. Default deny."""
    approvals = approvals or set()
    audit = AuditLog(run_id=f"playbook-{scenario}")
    executed, blocked = [], []
    steps = list(PLAYBOOKS[scenario])
    for rec in agent_result.get("recommended_actions", []):
        steps.append({"action": rec["action"], "target": rec["target"],
                      "reason": rec.get("reason", "")})
    for step in steps:
        action = step["action"]
        if action in AUTO:
            audit.record("execute_auto", {**step, "simulated": True})
            executed.append(step)
        elif action in CONTAINMENT:
            key = (action, step.get("target"))
            if key in approvals:
                audit.record("execute_approved_containment",
                             {**step, "simulated": True,
                              "approved_by": "human", "real_action_taken": False})
                executed.append(step)
            else:
                audit.record("blocked_no_approval",
                             {**step, "default": "deny",
                              "real_action_taken": False})
                blocked.append(step)
        else:
            audit.record("blocked_unknown_action", step)
            blocked.append(step)
    return {"scenario": scenario, "executed": executed, "blocked": blocked,
            "audit": audit.entries,
            "finished_utc": datetime.now(timezone.utc).isoformat()}

if __name__ == "__main__":
    from agents.core import run_all
    for name, result in run_all().items():
        out = run_playbook(name, result)  # no approvals: containment blocked
        print(f"== {name}: executed={[s['action'] for s in out['executed']]} "
              f"blocked={[(s['action'], s.get('target')) for s in out['blocked']]}")
