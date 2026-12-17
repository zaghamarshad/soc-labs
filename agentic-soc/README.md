# Agentic SOC Lab (home lab, sample telemetry)

Investigation agents plus SOAR playbooks built on the three documented
SOC investigations in `../investigations/` (GitHub) or
`../soc-investigations/` (local). Agents investigate and recommend.
Humans approve containment. Nothing real is disabled, isolated, or
blocked; containment is simulated behind an approval gate.

## Architecture

```
sample telemetry (labelled)
        |
        v
InvestigationAgent            agents/core.py
  ingest -> detect (investigation detectors, sliding windows)
         -> enrich (local IOC table, no external APIs)
         -> timeline -> reason (LocalReasoner, deterministic)
         -> verdict + recommended containment
        |  audit log: every step, hashed, append-only
        v
SOAR playbook runner          playbooks/runner.py
  create_ticket, notify        auto, simulated
  disable_account              HUMAN APPROVAL REQUIRED, default deny
  isolate_host                 HUMAN APPROVAL REQUIRED, default deny
  block_ip                     HUMAN APPROVAL REQUIRED, default deny
        |
        v
Shuffle definitions           playbooks/*.shuffle.json
  same playbooks as importable Shuffle workflow definitions,
  approval as user-input node before containment
```

## Reasoning and LLM plug-in

Default reasoning is `LocalReasoner`: deterministic, offline, tested.
`LLMReasoner` is a provider-agnostic interface with the same return
shape. No live LLM triage is claimed in this lab run; an LLM plugs in
behind that interface when a provider is configured. Log data is
untrusted input and must be fenced before any LLM sees it.

## Run

```
python3 agents/core.py        # three agent verdicts + audit steps
python3 playbooks/runner.py   # containment blocked without approval
python3 tests/test_agentic_soc.py
```

Example output: `examples/agent-runs.txt`. Guardrails: `GUARDRAILS.md`.

## SOAR ingestion simulation (webhook)

`soar_webhook.py` simulates Splunk SOAR container ingestion:
alert webhook -> container + artifacts -> agent verdict -> auto
ticket/notify -> containment queued behind human approval,
default deny, hash-chained audit. Shuffle-shaped payloads also
accepted. Splunk SOAR block-by-block playbook designs and SPL
correlation searches: `splunk-soar/`. Patterns: `SOAR-SKILLS.md`.

```
python3 soar_webhook.py serve --port 8765 --audit audit.jsonl
python3 soar_webhook.py demo
python3 soar_webhook.py pending
python3 soar_webhook.py approve INC-0001 disable_account lab.user2
python3 soar_webhook.py deny INC-0002 isolate_host LAB-WS02
python3 tests/test_soar_webhook.py
```

## Skills map

- SOAR: playbook design, approval gates, Shuffle workflow definitions
- APIs and webhooks: agent verdict as playbook trigger payload
- Detection engineering: sliding-window detectors, correlation, tuning
- AI triage supervision: agent verdicts, audit trail, human-in-the-loop
  containment, prompt injection caution for log data
- Python automation: agents, runner, webhook receiver, tests (20/20 passing)
- Splunk SOAR design: containers, artifacts, action/decision/prompt
  blocks, ES adaptive response ingestion, SPL correlation searches

## Honest scope

Home-lab agentic SOC and SOAR playbooks on labelled sample telemetry.
Not professional SOAR, EDR, or SOC operations experience, and not
hands-on Splunk SOAR platform experience: designs are mapped to
Splunk SOAR concepts and simulated in Python. Next milestones: live
Splunk log validation with screenshots, rebuild playbooks in Splunk
SOAR Community Edition (free, 100 actions/day, account + Linux VM
required) and run them there.
