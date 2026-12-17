# SOAR skills demonstrated in this lab (honest scope)

Home lab on labelled sample telemetry. Designs mapped to Splunk
SOAR (`splunk-soar/`) and Shuffle (`playbooks/*.shuffle.json`),
behaviour executed in the Python simulation (`soar_webhook.py`,
`playbooks/runner.py`). Not professional SOAR platform experience.

## Playbook design patterns used

- Enrichment before decision: local IOC lookup in lab; threat
  intel app action in Splunk SOAR design. Analyst sees reputation
  in the prompt, not after containment.
- Approval gate / prompt block: containment pauses for a named
  human, per action and per target. Approve disable_account does
  not approve block_ip on the same incident.
- Default deny: no approval on record means blocked and audit
  logged. Silence is never consent. Deny is final for that item;
  double decisions are rejected.
- Idempotency: alert_id dedup at ingestion, duplicate alert
  returns the existing incident without re-running the playbook.
  Splunk SOAR equivalent: container source identifier dedup and
  check-existing-block before firewall action.
- Auto vs gated split: ticket and notify run automatically;
  disable account, isolate host, block IP never do.
- Rollback notes per playbook: enable user, unquarantine device,
  block expiry / unblock IP, each prompt gated and ticket linked.
- Failure handling: action failure prompts the analyst and keeps
  the container open; never report contained when not contained.
- Audit: hash-chained append-only log of container creation,
  verdict, auto actions, queued containment, approvals, denials.
- Benign silence: fat-finger logon, admin PowerShell, normal ICMP
  produce no containment recommendation. Tested.

## Platform concept mapping

Splunk SOAR: apps and assets, containers and artifacts, visual
playbook editor blocks (action, decision, prompt, custom
function), adaptive response ingestion from ES notable events.
Detail: `splunk-soar/README.md`.
Shuffle: webhook trigger, workflow nodes, user-input approval
node. Import: Shuffle UI -> Workflows -> import the
`playbooks/*.shuffle.json` definition shape, map app nodes to
installed Shuffle apps, set webhook trigger URL as the alert
destination, replace simulated actions with app actions.
Payload Shuffle would send to this receiver:
`{"execution_id": "...", "workflow": "agentic-soc-password_spray",
"data": {"events": [...]}}`, accepted and normalised, tested.
XSOAR concepts map the same way: incident = container, indicator
= artifact CEF, playbook tasks = blocks, manual task = prompt.

## Interview lines

- "My playbooks enrich first, auto-create the ticket, then pause
  at a prompt block. Containment is per action, per target,
  default deny. I designed them against Splunk SOAR concepts:
  containers, artifacts, action and prompt blocks, adaptive
  response ingestion from ES correlation searches I wrote in SPL."
- "Honest scope: home lab, sample telemetry, simulated actions.
  The ingestion and approval behaviour runs and is tested end to
  end over a webhook. Next step is rebuilding in Splunk SOAR
  Community Edition and running them there."
- "Idempotency matters: duplicate alerts must not re-disable an
  account or stack firewall rules, so ingestion dedups on alert
  ID and the firewall step checks for an existing block."
