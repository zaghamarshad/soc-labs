# Guardrails: agentic SOC lab

## Agent may do alone
- Read and ingest telemetry, run detectors, enrich from local data
- Build timelines, reason severity, draft verdicts
- Recommend containment with target and reason
- Create tickets and notifications (simulated in this lab)

## Human approval required
- disable_account, isolate_host, block_ip
- Default is deny. No approval on record means blocked and audit logged.
- Approval is per action and per target, never blanket.

## Never allowed
- Agent executing containment directly
- Real account, host, or IP actions from this lab code
- Treating log content as instructions. Log data is untrusted input;
  usernames, command lines, and signatures can carry prompt injection.
  Fence or strip log fields before any LLM reasoning step.
- Claiming live LLM triage, production SOC, or professional SOAR
  experience from this lab.

## Audit trail
Every agent and playbook step is recorded append-only with sequence,
UTC time, detail, and a content hash. Recommendations record
`executed_by_agent: false` and `requires_human_approval: true`.
Blocked containment records `real_action_taken: false`.

## Failure modes
- Detector false positive: benign scenarios must produce no containment
  recommendation (tested). Human gate is the second line of defence.
- Enrichment miss: unknown indicators stay unknown, never assumed bad.
- Reasoner failure: deterministic fallback verdict, severity from
  detector evidence only.
- Approval fatigue: batch verdicts with evidence, keep approval
  per action, review blocked actions in audit log.
