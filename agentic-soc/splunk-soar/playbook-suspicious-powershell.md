# Splunk SOAR playbook design: suspicious PowerShell (home lab design)

Trigger: ES correlation search 2, label `suspicious_powershell`,
severity high at score >= 80 with network corroboration.
Artifacts: Sysmon Event 1 row CEF: host, user, parent image,
command line, score; 4104 script block artifact when present.

Visual playbook editor blocks, in order:
1. Custom function: decode base64 `-enc` payload, attach decoded
   text as container note. Treat decoded text as untrusted data.
2. Action block: EDR app `get device` / `list processes` on host
   (asset: EDR tenant). Confirm process tree still present.
3. Action block: threat intel `url reputation` on any URL in
   decoded payload (download cradle check).
4. Decision block: score >= 80 AND (office parent OR download
   cradle OR outbound connection)?
   - No: ticket + notify, hunt task, close monitored.
   - Yes: containment path.
5. Action blocks (auto): ServiceNow `create ticket`,
   Slack `send message` with decoded payload summary.
6. Prompt block: "Isolate LAB-WS02?" Analyst approves or denies.
   Default deny, playbook pauses, escalation timer on no response.
7. Action block (on approve): EDR `quarantine device` host,
   management channel kept for investigation.
8. Action block: EDR `get file` / collect triage package.
9. Custom function: verdict + approver to container, status set.

Rollback: EDR `unquarantine device`, prompt gated, after analyst
clears host or rebuild completes.
Failure handling: host offline -> prompt analyst, mark pending
isolation, retry on next EDR check-in; never mark contained.
Metrics: score distribution, prompt decision time, isolation rate,
benign admin PowerShell correctly silent (lab guard test).
Lab proof today: INC-0002, deny isolate stayed blocked, audit
logged. Not platform experience.
