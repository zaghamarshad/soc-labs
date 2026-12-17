# Splunk SOAR playbook design (home lab, mapped, not platform experience)

Zagham's direction 2026-12-16: focus SOAR work on Splunk SOAR.
Honest scope: these are home-lab playbook designs mapped block by
block to Splunk SOAR concepts, plus a runnable Python simulation of
the ingestion and approval behaviour (`../soar_webhook.py`). This is
not hands-on Splunk SOAR platform experience and must not be claimed
as such. It becomes platform experience only after the playbooks are
built and run in Splunk SOAR itself (Community Edition path below).

## Concept mapping: this lab -> Splunk SOAR

| Lab piece | Splunk SOAR concept |
|---|---|
| Alert POST to `/webhook/alert` | Container ingestion: Splunk ES notable event -> adaptive response action "Send to SOAR", or REST `POST /rest/container` |
| Incident INC-0001 | Container (one investigation, severity, status) |
| Sample events in payload | Artifacts on the container (CEF fields: src, dest, user, file hash) |
| InvestigationAgent verdict | Custom function / code block enriching and scoring, or Mission Control investigation |
| Local IOC table | App asset lookup, e.g. threat intel app action `ip reputation` |
| create_ticket, notify (auto) | Action blocks: ServiceNow/Jira `create ticket`, Slack/Email `send message` |
| Approval queue, default deny | Prompt block (`phantom.prompt`) assigned to analyst, playbook pauses until response |
| disable_account | AD app action `disable user` on AD asset |
| isolate_host | EDR app action `quarantine device` (CrowdStrike/SentinelOne/Defender asset) |
| block_ip | Firewall app action `block ip` (Palo Alto/Fortinet asset) |
| Hash-chained audit JSONL | Playbook run log + action results + container activity feed |
| alert_id idempotency | Container source data identifier dedup; check-before-create in ingestion playbook |
| Shuffle `*.shuffle.json` | Same flow in Shuffle; Splunk SOAR equivalent is visual playbook editor export (JSON + Python) |

## Ingestion path: Splunk alert to SOAR container

1. Splunk Enterprise / Splunk Cloud indexes the telemetry:
   Windows Security (4625/4624), Sysmon (1/3), PowerShell 4104,
   Suricata eve.json. CIM data models: Authentication, Endpoint
   Processes, Network Traffic / IDS.
2. Enterprise Security correlation search runs on schedule
   (searches in `correlation-searches.spl`). Threshold met ->
   notable event in Incident Review / Mission Control.
3. Adaptive response action on the correlation search:
   "Send to Splunk SOAR" (or "Run SOAR Playbook"). Fields mapped
   to container name, severity, and artifact CEF.
4. SOAR ingestion creates container + artifacts, label routes to
   the matching playbook (label `password_spray` etc.), playbook
   runs: enrich -> decide -> prompt -> contain -> close/escalate.
5. Without ES: saved search alert action "Send to SOAR", or a
   scheduled search posting to SOAR REST container endpoint.
   The lab webhook simulates exactly this hop.

## Playbook designs (block by block)

- `playbook-password-spray.md`
- `playbook-suspicious-powershell.md`
- `playbook-suricata-flood-scan.md`

Each: trigger, container/artifacts, visual editor blocks in order
(action, decision, prompt, custom function), apps and assets,
approval design, rollback, failure handling, metrics.

## Getting hands-on: Splunk SOAR Community Edition

Checked 2026-12-16: Splunk SOAR free community edition exists,
no credit card, 100 licensed actions/day, 1 tenant, 5 open cases.
It requires registering a Splunk account and downloading the
on-premises installer (Linux, RHEL/Oracle Linux family, ~2 GB),
then running it on a Linux VM. No account was created and nothing
was paid for this lab. Next step is Zagham's decision: register,
install on a VM, rebuild these three playbooks in the visual
editor, run them against the sample containers, screenshot proof.
Only then does "Splunk SOAR playbooks" become a hands-on claim.
Source: https://www.splunk.com/en_us/download/soar-free-trial.html
