# Splunk SOAR playbook design: Suricata flood + scan (home lab design)

Trigger: ES correlation search 3, label `suricata_flood_scan`,
severity high. Artifacts: alert burst row CEF src_ip, dest_ip,
alerts; port scan row CEF distinct_dest_ports, ports.

Visual playbook editor blocks, in order:
1. Action block: threat intel `ip reputation` on src_ip.
2. Action block: firewall `get policy` / check existing block for
   src_ip (idempotency: do not stack duplicate block rules).
3. Decision block: src_ip internal lab range or known scanner?
   - Known scanner: ticket, close benign, tune correlation search.
   - Unknown: containment path.
4. Action blocks (auto): ServiceNow `create ticket`,
   Slack `send message` burst + scan summary.
5. Prompt block: "Block 192.168.96.50 at perimeter for 24h?"
   Default deny. Analyst sees reputation + target + reply evidence
   (no replies observed = limited impact, still block source).
6. Action block (on approve): firewall `block ip` with 24h expiry
   and ticket reference. Expiry is the rollback plan.
7. Custom function: schedule unblock check, write verdict,
   approver, expiry to container; status resolved.

Rollback: automatic expiry, or prompt-gated `unblock ip` early.
Failure handling: firewall commit failure -> prompt analyst with
error, container stays open; never report blocked when not blocked.
Metrics: alerts per container (dedup quality), block expiry
compliance, repeat source rate.
Lab proof today: INC-0003, block_ip pending default deny.
Not platform experience.
