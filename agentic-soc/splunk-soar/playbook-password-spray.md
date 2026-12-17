# Splunk SOAR playbook design: password spray (home lab design)

Trigger: ES correlation search 1 in `correlation-searches.spl`,
adaptive response "Send to SOAR", container label `password_spray`,
severity high when success-after-failures, else medium.
Artifacts: one per notable event row, CEF: src_ip, users,
success_users, failures, distinct_users.

Visual playbook editor blocks, in order:
1. Action block: threat intel app `ip reputation` on src_ip
   (asset: intel feed). Lab equivalent: local IOC table.
2. Action block: AD app `get user` for each success_user
   (asset: domain controller). Confirm account exists, last logon.
3. Decision block: success_after_failures not empty?
   - No: notify SOC channel, set container severity medium,
     schedule watch, close as monitored.
   - Yes: continue to containment path.
4. Action block: ServiceNow `create ticket` (auto, no approval).
5. Action block: Slack `send message` verdict summary (auto).
6. Prompt block (`phantom.prompt`): "Disable lab.user2 and block
   192.168.96.50?" Assigned to on-call analyst, responses:
   approve disable / approve block / approve both / deny.
   Playbook pauses here. No response = no containment. Default deny.
7. Action block (on approve): AD `disable user` success_user.
8. Action block (on approve): firewall `block ip` src_ip with
   expiry, ticket number in comment.
9. Custom function: write verdict, actions, approver to container
   notes; set status resolved or escalated.

Rollback: AD `enable user`, firewall `unblock ip`, both prompt
gated, both referencing the original ticket.
Failure handling: app action failure retries once, then prompt
analyst with error; never silently skip containment decision.
Metrics: time notable->container, container->prompt,
prompt->decision, false positive rate on decision block.
Lab proof today: `soar_webhook.py` INC-0001, approve disable
executed simulated, block_ip left pending. Not platform experience.
