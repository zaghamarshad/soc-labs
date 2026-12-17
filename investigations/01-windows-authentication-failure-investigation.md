# Investigation 1: Windows Authentication Failures, Password Spray With a Success

Home lab investigation, documented 2026-12-16. Not a production incident.
Evidence basis: labelled sample Windows Security events generated and analysed
2026-12-16 (`data/sample_windows_auth.jsonl`, 35 events), detection logic
executed and tested in `detections/detect.py` and `tests/test_detections.py`.
The same queries are written for Zagham's real lab (Windows Server, Active
Directory, Splunk ingestion of Windows Event Logs) so the run can be repeated
against live lab logs. No employer data, ticket, or production impact exists.

## Alert trigger
Threshold rule: 10 or more Event ID 4625 (failed logon) from one source IP
inside 10 minutes. Sample run fired once: source 192.168.96.50, 27 failures,
3 distinct accounts, followed by a 4624 success. Severity raised to high
because a success followed the failures.

## Hypothesis
One source trying passwords against several accounts (password spray) rather
than one user mistyping, because failures rotate across administrator,
z.arshad, and lab.user2 from a single source with network logon type 3, while
normal lab logons that morning are type 2 from known workstation addresses.

## Log sources
- Windows Security log: 4625 failed logon, 4624 successful logon,
  4672 special privileges assigned, 4740 account lockout (checked, none in sample).
- Splunk index for Windows events in the home lab; fields used: user,
  src_ip, logon_type, failure_reason.

## Queries used
Splunk SPL (detection):
```spl
index=wineventlog EventCode=4625
| bin _time span=10m
| stats count AS failures, dc(user) AS distinct_users, values(user) AS users BY _time, src_ip
| where failures>=10
```
Splunk SPL (success after failures, the escalation check):
```spl
index=wineventlog (EventCode=4625 OR EventCode=4624) src_ip=192.168.96.50
| sort _time
| table _time, EventCode, user, logon_type, workstation
```
Microsoft Sentinel KQL equivalent (SC-200 training context):
```kusto
SecurityEvent
| where EventID == 4625
| summarize Failures = count(), DistinctUsers = dcount(Account)
    by bin(TimeGenerated, 10m), IpAddress
| where Failures >= 10
```

## Evidence timeline (sample data)
- 08:00-08:03 Normal type 2 logons from lab workstations. Baseline.
- 08:14 One 4625 for lab.user1, then 4624 38 seconds later from the same
  workstation address. Benign fat-finger pattern, detector correctly silent.
- 09:10-09:13 27 failures from 192.168.96.50, rotating three accounts,
  logon type 3, failure reason 0xC000006A (bad password, account exists).
- 09:14:05 4624 success for lab.user2 from the same source.
- 09:14:31 4672 special privileges for lab.user2. In a real lab run this is
  the point to check group membership and what the account did next.

## Analysis
Bad-password substatus on every failure means the accounts exist and the
passwords were wrong, which fits spraying common passwords rather than
username enumeration (that would show 0xC0000064, user does not exist).
Three accounts from one source separates spray from single-account brute
force. The success after failures changes disposition from noise to
possible compromise of lab.user2 until proven otherwise.

## Verdict and disposition
True positive pattern in sample data: password spray with one success.
Lab disposition: treat lab.user2 as compromised in the exercise, force
password reset, review 4672 context and subsequent activity, block or
isolate the source in the lab, then rerun the query to confirm silence.
Escalation line for a real SOC: success after spray plus privilege event
goes to L2 immediately with source, accounts, and timeline attached.

## Detection rule
As SPL above, threshold 10 failures / 10 minutes / source, severity medium,
auto-raise to high when a 4624 from the same source follows within 30
minutes. Python detector executed: `detect_auth` enforces the 10-minute
window with sliding-window logic (only failures inside the densest
10-minute window count) and returned exactly one finding, 27 failures
in the 09:10:00-09:13:02 window, pattern password spray, success
lab.user2, severity high. Tests cover failures spread beyond the
window, the inclusive 10-minute boundary, and multiple sources.

## Tuning and false positives
- Service accounts with stale passwords fail in bursts after a password
  change. Exclude known service sources only after confirming the cause,
  and record the exclusion with a reason.
- A single user fat-fingering stays under threshold, verified in sample.
- Raise distinct-user condition for spray-specific alerting; keep the
  single-account brute force variant as a separate lower threshold rule.
- Lockout policy (4740) can cap failures; absence of 4740 is itself a
  finding to check in a real environment.

## MITRE ATT&CK
T1110.003 Password Spraying. The 4672 follow-up is investigated under
T1078 Valid Accounts only if the success is confirmed unauthorized.

## Lessons
The success-after-failures check is what makes this alert worth waking
someone for. Counting failures alone creates noise; joining the outcome
creates a decision.
