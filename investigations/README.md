# SOC Investigations (Home Lab)

Three documented home-lab SOC investigations, built 2026-12-16 to close the
evidence gap named in resume review: documented investigations and practical
detection engineering from the existing lab. Honestly labelled: sample log
data generated and analysed with executed, tested detection code; queries
written for the real lab (Windows Server and Active Directory, Sysmon,
Suricata, Splunk) so each run repeats against live lab logs. No production
incidents, employer data, or ticket numbers are claimed anywhere here.

1. [Windows authentication failures](01-windows-authentication-failure-investigation.md)
   Password spray across three accounts with a success after failures.
   4625/4624/4672, SPL and KQL, escalation on success-after-failures.
2. [Suspicious PowerShell](02-suspicious-powershell-investigation.md)
   Word spawns hidden encoded PowerShell, download cradle, outbound
   connection. Sysmon 1/3 and ScriptBlock 4104, scored detection.
3. [Suricata network alert](03-suricata-network-intrusion-alert-investigation.md)
   SYN flood burst plus port scan, built on the real soc-labs DoS lab
   architecture and rules sid 1000002/1000003, eve.json into Splunk.

## How to run
```bash
python3 detections/generate_sample_data.py
python3 detections/detect.py
python3 tests/test_detections.py
```
Verified 2026-12-16: auth finding 27 failures, spray, success lab.user2,
severity high; PowerShell finding LAB-WS02 score 110 with ScriptBlock and network
events correlated by host and time; Suricata findings 140 SYN alerts
in one minute to one destination and 24-port scan; benign baselines
silent in all three; 20/20 tests passed, including time-boundary,
multiple-source, destination-grouping, and benign-event tests.

## Layout
- `data/` labelled sample events (JSONL), every event carries "sample": true
- `detections/` sample generator and Python detection logic with
  sliding time windows, destination grouping, and host/time correlation
- `tests/` detector tests, including false-positive guards
