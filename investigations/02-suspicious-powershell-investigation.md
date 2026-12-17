# Investigation 2: Suspicious PowerShell Spawned by Word, Encoded Download Cradle

Home lab investigation, documented 2026-12-16. Not a production incident.
Evidence basis: labelled sample Sysmon and PowerShell ScriptBlock events
generated and analysed 2026-12-16 (`data/sample_sysmon_powershell.jsonl`,
5 events), scoring detector executed and tested in `detections/detect.py`.
The encoded sample decodes to a harmless download-cradle string pointing at
198.51.100.23, a TEST-NET-2 documentation address that routes nowhere.
Nothing was downloaded or executed. Queries are written for Zagham's real
lab (Sysmon and Windows logs into Splunk) for repeat runs on live lab hosts.

## Alert trigger
Scored detection, threshold 50: encoded command 30, hidden window 20,
Office parent process 25, download cradle 30, execution-policy bypass 10,
no-profile 5. Sample run fired once: LAB-WS02, lab.user1, score 110.
The Sysmon Event 1 anchor scored 80 (encoded, hidden, no-profile, Word
parent); the detector then correlated the 4104 ScriptBlock event
4 seconds later on the same host, adding the download-cradle signal
(30), and attached the Sysmon Event 3 outbound connection 9 seconds
after the anchor as correlated evidence. A lone 4104 scores 30, below
threshold, and does not alert on its own.

## Hypothesis
A document macro or lure launched PowerShell to fetch a second stage,
because Word is the parent process, the window is hidden, the command is
base64 encoded, and seconds later the same host makes an outbound
connection from powershell.exe (Sysmon Event 3 in sample).

## Log sources
- Sysmon Event 1 process create: image, parent_image, command_line.
- PowerShell Operational 4104 ScriptBlock logging: de-obfuscated content.
- Sysmon Event 3 network connection: dest_ip, dest_port.
- Splunk as the lab SIEM; same fields in Sentinel via Sysmon or Defender
  for Endpoint tables in training context.

## Queries used
Splunk SPL:
```spl
index=sysmon EventCode=1 Image="*powershell.exe"
| where like(ParentImage,"%WINWORD%") OR like(ParentImage,"%EXCEL%")
     OR like(CommandLine,"%-enc %") OR like(CommandLine,"%hidden%")
| table _time, host, user, ParentImage, CommandLine
```
Splunk SPL (corroborate with ScriptBlock and network):
```spl
index=sysmon host=LAB-WS02 (EventCode=4104 OR EventCode=3)
| sort _time
| table _time, EventCode, ScriptBlockText, DestinationIp, DestinationPort
```
Sentinel KQL equivalent:
```kusto
DeviceProcessEvents
| where FileName =~ "powershell.exe"
| where InitiatingProcessFileName in~ ("WINWORD.EXE","EXCEL.EXE","OUTLOOK.EXE")
    or ProcessCommandLine has_any ("-enc", "hidden", "DownloadString")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
```

## Evidence timeline (sample data)
- 08:30 LAB-WS01 admin PowerShell from explorer.exe, plain Get-Service.
  Score 0, correctly silent. This is the benign baseline.
- 08:41:00 LAB-WS02 WINWORD.EXE spawns powershell.exe, hidden, no-profile,
  encoded command. Anchor score 80.
- 08:41:04 4104 ScriptBlock shows the decoded intent:
  IEX (New-Object Net.WebClient).DownloadString(...) in sample text.
- 08:41:09 Sysmon Event 3, powershell.exe to 198.51.100.23 port 80.
- 09:02 svc_backup runs backup.ps1 with ExecutionPolicy Bypass from
  svchost. Score 10, correctly silent, known admin pattern.

## Analysis
No single signal proves malice: admins use encoded commands and bypass
legitimately. The combination is the finding. Office parent plus hidden
plus encoded plus outbound connection in nine seconds is a delivery chain,
not administration. Decoding the base64 (UTF-16LE, PowerShell convention)
turned an opaque string into readable intent, which is the step that makes
the verdict defensible. Executed decoder output in sample run:
"IEX (New-Object Net.WebClient)".

## Verdict and disposition
True positive pattern in sample data: document-spawned encoded download
cradle with network follow-through. Lab disposition: isolate LAB-WS02 in
the exercise, preserve the document and ScriptBlock logs, hunt the same
parent-child pattern and destination across all lab hosts, reset lab.user1
credentials if the second stage had run. Escalation line for a real SOC:
Office to PowerShell with encoding and egress goes to L2 with decoded
command, destination, and host timeline.

## Detection rule
Scored rule as above, threshold 50, so one admin habit never alerts alone.
Python detector executed: one finding, LAB-WS02 score 110, with the 4104
ScriptBlock and Event 3 network events automatically correlated by host,
user, and a 120-second window after the process-creation anchor; admin
and backup events silent. Tests cover correlation failing on a different
host, the inclusive 120-second boundary, and a lone 4104 staying below
threshold.

## Tuning and false positives
- Software deployment tools spawn hidden PowerShell; allowlist by parent
  process and script path, never by user alone.
- ExecutionPolicy Bypass is weak alone (10 points) by design; the backup
  job in sample proves why.
- Encoded commands from monitoring agents exist; require a second signal.
- ScriptBlock logging must be on before the incident; without 4104 the
  decoded intent is guesswork. Verify coverage per host.

## MITRE ATT&CK
T1059.001 PowerShell, T1140 Deobfuscate/Decode Files or Information,
T1105 Ingress Tool Transfer for the download attempt. Initial access
vector in the scenario is T1566 Phishing attachment, stated as scenario
assumption, not observed evidence.

## Lessons
Parent process is the cheapest high-value field in Sysmon. Word spawning
PowerShell should always be explainable in one sentence, or it is an alert.
