# Detection index

Every finished detection in this repo in one place: what it catches,
the log source it needs, the query language it is written in, and the
MITRE ATT&CK technique it maps to. Home-lab work throughout: sample
telemetry is labelled as sample, and no production incident or
employer data is claimed.

| Detection | Log source | Language | ATT&CK | Write-up |
|---|---|---|---|---|
| Password spray: failures across accounts, success after failures | Windows Security 4625/4624/4672 | Splunk SPL, Sentinel KQL, Python | T1110.003 Password Spraying (T1078 Valid Accounts if the success is confirmed unauthorized) | [Windows authentication failures](investigations/01-windows-authentication-failure-investigation.md) |
| Suspicious PowerShell: Office spawns hidden encoded PowerShell, download cradle, outbound connection | Sysmon 1/3, PowerShell ScriptBlock 4104 | Splunk SPL, Python (scored) | T1059.001 PowerShell, T1140 Deobfuscate/Decode, T1105 Ingress Tool Transfer (scenario vector T1566 Phishing) | [Suspicious PowerShell](investigations/02-suspicious-powershell-investigation.md) |
| SYN flood burst and port scan | Suricata eve.json into Splunk | Splunk SPL, Python | T1498 Network Denial of Service, T1046 Network Service Discovery | [Suricata network alert](investigations/03-suricata-network-intrusion-alert-investigation.md) |
| DoS from firewall logs | Firewall logs | Splunk SPL | T1498 Network Denial of Service | [DoS detection using firewall logs](splunk/DoS%20Detection%20Using%20Firewall.md) |

## How the detections are checked

- The three investigations ship sample data, detection code, and
  tests: `investigations/tests/test_detections.py`, 20/20 passing
  (verified 2026-12-16), with benign baselines that must stay silent.
- Each investigation states its log source, time range, and exact
  query so the result can be rerun against live lab logs.
- The agentic SOC / SOAR lab builds on the first three detections:
  agents investigate and recommend, containment sits behind a human
  approval gate. Simulation and playbook design only, labelled as
  such in [agentic-soc/README.md](agentic-soc/README.md).
