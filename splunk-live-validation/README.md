# Splunk live-log validation (home lab, sample data only)

Run date: 2026-12-30. Splunk Enterprise 10.2.0 running locally in a home-lab
environment. All logs are public sample datasets from Splunk attack_data.
No employer, production, or personal logs were used. This is home-lab
execution on sample data only, not professional or deployed SOC work.

## Sample logs ingested

| Dataset (Splunk attack_data) | Index | Sourcetype | Events | Event time range |
|---|---|---|---:|---|
| T1110.003 purplesharp_remote_spray, windows-security.log | wineventlog | WinEventLog:Security | 162 | 2021-04-20 21:07:40 to 21:12:29 UTC |
| T1059.001 encoded_powershell, windows-sysmon.log | sysmon | XmlWinEventLog:Microsoft-Windows-Sysmon/Operational | 1,185 | 2021-01-19 13:20:18 to 13:28:22 UTC |

Total ingested: 1,347 events. Setup note: the 2021 sample timestamps are
older than Splunk's default MAX_DAYS_AGO, so props.conf sets
MAX_DAYS_AGO = 10000 for both sourcetypes; without it Splunk silently
falls back to index time.

![Ingested counts](screenshots/01-splunk-ingested-counts.svg)

## Detection 1: password spray (existing soc-labs detection)

Existing rule: 10 or more Event ID 4625 failures from one source IP inside
10 minutes (investigations/01). Field extraction adapted with rex because
the raw attack_data file has no Windows add-on field extraction.

```spl
index=wineventlog EventCode=4625
| rex "Account For Which Logon Failed:[\s\S]*?Account Name:\s+(?<user>\S+)"
| rex "Source Network Address:\s+(?<src_ip>\S+)"
| bin _time span=10m
| stats count AS failures, dc(user) AS distinct_users, values(user) AS users BY _time, src_ip
| where failures>=10
```

Result: fired once. 2021-04-20 21:10 UTC bin, source 10.0.1.15,
20 failures across 20 distinct users.

![Password spray detection](screenshots/02-splunk-password-spray-detection.svg)

## Detection 2: encoded PowerShell (existing soc-labs detection)

Existing rule: Office parent, hidden window, or encoded command
(investigations/02), adapted with rex for raw Sysmon XML.

```spl
index=sysmon "*powershell.exe*"
| rex "CommandLine.>(?<CommandLine>[^<]+)"
| rex "ParentImage.>(?<ParentImage>[^<]+)"
| rex "Image.>(?<Image>[^<]+)"
| where like(CommandLine,"%enc%") OR like(ParentImage,"%WINWORD%") OR like(CommandLine,"%hidden%")
| table _time, Image, ParentImage, CommandLine
```

Result: fired once. 2021-01-19 13:27:04 UTC, parent cmd.exe,
`powershell.exe -Exec bypass -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIASABlAGwAbABvACAAVwBvAHIAbABkACIA`
(decodes to a Write-Host hello-world test string in the sample data).

![Encoded PowerShell detection](screenshots/03-splunk-encoded-powershell-detection.svg)

## Splunk SOAR Community Edition: not executed, blocker recorded

No SOAR playbook run is claimed. On 2026-12-30 the available Linux host
was Ubuntu 24.04 with 7.8 GB total RAM and about 123 GB free disk.
Splunk SOAR 8.8.1 Community Edition packages are published only for
Amazon Linux 2023 and Oracle Linux/RHEL 8/9, the download is behind a
Splunk account sign-up, and Splunk's evaluation requirements are
minimum 8 GB RAM (16 GB recommended), 4 cores, and 500 GB disk.
That host cannot run it, so execution waits for a RHEL-family host
meeting those requirements plus Splunk account sign-in approval.
The designed playbooks in agentic-soc remain design/simulation only
until that run happens. Community limit noted for the future run:
100 actions per day.
