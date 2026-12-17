# Investigation 3: Suricata Network Alert, SYN Flood Burst and Port Scan

Home lab investigation, documented 2026-12-16. Builds directly on Zagham's
real soc-labs DoS lab: isolated VMs, firewall VM between 192.168.96.0/24
client side and 192.168.56.0/24 server side, Suricata IDS with local rules
sid 1000002 (ICMP ping) and sid 1000003 (possible SYN flood, threshold 20
in 10 seconds), eve.json and firewall syslog into Splunk. That lab, its
architecture, rules, and troubleshooting are documented in
soc-labs/splunk/DoS Detection Using Firewall.md.
Evidence basis for this investigation: labelled sample eve.json events
generated and analysed 2026-12-16 (`data/sample_suricata_eve.jsonl`,
170 events) using the real lab rule signatures and addressing, detection
logic executed and tested in `detections/detect.py`. Sample traffic, not a
live capture; the same queries run unchanged on the real lab Splunk indexes.

## Alert trigger
Two rules: 100 or more sid 1000003 alerts from one source in the window,
and 15 or more distinct destination ports with no reply packets from one
source. Sample run fired both: 192.168.96.50 produced 140 SYN flood alerts
against 192.168.56.10 port 80 inside one minute, then 24 distinct
destination ports with zero packets back. Normal ICMP alerts from the lab
client did not fire either rule.

## Hypothesis
One lab client is first flooding the web server with SYN packets, then
scanning it for other open ports, because both patterns share one source,
one destination, and a two-minute window, while baseline traffic is a
handful of ICMP checks from the firewall-side address.

## Log sources
- Suricata eve.json: alert events (signature, signature_id, severity),
  flow events (dest_port, pkts_toserver, pkts_toclient).
- Firewall syslog (iptables LOG prefix) as second source, per the real lab.
- Splunk indexes suricata and firewall, as configured in the DoS lab.

## Queries used
Splunk SPL (alert burst):
```spl
index=suricata event_type=alert alert.signature_id=1000003
| bin _time span=1m
| stats count AS alerts BY _time, src_ip, dest_ip
| where alerts>=100
```
Splunk SPL (scan pattern from flow records):
```spl
index=suricata event_type=flow flow.pkts_toclient=0
| stats dc(dest_port) AS distinct_ports, values(dest_port) AS ports BY src_ip, dest_ip
| where distinct_ports>=15
```
Splunk SPL (second-source check, firewall top talkers from the real lab):
```spl
index=firewall
| rex "SRC=(?<src_ip>\S+)"
| stats count BY src_ip
| sort -count
```

## Evidence timeline (sample data)
- 08:00-08:05 Six ICMP ping alerts, 192.168.96.198 to 192.168.56.10.
  Baseline connectivity checks, sid 1000002, severity 3.
- 10:05 140 sid 1000003 alerts in 60 seconds, 192.168.96.50 to
  192.168.56.10:80. Rate is roughly 7 times the rule threshold shape
  (20 in 10 seconds) sustained for a full minute.
- 10:07 24 flow records, same source and destination, 24 distinct ports,
  1 packet to server and 0 back on each. Classic scan shape: probes with
  no completed connection.

## Analysis
Suricata alerting alone can overstate: the sid 1000003 rule fires on rate,
so a busy legitimate client could trip it. Two checks separate flood from
busy. First, concentration: all 140 alerts share one source, one
destination, one port. Second, corroboration: the flow records show the
same source probing 24 ports with no replies minutes later, behaviour no
normal web client produces. The firewall log is the independent second
source in the real lab; if iptables counts for 192.168.96.50 spike in the
same window, the IDS and firewall agree and the finding stands. In sample
data only eve.json exists, so that check is recorded as the next step, not
claimed as done.

## Verdict and disposition
True positive pattern in sample data: SYN flood burst followed by port
scan from one source. Lab disposition: rate-limit or drop the source at
the firewall VM, confirm server responsiveness, keep captures for tuning,
rerun the known test event from the DoS lab to confirm detection still
fires after the block. Escalation line for a real SOC: sustained flood
plus scan from one external source goes to L2/network team with rate,
duration, target service, and whether the service stayed up.

## Detection rule
Burst rule and scan rule as SPL above. Python detector executed: both
findings returned, 140 alerts inside one minute grouped by source and
destination (192.168.96.50 to 192.168.56.10) and 24 ports to the same
destination, ICMP baseline silent. The one-minute window is enforced
with sliding-window logic; tests cover alerts spread beyond one minute,
the inclusive 60-second boundary, destination grouping, and multiple
sources.
Thresholds sit well above the Suricata rule's own 20-in-10-seconds trigger
so the SIEM alert means sustained activity, not one rule trip.

## Tuning and false positives
- Vulnerability scanners scan by design; allowlist scanner addresses with
  scan windows recorded, alert outside those windows.
- Load testing looks like a flood; require a change record or suppress by
  source plus destination pair, never globally.
- NAT can merge many users into one source address; check whether the
  source is a NAT gateway before blocking.
- ICMP sid 1000002 is visibility, not an alert; keep it out of paging rules.

## MITRE ATT&CK
T1498 Network Denial of Service for the SYN flood pattern,
T1046 Network Service Discovery for the port scan.

## Lessons
IDS tells you a pattern matched; flow records tell you whether anything
answered. The zero-reply column is what turned alerts into a scan verdict,
and the firewall log is what would confirm it independently.
