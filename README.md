# SOC & Blue Team Labs

Hands-on SOC analyst labs by Zagham Arshad: detection engineering,
log analysis, threat hunting, and incident response, built in a home lab
(Windows Server and Active Directory, Sysmon, Suricata, Splunk).
Sample telemetry is labelled as sample wherever it is used; no production
incidents or employer data are claimed anywhere in this repo.

## Featured work

Every finished detection in one table: [DETECTIONS.md](DETECTIONS.md).

### SOC investigations

Three documented investigations with exact queries, log sources, and
tested detection code, so each result can be rerun and checked:

1. [Windows authentication failures](investigations/01-windows-authentication-failure-investigation.md)
   Password spray across three accounts with a success after failures.
   Event IDs 4625/4624/4672, Splunk SPL and Sentinel KQL, escalation on
   success-after-failures.
2. [Suspicious PowerShell](investigations/02-suspicious-powershell-investigation.md)
   Word spawns hidden encoded PowerShell with a download cradle and an
   outbound connection. Sysmon 1/3 and ScriptBlock 4104, scored detection.
3. [Suricata network alert](investigations/03-suricata-network-intrusion-alert-investigation.md)
   SYN flood burst plus port scan, eve.json into Splunk.

Start with the [investigations overview](investigations/README.md),
including how to run the detectors and their tests (20/20 passing,
verified 2026-12-16, benign baselines silent).

### Agentic SOC and SOAR simulation

[Agentic SOC lab](agentic-soc/README.md): investigation agents plus SOAR
playbooks built on the three investigations above. Agents investigate and
recommend; containment actions (disable account, isolate host, block IP)
sit behind a human approval gate, default deny, with a hash-chained audit
log. This is home-lab simulation and playbook design, labelled as such:
nothing real is disabled, isolated, or blocked. Includes importable
Shuffle workflow definitions and
[Splunk SOAR playbook designs with SPL correlation searches](agentic-soc/splunk-soar/).

## Earlier labs

- Splunk detections: [DoS detection using firewall logs](splunk/DoS%20Detection%20Using%20Firewall.md)

## How to read a lab

Each completed lab write-up follows the same order:

- What the lab set out to check, in plain terms
- The lab layout and tools used
- Problems hit during setup, and the fix that worked
- The Splunk queries used, with the log source they ran against
- Screenshots or results from the run
- What was learned, including what did not work at first

That order is deliberate. In SOC work the setup and troubleshooting are part of the result, not extra detail.

## Writing up a new lab

When a new lab is added, keep the same order:

- State the goal in one or two plain sentences before any query.
- Name the log source and the time range the search covered.
- Paste the exact SPL used, not a cleaned up version, so the result can be repeated.
- Note any setup problem and the fix, even when the fix was simple.
- End with what the result showed and what would be checked next.

## Checking a detection before trusting it

A query that returns results is not yet a detection worth relying on. Before a lab result is treated as real, check it in this order:

- Run the same query on a time range with no known test event and note what it returns. Hits there are false positives to explain, not ignore.
- Confirm the log source actually covers the host or user in the event. A silent gap in logging can look like a clean result.
- Check the time zone and time range on both the log source and the search, so an event is not missed by an hour offset.
- Keep one known test event for each detection, so the query can be rerun after a change to confirm it still fires.

## Tuning a noisy detection

When a detection fires too often to review, tune it before turning it down or off:

- Count the hits by host and by user first. Noise often comes from one service account, one scanner, or one admin tool, not from the rule itself.
- Read a few of the noisy events in full and write down what makes them normal, such as the parent process, the source address, or the time of day.
- Exclude only that narrow pattern, then rerun the known test event to confirm the detection still fires on real activity.
- Note the exclusion and the reason in the lab write-up, so a later reader knows the gap was a choice, not an oversight.

## Handing a lab finding to the next shift

When a lab result is passed on, the next analyst should not have to rerun the search to understand it:

- Give the exact query, the log source, and the time range that was searched.
- List the hosts and users in the result, and say what was checked and ruled out.
- Say what should be checked next and by when, in plain terms.
- Link the write-up and any saved screenshots, so the record stands on its own.


## Recording what a lab did not cover

A clean result only covers the logs that were actually searched. At the end of a write-up, note the gaps as plainly as the result:

- Name any log source that was missing, not enabled, or empty for the time range searched.
- Name any host, user group, or event type the lab did not test.
- Say which check would close the gap, such as turning on the missing log source and rerunning the same query.

Writing the gap down stops a later reader from treating a partial search as full coverage.

## Keeping the lab files in order

Each lab keeps its own folder with the write-up, the exact queries used, and any screenshots or exports from the run. Name files with the lab name and the date of the run, so a rerun a month later can sit next to the first run without overwriting it. When a query changes between runs, keep both versions and note which run each one belongs to.


## Retesting after a log source changes

When a log source is renamed, a forwarder is moved, or a field format changes, a detection can go quiet without anything being wrong on the hosts:

- Rerun the known test event first and confirm it still appears in the new source with the fields the query expects.
- Compare the hit count for a normal day before and after the change, and note any drop that the change explains.
- Update the write-up with the new source name and the date of the change, so older results stay readable.

## When a rerun gives a different result

If the same query on the same time range returns a different count on a rerun, do not just replace the old result:

- Check for late arriving logs first. A source that was still indexing during the first run can add events afterwards.
- Check that the time range, time zone, and log source are exactly the same as the first run.
- Check whether the query or a field extraction changed between runs, and keep both versions if it did.
- Note both counts and the reason found in the write-up, so the change is explained rather than hidden.

## Separating test events from real activity

Labs rely on known test events, but those events should not be counted as findings:

- Note the test host, user, and time in the write-up before running the search, so the test can be told apart later.
- Leave test events out of the hit counts reported for real activity, and say in the write-up that they were left out.
- If a search returns only the test event, report that plainly. The detection fired, but no real activity was found in that range.

## Starting a search with a narrow window

Before running a query over a full day or week, start with a short window around a known event:

- Pick a window of a few minutes around the test event and confirm the event appears with the fields the query needs.
- If it does not appear, fix the source, time zone, or field problem on the small window first. It is faster to check and costs less search time.
- Only widen the window once the small search is correct, and note the wider range used in the write-up.

## Saving a query for reuse

When a lab query is worth keeping, save it with the notes a later run will need:

- Save the exact SPL, the log source it ran against, and the time range it expects.
- Add a short note on what a normal result looks like, so a later reader can tell a quiet day from a broken search.
- Update the saved copy when the query changes, and keep the older version with its run date.

## Checking a field before relying on it

A query is only as good as the fields it filters on. Before trusting a result that depends on one field:

- Run a short search on the same source and confirm the field is present and holds the kind of value expected, such as a user name, host name, or status code.
- Check a few raw events by hand. A field can be present but hold a different format after a source change.
- If the field is missing or empty for part of the range, note that in the write-up instead of treating the missing part as no activity.

## Comparing two hosts in the same search

When a search returns hits for more than one host, compare them before treating them as one pattern:

- Count hits per host and check the first and last event time for each, so one busy host does not hide a short run on another.
- Check whether the same user, source address, and process appear on both hosts, or whether only the query term matches.
- Note each host separately in the write-up, even when the conclusion is the same, so a later rerun can check them one by one.

## Reading the raw event behind a hit

A table of results can hide a parsing problem. Before acting on a hit:

- Open the raw event and check the user, host, and source values match what the table shows.
- Read the few events just before and just after it on the same host, so the hit is seen in order and not on its own.
- If the raw event and the table disagree, note the field extraction problem in the write-up and fix that before counting the hits.

## When the search returns nothing

An empty result is a finding, not a mistake, but it has to be checked before it is written up as clean:

- Run a broad search on the same source with no filters and confirm events are arriving for the time range. If the source is empty, the query was never tested.
- Check the time range and time zone first. A range that misses the event by an hour looks the same as no activity.
- Check the field name and value spelling in the query against one raw event, since a wrong field name silently filters everything out.
- Run the known test event for that detection and confirm it appears. A quiet search is only trusted when a test event proves the search can see anything at all.
- Write down the checks that were run and what each one showed, so an empty result is recorded as checked and clean, not as unchecked.

## Checking a hit against a second source

One log source can mislead, so a hit worth acting on gets a second look:

- Pick a second source that would show the same activity, such as the endpoint log for a network hit, and search it for the same host and time window.
- If both sources agree, note both in the write-up and act on the finding.
- If the second source shows nothing, say so plainly and check the time range and field names there before deciding the first hit was wrong.
- A single source hit that cannot be confirmed anywhere else is still worth recording, but mark it as unconfirmed so the next shift does not treat it as proven.

## Keeping the test event list current

Every detection in the labs leans on a known test event, so keep a list of them in one place: the host that runs it, the time it was run, and what the search should return. When a query changes or a log source changes, run the list again before trusting the new results. A test event that stops firing means the lab, not the network, has changed, and the write-up should say which test event was checked and when.

## Rerunning a lab before writing it up as done

A detection that fires once has not yet proven it is reliable. Run the same lab a second time on a different day, with the same query, log source, and time range shape, and compare the two runs. If both runs agree, note both run dates in the write-up. If the second run differs, treat the difference as part of the finding and check it the same way as any rerun that changes a result, before the lab is called done.


## When a test event cannot be run

Sometimes the known test event is not available: the test host is offline, the tool that makes the event is uninstalled, or the test account is locked. When that happens, say so in the write-up and do not mark the lab as checked:

- Note which test event could not run and why, so the gap is visible.
- Do not call the detection verified on a run where its test event never fired. A quiet search with no working test event proves nothing.
- Rerun the test event as soon as it is available again, and record the new run date next to the old note.

A lab held for a missing test event is honest work in progress, not a finished lab.

## When a detection fires on the lab host only

A hit that shows up only on the test host is often the test event itself or other lab traffic, not real activity. Before counting it, check the host, the time, and whether a test event ran in that window. If the hit matches a test event, note it as lab traffic and leave it out of the real activity counts, so a test run is not read as an incident.

## Noting how long a detection took to fire

In a home lab the log can arrive after the event. Splunk may index an event a few minutes after it happened, so a search run too soon can miss it and look like the detection failed. When a test event is run, note two times in the write-up: when the event happened on the host, and when the search first found it. If the gap is more than a minute or two, say so, and rerun the same search later before calling the detection broken. A detection that fires late because of indexing is a different problem from one that never fires, and the write-up should show which one it was.

## Checking the clock on the log source

A host with a wrong clock makes every time based check harder. Events can land outside the search window, and a hit can look earlier or later than the activity around it. Before a lab run, check the host time against a known good time and note any offset in the write-up. If the offset is more than a minute, fix the clock or widen the search window by that amount and say so, so a timing problem is not read as a detection problem.

## Checking the account behind a hit

A detection hit names an account, but the account alone does not say whether the activity was expected. Before calling a hit real, check what kind of account it is, whether it is a person or a service account, and whether that account normally works on that host at that time of day. Note the logon type when the event carries one. A service account doing its usual job on its usual host reads very differently from the same account appearing on a workstation it never touches, and the write-up should show which one it was.

## Checking the parent process behind a hit

A process name on its own can mislead. The same tool can be part of normal admin work or part of an attack chain, and the parent process often tells which one it is. Before calling a hit real, check what started the process, the command line it ran with, and whether that parent normally launches it on that host. Note the parent in the write-up next to the hit. A shell spawned by a document reader reads very differently from the same shell opened by the user, and that difference should be visible to anyone rerunning the lab.

## Checking the destination behind a network hit

A network hit names a destination, but the destination alone does not say whether the traffic was expected. Before calling a hit real, check what the domain or address belongs to, whether that host normally talks to it, and whether the traffic pattern fits the service, such as a short lookup or a long steady transfer. Note the destination and the port in the write-up next to the hit. A known update service contacted at its usual time reads very differently from a first seen address contacted again and again at a fixed interval, and that difference should be visible to anyone rerunning the lab.

---

## 🧰 Tools Used
- Splunk
- Windows Event Logs
- Sysmon
- Kali Linux

## Checking the file behind a hit

When a hit names a file, check the file itself before treating the hit as settled:

- Note the full path, the file name, and the hash if the log carries one.
- Check who signed the file and whether that signer normally ships software to this host.
- Look at when the file first appeared on the host and what process wrote it.
- Record the hash with the write-up, so the same file on another host can be matched without guessing from the name alone.

## Checking the command line behind a hit

When a hit names a process, read the full command line before treating the hit as settled. Check the arguments, any file path or address inside them, and whether the same command runs on other hosts at the same time of day. A familiar program name with unusual arguments reads very differently from the same program doing its usual job, and the exact command line is what another analyst needs to search for the same activity elsewhere. Record it in the write-up as seen, with any real user names or tokens removed.

## Checking the logon session behind a hit

When a hit names an account, check the logon session it ran under before treating the hit as settled. Note the logon ID when the event carries one, and use it to pull the other events from the same session, such as the logon itself, the source address, and any logoff. Activity that sits inside one short session from an unusual source reads differently from the same activity spread across a normal working day, and grouping by session keeps separate logons by the same account from being read as one chain.
