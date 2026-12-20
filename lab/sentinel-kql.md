# Microsoft Sentinel KQL — Same Detections, Cloud SIEM

These queries express the lab detections from
[`detection-rules.md`](detection-rules.md) in Kusto Query Language (KQL) for
Microsoft Sentinel, so the same analyst logic can be practiced in Wazuh
(on-prem/lab) and Sentinel (cloud). They are written against the standard
Sentinel tables:

- `SecurityEvent` — Windows Security log via the Azure Monitor / AMA agent
  (Event IDs 4624/4625).
- `Event` — Sysmon operational log forwarded as Windows events
  (`Source == "Microsoft-Windows-Sysmon"`), with fields parsed from
  `EventData`. If your workspace ingests Sysmon through a custom table or
  the ASIM parsers, swap the table/column names and keep the logic.

All thresholds match the lab rules. Every example value is synthetic:
RFC 5737 documentation IPs, `.invalid` / `.example` domains, lab host and
account names. Adjust the time window (`ago(1h)` etc.) to your hunt.

## 1. Repeated failed logons, then success (T1110.001 → T1078)

Analytic-rule style query: accounts with ≥ 8 failures from one source in
2 minutes, joined to any success for the same account within 10 minutes
after the burst. The success join is what separates "user forgot password"
from "investigate now".

```kusto
let failureThreshold = 8;
let burstWindow = 2m;
let successWindow = 10m;
let failures =
    SecurityEvent
    | where TimeGenerated > ago(1h)
    | where EventID == 4625
    | summarize
        FailureCount = count(),
        FirstFailure = min(TimeGenerated),
        LastFailure = max(TimeGenerated),
        LogonTypes = make_set(LogonType),
        Workstations = make_set(WorkstationName)
      by Account, IpAddress, Computer, bin(TimeGenerated, burstWindow)
    | where FailureCount >= failureThreshold;
let successes =
    SecurityEvent
    | where TimeGenerated > ago(1h)
    | where EventID == 4624
    | project SuccessTime = TimeGenerated, Account, SuccessIp = IpAddress,
              SuccessComputer = Computer, LogonType;
failures
| join kind=leftouter successes on Account
| where isnull(SuccessTime)
     or SuccessTime between (FirstFailure .. LastFailure + successWindow)
| extend Verdict = iff(isnotnull(SuccessTime),
        "CRITICAL: success after failure burst — investigate first",
        "High: failure burst, no success yet")
| project FirstFailure, LastFailure, Account, IpAddress, Computer,
          FailureCount, LogonTypes, Workstations,
          SuccessTime, SuccessIp, Verdict
| order by FirstFailure desc
```

Hunting variant — password-spray shape (one source, many accounts):

```kusto
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4625
| summarize AccountsTried = dcount(Account), Failures = count(),
            Accounts = make_set(Account)
  by IpAddress, bin(TimeGenerated, 10m)
| where AccountsTried >= 5
| order by AccountsTried desc
```

## 2. Encoded PowerShell with bypass flags (T1059.001 / T1027)

Sysmon Event 1 parsed from the `Event` table. The `parse_xml` step turns
Sysmon's `EventData` into columns; keep the flag list in sync with the
Sigma rule in `detection-rules.md`.

```kusto
let suspiciousFlags = dynamic([
    "-EncodedCommand", " -enc ", "-ExecutionPolicy Bypass",
    "-ep bypass", "-WindowStyle Hidden", "-w hidden", "-noprofile -enc"
]);
Event
| where TimeGenerated > ago(1h)
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| extend EventData = parse_xml(EventData)
| extend
    Image = tostring(EventData.DataItem.EventData.Data[4]["#text"]),
    CommandLine = tostring(EventData.DataItem.EventData.Data[10]["#text"]),
    ParentImage = tostring(EventData.DataItem.EventData.Data[20]["#text"]),
    User = tostring(EventData.DataItem.EventData.Data[12]["#text"]),
    Hashes = tostring(EventData.DataItem.EventData.Data[17]["#text"])
| where Image endswith "powershell.exe" or Image endswith "pwsh.exe"
| where CommandLine has_any (suspiciousFlags)
| project TimeGenerated, Computer, User, Image, CommandLine,
          ParentImage, Hashes
| order by TimeGenerated desc
```

> Sysmon field order in `EventData` is stable for a given Sysmon version but
> brittle to hand-index. In a real workspace, prefer the ASIM process-event
> parser (`_Im_ProcessCreate`) or a tested custom parser, and validate the
> column mapping against one known lab event before trusting the rule.
> Decode any `-EncodedCommand` payload (Base64 → UTF-16LE) and corroborate
> with PowerShell script-block logging (Event 4104) before closing.

Decode helper for a single captured payload (paste the Base64 string):

```kusto
print base64_decode_tostring("VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBPAEMALQBMAEEAQgAtAFMASQBNAFUATABBAFQASQBPAE4AIgA=")
// Lab marker only. Real payloads are usually UTF-16LE encoded;
// if the output is garbled, decode offline with a UTF-16LE-aware tool.
```

## 3. Document application spawning a shell (T1566.001 / T1204.002)

```kusto
let officeParents = dynamic([
    "WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "OUTLOOK.EXE"
]);
let shellChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
    "cscript.exe", "mshta.exe", "rundll32.exe"
]);
Event
| where TimeGenerated > ago(1h)
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| extend EventData = parse_xml(EventData)
| extend
    Image = tostring(EventData.DataItem.EventData.Data[4]["#text"]),
    CommandLine = tostring(EventData.DataItem.EventData.Data[10]["#text"]),
    ParentImage = tostring(EventData.DataItem.EventData.Data[20]["#text"]),
    ParentCommandLine = tostring(EventData.DataItem.EventData.Data[21]["#text"]),
    User = tostring(EventData.DataItem.EventData.Data[12]["#text"])
| where ParentImage has_any (officeParents)
| where Image has_any (shellChildren)
| project TimeGenerated, Computer, User, ParentImage, ParentCommandLine,
          Image, CommandLine
| order by TimeGenerated desc
```

Correlate the endpoint hit with the mail that delivered the document
(Sentinel `EmailEvents` / `EmailAttachmentInfo` if Defender for Office 365
data is connected): sender, authentication results (SPF/DKIM/DMARC),
attachment hash, and how many other mailboxes received it.

## 4. Shell-driven DNS to invalid/example domains (lab canary, T1071.004 shape)

```kusto
let shellImages = dynamic([
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe"
]);
Event
| where TimeGenerated > ago(1h)
| where Source == "Microsoft-Windows-Sysmon" and EventID == 22
| extend EventData = parse_xml(EventData)
| extend
    QueryName = tostring(EventData.DataItem.EventData.Data[4]["#text"]),
    Image = tostring(EventData.DataItem.EventData.Data[7]["#text"]),
    User = tostring(EventData.DataItem.EventData.Data[5]["#text"])
| where Image has_any (shellImages)
| where QueryName endswith ".invalid" or QueryName endswith ".example"
| project TimeGenerated, Computer, User, Image, QueryName
| order by TimeGenerated desc
```

Production analogue: shells resolving long, high-entropy subdomains at high
volume. The lab version deliberately uses unresolvable documentation
domains so the canary can never become real command-and-control.

## From hunt to analytic rule

1. Run each query as a hunt over the lab simulation window first; confirm it
   returns exactly the simulated events and nothing else.
2. Promote to a scheduled analytic rule with the same threshold, entity
   mapping (account, host, IP), and a severity that matches the write-ups
   in `../docs/incidents/`.
3. Attach the MITRE ATT&CK technique, a suppression window, and the
   false-positive notes from `detection-rules.md` to the rule description
   so the next analyst inherits the tuning context, not just the query.
