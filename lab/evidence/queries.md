# Queries — reproduce the investigation

## Wazuh dashboard (Discover / Threat Hunting)
```
rule.id:100201 AND agent.name:LAB-WS01
```
Pivot to ground truth:
```
data.win.system.eventID:4104 AND data.win.eventdata.scriptBlockText:*SOC-LAB-SIMULATION*
```
Check the tuned twin did not alert:
```
data.win.eventdata.parentImage:*SignedUpdater* AND rule.id:100201
```
Expected: 1 alert (attack), 1 script-block decode, 0 alerts for the signed updater.

## Microsoft Sentinel KQL equivalent
```kusto
DeviceProcessEvents
| where FileName in~ ("powershell.exe","pwsh.exe")
| where ProcessCommandLine has_any ("-EncodedCommand","-enc ","-ExecutionPolicy Bypass","-WindowStyle Hidden")
| where not(InitiatingProcessFileName == "SignedUpdater.exe" and InitiatingProcessSigner == "Lab Vendor")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp asc
```

## Sigma
The vendor-neutral rule is `PowerShell Encoded Command or Execution Policy
Bypass (Lab)` in [`../detection-rules.md`](../detection-rules.md), and the
pack version with labeled tests lives in `detections/` at the repo root.
