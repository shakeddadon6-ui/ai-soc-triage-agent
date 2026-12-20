# Detection Rules — Wazuh + Sigma

Each detection below is given in two forms: a **Wazuh custom rule** for this
lab's SIEM and a **Sigma rule** expressing the same logic in a vendor-neutral
way. Thresholds are starting points for a quiet lab, not production values —
tune them against your own baseline and record why you changed them.

Conventions: lab rule IDs use the `100xxx` custom range. All example
addresses are RFC 5737 documentation IPs and all domains are `.invalid` /
`.example`; nothing here is a real indicator.

## 1. Repeated failed logons, then success (brute force)

**Logic:** many Windows 4625 failures for one account from one source in a
short window, escalating sharply if a 4624 success for the same account
follows. MITRE ATT&CK **T1110.001 Password Guessing**, **T1078 Valid Accounts**
(if the success is real).

Wazuh (place in `local_rules.xml` on the manager; IDs and levels are
illustrative lab values):

```xml
<group name="lab,authentication,">
  <!-- Frequency escalation on the built-in Windows logon-failure rule family. -->
  <rule id="100101" level="10" frequency="8" timeframe="120">
    <if_matched_sid>60122</if_matched_sid>
    <same_source_ip />
    <same_user />
    <description>Lab: repeated failed logons for one account from one source (possible password guessing)</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
  </rule>

  <rule id="100102" level="13" frequency="1" timeframe="600">
    <if_matched_sid>100101</if_matched_sid>
    <same_user />
    <description>Lab: successful logon shortly after repeated failures for the same account — investigate first</description>
    <mitre>
      <id>T1078</id>
    </mitre>
  </rule>
</group>
```

> Verify the parent rule ID (`60122` above) against your installed Wazuh
> ruleset before use; built-in IDs differ across versions. The portable part
> of this detection is the *logic* — frequency + same user + same source +
> success-after-failures — not any single ID.

Sigma equivalent (correlation expressed in Sigma's newer correlation syntax;
adapt to your backend):

```yaml
title: Repeated Failed Logons Followed by Success (Lab)
id: 3f6d2c10-7a1e-4b2d-9c3a-000000000001
status: test
description: >
  Eight or more failed Windows logons for one account from one source in
  two minutes. Pair with a success-after-failures check for the same
  account within ten minutes before paging an analyst.
references:
  - https://attack.mitre.org/techniques/T1110/001/
author: SOC Home Lab
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
correlation:
  type: event_count
  rules:
    - selection
  group-by:
    - TargetUserName
    - IpAddress
  timespan: 2m
  condition:
    gte: 8
level: high
tags:
  - attack.credential_access
  - attack.t1110.001
falsepositives:
  - Forgotten password after a password change
  - Stale credentials in a mapped drive, service, or mobile mail client
  - Vulnerability scanner using a test account (allow-list the scanner)
```

**Tuning notes:** the classic false positive is a user who just changed their
password while a phone or mapped drive keeps retrying the old one. Check
logon type (3 = network, 10 = RemoteInteractive), workstation name, and
whether the failures stop after a help-desk reset before escalating.

## 2. Encoded PowerShell with bypass flags

**Logic:** Sysmon Event 1 / Security 4688 where the image is PowerShell and
the command line carries encoding or execution-policy bypass switches.
MITRE ATT&CK **T1059.001 PowerShell**, **T1027 Obfuscated Files or Information**.

Wazuh:

```xml
<group name="lab,sysmon,powershell,">
  <rule id="100201" level="11">
    <if_sid>61603</if_sid>
    <field name="win.eventdata.image">powershell\.exe|pwsh\.exe</field>
    <field name="win.eventdata.commandLine">(?i)-enc(odedcommand)?\s|-executionpolicy\s+bypass|-ep\s+bypass|-windowstyle\s+hidden|-w\s+hidden</field>
    <description>Lab: PowerShell launched with encoded command or bypass flags</description>
    <mitre>
      <id>T1059.001</id>
      <id>T1027</id>
    </mitre>
  </rule>
</group>
```

> As above, confirm the Sysmon parent rule ID (`61603`) in your ruleset; the
> field match on image + command line is the durable part.

Sigma:

```yaml
title: PowerShell Encoded Command or Execution Policy Bypass (Lab)
id: 3f6d2c10-7a1e-4b2d-9c3a-000000000002
status: test
description: >
  PowerShell started with an encoded command, execution-policy bypass, or
  a hidden window. Decode the payload and check script-block logging
  (Event 4104) before deciding severity.
references:
  - https://attack.mitre.org/techniques/T1059/001/
author: SOC Home Lab
logsource:
  product: windows
  category: process_creation
detection:
  selection_image:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_flags:
    CommandLine|contains:
      - ' -EncodedCommand'
      - ' -enc '
      - '-ExecutionPolicy Bypass'
      - '-ep bypass'
      - '-WindowStyle Hidden'
      - '-w hidden'
  condition: selection_image and selection_flags
level: high
tags:
  - attack.execution
  - attack.t1059.001
  - attack.defense_evasion
  - attack.t1027
falsepositives:
  - Legitimate admin/installer scripts that ship encoded commands
  - Management agents (allow-list by parent process and signer, not by flag)
```

**Tuning notes:** never allow-list the *flag*; allow-list a specific,
signed parent process + script path. Always decode: a benign installer and a
download cradle look identical until the Base64 is read. Script-block
logging (4104) and module logging are the evidence that settles it.

## 3. Office/document parent spawning a shell (phishing shape)

**Logic:** a document application (Word, Excel, Outlook) or a browser
download handler spawning `cmd.exe`, PowerShell, `wscript.exe`, or
`mshta.exe`. MITRE ATT&CK **T1566.001 Spearphishing Attachment**,
**T1204.002 Malicious File**.

Sigma:

```yaml
title: Document Application Spawning a Shell (Lab)
id: 3f6d2c10-7a1e-4b2d-9c3a-000000000003
status: test
description: >
  Office or Outlook process creating a shell or script host. In the lab
  this is simulated without macros or malware; in production treat as a
  likely phishing execution until proven otherwise.
references:
  - https://attack.mitre.org/techniques/T1566/001/
author: SOC Home Lab
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '\WINWORD.EXE'
      - '\EXCEL.EXE'
      - '\POWERPNT.EXE'
      - '\OUTLOOK.EXE'
  selection_child:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\wscript.exe'
      - '\cscript.exe'
      - '\mshta.exe'
      - '\rundll32.exe'
  condition: selection_parent and selection_child
level: critical
tags:
  - attack.initial_access
  - attack.t1566.001
  - attack.execution
  - attack.t1204.002
falsepositives:
  - Rare legitimate Office add-ins that shell out (verify signer and path)
```

Wazuh equivalent: a Sysmon Event 1 rule matching
`win.eventdata.parentImage` against the Office binaries and
`win.eventdata.image` against the shell list, level 13+, grouped under
`lab,phishing,`. The field names follow the same pattern as rule 100201.

**Tuning notes:** this detection has a low legitimate rate on most fleets;
the main work is collecting the full process tree, the document path/hash,
and the mail headers that delivered it.

## 4. DNS query to a documentation/invalid domain from a shell (lab canary)

**Logic:** Sysmon Event 22 where a shell/script host resolves a name ending
in `.invalid` or `.example`. In production this pattern (shell + unusual
TLD + long labels) is a tunneling/exfiltration canary; in the lab it proves
the DNS pipeline works without touching a real domain. MITRE ATT&CK
**T1071.004 DNS**, **T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol**
(shape only).

Sigma:

```yaml
title: Shell Resolving Invalid/Example Domain (Lab Canary)
id: 3f6d2c10-7a1e-4b2d-9c3a-000000000004
status: test
description: >
  PowerShell/cmd/script host issuing a DNS query for an .invalid or
  .example name. Lab canary for the DNS telemetry path; the production
  analogue is shell-driven DNS tunneling.
author: SOC Home Lab
logsource:
  product: windows
  category: dns_query
detection:
  selection_image:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\cmd.exe'
      - '\wscript.exe'
      - '\mshta.exe'
  selection_query:
    QueryName|endswith:
      - '.invalid'
      - '.example'
  condition: selection_image and selection_query
level: medium
tags:
  - attack.command_and_control
  - attack.t1071.004
falsepositives:
  - Deliberate lab simulation (expected — record the run window)
```

## Using these rules

1. Load the Wazuh rules into the manager's `local_rules.xml`, restart the
   manager, and run the matching scenario from
   [`attack-simulation.md`](attack-simulation.md).
2. Record time-to-alert and the exact fields present; missing fields
   (command line, parent image, source IP) are a logging gap to fix in
   [`sysmonconfig.xml`](sysmonconfig.xml) or the agent configuration, not a
   reason to weaken the rule.
3. Convert the Sigma rules with your backend of choice (for Sentinel, the
   hand-written equivalents in [`sentinel-kql.md`](sentinel-kql.md) are the
   reference) and keep `status: test` until each rule has survived a
   false-positive review.
