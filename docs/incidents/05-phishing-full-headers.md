# Investigation 05 — Phishing with full header analysis
> Evidence status: synthetic message constructed for analysis; authentication logic is real. Domains are .example/.invalid, IPs RFC5737.
## Message (synthetic)
```
From: "IT Helpdesk" <helpdesk@corp-secure.example>
Return-Path: <bounce@mailer-77.example.invalid>
Authentication-Results: spf=fail smtp.mailfrom=mailer-77.example.invalid;
  dkim=fail header.d=corp-secure.example; dmarc=fail header.from=corp-secure.example
Received: from mailer-77.example.invalid (203.0.113.77) by mx.corp.example
Subject: Urgent: password expires today
Body link: https://corp-secure.example.invalid/login (display text: corp.example)
Attachment: invoice.html (SHA256 of synthetic file recorded in evidence notes)
```
## Analysis
SPF fail (sender IP not authorized), DKIM fail (signature invalid/absent for claimed domain), DMARC fail (no alignment) — three independent failures. Display-name impersonation + lookalike domain + urgency + credential-harvest link = T1566.002. Attachment is HTML smuggling style (synthetic).
## KQL
```kusto
EmailEvents | where AuthenticationDetails contains "DMARC=fail"
| join EmailUrlInfo on NetworkMessageId
| project TimeGenerated, SenderFromAddress, RecipientEmailAddress, Url, DeliveryAction
```
## Sigma (concept)
```yaml
title: Inbound Mail DMARC Fail With URL
logsource: {product: email}
detection:
  selection: {dmarc: fail, has_url: true}
  condition: selection
level: medium
tags: [attack.initial_access, attack.t1566.002]
```
## False positives
Forwarded mail breaking SPF, mailing lists modifying body breaking DKIM, misconfigured third-party senders. Tune: DMARC fail + lookalike domain distance + first-time sender raises severity; known bulk senders allowlisted by DKIM domain.
## Verdict
True Positive (synthetic). Actions: purge message tenant-wide, block URL/domain, reset credentials for clickers, hunt sign-ins from clickers in following 24h.
