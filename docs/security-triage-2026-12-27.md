# Security triage - deep audit findings, 2026-12-27

The automated deep audit (GitHub Honest Reviewer, run of 2026-12-27) listed four
"fix now" items for this repository. Automated findings are alarms, not verdicts:
each one was re-checked against the code and the lab documentation before any
change. Two were real, one is a documented lab credential, one is a false
positive.

## Fixed

### 1. Indexer transport TLS skipped hostname verification (real, fixed)

`lab/config/wazuh_indexer/wazuh.indexer.yml`

```yaml
# before
plugins.security.ssl.transport.enforce_hostname_verification: false
# after
plugins.security.ssl.transport.enforce_hostname_verification: true
```

With the check disabled, a peer presenting any certificate signed by the lab CA
would be accepted, which is the exact precondition for a man-in-the-middle on
the transport layer (9300).

The lab generates its certificates with the upstream Wazuh certificate
generator (`docker compose -f generate-indexer-certs.yml run --rm generator`),
which puts `wazuh.indexer` in the certificate SANs, and the node name is
`wazuh.indexer`. Verification therefore succeeds on the single-node lab.
`resolve_hostname: false` stays as it is: the connecting side already uses the
service name that matches the SAN.

Check after pulling: `docker compose up -d` in `lab/`, then confirm the indexer
and manager logs show no `SSLHandshakeException` and no
`No subject alternative DNS name matching`.

`tests/test_lab_hardening.py` now fails the build if this setting is turned off
again.

## Reviewed and accepted as-is

### 2. "Hardcoded password" in `lab/config/wazuh_dashboard/wazuh.yml` (documented lab credential)

The value `LabPass123!` is not a leaked secret:

- `lab/README.md` documents it as the lab-only password for the indexer
  `admin`/`kibanaserver` users, the dashboard, filebeat and the manager API.
- The same value is already committed as precomputed bcrypt hashes in
  `lab/config/wazuh_indexer/internal_users.yml`.
- Every published port binds to `127.0.0.1` only (`lab/docker-compose.yml`).

Changing it in place would break the documented one-command lab flow without
removing any exposure. It is tracked here as a known, intentional deviation.
When the lab stops being localhost-only, the credential has to move out of the
repository: inject it from the environment (for example a `wazuh.yml` rendered
at container start, with the value in `.env`, and a `.env.example` committed).
That change belongs with the deployment change, not before it.

### 3. PowerShell command construction in `src/windows_collector.py` (not exploitable today)

The audit flagged string interpolation into the PowerShell script. The
interpolated value is `count`, which `_validate_max_events()` restricts to an
`int` between 1 and 500 before the string is built, the process runs with
`shell=False`, and no attacker-controlled string reaches the script.

Kept as a hardening note rather than a fix: passing the value as a PowerShell
argument (`-MaxEvents $env:AI_SOC_MAX_EVENTS` with the value set in the child
process environment) removes the pattern entirely. It changes the script text
and one existing test, so it is scheduled as a separate change.

### 4. "Password in code" at `src/detection_pack.py:241` (false positive)

Line 241 is inside `_parse_unary()` of the detection-condition parser: a token
comparison (`lowered in ("1", "all")`) and an `fnmatch` over selection names.
There is no credential, no secret and no string literal resembling one. The
detector matched on a generic pattern, not on this file's content.
