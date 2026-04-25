# Output & Reporting

> kerb-map produces output in four forms: Rich terminal output, JSON export, **BloodHound-Lite** JSON (kerb-map's own JSON shape — *not* BloodHound-CE ingestible as-is), and a local SQLite scan history cache.

---

## Terminal Output

kerb-map uses the Rich library for structured, colour-coded terminal output. Every run produces the following sections in order:

### 1. Domain Overview

Displays key domain metadata immediately after authentication:

```
Domain Overview
  Domain:              corp.local
  Functional Level:    Windows Server 2016/2019/2022
  Machine Acct Quota:  10
  Min Pwd Length:      7
  Pwd History:         5
  Lockout Threshold:   0   ← (NONE — spray freely)
```

Lockout threshold of 0 is highlighted in red immediately — the most operationally important policy fact.

### 2. Kerberoastable Accounts

```
Kerberoastable Accounts
Account       SPN Types    Pwd Age   RC4   Admin  Score  Description
svc_sql       MSSQLSvc     847d      YES   NO     85
backup_svc    wbem         365d      YES   YES    80     Backup admin
svc_web       HTTP         30d       NO    NO     20
```

### 3. AS-REP Roastable Accounts

```
AS-REP Roastable Accounts
Account       Admin  Description
helpdesk01    no
temp_user     no     Temp account - DELETE
```

### 4. Kerberos Delegation

```
Unconstrained Delegation (2 hosts):
  WEBSERVER01$  [computer]  webserver01.corp.local
  APPSERVER03$  [computer]  appserver03.corp.local

Constrained Delegation (1 account):
  svc_iis  (S4U2Self ENABLED)
  → cifs/fileserver.corp.local
```

### 5. Domain User Analysis

```
Password Policy Risks:
  ! No account lockout — password spraying unrestricted
  ! Min password length is only 7 characters

Privileged Accounts (adminCount=1): 12
  admin.smith  (pwd never expires)
  svc_backup
  ...

DnsAdmins Members (1) — can load DLL on DC as SYSTEM:
  svc_dns

LAPS: LAPS not detected — local admin passwords may be shared
```

### 6. CVE / Misconfiguration Checks

```
CVE / Misconfiguration Checks
CVE                    Name                          Severity   Vulnerable  Detail
CVE-2021-42278/42287   noPac                         CRITICAL   YES         MachineAccountQuota=10
ESC1-ESC8              AD CS Misconfigurations       CRITICAL   YES         1 vulnerable template
CVE-2020-1472          ZeroLogon                     CRITICAL   NO
CVE-2021-34527         PrintNightmare                CRITICAL   YES         Spooler pipe reachable

Exploitation paths for vulnerable findings:
  CVE-2021-42278/42287
    python noPac.py corp.local/jsmith:pass -dc-ip 192.168.1.10 -shell

  ESC1-ESC8
    certipy req -u jsmith@corp.local -p pass -ca CORP-CA -template UserCert -upn administrator@corp.local
```

### 7. Priority Attack Paths

The most important section — the scored, ranked, cross-correlated hit list:

```
⚡ Priority Attack Paths

#   Target              Attack                    Sev       Score  Reason                    Next Step
1   Domain Controller   noPac (CVE-2021-42278)    CRITICAL  98     MachineAccountQuota=10    python noPac.py ...
2   WEBSERVER01$        Unconstrained Delegation  CRITICAL  95     Any auth user → TGT       printerbug.py ...
3   All Domain Users    Password Spray            CRITICAL  85     No account lockout        nxc smb ...
4   svc_dns             DnsAdmins → SYSTEM        HIGH      88     DLL injection on DC       dnscmd ...
5   svc_sql             Kerberoast                CRITICAL  85     RC4 | pwd 847d old        GetUserSPNs.py ...
```

### 8. Scan Summary

```
Scan Summary
  Attack paths identified:  14  (CRITICAL: 5  HIGH: 6)
  Vulnerable CVEs found:    3

  Recommended first move: noPac (CVE-2021-42278/42287) against Domain Controller
  python noPac.py corp.local/jsmith:pass -dc-ip 192.168.1.10 -shell

Scan completed in 8.3s
Results cached (scan ID: 4) — replay with --show-scan 4
```

---

## JSON Export

```bash
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass -o json

# Custom filename
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass \
    -o json --outfile day1_recon.json
```

Default filename: `kerb-map_corp.local_20240315_143022.json`

### JSON Structure

```json
{
  "meta": {
    "domain":     "corp.local",
    "dc_ip":      "192.168.1.10",
    "operator":   "jsmith",
    "timestamp":  "2024-03-15T14:30:22",
    "duration_s": 8.3
  },
  "domain_info": {
    "functional_level":      "Windows Server 2016/2019/2022",
    "machine_account_quota": 10,
    "min_pwd_length":        7,
    "lockout_threshold":     0
  },
  "spns": [
    {
      "account":          "svc_sql",
      "spns":             ["MSSQLSvc/sqlserver.corp.local:1433"],
      "password_age_days": 847,
      "rc4_allowed":      true,
      "is_admin":         false,
      "crack_score":      85
    }
  ],
  "asrep": [...],
  "delegations": {
    "unconstrained": [...],
    "constrained":   [...],
    "rbcd":          [...]
  },
  "user_data": {
    "privileged_users": [...],
    "password_policy":  { "risks": [...] },
    "dns_admins":       [...],
    "trusts":           [...],
    "laps_deployed":    { "deployed": false }
  },
  "cves": [
    {
      "cve_id":      "CVE-2021-42278/42287",
      "name":        "noPac / sAMAccountName Spoofing",
      "severity":    "CRITICAL",
      "vulnerable":  true,
      "reason":      "MachineAccountQuota=10 and no patch markers detected",
      "evidence":    { "machine_account_quota": 10, "patch_detected": false },
      "remediation": "Apply KB5008380 + KB5008102...",
      "next_step":   "python noPac.py corp.local/jsmith:pass -dc-ip 192.168.1.10 -shell"
    }
  ],
  "targets": [
    {
      "target":    "Domain Controller",
      "attack":    "noPac (CVE-2021-42278/42287)",
      "priority":  98,
      "severity":  "CRITICAL",
      "reason":    "MachineAccountQuota=10...",
      "next_step": "python noPac.py ...",
      "category":  "cve"
    }
  ]
}
```

**Use cases for JSON output:**
- Parse with `jq` for quick filtering: `jq '.targets[] | select(.severity=="CRITICAL")' results.json`
- Feed into reporting tools (Sysreptor, Ghostwriter, etc.)
- Diff two scans to identify new attack surface that appeared mid-engagement
- Archive evidence for the report

---

## BloodHound-Lite Export

> **Heads-up — naming change.** This used to be `-o bloodhound` and was
> documented as "BloodHound-compatible." It is **not** ingestible into
> BloodHound CE / 4.x / 5.x as-is, so the flag was renamed to
> `-o bloodhound-lite` and the misleading description was removed. A
> real BH-CE-compatible exporter is on the roadmap; for now this format
> is kerb-map's own JSON shape, used by `--show-scan` for replay.

```bash
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p -o bloodhound-lite

# Custom filename
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p \
    -o bloodhound-lite --outfile corp_kerb.json
```

The default filename is `kerb-map_<domain>_<ts>.bloodhound-lite.json` so
nobody mistakes it for a real BloodHound zip.

**What's in the file:**

- One JSON document with a `meta` block and a deduplicated `data` array of nodes
- Each node has `ObjectIdentifier` (currently `DOMAIN\account`), `ObjectType` (User / Computer / Domain), and `Properties` carrying the kerb-map-specific fields below
- Custom property keys per node type:
  - **Kerberoastable users:** `kerberoastable`, `hasspn`, `pwdlastset` (password age in days)
  - **AS-REP roastable:** `dontreqpreauth`
  - **Unconstrained delegation computers:** `unconstraineddelegation`, `dnshostname`
  - **Constrained delegation:** `allowedtodelegate`, `trustedtoauth`
  - **RBCD targets:** `rbcd`, `dnshostname`
  - **Hygiene findings:** `credentialexposed`, `sidhistory`, `passwordagedays`, `pwdneverexpires`
  - **Trusts:** `trustdirection`, `sidfiltering`, `trustrisk`

**Why it does not ingest into BloodHound CE today:**

| Required by BH CE | What kerb-map currently emits |
|---|---|
| Domain SIDs in `S-1-5-21-...` form | `DOMAIN\account` strings |
| Separate `users.json`, `computers.json`, `groups.json`, `domains.json` files inside a zip | One flat JSON document |
| Edges (`HasSession`, `MemberOf`, `AdminTo`, etc.) | No edges |
| Conformant `meta.type` / `meta.methods` | Custom `meta` block |

The bloodhound-lite format remains supported in v2.0 (kerb-chain replays
from it), but for actual BloodHound ingestion use `-o bloodhound-ce`
documented next.

---

## BloodHound CE Export

Real BloodHound CE 5.x ingestible format — the deferred §1.6 option (a)
of the brief, shipped in v2.0.

```bash
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p \
    --v2 -o bloodhound-ce
# → kerb-map_corp.local_<ts>.bloodhound.zip

# Drag the zip into the BloodHound CE UI; it ingests as if it came from
# SharpHound, with our custom edges layered on top.
```

### What's in the zip

| File | Content |
|---|---|
| `users.json` | One node per user object with full `S-1-5-21-...` ObjectIdentifier, all the SharpHound parity properties (`hasspn`, `dontreqpreauth`, `unconstraineddelegation`, `serviceprincipalnames`, `pwdlastset`, `lastlogontimestamp`, `sidhistory`, `allowedtodelegate`), `PrimaryGroupSID` derived from `primaryGroupID`. |
| `computers.json` | Computer nodes with full SharpHound shape including empty `Sessions` / `LocalAdmins` / `RemoteDesktopUsers` result blocks (BH ingestor rejects nodes that omit them). |
| `groups.json` | Group nodes with `Members` carrying member DNs (BH resolves them to SIDs server-side). |
| `domains.json` | One node, gated on whether kerb-map captured the domain SID — empty list when unknown rather than a malformed placeholder. |
| `kerbmap_edges.json` | **Optional** — present only when v2 findings produced graph edges. See custom edges below. |

### KerbMap custom edges

Findings produced by the v2 modules emit Cypher-queryable edges that
layer on top of SharpHound's standard edges. Operators can write things
like:

```cypher
MATCH (u:User)-[:KerbMapEsc13LinkedTo]->(g:Group)
WHERE g.samaccountname IN ['Domain Admins', 'Enterprise Admins']
RETURN u, g
```

| Edge | Source | Target | Producing module |
|---|---|---|---|
| `KerbMapDCSyncBy` | principal SID | domain SID | DCSync Rights |
| `KerbMapAddKeyCredentialLink` | writer SID | victim DN | Shadow Credentials (write-ACL only) |
| `KerbMapBadSuccessor` | dMSA DN | predecessor DN | BadSuccessor (staged) |
| `KerbMapCanCreateDMSA` | principal SID | OU DN | BadSuccessor (writable OU) |
| `KerbMapEsc9` | template DN | domain SID | ADCS Extended (ESC9) |
| `KerbMapEsc13LinkedTo` | template DN | linked group SID | ADCS Extended (ESC13 — one edge per linked privileged group) |
| `KerbMapEsc15` | template DN | domain SID | ADCS Extended (ESC15 / EKUwu) |
| `KerbMapPreWin2kMember` | member SID | `S-1-5-32-554` | Pre-Windows 2000 Compatible Access |
| `KerbMapAnonymousLdapEnabled` | `S-1-5-32-554` | domain SID | Pre-Win2k compound (dsHeuristics + permissive group) |
| `KerbMapKdsReadable` | reader SID | KDS key CN | GMSA + KDS audit (one edge per non-default reader) |
| `KerbMapGmsaReader` | reader SID | gMSA sAMAccountName | GMSA + KDS audit (one edge per non-default reader) |

### Cardinality choices

Edge cardinality is intentional, not accidental:

- **ESC13** fans out one edge per linked privileged group. So a single
  ESC13 template that links to both `Domain Admins` and `Schema Admins`
  produces two edges — each (template, group) pair is queryable on its own.
- **KDS root keys** fan out one edge per extra reader. "Who can read
  which key" becomes a direct Cypher query.
- **gMSA reader findings** fan out one edge per reader for the same reason.
- **Single-target findings** (ESC9, ESC15, Pre-Win2k member) collapse to
  one edge — the finding *is* the pair already.

### What's deliberately omitted

- The Shadow Credentials **inventory** finding (someone has WHfB
  configured) doesn't emit an edge. It's an IOC, not an attack-path
  semantic — surfaces in the JSON / terminal output but doesn't pollute
  the graph.
- Findings missing the data fields needed to attach a graph edge are
  **skipped silently**. They still appear in the JSON / terminal output
  / `journal.json` for kerb-chain — just not as graph edges.

---

## SQLite Scan Cache

Every scan is automatically saved to `~/.kerb-map/results.db` unless `--no-cache` is specified.

### List Stored Scans

```bash
kerb-map --list-scans

# Output:
# ID   4  corp.local  DC: 192.168.1.10  Operator: jsmith  2024-03-15T14:30:22  8.3s
# ID   3  corp.local  DC: 192.168.1.10  Operator: jsmith  2024-03-14T09:15:11  7.1s
# ID   2  lab.local   DC: 10.10.10.5    Operator: student  2024-03-13T22:41:05  12.4s
```

### Replay a Previous Scan

```bash
kerb-map --show-scan 4

# Output:
# CRITICAL    noPac (CVE-2021-42278/42287)             Domain Controller
# CRITICAL    Unconstrained Delegation → TGT Capture   WEBSERVER01$
# CRITICAL    Password Spray (no lockout)               All Domain Users
# HIGH        Kerberoast                                svc_sql
# ...
```

No network connection required — reads entirely from the local database.

### Skip Saving

```bash
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass --no-cache
```

Use this when operating on a shared machine or when you want to avoid leaving scan artefacts.

### Database Location

```bash
ls ~/.kerb-map/results.db

# Manually query with sqlite3
sqlite3 ~/.kerb-map/results.db "SELECT id, domain, timestamp FROM scans;"
sqlite3 ~/.kerb-map/results.db \
    "SELECT target, attack, severity FROM findings WHERE scan_id=4 ORDER BY priority DESC;"
```

---

## Controlling Output Volume

```bash
# Show only top 5 priority targets (default: 15)
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass --top 5

# Show all findings
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass --top 100

# Quiet terminal + full JSON (useful for scripting)
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass \
    --top 0 -o json --outfile results.json 2>/dev/null
```

---

## Using Output in Reports

The JSON output maps directly to report sections:

| JSON field | Report section |
|---|---|
| `domain_info` | Domain overview / scoping table |
| `user_data.password_policy.risks` | Password policy findings |
| `cves[]` where `vulnerable=true` | Critical vulnerabilities |
| `targets[]` by category | Attack paths / findings |
| `delegations` | Delegation misconfiguration findings |
| `user_data.laps_deployed` | LAPS / local admin finding |
| `user_data.trusts` | Domain trust findings |

---

## See Also

- [Scoring Engine](Scoring-Engine) — how the priority list is calculated
- [Flag Reference](Flag-Reference) — output and formatting flags
- [Extending kerb-map](Extending-kerb-map) — adding custom output formats
