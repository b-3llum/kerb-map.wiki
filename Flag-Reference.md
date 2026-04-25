# Flag Reference

Complete reference for every kerb-map CLI flag.

---

## Target (Required for Live Scan)

| Flag | Description | Example |
|---|---|---|
| `-d / --domain` | Target domain name | `-d corp.local` |
| `-dc / --dc-ip` | Domain controller IP address | `-dc 192.168.1.10` |
| `-u / --username` | Domain username | `-u jsmith` |

---

## Authentication (Pick One Credential, One Source)

`-p` and `-H` accept an optional value: omit it to be prompted via
`getpass`. Pair either flag with `--*-stdin` or `--*-env` to keep the
secret off `argv`.

| Flag | Description | Example |
|---|---|---|
| `-p / --password [PASSWORD]` | Plaintext password (omit value to prompt) | `-p` or `-p Password123` |
| `--password-stdin` | Read password from stdin (one line) | `--password-stdin <<< 'Pa$$w0rd'` |
| `--password-env VAR` | Read password from env var | `--password-env KERB_PW` |
| `-H / --hash [HASH]` | NTLM hash LM:NT or NT only (omit to prompt) | `-H` or `-H 31d6...` |
| `--hash-stdin` | Read NTLM hash from stdin | `--hash-stdin <<< '31d6cfe0d16ae931b73c59d7e0c089c0'` |
| `--hash-env VAR` | Read NTLM hash from env var | `--hash-env KERB_HASH` |
| `-k / --kerberos` | Use ccache ticket (set `KRB5CCNAME` first) | `-k` |

The four sources for a given credential (literal, stdin, env, prompt)
are mutually exclusive — combining them exits with `code 1`.

```bash
# Prompt for password (recommended on shared hosts)
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p

# Stdin
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith --password-stdin <<< 'Pa$$w0rd'

# Env
KERB_PW='Pa$$w0rd' kerb-map -d corp.local -dc 192.168.1.10 -u jsmith --password-env KERB_PW

# NT hash only (LM auto-padded), prompt
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -H

# Kerberos ccache
export KRB5CCNAME=/tmp/jsmith.ccache
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -k
```

See [Authentication](Authentication) for the full how-to including a
`ps aux` verification recipe.

---

## Module Selection

| Flag | Modules Run | Notes |
|---|---|---|
| `--all` | All modules | Default if no module flag given |
| `--spn` | SPN Scanner only | Kerberoastable accounts |
| `--asrep` | AS-REP Scanner only | Pre-auth disabled accounts |
| `--delegation` | Delegation Mapper only | Unconstrained, Constrained, RBCD |
| `--users` | User Enumerator only | Policy, trusts, DnsAdmins, LAPS |
| `--cves` | CVE Scanner only | Safe checks + optionally aggressive |
| `--encryption` | Encryption Auditor only | RC4/DES weak encryption audit |
| `--trusts` | Trust Mapper only | Domain trust + SID filtering risk assessment |
| `--hygiene` | Hygiene Auditor only | krbtgt age, LAPS coverage, AdminSDHolder pins, FGPP, SID history, credential exposure, stale machines, service-account rotation |
| `--aggressive` | Adds RPC CVE probes | ZeroLogon, PrintNightmare, PetitPotam — generates Event 5145 |
| `--v2` | Run all v2 plugin-contract modules | DCSync rights, Shadow Credentials, BadSuccessor (CVE-2025-53779), ADCS Extended (ESC9/13/15), Pre-Win2k, GMSA + KDS root key. Auto-discovered via `@register`; additive to the legacy modules above. See [Module Reference — v2 modules](Module-Reference#v2-modules-since-v20). |

Flags can be combined:
```bash
# Only Kerberoast surface and CVEs
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass --spn --cves

# Everything including aggressive CVE probes
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass --all --cves --aggressive
```

---

## Output

| Flag | Description | Default |
|---|---|---|
| `-o json` | Write full results to JSON file | Off |
| `-o bloodhound-lite` | Write kerb-map's own JSON shape (**not** BloodHound-CE ingestible — see [Output & Reporting](Output-and-Reporting#bloodhound-lite-export)) | Off |
| `-o bloodhound-ce` | Write a real BloodHound CE 5.x ingestible zip (`users.json` / `computers.json` / `groups.json` / `domains.json` + custom `KerbMap*` edges from kerb-map findings). See [Output & Reporting — BloodHound CE](Output-and-Reporting#bloodhound-ce-export). | Off |
| `--outfile <name>` | Override output filename | `kerb-map_<domain>_<ts>.<ext>` |
| `--top <N>` | Show top N priority targets in table | 15 |
| `--no-cache` | Do not save to local SQLite database | Off (saves by default) |

---

## Tuning

| Flag | Description | Default |
|---|---|---|
| `--stealth` | Add 0.4–2.0s random jitter between LDAP queries | Off |
| `--timeout <N>` | LDAP connection timeout in seconds | 10 |

---

## Transport (mutually exclusive — default is auto)

By default kerb-map negotiates the strongest LDAP transport the DC
accepts: LDAPS → StartTLS → signed SASL (with `-k`) → plain. Use one
of the flags below to pin a single transport. See [Transport & TLS](Transport-and-TLS).

| Flag | Description |
|---|---|
| `--ldaps` | Force LDAPS on 636. Skip the fallback chain. |
| `--starttls` | Force plain 389 + StartTLS upgrade. |
| `--no-tls` | Force plain 389 + simple/NTLM bind — channel is unencrypted and unsigned. |

---

## Scan History (No Live Scan Required)

| Flag | Description |
|---|---|
| `--list-scans` | List all scans stored in local cache (`~/.kerb-map/results.db`) |
| `--show-scan <ID>` | Display findings from a previous scan by its ID number |

```bash
kerb-map --list-scans

# Output:
# ID   3  corp.local  DC: 192.168.1.10  Operator: jsmith  2024-03-15T14:30:22
# ID   2  corp.local  DC: 192.168.1.10  Operator: jsmith  2024-03-14T09:15:11

kerb-map --show-scan 3
```

---

## Common Flag Combinations

```bash
# Fast first-look after getting credentials
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass

# Full engagement scan with everything
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass \
    --all --cves --aggressive -o json

# Stealth recon — slow, quiet, no RPC
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass \
    --all --stealth

# Kerberoast surface only — fast, minimal noise
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass --spn

# CVE check with aggressive probes
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p pass \
    --cves --aggressive

# Pass-the-Hash, all modules, BloodHound-Lite export
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith \
    --hash-env KERB_HASH \
    --all --cves -o bloodhound-lite

# Hardened DC: pin StartTLS and prompt for the password
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p --starttls --hygiene
```
