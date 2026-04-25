# Authentication

> kerb-map supports three authentication methods. All three share a single LDAP connection object — credentials are negotiated once at startup and every module reuses the same session without re-authenticating.

---

## How to Supply the Secret (do this first)

`-p Password123` and `-H <hash>` work, but on shared hosts the secret is
visible in `ps aux`, in `~/.bash_history`, and in any `auditd` rule that
captures process arguments. kerb-map gives you four ways to provide a
password (or hash) — pick whichever survives your threat model.

| Source | Example | Notes |
|---|---|---|
| **Interactive prompt** | `-p` (no value) | `getpass`-style prompt; nothing on argv. Works for `-H` too. |
| **stdin** | `--password-stdin <<< 'Pa$$w0rd'` | One line, trailing CR/LF stripped. `--hash-stdin` for hashes. |
| **Environment variable** | `--password-env KERB_PW` | Reads `$KERB_PW`. Use `--hash-env` for hashes. Fails fast if the variable is unset. |
| **Literal argv (legacy)** | `-p Password123` | Still supported, but leaks via `ps aux` — avoid on shared hosts. |

The four sources are **mutually exclusive** for a given credential — combining `-p Foo`, `--password-stdin`, and `--password-env BAR` will exit with `code 1` rather than silently picking one.

```bash
# Three safe ways to do the same scan
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p                       # prompt
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith --password-stdin <<< 'Pa$$w0rd'
KERB_PW='Pa$$w0rd' kerb-map -d corp.local -dc 192.168.1.10 -u jsmith --password-env KERB_PW

# Same options exist for NTLM hashes
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -H                       # prompt
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith --hash-stdin <<< '31d6cfe0d16ae931b73c59d7e0c089c0'
```

**Verify it isn't leaking:**

```bash
# In one shell:
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith --password-stdin <<< 'Pa$$w0rd' --hygiene
# In another shell, while the scan runs:
ps aux | grep kerb-map     # should NOT contain 'Pa$$w0rd'
```

The actual scan command, with the credential resolved internally, never appears in argv.

---

## Method 1 — Plaintext Password

```bash
# Recommended on shared hosts: prompt for the password
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p

# Stdin / env / literal — see the table above for trade-offs
```

**When to use:** Initial access after a password spray, phish, or provided credentials.

**How it works:** ldap3 performs an NTLM bind using `DOMAIN\username` and the password. The password is never written to disk by kerb-map.

---

## Method 2 — Pass-the-Hash (NTLM)

Use an NTLM hash directly — no plaintext password needed.

```bash
# Full LM:NT format
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith \
    -H aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0

# NT hash only (LM half is auto-padded with the empty LM hash)
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith \
    -H 31d6cfe0d16ae931b73c59d7e0c089c0
```

**When to use:** After dumping hashes with secretsdump, mimikatz, or lsassy — when you have the NT hash but not the plaintext.

**How it works:** NTLM authentication uses the hash directly as the credential. The LM half is padded automatically with `aad3b435b51404eeaad3b435b51404ee` (the empty LM hash) if only the NT half is supplied.

**Where hashes come from:**
```bash
# secretsdump (remote DCSync or VSS)
secretsdump.py corp.local/DA_user:Password@192.168.1.10 -just-dc

# secretsdump output format:
# jsmith:1103:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
#                                               ^^^^^ this is the NT hash you need

# lsassy (from a live session)
lsassy -d corp.local -u admin -p pass 192.168.1.20
```

---

## Method 3 — Kerberos ccache Ticket

Use a Kerberos TGT stored in a ccache file. No password or hash needed.

```bash
# Step 1 — point KRB5CCNAME at your ticket file
export KRB5CCNAME=/tmp/jsmith.ccache

# Step 2 — run kerb-map with -k
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -k
```

**When to use:**
- After Pass-the-Ticket — you've imported a stolen or forged ticket
- After `getST.py` or `ticketer.py` from impacket
- After Rubeus `dump` — convert the `.kirbi` to ccache first

**How it works:** ldap3 uses SASL/GSSAPI (Kerberos) authentication and reads the ticket from the path in `KRB5CCNAME`.

**Getting a ccache from various sources:**

```bash
# From getTGT.py (impacket)
getTGT.py corp.local/jsmith:Password123
export KRB5CCNAME=jsmith.ccache

# From a stolen .kirbi (Rubeus dump)
python ticketConverter.py jsmith.kirbi jsmith.ccache
export KRB5CCNAME=jsmith.ccache

# From getST.py (service ticket)
getST.py -spn cifs/fileserver.corp.local corp.local/jsmith:Password123
export KRB5CCNAME=jsmith@cifs_fileserver.corp.local.ccache

# After noPac or other Kerberos exploitation
export KRB5CCNAME=administrator.ccache
kerb-map -d corp.local -dc corp.local -u administrator -k
```

**Common error — clock skew:**
```
KRB_AP_ERR_SKEW: Clock skew too great
```
Kerberos requires the attacker machine clock to be within 5 minutes of the DC:
```bash
sudo ntpdate -u 192.168.1.10
# or
sudo timedatectl set-ntp false && sudo date --set "$(net time -S 192.168.1.10 2>/dev/null)"
```

---

## Authentication Decision Guide

```
Do you have a plaintext password?
  YES → use -p

Do you have an NTLM hash but no plaintext?
  YES → use -H

Do you have a Kerberos ticket (.ccache or .kirbi)?
  YES → convert to ccache if needed, set KRB5CCNAME, use -k

Do you have nothing yet?
  → Run kerbrute for username enum, then password spray
  → Or attempt AS-REP roasting without credentials:
     GetNPUsers.py corp.local/ -no-pass -usersfile users.txt
```

---

## How the Connection Is Reused

Once the LDAP bind succeeds, the same connection object is passed to every module:

```
LDAPClient (authenticated once)
    │
    ├──► SPNScanner.scan()
    ├──► ASREPScanner.scan()
    ├──► DelegationMapper.map_all()
    ├──► UserEnumerator.enumerate()
    └──► CVEScanner.run()
```

This means kerb-map generates only **one** authentication event on the DC (Event ID 4624 or 4768/4769 depending on auth type), regardless of how many modules run.

---

## Troubleshooting Authentication

| Error | Cause | Fix |
|---|---|---|
| `LDAPBindError: invalidCredentials` | Wrong password or hash | Double-check credentials |
| `All LDAP transports failed: …` | DC unreachable on 636/389 or refused every transport | See [Transport & TLS](Transport-and-TLS) for the fallback chain and pin a transport with `--ldaps` / `--starttls` / `--no-tls` |
| `--password-env: environment variable 'X' is not set` | `--password-env X` named a variable that does not exist | `export X=...` first, or use `--password-stdin` / interactive prompt |
| `--password-stdin: no input received on stdin` | `--password-stdin` was passed but stdin was empty | Pipe the password in, e.g. `... --password-stdin <<< "$PW"` |
| `KRB_AP_ERR_SKEW` | Clock skew > 5 minutes | Sync clock with `ntpdate` |
| `KDC_ERR_PREAUTH_FAILED` | Wrong password for Kerberos | Use -p or -H instead of -k |
| `KDC_ERR_C_PRINCIPAL_UNKNOWN` | Username doesn't exist | Verify username |
| `NT_STATUS_LOGON_FAILURE` | Incorrect hash | Get a fresh hash |

---

## See Also

- [Installation & Setup](Installation-and-Setup)
- [Flag Reference](Flag-Reference)
- [Transport & TLS](Transport-and-TLS) — how the bind negotiates LDAPS / StartTLS / signed SASL / plain
- [AD Pentest Methodology — Initial Access](AD-Pentest-Methodology#3-phase-1--reconnaissance--initial-access)
