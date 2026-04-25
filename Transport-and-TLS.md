# Transport & TLS

> kerb-map binds with the strongest LDAP transport the DC will accept,
> rather than always trying plain 389. Hardened domains
> (`ldap server require strong auth = yes` on Samba 4, or
> "Domain controller: LDAP server signing requirements = Required" via
> GPO) reject the plain bind that previous versions used unconditionally.

---

## The Default Fallback Chain

When you do not pass any transport flag, kerb-map tries each step in
order and uses the first one that works:

```
1. LDAPS on 636                      ← TLS from the start (validate=False)
2. Plain 389 + StartTLS upgrade      ← upgrade then bind
3. SASL/GSS-API signed bind          ← only if -k / --kerberos was given
4. Plain 389 + simple/NTLM bind      ← last resort, prints a yellow warning
```

Each attempt swallows `LDAPSocketOpenError` / `LDAPException` and tries
the next transport. The bind banner reports which transport actually
succeeded and the negotiated TLS version where applicable:

```
[+] LDAPS bind successful — TLSv1.3, peer 192.168.1.10  CORP\jsmith
[+] StartTLS bind successful — TLSv1.2, peer 192.168.1.10  CORP\jsmith
[+] Signed LDAP bind (SASL/Kerberos) successful  CORP\jsmith
[!] Plain LDAP bind on 389 — channel is unencrypted and unsigned  CORP\jsmith
```

If every transport in the chain fails, kerb-map raises
`LDAPAuthError: All LDAP transports failed: …` with the per-transport
errors collected together so you can see exactly what each one refused.

---

## Pinning a Single Transport

Three mutually-exclusive flags skip the fallback chain entirely and pin
one transport:

| Flag | Effect |
|---|---|
| `--ldaps` | Force LDAPS on 636. Fails if 636 is unreachable or TLS fails. |
| `--starttls` | Force plain 389 + StartTLS upgrade. Fails if the DC refuses StartTLS. |
| `--no-tls` | Force plain 389 + simple/NTLM bind. Channel is unencrypted and unsigned — only use if you know that's what you want (e.g. a test lab without certs). |

```bash
# Pin LDAPS — fail fast if it can't be negotiated
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p --ldaps

# Force StartTLS upgrade
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p --starttls

# Cleartext bind (lab only)
kerb-map -d lab.local -dc 192.168.56.10 -u admin -p --no-tls
```

When a transport is pinned, an `LDAPBindError` (e.g. wrong password) is
surfaced verbatim instead of being swallowed and falling through to the
next transport.

---

## When Each Transport Is the Right Choice

| Scenario | Transport |
|---|---|
| Modern AD / Server 2019+ with cert deployed via PKI | **LDAPS (default)** — lands on the first attempt, encrypted from the start. |
| Hardened Samba 4 DC with `require strong auth = yes` | **StartTLS** — the default chain falls through to this automatically. |
| Domain where you already have a Kerberos ticket and want a signed channel without TLS | **`-k` + signed SASL** (auto-included in the chain when `-k` is given). |
| Test lab where the DC has no cert and you don't care about the channel | **`--no-tls`** — explicit and self-documenting. |
| OPSEC-sensitive engagement that wants to avoid plaintext fallback | Pin `--ldaps` or `--starttls` and let kerb-map fail loudly if the DC won't oblige. |

---

## Why the Banner Tells You the Transport

Operators conducting hardened-environment assessments care which channel
the bind ended up on — landing on plain 389 in a domain that should be
enforcing signing is itself a finding. The bind banner makes it visible
without scrolling through DEBUG output:

```
[+] LDAPS bind successful — TLSv1.3, peer 192.168.1.10  CORP\jsmith   ← good
[!] Plain LDAP bind on 389 — channel is unencrypted and unsigned       ← document this
```

If the second line appears in a domain that's supposed to require LDAP
signing, the [Hygiene Auditor](Module-Reference#hygiene-auditor) and the
[`LDAP-SIGNING` CVE check](CVE-Detection#ldap-signing-not-required) will
also flag it.

---

## TLS Notes

- `validate=ssl.CERT_NONE` is used for both LDAPS and StartTLS. kerb-map
  is for authorised operators against domains where they already have
  credentials — the goal is *encryption in transit*, not strict identity
  verification.
- The negotiated TLS version is sourced from the underlying socket via
  `socket.version()`. If that returns `None` (very old Python or an
  unusual ldap3 build), the banner falls back to `TLS established`.

---

## Backwards Compatibility

The legacy `LDAPClient(use_ssl=True, ...)` keyword argument still works
and is internally mapped to `transport='ldaps'`. Existing code paths
that imported `LDAPClient` directly (rather than going through the CLI)
do not need to change.

---

## See Also

- [Authentication](Authentication) — how the credential is supplied
- [Flag Reference — Transport](Flag-Reference#transport)
- [Detection & Evasion](Detection-and-Evasion) — what hits the DC's event log
- [Module Reference — Hygiene Auditor](Module-Reference#hygiene-auditor) — flags weak LDAP signing posture
