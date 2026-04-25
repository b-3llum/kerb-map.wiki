# Roadmap

> What landed in v2.0, what's open, and what's queued. The authoritative
> source for "is X done yet" — updated each PR merge.

---

## v2.0 — landed (PR [#8](https://github.com/b-3llum/kerb-map/pull/8))

The biggest cut in the project's history. Turns kerb-map from a
single-binary LDAP ranker into a **scanner + orchestrator** stack with a
real BloodHound CE integration and a Rust runtime.

### Foundation

- **Plugin contract** (`kerb_map/plugin.py`) — `Module` ABC + `@register`
  decorator + `discover()` walker. New modules are *one file*, not eight
  file-edits in `cli.py`.
- **Shared LDAP / ACL / SID helpers** — closes brief §2.5/§2.6/§2.7
  (DN parse via `ldap3.utils.dn`, RFC 4514 unescape, FILETIME helpers,
  UAC bit table, binary-SID-to-string).
- **Domain SID capture** in `LDAPClient.get_domain_info()` so every
  v2 module can substitute `<DOMAIN_SID>` correctly.

### Six modern attack modules (all auto-discovered via `--v2`)

| Module | Closes brief item | Headline |
|---|---|---|
| [DCSync Rights](Module-Reference#dcsync-rights) | §4.2 | Walk domain-root DACL for `DS-Replication-Get-Changes(-All)`; flag non-default principals. CRITICAL when both rights held. |
| [Shadow Credentials](Module-Reference#shadow-credentials) | §4.1 | `msDS-KeyCredentialLink` inventory + `WriteProperty` ACL audit on Tier-0 targets. |
| [BadSuccessor](Module-Reference#badsuccessor-cve-2025-53779) | §4.3 (Server 2025) | dMSA predecessor-link inventory + OU-CreateChild audit (CVE-2025-53779). FL=10 gated. |
| [ADCS Extended](Module-Reference#adcs-extended-esc9--esc13--esc15) | §2.3 | ESC9 (no-security-ext), ESC13 (OIDToGroupLink), ESC15 / EKUwu (CVE-2024-49019). |
| [Pre-Win2k Compatible Access](Module-Reference#pre-windows-2000-compatible-access) | §4.4 | Auth Users / Anonymous in `BUILTIN\Pre-Win2k`; dsHeuristics anonymous-bind compound finding. |
| [GMSA + KDS audit](Module-Reference#gmsa--kds-root-key-audit-golden-dmsa-prereq) | §4.3 | Golden dMSA prereq detection (Semperis, July 2025) + gMSA password-reader audit. |

### BloodHound CE integration

- Real BH CE 5.x ingestible zip (`-o bloodhound-ce`) — replaces the
  deferred §1.6 option (a). `users.json` / `computers.json` /
  `groups.json` / `domains.json` with full S-1-5-21-... ObjectIdentifiers.
- **11 custom KerbMap edges** so v2 findings surface as graph paths
  alongside SharpHound's edges. See
  [Output & Reporting — KerbMap edges](Output-and-Reporting#kerbmap-custom-edges).

### kerb-chain (the orchestrator nobody else is shipping in 2026)

- Python (`kerb_chain/`) and Rust (`kerb-chain-rs/`) runtimes —
  behaviorally interchangeable, same YAML format, same
  `journal.json` schema (parity-tested).
- Bundled [`standard.yaml`](https://github.com/b-3llum/kerb-map/blob/main/kerb_chain/playbooks/standard.yaml) — 16 plays covering Kerberoast → crack,
  AS-REP → crack, DCSync, Shadow Creds → PKINIT, ESC13 → certipy,
  gMSA password dump, anonymous RID cycle.
- Hand-rolled YAML DSL — *no `eval`, no `exec`*, deterministic
  condition language with quote-aware tokenisation.
- Safe by default: `--dry-run` first, `--aggressive` opt-in, per-play
  timeout, loud-print warnings for chains we deliberately refuse to
  auto-execute (BadSuccessor, ESC9, ESC15, Golden dMSA).
- Full docs at the [kerb-chain page](Kerb-Chain).

### CLI surface change

- New `--v2` flag on `kerb-map` runs the plugin-discovered modules
  (additive; legacy modules unchanged).
- New `-o bloodhound-ce` for the real BH ingestible zip.
- New `kerb-chain` console script (`pip install -e .` adds it to PATH).
- pyproject bumped to **2.0.0**; `PyYAML` added as dependency.

### Tests

- **142 Python tests passing**, 1 skipped (documented `ldap3` MOCK_SYNC
  paged-cookie bug).
- **30 Rust integration tests passing**.

---

## P0 — already shipped before v2.0

| § | Item | PR |
|---|---|---|
| 1.1 | Single CLI entrypoint | [#3](https://github.com/b-3llum/kerb-map/pull/3) |
| 1.2 | Build artifacts removed; `.gitignore` extended | [#1](https://github.com/b-3llum/kerb-map/pull/1) |
| 1.3 | LDAP paging (RFC 2696) | [#6](https://github.com/b-3llum/kerb-map/pull/6) |
| 1.4 | LDAPS / StartTLS / signed SASL fallback chain | [#7](https://github.com/b-3llum/kerb-map/pull/7) |
| 1.5 | Secret hygiene (`--password-stdin`/`-env`/prompt) | [#4](https://github.com/b-3llum/kerb-map/pull/4) |
| 1.6 (b) | bloodhound → bloodhound-lite rename | [#5](https://github.com/b-3llum/kerb-map/pull/5) |
| 1.6 (a) | Real BloodHound CE export | [#8](https://github.com/b-3llum/kerb-map/pull/8) |
| 1.7 | ruff + dead-import scrub + lint workflow | [#2](https://github.com/b-3llum/kerb-map/pull/2) |

---

## What's next (in priority order)

1. **Lab Vagrantfile + seeded vulnerabilities** (brief §5.2). Most
   foundational missing piece — every v2 module has unit coverage but
   none have been validated against a real DC. Vagrantfile brings up a
   Samba 4 DC with deliberately-seeded objects (Kerberoastable, ASREP,
   unconstrained, DN-escaping, 1500 stub users for paging, DCSync
   backdoor ACE, Shadow Creds populated key, gMSA with non-default
   reader, ESC1/2/3/4 templates, Pre-Win2k Auth Users), plus a
   `scan-and-validate.sh` one-shot that asserts the right findings come
   out.

2. **Coercion module**. Passive RPC-interface enumeration (which DCs run
   Print Spooler, EFS, DFSNM, FSRVP) and active probes for PetitPotam /
   DFSCoerce / ShadowCoerce / PrinterBug behind `--aggressive`. Different
   protocol surface from the LDAP-only modules; uses the existing v2
   plugin contract.

3. **Tokio refactor of the Rust runner**. Currently sequential per
   engagement. Concurrent execution across engagements would matter for
   assessor workflows that scan many domains.

4. **Rust port of the scanner side**. `kerb-chain-rs` proves the
   pattern; a Rust scanner core would make the whole stack a single
   static binary.

---

## Brief items still outstanding

From [`CLAUDE_CODE_BRIEF`](https://github.com/b-3llum/kerb-map/blob/main/files/CLAUDE_CODE_BRIEF.md):

### v1.2 acceptance items

- [ ] `pytest` coverage gate ≥ 60% on `kerb_map/modules/`. Current
      coverage is per-module unit-tested but no aggregate gate.
- [ ] Real-DC integration verifications for every v1 + v2 module.
      Blocked on the lab Vagrantfile.
- [ ] v1.2.0 tag — superseded by 2.0.0 (already in `pyproject.toml`).
- [x] All §1 P0 items done (eight subsections).

### §2.x correctness fixes

- [ ] Remove or replace `_infer_patch_status` (§2.1). Currently
      DFL-based heuristic produces both false positives and negatives.
- [ ] ZeroLogon probe correctness (§2.2). Replace
      `NetrServerReqChallenge` check with the SecuraBV algorithm OR
      mark the LDAP-only check as indicator-only.
- [x] §2.3 — ESC4-11 coverage. ADCS Extended module covers ESC9/13/15;
      ESC4/5/6/7/10/11 still pending in a follow-up.
- [x] §2.5 — domain SID capture + substitution.
- [x] §2.6 — DN parsing via `ldap3.utils.dn.parse_dn`.
- [x] §2.7 — `attr()` helper for safe entry access.
- [ ] §2.4 — `--stale-days N` configurable threshold.
- [ ] §2.8 — recursive group resolution via matching-rule-in-chain.

### §3.x operator UX

- [ ] §3.1 — `-v` / `-vv` / `-q` verbosity flags.
- [ ] §3.2 — text / csv / markdown / sarif output formats.
- [ ] §3.3 — `--diff <a> <b>` between scans (highest-value retest feature).
- [ ] §3.4 — `--list-scans` finding counts.
- [ ] §3.6 — `--update` hardening.
- [ ] §3.7 — `--list-cves` / `--only-cves`.
- [ ] §3.8 — resume / partial scan.
- [ ] §3.9 — `--no-color`.

### §4.x new modules

- [x] §4.1 — Shadow Credentials.
- [x] §4.2 — DCSync rights enumeration.
- [x] §4.3 — gMSA / dMSA enumeration.
- [x] §4.4 — Pre-Windows 2000 Compatible Access.
- [ ] §4.5 — Timeroasting (no-creds AS-REP across RID range).
- [ ] §4.6 — ACE enumeration on sensitive objects (broader than
      Shadow Creds' adminCount=1 slice).
- [ ] §4.7 — OU permissions / "who can join >MAQ machines".
- [ ] §4.8 — password spray pre-check (gated behind `--spray` + lockout
      confirmation).

---

## See also

- [Module Reference](Module-Reference) — every module that ships today
- [kerb-chain](Kerb-Chain) — the orchestrator
- [Output & Reporting](Output-and-Reporting) — JSON, BloodHound-Lite, BloodHound CE, SQLite
- [Authentication](Authentication) — credential sources
- [Transport & TLS](Transport-and-TLS) — the LDAPS fallback chain
