# Roadmap

> What's landed in `main`, what's open in PR, and what's still on the list.
> Anchored to the [`CLAUDE_CODE_BRIEF`](https://github.com/b-3llum/kerb-map/blob/main/files/CLAUDE_CODE_BRIEF.md)
> v1.2 acceptance checklist.

---

## P0 (the brief's §1) — fully landed

| § | Item | Lands as | Documented in |
|---|---|---|---|
| 1.1 | Single CLI entrypoint — `kerb-map.py`, `kerb_map/main.py`, and `kerb_map/__main__.py` collapsed to shims; all three produce identical `--help` | [PR #3](https://github.com/b-3llum/kerb-map/pull/3) | [Home — Entry Point Structure](Home#entry-point-structure) |
| 1.2 | Build artifacts and binary docs removed; `.gitignore` extended | [PR #1](https://github.com/b-3llum/kerb-map/pull/1) | — |
| 1.3 | LDAP paging — RFC 2696 simple paged results loop in `LDAPClient.query()`. Domains with >1000 matching objects no longer silently truncate. | [PR #6](https://github.com/b-3llum/kerb-map/pull/6) | [Module Reference — paging note](Module-Reference#module-reference) |
| 1.4 | LDAPS / StartTLS / signed SASL / plain auto-fallback chain. New `--ldaps` / `--starttls` / `--no-tls` flags. Bind banner reports the negotiated transport + TLS version. | [PR #7](https://github.com/b-3llum/kerb-map/pull/7) | [Transport & TLS](Transport-and-TLS) |
| 1.5 | Secret hygiene: bare `-p` / `-H` prompt; `--password-stdin` / `--password-env` / `--hash-stdin` / `--hash-env`. Secret never lives on `argv`. | [PR #4](https://github.com/b-3llum/kerb-map/pull/4) | [Authentication — How to Supply the Secret](Authentication#how-to-supply-the-secret-do-this-first) |
| 1.6 | `BloodHoundExporter` → `BloodHoundLiteExporter`; CLI `-o bloodhound` → `-o bloodhound-lite`; clear "NOT BloodHound-CE ingestible" disclaimer everywhere. | [PR #5](https://github.com/b-3llum/kerb-map/pull/5) | [Output & Reporting — BloodHound-Lite](Output-and-Reporting#bloodhound-lite-export) |
| 1.7 | `ruff` lint + GitHub Actions; dead imports scrubbed; `LDAPClient.close()` no longer silently swallows | [PR #2](https://github.com/b-3llum/kerb-map/pull/2) | — |

That closes the brief's §1 (P0) entirely.

---

## v1.2 acceptance items still open

From the brief's checklist — these are what stand between `main` and a v1.2.0 tag:

- [ ] `pytest` coverage gate on `kerb_map/modules/` ≥ 60% — current tests cover the LDAP client, secret resolution, and the bloodhound-lite exporter; modules themselves are still uncovered
- [ ] Real-DC integration verifications:
  - §1.3 against a >1000-user domain
  - §1.4 against a Samba 4 DC with `ldap server require strong auth = yes`
  - §1.5 `ps aux` check during a live scan with `--password-stdin`
- [ ] `lab/Vagrantfile` (deterministic Samba 4 DC with seeded vulnerabilities) — the seeds are in `files/` already; needs to be moved into `lab/` and wired up to `vagrant up`
- [ ] §2.x correctness fixes:
  - `_infer_patch_status` removed/replaced with honest reporting (§2.1)
  - ZeroLogon probe — replace the broken `NetrServerReqChallenge` check with the SecuraBV algorithm OR mark the LDAP-only check as indicator-only (§2.2)
  - ADCS ESC4–ESC11 coverage (§2.3) — currently only ESC1/2/3 are properly checked
  - Domain-SID capture + substitution into `next_step` placeholders (§2.5)
  - `--stale-days N` configurable threshold (§2.4)
  - DN parsing via `ldap3.utils.dn.parse_dn` (§2.6)
  - Recursive group resolution via `LDAP_MATCHING_RULE_IN_CHAIN` (§2.8)
- [ ] §3.x operator UX:
  - `-v` / `-vv` / `-q` verbosity (§3.1)
  - `text` / `csv` / `markdown` / `sarif` output formats (§3.2)
  - `--diff <a> <b>` between scans (§3.3) — highest-value feature for retest engagements
  - `--list-cves` / `--only-cves CVE-...` (§3.7)
  - Resume / partial scan (§3.8), `--no-color` (§3.9)
  - `--list-scans` finding counts (§3.4) and `--update` hardening (§3.6)
- [ ] §4.x new modules (top-priority): DCSync rights enumeration (§4.2), Shadow Credentials (§4.1), GMSA / dMSA enumeration (§4.3), Pre-Win2K Compatible Access membership (§4.4)
- [ ] v1.2.0 tag

The full per-section detail is in
[`CLAUDE_CODE_BRIEF.md`](https://github.com/b-3llum/kerb-map/blob/main/files/CLAUDE_CODE_BRIEF.md).
Items beyond v1.2 (§4.5 Timeroasting, §4.6 ACE enumeration on sensitive
objects, §4.7 OU permissions, §4.8 password-spray pre-check) are tracked
under §4 of that document.

---

## See Also

- [Module Reference](Module-Reference) — what currently ships
- [CVE Detection](CVE-Detection) — currently-implemented CVE/misconfig checks
- [Authentication](Authentication) — credential sources (literal / stdin / env / prompt)
- [Transport & TLS](Transport-and-TLS) — LDAPS fallback chain
- [Output & Reporting](Output-and-Reporting) — JSON, BloodHound-Lite, SQLite cache
