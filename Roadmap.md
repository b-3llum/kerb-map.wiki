# Roadmap

> What's landed in `main`, what's open in PR, and what's still on the list.
> Anchored to the [`CLAUDE_CODE_BRIEF`](https://github.com/b-3llum/kerb-map/blob/main/files/CLAUDE_CODE_BRIEF.md)
> v1.2 acceptance checklist.

---

## Already on `main`

| § | Item | Lands as |
|---|---|---|
| 1.1 | Single CLI entrypoint — `kerb-map.py`, `kerb_map/main.py`, and `kerb_map/__main__.py` collapsed to shims; all three produce identical `--help` | [PR #3](https://github.com/b-3llum/kerb-map/pull/3) |
| 1.2 | Build artifacts and binary docs removed; `.gitignore` extended | [PR #1](https://github.com/b-3llum/kerb-map/pull/1) |
| 1.7 | `ruff` lint + GitHub Actions; dead imports scrubbed; `LDAPClient.close()` no longer silently swallows | [PR #2](https://github.com/b-3llum/kerb-map/pull/2) |

## Open PRs

| PR | § | Title | Status |
|---|---|---|---|
| [#4](https://github.com/b-3llum/kerb-map/pull/4) | 1.5 | `feat: secret-handling hygiene (--password-stdin, env, prompt)` | Ready, mergeable |
| [#5](https://github.com/b-3llum/kerb-map/pull/5) | 1.6 | `fix: rename bloodhound exporter to bloodhound-lite` | Ready, mergeable |
| [#6](https://github.com/b-3llum/kerb-map/pull/6) | 1.3 | `feat: LDAP paging — fixes silent truncation at 1000 entries` | Ready, mergeable |
| [#7](https://github.com/b-3llum/kerb-map/pull/7) | 1.4 | `feat: LDAPS / StartTLS auto-negotiation` | Ready, mergeable |

### What each PR will change once merged

#### PR #4 — Secret hygiene
- `-p`/`-H` accept an optional value; bare `-p` opens an interactive `getpass` prompt.
- New flags: `--password-stdin`, `--password-env VAR`, `--hash-stdin`, `--hash-env VAR`.
- The secret never lives on `argv`, so `ps aux` / shell history / auditd no longer leak it.
- `next_step` audit confirmed: every `<pass>` string in the codebase is a literal placeholder, never an interpolation.

#### PR #5 — BloodHound exporter rename
- `BloodHoundExporter` → `BloodHoundLiteExporter`.
- CLI flag `-o bloodhound` → `-o bloodhound-lite`.
- Output filename suffix `.bloodhound.json` → `.bloodhound-lite.json`.
- Docstring + help text + README all spell out **NOT BloodHound-CE ingestible** — the file is kerb-map's own JSON shape, used internally and for `--show-scan` re-ingestion. A real BH-CE-compatible exporter is brief §1.6 option (a) and remains scheduled.

#### PR #6 — LDAP paging
- `LDAPClient.query()` now loops on `paged_size` + `paged_cookie` (RFC 2696 control OID `1.2.840.113556.1.4.319`) so domains with >1000 matching objects no longer silently truncate at the server's `MaxPageSize`.
- Returns the same `ldap3.Entry` list shape callers already expect — no module rewrite needed.
- Partial results are preserved on mid-loop `LDAPException` rather than discarded.

#### PR #7 — LDAPS / StartTLS auto-fallback
- New transport chain: LDAPS (636) → StartTLS upgrade on 389 → SASL/GSS-API signed bind (Kerberos only) → plain 389 (warning).
- New CLI flags `--ldaps` / `--starttls` / `--no-tls` pin a single transport and disable the fallback.
- Bind banner reports which transport actually succeeded and the negotiated TLS version.
- Hardened DCs (`ldap server require strong auth = yes` on Samba 4 or LDAP-signing-required GPO) no longer hard-fail on connect.

---

## v1.2 acceptance items still open

From the brief's checklist:

- [ ] `pytest` coverage gate on `kerb_map/modules/` ≥ 60%
- [ ] Real-DC integration verifications for §1.3 (>1000 user domain), §1.4 (Samba 4 with strong-auth required), §1.5 (`ps aux` check)
- [ ] `lab/Vagrantfile` (deterministic Samba 4 DC with seeded vulnerabilities)
- [ ] §2.x correctness fixes — `_infer_patch_status` rework (§2.1), ZeroLogon probe (§2.2), ADCS ESC4–ESC11 coverage (§2.3), domain-SID capture (§2.5)
- [ ] §3.x operator UX — verbosity flags (§3.1), text/csv/markdown output (§3.2), `--diff <a> <b>` (§3.3), `--list-cves` / `--only-cves` (§3.7)
- [ ] §4.2 DCSync rights enumeration (the single biggest defensive gap currently missing)
- [ ] v1.2.0 tag

The full per-section detail is in [`CLAUDE_CODE_BRIEF.md`](https://github.com/b-3llum/kerb-map/blob/main/files/CLAUDE_CODE_BRIEF.md). Items beyond v1.2 (full ESC9–16 coverage, `--timeroast` no-creds module, Shadow Credentials check, GMSA/dMSA enumeration) are tracked under §4 of that document.

---

## See Also

- [Module Reference](Module-Reference) — what currently ships
- [CVE Detection](CVE-Detection) — currently-implemented checks
- [Authentication](Authentication) — current auth options (will gain stdin/env/prompt once #4 merges)
- [Output & Reporting](Output-and-Reporting) — current output formats (will gain `bloodhound-lite` rename once #5 merges)
