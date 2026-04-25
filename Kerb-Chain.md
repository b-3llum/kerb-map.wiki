# kerb-chain

> Playbook-driven AD attack chain orchestrator. Reads kerb-map's JSON
> output, walks a YAML playbook, executes each play via shelled-out
> impacket / certipy / netexec, captures loot, feeds it back into
> subsequent plays. Ships in two equivalent runtimes:
>
> - **Python** — `kerb_chain/` package, installable via `pip install -e .` (adds the `kerb-chain` console script alongside `kerb-map`).
> - **Rust** — `kerb-chain-rs/` crate, `cargo build --release` produces a single ~2.5 MiB stripped binary.
>
> The two are *behaviorally interchangeable*: same YAML format, same
> condition grammar, same `journal.json` schema. Operators can run
> either runtime against the same engagement directory and the
> per-play history interleaves correctly.

---

## Why this exists

BloodHound shows you the attack path. NetExec lets you act on it. Until v2.0 nothing in between **autonomously walked the path** — operators wrote bespoke bash chaining `secretsdump.py | grep | xargs ...` per engagement.

kerb-chain is that missing layer. Drop in a kerb-map JSON file, hand it a playbook, and it executes the chain — with `--dry-run` first if you want, with `--aggressive` for the loud plays, with capture rules that turn cracked credentials into the next play's input.

---

## Quick start

```bash
# 1. Run the scanner; capture findings as JSON.
kerb-map -d corp.local -dc 10.0.0.5 -u jsmith -p \
    --v2 --hygiene -o json --outfile corp-scan.json

# 2. See what the playbook would do (no execution, no subprocess spawned).
kerb-chain show --findings corp-scan.json --playbook standard

# 3. Dry-run: render the commands, evaluate conditions, but never exec.
kerb-chain run --findings corp-scan.json --playbook standard \
    --operator-user jsmith --operator-pass-env KERB_PW --dry-run

# 4. Live execution. --aggressive enables plays gated as risky / loud.
kerb-chain run --findings corp-scan.json --playbook standard \
    --operator-user jsmith --operator-pass-env KERB_PW --aggressive
```

Loot, captured credentials, and a `journal.json` of every play execution land in `~/.kerb-chain/runs/<domain>_<ts>/` (override with `--run-dir`).

---

## CLI reference

### `kerb-chain run`

| Flag | Description |
|---|---|
| `--findings <path>` | kerb-map JSON output. Accepts `full_data` shape, bare findings list, or a `findings` key. |
| `--playbook <name|path>` | Bundled name (e.g. `standard`) or path to a `.yaml` file. |
| `--operator-user <NAME>` | Seed credential username. Defaults to no seed credential — many plays will be skipped. |
| `--operator-pass [VALUE]` | Seed password. Omit value to be prompted via `getpass`. |
| `--operator-pass-env VAR` | Read seed password from named env var (recommended on shared hosts). |
| `--operator-hash <NTHASH>` | Seed NT hash (alternative to password). |
| `--domain <NAME>` | Override the domain inferred from the kerb-map `meta` block. |
| `--dc-ip <IP>` | Override the DC IP from `meta`. |
| `--run-dir <PATH>` | Loot / journal output directory. Default `~/.kerb-chain/runs/<domain>_<ts>/`. |
| `--dry-run` | Render commands and evaluate conditions without spawning subprocesses. |
| `--aggressive` | Enable plays gated as `requires_aggressive: true` (auth coercion, AD object creation, hashcat against captured tickets). |
| `--quiet` | Suppress per-play progress output (journal still written). |
| `--only-category <CAT>` | Restrict to plays whose `category` matches. Useful for "just run the Kerberoast plays". |

### `kerb-chain show`

```bash
kerb-chain show --findings corp-scan.json
kerb-chain show --findings corp-scan.json --playbook standard
```

Prints the findings grouped by attack type and (optionally) which plays in the named playbook would activate now. No execution.

---

## YAML playbook DSL

A playbook is a YAML file with a `name` and a list of `plays`:

```yaml
name: my-engagement
description: One-off playbook for this client.

plays:
  - name: kerberoast-rc4-only
    description: Only roast accounts flagged as RC4-supporting.
    when: "finding.attack == 'Kerberoast' and finding.data.encryption == 'RC4'"
    per: finding
    command:
      - GetUserSPNs.py
      - "{{domain}}/{{operator_user}}:{{operator_pass}}"
      - -dc-ip
      - "{{dc_ip}}"
      - -request-user
      - "{{finding.target}}"
      - -outputfile
      - "{{run_dir}}/kerberoast.hash"
    capture:
      stdout_to_file: kerberoast-{{finding.target}}.log
      files_glob: "kerberoast.hash"
    on_success:
      - hashcat-13100
    requires_aggressive: false
    category: kerberoast
    timeout: 600
```

### Per-play fields

| Field | Type | Meaning |
|---|---|---|
| `name` | string | Required. Identifier shown in runner output and `journal.json`. |
| `description` | string | Optional human note for operators reviewing the playbook. |
| `command` | list of strings **or** single string | Required. Argv list (preferred — no shell parsing) or shell string (rendered then `shlex.split`). Placeholders (`{{...}}`) substituted from engagement context. |
| `when` | string | Condition expression (see below). Empty = always run. |
| `per` | `engagement` (default) or `finding` | If `finding`, the play runs once per finding that satisfies `when`. |
| `capture` | object | Loot extraction rules — see Capture Rules below. |
| `on_success` | list of play names | Follow-up plays to enqueue if exit code is 0. Each play name is enqueued at most once per run. |
| `requires_aggressive` | bool | When true, the play is skipped unless the operator passed `--aggressive`. Use for anything that creates AD objects, coerces auth, or sprays. |
| `category` | string | Free-form tag — `--only-category` filters on it. |
| `timeout` | int (seconds) | Per-play subprocess timeout. Default 600. |

### Placeholder substitution

Templates support `{{...}}` placeholders resolved at execution time:

| Placeholder | Source |
|---|---|
| `{{domain}}` | engagement.domain (from kerb-map `meta` or `--domain`) |
| `{{dc_ip}}` | engagement.dc_ip |
| `{{base_dn}}` | engagement.base_dn |
| `{{domain_sid}}` | engagement.domain_sid (from finding.data.domain_sid or scan output) |
| `{{run_dir}}` | engagement.run_dir |
| `{{operator_user}}` | newest credential's username (initially the seed cred from `--operator-user`) |
| `{{operator_pass}}` | newest credential's password |
| `{{operator_hash}}` | newest credential's NT hash |
| `{{finding.target}}` | per-finding plays only — the finding's `target` field |
| `{{finding.attack}}` | per-finding — the finding's `attack` field |
| `{{finding.severity}}` | per-finding — `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `INFO` |
| `{{finding.data.X}}` | per-finding — any field under the finding's `data` dict |

Unknown placeholders are **left in place** (rendered as `{{not_a_real_var}}`) so operators notice typos rather than silently getting empty strings.

### Condition language (`when`)

Hand-rolled parser — **no `eval`, no `exec`, no Python sandbox**. Every condition is one of:

```text
finding.attack == 'Kerberoast'
finding.attack in ['DCSync (full)', 'DCSync (partial)']
finding.severity in ['CRITICAL', 'HIGH']
finding.data.encryption == 'RC4'
loot.has_credential
loot.has_credential_for finding.target
not loot.has_credential
```

Multiple clauses join with `and` / `or` (left-associative, no parens). Quoted literals can contain the `and`/`or` keywords without ambiguity (the tokeniser is quote-aware). Empty expression = always true.

### Capture rules

Plays declare how their output becomes loot:

| Field | Effect |
|---|---|
| `stdout_to_file: <template>` | Save stdout to a file under `run_dir`. Template-rendered. |
| `cred_regex: <pattern>` | Per-line regex with `(?P<user>...)` and `(?P<pass>...)` named groups. Each match becomes a `Credential` in the engagement loot, sourced as `capture:<attack>`. Multi-line mode is on (matches Python's `re.MULTILINE`). |
| `cred_hash_regex: <pattern>` | Same as `cred_regex` but with `(?P<user>...)` and `(?P<hash>...)` groups for NT hash capture. |
| `files_glob: <pattern>` | Glob under `run_dir`; every match becomes a `Path` entry in `loot.files` keyed by basename. |
| `owned_marker: <substring>` | If stdout contains this substring, append an `OwnedHost` record. |
| `owned_host: <template>` | The host name to record on `owned_marker` match. Template-rendered. Defaults to `{{finding.target}}`. |

---

## Bundled `standard.yaml`

The default playbook covers the v2 surface end-to-end. 16 plays as of v2.0:

| Play | Trigger | Action |
|---|---|---|
| `kerberoast-all` | finding.attack == 'Kerberoast' AND has cred | `GetUserSPNs.py -request-user <target>` |
| `crack-kerberoast-hashcat` | (always) | `hashcat -m 13100` against the captured hash file |
| `extract-cracked-creds` | (always) | `hashcat --show -m 13100`, capture user:pass via `cred_regex` |
| `asrep-roast` | finding.attack == 'AS-REP Roast' | `GetNPUsers.py -no-pass` |
| `crack-asrep-hashcat` | (always) | `hashcat -m 18200` |
| `secretsdump-via-dcsync` | DCSync (full) AND has cred for target | `secretsdump.py -just-dc-ntlm`, capture NT hashes via regex |
| `pywhisker-attach-key` | Shadow Creds (write access) AND has cred | `pywhisker --action add` → captures PFX |
| `gettgtpkinit-with-cert` | (chained) | `gettgtpkinit.py` → ccache |
| `badsuccessor-warn` | BadSuccessor (staged) | LOUD print only — never auto-execute the dMSA chain |
| `esc9-warn` | ADCS ESC9 | LOUD print — operator must pick a UPN-writable victim |
| `esc13-enrol` | ADCS ESC13 AND has cred | `certipy req` against the linked-policy template |
| `esc13-auth-with-cert` | (chained) | `certipy auth` → captures NT hash |
| `esc15-warn` | ADCS ESC15 / EKUwu | LOUD print — operator must confirm CA build pre-April-2024 CU |
| `gmsadumper` | gMSA reader matches our cred | `python3 -m gMSADumper`, capture NT hash |
| `prewin2k-rid-cycle` | Pre-Win2k Anonymous Logon member | `nxc smb --rid-brute` with empty creds |
| `golden-dmsa-warn` | Golden dMSA prereq (KDS readable) | LOUD print — never auto-execute, leaves derived-key artefacts |

The playbook lives at `kerb_chain/playbooks/standard.yaml` and is shipped both inside the Python package and as a sibling file the Rust binary can find via `--playbook standard`. Copy it as a starting point for a custom playbook (`kerb-chain run --playbook ./my-playbook.yaml ...`).

---

## Engagement state

kerb-chain maintains an in-memory state graph that grows as plays run. Subsequent plays consult this state via `when` conditions and `{{...}}` templates.

| State | What's in it | Populated by |
|---|---|---|
| `loot.credentials` | `Credential` objects (username, domain, password OR nt_hash, source) | Initial: `--operator-user/--operator-pass`. Then: `cred_regex` / `cred_hash_regex` capture rules. |
| `loot.tickets` | `Ticket` (principal, ccache path, kind=tgt|service, spn) | Plays that produce ccache files (e.g. `gettgtpkinit-with-cert`). |
| `loot.certificates` | `Certificate` (subject, pfx_path, optional pfx_pass) | ESC1/4/8/13 plays, Shadow Creds plays. |
| `loot.owned_hosts` | `OwnedHost` (name, ip, via_play) | Plays whose `capture.owned_marker` matched stdout. |
| `loot.files` | `dict[basename, Path]` | `stdout_to_file` outputs + `files_glob` matches. |
| `history` | `list[PlayRecord]` — every play that ran or was skipped, with command, exit code, stdout/stderr (capped), loot added | The runner. |

The whole state is serialised to `journal.json` at the end of every run. The schema is **identical between Python and Rust** — there's a parity test pinning every top-level key.

---

## Safety model

kerb-chain is opinionated about destructive behaviour. The brief's "safe by default, destructive opt-in" ethos carries over:

- **`--dry-run`** renders commands and evaluates conditions without spawning subprocesses. Use this **first**, every run, until the chain is what you want. Loot capture is skipped in dry-run.
- **`--aggressive`** is required for any play with `requires_aggressive: true`. The bundled playbook gates DCSync, Shadow Creds, ADCS enrolment, gMSA dumping, RID-cycling — all the "this creates AD objects / coerces auth / makes noise on the wire" plays.
- **Per-play timeout** (default 600s, configurable per play) prevents a hung subprocess from blocking the chain.
- **Loud-print warnings** for the chains we deliberately refuse to auto-execute even with `--aggressive`: BadSuccessor (dMSA creation has cleanup considerations), ESC9 (needs human victim selection), ESC15 (needs CA-build verification), Golden dMSA (touches every gMSA, leaves derived-key artefacts).
- **Credentials never live on argv**. Use `--operator-pass-env VAR` or omit `--operator-pass` for an interactive `getpass` prompt. The CLI design mirrors kerb-map's secret hygiene.
- **Aggressive mode does not bypass `when` conditions**. A DCSync play will only fire if you actually have a credential for the principal that holds the rights — `--aggressive` doesn't loosen the safety net, only the `requires_aggressive` gate.

---

## Choosing the runtime

| Scenario | Runtime |
|---|---|
| Quick first run on the assessor laptop, the Python kerb-map is already installed | **Python** — `pip install -e .` adds the `kerb-chain` console script. |
| Drop a single binary on a jump host, no Python toolchain | **Rust** — `cd kerb-chain-rs && cargo build --release`, copy `target/release/kerb-chain` to the host. |
| Running both runtimes in parallel against different engagements | Either or both. The journals are byte-compatible. |
| Embedding inside another tool / writing a Python wrapper | Python — public API at `kerb_chain.{Engagement, Playbook, Runner, load_findings}`. |
| Building a static-link distribution for an air-gapped op | **Rust** — single ~2.5 MiB binary, no runtime deps. |

---

## See also

- [Module Reference](Module-Reference) — every module that produces findings kerb-chain consumes
- [Plugin Contract](Plugin-Contract) — adding a v2 module that drives new plays
- [Output & Reporting](Output-and-Reporting) — JSON shape kerb-chain reads
- [Roadmap](Roadmap) — what's coming
