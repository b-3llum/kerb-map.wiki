# Plugin Contract

> How v2 modules register with the scanner, and what the runtime
> guarantees them in return. The pre-v2 scanner required eight file
> edits (cli.py, parser, run_scan, scorer, reporter, exporter, cache,
> README) to add a new module; the contract here is **one file**.

---

## Why this exists

The pre-v2 scanner had every module hardcoded into `cli.py`'s
`run_scan()` function. The audit at the start of v2 planning called
this out as the single biggest engineering pain point — adding a new
module was a multi-file slog with no clear template.

The plugin contract makes the cost of a new module *roughly the cost
of writing the module itself*: drop a Python file under
`kerb_map/modules/` (or `kerb_map/modules/cves/`) that subclasses
`Module` and decorates with `@register`. The CLI auto-discovers it on
the next `--v2` run.

---

## The contract

```python
# kerb_map/modules/my_module.py

from kerb_map.plugin import Finding, Module, ScanContext, ScanResult, register


@register
class MyModule(Module):
    name        = "My Module"            # human-friendly label for the scan banner
    flag        = "my-mod"               # CLI flag suffix (--my-mod), unique across registry
    description = "Detect XYZ misconfig" # one-line summary for --help
    category    = "attack-path"          # 'enumeration' / 'cve' / 'hygiene' / 'attack-path'

    requires_aggressive = False          # set True for RPC probes / loud network ops
    in_default_run      = True           # included by --v2 without explicit selection

    def scan(self, ctx: ScanContext) -> ScanResult:
        # ctx exposes:
        #   ctx.ldap         the bound LDAPClient (paged search, SD control,
        #                    LDAPS fallback already handled)
        #   ctx.domain       'corp.local'
        #   ctx.base_dn      'DC=corp,DC=local'
        #   ctx.dc_ip        '10.0.0.1'
        #   ctx.aggressive   bool — operator passed --aggressive
        #   ctx.domain_info  output of LDAPClient.get_domain_info()
        #   ctx.domain_sid   'S-1-5-21-...' (or None if not captured)

        entries = ctx.ldap.query(
            search_filter="(objectClass=user)",
            attributes=["sAMAccountName", "objectSid", "userAccountControl"],
        )

        findings: list[Finding] = []
        for e in entries:
            # ... your detection logic ...
            if is_finding(e):
                findings.append(Finding(
                    target="svc_old",
                    attack="My Custom Attack",
                    severity="HIGH",        # CRITICAL / HIGH / MEDIUM / LOW / INFO
                    priority=80,            # 0-100, used for ranking
                    reason="Why this matters in one operator-readable sentence.",
                    next_step="impacket-thing -arg <pass> ...",
                    category="attack-path",
                    mitre="T1078.002",      # MITRE ATT&CK technique ID
                    data={
                        # SIDs / DNs the BloodHound CE exporter will use
                        # to attach a custom edge, plus anything kerb-chain
                        # might want to substitute via {{finding.data.X}}
                        "principal_sid": "S-1-5-21-...",
                        "target_dn":     "CN=svc_old,...",
                        "domain_sid":    ctx.domain_sid,
                    },
                ))

        return ScanResult(
            raw={"all_principals": [...]},   # kept for JSON/BH export
            findings=findings,                # consumed by Scorer
        )
```

That's the whole contract. No `cli.py` edit, no `argparse` wiring, no
scorer integration code, no reporter function.

---

## What the runtime gives you

### `ScanContext`

| Field | Type | Source |
|---|---|---|
| `ldap` | `LDAPClient` | Bound, paged-search-aware, SD-flags-control-aware. The transport (LDAPS / StartTLS / signed SASL / plain) was negotiated before your module runs. |
| `domain` | str | `args.domain` |
| `base_dn` | str | Derived from `domain` |
| `dc_ip` | str | `args.dc_ip` |
| `aggressive` | bool | `args.aggressive`. Use this rather than re-reading argparse. |
| `domain_info` | dict | Result of `LDAPClient.get_domain_info()` — `functional_level`, `fl_int`, `machine_account_quota`, `min_pwd_length`, `pwd_history_length`, `lockout_threshold`, `when_created`, `domain_sid`. |
| `domain_sid` | str \| None | Convenience accessor for `domain_info["domain_sid"]`. |

### Helpers in scope

```python
# kerb_map.ldap_helpers
attr(entry, name, default=None)        # safe entry[name].value, returns default on KeyError
attrs(entry, name)                     # always-list version of attr()
filetime_to_dt(value)                  # Windows FILETIME → datetime
days_since(value)                      # days between FILETIME and now
cn_from_dn(dn)                         # RFC 4514 unescaped left-most CN/OU
uac_has(value, bit)                    # readable UAC bit checking
sid_to_str(bytes_or_str)               # binary objectSid → S-1-5-21-...
is_domain_sid(sid)                     # True for S-1-5-21-... only

# kerb_map.acl
parse_sd(raw_bytes)                    # nTSecurityDescriptor binary blob → impacket SD object
walk_aces(sd, object_dn)               # SD → list[AceMatch] (allow ACEs only)
sd_control()                           # LDAP control list to actually GET nTSecurityDescriptor
resolve_sids(ldap, sids, base_dn)      # batched objectSid lookup → name dict
is_well_known_privileged(sid)          # True for Domain Admins / DCs / Enterprise Admins / etc.

# Schema GUIDs you'll likely want
DS_REPLICATION_GET_CHANGES, DS_REPLICATION_GET_CHANGES_ALL  # DCSync extended rights
ATTR_KEY_CREDENTIAL_LINK                                    # Shadow Credentials attribute
OBJECT_CLASS_DMSA                                           # BadSuccessor target class

# Standard rights bits
ADS_RIGHT_GENERIC_ALL, ADS_RIGHT_GENERIC_WRITE, ADS_RIGHT_DS_CONTROL_ACCESS,
ADS_RIGHT_DS_WRITE_PROP, ADS_RIGHT_DS_CREATE_CHILD, ADS_RIGHT_WRITE_DAC, ADS_RIGHT_WRITE_OWNER
```

### What the CLI does for you (no module-side code)

- Builds the `ScanContext` and passes it in.
- Prints `[+] v2: My Module` section header.
- Skips the module if `requires_aggressive` is True and the operator
  didn't pass `--aggressive`.
- Catches any exception from `scan()`, logs it, continues with the next
  module — one bad module can't take down the whole scan.
- Folds `result.findings` into the priority list, sorted by descending
  priority.
- Stores `result.raw` under `full_data["v2"][<flag>]` in the JSON export.
- Hands findings to `BloodHoundCEExporter.add_findings()` so any custom
  edges you declared in `data{}` land in the BH zip.
- Hands findings to kerb-chain via the JSON output — your `next_step`
  string is what plays in `standard.yaml` (or any custom playbook)
  consume via `{{finding.data.X}}` substitution.

---

## Severity guide

The Scorer uses `priority` directly for ranking; `severity` is the
text label on the priority table. The convention v2 modules follow:

| Severity | Priority range | When to use |
|---|---|---|
| CRITICAL | 90–99 | Direct path to DA / NTDS dump. DCSync (full), ESC13, BadSuccessor (staged), Golden dMSA prereq, dsHeuristics + Pre-Win2k compound. |
| HIGH | 70–89 | Privilege escalation requiring one extra step. Kerberoast on RC4 service accounts, ESC9, ESC15, gMSA password reader, BadSuccessor (writable OU), Shadow Credentials (write ACL), Auth Users in Pre-Win2k. |
| MEDIUM | 40–69 | Worth noting, often intentional. Non-default principal in Pre-Win2k, partial DCSync rights. |
| LOW | 10–39 | Informational with security relevance. (Reserved for v3 modules.) |
| INFO | 0–9 | Inventory output, not a finding. Workstation WHfB key trust, dMSA inventory without privileged predecessor. |

Within a band, prefer:

- **+1 to +5 above the floor** for routine findings of that class
- **+6 to +9 above the floor** when the finding is unusually clean
  (e.g., the principal is obviously a backdoor with a recent timestamp)

---

## Naming conventions

### Module class

`PascalCase` class name, descriptive — `DCSyncRights`, `ShadowCredentials`,
`BadSuccessor`, `AdcsExtended`, `PreWin2kAccess`, `GmsaKdsAudit`. Avoid
generic names like `Module1` or `MyAttack` (registry uniqueness is on the
flag, not the class name, but operators do `python3 -c 'from kerb_map.modules.x import Y'`).

### `flag`

`kebab-case`, short. Picked so the `--<flag>` invocation reads as a
sentence: `--dcsync`, `--shadow-creds`, `--badsuccessor`,
`--adcs-extended`, `--prewin2k`, `--gmsa-kds`. The registry rejects
duplicates at import time.

### `attack` field on Finding

The string ends up on the priority table and the BloodHound CE edge
mapper. Keep it short, distinct, and parenthesise variants:

- ✓ `"DCSync (full)"` / `"DCSync (partial)"`
- ✓ `"BadSuccessor (staged)"` / `"BadSuccessor (writable OU)"`
- ✗ `"DCSync attack — full rights — backdoor candidate"`

Stable strings are part of the contract — kerb-chain playbooks match on
them via `finding.attack == 'X'`.

---

## BloodHound CE custom edges

Your module's findings get translated into custom graph edges by
`BloodHoundCEExporter.add_findings()`. To add a new edge type:

1. Pick a name following the `KerbMap*` convention.
2. Make sure your finding's `data` dict carries the source + target
   identifiers (a SID, a DN, or a sAMAccountName — anything BH can
   match against an ObjectIdentifier or `Properties.name`).
3. Add a branch to `add_findings()` in `kerb_map/output/bloodhound_ce.py`:

```python
elif attack == "My Custom Attack" and data.get("principal_sid"):
    self._extra_edges.append({
        "source": data["principal_sid"],
        "target": data.get("target_dn") or "",
        "edge":   "KerbMapMyCustomAttack",
        "props":  {"some_prop": data.get("some_prop")},
    })
```

4. Add a row to the [Output & Reporting — KerbMap edges](Output-and-Reporting#kerbmap-custom-edges) table.

If your finding has multiple targets (ESC13 with multiple linked
groups, KDS root key with multiple readers), fan out — emit one edge
per target so each is queryable individually in Cypher.

---

## Adding a kerb-chain play for your module

Once your finding hits the JSON export, kerb-chain can act on it. To
add a play in the bundled `standard.yaml`:

```yaml
  - name: my-module-act
    description: Take action when MyModule fires.
    when: "finding.attack == 'My Custom Attack' and loot.has_credential"
    per: finding
    command:
      - impacket-thing
      - "{{operator_user}}@{{domain}}"
      - "{{finding.target}}"
      - "{{finding.data.principal_sid}}"
    capture:
      cred_hash_regex: '(?P<user>[^:]+):(?P<hash>[a-f0-9]{32})'
    requires_aggressive: true
    category: my-category
```

See the [kerb-chain page](Kerb-Chain) for the full DSL reference and
condition language grammar.

---

## Testing

The convention v2 modules follow:

```python
# tests/test_my_module.py

from unittest.mock import MagicMock

from kerb_map.modules.my_module import MyModule
from kerb_map.plugin import ScanContext


def _entry(values: dict):
    e = MagicMock()
    e.__contains__ = lambda self, k: k in values
    e.__getitem__ = lambda self, k: MagicMock(value=values[k], values=[values[k]])
    return e


def _ctx(query_responses):
    ldap = MagicMock()
    queue = list(query_responses)
    ldap.query.side_effect = lambda **_: queue.pop(0) if queue else []
    return ScanContext(
        ldap=ldap, domain="corp.local", base_dn="DC=corp,DC=local",
        dc_ip="10.0.0.1", domain_sid="S-1-5-21-1-2-3",
    )


def test_my_module_emits_critical_finding():
    entry = _entry({"sAMAccountName": "victim", ...})
    ctx = _ctx([[entry]])
    result = MyModule().scan(ctx)
    assert len(result.findings) == 1
    assert result.findings[0].severity == "CRITICAL"
    assert result.findings[0].mitre == "T1078.002"
```

The full v2 test suite at [`tests/`](https://github.com/b-3llum/kerb-map/tree/main/tests)
is the working reference for every module on `main`.

---

## See also

- [Module Reference](Module-Reference) — every shipped module
- [kerb-chain](Kerb-Chain) — how findings drive plays
- [Output & Reporting — KerbMap edges](Output-and-Reporting#kerbmap-custom-edges) — graph edge mapping
