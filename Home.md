# kerb-map Wiki

<table align="center"><tr><td align="center">

![kerb-map](https://raw.githubusercontent.com/b-3llum/kerb-map/main/assets/banner.png)

</td></tr></table>

**Kerberos Attack Surface Mapper** — Active Directory enumeration, CVE detection, ranked attack path generation, **and (since v2.0) chained exploitation** for authorised penetration testing engagements.

> **v2.0 is here.** kerb-map now ships as a *scanner + orchestrator* stack:
> - **kerb-map** — the LDAP-based scanner you already know, plus 6 modern attack-path modules (DCSync rights, Shadow Credentials, BadSuccessor / CVE-2025-53779, ADCS ESC9/13/15, Pre-Win2k, GMSA + KDS root keys) that drop in via a `@register` plugin contract.
> - **kerb-chain** — playbook-driven attack-chain orchestrator that turns kerb-map findings into executed exploit chains. Ships in two equivalent runtimes: the Python reference (`kerb_chain/`) and a single-binary Rust port (`kerb-chain-rs/`).
> - **Real BloodHound CE 5.x export** — ingestible zip plus 11 custom kerb-map edges (`KerbMapDCSyncBy`, `KerbMapEsc13LinkedTo`, `KerbMapKdsReadable`, …) so attack-path queries surface our findings alongside SharpHound's.

---

## Wiki Pages

| Page | Description |
|---|---|
| [Home](Home) | This page — overview and navigation |
| [Installation & Setup](Installation-and-Setup) | All install methods, dependencies, first run |
| [Authentication](Authentication) | Password, Pass-the-Hash, Kerberos ccache, secret-handling (stdin/env/prompt) |
| [Transport & TLS](Transport-and-TLS) | LDAPS / StartTLS / signed SASL / plain — auto-fallback chain and pinning |
| [Module Reference](Module-Reference) | Deep dive into every scan module |
| [Plugin Contract](Plugin-Contract) | How v2 modules register and what `@register` provides |
| [kerb-chain](Kerb-Chain) | The orchestrator: YAML playbooks, condition language, runner semantics, Python + Rust runtimes |
| [CVE Detection](CVE-Detection) | Every CVE check explained with exploitation paths |
| [Scoring Engine](Scoring-Engine) | How findings are ranked and prioritised |
| [Output & Reporting](Output-and-Reporting) | Terminal output, JSON, BloodHound, SQLite cache |
| [AD Pentest Methodology](AD-Pentest-Methodology) | Full AD attack chain from recon to DA |
| [Detection & Evasion](Detection-and-Evasion) | Noise profile, evasion techniques, stealth mode |
| [Tooling Comparisons](Tooling-Comparisons) | kerb-map vs nxc, BloodHound, impacket, PowerView |
| [Real Lab Examples](Real-Lab-Examples) | End-to-end walkthroughs against lab environments |
| [Extending kerb-map](Extending-kerb-map) | Writing custom modules and CVE checks |
| [Flag Reference](Flag-Reference) | Complete CLI flag reference |
| [Roadmap](Roadmap) | What's on `main`, what's in open PRs, what's still left for v1.2 |

---

## What is kerb-map?

kerb-map is a post-exploitation Active Directory enumeration tool written in Python. It is designed for penetration testers and red team operators conducting authorised assessments against Windows domain environments.

### The Problem It Solves

A typical AD assessment involves running many separate tools in sequence:

```bash
# The old way — manual, fragmented, no prioritisation
GetUserSPNs.py corp.local/user:pass          # Kerberoastable accounts
GetNPUsers.py corp.local/ -no-pass           # AS-REP roastable
bloodhound-python -d corp.local ...          # Delegation mapping
crackmapexec smb ... --users                 # User enumeration
# Then manually correlate everything...
```

kerb-map consolidates all of this into a single authenticated LDAP session and adds a scoring engine that cross-correlates every finding to tell you exactly what to attack first and how.

```bash
# The kerb-map way
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p Password123 --all --cves
```

Output: a ranked priority table with pre-filled exploit commands, ready to execute.

### Design Philosophy

1. **Safe by default** — All enumeration is read-only LDAP. Nothing is modified. RPC probes that generate Windows events are hidden behind `--aggressive`.
2. **Tell you what to do next** — Every finding includes the exact command to run for exploitation.
3. **Build on what exists** — kerb-map orchestrates impacket and ldap3 rather than reimplementing protocols. The value is in the scoring and correlation layer.
4. **Operator workflow first** — Output is designed to be read quickly under time pressure, not academic.

### Architecture Overview (v2.0)

```
┌──────────────────────────────────────────────────────────────────────┐
│                              kerb-map                                │
│                                                                      │
│  kerb_map/cli.py  (argparse + --v2 dispatch)                         │
│       │                                                              │
│       ▼                                                              │
│  LDAPClient ──── Single authenticated session                        │
│       │           - LDAPS / StartTLS / signed-SASL / plain fallback  │
│       │           - RFC 2696 paged search                            │
│       │           - SD-flags control for nTSecurityDescriptor        │
│       │                                                              │
│       ├──► (legacy modules — wired in cli.py)                        │
│       │       SPNScanner / ASREPScanner / DelegationMapper /         │
│       │       UserEnumerator / EncryptionAuditor / TrustMapper /     │
│       │       HygieneAuditor / CVEScanner                            │
│       │                                                              │
│       └──► (v2 modules — auto-discovered via @register)              │
│               DCSyncRights        ─── DS-Replication-Get-Changes(-All) │
│               ShadowCredentials   ─── msDS-KeyCredentialLink         │
│               BadSuccessor        ─── CVE-2025-53779 (Server 2025)   │
│               AdcsExtended        ─── ESC9 / ESC13 / ESC15 (EKUwu)   │
│               PreWin2kAccess      ─── BUILTIN\Pre-Win2k group        │
│               GmsaKdsAudit        ─── gMSA + KDS root key (Golden dMSA) │
│                │                                                     │
│                ▼                                                     │
│           Scorer  ──── cross-correlates legacy + v2 findings         │
│                │                                                     │
│                ▼                                                     │
│        Priority Hit List + Next Steps + JSON full_data               │
│                │                                                     │
│                ├──► Rich terminal output                             │
│                ├──► JSON export                                      │
│                ├──► BloodHound-Lite (custom shape — for replay)      │
│                ├──► BloodHound CE 5.x zip + KerbMap* custom edges    │
│                └──► SQLite cache                                     │
│                          │                                           │
│                          ▼                                           │
└──────────────────────────│──────────────────────────────────────────┘
                           │  JSON full_data (or any compatible export)
                           ▼
        ┌──────────────────────────────────────────────────────┐
        │                 kerb-chain                            │
        │  (Python `kerb_chain/`  ─or─  Rust `kerb-chain-rs/`)  │
        │                                                       │
        │  YAML playbook (kerb_chain/playbooks/standard.yaml)   │
        │       │                                               │
        │       ▼                                               │
        │  Engagement state (Loot graph: creds, tickets,        │
        │   certs, owned hosts, files)                          │
        │       │                                               │
        │       ▼                                               │
        │  Runner ── per-play subprocess + capture rules        │
        │       │   (cred regex, file glob, owned markers)      │
        │       │   (`requires_aggressive` gate, dry-run mode)  │
        │       ▼                                               │
        │  journal.json + populated Loot                        │
        └───────────────────────────────────────────────────────┘
```

### Entry Point Structure

```
kerb-map/
├── kerb-map.py          ← Direct script usage (python kerb-map.py ...)
├── pyproject.toml       ← pip/pipx entry: kerb_map.main:main
└── kerb_map/
    ├── main.py          ← Delegates to cli.py (pip/pipx entry point)
    ├── cli.py           ← Full CLI logic
    └── __main__.py      ← Enables python -m kerb_map
```

---

## Quick Start

```bash
# Install
git clone https://github.com/b-3llum/kerb-map /opt/kerb-map
sudo chown -R $(whoami) /opt/kerb-map   # if cloned with sudo
pipx install /opt/kerb-map

# Basic scan (legacy modules only)
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p Password123

# v2 scan: legacy modules + 6 modern attack-path modules + BH CE export
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p \
    --all --cves --v2 -o bloodhound-ce

# Hand the resulting JSON to kerb-chain to actually walk the attack paths
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p --v2 -o json --outfile scan.json
kerb-chain run --findings scan.json --playbook standard \
    --operator-user jsmith --operator-pass-env KERB_PW --aggressive
```

---

## Legal Notice

kerb-map is intended exclusively for use in **authorised** security assessments. Use against systems without explicit written permission is illegal. The author assumes no liability for misuse.
