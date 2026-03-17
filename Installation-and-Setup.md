# Installation & Setup

---

## Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.10+ | 3.10, 3.11, 3.12 all tested |
| ldap3 | ≥ 2.9.1 | LDAP connection and queries |
| impacket | ≥ 0.11.0 | Kerberos, RPC, NTLM protocol support |
| rich | ≥ 13.0.0 | Terminal output |
| Network | TCP 389 | LDAP to DC (required) |
| Network | TCP 135 + named pipes | Required for `--aggressive` RPC probes only |

---

## Option A — pipx (Recommended)

pipx installs kerb-map into an isolated virtualenv and exposes the `kerb-map` command globally from any directory.

```bash
# Install pipx
sudo apt install pipx        # Debian / Kali
sudo pacman -S python-pipx   # Arch Linux
pipx ensurepath

# Clone and install
git clone https://github.com/b-3llum/kerb-map /opt/kerb-map
pipx install /opt/kerb-map

# Reload shell
source ~/.zshrc   # or ~/.bashrc

# Verify
kerb-map --help
```

> **Note:** If pipx fails due to impacket dependency conflicts (common on Kali), use Option B.

---

## Option B — Shell Wrapper

The simplest approach. Creates a global command that calls the script directly.

```bash
git clone https://github.com/b-3llum/kerb-map /opt/kerb-map
pip install -r /opt/kerb-map/requirements.txt --break-system-packages

sudo bash -c 'printf "#!/usr/bin/env bash\nexec python /opt/kerb-map/kerb-map.py \"\$@\"\n" \
  > /usr/local/bin/kerb-map'
sudo chmod +x /usr/local/bin/kerb-map

# Verify
kerb-map --help
```

---

## Option C — Run Directly

No installation required. Just install dependencies and run the script.

```bash
git clone https://github.com/b-3llum/kerb-map
cd kerb-map
pip install -r requirements.txt --break-system-packages
python kerb-map.py --help
```

---

## First Run

```bash
# Basic scan — password auth
kerb-map -d corp.local -dc 192.168.1.10 -u jsmith -p Password123

# Check stored scan history
kerb-map --list-scans
```

---

## Troubleshooting

### `KDC_ERR_PREAUTH_FAILED` or bind errors

```bash
# Verify DC is reachable
ping 192.168.1.10
nc -zv 192.168.1.10 389

# Check clock skew (Kerberos requires < 5 minute difference)
ntpdate 192.168.1.10
```

### Kerberos clock skew

```bash
# Sync clock to DC
sudo ntpdate -u 192.168.1.10
# Or
sudo timedatectl set-ntp false
sudo date --set="$(net time -S 192.168.1.10 2>/dev/null | awk '{print $4, $5}')"
```

### SSL / LDAP connection refused

kerb-map uses LDAP (port 389) by default. If the DC requires LDAPS (636):

```bash
# LDAPS is not currently supported directly
# Use ldaps proxy or ensure port 389 is available
```

### impacket import errors

```bash
pip install impacket --break-system-packages --upgrade
```
