# Run your own hush relay

A relay forwards encrypted meeting traffic between people on different networks.
It cannot read your call audio, video, or screen shares, and it never possesses
the meeting password, CPaceOQUAKE session keys, MLS group keys, or media keys.

Most calls do not need a relay. People on the same local network connect
directly, and people far apart can use a serverless
[invitation](README.md#call-someone-far-away). A relay helps when direct NAT
traversal cannot get through, when you want everyone to join with the short
6-character code, when you host large 10–32 person calls with SFU bandwidth
offloading, or when you want **Zero-Trace Relay** IP privacy.

> `hush` and `hush-relay` are open-source software licensed under the
> [Apache License, Version 2.0](LICENSE). Official brand names, wordmarks, and
> icons remain governed separately by [TRADEMARKS.md](TRADEMARKS.md).

## What you need

- A Linux, Windows, or macOS machine that stays online during your calls (a
  small VPS with a static IPv4 or IPv6 address is ideal for Internet calls).
- The **hush-relay** binary (included in the Windows installer, Linux packages,
  and macOS app bundle—no separate download required).
- A reachable numeric public IP address (IPv4 or IPv6) for Internet calls.
- **UDP port 3478** allowed inbound in your host firewall and cloud security
  group.

Both clients and relays use **Protocol version 4**. Legacy v3 (`P2C3`) clients
cannot join a v4 call and automatically receive an explicit upgrade notice
instead of silently timing out as a missed call. Keep clients and relays on the
same major protocol version.

Use `hush-relay --print-uri <PUBLIC_IP:PORT>` to generate a checksummed
`hush://relay?...` URI you can paste, open via `hush://`, or share as a QR card
inside **Relay & Zero-Trace Privacy** on Windows, macOS, Linux, and Android.
Desktop environment variables remain supported for CLI and automated setups.

## Set up the relay

### 1. Find the relay program

**Windows**

After installing hush, the relay binary is located at:

```text
%LOCALAPPDATA%\Programs\hush\hush-relay.exe
```

**macOS**

Inside the installed application bundle:

```text
/Applications/hush.app/Contents/MacOS/hush-relay
```

**Linux**

Installing the `.deb` or `.rpm` package places it at:

```text
/usr/bin/hush-relay
```

The `.tar.gz` bundle includes `usr/bin/hush-relay` (and a top-level
`./hush-relay` launcher). If you downloaded the AppImage, extract it once:

```bash
./hush-2.0.0-linux-x86_64.AppImage --appimage-extract
./squashfs-root/usr/bin/hush-relay --version
```

The commands below write `hush-relay` and `hush` for brevity; substitute the
full path if the binary is not on your `PATH`.

### 2. Create a secret relay key

Generate a fresh 32-byte key (**exactly 64 hexadecimal characters**) for your
relay. Never reuse a key from a guide or commit it to a repository.

When `HUSH_RELAY_KEY` is set on both the relay and every client, each client
authenticates its ephemeral P-384 ECDHE relay transport session against that
key (`ChaCha20-Poly1305`), preventing unauthorized use of your relay and
isolating sibling clients' transport envelopes from one another. Malformed keys
always **fail closed** (exit code `2` on the relay; rejected on the client).

**Windows PowerShell**

```powershell
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
```

**Linux and macOS**

```bash
openssl rand -hex 32
```

### 3. Start the relay and generate a `hush://relay` link

Start `hush-relay` bound to UDP 3478 on all interfaces:

**Linux and macOS**

```bash
export HUSH_RELAY_KEY="<64 hex characters>"
hush-relay 0.0.0.0:3478
```

For dual-stack / IPv6 hosts, bind to `[::]:3478` (or set
`HUSH_RELAY_BIND=[::]:3478`).

**Windows PowerShell**

```powershell
$env:HUSH_RELAY_KEY = "<64 hex characters>"
& "$env:LOCALAPPDATA\Programs\hush\hush-relay.exe" 0.0.0.0:3478
```

Print a checksummed, ready-to-share `hush://relay?...` URI using your server's
public numeric IP and port:

```bash
HUSH_RELAY_KEY="<64 hex characters>" hush-relay --print-uri 203.0.113.10:3478
```

For an IPv6 public address, wrap the address in brackets:

```bash
HUSH_RELAY_KEY="<64 hex characters>" hush-relay --print-uri "[2001:db8::10]:3478"
```

Treat the printed `hush://relay?...` URI as a secret—it contains your relay key.

### 4. Open UDP port 3478 in the firewall

Allow **UDP 3478** inbound (TCP is not used):

**Ubuntu / Debian (`ufw`)**

```bash
sudo ufw allow 3478/udp
```

**Fedora / RHEL (`firewalld`)**

```bash
sudo firewall-cmd --permanent --add-port=3478/udp
sudo firewall-cmd --reload
```

**Windows PowerShell (Administrator)**

```powershell
New-NetFirewallRule -DisplayName 'hush relay UDP 3478' -Direction Inbound -Protocol UDP -LocalPort 3478 -Action Allow
```

If you host on a cloud VPS (AWS, GCP, Azure, Hetzner, DigitalOcean, etc.), also
add an inbound **UDP 3478** rule in your provider's firewall or security group.

### 5. Connect desktop and Android clients

#### One-tap URI & QR onboarding (recommended — Windows, macOS, Linux, Android)

1. Open hush and click the privacy pill (**STANDARD** / **RELAYED** /
   **ZERO-TRACE**) in the top-right corner of the lobby to open **Relay &
   Zero-Trace Privacy**.
2. Paste the `hush://relay?...` URI and press **Apply** (or tap/open the link
   directly—Windows, macOS, Linux `.deb`/`.rpm`, and Android register the
   `hush://` URL scheme).
3. To onboard a phone or another laptop, display the built-in QR card or press
   **Copy hush://relay link**.
4. Toggle **Zero-Trace Relay Mode** and/or **CBR Traffic Shaping** as needed.

Pinned relay credentials are sealed using OS-backed secure storage (Windows
DPAPI, AndroidKeyStore AES-GCM, macOS Keychain, or Linux Secret Service with an
ephemeral in-memory fallback when no keyring daemon is available).

#### Desktop environment-variable overrides (CLI / scripted launches)

On desktop, environment variables override saved UI relay settings:

```bash
HUSH_RELAY_ADDR=203.0.113.10:3478 \
HUSH_RELAY_KEY=<64 hex characters> \
HUSH_PRIVACY_MODE=zero-trace \
HUSH_CBR_SHAPING=1 \
hush
```

**Windows PowerShell**

```powershell
$env:HUSH_RELAY_ADDR = "203.0.113.10:3478"
$env:HUSH_RELAY_KEY = "<64 hex characters>"
$env:HUSH_PRIVACY_MODE = "zero-trace"
$env:HUSH_CBR_SHAPING = "1"
& "$env:LOCALAPPDATA\Programs\hush\hush.exe"
```

| Environment variable | Purpose |
| --- | --- |
| `HUSH_RELAY_ADDR` | Numeric relay `IP:port` or `[IPv6]:port` (hostnames are not accepted; default `127.0.0.1:3478`). |
| `HUSH_RELAY_KEY` | 64-hex shared relay transport authentication key (fails closed if malformed). |
| `HUSH_PRIVACY_MODE` | `zero-trace` (or `1`/`true`) enforces Zero-Trace Relay mode; `standard` (or `0`/`false`) uses Standard mode. |
| `HUSH_CBR_SHAPING` | `1`/`true` enables fixed-bucket packet padding, dummy cover packets, UDP 3478 timing jitter, and disables audio DTX. |
| `HUSH_RELAY_HOP2` | Optional second-hop relay numeric `IP:port` (port must be `>= 1024`) for 2-hop relay chaining (`HopForward`). |
| `HUSH_RELAY_HOP2_KEY` | Optional 64-hex key for the second-hop relay. |

> **Zero-Trace fail-closed rule:** Starting or joining a call with
> **Zero-Trace Relay** enabled requires either a configured `hush://relay` URI
> or `HUSH_RELAY_ADDR`. Zero-Trace disables BitTorrent DHT, UPnP/NAT-PMP, LAN
> announcements, direct-IP failover, non-relay UDP ingress, and automatic
> GitHub update checks.

## Two-hop relay chaining (optional)

For stronger metadata separation, run two independent `hush-relay` instances
(Relay A and Relay B) with separate `HUSH_RELAY_KEY` values:

- Relay A knows client IPs and Relay B's address, while Relay B sees Relay A as
  the peer and forwards room traffic without learning client IPs.
- Clients wrap envelopes for Relay B inside `HopForward` frames sent to Relay A.
- Relay A enforces safe-target checks (`port >= 1024`, non-unspecified,
  non-multicast, non-broadcast) and bounds active hop routes (`MAX_HOP_ROUTES = 4096`).
- Configure via `HUSH_RELAY_HOP2` + `HUSH_RELAY_HOP2_KEY`, or encode `hop2` and
  `hop2_key` directly in the checksummed `hush://relay?...` URI.

## Run as a background service on Linux (`systemd`)

1. Create a dedicated system user and a root-readable environment file:

   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin hush-relay
   sudo install -d -m 0750 -o root -g hush-relay /etc/hush-relay
   sudo sh -c 'umask 027 && printf "HUSH_RELAY_BIND=0.0.0.0:3478\nHUSH_RELAY_KEY=%s\n" "$(openssl rand -hex 32)" > /etc/hush-relay/relay.env'
   sudo chown root:hush-relay /etc/hush-relay/relay.env
   sudo chmod 0640 /etc/hush-relay/relay.env
   ```

2. Create `/etc/systemd/system/hush-relay.service`:

   ```ini
   [Unit]
   Description=Hush Protocol v4 E2EE SFU & Blinded Relay
   After=network-online.target
   Wants=network-online.target

   [Service]
   Type=simple
   User=hush-relay
   Group=hush-relay
   EnvironmentFile=/etc/hush-relay/relay.env
   ExecStart=/usr/bin/hush-relay
   Restart=on-failure
   RestartSec=2s
   NoNewPrivileges=true
   PrivateTmp=true
   ProtectSystem=strict
   ProtectHome=true
   ProtectKernelTunables=true
   ProtectKernelModules=true
   ProtectControlGroups=true
   RestrictAddressFamilies=AF_INET AF_INET6
   RestrictNamespaces=true
   MemoryDenyWriteExecute=true
   LockPersonality=true
   CapabilityBoundingSet=

   [Install]
   WantedBy=multi-user.target
   ```

3. Enable, start, and verify the service:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now hush-relay
   sudo systemctl status hush-relay
   ```

## Relay limits and tuning

All relay state (rooms, slots, ephemeral P-384 ECDHE sessions, hop routes, and
stateless cookie jars) lives strictly in memory—nothing is written to disk.

Built-in hard caps:

- **32** active members per room (`MAX_ROOM_MEMBERS`)
- **256** registrants and **256** pending joiners per slot
- **16,384** concurrent ECDHE client sessions (`MAX_SESSIONS`)
- **4,096** active 2-hop routes (`MAX_HOP_ROUTES`)

Optional rate-limit environment variables on `hush-relay`:

| Environment variable | Description |
| --- | --- |
| `HUSH_RELAY_JOIN_BURST` | Join requests allowed per burst per source. |
| `HUSH_RELAY_JOIN_REFILL_MS` | Token-bucket refill period (ms) for joins. |
| `HUSH_RELAY_SLOT_BURST` | New slot registrations allowed per burst per source. |
| `HUSH_RELAY_SLOT_REFILL_MS` | Token-bucket refill period (ms) for slot registrations. |
| `HUSH_RELAY_MAX_LIVE_SLOTS` | Maximum concurrent live slots per source IP. |
| `HUSH_RELAY_MAX_SLOTS` | Global live-slot cap across the relay (default `4096`). |

## Upgrading

Clients and relays with different protocol versions cannot join a call together.
Upgrade `hush-relay` and client installs together when moving from v1.x
(Protocol v3) to v2.0.0 (Protocol v4):

```bash
hush-relay --version
# hush-relay 2.0.0 protocol 4
```

Restart the `systemd` unit after replacing the binary (`sudo systemctl restart
hush-relay`). Because relay state is ephemeral and in-memory, active relayed
calls drop briefly and can be started fresh immediately.

## Troubleshooting

| Symptom | Cause & fix |
| --- | --- |
| `hush-relay` exits with code 2 on startup | `HUSH_RELAY_KEY` is not valid Unicode or not exactly 64 hex characters (empty unsets the key). Regenerate with `openssl rand -hex 32`. |
| Client says an update is needed | One side is running Protocol v3 (`1.0.x`) and the other Protocol v4 (`2.0.0`). Upgrade both client and relay to `2.0.0`. |
| Configuring Android or mobile clients | Open **Relay & Zero-Trace Privacy** in the Android lobby and paste/open a `hush://relay?...` URI, or print one with `hush-relay --print-uri <IP:PORT>`. |
| Zero-Trace mode refuses to start a call | Zero-Trace fails closed unless a `hush://relay?...` URI or `HUSH_RELAY_ADDR` is configured. |
| Relay link fails with checksum error | Re-copy the entire `hush://relay?...&cs=...` string; every parameter is covered by the 8-hex SHA-256 checksum (`cs`). |
| Calls time out as "Call was missed" | Verify **UDP 3478** is open in both host and cloud firewalls, `HUSH_RELAY_ADDR` uses a numeric IP (not a hostname), and `HUSH_RELAY_KEY` matches on both sides. |
| 2-hop relay packets are dropped | Ensure the second-hop relay port is `>= 1024`, uses a routable non-multicast/non-broadcast IP, and `HUSH_RELAY_HOP2_KEY` matches Hop 2's `HUSH_RELAY_KEY`. |
| Group video lags in 10–32 person calls | Confirm both sides are on `2.0.0` (Protocol v4) so `SfuSubscribe` active-speaker camera filtering is active on `hush-relay`. |

## Building from source

Requires the pinned Rust toolchain in `rust-toolchain.toml` (`1.100.1`):

- **Relay only (any OS):**
  ```bash
  cargo build --release --locked -p core-relay
  ```
- **Windows installers (`x64`, `x86`, `arm64`):** `pwsh -File scripts/build-windows-installers.ps1`
- **macOS `.app`, `.dmg`, `.pkg`, `.zip` (`arm64`):** `bash scripts/build-macos-app.sh`
- **Linux `.AppImage`, `.deb`, `.rpm`, `.tar.gz`:** `bash scripts/build-linux-package.sh`
- **Android split APKs (`arm64-v8a` & `x86_64`):** `bash scripts/build-android-package.sh` *(the Android app is a client only, not a relay server)*