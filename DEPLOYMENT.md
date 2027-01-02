# Run your own hush relay

A relay forwards encrypted meeting traffic between people on different networks. It cannot read your call audio or video, and it does not have the meeting keys.

Most calls do not need one. People on the same local network connect directly, and people far apart can use an [invitation](README.md#call-someone-far-away) without any server. A relay helps when a direct call cannot get through, or when everyone should join with the short code.

> Self-hosting is for your own personal, non-commercial calls with invited people. Public, commercial, and organizational relay hosting is not permitted by the [license](LICENSE).

## What you need

- A Windows or Linux computer that can stay on during your calls. A small cloud VPS is the easiest option for Internet calls.
- The **hush-relay** program. It is already included in the Windows installer and the Linux packages; you do not need a separate download.
- A numeric public IP address for the relay if people will connect over the Internet.
- UDP port **3478** open to the people who will use the relay.

The client and relay use **protocol version 4** (`P2C3` v3 clients receive an explicit upgrade notice). Run the same major protocol release on both sides.

Use `hush-relay --print-uri <PUBLIC_IP:PORT>` to output a checksummed `hush://relay?...` URI you can paste, open via `hush://`, or import via the QR card in **Relay & Zero-Trace Privacy** on Windows, macOS, Linux, and Android. Environment variables remain supported on desktop for CLI and automated launches.

## Set up the relay

### 1. Find the relay program

**Windows**

After installing hush, the relay is here:

```text
%LOCALAPPDATA%\Programs\hush\hush-relay.exe
```

**Linux**

Installing the `.deb` or `.rpm` package places it at:

```text
/usr/bin/hush-relay
```

The `.tar.gz` package also contains `usr/bin/hush-relay`. If you only have the AppImage, you can extract it once:

```bash
./hush-1.0.0-linux-x86_64.AppImage --appimage-extract
./squashfs-root/usr/bin/hush-relay --version
```

The rest of this guide writes `hush-relay` and `hush` for short. On Windows, and with the AppImage or `.tar.gz`, type the full path to the program instead.

### 2. Create a secret relay key

Use a fresh key for your own relay. Do not copy a key from a guide or share it in a public place.

The key must be exactly **64 hexadecimal characters** (32 bytes).

**Windows PowerShell**

```powershell
$bytes = New-Object byte[] 32
$rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
$rng.GetBytes($bytes)
$key = ($bytes | ForEach-Object { $_.ToString('x2') }) -join ''
$rng.Dispose()
$key
```

**Linux**

```bash
KEY="$(openssl rand -hex 32)"
printf '%s\n' "$KEY"
```

Save this value somewhere private. You will use the same key on the relay and every desktop client that connects through it.

Without the key, hush still encrypts call audio and video end to end, but relay transport is not authenticated. Setting the key is strongly recommended.

### 3. Start the relay

**Windows PowerShell**

```powershell
$env:HUSH_RELAY_KEY = $key
& "$env:LOCALAPPDATA\Programs\hush\hush-relay.exe"
```

**Linux**

```bash
HUSH_RELAY_KEY="$KEY" hush-relay
```

Leave this terminal open. The relay listens on **UDP 3478** on all network interfaces by default and prints its version and listening address at startup. Keep its terminal and service logs private.

To use another port, put the address after the command:

```bash
hush-relay 0.0.0.0:4000
```

If you change the port, use that port instead of 3478 everywhere below.

### 4. Allow UDP traffic to reach it

**On a cloud server**, allow inbound UDP 3478 in both the cloud firewall and the operating-system firewall.

For Ubuntu with UFW:

```bash
sudo ufw allow 3478/udp
```

For Windows, run PowerShell as administrator:

```powershell
New-NetFirewallRule -DisplayName 'hush relay UDP 3478' -Direction Inbound -Protocol UDP -LocalPort 3478 -Action Allow
```

**On a home network**, forward UDP 3478 on your router to the relay computer's local IP address. Reserve that local address in the router so it does not change. If your Internet connection uses carrier-grade NAT and cannot accept inbound connections, run the relay on a VPS instead.

Use UDP directly. Do not put the relay behind a TCP-to-UDP tunnel.

### 5. Connect desktop and Android clients

**Recommended (`hush://relay` URI or QR)**

On the relay host, generate a shareable URI:

```bash
HUSH_RELAY_KEY="$KEY" hush-relay --print-uri 203.0.113.10:3478
```

Open **Relay & Zero-Trace Privacy** in the hush desktop or Android lobby to paste the `hush://relay?...` URI (or tap/open a `hush://relay?...` link directly). All clients (Windows, macOS, Linux, and Android) persist the pinned relay configuration in OS-protected storage and negotiate forward-secret P-384 ECDHE transport session keys. Toggle **Zero-Trace Relay Mode** to disable DHT/LAN/direct-IP paths completely, and **CBR Traffic Shaping** to pad UDP 3478 frames and inject cover packets.

**Desktop environment variables (CLI / automation)**

Set these variables **before starting hush** when you prefer environment overrides. Replace `203.0.113.10` with your relay's real numeric public IP address, and replace the example key with your own key.

**Windows PowerShell**

```powershell
$env:HUSH_RELAY_ADDR = '203.0.113.10:3478'
$env:HUSH_RELAY_KEY = 'PASTE_YOUR_64_CHARACTER_KEY_HERE'
& "$env:LOCALAPPDATA\Programs\hush\hush.exe"
```

**Linux**

```bash
HUSH_RELAY_ADDR="203.0.113.10:3478" HUSH_RELAY_KEY="PASTE_YOUR_64_CHARACTER_KEY_HERE" hush
```

Optional overrides: `HUSH_PRIVACY_MODE=zero-trace`, `HUSH_CBR_SHAPING=1`, `HUSH_RELAY_HOP2=<IP:PORT>`, and `HUSH_RELAY_HOP2_KEY=<64_HEX>`. An IPv6 address uses brackets, for example `[2001:db8::1]:3478`. The relay listens on IPv4 unless you start it with an IPv6 address, for example `hush-relay '[::]:3478'`. If neither a pinned `hush://relay` URI nor `HUSH_RELAY_ADDR` is configured (and Zero-Trace is off), hush tries `127.0.0.1:3478`.

## Check that it works

1. On the relay, run `hush-relay --version` and confirm that it starts without an error.
2. Start two configured desktop clients.
3. Create a meeting on one client and join its code on the other.
4. If the call connects, leave the relay running for future calls.

The relay does not keep a call log or provide a list of active meetings. That is intentional.

## Keep it running with systemd (Linux)

Use this optional setup when the relay should restart automatically after a crash or reboot.

First create a protected file containing your key:

```bash
sudo install -d -m 700 /etc/hush
printf 'HUSH_RELAY_KEY=%s\n' 'PASTE_YOUR_64_CHARACTER_KEY_HERE' | sudo tee /etc/hush/relay.env >/dev/null
sudo chmod 600 /etc/hush/relay.env
```

Then create `/etc/systemd/system/hush-relay.service` with this content:

```ini
[Unit]
Description=hush relay
After=network-online.target

[Service]
ExecStart=/usr/bin/hush-relay 0.0.0.0:3478
EnvironmentFile=/etc/hush/relay.env
Restart=always
RestartSec=2
DynamicUser=yes
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6
MemoryMax=256M

[Install]
WantedBy=multi-user.target
```

If you use the AppImage or `.tar.gz`, first copy the relay with `sudo install -m 755 path/to/hush-relay /usr/local/bin/` and put `/usr/local/bin/hush-relay` in `ExecStart`. The service cannot run a program from your home folder.

Enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now hush-relay
sudo systemctl status hush-relay
```

View its startup and error output with:

```bash
journalctl -u hush-relay -b
```

## Settings reference

You normally need only the relay key and the client address. Leave the other values at their defaults unless testing shows a real need to change them.

| Variable | Default | Purpose |
| --- | --- | --- |
| `HUSH_RELAY_BIND` | `0.0.0.0:3478` | Address and port the relay listens on; a command-line bind address takes precedence |
| `HUSH_RELAY_KEY` | unset | 64-character hex key used to seal and authenticate relay datagrams |
| `HUSH_RELAY_MAX_SLOTS` | 4096 | Maximum live meeting slots across the relay |
| `HUSH_RELAY_MAX_LIVE_SLOTS` | 256 | Maximum live slots per source address |
| `HUSH_RELAY_JOIN_BURST` | 100 | Join requests allowed in one burst |
| `HUSH_RELAY_JOIN_REFILL_MS` | 2000 | Join-request refill interval in milliseconds |
| `HUSH_RELAY_SLOT_BURST` | 100 | New-slot registrations allowed in one burst |
| `HUSH_RELAY_SLOT_REFILL_MS` | 3000 | Slot-registration refill interval in milliseconds |

The client uses `HUSH_RELAY_ADDR` to choose the relay and `HUSH_RELAY_KEY` to authenticate with it. A malformed address is reported in the client instead of being silently ignored.

Increasing burst limits can weaken the relay's anti-amplification protection. Do not raise them without a measured need.

## Upgrade or change the key

**Upgrade hush:**

1. Install the new relay and client.
2. Run `hush-relay --version` to check the relay version.
3. Restart the relay and confirm its startup output.

Clients and relays with different protocol versions cannot join a call together, so update them at the same time.

**Change the key:**

1. Choose a new random 64-character key.
2. Restart the relay with the new key.
3. Update every desktop client before starting it again.

Clients with the old key cannot use the updated relay.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| `HUSH_RELAY_ADDR address is not valid` | Use a numeric address such as `203.0.113.10:3478`, not a domain name or URL. Use brackets around IPv6 addresses. |
| The relay does not start | Run `hush-relay --help`, check the binary path, and make sure UDP 3478 is not already in use. |
| Clients work locally but not over the Internet | Check the cloud firewall, operating-system firewall, and router UDP forwarding. Carrier-grade NAT usually requires a VPS. |
| A client cannot use the relay | Confirm that the address and port match, and that relay and client use exactly the same 64-character key. |
| The client says an update is needed | Upgrade the relay and client so both support protocol version 4. |
| Configuring Android or mobile clients | Open **Relay & Zero-Trace Privacy** in Android or open a `hush://relay?...` URI; it saves encrypted in Android Keystore. |
| You want to inspect calls on the relay | You cannot. The relay does not store meeting content or a call history. |

For service failures on Linux, run `systemctl status hush-relay` and `journalctl -u hush-relay -b`.

## Privacy and security in plain language

- Call audio and video are end-to-end encrypted whether or not a relay key is set.
- `HUSH_RELAY_KEY` protects the **datagrams between the client and relay**. It is not the meeting password and it is not the end-to-end media-encryption key.
- A nonempty malformed key is rejected instead of silently enabling unauthenticated mode.
- Without a shared relay key, an on-path attacker can observe relay traffic and tamper with the datagrams it carries.
- Even with a key, network observers can still see endpoints unless you enable **CBR Traffic Shaping** (`cbr=1` / `HUSH_CBR_SHAPING=1`) and optional 2-hop relay chaining (`hop2=...`). With **Zero-Trace Relay Mode**, DHT, UPnP, LAN multicast, and peer IP introductions are completely disabled.
- The relay keeps meeting state only in memory and does not store transcripts or call recordings.
- Treat the relay key like a password. Share it only with the people who should use your relay, and keep terminal and service logs private.

See [SECURITY.md](SECURITY.md) for the full threat model.

## Test a slow connection (optional)

Desktop developers can simulate a poor network before starting hush:

| `HUSH_NET_SIM` value | Simulated connection |
| --- | --- |
| `gprs` | GPRS 2G |
| `edge` | EDGE 2G |
| `weak3g` | Weak 3G |
| `strong3g` | Strong 3G |

For example:

```bash
HUSH_NET_SIM=weak3g hush
```

Any other value is ignored.

## Build the packages yourself (optional)

The release scripts are in `scripts/`:

- Windows: `scripts/build-windows-installers.ps1` builds the client and relay and packages them with NSIS.
- Linux: `scripts/build-linux-package.sh` builds the client and relay and creates AppImage, `.deb`, `.rpm`, and `.tar.gz` packages under `dist/linux`.
- Android: `scripts/build-android-package.sh` builds the Android app; the Android app is a client, not a relay server.

Build tools, SDKs, and signing keys stay outside the repository. See the scripts and release workflows for the exact requirements.
