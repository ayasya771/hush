# Running a hush relay

A relay helps two people find each other when their networks block direct connections.
It forwards scrambled call frames — it never sees the actual video, audio, or keys.

---

## Quick start

### 1. Get the relay binary
Download **hush-relay** from the latest [release](https://github.com/ayasya771/hush/releases) for your platform (Windows, Linux).

### 2. Run it
Open a terminal and run:
```bash
hush-relay
```
The relay listens on **UDP port 3478** by default. It prints one startup line and then runs silently.

### 3. Share the address
Give the relay's public address (e.g., `relay.example.net:3478`) to both people.
They run:
```bash
HUSH_RELAY_ADDR=relay.example.net:3478 hush
```

That's it. The relay is now helping their calls connect.

---

## Secure your relay (recommended)

Without a key, the relay passes frames in plaintext — anyone on the path can see who is talking to whom.

### Generate a key
```bash
# 64 hex characters = 32 bytes
openssl rand -hex 32
# Example output: 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
```

### Use it on the relay
```bash
HUSH_RELAY_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff hush-relay
```

### Use it on every client
```bash
HUSH_RELAY_ADDR=relay.example.net:3478 \
HUSH_RELAY_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff \
hush
```

With the key set:
- Relay control frames are sealed with ChaCha20-Poly1305
- The relay drops unauthenticated datagrams
- Clients with the wrong key are rejected
- Only the relay and clients with the key can see who talks to whom

---

## Run it as a service (Linux)

Create a systemd unit so it restarts automatically:

```ini
# /etc/systemd/system/hush-relay.service
[Unit]
Description=hush relay
After=network-online.target

[Service]
ExecStart=/opt/hush/hush-relay 0.0.0.0:3478
Restart=always
RestartSec=2
User=hush
Group=hush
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

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now hush-relay
```

---

## Configuration reference

All settings are environment variables:

| Variable | Default | What it does |
|----------|---------|-------------|
| `HUSH_RELAY_BIND` | `0.0.0.0:3478` | Listen address (IP:port) |
| `HUSH_RELAY_KEY` | (unset) | 64-char hex key to seal/authenticate relay frames |
| `HUSH_RELAY_MAX_SLOTS` | 4096 | Max live slots total |
| `HUSH_RELAY_MAX_LIVE_SLOTS` | 256 | Max live slots per source IP |
| `HUSH_RELAY_JOIN_BURST` | 30 | Join requests per burst |
| `HUSH_RELAY_JOIN_REFILL_MS` | 2000 | Milliseconds between join refills |
| `HUSH_RELAY_SLOT_BURST` | 20 | Slot registrations per burst |
| `HUSH_RELAY_SLOT_REFILL_MS` | 3000 | Milliseconds between slot refills |

> **Tip:** Keep burst/refill defaults unless load testing shows you need more. Higher bursts weaken the anti-amplification guard.

### Example: custom port + key + limits
```bash
HUSH_RELAY_BIND=0.0.0.0:4000 \
HUSH_RELAY_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff \
HUSH_RELAY_MAX_SLOTS=2048 \
HUSH_RELAY_MAX_LIVE_SLOTS=128 \
hush-relay
```

---

## Client setup

### Just a relay address
```bash
HUSH_RELAY_ADDR=relay.example.net:3478 hush
```

### Relay address + key
```bash
HUSH_RELAY_ADDR=relay.example.net:3478 \
HUSH_RELAY_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff \
hush
```

> The client rejects invalid addresses and shows an error in the status banner instead of silently failing.

---

## Network requirements

| Port | Protocol | Purpose |
|------|----------|---------|
| 3478 | UDP | Meeting frames + cookie challenges |

- **UDP only.** Do not run through a TCP-to-UDP tunnel — frame ordering and address validation depend on the datagram path.
- Local peer discovery uses multicast UDP 239.255.42.99 (stays on LAN, don't forward).
- The relay must see the **real source IP** of clients (no NAT hiding the source).

---

## Monitoring

The relay logs one line at startup, then stays quiet. Monitor via process metrics:

| Metric | Why it matters |
|--------|----------------|
| UDP datagrams received/sent per second | Traffic volume |
| Active slots / active sockets | Load |
| Process resident memory | Should stay under 256 MB |
| Firewall packet drops | Network issues |

**Warning sign:** A sudden rise in slots without matching client traffic usually means a client is looping on registration.

---

## Upgrades

1. Build/download the new `hush-relay` and verify `hush-relay --version`.
2. Replace the binary and restart the service.
3. Check the startup line reports the new version.

A relay and client must agree on protocol version 3. A relay of a different version answers a mismatched peer with `UpdateNeeded` instead of joining — mixed versions fail closed.

---

## Client setup

### Just a relay address
```bash
HUSH_RELAY_ADDR=relay.example.net:3478 hush
```

### Relay address + key
```bash
HUSH_RELAY_ADDR=relay.example.net:3478 \
HUSH_RELAY_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff \
hush
```

> The client rejects invalid addresses and shows an error in the status banner instead of silently failing.

---

## Network requirements

| Port | Protocol | Purpose |
|------|----------|---------|
| 3478 | UDP | Meeting frames + cookie challenges |

- **UDP only.** Do not run through a TCP-to-UDP tunnel — frame ordering and address validation depend on the datagram path.
- Local peer discovery uses multicast UDP 239.255.42.99 (stays on LAN, don't forward).
- The relay must see the **real source IP** of clients (no NAT hiding the source).

---

## Monitoring

The relay logs one line at startup, then stays quiet. Monitor via process metrics:

| Metric | Why it matters |
|--------|----------------|
| UDP datagrams received/sent per second | Traffic volume |
| Active slots / active sockets | Load |
| Process resident memory | Should stay under 256 MB |
| Firewall packet drops | Network issues |

**Warning sign:** A sudden rise in slots without matching client traffic usually means a client is looping on registration.

---

## Upgrades

1. Build/download the new `hush-relay` and verify `hush-relay --version`.
2. Replace the binary and restart the service.
3. Check the startup line reports the new version.

A relay and client must agree on protocol version 3. A relay of a different version answers a mismatched peer with `UpdateNeeded` instead of joining — mixed versions fail closed.

---

## Testing on a slow link (developers)

Simulate degraded networks on the client:

```bash
HUSH_NET_SIM=gprs2g hush       # GPRS 2G
HUSH_NET_SIM=edge275g hush     # EDGE 2G
HUSH_NET_SIM=weak3g hush       # Weak 3G
HUSH_NET_SIM=strong3g hush     # Strong 3G
```

Values not in the table are ignored.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| Clients can't connect | Firewall blocking UDP 3478 | Open UDP 3478 inbound |
| "UpdateNeeded" error | Version mismatch | Upgrade relay + client together |
| Key rejected | Key mismatch | Same 64-char hex key on relay + all clients |
| High slot count, no traffic | Client registration loop | Check client logs / network |
| Relay won't start | Port in use / permissions | Check `HUSH_RELAY_BIND`, run as non-root |

---

## Security notes

- **Without `HUSH_RELAY_KEY`:** Frames pass in plaintext. Anyone on the path sees who talks to whom.
- **With `HUSH_RELAY_KEY`:** Relay control frames are ChaCha20-Poly1305 sealed. The relay still sees IP addresses, packet sizes, and timing — but not call content or keys.
- The relay never stores transcripts. No logs of who called whom.
- Local LAN discovery (multicast 239.255.42.99) stays on the local segment — never forward it.

---

## Full threat model

See [SECURITY.md](SECURITY.md) for the complete threat model and design rationale.