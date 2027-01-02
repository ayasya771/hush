# Hush

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo/hush-signature-reverse.svg">
  <img src="docs/assets/logo/hush-signature.svg" alt="hush" width="260">
</picture>

## Private calls. Nothing kept.

Hush lets you talk to the people you choose, face to face, with nobody else
listening in and nothing left behind.

There is no account to create. There is no password to remember. There is no
call history, no recording, and no profile sitting on a server waiting to be
looked at. You start a call, you send a short code to the person you want in,
and the call happens.

## Why people like it

- **Your calls are scrambled.** The words and pictures in your call are turned
  into something unreadable before they leave your device. Only the people you
  let in can turn them back into a call.
- **There is no server in the middle.** Sound and picture go straight between
  your devices, also when you are far apart. If you choose to use a relay, it
  only ever carries the scrambled version. It has no key to open it.
- **Nothing is stored.** When everyone leaves, the call is gone. There is no
  list of who called whom, no saved recordings, no messages kept "just in case".
- **Screenshots and recordings are blocked.** On Windows 10 (2004 or later),
  macOS 14+, and Android, hush hides its window from screenshots and screen recordings. There is no
  notice on the launch page; if a screenshot or a screen recording is attempted during
  a meeting, hush shows a short warning specific to that action and the call keeps
  running. An iOS security/bridge foundation (`app-client-ios`) is included in the workspace (`HushSecureContainer`, `HushCaptureMonitor`, `HushKeychain`); full iOS UI packaging is not yet released.
- **No accounts, no email, no phone number.** You just need the app and one
  short code.
- **It is yours to keep.** Hush is not a rented service. There is no subscription
  and nothing to cancel.

## Download

The current version is 1.0.1 beta on Android and 1.0.0 beta on desktop. Get it from
**[the hush website](https://ayasya771.github.io/hush/#download)**. Tagged releases
are also listed on the [releases page](https://github.com/ayasya771/hush/releases).
There is no iPhone or iPad version. The Mac app is for Apple Silicon Macs (M1
or later) running macOS 14 or later.

Every release has its own download. Choose the one that matches the computer
or phone you want to install on:

| Download | For |
| --- | --- |
| `hush-setup-x64.exe` | Most Windows computers (64-bit) |
| `hush-setup-x86.exe` | Older or 32-bit Windows computers |
| `hush-setup-arm64.exe` | Windows computers with an ARM processor |
| `hush-1.0.0-macos-arm64.zip` | Apple Silicon Macs (M1 or later) |
| `hush-1.0.0-linux-x86_64.AppImage` | Linux x86_64 (Intel/AMD) and ChromeOS |
| `hush-1.0.0-linux-aarch64.AppImage` | Linux ARM64 (Chromebooks, Pi 4/5) |
| `hush_1.0.0-1_amd64.deb` | Debian 12+ and Ubuntu 22.04+ (installed) |
| `hush-1.0.0-1.x86_64.rpm` | Fedora (installed), releases page only |
| `hush-app.apk` | Android 7.0 and later (64-bit) |

The Windows downloads are installers: double-click the file, follow the steps,
and Hush is ready to use. They are not signed, so Windows may warn you: choose
**More info**, then **Run anyway**. On a Mac, open the zip, then drag
**hush** into **Applications**. The app is not notarized, so macOS may warn
you: open **System Settings**, then **Privacy & Security**, then **Open
Anyway**. The Linux packages install hush and hush-relay. The AppImage runs without installing: make the file executable
(`chmod +x ~/Downloads/hush-*.AppImage`), then open it. If it says FUSE is
missing, run `sudo apt install libfuse2` once. It also works on ChromeOS; follow
the [ChromeOS guide](installer/chromeos/INSTALL.md). The Android file is an app
package: open it on your phone and allow it to install.

On a phone, Hush asks for permission to use the camera and the microphone.
Allow both when the phone asks, otherwise your friends will not be able to see
or hear you.

### Check a download

Its SHA-256 should match the one in
[SHA256SUMS.txt](https://ayasya771.github.io/hush/downloads/SHA256SUMS.txt).
That list covers the downloads from the website. For a file from the releases
page, compare it with the SHA-256 that GitHub shows beside the file.
In Windows PowerShell:

```powershell
Get-FileHash ~\Downloads\hush-setup-x64.exe
```

On Linux:

```sh
sha256sum ~/Downloads/hush-1.0.0-linux-x86_64.AppImage
```

On a Mac:

```sh
shasum -a 256 ~/Downloads/hush-1.0.0-macos-arm64.zip
```

## How to use it

People on the same local network can call each other right away with a short
code. To call someone in another house or another country, send them
[an invitation](#call-someone-far-away) instead. Both work on computers and
phones.

### Start a call

1. Open Hush.
2. Type the name other people will see, for example "Ayasya".
3. Press **New meeting**.
4. Hush shows you a six-character meeting code. Send that code to the first person you want in.
   The share button beside the code copies it on a computer, ready to paste into a message,
   and opens the share menu on a phone.

### Join a call

1. Open Hush.
2. Type the code someone sent you, exactly as shown. Capitals and symbols count.
3. Hush joins as soon as the sixth character is entered.

That is it. Once someone has joined, the code changes every time a person joins
or leaves, and every ten minutes. To bring in the next person, send them the code
hush shows at that moment.

### Call someone far away

1. Start a call and press the globe beside the meeting code.
2. Choose how your devices find each other:
   - **Quick invitation.** A few strangers' computers on the BitTorrent network
     help your guests find you. They see your internet addresses, but nothing of
     the call.
   - **Only through my chat.** No strangers take part. Your guest may have to
     send you a short reply, which you paste. This needs a router that lets hush
     open a door, or an IPv6 address, on one side.
3. Send the invitation in any chat. It works for two hours. Anyone who has it can
   join, so send it only to people you want in the call.

Your guest copies the invitation, opens hush and presses **Got an invitation?
Paste it here**.

The call runs directly between the devices, so the person who started it and the
guests can see each other's internet address. With a VPN they see the VPN's
address instead.

A direct call cannot get through when both networks are strict, which is common
with some VPNs and mobile networks, or when both people use the same VPN server.
Hush then tells you. Use another network or another VPN server on one side, or
[a relay](#running-your-own-relay).

### Big calls

Up to 32 people can be in one call. With more than nine people, hush shows the
cameras of those who spoke last.

Without a relay, the person who started the call passes on everyone's sound and
picture. With all cameras on, that takes about 5 Mbit/s of upload for 4 people,
9 for 8, 18 for 16 and 30 for 32. If the line is too slow, hush shows fewer
cameras so that everyone can still be heard.

### Leave a call

On Android a call goes on while you use other apps, with the microphone and camera
as you left them. Hang up to end it.

Press **Leave**. The call closes for you and the people stay connected. When
everyone leaves, the call is gone.

To come back while the call is still going, type its code again. On the device
you left with, any code you saw in that call works until you leave another call
or close hush. On another device, the code that was showing when you left works
for five minutes.

If the person who started the call leaves, someone who stays takes over, and the
others stay connected. For that, hush tells the new person the others' internet
addresses. Two people who are both on strict networks can lose each other then. If
the first person's connection breaks instead, a call without a relay can break up.

### Window size

On a computer, hush opens in a maximized window with the taskbar visible. Double-click
the background or a video tile to switch to full screen (the taskbar hides and the
window takes focus); double-click again to return to the maximized window. On Android
hush opens full screen.

### Changing how you appear

- Turn the camera on or off with the camera button. On Android, the button beside
  it switches between the front and the back camera.
- Turn the microphone on or off with the microphone button.
- Share your screen with the screen button. On a computer you pick a window or a
  whole screen. On Android the system asks you first; then open the app you want to
  show, because hush itself stays hidden.
- The name box changes the name everyone else sees.

### When you are not sure it is really them

After people join, open **Verify** on every screen. Both sides show the same
numbers: two lines of four five-digit groups. If the numbers match on every
screen, you are talking to the person you think you are. If they do not match,
leave the call and start again.

### When a call cannot be completed

Hush retries the join a few times while you wait. If the other side never
answers, it stops and tells you the call was missed. If a far-away call cannot
get through, it tells you why when it knows. Nothing is kept and no one is called
back later.

## Running your own relay

Most calls need no relay. It helps when a far-away call cannot get through
directly, or when you want everyone to join with the short code. A relay forwards
the encrypted meeting traffic. It cannot read the call or recover the meeting
keys.

The **hush-relay** program is included in the Windows installer, the Linux
packages, and inside the Mac app (`hush.app/Contents/MacOS/hush-relay`). It listens on UDP 3478 by default. For Internet calls, run it on a
computer with a reachable numeric public IP address and allow UDP 3478 through
the firewall.

Every client and the relay use **protocol version 4** (`P2C3` v3 clients receive an explicit upgrade notice instead of silently timing out). Keep desktop and mobile installs updated together.

Configure relays via a single shareable checksummed `hush://relay?...` URI or scannable QR card in the in-app **Relay & Zero-Trace Privacy** sheet (backed by Android Keystore, Windows DPAPI, macOS Keychain, or Linux Secret Service / ephemeral memory fallback), or via `HUSH_RELAY_ADDR`, `HUSH_RELAY_KEY`, `HUSH_RELAY_HOP2`, `HUSH_PRIVACY_MODE=zero-trace`, and `HUSH_CBR_SHAPING=1` environment variables on desktop. Android has full `hush://relay` and `Zero-Trace Relay` parity. When **Zero-Trace Relay** is enabled, BitTorrent DHT, UPnP/NAT-PMP, LAN announcements, and direct-IP failover are disabled and all traffic negotiates per-session P-384 ECDHE relay keys plus optional CBR padding/cover packets and 2-hop relay chaining. Use `hush-relay --print-uri <PUBLIC_IP:PORT>` to print the ready-to-share `hush://relay` link.

For the complete beginner-friendly walkthrough, including Windows, Linux and macOS
commands, key generation, firewall setup, a systemd service, upgrades, and
troubleshooting, read the **[relay guide](DEPLOYMENT.md)**.

Self-hosting is for personal, non-commercial calls with invited people. See
[SECURITY.md](SECURITY.md) for the full threat model.

## Legal

Hush is personal-use software for individuals. Read the
[Hush Personal-Use License](LICENSE) before you install it. The first time
you open Hush, it shows the license and asks you to accept it. The button
works once you have scrolled to the end.

## Reporting a problem

If something is broken or feels unsafe, tell us privately. See
[SECURITY.md](SECURITY.md) for how to reach us and what to include.
