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
looked at. You start a call, you share one short code with the people you want
in, and the call happens.

## Why people like it

- **Your calls are scrambled.** The words and pictures in your call are turned
  into something unreadable before they leave your device. Only the people you
  let in can turn them back into a call.
- **The person in the middle cannot listen.** If a relay is used to help two
  people find each other, it only ever carries the scrambled version. It has no
  key to open it.
- **Nothing is stored.** When everyone leaves, the call is gone. There is no
  list of who called whom, no saved recordings, no messages kept "just in case".
- **Screenshots and recordings are blocked.** On Windows 10 (2004 or later) and
  Android, hush hides its window from screenshots and screen recordings. There is no
  notice on the launch page; if a screenshot or a screen recording is attempted during
  a meeting, hush shows a short warning specific to that action and the call keeps
  running.
- **No accounts, no email, no phone number.** You just need the app and one
  short code.
- **It is yours to keep.** Hush is not a rented service. There is no subscription
  and nothing to cancel.

## Download

Get the latest version from the releases page:

**[Download Hush](https://github.com/ayasya771/hush/releases)**

Every release has its own download. Choose the one that matches the computer
or phone you want to install on:

| Download | For |
| --- | --- |
| `hush-setup-x64.exe` | Most Windows computers (64-bit) |
| `hush-setup-x86.exe` | Older or 32-bit Windows computers |
| `hush-setup-arm64.exe` | Windows computers with an ARM processor |
| `hush-1.0.0-linux-x86_64.AppImage` | Linux x86_64 (Intel/AMD) and ChromeOS |
| `hush-1.0.0-linux-aarch64.AppImage` | Linux ARM64 (Chromebooks, Pi 4/5) |
| `hush_1.0.0-1_amd64.deb` | Debian/Ubuntu/Fedora (installed) |
| `hush-app.apk` | Android 7.0 and later (64-bit) |

The Windows downloads are installers: double-click the file, follow the steps,
and Hush is ready to use. The Linux downloads run hush and hush-relay; the
AppImage works on ChromeOS through the Linux container. The Android file is an
app package: open it on your phone and allow it to install.

On a phone, Hush asks for permission to use the camera and the microphone.
Allow both when the phone asks, otherwise your friends will not be able to see
or hear you.

## How to use it

### Start a call

1. Open Hush.
2. Type the name other people will see, for example "Ayasya".
3. Press **New meeting**.
4. Hush shows you a six-character meeting code. Send that code to the people you want in.

### Join a call

1. Open Hush.
2. Type the code someone sent you, exactly as shown. The code is case-sensitive.
3. Hush joins as soon as the sixth character is entered.

That is it. Everyone who enters the same code lands in the same call.

### Leave a call

Press **Leave**. The call closes for you and the people stay connected. When
everyone leaves, the call is gone.

### Window size

On a computer, hush opens in a maximized window with the taskbar visible. Double-click
the background or a video tile to switch to full screen (the taskbar hides and the
window takes focus); double-click again to return to the maximized window. On Android
hush opens full screen.

### Changing how you appear

- Turn the camera on or off with the camera button.
- Turn the microphone on or off with the microphone button.
- Share a window or a whole screen with the screen button (Windows and Linux).
- The name box changes the name everyone else sees.

### When you are not sure it is really them

After people join, open **Verify** on every screen. Both sides show the same
numbers: two lines of four five-digit groups. If the numbers match on every
screen, you are talking to the person you think you are. If they do not match,
leave the call and start again.

### When a call cannot be completed

Hush retries the join a few times while you wait. If the other side never
answers, it stops and tells you the call was missed. Nothing is kept and no
one is called back later.

## Running your own helper

Sometimes two people cannot find each other on their own, usually because one
of them is behind a strict home or office network. A helper, called a relay,
solves that.

If you want to help two people connect, you can run one yourself on a computer
that stays switched on:

```
hush-relay
```

The relay listens on UDP 3478 and prints one startup line with its address.
Then give that computer's address to both people. If you do not want to deal
with this, ask a friend who is comfortable with it, or use a relay that
someone else is already looking after.

To keep relay traffic unreadable and to keep unauthenticated frames out, set the same
`HUSH_RELAY_KEY` on the relay and on every client. The value is 64 hex
characters (32 bytes), for example:

```
HUSH_RELAY_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff hush-relay
HUSH_RELAY_ADDR=relay.example.net:3478 HUSH_RELAY_KEY=<the same key> hush
```

When the key is not set, hush uses the older relay mode, where frames are not
authenticated on the path. Anyone who can observe that traffic can see who is
talking to whom and when. See [DEPLOYMENT.md](DEPLOYMENT.md) for the relay
guide and [SECURITY.md](SECURITY.md) for the full threat model.

## What Hush does not do

- It does not hide that a call is taking place, only what is said in it.
- It does not protect you from someone who already has your device.
- It does not keep a missed call or call you back later; it reports the call as missed and moves on.
- A relay sees the addresses, packet sizes and timing of the traffic it forwards.
- It cannot stop someone from photographing the screen with a separate camera.
- It is not a replacement for emergency services.

## Legal

Hush is personal-use software for individuals. Read the
[Hush Personal-Use License](LICENSE) before you install it. The first time
you open Hush, it shows the license and asks you to accept it.

## Reporting a problem

If something is broken or feels unsafe, tell us privately. See
[SECURITY.md](SECURITY.md) for how to reach us and what to include.
