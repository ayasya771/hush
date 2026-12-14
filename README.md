# Hush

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
| `hush-app.apk` | Android phones and tablets |

The Windows downloads are installers: double-click the file, follow the steps,
and Hush is ready to use. The Android file is an app package: open it on your
phone and allow it to install.

On a phone, Hush asks for permission to use the camera and the microphone.
Allow both when the phone asks, otherwise your friends will not be able to see
or hear you.

## How to use it

### Start a call

1. Open Hush.
2. Type the name other people will see, for example "Ayasya".
3. Press **Create Call**.
4. Hush shows you a short code. Send that code to the people you want in.

### Join a call

1. Open Hush.
2. Type the code someone sent you.
3. Press **Join**.

That is it. Everyone who enters the same code lands in the same call.

### Leave a call

Press **Leave Call**. The call closes for you and the people stay connected.

### Changing how you appear

- Turn the camera on or off with the camera button.
- Turn the microphone on or off with the microphone button.
- Share a window or a whole screen with the screen button.
- The name box changes the name everyone else sees.

### When you are not sure it is really them

After two people join, both sides show the same short set of symbols. If the
symbols match on both screens, you are talking to the person you think you are.
If they do not match, end the call and start again.

## Running your own helper

Sometimes two people cannot find each other on their own, usually because one
of them is behind a strict home or office network. A helper, called a relay,
solves that.

If you want to help two people connect, you can run one yourself on a computer
that stays switched on:

```
hush-relay
```

Then give that computer's address to both people. If you do not want to deal
with this, ask a friend who is comfortable with it, or use a relay that
someone else is already looking after.

## What Hush does not do

- It does not hide that a call is taking place, only what is said in it.
- It does not protect you from someone who already has your device.
- It does not call anyone back after a missed call, because it does not know
  that a call was missed.
- It is not a replacement for emergency services.

## Legal

Hush is personal-use software for individuals. Read the
[Hush Personal-Use License](LICENSE) before you install it. The first time
you open Hush, it shows the license and asks you to accept it.

## Reporting a problem

If something is broken or feels unsafe, tell us privately. See
[SECURITY.md](SECURITY.md) for how to reach us and what to include.
