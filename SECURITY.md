# Security policy

## Reporting a vulnerability

Send a report to ayasya2007batta@outlook.com. Include the affected version,
the platform, the steps to reproduce, and the impact you observed.

Do not open a public issue for a vulnerability, and do not include call keys,
meeting passwords, or captured media in a report.

## What to expect

- Acknowledgement within three working days
- An assessment of severity and impact
- A fix release, or a written explanation when a change would break compatibility
- Credit in the release notes when you want it

## Supported versions

| Version | Status |
| --- | --- |
| 1.0.0 | Supported |

Only the latest release receives fixes. Protocol version 3 is required for
joining a meeting.

## Threat model

The relay is treated as hostile. It sees source addresses, frame sizes, and
timing. It cannot derive the meeting password, the CPaceOQUAKE session key,
the MLS group key, or the media keys.

A host that is compromised can observe the media it receives and the members
it admits. A guest that is compromised can observe the media it receives until
the host removes it and a new epoch is committed.

The client trusts the operating system for camera, microphone, and screen
capture, and trusts the local filesystem for the profile record that holds the
device identity.

## Known limits

- The relay addresses are not authenticated, so an attacker on the path can
  observe who is talking to whom and when.
- The first launch shows the license and requires acceptance before the client
  will create or join a meeting.
- The device identity is stored in the profile file under the platform
  configuration directory. On a shared machine, another user with filesystem
  access to that directory can read it.
- Timing side channels in the password-authenticated exchange are measured by
  the dudect suite and are not proven absent.
- On a phone, the operating system asks the user for camera and microphone
  access. The app asks again while a call is being started and tells the user
  when access is refused.

## Signing material and local files

The repository holds no keys. The Android signing key, the keystore file, the
machine's Android settings, the build output folder, and the per-device
profile file all stay outside the repository and are listed in the ignore
file. The release workflow reads the signing key from the repository's secret
settings, so a new key never has to be written into a shared file.

Every push is scanned for leaked keys, tokens, and passwords. A finding fails
the build.
