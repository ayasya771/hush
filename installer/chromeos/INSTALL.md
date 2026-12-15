# Hush on ChromeOS

ChromeOS runs Linux applications through **Crostini** (Linux development environment). Hush can be installed on ChromeOS using any of the standard Linux package formats.

## Quick Install (Recommended)

### Option 1: Flatpak (Easiest, most integrated)

1. Enable Linux development environment in ChromeOS Settings → Developers → Linux development environment
2. Install Flatpak:
   ```bash
   sudo apt update && sudo apt install flatpak
   ```
3. Add Flathub repository:
   ```bash
   flatpak remote-add --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo
   ```
4. Install Hush:
   ```bash
   flatpak install flathub dev.hush.Hush
   ```
   (Or download the `.flatpak` file from releases and run `flatpak install hush.flatpak`)

5. Run from ChromeOS app launcher or terminal: `flatpak run dev.hush.Hush`

### Option 2: AppImage (No installation needed)

1. Download the latest `hush-<version>-x86_64.AppImage` from [releases](https://github.com/ayasya771/hush/releases)
2. Make it executable:
   ```bash
   chmod +x hush-*.AppImage
   ```
3. Run it:
   ```bash
   ./hush-*.AppImage
   ```

### Option 3: Debian Package (.deb)

1. Download `hush_<version>-1_amd64.deb` from releases
2. Install:
   ```bash
   sudo apt install ./hush_*.deb
   ```
3. Run from app launcher or terminal: `hush`

### Option 4: Tar.gz (Manual)

1. Download `hush-<version>-linux-x86_64.tar.gz` from releases
2. Extract:
   ```bash
   tar -xzf hush-*.tar.gz
   cd hush-*/
   ```
3. Run:
   ```bash
   ./hush
   ```

## Permissions Required

For Hush to work properly on ChromeOS, you need to grant these permissions:

### Camera & Microphone
- ChromeOS will prompt for camera/microphone access when you first join a call
- Allow both in the system permission dialog

### Screen Sharing
- For screen sharing to work, you may need to enable:
  ```bash
  # In ChromeOS Linux settings, enable "Allow Linux to access your microphone"
  # and "Allow Linux to access your camera"
  ```

### Network
- Hush uses UDP for WebRTC. ChromeOS Linux environment has full network access by default.
- If using a relay, ensure port 3478 (UDP) is accessible.

## Known Limitations on ChromeOS

1. **Hardware acceleration**: Video encoding/decoding may use software fallback on some Chromebooks
2. **App indicator**: The system tray icon may not appear in ChromeOS shelf (use the app window)
3. **Notifications**: Desktop notifications work through the Linux notification daemon
4. **Auto-start**: Flatpak/AppImage don't support auto-start on ChromeOS login

## Troubleshooting

### Camera not detected
```bash
# Check if camera is accessible in Linux container
v4l2-ctl --list-devices
# If empty, restart Linux container: right-click terminal → "Shut down Linux" → reopen
```

### Microphone not working
```bash
# Check PulseAudio
pactl list sources short
# Restart PulseAudio if needed
pulseaudio -k && pulseaudio --start
```

### Screen sharing shows black screen
- Ensure you're using Wayland (default on modern ChromeOS)
- Try switching to X11: `GDK_BACKEND=x11 hush`
- Grant screen recording permission in ChromeOS settings

### AppImage won't run
```bash
# Install FUSE (required for AppImage)
sudo apt install fuse libfuse2
```

### Flatpak not showing in launcher
```bash
# Update desktop database
flatpak update --appstream
# Or restart the Linux container
```

## Building for ChromeOS

The standard Linux x86_64 binaries work on ChromeOS (Crostini uses Debian/Ubuntu base).

For ARM64 Chromebooks, build with:
```bash
rustup target add aarch64-unknown-linux-gnu
cargo build --release --target aarch64-unknown-linux-gnu -p app-client -p core-relay
```

Then package using the same scripts with `ARCH=aarch64` and `TARGET=aarch64-unknown-linux-gnu`.

## Relay on ChromeOS

You can run the Hush relay on ChromeOS for personal use:
```bash
# Terminal 1
hush-relay 0.0.0.0:3478

# Terminal 2 (or share with friends)
HUSH_RELAY_ADDR=<your-chromeos-ip>:3478 hush
```

Note: ChromeOS Linux container has its own IP. Find it with `ip addr show eth0`.

## Updates

- **Flatpak**: `flatpak update`
- **AppImage**: Download new version
- **.deb**: `sudo apt update && sudo apt upgrade hush`
- **Tar.gz**: Download and extract new version
