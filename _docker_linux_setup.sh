#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends build-essential pkg-config curl ca-certificates wget file xz-utils libglib2.0-dev libgtk-3-dev libx11-dev libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libwayland-dev libasound2-dev libpulse-dev libdbus-1-dev libv4l-dev libudev-dev libfontconfig-dev libfreetype-dev libssl-dev rpm
if [ ! -x /root/.cargo/bin/cargo ]; then
  curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.100.1
fi
. /root/.cargo/env
rustup target add x86_64-unknown-linux-gnu
cd /src
export CARGO_TARGET_DIR=/src/target
cargo build --release --locked -p app-client -p core-relay --target x86_64-unknown-linux-gnu
echo LINUX_X64_BUILD_OK
