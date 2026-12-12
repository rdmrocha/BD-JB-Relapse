#!/usr/bin/env bash
# macOS wrapper: run scripts/build-iso.sh inside an OrbStack Ubuntu 22.04 VM.
# Creates the VM (default name "bdjb") and installs build deps on first use.
# Any env vars accepted by build-iso.sh (AUTOLOAD_ELF, VERSION, ...) are passed
# through. OrbStack mounts /Users at the same path, so outputs land in build/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VM="${ORB_VM:-bdjb}"

if ! orb list 2>/dev/null | awk '{print $1}' | grep -qx "$VM"; then
    orb create ubuntu:jammy "$VM"
fi
orb -m "$VM" bash -c 'command -v javac >/dev/null && dpkg -s libbsd-dev >/dev/null 2>&1 || {
    sudo apt-get update -qq &&
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        build-essential libbsd-dev pkg-config openjdk-8-jdk-headless git unzip; }'

ENVS=()
for v in AUTOLOAD_ELF DISC_NAME VERSION OUT_DIR DEPS_DIR BDJB5_REF; do
    [ -n "${!v:-}" ] && ENVS+=("$v=${!v}")
done
orb -m "$VM" env ${ENVS[@]+"${ENVS[@]}"} bash "$ROOT/scripts/build-iso.sh"
