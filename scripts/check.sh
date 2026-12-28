#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Checks of the scripts that need no kernel tree. The module build and
# its checks are in docs/architecture.md "Checks".
#
#   scripts/check.sh            ruxone-tools is looked for in ../ruxone-tools
#   RUXONE_TOOLS=DIR scripts/check.sh
#   RUXONE_TOOLS=skip scripts/check.sh   a test VM without ruxone-tools
#
# Fails when scripts/fetch-firmware.sh differs from ruxone-tools'
# firmware/fetch-firmware.sh outside its settings block, or when its DIGESTS
# block differs from ruxone-tools' firmware/digests.txt.
#
# Where the module is loaded (a test VM) it also checks its status files with
# ruxone-tools' surface/surface-check.sh; run it as root there.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
tools=${RUXONE_TOOLS:-$root/../ruxone-tools}

for f in "$root"/scripts/*.sh "$root"/packaging/dkms/*.sh; do
    bash -n "$f" || { echo "FAIL: bash -n $f" >&2; exit 1; }
done
echo "ok: bash -n"

if command -v shellcheck >/dev/null; then
    shellcheck -S warning "$root"/scripts/*.sh "$root"/packaging/dkms/*.sh || { echo "FAIL: shellcheck" >&2; exit 1; }
    echo "ok: shellcheck"
elif [[ $tools == skip || -d /sys/class/ruxone ]]; then
    echo "SKIP: shellcheck is not installed (a test VM)"
else
    echo "FAIL: shellcheck is not installed (RUXONE_TOOLS=skip skips it on a test VM)" >&2; exit 1
fi

if [[ $tools == skip ]]; then
    echo "SKIP: firmware digests not compared with ruxone-tools (RUXONE_TOOLS=skip)"
elif [[ ! -x $tools/firmware/check-copy.sh ]]; then
    echo "FAIL: no ruxone-tools checkout with firmware/check-copy.sh at $tools (set RUXONE_TOOLS=DIR, or RUXONE_TOOLS=skip on a machine without one)" >&2
    exit 1
else
    "$tools/firmware/check-copy.sh" "$root/scripts/fetch-firmware.sh" ||
        { echo "FAIL: firmware digests differ from ruxone-tools" >&2; exit 1; }
fi

if [[ ! -d /sys/class/ruxone ]]; then
    echo "SKIP: status files not checked (the module is not loaded here)"
elif [[ $tools == skip ]]; then
    echo "SKIP: status files not checked (RUXONE_TOOLS=skip)"
elif ((EUID != 0)); then
    echo "FAIL: the module is loaded: run this as root to check its status files" >&2
    exit 1
else
    "$tools/surface/surface-check.sh" ruxone ||
        { echo "FAIL: status files" >&2; exit 1; }
    echo "ok: status files"
fi
