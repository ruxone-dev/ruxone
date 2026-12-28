#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Unit-test the module's pure Rust parts (firmware image, MCU envelope,
# loader sequences, GIP layer) on the host with a normal rustc. No kernel
# needed. RUXONE_FIXTURES=<dir> points the fixture tests at the shared
# protocol fixtures (default: ../ruxone-tools/fixtures when it exists).
# Without them those tests are skipped; RUXONE_REQUIRE_FIXTURES=1 makes
# them fail instead.
set -euo pipefail
# Relative to the caller's directory.
if [ -n "${RUXONE_FIXTURES:-}" ]; then
	RUXONE_FIXTURES=$(cd "$RUXONE_FIXTURES" && pwd)
fi
cd "$(dirname "$0")/.."

rustc=${RUSTC:-rustc}
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
# The shared protocol fixtures (ruxone-tools fixtures/), if present.
if [ -z "${RUXONE_FIXTURES:-}" ] && [ -d ../ruxone-tools/fixtures ]; then
	RUXONE_FIXTURES=$(cd ../ruxone-tools/fixtures && pwd)
fi
if [ -n "${RUXONE_FIXTURES:-}" ]; then
	export RUXONE_FIXTURES
	echo "fixtures: $RUXONE_FIXTURES"
else
	echo "fixtures: not found, fixture tests skipped (set RUXONE_FIXTURES)"
fi
"$rustc" --edition 2021 --test -D warnings -o "$out/protocol" tests/protocol.rs
"$out/protocol"
