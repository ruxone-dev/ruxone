#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Check how much of the kernel's stack (16 KiB) each function of the built
# module takes: the compiler warns about C only. x86-64 only. It looks at one
# function at a time, not at how deep they call each other.
#
#   scripts/check-stack.sh [module/ruxone.ko]
#
# Fails when a function takes more than 2560 bytes. Two may take 5120: the
# start of a receiver and a new controller, which build large values and call
# little. The event work's own functions may take 1536, because everything
# else is called below them.
set -euo pipefail

ko=${1:-$(dirname "$0")/../module/ruxone.ko}
format=$(objdump -f "$ko")
if [[ $format != *"file format elf64-x86-64"* ]]; then
    echo "SKIP: stack use, not an x86-64 module"; exit 0
fi
objdump -d --no-show-raw-insn "$ko" | awk '
    function done(    limit) {
        if (size > most) most = size
        limit = name ~ /8Receiver8bring_up$|5State7new_gip$/ ? 5120 : \
            name ~ /work_trampoline$|run_events|5State6handle$/ ? 1536 : 2560
        if (size > limit) { printf "FAIL: %s takes %d bytes of the stack, more than %d\n", name, size, limit; bad = 1 }
        size = 0
    }
    /^[0-9a-f]+ <.*>:$/ { done(); name = substr($2, 2, length($2) - 3); next }
    match($0, /subq? +\$0x[0-9a-f]+,[ ]*%rsp/) {
        hex = substr($0, RSTART, RLENGTH); sub(/.*0x/, "", hex); sub(/,.*/, "", hex)
        if (length(hex) > 6) next  # a negative number: a small frame
        n = 0
        for (i = 1; i <= length(hex); i++)
            n = n * 16 + index("0123456789abcdef", substr(hex, i, 1)) - 1
        size += n
    }
    END {
        done()
        if (!most) { print "FAIL: nothing to read in the module"; exit 1 }
        if (bad) exit 1
        printf "ok: stack use, at most %d bytes in one function\n", most
    }'
