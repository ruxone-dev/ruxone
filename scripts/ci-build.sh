#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Build the module against the kernel headers a distribution packages. CI runs
# this as root in a throwaway container of each distribution; it installs
# packages, so do not run it on your own machine. Never loads a module.
#
#   scripts/ci-build.sh required    fails when no kernel is fit for the module
#   scripts/ci-build.sh optional    passes then too, with a warning
#
# A Rust module needs a recent kernel with Rust, the kernel's compiled Rust
# libraries and the exact rustc that built them. What is missing is always
# reported with a warning, never skipped in silence. A kernel that lacks only
# its rustc counts as fit: distributions update the two apart, so that comes and
# goes without a change here. Every other problem fails: no headers, a
# build error, any compiler warning; with "required", also a function that takes
# too much of the kernel's stack (check-stack.sh).
set -euo pipefail

mode=${1-}
[[ $mode == required || $mode == optional ]] || { echo "Usage: $0 required|optional" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
# The kernel's Rust USB API the module uses came with 7.2.
oldest=7.2

report() {
    echo "$1"
    [[ -z ${GITHUB_STEP_SUMMARY:-} ]] || echo "- $1" >>"$GITHUB_STEP_SUMMARY"
}

# shellcheck source=/dev/null
. /etc/os-release
echo "::group::Install kernel headers on $PRETTY_NAME"
case $ID in
    arch)
        pacman -Syu --noconfirm --needed gcc make perl rust linux-headers linux-lts-headers ;;
    fedora)
        # Leave a mirror that is far too slow, instead of waiting for the time limit.
        dnf -y --setopt=minrate=500k --setopt=timeout=15 --setopt=fastestmirror=True install gcc make perl-interpreter elfutils-libelf-devel rust diffutils findutils gawk kernel-devel ;;
    debian)
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc make rustc linux-headers-amd64 ;;
    ubuntu)
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc make rustc linux-headers-generic
        # The compiled Rust libraries are a package of their own.
        for dir in /lib/modules/*/build; do
            release=$(basename "$(dirname "$dir")")
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "linux-lib-rust-$release"
        done ;;
    opensuse-*)
        # The same for openSUSE's mirrors, in bytes per second.
        mkdir -p /etc/zypp/zypp.conf.d
        printf '[main]\ndownload.min_download_speed = 524288\n' >/etc/zypp/zypp.conf.d/ci.conf
        zypper -n install --no-recommends gcc make rust gawk findutils diffutils kernel-default-devel ;;
    *)
        echo "FAIL: no package names known for $ID" >&2; exit 1 ;;
esac
echo "::endgroup::"

# The distributions put the build tree in different places; some link one
# place to the other.
trees=()
while IFS= read -r tree; do
    trees+=("$tree")
done < <(for d in /lib/modules/*/build /usr/src/kernels/* /usr/src/linux-*-obj/*/default; do
    [[ ! -f $d/include/config/kernel.release ]] || realpath "$d"
done | sort -u)
((${#trees[@]})) || { echo "FAIL: no kernel build tree found" >&2; exit 1; }

# Sets `missing` to the first thing this build tree lacks for a Rust module, and
# `rustc` to the compiler to use when it lacks nothing.
look_for_rust() {
    local tree=$1 release=$2 wanted candidate
    missing='' rustc=''
    if ! printf '%s\n' "$oldest" "$release" | sort -VC; then
        missing="the module needs kernel $oldest or newer"; return
    fi
    if ! grep -qx 'CONFIG_RUST=y' "$tree/include/config/auto.conf"; then
        missing="this kernel is built without Rust"; return
    fi
    # The kernel's Rust USB API is only there with USB built in.
    if ! grep -qx 'CONFIG_USB=y' "$tree/include/config/auto.conf"; then
        missing="this kernel has USB as a module, which leaves out its Rust USB API"; return
    fi
    if [[ ! -e $tree/rust/libkernel.rmeta ]]; then
        missing="the headers lack the kernel's compiled Rust libraries"; return
    fi
    wanted=$(sed -n 's/^CONFIG_RUSTC_VERSION_TEXT="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$tree/include/config/auto.conf")
    for candidate in /usr/bin/rustc /usr/bin/rustc-[0-9]*; do
        if [[ -x $candidate && $("$candidate" --version) == "$wanted" ]]; then
            rustc=$candidate; return
        fi
    done
    fit=1
    missing="the distribution's rustc is not the one that built the kernel, $wanted"
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fit=0
for tree in "${trees[@]}"; do
    release=$(<"$tree/include/config/kernel.release")
    look_for_rust "$tree" "$release"
    if [[ -n $missing ]]; then
        report "$PRETTY_NAME, kernel $release: **not built**, $missing"
        echo "::warning title=Not built::$PRETTY_NAME, kernel $release: $missing"
        continue
    fi
    rm -rf "$work/module"; cp -R "$root/module" "$work/module"
    make -C "$tree" M="$work/module" RUSTC="$rustc" W=1 modules 2>&1 | tee "$work/log"
    # Kbuild's notes about a different gcc or pahole build are not warnings of
    # this code.
    if grep -E '(^|[^a-z])(warning|error|WARNING)(\[[^]]*\])?:' "$work/log" |
        grep -vE 'the compiler differs|pahole version differs'; then
        echo "FAIL: the build has warnings" >&2; exit 1
    fi
    [[ -f $work/module/ruxone.ko ]] || { echo "FAIL: no ruxone.ko" >&2; exit 1; }
    if ! "$root/scripts/check-stack.sh" "$work/module/ruxone.ko"; then
        [[ $mode == optional ]] || exit 1
        echo "::warning title=Stack use::$PRETTY_NAME, kernel $release: see the log"
    fi
    fit=1
    report "$PRETTY_NAME, kernel $release: built without warnings"
    # For build.yml: some system could build it.
    [[ -z ${GITHUB_OUTPUT:-} ]] || echo built=yes >>"$GITHUB_OUTPUT"
done
if ((fit == 0)) && [[ $mode == required ]]; then
    echo "FAIL: the module must build on this distribution" >&2; exit 1
fi
