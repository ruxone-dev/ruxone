#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Checks whether ruxone can be built for a kernel, and with which rustc.
#
#   kernel-check.sh [--link] RELEASE [KDIR]   one kernel; --link also makes the
#                                             link "rustc" beside this script
#   kernel-check.sh --all                     every installed kernel
#
# A kernel module in Rust needs the metadata of the kernel's own Rust crates
# and exactly the compiler that made them.
set -euo pipefail

# The compiler has to be found by root (DKMS) too, so a user's own rustup
# toolchain does not count.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
min_major=7 min_minor=2
modules_dir=/lib/modules

usage() {
  echo "Usage: ${0##*/} [--link] RELEASE [KDIR]" >&2
  echo "       ${0##*/} --all" >&2
  exit 2
}

alternatives() {
  cat >&2 <<'TEXT'
Where ruxone cannot be built, two other drivers of the same project work:
  ruxone-c   a kernel module in C; needs only the usual kernel headers
  ruxone-us  runs as a service; needs no kernel headers
TEXT
}

# Value of a kernel option without quotes, empty when it is not set.
option() {
  sed -n "s/^$1=//p" "$config" | tr -d '"'
}

# Prints the compiler for kernel $1 with build directory $2, or the reason why
# there is none on stderr.
check() {
  local release=$1 kdir=$2 major minor want have candidate config
  if [[ ! $release =~ ^([0-9]+)\.([0-9]+) ]]; then
    echo "Kernel $release: not a kernel release." >&2
    return 1
  fi
  major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]}
  if ((major < min_major || (major == min_major && minor < min_minor))); then
    echo "Kernel $release: too old, ruxone needs $min_major.$min_minor or newer." >&2
    return 1
  fi
  config=$kdir/.config
  [[ -r $config ]] || config=$kdir/include/config/auto.conf
  if [[ ! -r $config ]]; then
    echo "Kernel $release: its headers are missing. Install the headers (or -devel) package of this kernel." >&2
    return 1
  fi
  if [[ $(option CONFIG_RUST) != y ]]; then
    echo "Kernel $release: built without Rust support (CONFIG_RUST)." >&2
    return 1
  fi
  if [[ $(option CONFIG_USB) != y ]]; then
    echo "Kernel $release: USB is a separate module (CONFIG_USB=m), and the kernel offers USB to Rust only when it is built in." >&2
    return 1
  fi
  if [[ ! -r $kdir/rust/libkernel.rmeta ]]; then
    echo "Kernel $release: the headers lack the files for Rust modules (rust/*.rmeta). Ubuntu has them in the package linux-lib-rust-$release." >&2
    if [[ -L $kdir/rust && ! -e $kdir/rust ]]; then
      echo "  If that package is installed, it is faulty: $kdir/rust leads to $(readlink -- "$kdir/rust"), which does not exist." >&2
    fi
    return 1
  fi
  want=$(option CONFIG_RUSTC_VERSION_TEXT)
  have=
  for candidate in $(type -ap rustc) /usr/bin/rustc-[0-9]* /usr/lib/rust-*/bin/rustc; do
    [[ -x $candidate ]] || continue
    # A rustup proxy without a toolchain fails here.
    have=$("$candidate" --version 2>/dev/null) || continue
    if [[ $have == "$want" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  echo "Kernel $release: needs the exact compiler that built it, \"$want\". Found: \"${have:-none}\". Install your distribution's rustc (not rustup), and update it together with the kernel." >&2
  return 1
}

link=no
if [[ ${1:-} == --link ]]; then
  link=yes
  shift
fi
case $#:${1:-} in
  1:--all)
    usable=no failed=no
    for dir in "$modules_dir"/*/; do
      # A folder left over from a removed kernel has neither.
      [[ -d $dir/kernel || -d $dir/build/include ]] || continue
      release=${dir%/} release=${release##*/}
      if check "$release" "$modules_dir/$release/build" >/dev/null; then
        echo "Kernel $release: ruxone can be built."
        usable=yes
      else
        failed=yes
      fi
    done
    if [[ $usable == no ]]; then
      echo 'ruxone cannot be built for any installed kernel.' >&2
    fi
    if [[ $usable == no || $failed == yes ]]; then
      alternatives
    fi
    [[ $usable == yes ]] || exit 1
    ;;
  *:-* | 0:*) usage ;;
  1:* | 2:*)
    if ! rustc=$(check "$1" "${2:-$modules_dir/$1/build}"); then
      echo 'ruxone cannot be built for this kernel.' >&2
      alternatives
      exit 1
    fi
    if [[ $link == yes ]]; then
      ln -sfn -- "$rustc" "$(dirname -- "${BASH_SOURCE[0]}")/rustc"
    fi
    echo "Kernel $1: ruxone can be built with $rustc."
    ;;
  *) usage ;;
esac
