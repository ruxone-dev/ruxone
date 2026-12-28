# shellcheck shell=bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Used by install.sh and uninstall.sh.

# Prints the package that owns a path, if a package manager knows one.
package_of() {
  local path=$1 owner
  if command -v pacman >/dev/null && owner=$(pacman -Qoq -- "$path" 2>/dev/null); then
    :
  elif command -v dpkg-query >/dev/null && owner=$(dpkg-query -S -- "$path" 2>/dev/null); then
    owner=${owner%%:*}
  elif command -v rpm >/dev/null && owner=$(rpm -qf --queryformat '%{NAME}\n' -- "$path" 2>/dev/null); then
    :
  else
    return 1
  fi
  printf '%s\n' "${owner%%$'\n'*}"
}

# Prints the versions of ruxone whose source is in /usr/src. Another folder
# with a name like that is not ours.
installed_versions() {
  local dir version
  for dir in /usr/src/ruxone-*/; do
    version=${dir%/} version=${version##*/ruxone-}
    if grep -qxF 'PACKAGE_NAME="ruxone"' "$dir/dkms.conf" 2>/dev/null &&
        grep -qxF "PACKAGE_VERSION=\"$version\"" "$dir/dkms.conf"; then
      printf '%s\n' "$version"
    fi
  done
}

# Prints the package that ruxone was installed by, if any.
ruxone_package() {
  local version
  package_of /usr/lib/modprobe.d/ruxone.conf && return 0
  while IFS= read -r version; do
    package_of "/usr/src/ruxone-$version/dkms.conf" && return 0
  done < <(installed_versions)
  return 1
}
