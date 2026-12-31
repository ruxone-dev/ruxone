# Packaging

ruxone is packaged as source that DKMS builds on the user's machine. The recipes here are drafts: nothing is in a distribution's repository or the AUR yet. Each GitHub release has the Arch package and the one for Ubuntu, and those after 0.1.0 the one for Fedora. `dkms/dkms.conf` holds the version. `scripts/release.py` sets it there, in the recipes and in the module ([Making a release](../docs/releases.md)).

## Layout

`make install DESTDIR=… [VERSION=…]` stages the same files for every package and for `scripts/install.sh`. It neither builds nor loads the module.

| Installed file | From | Purpose |
| --- | --- | --- |
| `/usr/src/ruxone-<version>/module/` | `module/` | Source that DKMS builds |
| `/usr/src/ruxone-<version>/dkms.conf` | `packaging/dkms/dkms.conf` | How DKMS builds it. Kernels before 7.2 are skipped |
| `/usr/src/ruxone-<version>/kernel-check.sh` | `packaging/dkms/kernel-check.sh` | Finds the kernel's own `rustc`, or says why this kernel does not work |
| `/usr/lib/modprobe.d/ruxone.conf` | `packaging/ruxone.conf` | Loads ruxone before `mt76x2u` |
| `/usr/bin/ruxone-fetch-firmware` | `scripts/fetch-firmware.sh` | Downloads the receiver firmware after the user accepts Microsoft's terms |

There is no udev rule: the kernel loads the module by the receiver's USB ID. A package must not blacklist `mt76x2u`, `xpad` or `xone`, must not unbind another driver, and must not delete settings when it is removed.

`kernel-check.sh --all` checks every installed kernel. A package should run it after installation, because most package managers show nothing of a failed DKMS build but the name of its log.

## Rules for every package

- **Depends on** DKMS, the distribution's Rust compiler, `curl` and `bsdtar`, and on the kernel headers in the way DKMS packages of that distribution do it.
- **Conflicts with** ruxone-c, the xone and xonedo DKMS packages, xow and ruxone-us.
- **Recommends, never requires,** `ruxoned`. Without it the controllers work as plain gamepads.
- **Firmware:** never part of a package. The files and hashes are the ones of the `xone-dongle-firmware` package, which can provide them; otherwise `ruxone-fetch-firmware` downloads them after the user accepts Microsoft's terms. The Debian package asks for that during installation. The Arch packages depend on `xone-dongle-firmware`, as xone's do: building that package downloads the firmware from Microsoft and installs the text of the terms, without a question. On Fedora and openSUSE an installation cannot ask; the package `ruxone-firmware`, built by the RPM recipe of ruxone-us, downloads the firmware there from Microsoft's Windows Update server (`catalog.s.download.windowsupdate.com`) without a question, for every driver. Fedora COPR does not have that package; there `ruxoned` names the command to run. Unattended, the answer to the question is no. Moving from a downloaded file to the firmware package can give a file conflict: delete the downloaded file first.

## Release archive

The recipes for a release need the source archive. Each GitHub release has it. To make it from a checkout, for a commit of your choice:

```sh
mkdir ../archives
packaging/ci-build.sh sources "$(realpath ../archives)"
```

## Arch

`arch/ruxone-dkms` builds the release archive, `arch/ruxone-dkms-git` the source from GitHub, or a local checkout (`RUXONE_GIT_SOURCE`, an absolute `file://` path). Copy the archive beside the release recipe, run `updpkgsums`, then `makepkg`.

The pacman hook of DKMS builds the module for every kernel with headers, and again when a kernel is updated. pacman cannot stop an installation when no kernel fits, so the package prints the reason instead.

Before publishing in the AUR: set `url` and the public source, refresh the checksum, generate `.SRCINFO` with `makepkg --printsrcinfo`, run `namcap`, and install the package in a clean Arch machine with the receiver.

## Fedora (COPR)

`rpm/ruxone-dkms.spec` builds the `noarch` package `ruxone-dkms`, the same for Fedora 44 and 45, and a source package (`.src.rpm`) that COPR builds from. `packaging/ci-build.sh rpm` builds both. The project in COPR is [`vectorwpl/ruxone`](https://copr.fedorainfracloud.org/coprs/vectorwpl/ruxone/), which has the package since 0.2.0. It fetches each release [by itself](https://github.com/ruxone-dev/ruxone-us/blob/main/packaging/README.md#package-registries).

- **Building the module:** after the installation the package lets DKMS build the module for every installed kernel that fits, and gives the reason for each other one. This happens in `%posttrans`, because the kernel headers can be installed after the package. Fedora's `dkms` brings the headers, which can bring a newer kernel with them. For a new kernel DKMS builds the module by itself.
- **Updates and removal:** `%preun` removes the version from DKMS while its source is still there, also in an update.
- **Compiler:** the package requires Fedora's `rust`. Fedora updates its kernel and its compiler separately, so for a while the newest kernel may need a `rust` that is not installed yet. DKMS tries again at the next start of the computer, or at once with `sudo dkms autoinstall -k <kernel release>`. The other way round, a `rust` newer than all installed kernels, a new version of this package cannot be built for any of them; its installation then warns that no kernel has the driver until the next kernel update.
- **Firmware:** the package neither contains nor downloads it, and prints the command.
- **xone:** packages of xone in COPR are called `akmod-xone` or `kmod-xone`. Both provide `xone-kmod`, which this package conflicts with.
- **Secure Boot:** the package prints the command that enrolls the certificate of DKMS. This was not tried.

On 2026-12-29 the package was installed, updated to another version, updated together with the whole system from Fedora's first kernel, and removed, in clean containers of Fedora 44 and 45. The source package was built without network in both. On the same day 0.2.0 was installed from COPR in such containers, with `ruxoned` and the apps, exchanged for the other kernel driver, and removed. Where the system had not been updated before, the installation brought a new kernel whose boot image failed: Fedora's `zstd` command did not fit the newer `libzstd` that came along. After `dnf upgrade` it worked. Not tried: a real computer. Fedora's own `akmods` is the other way to rebuild a module; it was not tried.

## openSUSE (OBS)

Not possible for ruxone at present: Tumbleweed builds USB as a module and Leap 16.0 has an older kernel without Rust. A package for openSUSE is one of ruxone-c.

## Debian and Ubuntu

`debian/` builds `ruxone-dkms`. In the extracted source, copy `packaging/debian` to `debian` and run `dpkg-buildpackage -b -us -uc`, then `lintian` on the result. It was built, installed and purged in an Ubuntu 26.10 container, and on 2026-12-26 in a VM with a simulated receiver, which worked without a restart. On 2026-12-28 it ran on [a laptop with Xubuntu 26.10](../docs/compatibility.md#on-a-laptop-with-the-arch-and-ubuntu-packages) and a real receiver.

- **Firmware:** the package asks through debconf (`ruxone-dkms/accept-firmware-terms`, default no) unless a firmware file is already there. An administrator can preseed the answer and so accepts the terms. A yes is remembered until the package is purged. A failed download does not fail the installation. Purging the package keeps the firmware, because other drivers use the same files. The section is `contrib`, for packages that need something from outside the free archive.
- **Secure Boot:** on Ubuntu DKMS makes a certificate at the first installation of a module and asks through debconf for the password to enroll it. So the `postinst` must not call `db_stop` before DKMS runs: up to 0.2.0 it did, and the installation waited forever. Seen, and tried without `db_stop`, on 2026-12-30 in a VM with Ubuntu 26.10 and Secure Boot. Debian's DKMS makes the certificate without a question.
- **Kernel:** Debian's kernel packages do not contain the Rust files and build USB as a module, so ruxone cannot be built there. Ubuntu 26.10 can build it, with the package `linux-lib-rust-<kernel release>`, which no other package pulled in on 2026-12-22. `dkms.conf` skips a kernel without it, so that a kernel update goes through, and names the commands that install ruxone for it.
- **A failed build** leaves the package unconfigured, as with other DKMS packages. The reason and the other drivers are printed just before. Such a failure can also stop a kernel update, so test an update with a wrong compiler before publishing.
