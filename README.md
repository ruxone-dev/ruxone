# ruxone

A Linux kernel module for Microsoft's Xbox Wireless Adapter and the controllers that connect to it, written in Rust with a small C shim.

**Written with AI.** The code, tests and documentation of this project were written with Claude and Codex. A person decides what is built and tries it with real controllers. [What was tested](docs/compatibility.md) lists what has run on real hardware and what has not.

**Status: experimental.** It has run in a test VM, on one laptop and on one PC, with one receiver, an Xbox One and an Xbox Series S controller. Of the three drivers of this project it is the one to start with, if [your distribution can build it](#installing). If you do not want a kernel module, use [ruxone-us](https://github.com/ruxone-dev/ruxone-us). [ruxone-c](https://github.com/ruxone-dev/ruxone-c), the same driver in C, is the backup where ruxone cannot be built. [Which driver to use](docs/comparison.md) compares them with each other and with other projects.

## Why ruxone?

**If your controllers work well with the driver you have, keep it.** [xone](https://github.com/dlundqvist/xone) is proven on far more hardware and also drives cables. For Bluetooth use [xpadneo](https://github.com/atar-axis/xpadneo).

I started this project because my own PC restarted unexpectedly while I used xone 0.5.8, the newest version at that time. The restarts stopped when I unplugged the receiver or uninstalled xone. I never found the cause, and it may have been only my machine. I also had connection problems with the small Xbox Wireless Adapter (`045e:02fe`). I first added a workaround to xone that steps through the radio channels while pairing; it is part of xone since 0.5.6. I wanted a driver that keeps Microsoft's original firmware, as xone does, and picks a good channel by itself, as the Windows driver does. I also wanted to see and control my controllers from a desktop app, a terminal app and the command line, and to get notifications, for example when a battery is low.

Reasons to try ruxone:

- **It looks for a quiet radio channel.** It measures how busy the channels are when it starts, and can move connected controllers when theirs gets crowded. Moving was tried with a Series S on a pretended load only.
- **You can set up each controller:** stick and trigger tuning, button remapping, profiles and names, in a desktop app, a terminal app or on the command line. This needs [ruxone-apps](https://github.com/ruxone-dev/ruxone-apps) and the experimental service [`ruxoned`](https://github.com/ruxone-dev/ruxone-us/blob/main/docs/dbus.md#ruxoned). With a real Series S, a name, a profile with a deadzone and a remapped button were tried from the desktop app; the rest was tried only through `ruxoned`, if at all ([what was tried](https://github.com/ruxone-dev/ruxone-apps/blob/main/docs/features.md)).
- **No root for everyday things** such as pairing or switching a controller off, also through `ruxoned`.
- **Trigger motors in games,** if you switch them on, also through `ruxoned`.

It is tested with one receiver model and two controllers. [Which driver to use](docs/comparison.md) has the full comparison, also where xone is better.

## Status

| What | State |
| --- | --- |
| Slim receiver `045e:02fe` with one Series S | Seen on hardware in a VM: input, rumble, reconnect, receiver replug, battery, Guide light, switching off, pairing with the receiver button, channel moves on a pretended load |
| Xbox One and Series S together | Seen on hardware in a VM: separate input and rumble, one leaving and coming back, module reload and receiver replug while both rumble |
| Sleep, and waking the PC with the Series S or the Xbox One | Tried on one laptop, and with the Series S on one PC |
| Installing from source, with both controllers, and removing it | Tried on the same laptop, with Fedora 45 |
| Installing the packages, with both controllers, and removing them | Tried on the same laptop, with Arch and Xubuntu 26.10. The Arch packages were also installed on one PC |
| Pairing an Xbox One or a controller that was never paired to the receiver | **Hardware-unverified** |
| Receivers `045e:02e6`, `02f9`, `091e`, several receivers | **Hardware-unverified** |
| Sound and microphone of a wired headset on the 3.5 mm jack of either controller | Heard on hardware with one headset, in a VM and, with the Series S, on one PC |
| Elite and Adaptive controllers, other headsets, Chatpad ([off by default](#chatpad), switched on per controller), Rock Band 4 instruments, arcade sticks, racing wheels (no force feedback) | **Hardware-unverified** |

Everything marked hardware-unverified is written and, for the most part, tested with simulated devices. [Compatibility](docs/compatibility.md) has each result. A result of ruxone-us never counts for this module. Do you have hardware from this list? [Tell us how it went](CONTRIBUTING.md#hardware-tests), also if it does not work.

Desktops show the battery. The module has status files under `/sys/class/ruxone`, described in [docs/architecture.md](docs/architecture.md#start-and-status-files). The programs from [ruxone-apps](https://github.com/ruxone-dev/ruxone-apps) work with it through `ruxoned`, an experimental service in the ruxone-us repository.

## Relation to xbox_gip

[`xbox_gip`](https://lore.kernel.org/linux-input/20260912030426.2997003-1-vi@endrift.com/) is a proposed kernel driver for Xbox One and Series controllers on a cable or with their own brand's receiver. It is not part of Linux yet, and it does not support Microsoft's receiver. ruxone is a separate module, but its device drivers have the same shape as the ones in `xbox_gip`, and the receiver code is kept apart from them. That should make it easier to move to `xbox_gip` if it is merged and gets support for such receivers. No move is decided. The entry "Interfaces" under [Device drivers](docs/architecture.md#device-drivers) compares the two.

## Safety

The mainline `mt76x2u` driver lists `045e:02fe` and `045e:02e6` and loads MediaTek firmware into it at probe; a USB reset does not clear that. A kernel module for the receiver has to be the only driver bound to it. Load development builds only in a test machine or VM with the receiver passed through, never on a machine whose controllers you rely on. An installation with `scripts/install.sh` is no development build.

## Installing

**The packaging is new.** On a real computer with a real receiver it was installed, used and removed on one laptop, from source on Fedora 45 and from the packages on Arch and Xubuntu 26.10. The Arch packages were also installed on one PC. Other than that it was built, installed, updated and removed in containers. In VMs with a simulated receiver it was installed and removed on Fedora and Arch and the module started by itself; on Fedora it was also built again after a kernel update. The packages were installed, installed again while in use, and removed in VMs with Arch and Ubuntu 26.10. On a real computer, updates to a newer version, Secure Boot and other distributions are untested.

ruxone is built on your machine by DKMS, and again after each kernel update. A kernel module in Rust works only with a kernel that has Rust support, and only with exactly the compiler that built the kernel. Not every distribution offers both:

| Distribution (checked 2026-12-22, x86-64) | Kernel | ruxone |
| --- | --- | --- |
| Arch Linux | 7.3.9 | Builds and installs |
| Arch Linux with `linux-lts` | 6.18.70 | No: kernel too old |
| Fedora 45 | 7.3.10, 7.2.11 | Builds and installs, each with its own `rustc`. An outdated mirror offered 7.3.9 with a newer `rustc`, and the installer refused |
| Fedora 44 | 7.3.10 | Builds and installs |
| Ubuntu 26.10 | 7.3.0-23 | Builds and installs with the package `linux-lib-rust-<kernel release>` |
| Ubuntu 26.04 | 7.0.0-56 | No: kernel too old |
| Ubuntu 26.04 with the 7.3 kernel | 7.3.0-23 | No: a link in Ubuntu's Rust package for this kernel leads nowhere. With the link repaired by hand it builds |
| openSUSE Tumbleweed | 7.3.9 | No: USB is a separate module there (`CONFIG_USB=m`), which hides it from Rust |
| Debian testing and unstable | 7.3.9 | No: `CONFIG_USB=m`, and the Rust files are not packaged |
| Debian 13, openSUSE Leap 16.0 | 6.12 | No: kernel too old, no Rust support |

Where ruxone cannot be built, use [ruxone-c](https://github.com/ruxone-dev/ruxone-c), the same driver as a kernel module in C, or [ruxone-us](https://github.com/ruxone-dev/ruxone-us), which needs no kernel module. The installer says so too, and changes nothing then.

You need DKMS, `make`, `gcc`, `curl`, `bsdtar`, your distribution's `rustc` (not rustup) and the headers of your kernel. **Update the whole system and restart first:** otherwise these packages can bring parts of a newer kernel with them, which happened on a Fedora that was only partly updated. Then get the source and run the installer as your regular user:

```sh
git clone https://github.com/ruxone-dev/ruxone
cd ruxone
scripts/install.sh
```

It asks whether you accept the [Microsoft Terms of Use](https://www.microsoft.com/en-us/legal/terms-of-use) and then downloads the receiver firmware from Microsoft. If you say no, or nobody can answer, the driver is installed without it. The receiver does not work until you accept the terms with `sudo ruxone-fetch-firmware --accept-terms` or install the package `xone-dongle-firmware`, where your distribution has it. `scripts/install.sh --accept-terms` accepts them without a question.

Then restart the computer. Plugging the receiver in again is not always enough: a driver that is already loaded can take it first. The installer puts the source in `/usr/src/ruxone-<version>`, the firmware in `/usr/lib/firmware`, the helper `ruxone-fetch-firmware` in `/usr/bin` and one modprobe setting in `/usr/lib/modprobe.d/ruxone.conf`.

- **Remove it** with `scripts/uninstall.sh`. The firmware stays unless you add `--firmware`; `--dry-run` shows the steps.
- **Other drivers:** ruxone-c, xone and ruxone drive the same receivers, so keep only one of them. The installer refuses beside ruxone-c and warns beside xone, which openSUSE may have installed by itself. ruxone-us can stay installed from source: it steps back while ruxone has the receiver. [With another driver installed](docs/comparison.md#with-another-driver-installed) says how to change and go back.
- **MediaTek Wi-Fi adapters** should keep working (not tested): ruxone does not match them. The modprobe setting only makes ruxone load before `mt76x2u`, which would otherwise take the receiver.
- **To keep an installed ruxone from loading,** put `install ruxone /bin/false` in a file in `/etc/modprobe.d`. A `blacklist` line is not enough.
- **Other installed kernels** get ruxone at their next update, or with `sudo dkms autoinstall -k <kernel release>`.
- **After a kernel update** without a matching compiler, DKMS reports a failed build. `/var/lib/dkms/ruxone/<version>/build/make.log` says what is missing. Update the compiler, then run `sudo dkms autoinstall -k <new kernel release>`.
- **Kernel updates on Ubuntu:** nothing brings the package with the Rust files for the new kernel. The update goes through without ruxone, and its output says so: the receiver does not work after the restart until you run `sudo apt install linux-lib-rust-<new kernel release> && sudo dkms autoinstall -k <new kernel release>`. Do it before you restart, or after it with `$(uname -r)` as the release and then restart again. Up to 0.2.0 the update stopped half way instead; there the first of the two commands finishes it. [ruxone-c](https://github.com/ruxone-dev/ruxone-c) does not have this problem.
- **If the installer says that the boot images could not be built again,** do not restart yet. If it names a full disk, free space in `/boot`, otherwise update the whole system. Then run the installer again; it says when all is well.
- **Secure Boot:** the kernel accepts the module only after you enroll the certificate of DKMS. The installer says how. This worked in VMs with Fedora 45 and Ubuntu 26.10; on a real computer it is untested.
- **Secure Boot with the Ubuntu package:** up to 0.2.0 its installation can stop at "generating them using update-secureboot-policy" and wait forever. To avoid that, run `sudo update-secureboot-policy --new-key` and `sudo mokutil --import /var/lib/shim-signed/mok/MOK.der` before you install it. If it waits already, restart the computer, run the second of these commands and then `sudo dpkg --configure -a`. Later versions ask for the password during the installation if there is no certificate yet. If there is one that is not enrolled, run the second command. In each case, then restart the computer and enter the password again in the blue screen.

**Packages:** each [release](https://github.com/ruxone-dev/ruxone/releases) has `ruxone-dkms` for Arch and one for Ubuntu 26.10 as files to download. They are not signed, and no distribution's repository has them yet, nor the AUR. For Fedora 44 and 45 the driver, `ruxoned` and the apps are [in COPR](#fedora-from-copr). Before you install a package, remove an installation from source with `scripts/uninstall.sh`. The Arch package needs `xone-dongle-firmware` from the AUR. The packages of `ruxoned` and the apps are built for Ubuntu 26.04; in a VM with a simulated receiver they also installed on 26.10, and `ruxoned` and `ruxonectl` worked there; the desktop app was not opened. The recipes and notes for other distributions are in [packaging](packaging/README.md).

### Fedora, from COPR

[COPR](https://copr.fedorainfracloud.org/coprs/vectorwpl/ruxone/) is Fedora's service for packages that are not part of Fedora itself. It signs them, and updates come with the others. The computer has to be up to date first: otherwise the new kernel that comes with the headers may get no boot image and does not start. So first run `sudo dnf upgrade --refresh` and restart. Then:

```sh
sudo dnf copr enable vectorwpl/ruxone
sudo dnf install ruxone-dkms ruxoned ruxone-apps ruxone-controllers
sudo ruxone-fetch-firmware --accept-terms
```

The last command accepts the [Microsoft Terms of Use](https://www.microsoft.com/en-us/legal/terms-of-use) and downloads the receiver's firmware from Microsoft. Leave it out if a firmware file is installed already. Then restart the computer. With Secure Boot, first enroll the certificate of DKMS with the command that the installation prints; this was not tried.

If you installed the driver from source, remove it first with `scripts/uninstall.sh`. The packages were installed, updated and removed in clean containers, and a new kernel got the module by itself. This driver's package was not yet used with a real receiver on Fedora.

## Using it

Press the button on the receiver, then hold the pair button on the controller until its light blinks fast. The pairing window is open for 60 seconds. Pairing this way was tried with a Series S that the receiver already knew, not yet with a new controller or an Xbox One; a controller already paired to the receiver connects when you switch it on.

`cat /sys/class/ruxone/rx*/state` shows `ready` when the receiver works. Otherwise `state_detail` beside it says what is missing, for example the firmware file; the receiver starts by itself once the file is there.

## Idle controllers

A controller that nobody has used for 15 minutes is switched off to save its batteries. Switch it on again with its Guide button; it need not be paired again. Each controller has its own time.

- Buttons, D-pad, paddles, Share and Guide count when they change and while they are held.
- Sticks and triggers count when they move by a sixteenth of their range or more, and while they are held past half way. A drifting stick does not count.
- Running rumble, sound to or from its headset, and every key of a Chatpad count too. A headset that is only plugged in does not.
- On wheels, guitars and drums a pedal, lever or tilt counts when it moves, not while it stays.

For another time in minutes (up to 1440, a day), or `0` for never, put this in a file in `/etc/modprobe.d`; it applies when the module is loaded next, at the latest after a restart of the computer:

```text
options ruxone idle_timeout=30
```

To change it at once, until the module is unloaded: `echo 30 | sudo tee /sys/module/ruxone/parameters/idle_timeout`. When the time changes, every controller's time starts again. `ruxoned` changes it for apps and keeps the choice. That choice then wins: `ruxoned` writes it again when it starts and when the module is loaded.

## Chatpad

A Chatpad on a controller types like a keyboard. **It is off by default, because it would let somebody nearby type on your computer:** the receiver connects any device that asks, and the handshake makes a key but does not prove that a controller is a real one, or yours. Somebody in radio range who imitates a controller with a Chatpad could open a terminal and run commands as you.

If you use a Chatpad, switch it on for that one controller. All others stay off, also ones that connect for the first time.

- **With `ruxoned` and the apps:** `ruxonectl chatpad NAME on`, the TUI or the GUI. It asks for an administrator's password, because it is for every user of the computer and the login screen too, and it is remembered. `ruxonectl chatpad NAME off` needs no password.
- **Without them:** `echo 1 | sudo tee /sys/class/ruxone/rx0gip1/chatpad` for the controller in slot 1, until it disconnects; `0` switches it off. To keep it, put this rule in `/etc/udev/rules.d/90-chatpad.rules`, with the text of the controller's file `serial` (`sudo cat /sys/class/ruxone/rx0gip1/serial`), and connect the controller again:

```text
ACTION=="change", SUBSYSTEM=="ruxone", ENV{RUXONE_CHANGED}=="*serial*", ATTR{serial_state}=="known", ATTR{serial}=="THE SERIAL NUMBER", ATTR{chatpad}="1"
```

The controller is recognised by its serial number, so no keyboard exists before it has told that over the encrypted link. A controller without one, or one that failed authentication, cannot have a Chatpad. Switching off removes the keyboard and releases its keys at once.

**What is left:** somebody who knows the controller's serial number can still imitate it, with a keyboard. The number is no secret: every PC or console that the controller connects to can read it. So switch a Chatpad on only for a controller you use one with, and off again when you no longer do.

While it is off, the kernel log says so when a Chatpad is plugged in, and the controller works as without one.

## Headset without a microphone in the sound settings

The driver may offer the microphone while the desktop does not use it. PipeWire desktops remember one sound profile per receiver, also one that was chosen while another driver such as xone was in use. If that was an output only, the headset plays but shows no microphone.

Open the volume control (for example `pavucontrol`, tab "Configuration"), and choose "Stereo Output + Mono Input" for "Xbox Wireless Adapter for Windows". Seen on an Arch PC with PipeWire 1.6.12 that had used xone before.

## Wireless headsets without encryption

A wireless headset that pairs with the receiver itself has to authenticate. Only then is its connection encrypted. If that fails three times, ruxone uses it all the same, with limits:

- **Sound works,** but it is not encrypted: somebody nearby with the right radio equipment could listen in on what you hear, calls included, or play something to you.
- **The microphone stays off,** so that nobody can listen in on you and your room. The sound card has no recording device and no microphone controls. The driver tells the headset to mute its microphone and drops anything it still sends. Whether a headset really stops sending then has not been checked with a real one: if it has a mute button, press it.
- **Four models stay silent** because they play nothing without authentication: Razer Thresher (`1532:0a16`), two versions of the Razer Kaira Pro (`1532:0a25`, `1532:0a27`) and the LucidSound LS35X (`2f12:0023`). The list is xone's.

How to tell: the headset can play but not record, its status file `authenticated` is 0, and the kernel log says "the headset plays without authentication, its link is not encrypted and its microphone stays off". Switching the headset off and on makes it try again. All of this is hardware-unverified. It does not concern a headset on a controller's jack: that one uses the controller's connection, and works only if that is encrypted.

## Building

Development builds only, in a test VM (see [Safety](#safety)). The build needs the running kernel's headers with its `rust/*.rmeta` files and the exact `rustc` build that compiled the kernel:

```sh
make -C module RUSTC=/path/to/the-kernels-rustc
```

The result is `module/ruxone.ko`. The checks are listed in [docs/architecture.md](docs/architecture.md#checks). The firmware file of your receiver, `xone_dongle_<pid>.bin` with its USB product ID, must be in the firmware search path (for example `/lib/firmware`); see [Firmware](#firmware).

## Firmware

The repository does not include Microsoft's firmware. The opt-in fetcher downloads a Windows driver package on your machine, extracts the matching blob and checks its SHA-256 hash:

```sh
bash scripts/fetch-firmware.sh --help
bash scripts/fetch-firmware.sh --accept-terms --pid 02fe
```

Read Microsoft's terms before using `--accept-terms`. The local `firmware/` output is ignored by Git. Run from the repository, the fetcher does not install firmware system-wide or change the active driver; the installed `ruxone-fetch-firmware` writes to `/usr/lib/firmware`. The file names match the ones xone uses (`xone_dongle_<pid>.bin`). Without `--pid` it fetches the image of each connected receiver, or all four if none is connected; an existing file with the pinned hash is verified and kept, a different one is refused. The digests come from the project's one table (ruxone-us `crates/firmware`, copied in ruxone-tools `firmware/digests.txt`); never edit the `DIGESTS` block by hand. `scripts/check.sh` checks it.

## Loading a development build

Only in a test VM with the receiver passed through (see [Safety](#safety)). Nothing is installed system-wide except the firmware file you copy:

```sh
bash scripts/fetch-firmware.sh --accept-terms --pid 02fe       # writes firmware/xone_dongle_02fe.bin
sudo install -m 0644 firmware/xone_dongle_02fe.bin /lib/firmware/
sudo modprobe -a ff-memless snd-pcm   # force feedback helper and sound core the module needs
sudo insmod module/ruxone.ko
sudo rmmod ruxone
```

The other receivers (`02e6`, `02f9`, `091e`) need the file with their own ID, for example `--pid 02e6` and `xone_dongle_02e6.bin`; `lsusb -d 045e:` shows which one you have. They are accepted but untested: [reports are welcome](CONTRIBUTING.md#hardware-tests).

`rmmod` releases the receiver and leaves its firmware running; the next load restarts it. To remove everything, unload the module and delete `/lib/firmware/xone_dongle_02fe.bin` unless another driver (xone, ruxone-us, ruxone-c) uses it. A `blacklist mt76x2u` you added for the test stays under `/etc/modprobe.d/` until you remove it.

Several receivers can run side by side (tested with simulated receivers only), and one can be given another radio address: see [Several receivers](docs/several-receivers.md).

## Contributing

[Changes](CHANGELOG.md) lists what is new, [Making a release](docs/releases.md) is for maintainers. See [CONTRIBUTING.md](CONTRIBUTING.md), [docs/architecture.md](docs/architecture.md) and [docs/compatibility.md](docs/compatibility.md).

## License

GPL-2.0-or-later. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).

This is an independent project. Microsoft has no part in it and does not endorse it. Microsoft, Xbox and Windows are trademarks of the Microsoft group of companies.
