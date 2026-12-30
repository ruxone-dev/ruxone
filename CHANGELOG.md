# Changelog

## 0.2.1 (2026-12-30)

Only the packages changed. The driver itself is the same as in 0.2.0. On Ubuntu, a kernel update now goes through without ruxone: the receiver works on the new kernel only after two commands, which the update prints (README, "Kernel updates on Ubuntu").

### Fixes

- Let kernel updates on Ubuntu go through [3fb3185]
- Keep the installation on Ubuntu with Secure Boot from hanging [5ad96a2]

<!-- commits up to 33488eb39bcec062aa15f90182b59c7c63b148a8 -->

## 0.2.0 (2026-12-29)

Install it, then restart the PC: until then the old driver stays loaded. Tried on one Arch Linux PC with the slim receiver, a Series S and an Xbox One. What is marked hardware-unverified was tried with simulated devices only.

### Features

- Add a package for Fedora (hardware-unverified) [2019f04]

### Fixes

- Stop using a kernel workqueue that Linux 7.3 warns about [3fc1c3b]
- Limit how many log messages the radio can cause (hardware-unverified) [34ba72f]
- Connect controllers and headsets that lose part of a message or announce themselves twice (hardware-unverified) [96f9a31]
- Start a stalled authentication of arcade sticks, wheels and the PDP Jaguar again after 3 seconds (hardware-unverified) [f7e4852]
- Give a headset's place to another one if its link is not encrypted within 30 seconds (hardware-unverified) [2808063]
- Repeat a failed command that encrypts a controller's link (hardware-unverified) [a7d32ee]
- Try again to make a headset's sound card if that failed (hardware-unverified) [80e59f7]
- Let go of held buttons when a controller is switched off [5c82237]
- Do not lose a leaving controller among many requests to connect (hardware-unverified) [85bab02]
- Say in the receiver's status when the kernel's cryptography failed its test (hardware-unverified) [3baba8d]

<!-- commits up to e51814bc99a245471b4cf832ae16c2d2fd83e0d2 -->

## 0.1.0 (2026-12-28)

The first release. It is experimental. "Tested" means with one `045e:02fe` receiver, an Xbox One and a Series S controller, in virtual machines, on one laptop and on one PC; an entry that names one controller was tried with that one only.

Only one driver can have the receiver: remove xone and ruxone-c first, and restart the computer after the installation. With Secure Boot the kernel accepts the module only after you enroll the certificate of DKMS (untested on a real computer). The README has the steps.

- Kernel module in Rust, with a small C shim, for Microsoft's Xbox Wireless Adapter: `045e:02fe` (tested), or `02e6`, `02f9`, `091e` (hardware-unverified). It needs Linux 7.2 or newer with Rust and the exact `rustc` that built the kernel.
- Input, rumble and reconnecting, with two controllers at once (tested). Up to eight controllers, and several receivers side by side, are hardware-unverified.
- Pair within 60 seconds from the receiver button, the status files or the apps (tested with a Series S that was paired before; a controller that is new to the receiver is hardware-unverified).
- Battery level and Guide light on the desktop (tested with a Series S), and status files under `/sys/class/ruxone`.
- Sound and microphone of a headset on the controller's 3.5 mm jack, as a sound card (tested with one headset). Wireless headsets are hardware-unverified. A wireless headset whose authentication fails plays without encryption, with its microphone off: somebody nearby could listen in.
- Find a quiet channel at the start (tested), and move to a quieter one together with the controllers (tested with a Series S on a pretended load).
- Switch controllers off when the PC sleeps (tested) or powers off (tested with a Series S), and when nobody used them for 15 minutes (tested with one minute).
- Wake the PC with the Xbox button of a controller (tested). It is off until you switch it on; `ruxoned` switches it on.
- Tuning, profiles, button remapping and the apps of ruxone-apps through the experimental service `ruxoned` of ruxone-us (tested with a Series S).
- Install from source with `scripts/install.sh`, or with the DKMS packages for Arch and Ubuntu: a kernel update builds the module again, and a failed update keeps the installed version. Tested on one laptop with Fedora (from source), Arch and Xubuntu 26.10 (packages), and on one PC with Arch (packages); the rest in containers and with a simulated receiver. There is no RPM.
- Ask whether you accept Microsoft's terms and download the receiver firmware then (source installer, and the Ubuntu package). The Arch package takes the firmware from `xone-dongle-firmware` in the AUR instead, which does not ask; install that first.
- Elite and Adaptive controllers, Rock Band 4 guitars and drums, arcade sticks, and racing wheels without force feedback (all hardware-unverified).
- A Chatpad as a keyboard (hardware-unverified). It is off until you switch it on for one controller, because somebody nearby could imitate a Chatpad and type.

Known limit: a controller whose authentication fails gets its gamepad but does not stay. When the failure was forced in a test with this driver, an Xbox One and a Series S kept leaving and coming back by themselves. Whether controllers of other makers are affected is not known.

<!-- commits up to 4c6816a2787e35dc1590b3425242be52578a3072 -->
