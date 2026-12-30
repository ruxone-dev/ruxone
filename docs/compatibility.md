# Compatibility evidence

Status is **unverified** until a named physical receiver and controller pass a recorded run with the ruxone kernel module. Build results, unit tests, code review and results from other drivers (including ruxone-us) are separate evidence and never imply support. Raw captures and logs are kept privately; this page holds redacted results only.

This page has the runs with real controllers. [Tests without a real controller](tests-without-controllers.md) has the rest: the real receiver with simulated controllers, simulated receivers, and the packages.

## Summary

Every hardware run used one `045e:02fe` receiver. All were in a test VM, except the [sleep tests](#sleep-and-waking-a-real-pc-on-hardware) and the installation on a laptop, [from source](#installed-as-a-user-would-on-a-real-pc) and [from packages](#on-a-laptop-with-the-arch-and-ubuntu-packages), and the runs [on a PC](#on-a-pc-with-the-arch-packages).

**Seen with real controllers:**

- **A Series S that was already paired:** every button and axis, both motors, reconnect, module reload, receiver replug, and the motors stopped at `rmmod`. Battery level, Guide light, status files, serial number, rumble settings, switching off on request and at power-off.
- **The same Series S:** pairing with the receiver button and through the status file, another radio address, channel surveys while playing and channel moves on a pretended load.
- **An Xbox One and the Series S together,** each part twice: separate input and rumble, one leaving and joining again, module reload and receiver replug while both rumbled. Every control and both motors of the Xbox One, once.

**Seen with the real receiver, but only simulated controllers:** radio start, recovery from USB errors, repeated unload and reload, missing or damaged firmware, eight controllers at once (Xbox One, Elite, Elite Series 2, Adaptive, Series S), headsets and Chatpads on a controller, and the kernel's suspend test modes.

**Seen with simulated receivers only:** several receivers (in some runs with the real one among them), the three other receiver models, arcade sticks and wheels.

**Not tried at all:** two real receivers, and a beacon seen by a Wi-Fi monitor. Rock Band 4 instruments have unit tests only.

## Matrix

| Receiver | Xbox One | Series X\|S | Elite | Adaptive | Controller wake |
| --- | --- | --- | --- | --- | --- |
| `045e:02fe` slim | In a VM, together with a Series S: input, rumble, reconnect, reload, replug ([results](#xbox-one-and-series-s-together-on-hardware-in-a-vm)) | Series S in a VM: input, rumble, reconnect, replug, battery, Guide light, power-off, pairing, channel move ([results](#series-s-controller-on-hardware-in-a-vm)) | Unverified | Unverified | With either controller on one laptop ([results](#sleep-and-waking-a-real-pc-on-hardware)) |
| `045e:02e6` | Unverified | Unverified | Unverified | Unverified | Unverified |
| `045e:02f9` | Unverified | Unverified | Unverified | Unverified | Unverified |
| `045e:091e` | Unverified | Unverified | Unverified | Unverified | Unverified |

The first milestone needs an Xbox One and a Series S controller **at the same time** on one `045e:02fe` receiver. For each physical run, record kernel version, module version, pairing time, input mappings, independent rumble, controller reconnect, receiver replug, module unload, disconnect cleanup, USB errors and host stability, plus receiver and controller firmware versions when known.

## Not yet tested

A real Chatpad, headsets other than the [wired one](#headset-sound-on-hardware), two real receivers, a counterfeit receiver, a channel move caused by real interference, battery levels other than High, a controller that charges, pairing an Xbox One, pairing a controller that was never paired to this receiver, an Elite or Adaptive Controller, a beacon seen by a Wi-Fi monitor, pairing, a headset and channel moves on a real PC, a real receiver on kernels other than 7.2.11, 7.3.0 (Ubuntu), 7.3.9 and 7.3.11, other receivers.

**LucidSound LS35X: hardware-unverified.** The way chunks are acknowledged and repeated announces ignored ([GIP layer](architecture.md#gip-layer)) follows reports about this headset in xone. Only unit tests with made-up losses cover it here. The same goes for a stick, wheel or PDP Jaguar that stops in the middle of its authentication.

## Installed as a user would, on a real PC

2026-12-26, one run on a laptop of 2010, the one of the [sleep tests](#sleep-and-waking-a-real-pc-on-hardware) (Fedora 45, kernel 7.2.11, SELinux enforcing), receiver `045e:02fe`, an Xbox One and a Series S controller. The module from source with `scripts/install.sh` (ruxone 50594b7), `ruxoned` and the apps from test builds of the RPM packages.

| Item | Result |
| --- | --- |
| Restart after the installation, receiver plugged in | The driver had the receiver without a further step |
| Firmware | It was downloaded by the package `ruxone-firmware` when the system started. Receiver ready about 10 s after the driver started, without a replug |
| Button A and rumble on each controller | Worked, each alone |
| Name, Guide light, button map, rumble strength of the Series S | Kept after it was off and on, and after a restart of `ruxoned` |
| SELinux | Nothing of the driver or `ruxoned` was stopped. A denial (`nnp_transition`) for `udevadm` is logged and harmless |
| Removal with `scripts/uninstall.sh --firmware`, and of the packages | Only the saved settings stay, in `/var/lib/ruxone-us` |

**Restart after the installation.** If the Wi-Fi driver `mt76x2u` was already loaded, it keeps the receiver until then.

Not tried on a real PC: Secure Boot, updates to a newer version, distributions other than Fedora, Arch and Xubuntu.

## On a PC with the Arch packages

2026-12-26, one run on an Arch PC, kernel 7.3.9, one `045e:02fe`, an Xbox One and a Series S. The packages `ruxone-dkms` (ruxone 4905679), `ruxoned` and the apps replaced `ruxone-us`; the wake setting and the idle time were kept. Passed: both controllers connect, button A and rumble on each alone, switching both off and on, and unloading and loading the module, after which both came back by themselves.

2026-12-27, a second run on the same PC with the same packages, after a restart of the PC, with the Series S (guided, 10 minutes):

| Part | Result |
| --- | --- |
| Restart of the PC | `ruxoned` and the receiver were up by themselves |
| Pairing from the desktop app | Paired and connected about 11 s after the start. Without a press of the pair button the window closed after 60 s |
| A profile with another deadzone and button A sending B | Worked, also after the controller was off and on. The profile Default was unchanged |
| Two minutes of use, then the receiver unplugged and plugged in again | Stayed connected. Ready 3.7 s after the plug, and the controller connected by itself |
| Four more replugs | Ready after 3.6 to 3.7 s each time |
| Headset with microphone on the jack | Sound was heard. The microphone was missing at first, because the PC had kept a sound profile without it ([how to change it](../README.md#headset-without-a-microphone-in-the-sound-settings)). With the right profile the tester heard their own voice through PipeWire 1.6.12 |
| One sleep of about 10 s with waking switched on | The Xbox button woke the PC, the controller connected and button A arrived |

During this run the desktop reported a wrong state of the receiver for a moment on two of the replugs and after the sleep, for example that it was removed. The driver was fine. The cause was in `ruxoned`. With a fixed version (ruxone-us 73975c8) on the same day, five more replugs and a sleep gave no wrong report.

2026-12-29, the packages of ruxone 0.2.0 before their release, with `ruxoned` 0.2.2 and the apps 0.1.1, on the same PC with the Series S and the Xbox One, one after the other:

| Part | Result |
| --- | --- |
| Switched off by the driver and on again, ten times with each controller | 20 of 20 connected and authenticated with one press of the Xbox button |
| Button A held while the driver switched the controller off | Released after 0.1 s with each |
| Rumble and Guide light | Worked on each |
| The receiver unplugged and plugged in again, with the Series S | The receiver was ready, and the controller worked again |
| One short sleep with waking switched on | The Xbox button of the Series S woke the PC, and button A arrived |
| A deadzone changed just before the desktop app was closed | The last value was saved |

The kernel logged no warning of the driver, also none about a deprecated workqueue. Not part of this run: pairing, a headset, and the faults that the other changes of 0.2.0 are for, such as lost messages.

2026-12-30, the packages of ruxone 0.2.1 before their release, with `ruxoned` 0.3.0 and the apps 0.2.0, on the same PC (kernel 7.3.9, NVIDIA graphics) with the Series S and the Xbox One at once. The code of the module is the same as in 0.2.0:

| Part | Result |
| --- | --- |
| Name, profile, deadzone and Guide light of each controller, after both were off and on, after a restart of `ruxoned` and after a sleep | Each controller had its own again, and the left stick of the Series S worked |
| Sleep with both controllers on and waking switched on | One sleep passed: the Xbox button of the Series S woke the PC, and the receiver was ready about 4 s later. One other sleep ended without a picture, and the PC had to be restarted. The cause is not known: the log ends where the sleep begins. The same PC has had graphics faults around a sleep without this module, too. A third try never slept, because another device sent a wake signal |
| The receiver unplugged and plugged in again | Ready after 3.6 s, and button A arrived |

The test found no fault of the driver in the log. The log of the failed sleep ends where the sleep begins.

Not part of these runs: the restart of a receiver that stopped answering.

## On a laptop with the Arch and Ubuntu packages

Two guided runs on the laptop of the [sleep tests](#sleep-and-waking-a-real-pc-on-hardware), a ThinkPad T410, with one `045e:02fe`, an Xbox One and a Series S. ruxone 59fa1e0, `ruxoned` (ruxone-us b6dc6be) and the apps (ruxone-apps ae87404), all from their packages. DKMS built the module on the laptop.

| Part | Arch Linux, kernel 7.3.11, 2026-12-27 | Xubuntu 26.10, kernel 7.3.0-23, 2026-12-28 |
| --- | --- | --- |
| Firmware | From `xone-dongle-firmware` | Declined at the installation, which named the command for later. That command fetched it, and the receiver was ready 8 s later without a replug |
| First start with the driver | It had the receiver without a further step | The same, with the receiver plugged in after the start |
| Without `ruxoned` | Both were plain gamepads. Button A arrived once from the Series S, but the first press on the Xbox One arrived twice. In a repeat with a recording, 5 first presses after connecting and 10 more arrived once each, so a double tap is likely, but not proven | Both were plain gamepads, button A arrived once from each |
| `ruxoned` and the apps installed while both were on | No reconnect, button A arrived once from each | The same |
| The same version of `ruxoned` installed again while button A was held | A stayed held | A stayed held |
| Rumble on each controller alone | Not part of the run | Worked |
| One sleep of 17 s with waking switched on | Not part of the run | The Xbox button of the Xbox One woke the laptop. Both controllers came back with their names, button map and rumble strength |
| Replaced by ruxone-c | Nothing of ruxone was left | Nothing of ruxone was left |

The kernel logged no warning in these runs. Not part of them: an update to a newer version or a newer kernel, pairing, a headset, Secure Boot, and waking by the Series S.

## Sleep and waking a real PC, on hardware

2026-12-25 and 26, on a laptop of 2010 with USB 2 ports (EHCI), Fedora 45, kernel 7.2.11, SELinux enforcing, receiver `045e:02fe`, an Xbox One and a Series S controller. Sleep state S3. Module version: ruxone d2a351d, unless a row names another.

| Item | Result |
| --- | --- |
| Sleep with both controllers on | Both switched off before the PC slept |
| Waking switched off, Xbox button of the Xbox One pressed during the sleep | The PC stayed asleep until its clock woke it |
| Waking switched on, Xbox button of the Series S pressed after about 10 s | The PC woke |
| The same twice in a row | Woke both times |
| Waking switched on, Xbox button of the Xbox One pressed (ruxone 50594b7) | The PC woke after 12 s, both controllers connected again |
| Waking switched on, nothing pressed (ruxone 50594b7) | The PC stayed asleep until its clock woke it, after 29 s |
| After each wake | Receiver ready without a replug, both controllers connected again with their names, button map and rumble strength |
| A sleep that is called off, and a real one at once | The receiver was still being reset and not armed, so a controller could not have woken the PC; its clock did. Whether a button was pressed was not recorded. A known limit |
| Power-off with the pairing light blinking, in a port that keeps its power | The light went out |

Not tried: waking by two controllers at once, from other sleep states, on a PC with USB 3, and a long sleep with waking on.

**If a controller does not wake the PC, try another USB port.** A port that charges a phone while the PC is off may not pass the wake on. The wake switches of USB hubs should stay off: with them on, the test laptop woke by itself.

## Session of 2026-12-26, on hardware (in a VM)

ruxone f9952a1, kernel 7.2.11, one `045e:02fe`, an Xbox One and a Series S together. Passed: five replugs of the receiver, switching both controllers off and on ten times, five minutes without a touch, switching idle controllers off. The key tables took 16 to 41 ms. Failed: staying connected without authentication, see [below](#gamepads-that-fail-authentication).

**Headset**, wired, on the Series S, same commit: sound on both sides, clean, also while the controller rumbled and its buttons were pressed; the tester understood their own voice from the microphone; muted, it recorded silence. The first recording was quiet and crackled, as it was spoken too softly; spoken close and loudly it was clear.

**Full versions,** same commit: the status files and `ruxoned` gave the same, firmware 5.23.6.0 on both controllers, hardware 1284.1.1.1 (Xbox One) and 1032.1.1.1 (Series S).

## Xbox One and Series S together on hardware (in a VM)

Run on 2026-12-22 with an Xbox One (`02ea`) and a Series S (`0b12`), both firmware 5.23 and already paired, one `045e:02fe` passed through to an x86_64 Fedora VM (kernel 7.2.11, SELinux off), warm receiver. `ruxoned` was running, without root rights in the later session (13 minutes); input was read from its copies of the gamepads by an SDL 3 program run as the desktop user. The rows marked "2 runs" were done twice in it.

| What | Result |
| --- | --- |
| Connecting | Both associated, authenticated with their own keys, encryption on, an input device, a battery and a Guide light each |
| Input (2 runs) | A on each arrived once, only from the controller it was pressed on |
| Every Xbox One control (1 run) | All buttons, both triggers and both sticks arrived, nothing from the Series S |
| Rumble (2 runs) | An effect for one controller was felt on that one only, both ways |
| Xbox One motors (1 run) | The strong motor alone was felt on the left (the tester first pressed the key for right and corrected it afterwards), the weak one alone on the right |
| One leaves (2 runs) | The Xbox One was switched off through its status file and on again by hand; the Series S never left and its input arrived meanwhile. The same with the roles swapped in an earlier session |
| Unload and load (2 runs) | `rmmod` while both rumbled: both stopped at once, a rumble stop sent to each, both input devices removed. After `insmod` both came back without a button press |
| Receiver replug (2 runs) | Pulled out by hand while both rumbled: both stopped within seconds, both input devices removed. Plugged in again, both came back without a button press |
| Delay of `ruxoned`'s copy (1 run) | Median 0.03 ms, 99 % below 0.04 ms, at most 0.11 ms (948 stick values) |

No kernel warning in any session.

Not covered: pairing the Xbox One, a native host, a real receiver on other kernels.

## Series S controller on hardware (in a VM)

One Series S controller (`045e:0b12`, firmware 5.23), already paired to the receiver, on one `045e:02fe` passed through to a Fedora 45 aarch64 VM (kernel 7.2.11), 2026-12-15, the last two rows 2026-12-18 with a warm receiver; checked with an evdev test tool, a USB capture and the tester's hands. A VM with USB redirection, not a native host; no Wi-Fi monitor.

| Item | Result |
| --- | --- |
| Connect | Associated, authenticated and got an input device without a button press on the receiver |
| Input | Every button, the D-pad, both triggers and both sticks reported under their own name and over the full range, nothing else |
| Rumble | Strong, weak, then both motors felt in that order, each stopping; packets 100/0, 0/100 and 100/100 in the capture |
| Off and on again | A fresh handshake with a new key and a new input device; the old device was removed |
| Off while rumbling | Rumble stop sent before the client was removed; the controller stayed still when switched on again |
| `rmmod` while rumbling | Rumble stop sent, the motors stopped, input device removed, no kernel warning |
| Module loaded again | The controller came back by itself with a new input device |
| Battery | `Discharging`, level `High` on AA batteries, in sysfs and in UPower as a gaming input device; gone when the controller was switched off |
| Guide light | Levels 0 to 47 and the modes were followed: 0 is dark, the lowest levels are dim, 15 and 47 looked the same to the tester; fast blink, slow blink, ramp, solid and off were seen, charging blink looked like slow blink. Input worked while it blinked; back at 20, steady, after switching off and on |
| Status files | State, IDs, firmware 5.23, battery type and serial number read; ruxone-tools' `surface-check.sh`: 110 passed, 0 failed |
| Switched off through `disconnect` | The light went out at once, the controller left 1.1 and 1.6 s after the message, without the forced removal, and stayed off |
| Pairing window opened through `pairing` | The controller, already paired before, paired again with its own pair button: `paired` 1, window closed. The receiver's light blinked while the window was open, also when closed early and when it ended by itself |
| Rumble settings | Test rumble on both grips, left and right trigger alone, both triggers stopped early; strength 30 weaker and 0 nothing; trigger rumble only while a trigger was pulled. `rmmod` during a trigger rumble stopped it |
| Channel moves, pretended load (`test_busy=60`) | Four moves (165, 161, 157, 153, 40): each accepted and followed, no new association, light steady, input afterwards. The controller lay still, so the input gap during a move was not measured |
| Channel surveys while playing | One every 10 s; with the stick moving through four of them the longest gap between reports near a survey was 28 ms, light steady, no new association |
| System power-off | The light went out at once, the controller left 1.6 s after the message, then the VM went down. At a restart nothing was sent and the light began to blink |
| Receiver unplugged while rumbling, then plugged in | The vibration stopped a few seconds after the unplug; input device removed, no oops. After the replug the firmware started from a cold receiver and the controller came back by itself |
| Receiver button, with another radio address set | Opened the pairing window for 60 s; the controller paired with its own pair button (`paired` 1) and A arrived. Switched off through `disconnect` and on again, it connected without pairing (`paired` 0). With no controller pairing, the window ended after 60 s and the receiver's light was steady |
| Another radio address (`radio_address`) | The controller, paired to the receiver's own address, did not connect. Paired with the receiver button it did, with input. Back on the receiver's own address it had to be paired again the same way, then worked |

## Headset sound on hardware

2026-12-23, `045e:02fe` passed through to a Fedora 45 VM, kernel 7.2.11, ruxone of that day, Series S and Xbox One (firmware 5.23) connected together, channel 165. One wired headset with a microphone on the 3.5 mm jack, first of the Series S, then of the Xbox One. The tester listened.

| Item | Result |
| --- | --- |
| Formats | 48 kHz stereo out, 24 kHz mono in, on both controllers |
| Sound out | Left and right on the right side, clean, on both controllers; also through PipeWire 1.6.12 (Series S) |
| Microphone | The tester understood their own recording, on both controllers; muted, it recorded silence (Series S) |
| Volume | Quieter at half the level, confirmed by the headset |
| Mute of the output | **Failed at this commit:** the headset reported itself muted for three seconds and went on playing. The module now sends silence meanwhile; tried again the same day (Series S): silence for the three seconds, then the sound again |
| Both controllers rumbling and sending input while sound played | Sound clean, both rumbled, the button of each arrived; headset on either controller |
| Plug pulled out while sound played | The program ended, the card was gone, the controller stayed connected; a new card and sound after plugging in again |
| Controller switched off while sound played | Card gone; the headset came back with the controller, without touching the plug |
| Module removed while sound played | `rmmod` refused while the card was open; unbound first, it was removed; after loading it again controllers and headset came back by themselves |
| Packets | None dropped or failed, no kernel warning |

Not tried: other headsets, a wireless or USB headset, more than one headset, long playback, a native host.

## Idle controllers

**On hardware** (2026-12-26, f9952a1, one minute, an Xbox One and a Series S): controllers left alone went off after 61 to 62 s. The rest is from an x86_64 Fedora VM (kernel 7.2.11) with a simulated receiver, simulated controllers and one-minute times.

| Case | Result |
| --- | --- |
| Nobody uses a controller | Switched off after one minute. One that joined again got the full time |
| Motors run | It stays on, and goes a minute after they stopped, while the other one had gone long before |
| A program plays on the headset | It stays on, and goes a minute after the sound ended, with the headset still plugged in |
| A silent Chatpad; a wheel with a held button | The first goes, the second stays |
| `idle_timeout` written while controllers are on | 0: nobody goes. Back to 1: they go a minute after the change |
| Values above 1440, negative or no number | Refused when written. As a module option: a warning, and the default of 15 minutes |
| The time changed over and over while receivers come and go and the module is unloaded | No kernel warning |
| Through `ruxoned` | The chosen time reaches the module, and again after the module was loaded anew. Without a choice the module's own time is shown |

## Gamepads that fail authentication

**On hardware (2026-12-26, in the VM, `test_auth_fail=1`, f9952a1) an Xbox One and a Series S did not stay:** in about 75 s the Xbox One left 6 times and the Series S 5 times, and both came back by themselves. In between their input arrived. Whether the controllers end the link themselves is not known. With normal authentication both worked. No third-party controller was tried, and it is not known whether one that needs this pairs with the receiver, or stays. Unit tests with a simulated controller cover errors, an answer as version 1, and silence with and without keep-alives: after the third attempt it has an input device, the first message stops the motors, and input and rumble work. A late success makes it an ordinary controller with the same input device. Instruments that need authentication, and Chatpads and headsets on such a gamepad, stay off.

In an x86_64 Fedora VM with a simulated receiver, a simulated gamepad that never answered got its input device after 12 s. The first message stopped the motors, a button, rumble and the Guide light worked, no further attempt followed, and the input device went when it left. Simulated controllers with `test_auth_fail=1`: three connected with input devices, a Chatpad on one of them stayed off, and without the option all authenticated as before.
