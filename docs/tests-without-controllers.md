# Tests without a real controller

Runs of the ruxone module with controllers that the module or a test program simulates, on a real or a simulated receiver, and the tests of the packages. **None of them shows that a real controller works.** Those results are in [Compatibility](compatibility.md).

## Receiver transport

Kernel module, receiver transport only (no controller yet). Venue: test VM (UTM/QEMU on an Apple Silicon Mac, Fedora 45 aarch64 guest, kernel 7.2.11), receiver passed through over USB redirection; not a native host. Firmware `xone_dongle_02fe.bin` with the SHA-256 the fetcher pins.

| Item | Result |
| --- | --- |
| Bind | Bound interface 0 of `045e:02fe`, the only receiver in the device table then (entry with interface number 0); no other driver bound to the receiver |
| Register read | `FCE_DMA_ADDR` and `MAC_CSR0` read the same values as under ruxone-us (`MAC_CSR0` `0x76623000`) |
| Firmware start, warm receiver | Firmware was running at load: the module stops the MAC, drains and stops IN, resets the MCU to ROM, uploads both segments (6 chunks) and starts it; `FCE_DMA_ADDR` bit 0 set within the first poll after a 0.5 s settle (a pause then, reads every 10 ms now, and a real receiver started that way in all runs from 2026-12-25 on) |
| Firmware start, cold receiver | Passed after a physical unplug: `FCE_DMA_ADDR` `0x00000000`, no warm reset, 6 chunks uploaded, `ready` about 4 s after the start |
| Warm restart | Unload and reload three times in a row without replug: each load restarted the firmware the same way |
| Bulk IN | 4 URBs each on `0x84` and `0x85`, resubmitted on completion; every submitted URB completed by unload (USB capture) |
| MCU command | Numbered `FUN_SET_OP` (`Q_SELECT`) answered "done" on `0x85` on the first try |
| Unload | Clean: no kernel warning or oops, no URB left in flight |
| Detach while loaded | Virtual detach and re-attach through the VM host (not a physical unplug): clean disconnect, then the re-enumerated receiver was bound and started again |
| Missing or damaged firmware | The module stays bound in state `no-firmware`; with the file installed the receiver started without a replug, see [Receiver status files](#receiver-status-files-no-controller) |

## Receiver status files (no controller)

Same venue and receiver, module 0.1.0, 2026-12-15; the files under `/sys/class/ruxone` and their uevents read in the VM, and checked with ruxone-tools' `surface-check.sh`. "Unplug" is a detach of the USB redirection, not a physical one. Not tested: a receiver without power before the start, and a firmware that was started but did not come up.

| Item | Result |
| --- | --- |
| No receiver bound | Class present with `abi`, `features` and `supported_products`; unload clean |
| Firmware file missing | Bound, `no-firmware` with a reason; one log line, however often the file is looked for; `restart` without the file ends in `no-firmware` again |
| File installed, then `restart` | `ready` about 5 s later without a replug; `firmware_sha256` equals the file's digest |
| File installed, no `restart` | Found by itself within 5 s, then `ready` |
| File cut short | `no-firmware`, "firmware file damaged"; `ready` after the right file was back |
| Start made to fail twice (test parameter) | `error` with a reason, then `ready` by itself after the waits of 5 s and 10 s; also at once with `restart` |
| Firmware uploaded on the first attempt, its start left out (changed test build) | `error`, "the firmware did not start"; the next attempt reset the receiver to its ROM first, although it read as cold, and reached `ready` |
| Unsupported `channel` parameter | Bound, `error` with the reason, no further attempts |
| `rmmod` at ten points of a start, unbind and bind four times with readers and `restart` writers running | Each unload took about 1 s at most; `ready` after the last bind; no kernel warning |
| Unplugged during a start and while waiting for the firmware | Device removed; a new one after plugging in, `ready` |
| Channel moves with two simulated controllers | `channel` follows |

## Pairing window and controller status files (no controller)

Same venue and receiver, 2026-12-15, kernel 7.2.11; two simulated controllers (`test_gip=2`), of which the first leaves when told to switch off and joins again, the second ignores it. Nothing here shows a real controller pairing or switching off.

| Item | Result |
| --- | --- |
| `pairing` | `EAGAIN` before `ready`; opened, started anew, closed and run out, `pairing_ends` fitting each time; wrong values refused; 40 quick writes ended in the last one; one uevent per change |
| Controller files | `surface-check.sh`: 0 failures without and with two controllers; `state` was `connecting` right after joining and `connected` in the end, the uevents named what changed |
| Device tree | Input device, battery and Guide light are children of their controller's device, that of its receiver's; UPower still lists both batteries as gaming input devices |
| `disconnect` of the first | Left at once, joined again as a new device, `paired` 0; the second was not affected |
| The same with the pairing window open | Joined again with `paired` 1, and the window closed |
| `disconnect` of the second, written twice | Dropped after about 3 s; the first was not affected |
| `disconnect` of both right after a channel move | The first left and joined again, the second was dropped after about 3 s |
| Unload, unbind and bind, and a virtual unplug while the files were read and written without pause | Devices removed each time, `ready` after the last bind, no kernel warning |

## Serial number and rumble settings (no controller)

Same venue and receiver, 2026-12-15, kernel 7.2.11; two simulated controllers (`test_gip=2`), of which the first tells a serial number and the second refuses. The levels are those the simulated controllers got. Nothing here shows what a motor does or a real controller's serial number.

| Item | Result |
| --- | --- |
| Serial number | First controller `known`, second `none`, both right after encryption was enabled; `serial` readable by root only and absent from the kernel log and the uevents |
| Wrong values | Refused for all four rumble files; `surface-check.sh`: 0 failures |
| `test_rumble` | Both main motors at 50 for about 0.6 s, also over a game's rumble and at any `rumble_strength`; a game's next change ended it |
| `rumble_triggers` | The levels and times asked for; a second write replaced the first, `0 0` stopped; a game's main motors went on |
| `rumble_strength` while a game's rumble played | Followed at once: 100 and 49 became 30 and 15, 0 and 0, 1 and 1 at 1 % |
| `trigger_rumble` | With one trigger half and one fully pulled the trigger motors got half and all of the stronger main motor's level; turned off and on while the rumble played |
| About 2800 changes by a game and both files in 2 s | No failed packet, the last state was a stop |
| Controller switched off, and module unloaded, with the trigger motors running | Rumble stop sent first, no kernel warning |

## Suspend (no controller)

Same venue, receiver and kernel, with the suspend test modes of the kernel (`/sys/power/pm_test`): the devices are suspended and resumed, but the VM does not sleep. Simulated controllers as for the power-off below. The receiver shows no remote wakeup behind this VM's USB redirection, so it was armed with `test_wake=1`. A real PC: [Sleep and waking a real PC](compatibility.md#sleep-and-waking-a-real-pc-on-hardware).

| Item | Result |
| --- | --- |
| Suspend and hibernation up to the devices | Both controllers switched off (the second dropped after 3 s), the driver unbound and bound again, `ready` about 4 s after the resume, both controllers connected again |
| The same with the receiver armed | Every command answered by the firmware; the receiver came back the same way |
| Called off before the devices' turn | Not armed: the receiver went on beaconing and a controller connected at once. Armed: the receiver was reset and `ready` after about 6 s |
| Suspend at six moments during and right after a start | `ready` again each time, no kernel warning |

## Radio, pairing and clients (no controller)

Same venue and receiver, warm receiver (firmware restarted through the ROM reset path). Evidence here comes from the receiver itself: MCU answers, register readbacks and counters. None of it shows a frame on air or a controller.

| Item | Result |
| --- | --- |
| Radio init | 38 MCU commands with the channel survey, 37 with a fixed channel, each answered "done" on the first try (0 retries, 0 timeouts; slowest about 40 to 55 ms, during the channel commands); about 2.5 s with the survey and 1.5 s with a fixed channel |
| Channel choice | Survey: channel 165 kept (0 % busy), alternates 157, 161, 153. `channel=165`: fixed, three loads in a row |
| Readbacks after init | MAC address and BSSID registers equal the receiver address; `BEACON_TIME_CFG` `0x001f0640`; `MAC_SYS_CTRL` `0xc`; RX filter normal; beacon slot offsets as written |
| Beacon counter | `TX_STA_CNT0` bits 31:16 (rt2800 layout, assumed for this chip): 10 to 11 per about 1.1 s after init, 735 in 75 s, 0 failed transmissions except 2 in each run that sent association responses to the test address (no such station); 0 in 1024 ms after the beacon timer is stopped at unload. The TSF timer advanced in step. This suggests the MAC queues a beacon every 102.4 ms; it does not prove one on air |
| Pairing and clients (`test_events=1`) | A queued button press opened pairing for 60 s and it closed after 60 s; a queued association got client 1 and an answered `ADD_CLIENT`; a repeated association removed and added it again; a disassociation removed it; all MCU commands answered |
| IN error recovery (`test_in_error`) | `-71` (protocol): every IN URB parked and resubmitted, reading continued, unload clean. `-32` (stall): halt cleared once per endpoint, then the same |
| Unload | Clean in every run: no kernel warning, no URB in flight |

## GIP handshake and authentication (no controller)

Same venue, receiver and kernel. These runs check the module's own code paths; the controller side is simulated in the module, so nothing here shows a controller's behaviour or encrypted traffic on air.

| Item | Result |
| --- | --- |
| Crypto self-test | Passed at every load (SHA-256, HMAC-SHA256, the PRF, ECDH P-256 with a fixed key and an invalid point refused, a full exchange with fixed randoms against values recorded from the userspace driver's tests), 12 to 21 ms |
| Handshake and authentication (`test_gip=1`) | Simulated controller at a test address: announce, identify reply of 291 bytes in 122-byte chunks, power and LED, status, authentication with the host key in chunks; both sides derived the same key, the key was installed with answered MCU commands, the encryption request enabled encryption; about 80 ms. In the USB capture every host GIP frame went to the receiver as MCU command 0 with the header layout of a Windows USB capture |
| With `test_events=1` too, and two loads in a row | Same result each time; the test clients got separate slots and were removed |

## Input device and rumble (no controller)

Same venue, receiver and kernel. The gamepad is the module's simulated controller (`test_gip=1`), identified as a Series S (`045e:0b12`, firmware 5.23); its input reports are the Series S layouts of the shared protocol fixtures. Nothing here shows a real controller's buttons, axes or motors.

| Item | Result |
| --- | --- |
| Input device | `Microsoft Xbox Controller`, bus `BUS_VIRTUAL`, `045e:0b12` version `0x0517`, registered after authentication; keys A, B, X, Y, bumpers, View, Menu, Guide, stick clicks and Share (`KEY_RECORD`); sticks −32768..32767 (fuzz 16, flat 128), triggers 0..1023, D-pad as `ABS_HAT0X`/`ABS_HAT0Y`; `FF_RUMBLE` with 16 effects (read with an evdev test tool in the guest) |
| Input reports | Ten reports (A, every button, both D-pad diagonals, both triggers full, both sticks in opposite corners, Share, rest, Guide down and up) gave the expected evdev events, frame by frame |
| Rumble | Strong, then weak on top, then each stopped through evdev: the module sent the rumble packets for left 100 right 0, left 100 right 50, left 0 right 50 and left 0 right 0 to the receiver as MCU command 0 (USB capture), each with xone's motor mask, duration, delay and repeat |
| Removal | The input device went away when the simulated controller left, and at unload while it was connected; unload clean, no kernel warning |

## Two controllers, leave and join again, unload (no controller)

Same venue, receiver and kernel; two simulated controllers (`test_gip=2`, both identified as Series S, in clients 1 and 2), checked with the evdev test tool and a USB capture.

| Item | Result |
| --- | --- |
| Independent input and rumble | Each input device (`client1`, `client2` in phys) got its own script only when its own rumble played; the other device reported nothing meanwhile; rumble packets went only to the client whose device played them |
| Leave with the motors running | The first controller left at a rumble that ran its motors: the module sent it a rumble stop (left 0 right 0, USB capture) before removing the client and its input device |
| Join again | The same controller joined again: client 1 again, a fresh handshake and authentication (keys agree), a new input device, script and rumble as before |
| Unload with both connected | A rumble stop to each client (USB capture), both input devices removed, the radio stopped, no IN URB left, no kernel warning; three loads and unloads in a row the same |
| Virtual unplug with both connected | The VM's USB detach while both were connected: the rumble stops failed with `ENODEV` (receiver gone), both input devices removed, no kernel warning; after the re-attach the module bound again from the warm receiver and both controllers connected again. Not a physical unplug |
| Unload with the motors running | A controller's device played both motors without end; at unload it got the rumble stop (USB capture) and its device went away |

## Battery (no controller)

Same venue, receiver and kernel; two simulated controllers (`test_gip=2`), which report a standard battery at level high and, at the end of their input script, a rechargeable one at level normal, charging. Nothing here shows a real controller's battery.

| Item | Result |
| --- | --- |
| Battery device | `ruxone-rx0gip1-battery` and `ruxone-rx0gip2-battery`, type Battery, scope Device: Discharging, High, health Good, present, from the first STATUS message before authentication |
| Change | The first controller's battery went to Charging, Normal with a `change` uevent; the second one's stayed as it was |
| Leave and join again | The battery went away with the input device and came back with the first values |
| UPower 1.91.5 | Both listed as gaming input devices with their level, the change followed, gone after the controllers left |
| Unload | Three loads and unloads in a row, and one unload while sysfs was read in a loop: batteries removed, no kernel warning |
| Virtual unplug, and unbind and bind through sysfs | Batteries removed; after the receiver was bound again both came back under the same names |

## Guide light (no controller)

Same venue, receiver and kernel; two simulated controllers (`test_gip=2`), which log every LED message they get. Nothing here shows a real controller's light.

| Item | Result |
| --- | --- |
| LED device | `ruxone-rx0gip1:white:status` and `ruxone-rx0gip2:white:status`, maximum 47, at brightness 20 and mode `solid` after connecting |
| Brightness and modes | Every brightness and mode written to the first LED reached its controller with the right values and read back the same; unknown modes refused; the second controller got nothing |
| Many changes | 200 quick brightness writes became 2 messages, the last one right; a `timer` trigger at 5 ms on and off became 24 messages in 2 s; writing a mode ended the trigger, also while the trigger's delays were being written (1500 of 1500 times) |
| Leave and join again | The LED went away with the input device and came back at 20, `solid` |
| Unload | 35 loads and unloads in three runs while LED triggers and modes were written without pause: no kernel warning. Before the module closed the LED's sysfs writes first, the same test crashed the VM |
| Virtual unplug | The VM's USB detach during the same writes: LEDs removed, both back under the same names after the re-attach, no kernel warning |

## System power-off (no controller)

Same venue, receiver and kernel; the VM itself was shut down with the module loaded, its serial console recorded. Of the two simulated controllers (`test_gip=2`) the first leaves when told to switch off, the second ignores it. Nothing here shows a real controller switching off.

| Item | Result |
| --- | --- |
| Power-off and halt | Both controllers got the power-off message; the first left at once, the second was dropped after 3 s; their devices were removed, the radio stopped, then the VM went down |
| Power-off without controllers | Radio stopped, no delay |
| Restart | No power-off message, no delay |
| Power-off during the handshake | Both got the message while they were authenticating; no further handshake step and no input device after it |
| Receiver detached while the controllers switched off | The module unbound and the shutdown went on at once, no kernel warning |

## Channel moves (no controller)

Same venue, receiver and kernel; two simulated controllers (`test_gip=2`), which found no network on any channel in these runs and accept every move, and a pretended load (`test_busy=60`). The commands and times are the real receiver's. Nothing here shows a real controller following, or a move caused by real interference.

| Case | Result |
| --- | --- |
| Five moves in 170 s | 165, 153, 157, 161, 36, 40: each after three busy samples and at least 30 s after the one before; notices, timed switch and the second switch answered "done", 0 retries; 1665 beacons counted in 170.5 s (one per 102.4 ms), so none was missing |
| Guide lights written all the time during a move | Sent until about 40 ms before the switch and again after the second command, none in between |
| `rmmod` and device removal right after the notices | Clean, receiver unbound on the old channel |
| System power-off right after the notices | Power-off messages sent, the move finished, then the radio stopped and the VM went down |
| Measured load, quiet channel | No move in three loads of 45 s |
| `channel=48` with the pretended load | No survey, no move |

## Advertised alternates (no controller)

Same venue and simulated controllers, but the second one finds three networks on every channel it is asked about. The beacon writes were read from a USB capture; no Wi-Fi monitor saw the beacon.

| Case | Result |
| --- | --- |
| Quiet channel, 150 s | A survey about every 10 s, each quiet channel in turn; the alternates changed twice (157, 161, 153 to 157, 153, 36 to 157, 153, 48), each time right after an answer; stayed on 165; 1472 beacons counted in 150.7 s, so none was missing |
| Pretended load (`test_busy=60`), 100 s | A survey at every reading, the alternates changed 7 times between the moves; three moves, each to the first advertised channel found empty, followed by both; 981 beacons in 100.4 s; 0 MCU retries |

## Several receivers (no controller)

Simulated receivers in the same VM (kernel 7.2.11, aarch64): the kernel's USB/IP host controller with a program as the device that answers register reads, the firmware upload and the MCU commands as far as the module needs, with two simulated controllers on each unless noted. Where noted, the real `045e:02fe` ran beside them. **Two real receivers at once are hardware-unverified.**

| Case | Result |
| --- | --- |
| Four started at the same time, one controller each; again with the real one as the fifth | All ready on different channels, each beacon with its own address, every controller authenticated; unload clean, beacons stopped |
| One of three unplugged with its controllers connected, then plugged in again; also beside the real one | The others kept their state, controllers and input devices, and rumble tests still reached them; the returned one took its old number and a free channel |
| One whose firmware does not start and one that answers no MCU command, beside two good ones | `error` with the reason for those two, the others `ready`; all ready after `restart` once they worked |
| Pairing window on one through its file, on the other through its button | Each beacon showed only its own window; closing one left the other open |
| Pretended load on three (`test_busy=60`), 150 s | 14 and 15 moves in two runs, never two on one channel; nobody advertised another's channel within 12 s after the last move |
| `radio_address` for one of two | That address in its registers and beacon, the other's unchanged; no address in the kernel log; the parameter file is readable by root only. The other's address given on purpose: warning. Seven kinds of wrong entries: `error` with the reason, no address in the log |
| Suspend called off after the notice, three and the real one, with and without arming the wake | All controllers off, then every receiver ready again on its own channel |
| Seven unloads during the start or the first seconds, 16 unplugs in quick succession, all pulled at once | Clean, numbers given again from 0 |

## Controller models, eight at once (no controller)

Same venue and receiver, 2026-12-16, kernel 7.2.11; eight simulated controllers that join at the same time: `test_gip=8 test_pads=one,elite,elite2-fw4,elite2-fw5.7,elite2,adaptive,series-s,series-s`. Their reports have the layouts that xone and xpad read; for the Elite and Adaptive Controllers no recording of a real one was available. For slots 3 to 8 only the association response goes on air. Nothing here shows a real controller of these models, or that the receiver serves more than two real ones.

| Case | Result |
| --- | --- |
| Join together | All eight authenticated, each with its own input device, product ID and version |
| Capabilities | Four paddles and the profile axis on the Elite models, the profile axis on the Adaptive Controller, Share on the Series S, none of these on the Xbox One. The Elite and Adaptive identify replies are made up, so a real one may list more |
| Each one's input script, one controller after another | All buttons, then each paddle by its own code and each other profile, on that controller's device only. A paddle that the Elite Series 1 has mapped onto a button is that button only. With another profile the Elite Series 2 paddles are released; the Elite Series 1 keeps reporting them |
| All eight send their scripts together, started 10 ms apart | Every script complete, each on its own device |
| Rumble test on each | Reached that controller only |
| The first leaves with its motors running and joins again | Same model again; the other seven kept their input devices |
| Pretended load (`test_busy=60`), 100 s | Two channel moves, all eight followed both |
| Unload | About 1.5 s, all input devices gone, no kernel warning |

With the handshakes of four or more simulated controllers on air the receiver stopped answering MCU commands until the module was loaded again; with three, or with over 1500 LED messages to two, it did not. Whether four real controllers that all vanish at once do the same is not known.

## Accessories plugged into a controller (no hardware)

Same venue and receiver, 2026-12-16, kernel 7.2.11; `test_gip=4 test_pads=one+headset,series-s+chatpad,elite2+headset,series-s`. What a Chatpad and a headset do is below. The simulated ones send made-up announces and class names from xone; no real one was tried with this module.

| Case | Result |
| --- | --- |
| Plugged in while the controller connects | Each recognised as headset or Chatpad, on its own controller; nothing on the one without |
| Unplugged and plugged in again later, over the encrypted link | Detached, then recognised again |
| Controller leaves with a headset plugged in and joins again | Headset recognised again |
| Unload with three plugged in | No kernel warning |

## Chatpad (no hardware)

Same venue and receiver, 2026-12-16, kernel 7.2.11; `test_gip=2 test_pads=series-s+chatpad,one+headset`. The simulated Chatpad describes a plain boot keyboard; a real one's descriptor and keys were never seen with this module.

Since then a Chatpad types only once it is [switched on for its controller](../README.md#chatpad), so repeat this with that.

| Item | Result |
| --- | --- |
| Keyboard | A HID keyboard and a Guide button device, both "Microsoft Xbox Chatpad", below the controller, registered after the link was encrypted |
| Typing | Shift+A and the Guide button arrived, each pressed and released |
| A key and an unplug in unprotected frames, sent before each key | No effect |
| Unplugged with a key held | Key released, both devices gone; new ones after plugging in again |
| Controller switched off; module unloaded with the keyboard there | Keyboard gone, no kernel warning |

## Headset sound (no hardware)

Same venue and receiver, 2026-12-16, kernel 7.2.11; `test_gip=4 test_pads=one+headset,series-s+headset,one+headset,headset`: three on a controller's jack, the fourth paired itself. The simulated headsets list the formats and volume of a wired headset seen with the userspace driver, and their microphone returns what they are sent. For a real one see [Headset sound](compatibility.md#headset-sound-on-hardware). The frames for the first two slots went on air, to nobody.

| Item | Result |
| --- | --- |
| Cards | One per headset below its controller's device; two in 48 kHz stereo, the other two in 24 kHz mono, as the receiver carries only two in stereo |
| Played and recorded on all four at once | Every sample recorded as played; also with periods of odd sizes |
| On air | No packet dropped or failed with two stereo streams; the receiver went on answering |
| Recording while the headset sends nothing | Silence, no error |
| Volume and mute | Set through the mixer, reported back by the headset; a hundred changes in a row ended at the last one |
| Unplugged, or controller gone, while playing and recording | Both programs ended with an error; a new card after plugging in or joining again |
| Receiver unbound while all played | Done in under 2 s, all cards gone, the module could be removed, no kernel warning |

## Key tables at the start (no hardware)

A simulated receiver in an x86_64 Fedora VM (kernel 7.2.11), whose key memory held random values before every start. With a real receiver clearing them took 16 to 41 ms, and five replugs passed ([session of 2026-12-26](compatibility.md#session-of-2026-12-26-on-hardware-in-a-vm)). Whether the fault goes away there is not known.

| Case | Result |
| --- | --- |
| Cold start, module loaded again, started again after an error, five replugs, and a sleep that was called off with the receiver already prepared for waking the PC | Every slot's attributes, IVs and keys and the shared keys were zero before the beacon started. Two simulated controllers authenticated |
| A write to the tables gets no answer | The start fails, no beacon; the next attempt clears all of them and succeeds |
| All starts together | The attributes were never read back: reading them right after a cold start once made a receiver leave the bus |

## Receiver start (no hardware)

A simulated receiver in the same VM whose firmware ran 0.7 s after its start, and a simulated controller that asked to join every 0.2 s from the first beacon on; cold start, module loaded again, and a replug. **No warm reboot of a PC was tried, which is where the fault was seen with xone.**

| Case | Result |
| --- | --- |
| USB traffic while the firmware starts | Never more than 12 ms without any; 0.5 s before the change |
| When the controller was answered | 1.2 s after the first beacon, all earlier requests got no answer |
| Unplugged while the firmware starts | The receiver was gone from the system within 0.1 s; a new plug started normally |

## Wireless headsets that fail authentication (no hardware)

**Hardware-unverified:** no such headset was tried, so it is not known whether one plays without authentication, or stops sending its microphone when muted. Unit tests with a simulated headset paired to the receiver: every handshake fails, it starts to play in the clear after the third, its microphone is muted and its samples are dropped, also when a program or the headset turns it on. It waits until the last handshake has stood still for 3 s, and one that still succeeds then has its microphone. Two of the four models that need authentication were tried and are refused.

In an x86_64 Fedora VM (kernel 7.2.11) with a simulated receiver, a simulated headset that never answered got its sound card 12 s after it joined. The card played and could not record, and had no microphone controls. The headset was told that its microphone is off when the card came and again after a volume change; everything it got was in the clear, and none of its samples were counted. One that kept its microphone on whatever it was told heard this at most three times. A model that needs authentication stayed silent and was shown as failed. The card went when the headset left.

## Full versions of a controller (no hardware)

In an x86_64 Fedora VM (kernel 7.2.11) with a simulated receiver, a simulated controller's status files showed firmware 5.23.6.0 and hardware 5.1.7.0, and `ruxoned` showed the same on D-Bus. For real ones see [Compatibility](compatibility.md#session-of-2026-12-26-on-hardware-in-a-vm).

## Receive buffers without memory (no hardware)

In an x86_64 Fedora VM (kernel 7.2.11) with a simulated receiver, on 2026-12-24, with a test build of the module whose buffer allocation fails: the state was `error` with "out of memory", the module could be unloaded in that state, and once the allocation worked a later try became `ready`. **A PC that is really short of memory was not tried.**

## A receiver without beacons (no hardware)

In an x86_64 Fedora VM (kernel 7.2.11) with a simulated `045e:02fe`, on 2026-12-24. **Not tried with a real receiver:** the state was seen on one once, and only unplugging helped there, so it is not known whether the port reset does.

| Simulated receiver | Result |
| --- | --- |
| Sends beacons | One start, no port reset, a controller joins |
| No beacons until its port is reset | `starting`, one port reset, second start `ready`, a controller joins, no error shown |
| Never any beacons | One port reset, second start `ready` with a warning in `state_detail` and the log; it goes when a controller joins and does not come back. Unbound and bound again within ten minutes: no second reset. No warning after a replug |
| Never any beacons, as `045e:02f9` | A warning in the log, `ready`, no port reset |
| Unloaded or unplugged in the middle of it | Done within 2.2 s, no kernel warning |

## Silent controllers (no hardware)

The same VM with a simulated receiver and simulated controllers. **No real controller stayed silent yet.** That automatic channel moves work again once a silent one is gone was not tried.

| Case | Result |
| --- | --- |
| Says nothing after it joined | Removed after 30 s, also as the last one. The light goes off only with the last one |
| Says one thing after 28.5 s and never authenticates | It stays (watched for 70 s) |
| Another one joins right after the removal | It gets another slot. After a second the old slot is used again |
| The receiver reports the removed one as lost, and its frames arrive in a slot that is now someone else's | Nobody is removed. The frames do not count for the new one, which goes after its own 30 s |
| Module unloaded with a silent controller | No kernel warning |
| Simulated guitar and drums without authentication, and a gamepad | All stay (watched for 40 s) |

## Receiver models (no hardware)

The module binds `045e:02fe`, `02e6`, `02f9` and `091e` and loads `xone_dongle_<pid>.bin` for each. xone treats the four alike apart from the firmware, so everything else here is what the `02fe` needs; nobody has tried this module on one of the other three. That they too have their endpoints on interface 0 is an assumption. Checked on 2026-12-16 with one simulated receiver per product ID in the same VM and made-up firmware files with the segment sizes of the real ones, which the simulation does not run.

| Case | Result |
| --- | --- |
| Module information | Device table with the four products, interface 0 only, and the four firmware files |
| All four at once | Each loaded its own file (name and SHA-256 in the status files), `ready`, with a simulated controller each |
| The file of one missing | That one `no-firmware` and naming its own file, the others `ready`; `ready` by itself once the file was there |
| Another product ID added through `new_id` | Refused with a message |

The userspace driver ruxone-us documents what the `045e:02fe` receiver, an Xbox One and a Series S did under its libusb driver in its own `docs/compatibility.md`; those results guide this module but do not count as its evidence.

## Rock Band 4

All three instruments are **hardware-unverified** on every receiver. Synthetic tests cover identification, session startup, input codes, capability lists and short reports. The PDP Jaguar uses the regular handshake. The Mad Catz Stratocaster and drum kit use unencrypted input without authentication, as in xone. They have no serial number available to the driver. Automatic channel moves pause while either is ready.

To check a physical instrument, pair it, select its named device in `evtest` and check Menu, View, Guide and the D-pad. Verify presses and releases, including simultaneous inputs. Reconnect and repeat. No instrument should advertise force feedback.

- On both guitars, check the strum bar on the vertical hat, both rows of five frets on `BTN_TRIGGER_HAPPY1` through `10`, whammy on `ABS_Y` and tilt on `ABS_Z`. The Stratocaster pickup slider uses `ABS_X`.
- On the drums, check A/B/X/Y, both pedals on `BTN_TRIGGER_HAPPY1` and `2`, the red, yellow, blue and green pads on `3` through `6`, and the yellow, blue and green cymbals on `7` through `9`.

## Arcade sticks and racing wheels

Both are **hardware-unverified** on every receiver. Requests, report layouts and input codes follow the proposed `xbox_gip` series. No source shows a stick or wheel that connects to Microsoft's receiver: those known use a cable or their own USB receiver, which this module does not serve. Wheels have **no force feedback**, so there is no force to stop when a wheel leaves or the module is unloaded. The dial and the plus, minus and enter keys of a Logitech TrueForce wheel are not read.

Checked on 2026-12-22 on Fedora in a VM, kernel 7.2.11, with a simulated receiver and `test_gip=3 test_pads=stick,wheel,series-s`. **No real stick, wheel or receiver was used**, and the simulated ones have the same source for their layouts as the driver.

| Case | Result |
| --- | --- |
| Names and input devices | `Xbox Arcade Stick` and `Xbox Racing Wheel` with one input device and one battery each |
| Stick | Eleven keys, the lever as D-pad and as analogue axes, two buttons held at once |
| Wheel | Nine keys, steering, pedals, clutch, handbrake, gear and D-pad, a button held |
| Force feedback and Guide light | On the Series S beside them only; a rumble test sent the stick and wheel nothing |
| Stick switched off and on again, receiver replugged | The input device went and a new one came |
| Module unloaded with all connected, then loaded three times and unloaded at different moments | No input device left, no kernel warning |

Only unit tests cover a stick that answers late, or never, and a TrueForce or T128X wheel.

To check a physical one, pair it and select it in `evtest`.

- Stick: the lever as D-pad (`ABS_HAT0X`, `ABS_HAT0Y`; an analogue one also as `ABS_X`, `ABS_Y`), every button, and several at once.
- Wheel: steering on `ABS_WHEEL`, pedals on `ABS_GAS` and `ABS_BRAKE`, clutch, handbrake and gear on the axis codes 11, 12 and 13 (they have no name in released kernels; reverse is -1), paddles on `BTN_TL` and `BTN_TR`. Unplug the pedals while one is pressed.
- Both: switch it off and on again. Neither should advertise force feedback.

## Packaging in a VM (simulated receiver)

Checked on 2026-12-23 in x86-64 VMs with a simulated receiver that is there from the start of the system. **No real receiver was used.** The installer was changed once more afterwards, so that a failed update keeps the installed version; that was checked in a Fedora 45 container.

| Item | Result |
| --- | --- |
| Source install on Fedora 45 (7.2.11), restart | ruxone loads by itself and has the receiver before `mt76x2u`, also after a replug with both loaded and when `mt76x2u` is loaded first (that loads ruxone before it) |
| Kernel update to 7.3.10 | DKMS built the module during the update; receiver ready after the restart |
| Beside a source install of ruxone-us | ruxone-us steps back, also after a restart |
| Removal while loaded | Unloaded, nothing left; ruxone-us then takes the receiver |
| A `rustc` that does not fit the kernel | The installer stops with a message and changes nothing |
| Arch package on a clean system (7.3.9) with the firmware package from the AUR | Built, receiver ready after the restart, removed without leftovers |

Not tested: Secure Boot, a real PC.
