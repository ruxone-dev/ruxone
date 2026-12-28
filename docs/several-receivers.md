# Several receivers

Every receiver you plug in works on its own, with its own controllers and status files. With the default `channel=0` they keep to different radio channels as long as there is a quiet one. So far this was tested with simulated receivers only, not with two real ones.

Some counterfeit receivers share one radio address. Two of them in range disturb each other: controllers may connect to the wrong one or drop out. The module warns in the kernel log when a receiver has an address known to be shared, or the same one as another receiver. To give one its own address, set `radio_address` to its USB port and a new address. For an installed ruxone, put this in a file in `/etc/modprobe.d`, make it readable by root only (`sudo chmod 600`) and restart:

```text
options ruxone radio_address=3-1.2=62:45:bd:xx:xx:xx
```

For a development build, give the same setting to `insmod`: `sudo insmod module/ruxone.ko radio_address=…`.

The port is the name in `/sys/bus/usb/devices` and in the module's log lines (`ruxone 3-1.2:1.0: ...`). Replace each `xx` with a hexadecimal byte of your choice; controllers only connect to addresses from `62:45:b0` to `62:45:bf`. Separate several entries with commas. Nothing is written to the receiver: without the setting it has its own address again.

**Controllers must be paired again** after each change, because they remember the receiver by its address. This was tried with one genuine receiver and a Series S, not with a counterfeit one. Only use this if you need it. The module keeps the address out of the kernel log, but `sudo` may write the whole command to the system log.
