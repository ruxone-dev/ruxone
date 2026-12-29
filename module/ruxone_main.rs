// SPDX-License-Identifier: GPL-2.0-or-later
//! ruxone: kernel module for the Xbox Wireless receivers `045e:02fe`,
//! `02e6`, `02f9` and `091e`.
//!
//! Receiver transport: bind interface 0, start Microsoft's firmware (cold
//! upload, or a warm reset to ROM and a full upload), keep both bulk IN
//! endpoints reading (recovering them after errors), initialise the radio
//! with the beacon, and answer the pair button, pair requests,
//! association requests and client losses. On top of it the GIP layer
//! (`gip`, `auth`): per associated controller the GIP handshake and
//! authentication, then its link key installed in the receiver and
//! encryption enabled when the controller asks. On top of that the gamepad
//! driver (`gamepad`, `battery`, `light`): an input device per authenticated
//! gamepad, its reports as input events, force-feedback rumble as GIP
//! rumble packets, a power supply device with its battery level, and an
//! LED device for its Guide light; a Chatpad plugged into it gets a
//! keyboard (`chatpad`), and a headset, plugged in or paired itself, a sound
//! card (`headset`). When the system powers off, the
//! controllers are switched off (`power`). When the channel stays busy, the
//! receiver and its controllers move to another one (`channel`). The
//! state of the receiver and its controllers is readable in
//! `/sys/class/ruxone` (`status`), where pairing can be opened and a
//! controller switched off; a start that fails is tried again. Rust
//! owns the protocol and state (`fw`, `mcu`, `loader`, `radio`, `event`,
//! `client`, `channel`, `gip`, `auth`, `gamepad`, `chatpad`, `headset`, `battery`, `light`,
//! `power`, `status` and the
//! completion policy here); the C shim (`ruxone_shim.c`, `ruxone_input.c`,
//! `ruxone_battery.c`, `ruxone_led.c`, `ruxone_receiver.c`, `ruxone_controller.c`,
//! `ruxone_notify.c`, `ruxone_hid.c`, `ruxone_sound.c`) carries the kernel interfaces the kernel's Rust API
//! does not offer yet, and `ruxone_crypto.c` the kernel crypto (SHA-256,
//! HMAC, ECDH P-256).

use core::{
    cell::UnsafeCell,
    ffi::{c_char, c_void},
    mem::ManuallyDrop,
    pin::Pin,
    ptr::NonNull,
};
use kernel::{
    device::{self, Core},
    firmware::Firmware,
    prelude::*,
    sync::{
        aref::ARef,
        atomic::{Acquire, Atomic, Relaxed, Release},
    },
    time::{delay::fsleep, Delta},
    usb,
};

mod address;
mod auth;
mod battery;
mod channel;
mod chatpad;
mod client;
mod closing;
mod event;
mod fw;
mod gamepad;
mod gip;
mod headset;
mod idle;
mod light;
mod loader;
mod loopback;
mod mcu;
mod power;
mod radio;
mod status;

use auth::{Crypto, SessionKey};
use battery::{Battery, Kind};
use client::{Outcome, Session};
use closing::{Closing, Going, Notice, Stay, RESET_RETRY_MS};
use event::{Event, MAX_CLIENTS};
use gamepad::{Capabilities, DeviceClass, Gamepad, Motors, RumbleFiles, RumblePoll, RumbleTimer};
use gip::{Announce, DeviceId, Events, Note, Request, Start, Transport};
use headset::{Format, Headset, Levels, Room, Volume, Want};
use idle::{Controls, Idle, IdlePoll};
use light::{Light, LightPoll, LightTimer};
use loader::{Io, LoadError};
use loopback::{Leave, Loopback, Model};
use power::{PowerOff, PowerPoll};
use radio::{ChannelMode, Mt, RadioError};
use status::{ControllerStatus, Failure, Retry, SerialState, State as Phase};

const EP_OUT: u8 = 0x04;
const EP_IN_WLAN: u8 = 0x84;
const EP_IN_CMD: u8 = 0x85;
const LEN_WLAN: u32 = 0x8400;
const LEN_CMD: u32 = 0x0654;
const URBS_PER_EP: u32 = 4;
const TIMEOUT_MS: u32 = 1000;

const REQ_DEV_MODE: u8 = 0x01;
const REQ_WRITE: u8 = 0x06;
const REQ_READ: u8 = 0x07;
const REQ_CFG_WRITE: u8 = 0x46;
const REQ_CFG_READ: u8 = 0x47;

/// Lets [`limited!`] write ten messages in 5 s, like the kernel's
/// `dev_info_ratelimited()`.
struct LogLimit {
    since: Atomic<u64>,
    count: Atomic<u32>,
}

impl LogLimit {
    const fn new() -> Self {
        Self {
            since: Atomic::new(0),
            count: Atomic::new(0),
        }
    }

    /// Two at the same time can count wrong, which does no harm.
    fn allow(&self) -> bool {
        let now = now_ms();
        if now.saturating_sub(self.since.load(Relaxed)) >= 5000 {
            self.since.store(now, Relaxed);
            self.count.store(0, Relaxed);
        }
        self.count.fetch_add(1, Relaxed) < 10
    }
}

/// A log message that something on the radio can cause: anybody nearby could
/// fill the log.
macro_rules! limited {
    ($log:expr) => {{
        static LIMIT: LogLimit = LogLimit::new();
        if LIMIT.allow() {
            $log
        }
    }};
}

/// Time the warm path keeps both IN endpoints reading after stopping the MAC.
const DRAIN_MS: i64 = 100;
/// Tries of the first register read (a first control transfer can fail in a VM).
const FIRST_READ_TRIES: u32 = 3;
/// Tries of a confirmed MCU command; each waits up to `ANSWER_MS`.
const MCU_TRIES: u32 = 3;
/// Tries in a row without an answer before a receiver in use is reset.
const MCU_SILENT: u32 = 2 * MCU_TRIES;
const ANSWER_MS: u64 = 1000;
/// Errors in a row on one IN endpoint after which recovery slows to ~1 s.
const FAST_ERRORS: u32 = 50;
/// Events handled per run of the event work.
const EVENTS_PER_RUN: u32 = 64;
/// Time over which the beacon counter is sampled at bind (10 beacon intervals).
/// Association requests get no answer meanwhile, and that has to last a second:
/// xone found that a controller answered right after the first beacon stays
/// silent and joins again only 7 to 8 s later.
const BEACON_SAMPLE_MS: i64 = 1024;
const _: () = assert!(BEACON_SAMPLE_MS >= 1000);

// URB status classes and return bits from `ruxone_shim.h`.
const RX_OK: u32 = 0;
const RX_GONE: u32 = 1;
const RX_FATAL: u32 = 2;
const RX_RESUBMIT: u32 = 0x1;
const RX_PARK: u32 = 0x2;
const RX_SLOW: u32 = 0x4;
const EVENT_LEN: usize = event::RECORD_LEN;
/// Event record and data body (`RUXONE_RECORD_MAX`).
const RECORD_MAX: usize = EVENT_LEN + event::MAX_BODY;
/// Largest transfer reassembled from one controller (the certificate is
/// 778 bytes, the largest identify reply seen 291).
const GIP_CHUNK_BUFFER: usize = 4096;
/// Most simulated controllers (`test_gip`): as many as Microsoft documents
/// for one receiver.
const TEST_PADS: usize = 8;
/// Locally administered address of the first `test_gip` client; the others
/// count up from it.
const TEST_GIP_ADDRESS: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
/// After the association response no frame for a simulated controller in a
/// higher slot goes on air. Nobody acknowledges them there, and with the
/// handshakes of four such controllers on air the receiver stopped answering
/// MCU commands for good (seen on hardware; three were fine).
const TEST_ON_AIR: u8 = 2;
/// Time for the rumble stops of an unbind to leave the radio before it
/// is stopped.
const STOP_AIR_MS: i64 = 50;
/// Flag in `Shared::radio_address`.
const RADIO_ADDRESS_KNOWN: u64 = 1 << 48;
/// Time `test_in_error` gives the IN recovery before the event work starts.
const RECOVERY_WAIT_MS: u64 = 3000;

/// Opaque C `struct ruxone_shim`.
#[repr(C)]
struct RawShim {
    _private: [u8; 0],
}

/// Opaque C `struct ruxone_input`.
#[repr(C)]
struct RawInput {
    _private: [u8; 0],
}

/// Opaque C `struct ruxone_controller`.
#[repr(C)]
struct RawController {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn ruxone_controller_new(
        shim: *mut RawShim,
        client: u8,
        paired: bool,
        out: *mut *mut RawController,
    ) -> i32;
    fn ruxone_controller_update(controller: *mut RawController, status: *const ControllerStatus);
    fn ruxone_controller_set_serial(controller: *mut RawController, serial: *const u8, len: u32);
    fn ruxone_controller_take_rumble(controller: *mut RawController, rumble: *mut RumbleFiles);
    fn ruxone_controller_chatpad(controller: *mut RawController) -> bool;
    fn ruxone_controller_take_disconnect(controller: *mut RawController) -> bool;
    fn ruxone_controller_free(controller: *mut RawController);
}

/// The device of one associated controller in `/sys/class/ruxone` (C
/// `struct ruxone_controller`), the parent of its other devices.
struct Controller {
    raw: NonNull<RawController>,
    shown: ControllerStatus,
}

// SAFETY: the C device may be used from any process context; the event
// work (or disconnect, after it) is its only user here.
unsafe impl Send for Controller {}

impl Controller {
    fn new(shim: *mut RawShim, wcid: u8, paired: bool) -> Result<Self> {
        let mut raw = core::ptr::null_mut();
        // SAFETY: the shim is live and has its receiver device (the event
        // work runs); `raw` is written on success only.
        to_result(unsafe { ruxone_controller_new(shim, wcid, paired, &mut raw) })?;
        Ok(Self {
            raw: NonNull::new(raw).ok_or(EINVAL)?,
            shown: ControllerStatus::NEW,
        })
    }

    fn show(&mut self, status: ControllerStatus) {
        if status != self.shown {
            self.shown = status;
            // SAFETY: the device is registered until `self` is dropped;
            // `status` is copied.
            unsafe { ruxone_controller_update(self.raw.as_ptr(), &status) }
        }
    }

    /// Keep the serial number for its file (never log it).
    fn set_serial(&mut self, serial: &[u8]) {
        // SAFETY: as above; `serial` is valid for its length and copied.
        unsafe {
            ruxone_controller_set_serial(self.raw.as_ptr(), serial.as_ptr(), len32(serial));
        }
    }

    /// The rumble settings, and the tests asked for since the last call.
    fn take_rumble(&mut self) -> RumbleFiles {
        let mut files = RumbleFiles::NEW;
        // SAFETY: as above; `files` is written before the call returns.
        unsafe { ruxone_controller_take_rumble(self.raw.as_ptr(), &mut files) }
        files
    }

    /// Whether a Chatpad on it may type.
    fn chatpad(&self) -> bool {
        // SAFETY: as above.
        unsafe { ruxone_controller_chatpad(self.raw.as_ptr()) }
    }

    /// Whether switching it off was asked for since the last call.
    fn take_disconnect(&mut self) -> bool {
        // SAFETY: as above.
        unsafe { ruxone_controller_take_disconnect(self.raw.as_ptr()) }
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        // SAFETY: we own the device; its children are gone (`drop_gip`, and
        // the field order in `Driver`) and the shim is live (State is
        // dropped or its drivers emptied before the shim is freed).
        unsafe { ruxone_controller_free(self.raw.as_ptr()) }
    }
}

unsafe extern "C" {
    fn ruxone_input_new(
        shim: *mut RawShim,
        controller: *mut RawController,
        client: u8,
        name: *const u8,
        bustype: u16,
        vendor: u16,
        product: u16,
        version: u16,
        keys: *const u16,
        nkeys: u32,
        axes: *const gamepad::AbsAxis,
        naxes: u32,
        rumble: bool,
        out: *mut *mut RawInput,
    ) -> i32;
    fn ruxone_input_event(input: *mut RawInput, kind: u16, code: u16, value: i32);
    fn ruxone_input_sync(input: *mut RawInput);
    fn ruxone_input_take_rumble(input: *mut RawInput, strong: *mut u16, weak: *mut u16) -> bool;
    fn ruxone_input_free(input: *mut RawInput);
}

/// Opaque C `struct ruxone_battery`.
#[repr(C)]
struct RawBattery {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn ruxone_battery_new(
        shim: *mut RawShim,
        controller: *mut RawController,
        client: u8,
        model: *const u8,
        state: *const Battery,
        out: *mut *mut RawBattery,
    ) -> i32;
    fn ruxone_battery_update(battery: *mut RawBattery, state: *const Battery);
    fn ruxone_battery_free(battery: *mut RawBattery);
}

/// The power supply device of one authenticated gamepad (C `struct
/// ruxone_battery`).
struct Supply(NonNull<RawBattery>);

// SAFETY: the C battery may be used from any process context; the event
// work (or disconnect, after it) is its only user.
unsafe impl Send for Supply {}

impl Supply {
    fn new(
        shim: *mut RawShim,
        parent: &Controller,
        wcid: u8,
        state: Battery,
        name: &'static CStr,
    ) -> Result<Self> {
        let mut raw = core::ptr::null_mut();
        // SAFETY: the shim and the parent are live (the event work runs);
        // `name` is a static string; `state` is copied; `raw` is
        // written on success only.
        to_result(unsafe {
            ruxone_battery_new(
                shim,
                parent.raw.as_ptr(),
                wcid,
                name.as_ptr().cast(),
                &state,
                &mut raw,
            )
        })?;
        NonNull::new(raw).map(Self).ok_or(EINVAL)
    }

    fn update(&mut self, state: Battery) {
        // SAFETY: the battery is registered until `self` is dropped;
        // `state` is copied.
        unsafe { ruxone_battery_update(self.0.as_ptr(), &state) }
    }
}

impl Drop for Supply {
    fn drop(&mut self) {
        // SAFETY: we own the battery.
        unsafe { ruxone_battery_free(self.0.as_ptr()) }
    }
}

/// Opaque C `struct ruxone_led`.
#[repr(C)]
struct RawLed {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn ruxone_led_new(
        shim: *mut RawShim,
        controller: *mut RawController,
        client: u8,
        out: *mut *mut RawLed,
    ) -> i32;
    fn ruxone_led_take(led: *mut RawLed, mode: *mut u8, brightness: *mut u8) -> bool;
    fn ruxone_led_free(led: *mut RawLed);
}

/// The LED device of one authenticated gamepad (C `struct ruxone_led`) and
/// its timer.
struct GuideLight {
    led: NonNull<RawLed>,
    timer: LightTimer,
}

// SAFETY: the C LED may be used from any process context; the event work
// (or disconnect, after it) is its only user here.
unsafe impl Send for GuideLight {}

impl GuideLight {
    fn new(shim: *mut RawShim, parent: &Controller, wcid: u8) -> Result<Self> {
        let mut raw = core::ptr::null_mut();
        // SAFETY: the shim and the parent are live (the event work runs);
        // `raw` is written on success only.
        to_result(unsafe { ruxone_led_new(shim, parent.raw.as_ptr(), wcid, &mut raw) })?;
        Ok(Self {
            led: NonNull::new(raw).ok_or(EINVAL)?,
            timer: LightTimer::new(),
        })
    }

    /// Take a new setting from the LED device.
    fn take(&mut self) {
        let (mut mode, mut brightness) = (0u8, 0u8);
        // SAFETY: the LED is registered until `self` is dropped.
        if unsafe { ruxone_led_take(self.led.as_ptr(), &mut mode, &mut brightness) } {
            self.timer.request(Light { mode, brightness });
        }
    }
}

impl Drop for GuideLight {
    fn drop(&mut self) {
        // SAFETY: we own the LED; the shim is live (State is dropped or its
        // drivers emptied before the shim is freed).
        unsafe { ruxone_led_free(self.led.as_ptr()) }
    }
}

/// Opaque C `struct ruxone_hid`.
#[repr(C)]
struct RawHid {
    _private: [u8; 0],
}

/// Mirrors C `struct ruxone_hid_id`.
#[repr(C)]
struct HidId {
    vendor: u16,
    product: u16,
    version: u16,
    country: u8,
}

unsafe extern "C" {
    fn ruxone_hid_new(
        shim: *mut RawShim,
        controller: *mut RawController,
        client: u8,
        accessory: u8,
        name: *const u8,
        id: *const HidId,
        descriptor: *const u8,
        descriptor_len: u32,
        out: *mut *mut RawHid,
    ) -> i32;
    fn ruxone_hid_report(hid: *mut RawHid, data: *const u8, len: u32);
    fn ruxone_hid_free(hid: *mut RawHid);
}

/// Name of a Chatpad's keyboard and Guide button (as xone).
const CHATPAD_NAME: &CStr = c"Microsoft Xbox Chatpad";

/// The devices of one Chatpad: the keyboard (C `struct ruxone_hid`) and, as
/// in xone, an input device for its Guide button. Dropping them releases
/// their keys.
struct Keyboard {
    hid: NonNull<RawHid>,
    guide: NonNull<RawInput>,
}

// SAFETY: both C devices may be used from any process context; the event
// work (or disconnect, after it) is their only user.
unsafe impl Send for Keyboard {}

impl Keyboard {
    fn new(shim: *mut RawShim, parent: &Controller, wcid: u8, chatpad: &Chatpad) -> Result<Self> {
        let (id, key) = (chatpad.id, [gamepad::BTN_MODE]);
        let mut guide = core::ptr::null_mut();
        // SAFETY: the shim and the parent are live (the event work runs);
        // `CHATPAD_NAME` is a static string; `key` holds one entry and is
        // copied, there are no axes; `guide` is written on success only.
        to_result(unsafe {
            ruxone_input_new(
                shim,
                parent.raw.as_ptr(),
                wcid,
                CHATPAD_NAME.as_ptr().cast(),
                gamepad::BUS_VIRTUAL,
                id.vendor,
                id.product,
                id.version,
                key.as_ptr(),
                1,
                core::ptr::null(),
                0,
                false,
                &mut guide,
            )
        })?;
        let guide = NonNull::new(guide).ok_or(EINVAL)?;
        let id = HidId {
            vendor: id.vendor,
            product: id.product,
            version: id.version,
            country: chatpad.country,
        };
        let mut hid = core::ptr::null_mut();
        // SAFETY: as above; `id` and `descriptor` are valid during the call
        // and copied; `hid` is written on success only.
        let made = to_result(unsafe {
            ruxone_hid_new(
                shim,
                parent.raw.as_ptr(),
                wcid,
                chatpad.client,
                CHATPAD_NAME.as_ptr().cast(),
                &id,
                chatpad.descriptor.as_ptr(),
                len32(&chatpad.descriptor),
                &mut hid,
            )
        });
        match made.and_then(|()| NonNull::new(hid).ok_or(EINVAL)) {
            Ok(hid) => Ok(Self { hid, guide }),
            Err(e) => {
                // SAFETY: we own the input device.
                unsafe { ruxone_input_free(guide.as_ptr()) };
                Err(e)
            }
        }
    }

    /// One message of the Chatpad; others than its keys are ignored.
    fn input(&mut self, command: u8, payload: &[u8]) {
        if command == gip::command::HID_REPORT {
            // SAFETY: the device is registered until `self` is dropped;
            // `payload` is valid for its length and copied.
            unsafe { ruxone_hid_report(self.hid.as_ptr(), payload.as_ptr(), len32(payload)) };
        } else if let Some(down) = chatpad::guide(payload) {
            // SAFETY: as above.
            unsafe {
                ruxone_input_event(
                    self.guide.as_ptr(),
                    gamepad::EV_KEY,
                    gamepad::BTN_MODE,
                    down.into(),
                );
                ruxone_input_sync(self.guide.as_ptr());
            }
        }
    }
}

impl Drop for Keyboard {
    fn drop(&mut self) {
        // SAFETY: we own both devices; the shim is live (State is dropped or
        // its drivers emptied before the shim is freed).
        unsafe {
            ruxone_hid_free(self.hid.as_ptr());
            ruxone_input_free(self.guide.as_ptr());
        }
    }
}

/// A Chatpad plugged into a controller, from its identify reply on.
struct Chatpad {
    /// Its GIP client id behind the controller.
    client: u8,
    id: DeviceId,
    country: u8,
    /// HID report descriptor.
    descriptor: KVec<u8>,
    /// While it is powered on.
    keyboard: Option<Keyboard>,
}

impl Chatpad {
    /// `None` without a usable HID descriptor (or memory).
    fn new(client: u8, id: DeviceId, identify: &[u8]) -> Option<Self> {
        let hid = chatpad::hid(identify)?;
        let mut descriptor = KVec::new();
        descriptor
            .extend_from_slice(hid.report_descriptor, GFP_KERNEL)
            .ok()?;
        Some(Self {
            client,
            id,
            country: hid.country,
            descriptor,
            keyboard: None,
        })
    }
}

/// Opaque C `struct ruxone_sound`.
#[repr(C)]
struct RawSound {
    _opaque: [u8; 0],
}

/// Mirrors C `struct ruxone_sound_format`.
#[repr(C)]
struct SoundFormat {
    rate: u32,
    channels: u32,
    interval: u32,
}

impl SoundFormat {
    fn new(f: Format) -> Self {
        Self {
            rate: f.rate(),
            channels: f.channels(),
            interval: f.bytes(),
        }
    }

    /// No microphone.
    const NONE: Self = Self {
        rate: 0,
        channels: 0,
        interval: 0,
    };
}

type SoundTest = unsafe extern "C" fn(*const c_void, *mut RawShim, u8, *const u8, u32);

/// Mirrors C `struct ruxone_sound_setup`.
#[repr(C)]
struct SoundSetup {
    message: *const u8,
    message_len: u32,
    packet_at: u32,
    sequence_at: u32,
    samples_at: u32,
    play: SoundFormat,
    record: SoundFormat,
    test: Option<SoundTest>,
    ep: u8,
    client: u8,
    headset: u8,
    off_air: bool,
}

// `ruxone_shim.h` (`ruxone_sound.c`); keep in sync.
extern "C" {
    fn ruxone_sound_new(
        shim: *mut RawShim,
        ctx: *const c_void,
        controller: *mut RawController,
        setup: *const SoundSetup,
        levels: *const Levels,
        out: *mut *mut RawSound,
    ) -> i32;
    fn ruxone_sound_running(shim: *mut RawShim, client: u8, protected: bool) -> i32;
    fn ruxone_sound_samples(shim: *mut RawShim, client: u8, data: *const u8, len: u32);
    fn ruxone_sound_volume(sound: *mut RawSound, levels: *const Levels);
    fn ruxone_sound_take(sound: *mut RawSound, value: *mut u8) -> u32;
    fn ruxone_sound_used(sound: *mut RawSound) -> bool;
    fn ruxone_sound_free(sound: *mut RawSound);
}

/// The sound card of a running headset (C `struct ruxone_sound`); dropping it
/// removes the card, also while programs use it.
struct Sound(NonNull<RawSound>);

// SAFETY: the C object may be used from any process context; the event work
// (or disconnect, after it) is its only user.
unsafe impl Send for Sound {}

impl Sound {
    /// For `headset` behind the client in slot `wcid`. Without its microphone
    /// if that is to stay off, as the link is not protected. `test`: a
    /// simulated one, whose microphone hears what it plays.
    fn new(
        port: &Port<'_>,
        session: &Session,
        parent: &Controller,
        wcid: u8,
        headset: &Headset,
        test: bool,
    ) -> Result<Self> {
        let formats = headset.formats().ok_or(EINVAL)?;
        let samples = formats.output.bytes() as usize;
        let mut payload = KVec::from_elem(0u8, client::AUDIO_MAX, GFP_KERNEL)?;
        let (len, packet_at) = session
            .audio_payload(wcid, headset.client(), samples, &mut payload)
            .ok_or(EINVAL)?;
        let mut message = KVec::from_elem(0u8, mcu::packet_len(len), GFP_KERNEL)?;
        let n = mcu::encode(0, 0, &payload[..len], &mut message).map_err(|_| EINVAL)?;
        let levels = headset.volume().map(|v| v.levels());
        // All below the size of `message`.
        let packet_at = (mcu::HEADER + packet_at) as u32;
        let setup = SoundSetup {
            message: message.as_ptr(),
            message_len: n as u32,
            packet_at,
            sequence_at: packet_at + gip::SEQUENCE_AT,
            samples_at: (mcu::HEADER + len - samples) as u32,
            play: SoundFormat::new(formats.output),
            record: if headset.microphone() {
                SoundFormat::new(formats.input)
            } else {
                SoundFormat::NONE
            },
            test: (test && headset.microphone()).then_some(sound_test as SoundTest),
            ep: EP_OUT,
            client: wcid,
            headset: headset.client(),
            off_air: session.is_off_air(wcid),
        };
        let mut raw = core::ptr::null_mut();
        // SAFETY: the shim, its context and the parent are live (the event
        // work runs); `setup`, its message and `levels` (or null) are valid
        // during the call and copied; `raw` is written on success only. The
        // sound is freed before the shim and its context.
        to_result(unsafe {
            ruxone_sound_new(
                port.shim,
                core::ptr::from_ref(port.shared).cast(),
                parent.raw.as_ptr(),
                &setup,
                levels
                    .as_ref()
                    .map_or(core::ptr::null(), core::ptr::from_ref),
                &mut raw,
            )
        })?;
        NonNull::new(raw).map(Self).ok_or(EINVAL)
    }

    fn volume(&mut self, volume: Volume) {
        // SAFETY: the sound is live until `self` is dropped; the levels are
        // copied.
        unsafe { ruxone_sound_volume(self.0.as_ptr(), &volume.levels()) };
    }

    /// What programs want changed since the last time.
    fn take(&mut self) -> Want {
        let mut value = [0; 4];
        // SAFETY: as above; `value` has room for the four controls.
        let set = unsafe { ruxone_sound_take(self.0.as_ptr(), value.as_mut_ptr()) };
        Want::from_controls(set, value)
    }

    /// Whether a program plays or records, or did since the last call.
    fn used(&mut self) -> bool {
        // SAFETY: as above.
        unsafe { ruxone_sound_used(self.0.as_ptr()) }
    }
}

impl Drop for Sound {
    fn drop(&mut self) {
        // SAFETY: we own the sound; the shim is live (State is dropped or its
        // drivers emptied before the shim is freed).
        unsafe { ruxone_sound_free(self.0.as_ptr()) };
    }
}

/// The input device of one gamepad, instrument, stick or wheel (C `struct
/// ruxone_input`), its decoder and its rumble timer.
struct Pad {
    input: NonNull<RawInput>,
    gamepad: Gamepad,
    rumble: RumbleTimer,
    /// How far the triggers are pulled (left, right).
    pulled: (u16, u16),
    controls: Controls,
    reports: u32,
    refused: u32,
    rumble_sent: u32,
    rumble_failed: u32,
}

// SAFETY: the C input device may be used from any process context; the
// event work is its only user.
unsafe impl Send for Pad {}

impl Pad {
    fn new(
        shim: *mut RawShim,
        parent: &Controller,
        wcid: u8,
        id: DeviceId,
        gamepad: Gamepad,
    ) -> Result<Self> {
        let driver = gamepad.driver();
        let mut input = Capabilities::new();
        driver.setup_input(&mut input);
        let (name, keys, axes) = (driver.name(), input.keys(), input.axes());
        let mut raw = core::ptr::null_mut();
        // SAFETY: the shim and the parent are live (the event work runs);
        // `name` is a static string; `keys` and `axes` are valid for
        // their lengths and are copied; `raw` is written on success only.
        to_result(unsafe {
            ruxone_input_new(
                shim,
                parent.raw.as_ptr(),
                wcid,
                name.as_ptr().cast(),
                gamepad::BUS_VIRTUAL,
                id.vendor,
                id.product,
                id.version,
                keys.as_ptr(),
                keys.len() as u32,
                axes.as_ptr(),
                axes.len() as u32,
                gamepad.is_gamepad(),
                &mut raw,
            )
        })?;
        Ok(Self {
            input: NonNull::new(raw).ok_or(EINVAL)?,
            gamepad,
            rumble: RumbleTimer::default(),
            pulled: (0, 0),
            controls: Controls::new(&gamepad, &input),
            reports: 0,
            refused: 0,
            rumble_sent: 0,
            rumble_failed: 0,
        })
    }

    /// Report one message of the controller to the input device.
    fn report(&mut self, dev: &device::Device, wcid: u8, command: u8, payload: &[u8]) {
        let input = self.input.as_ptr();
        let controls = &mut self.controls;
        let result = self.gamepad.message(command, payload, |kind, code, value| {
            controls.put(kind, code, value);
            // SAFETY: `input` is registered until `self` is dropped.
            unsafe { ruxone_input_event(input, kind, code, value) }
        });
        match result {
            Ok(()) => {
                // SAFETY: as above.
                unsafe { ruxone_input_sync(input) };
                if let Some(pulled) = Gamepad::triggers(command, payload) {
                    self.pulled = pulled;
                }
                self.reports = self.reports.wrapping_add(1);
            }
            Err(e) => {
                self.refused = self.refused.wrapping_add(1);
                if self.refused == 1 {
                    limited!(dev_warn!(
                        dev,
                        "client {}: input message 0x{:02x} refused ({:?})\n",
                        wcid,
                        command,
                        e
                    ));
                }
            }
        }
    }

    /// Let go of every control: its reports are ignored from now on.
    fn release(&mut self) {
        let input = self.input.as_ptr();
        self.gamepad.release(|kind, code| {
            // SAFETY: `input` is registered until `self` is dropped.
            unsafe { ruxone_input_event(input, kind, code, 0) }
        });
        // SAFETY: as above.
        unsafe { ruxone_input_sync(input) };
    }

    /// Take new magnitudes from the FF helper.
    fn take_rumble(&mut self) {
        let (mut strong, mut weak) = (0u16, 0u16);
        // SAFETY: `input` is registered until `self` is dropped.
        if unsafe { ruxone_input_take_rumble(self.input.as_ptr(), &mut strong, &mut weak) } {
            self.rumble.request(strong, weak);
        }
    }
}

impl Drop for Pad {
    fn drop(&mut self) {
        // SAFETY: we own the input device; the shim is live (State is
        // dropped or its pads removed before the shim is freed).
        unsafe { ruxone_input_free(self.input.as_ptr()) }
    }
}

/// What the identify reply described.
#[derive(Clone, Copy)]
struct Plan {
    id: DeviceId,
    /// Of the input device and the battery.
    name: &'static CStr,
    /// `None` for an arcade stick or wheel until it said what it has.
    gamepad: Option<Gamepad>,
}

/// The driver's state of one client: what the identify reply described, the
/// last battery reading, the input device, battery and Guide light once
/// authenticated, and the controller's own device from its association on.
/// Field order matters: `controller` goes after its children.
struct Driver {
    plan: Option<Plan>,
    pad: Option<KBox<Pad>>,
    battery: Battery,
    battery_kind: Kind,
    serial: SerialState,
    supply: Option<Supply>,
    light: Option<GuideLight>,
    /// Told to switch off, until it left.
    off: Option<PowerOff>,
    /// How long it has been idle.
    idle: Option<Idle>,
    /// Its Chatpad sent something since that was last looked at.
    typed: bool,
    /// Plugs and unplugs of accessories so far.
    plugs: u32,
    /// At most one; a second one is not used.
    chatpad: Option<Chatpad>,
    keyboards: chatpad::Registrations,
    /// It may type, as last seen in the controller's `chatpad` file.
    types: bool,
    /// Of a headset, while it runs.
    sound: Option<Sound>,
    /// Failed tries to make its card, and when the next one is due.
    sound_failures: u8,
    sound_again: u64,
    controller: Option<Controller>,
}

/// Plugs and unplugs of accessories logged per client: a loose plug must not
/// fill the log.
const PLUGS_LOGGED: u32 = 16;
/// Tries to make a headset's sound card, and the time between them.
const SOUND_TRIES: u8 = 5;
const SOUND_RETRY_MS: u64 = 2000;

impl Driver {
    /// Tell the controller to switch off from now on (one already told keeps
    /// its time). Its frames are ignored then, so no button and no key of its
    /// Chatpad may stay down, and there is no sound any more.
    fn switch_off(&mut self) {
        if self.off.is_none() {
            self.off = Some(PowerOff::new(now_ms()));
            if let Some(pad) = self.pad.as_mut() {
                pad.release();
            }
        }
        if let Some(chatpad) = self.chatpad.as_mut() {
            chatpad.keyboard = None;
        }
        self.sound = None;
    }

    /// Whether a Chatpad on the controller may type.
    fn may_type(&self) -> bool {
        self.controller.as_ref().is_some_and(Controller::chatpad)
    }

    /// Count one; whether to log it.
    fn log_plug(&mut self, dev: &device::Device, wcid: u8) -> bool {
        self.plugs = self.plugs.saturating_add(1);
        if self.plugs == PLUGS_LOGGED + 1 {
            limited!(dev_info!(
                dev,
                "client {}: more accessory changes, not logged any more\n",
                wcid
            ));
        }
        self.plugs <= PLUGS_LOGGED
    }

    const fn new() -> Self {
        Self {
            plan: None,
            pad: None,
            battery: Battery::UNKNOWN,
            battery_kind: Kind::Unknown,
            serial: SerialState::Pending,
            supply: None,
            light: None,
            off: None,
            idle: None,
            typed: false,
            plugs: 0,
            chatpad: None,
            keyboards: chatpad::Registrations::NONE,
            types: false,
            sound: None,
            sound_failures: 0,
            sound_again: 0,
            controller: None,
        }
    }
}

/// Opaque C `struct ruxone_crypto`.
#[repr(C)]
struct RawCrypto {
    _private: [u8; 0],
}

// Mirrors `ruxone_crypto.h`.
unsafe extern "C" {
    fn ruxone_crypto_new() -> *mut RawCrypto;
    fn ruxone_crypto_free(c: *mut RawCrypto);
    fn ruxone_crypto_random(out: *mut u8, len: u32);
    fn ruxone_crypto_transcript_reset(c: *mut RawCrypto);
    fn ruxone_crypto_transcript_update(c: *mut RawCrypto, data: *const u8, len: u32);
    fn ruxone_crypto_transcript_digest(c: *mut RawCrypto, out: *mut u8);
    fn ruxone_crypto_sha256(data: *const u8, len: u32, out: *mut u8);
    fn ruxone_crypto_hmac_sha256(
        key: *const u8,
        key_len: u32,
        a: *const u8,
        a_len: u32,
        b: *const u8,
        b_len: u32,
        d: *const u8,
        d_len: u32,
        out: *mut u8,
    );
    fn ruxone_crypto_ecdh(
        private_key: *const u8,
        peer: *const u8,
        public_key: *mut u8,
        secret: *mut u8,
    ) -> i32;
}

/// Lengths passed to the crypto are protocol messages (at most a few KiB).
fn len32(data: &[u8]) -> u32 {
    u32::try_from(data.len()).unwrap_or(u32::MAX)
}

/// The kernel crypto for one authentication (`ruxone_crypto.c`).
struct KernelCrypto(NonNull<RawCrypto>);

// SAFETY: the C object is plain memory used by one context at a time
// (through `&mut self`).
unsafe impl Send for KernelCrypto {}

impl KernelCrypto {
    fn new() -> Result<Self> {
        // SAFETY: no arguments; returns an owned object or null.
        NonNull::new(unsafe { ruxone_crypto_new() })
            .map(Self)
            .ok_or(ENOMEM)
    }
}

impl Drop for KernelCrypto {
    fn drop(&mut self) {
        // SAFETY: we own the object; it is not used after this.
        unsafe { ruxone_crypto_free(self.0.as_ptr()) }
    }
}

impl Crypto for KernelCrypto {
    fn random(&mut self, out: &mut [u8]) {
        // SAFETY: `out` is valid for its length.
        unsafe { ruxone_crypto_random(out.as_mut_ptr(), len32(out)) }
    }

    fn transcript_reset(&mut self) {
        // SAFETY: the object is live.
        unsafe { ruxone_crypto_transcript_reset(self.0.as_ptr()) }
    }

    fn transcript_update(&mut self, data: &[u8]) {
        // SAFETY: the object is live; `data` is valid for its length.
        unsafe { ruxone_crypto_transcript_update(self.0.as_ptr(), data.as_ptr(), len32(data)) }
    }

    fn transcript_digest(&mut self, out: &mut [u8; auth::DIGEST_LEN]) {
        // SAFETY: the object is live; `out` holds a digest.
        unsafe { ruxone_crypto_transcript_digest(self.0.as_ptr(), out.as_mut_ptr()) }
    }

    fn sha256(&mut self, data: &[u8], out: &mut [u8; auth::DIGEST_LEN]) {
        // SAFETY: `data` is valid for its length; `out` holds a digest.
        unsafe { ruxone_crypto_sha256(data.as_ptr(), len32(data), out.as_mut_ptr()) }
    }

    fn hmac_sha256(&mut self, key: &[u8], parts: [&[u8]; 3], out: &mut [u8; auth::DIGEST_LEN]) {
        let [a, b, d] = parts;
        // SAFETY: every slice is valid for its length; `out` holds a digest.
        unsafe {
            ruxone_crypto_hmac_sha256(
                key.as_ptr(),
                len32(key),
                a.as_ptr(),
                len32(a),
                b.as_ptr(),
                len32(b),
                d.as_ptr(),
                len32(d),
                out.as_mut_ptr(),
            )
        }
    }

    fn ecdh(
        &mut self,
        private: Option<&[u8; auth::PRIVATE_LEN]>,
        peer: &[u8; auth::PUBKEY_LEN],
        public: &mut [u8; auth::PUBKEY_LEN],
        secret: &mut [u8; auth::DIGEST_LEN],
    ) -> core::result::Result<(), i32> {
        let private = private.map_or(core::ptr::null(), |p| p.as_ptr());
        // SAFETY: `private` is null or a private key, the others are sized
        // as the C side expects.
        let ret = unsafe {
            ruxone_crypto_ecdh(
                private,
                peer.as_ptr(),
                public.as_mut_ptr(),
                secret.as_mut_ptr(),
            )
        };
        if ret < 0 {
            Err(ret)
        } else {
            Ok(())
        }
    }
}

/// Known-answer self-test of the crypto path: primitives, then a full
/// exchange with fixed randoms and key against recorded values.
fn crypto_self_test() -> core::result::Result<(), &'static str> {
    let mut c = KernelCrypto::new().map_err(|_| "allocation")?;
    auth::kat::primitives(&mut c)?;
    auth::kat::exchange(&mut c)
}

type GipClient = gip::Client<KVec<u8>, KernelCrypto>;

impl gip::Buffer for KVec<u8> {
    fn empty() -> Self {
        KVec::new()
    }
    fn zeroed(len: usize) -> Option<Self> {
        KVec::from_elem(0u8, len, GFP_KERNEL).ok()
    }
}

/// The `test_gip` run: a simulated controller in slot `wcid` once
/// associated.
struct GipTest {
    loopback: Loopback<KernelCrypto>,
    address: [u8; 6],
    /// Times it joins again after it left.
    rejoins: u8,
    wcid: Option<u8>,
    keys_agree: Option<bool>,
    started: u64,
    /// The simulated controller asked to leave.
    left: bool,
}

/// What the event work owns: the client session and, per slot, the GIP
/// state of its controller.
struct State {
    session: Session,
    gip: [Option<KBox<GipClient>>; MAX_CLIENTS as usize],
    /// Authentication allowed (the crypto self-test passed).
    auth_allowed: bool,
    tests: [Option<KBox<GipTest>>; TEST_PADS],
    /// Data frames per slot since its client associated, and how many of
    /// them had the protected bit (encrypted on air).
    frames: [(u32, u32); MAX_CLIENTS as usize],
    /// The gamepad driver of each of the `MAX_CLIENTS` slots; on the heap,
    /// as the state passes over the stack when a start makes it.
    drivers: KVec<Driver>,
    /// The steps before a system power-off or sleep.
    closing: Closing,
    /// Moves to another channel.
    channel: channel::Policy,
}

type RxFn = unsafe extern "C" fn(*const c_void, *mut RawShim, u8, u32, i32, *const u8, u32) -> u32;
type WorkFn = unsafe extern "C" fn(*const c_void, *mut RawShim) -> u32;

// Mirrors `ruxone_shim.h`.
unsafe extern "C" {
    fn ruxone_shim_product(intf: *mut c_void) -> u16;
    fn ruxone_shim_new(
        intf: *mut c_void,
        ctx: *const c_void,
        rx: RxFn,
        work: WorkFn,
        out: *mut *mut RawShim,
    ) -> i32;
    fn ruxone_shim_control_in(
        shim: *mut RawShim,
        request: u8,
        value: u16,
        index: u16,
        data: *mut u8,
        len: u16,
        timeout_ms: u32,
    ) -> i32;
    fn ruxone_shim_control_out(
        shim: *mut RawShim,
        request: u8,
        value: u16,
        index: u16,
        data: *const u8,
        len: u16,
        timeout_ms: u32,
    ) -> i32;
    fn ruxone_shim_bulk_out(
        shim: *mut RawShim,
        ep: u8,
        data: *const u8,
        len: u32,
        timeout_ms: u32,
    ) -> i32;
    fn ruxone_shim_start_in(shim: *mut RawShim, ep: u8, buf_len: u32, count: u32) -> i32;
    fn ruxone_shim_in_flight(shim: *mut RawShim, ep: u8) -> u32;
    fn ruxone_shim_in_parked(shim: *mut RawShim, ep: u8) -> u32;
    fn ruxone_shim_in_recoveries(shim: *mut RawShim, ep: u8) -> u32;
    fn ruxone_shim_in_halts_cleared(shim: *mut RawShim, ep: u8) -> u32;
    fn ruxone_shim_kill_in(shim: *mut RawShim);
    fn ruxone_shim_inject_in_error(shim: *mut RawShim, err: i32);
    fn ruxone_shim_push(shim: *mut RawShim, rec: *const u8, body: *const u8, body_len: u32)
        -> bool;
    fn ruxone_shim_pop(shim: *mut RawShim, out: *mut u8) -> u32;
    fn ruxone_shim_dropped(shim: *mut RawShim) -> u32;
    fn ruxone_shim_start_events(shim: *mut RawShim);
    fn ruxone_shim_going(shim: *mut RawShim) -> u32;
    fn ruxone_shim_controllers_off(shim: *mut RawShim);
    fn ruxone_shim_may_wake(shim: *mut RawShim) -> bool;
    fn ruxone_shim_start_over(shim: *mut RawShim);
    fn ruxone_shim_reset_port(shim: *mut RawShim) -> i32;
    fn ruxone_shim_stop(shim: *mut RawShim);
    fn ruxone_shim_start(shim: *mut RawShim);
    fn ruxone_shim_stopping(shim: *mut RawShim) -> bool;
    fn ruxone_shim_begin_start(shim: *mut RawShim);
    fn ruxone_shim_set_status(shim: *mut RawShim, status: *const ReceiverStatus);
    fn ruxone_shim_heard(shim: *mut RawShim);
    fn ruxone_shim_set_channel(shim: *mut RawShim, channel: u8);
    fn ruxone_shim_set_pairing(shim: *mut RawShim, until: u64);
    fn ruxone_shim_take_pairing(shim: *mut RawShim) -> i32;
    fn ruxone_shim_retire(shim: *mut RawShim);
    fn ruxone_shim_free(shim: *mut RawShim);
    fn ruxone_shim_now_ms() -> u64;
    fn ruxone_shim_channels_elsewhere(shim: *mut RawShim) -> u16;
    fn ruxone_shim_take_channels(shim: *mut RawShim, channels: u16, seen: u16) -> bool;
    fn ruxone_shim_set_address(shim: *mut RawShim, address: *const u8) -> i32;
    fn ruxone_shim_clear_address(shim: *mut RawShim);
    fn ruxone_shim_port(shim: *mut RawShim) -> *const c_char;
    fn ruxone_shim_param_channel() -> u32;
    fn ruxone_shim_param_radio_address() -> *const c_char;
    fn ruxone_shim_param_idle_timeout() -> u32;
    fn ruxone_shim_param_test_events() -> bool;
    fn ruxone_shim_param_test_gip() -> u32;
    fn ruxone_shim_param_test_pads() -> *const c_char;
    fn ruxone_shim_param_test_busy() -> u32;
    fn ruxone_shim_param_test_in_error() -> i32;
    fn ruxone_shim_param_test_start_errors() -> u32;
    fn ruxone_shim_param_test_auth_fail() -> bool;
    fn ruxone_class_register() -> i32;
    fn ruxone_class_unregister();
}

/// What the receiver's status files say (C `struct ruxone_receiver_status`).
/// The texts are constants.
#[repr(C)]
struct ReceiverStatus {
    detail: *const c_char,
    firmware_name: *const c_char,
    state: u8,
    channel: u8,
    firmware_loaded: bool,
    firmware_sha256: [u8; auth::DIGEST_LEN],
}

fn to_result(ret: i32) -> Result {
    if ret < 0 {
        Err(Error::from_errno(ret))
    } else {
        Ok(())
    }
}

fn now_ms() -> u64 {
    // SAFETY: no arguments; reads the monotonic clock.
    unsafe { ruxone_shim_now_ms() }
}

fn sleep_ms(ms: i64) {
    fsleep(Delta::from_millis(ms));
}

/// A value that one context at a time may use; a second user is turned
/// away instead of waiting. Holds the client session, used by the event
/// work, then by disconnect after the shim stopped that work.
struct Exclusive<T> {
    busy: Atomic<u32>,
    value: UnsafeCell<T>,
}

// SAFETY: access to `value` is serialised by `busy` (see `with`).
unsafe impl<T: Send> Sync for Exclusive<T> {}

impl<T> Exclusive<T> {
    fn new(value: T) -> Self {
        Self {
            busy: Atomic::new(0),
            value: UnsafeCell::new(value),
        }
    }

    /// Run `f` on the value, or return `None` if another context has it.
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        if self.busy.cmpxchg(0, 1, Acquire).is_err() {
            return None;
        }
        // SAFETY: `busy` went from 0 to 1 here, so no other reference to
        // `value` exists until it is reset below.
        let result = f(unsafe { &mut *self.value.get() });
        self.busy.store(0, Release);
        Some(result)
    }
}

/// MCU command statistics.
struct McuStats {
    done: Atomic<u32>,
    retries: Atomic<u32>,
    timeouts: Atomic<u32>,
    errors: Atomic<u32>,
    max_ms: Atomic<u32>,
}

/// State shared with the URB completions (atomics only: they run in
/// interrupt context) and the event work.
struct Shared {
    dev: ARef<device::Device>,
    /// The firmware file for this receiver model.
    firmware: &'static CStr,
    /// Completed transfers and bytes per endpoint (0: 0x84, 1: 0x85).
    transfers: [Atomic<u32>; 2],
    bytes: [Atomic<u64>; 2],
    /// Completions with an error status, and the last one (negative errno).
    errors: Atomic<u32>,
    last_error: Atomic<i32>,
    /// Errors in a row per endpoint.
    streak: [Atomic<u32>; 2],
    /// Client events queued for the event work, and data frames among them.
    queued: Atomic<u32>,
    data_frames: Atomic<u32>,
    /// Answers to numbered commands nobody waited for (late or repeated).
    stale: Atomic<u32>,
    /// Frames for a slot that another controller has by now.
    strangers: Atomic<u32>,
    /// Answer slot of the awaited MCU command (see `mcu::pending`).
    answer: Atomic<u32>,
    /// Last MCU sequence number used.
    seq: Atomic<u32>,
    mcu: McuStats,
    /// MCU tries in a row without an answer.
    unanswered: Atomic<u32>,
    /// Time of the last beacon counter read.
    beacon_read_ms: Atomic<u64>,
    /// The radio's address in the low 48 bits, bit 48 set once known
    /// (association requests are filtered by it in completion context).
    radio_address: Atomic<u64>,
    /// Channel moves finished (low byte), stamped on data frames as they
    /// arrive: a frame with the current number came in on this channel.
    epoch: Atomic<u32>,
    /// Events lost to a full queue before ready (the survey's).
    dropped_before_ready: Atomic<u32>,
    session: Exclusive<Option<State>>,
    /// 1 once the receiver is up and `session` is set.
    ready: Atomic<u32>,
    /// Starts so far, and how the failed ones are repeated.
    starts: Atomic<u32>,
    /// 1 once the receiver was told to run an uploaded firmware: from then
    /// on every start resets it first, also if that firmware never ran.
    uploaded: Atomic<u32>,
    /// 1 once the USB port was reset for want of beacons.
    port_reset: Atomic<u32>,
    retry: Exclusive<Retry>,
    /// Buffer for one queued record (used by the event work only).
    record: Exclusive<KVec<u8>>,
}

impl Shared {
    /// Completion policy; returns `RX_*` bits for the shim.
    fn on_complete(&self, shim: *mut RawShim, ep: u8, class: u32, err: i32, data: &[u8]) -> u32 {
        let idx = usize::from(ep == EP_IN_CMD);
        match class {
            RX_OK => {
                self.streak[idx].store(0, Relaxed);
                self.transfers[idx].add(1, Relaxed);
                self.bytes[idx].add(data.len() as u64, Relaxed);
                if ep == EP_IN_CMD {
                    let slot = self.answer.load(Relaxed);
                    if let Some(new) = mcu::accept(slot, data) {
                        // Only the first answer to the awaited sequence
                        // fills the slot; a racing store of a new pending
                        // sequence wins.
                        let _ = self.answer.cmpxchg(slot, new, Relaxed);
                        return RX_RESUBMIT;
                    }
                    if mcu::classify_answer(data).is_some() {
                        self.stale.add(1, Relaxed);
                        return RX_RESUBMIT;
                    }
                }
                if let Some(received) = event::decode(data, self.radio_address()) {
                    let event::Received {
                        event: mut e,
                        sender,
                        mut body,
                    } = received;
                    if let Event::Data {
                        wcid,
                        protected,
                        epoch,
                        len,
                    } = &mut e
                    {
                        *epoch = self.epoch();
                        self.data_frames.add(1, Relaxed);
                        if take_samples(shim, *wcid, *protected, body) {
                            // The event only counts the frame then.
                            *len = 0;
                            body = &[];
                        }
                    }
                    let rec = e.to_record(sender);
                    // SAFETY: `shim` is the live shim calling us; the record
                    // is EVENT_LEN bytes, `body` at most MAX_BODY.
                    if unsafe { ruxone_shim_push(shim, rec.as_ptr(), body.as_ptr(), len32(body)) } {
                        self.queued.add(1, Relaxed);
                    }
                }
                RX_RESUBMIT
            }
            RX_GONE => 0,
            _ => {
                self.errors.add(1, Relaxed);
                self.last_error.store(err, Relaxed);
                // Saturates just above the threshold (one endpoint's completions).
                let streak = self.streak[idx].load(Relaxed).min(FAST_ERRORS) + 1;
                self.streak[idx].store(streak, Relaxed);
                let slow = if streak > FAST_ERRORS { RX_SLOW } else { 0 };
                if class == RX_FATAL || streak > FAST_ERRORS {
                    // Stall or protocol error, or a long run of errors:
                    // recover from task context.
                    RX_PARK | slow
                } else {
                    RX_RESUBMIT
                }
            }
        }
    }

    fn radio_address(&self) -> Option<[u8; 6]> {
        let v = self.radio_address.load(Relaxed);
        if v & RADIO_ADDRESS_KNOWN == 0 {
            return None;
        }
        let b = v.to_le_bytes();
        Some([b[0], b[1], b[2], b[3], b[4], b[5]])
    }

    fn set_radio_address(&self, a: [u8; 6]) {
        let v = u64::from_le_bytes([a[0], a[1], a[2], a[3], a[4], a[5], 0, 0]);
        self.radio_address.store(v | RADIO_ADDRESS_KNOWN, Relaxed);
    }

    /// The low byte of the number of channel moves.
    fn epoch(&self) -> u8 {
        self.epoch.load(Relaxed) as u8
    }

    fn next_seq(&self) -> u8 {
        // Always 1..=15.
        let next = mcu::next_seq(self.seq.load(Relaxed) as u8);
        self.seq.store(u32::from(next), Relaxed);
        next
    }

    /// The event work: answer queued events, run the GIP layer on data
    /// frames, close an expired pairing window. Returns the delay until it
    /// wants to run again (0: none).
    fn run_events(&self, mut port: Port<'_>) -> u32 {
        let dev = &*self.dev;
        self.record
            .with(|buf| {
                self.session
                    .with(|state| {
                        let Some(state) = state else { return 0 };
                        let mut handled = 0;
                        // At an unbind the rest is dropped: each may wait
                        // for the MCU.
                        while handled < EVENTS_PER_RUN && !port.stopping() {
                            let len = port.pop(buf);
                            if len < EVENT_LEN {
                                break;
                            }
                            handled += 1;
                            let mut rec = [0u8; EVENT_LEN];
                            rec.copy_from_slice(&buf[..EVENT_LEN]);
                            let Some((event, sender)) = Event::from_record(rec) else {
                                continue;
                            };
                            // Late, for whoever has the slot by now.
                            if state.session.is_stranger(event, sender) {
                                self.strangers.add(1, Relaxed);
                                continue;
                            }
                            let body = buf.get(EVENT_LEN..len).unwrap_or(&[]);
                            state.handle(dev, &mut port, event, body);
                        }
                        // Controllers that were told to change the channel
                        // are only reachable there: finish that first.
                        if !state.closing.is_open() || port.going() != Going::On {
                            state.channels(dev, &mut port);
                        }
                        // Before anything that waits for the MCU.
                        let closing = state.close(dev, &mut port);
                        state.pairing_asked(dev, &mut port);
                        let ticked = if state.closing.is_open() {
                            state.session.tick(&mut port, now_ms())
                        } else {
                            Ok((false, None))
                        };
                        if ticked.is_err() {
                            state.session.close_later(now_ms());
                        }
                        // `tick` may have completed a pending removal.
                        state.sync_gip(dev);
                        state.rejoin(dev, &mut port);
                        let channels = state.channels(dev, &mut port);
                        port.publish_channel(state.session.radio.current().index);
                        let off = state.disconnects(dev, &mut port);
                        let chatpads = state.chatpads(dev, &mut port);
                        let rumble = state.rumble(dev, &mut port);
                        let lights = state.lights(dev, &mut port);
                        let headsets = state.headsets(dev, &mut port);
                        let idle = state.idle(dev);
                        let silent = state.silent(dev, &mut port);
                        let auth = state.authenticate(dev, &mut port);
                        let encrypt = state.encrypt(dev, &mut port);
                        let next = match ticked {
                            Ok((closed, next)) => {
                                if closed {
                                    limited!(dev_info!(dev, "pairing window ended\n"));
                                }
                                next
                            }
                            Err(e) => {
                                limited!(dev_warn!(
                                    dev,
                                    "closing the pairing window failed ({:?})\n",
                                    e
                                ));
                                Some(1000)
                            }
                        };
                        state.publish(&port);
                        if handled == EVENTS_PER_RUN {
                            return 1;
                        }
                        // Look again once a minute at the latest.
                        let next = [
                            next, rumble, lights, headsets, closing, channels, off, chatpads, idle,
                            silent, auth, encrypt,
                        ]
                        .into_iter()
                        .flatten()
                        .min();
                        next.map_or(0, |ms| ms.clamp(1, 60_000) as u32)
                    })
                    .unwrap_or(1)
            })
            .unwrap_or(1)
    }
}

/// The GIP layer's view of the receiver for one client (the transport side
/// of the boundary): frames go out as MCU command 0, the key into the WCID
/// tables. Frames to a `test_gip` client also go to its simulated
/// controller, whose answers are queued as data frames.
struct ReceiverLink<'a, 'b> {
    port: &'a mut Port<'b>,
    session: &'a mut Session,
    wcid: u8,
    test: Option<&'a mut GipTest>,
    /// The gamepad driver above the GIP layer.
    dev: &'a device::Device,
    driver: &'a mut Driver,
    /// The frame being handled came protected.
    protected: bool,
}

fn radio_errno(e: RadioError<Error>) -> Error {
    match e {
        RadioError::Io(err) => err,
        _ => EINVAL,
    }
}

impl Transport for ReceiverLink<'_, '_> {
    type Error = Error;

    fn send(&mut self, frame: &[u8]) -> Result {
        self.session
            .send_gip(&mut *self.port, self.wcid, frame)
            .map_err(radio_errno)?;
        if let Some(test) = self.test.as_deref_mut() {
            let port = &*self.port;
            let wcid = self.wcid;
            let protected = self.session.is_protected(wcid);
            test.loopback.receive(frame, &mut |reply| {
                // Before a Chatpad's key, somebody else's in the clear.
                if protected && reply.first() == Some(&gip::command::HID_REPORT) {
                    for forged in &loopback::FORGED {
                        port.push_data(wcid, false, forged);
                    }
                }
                port.push_data(wcid, protected, reply);
            });
            if let Some(m) = test.loopback.take_rumble() {
                dev_info!(
                    self.dev,
                    "test: simulated controller in client {} got rumble left {} right {} triggers {} {} (packet {} to it)\n",
                    wcid,
                    m.left,
                    m.right,
                    m.left_trigger,
                    m.right_trigger,
                    test.loopback.rumbles
                );
                if test.loopback.leaving() && !test.left {
                    test.left = true;
                    dev_info!(
                        self.dev,
                        "test: simulated controller in client {} sent its input script and leaves\n",
                        wcid
                    );
                    self.port.push(Event::Disassociation(wcid));
                }
            }
            if test.loopback.powered_off() && !test.left {
                test.left = true;
                dev_info!(
                    self.dev,
                    "test: simulated controller in client {} switches off and leaves\n",
                    wcid
                );
                self.port.push(Event::Disassociation(wcid));
            }
            if let Some((mode, brightness)) = test.loopback.take_led() {
                dev_info!(
                    self.dev,
                    "test: simulated controller in client {} got Guide light mode {} brightness {}\n",
                    wcid,
                    mode,
                    brightness
                );
            }
        }
        Ok(())
    }

    fn install_key(&mut self, key: &SessionKey) -> Result {
        self.session
            .install_key(&mut *self.port, self.wcid, key.as_bytes())
            .map_err(radio_errno)?;
        // Also of one that was used without a key until now.
        self.driver.serial = SerialState::Pending;
        if self.session.take_asked(self.wcid) {
            self.port.push(Event::EncryptionRequest(self.wcid));
        }
        if let Some(test) = self.test.as_deref_mut() {
            test.keys_agree = Some(test.loopback.key_matches(key.as_bytes()));
            // The controller asks for encryption next (seen on hardware).
            self.port.push(Event::EncryptionRequest(self.wcid));
        }
        Ok(())
    }

    fn frame_protected(&self) -> bool {
        self.protected
    }
}

impl ReceiverLink<'_, '_> {
    fn make_sound(&mut self, headset: &Headset) {
        self.driver.sound = None;
        let sound = match self.driver.controller.as_ref() {
            Some(parent) => Sound::new(
                self.port,
                self.session,
                parent,
                self.wcid,
                headset,
                self.test.is_some(),
            ),
            None => Err(ENODEV),
        };
        match sound {
            Ok(sound) => self.driver.sound = Some(sound),
            Err(e) => {
                self.driver.sound_failures += 1;
                self.driver.sound_again = now_ms() + SOUND_RETRY_MS;
                limited!(dev_err!(
                    self.dev,
                    "client {}: no sound card for the headset ({:?})\n",
                    self.wcid,
                    e
                ))
            }
        }
    }

    /// Try again to make a running headset's sound card if that failed.
    /// Returns when to look again.
    fn sound_step(&mut self, headset: &Headset) -> Option<u64> {
        let failed = |d: &Driver| d.sound.is_none() && (1..SOUND_TRIES).contains(&d.sound_failures);
        if !failed(self.driver) {
            return None;
        }
        let left = self.driver.sound_again.saturating_sub(now_ms());
        if left > 0 {
            return Some(left);
        }
        self.make_sound(headset);
        failed(self.driver).then_some(SOUND_RETRY_MS)
    }
}

impl Events for ReceiverLink<'_, '_> {
    fn identified(&mut self, id: DeviceId, identify: &[u8]) -> Option<Request> {
        let gamepad = Gamepad::identify(id, identify);
        let class = DeviceClass::of_accessory(identify);
        let setup = gamepad::Setup::new(class, id);
        match gamepad {
            Some(Gamepad {
                other: Some(gamepad::Other::Instrument(i)),
                ..
            }) => limited!(dev_info!(
                self.dev,
                "client {}: {:?} instrument\n",
                self.wcid,
                i
            )),
            Some(g) => {
                let f = g.features();
                limited!(dev_info!(
                    self.dev,
                    "client {}: gamepad {:04x}:{:04x} version {:04x} (share {}, counters {}, paddles {:?}, adaptive {})\n",
                    self.wcid,
                    id.vendor,
                    id.product,
                    id.version,
                    u8::from(f.share),
                    u8::from(f.dli),
                    f.paddles,
                    u8::from(f.adaptive)
                ));
            }
            None if setup.is_some() => limited!(dev_info!(
                self.dev,
                "client {}: {} {:04x}:{:04x} version {:04x}\n",
                self.wcid,
                class.name(),
                id.vendor,
                id.product,
                id.version
            )),
            None => limited!(dev_info!(
                self.dev,
                "client {}: {:04x}:{:04x} is no gamepad: no input device\n",
                self.wcid,
                id.vendor,
                id.product
            )),
        }
        self.driver.plan = gamepad
            .map(|g| g.driver().name())
            .or(setup.map(|s| s.name()))
            .map(|name| Plan { id, name, gamepad });
        gamepad.filter(Gamepad::wants_raw_reports).map(|_| Request {
            command: gamepad::CMD_RAW_REPORT_REQUEST,
            options: gip::option::ACKNOWLEDGE,
            payload: &gamepad::RAW_REPORT_REQUEST,
        })
    }

    fn accessory(
        &mut self,
        client: u8,
        id: Option<DeviceId>,
        identify: &[u8],
        headset: bool,
    ) -> bool {
        let id = id.unwrap_or_default();
        let class = DeviceClass::of_accessory(identify);
        let chatpad = class == DeviceClass::Chatpad;
        let used = chatpad && self.driver.chatpad.is_none() && {
            self.driver.chatpad = Chatpad::new(client, id, identify);
            self.driver.chatpad.is_some()
        };
        let types = self.driver.may_type();
        if self.driver.log_plug(self.dev, self.wcid) {
            limited!(dev_info!(
                self.dev,
                "client {}: accessory {} attached: {} {:04x}:{:04x} version {:04x}{}\n",
                self.wcid,
                client,
                class.name(),
                id.vendor,
                id.product,
                id.version,
                match (used || headset, class) {
                    (true, DeviceClass::Chatpad) if !types =>
                        ", does not type until it is switched on for this controller",
                    (true, _) => "",
                    (_, DeviceClass::Headset) => ", not used: a second one",
                    (_, DeviceClass::Chatpad) =>
                        ", not used: no keyboard described, or a second one",
                    _ => ", not used yet",
                }
            ));
        }
        used
    }

    fn accessory_start(&mut self, client: u8) -> Start {
        let driver = &mut *self.driver;
        // Off unless the user allows it for this controller: the handshake
        // does not prove who is on the link, so anybody in radio range could
        // offer a Chatpad and type.
        let types = driver.may_type();
        let (Some(parent), Some(chatpad)) = (
            driver.controller.as_ref(),
            driver.chatpad.as_mut().filter(|c| c.client == client),
        ) else {
            return Start::Never;
        };
        // Not one that was told to switch off.
        if !types || driver.off.is_some() || !driver.keyboards.take(now_ms()) {
            return Start::Later;
        }
        match Keyboard::new(self.port.shim, parent, self.wcid, chatpad) {
            Ok(keyboard) => {
                chatpad.keyboard = Some(keyboard);
                Start::Now
            }
            Err(e) => {
                limited!(dev_warn!(
                    self.dev,
                    "client {}: no keyboard for the Chatpad ({:?})\n",
                    self.wcid,
                    e
                ));
                Start::Later
            }
        }
    }

    fn accessory_stopped(&mut self, client: u8) {
        if let Some(chatpad) = self.driver.chatpad.as_mut().filter(|c| c.client == client) {
            chatpad.keyboard = None;
        }
    }

    fn accessory_input(&mut self, client: u8, command: u8, payload: &[u8]) {
        let Some(chatpad) = self.driver.chatpad.as_mut().filter(|c| c.client == client) else {
            return;
        };
        self.driver.typed = true;
        if let Some(keyboard) = chatpad.keyboard.as_mut() {
            keyboard.input(command, payload);
        }
    }

    fn accessory_gone(&mut self, client: u8) {
        if self
            .driver
            .chatpad
            .as_ref()
            .is_some_and(|c| c.client == client)
        {
            self.driver.chatpad = None;
        }
        if !self.driver.log_plug(self.dev, self.wcid) {
            return;
        }
        limited!(dev_info!(
            self.dev,
            "client {}: accessory {} detached\n",
            self.wcid,
            client
        ));
    }

    fn headset_on(&mut self, headset: &Headset) {
        self.driver.sound_failures = 0;
        self.make_sound(headset);
    }

    fn headset_off(&mut self) {
        self.driver.sound = None;
    }

    fn headset_volume(&mut self, volume: Volume) {
        if let Some(sound) = self.driver.sound.as_mut() {
            sound.volume(volume);
        }
    }

    /// Only those that came with something else in one frame: see
    /// [`take_samples`].
    fn headset_samples(&mut self, samples: &[u8]) {
        // SAFETY: the shim is live while a port exists; the samples are
        // copied.
        unsafe {
            ruxone_sound_samples(self.port.shim, self.wcid, samples.as_ptr(), len32(samples))
        };
    }

    fn ready(&mut self) {
        let Some(plan) = self.driver.plan else {
            return;
        };
        if self.driver.pad.is_some() {
            return;
        }
        // That of a stick or wheel comes later.
        if let Some(gamepad) = plan.gamepad {
            self.controls(gamepad);
        }
        let Some(parent) = self.driver.controller.as_ref() else {
            limited!(dev_warn!(
                self.dev,
                "client {}: no controller device, so no input device\n",
                self.wcid
            ));
            return;
        };
        match Supply::new(
            self.port.shim,
            parent,
            self.wcid,
            self.driver.battery,
            plan.name,
        ) {
            Ok(s) => self.driver.supply = Some(s),
            Err(e) => limited!(dev_warn!(
                self.dev,
                "client {}: no battery ({:?})\n",
                self.wcid,
                e
            )),
        }
        if plan.gamepad.is_some_and(|g| g.is_gamepad()) {
            match GuideLight::new(self.port.shim, parent, self.wcid) {
                Ok(l) => self.driver.light = Some(l),
                Err(e) => limited!(dev_warn!(
                    self.dev,
                    "client {}: no Guide light ({:?})\n",
                    self.wcid,
                    e
                )),
            }
        }
    }

    fn controls(&mut self, gamepad: Gamepad) {
        let (Some(plan), Some(parent)) = (self.driver.plan, self.driver.controller.as_ref()) else {
            return;
        };
        let pad = Pad::new(self.port.shim, parent, self.wcid, plan.id, gamepad)
            .and_then(|p| KBox::new(p, GFP_KERNEL).map_err(Error::from));
        match pad {
            // One that is there already stays until the new one is.
            Ok(p) => {
                if self.driver.pad.replace(p).is_some() {
                    limited!(dev_info!(
                        self.dev,
                        "client {}: input device replaced\n",
                        self.wcid
                    ));
                }
            }
            Err(e) => limited!(dev_warn!(
                self.dev,
                "client {}: no input device ({:?})\n",
                self.wcid,
                e
            )),
        }
    }

    fn status(&mut self, payload: &[u8]) {
        let Some(battery) = Battery::from_status(payload) else {
            return;
        };
        self.driver.battery_kind = Kind::from_status(payload).unwrap_or(Kind::Unknown);
        if battery == self.driver.battery {
            return;
        }
        self.driver.battery = battery;
        if let Some(supply) = self.driver.supply.as_mut() {
            supply.update(battery);
        }
    }

    fn serial(&mut self, serial: Option<&[u8]>) {
        // Shown by `publish` at the end of this run of the event work.
        self.driver.serial = match (serial, self.driver.controller.as_mut()) {
            (Some(serial), Some(controller)) => {
                controller.set_serial(serial);
                SerialState::Known
            }
            _ => SerialState::None,
        };
    }

    fn input(&mut self, command: u8, payload: &[u8]) {
        if let Some(pad) = self.driver.pad.as_deref_mut() {
            pad.report(self.dev, self.wcid, command, payload);
        }
    }
}

impl State {
    fn new(
        session: Session,
        auth_allowed: bool,
        channel: channel::Policy,
        drivers: KVec<Driver>,
    ) -> Self {
        Self {
            session,
            gip: [const { None }; MAX_CLIENTS as usize],
            auth_allowed,
            tests: [const { None }; TEST_PADS],
            frames: [(0, 0); MAX_CLIENTS as usize],
            drivers,
            closing: Closing::new(),
            channel,
        }
    }

    /// A driver without a controller for every slot.
    fn no_drivers() -> Result<KVec<Driver>> {
        let mut drivers = KVec::with_capacity(MAX_CLIENTS as usize, GFP_KERNEL)?;
        for _ in 0..MAX_CLIENTS {
            drivers.push(Driver::new(), GFP_KERNEL)?;
        }
        Ok(drivers)
    }

    /// Slots with an authenticated controller on an encrypted link that
    /// was not told to switch off.
    fn linked(&self) -> u16 {
        (1..=MAX_CLIENTS)
            .filter(|&wcid| {
                let i = usize::from(wcid - 1);
                self.present(wcid)
                    && self.session.is_protected(wcid)
                    && self.drivers[i].off.is_none()
                    && self.gip[i]
                        .as_ref()
                        .is_some_and(|c| c.stage() == gip::Stage::Authenticated)
            })
            .fold(0, |mask, wcid| mask | 1 << (wcid - 1))
    }

    /// Watch the channel's load and move to another channel when it stays
    /// busy; before power-off or sleep only finish a move. Returns when to look
    /// again.
    fn channels(&mut self, dev: &device::Device, port: &mut Port<'_>) -> Option<u64> {
        if self.closing.is_done() {
            return None;
        }
        let context = channel::Context {
            linked: self.linked(),
            allowed: self.closing.is_open() && port.going() == Going::On,
        };
        let answers = *port;
        let Self {
            channel,
            session,
            tests,
            ..
        } = self;
        channel.step(port, session, context, &now_ms, &mut |note| {
            log_channel(dev, note);
            simulate_channel(&answers, tests, note);
        })
    }

    /// The client in slot `wcid` is gone or associated anew.
    fn channel_gone(&mut self, dev: &device::Device, wcid: u8) {
        self.channel
            .gone(wcid, now_ms(), &mut |note| log_channel(dev, note));
    }

    fn handle(&mut self, dev: &device::Device, port: &mut Port<'_>, event: Event, body: &[u8]) {
        match event {
            Event::SurveyReply {
                wcid,
                channel,
                networks,
            } => {
                let note = &mut |note| log_channel(dev, note);
                self.channel
                    .surveyed(wcid, channel, networks, now_ms(), note);
                return;
            }
            Event::SwitchReply {
                wcid,
                status,
                channel,
                tsf_low,
            } => {
                let note = &mut |note| log_channel(dev, note);
                self.channel.answered(wcid, status, channel, tsf_low, note);
                return;
            }
            _ => {}
        }
        if let Event::Data {
            wcid,
            protected,
            epoch,
            ..
        } = event
        {
            if protected && epoch == port.shared.epoch() {
                self.channel
                    .heard(wcid, now_ms(), &mut |note| log_channel(dev, note));
            }
            if gip::packets(body).flatten().next().is_some() {
                self.session.heard(wcid);
            }
            let known = self.session.client(wcid).is_some();
            if let Some(f) = usize::from(wcid)
                .checked_sub(1)
                .and_then(|i| self.frames.get_mut(i))
                .filter(|_| known)
            {
                f.0 = f.0.wrapping_add(1);
                f.1 = f.1.wrapping_add(u32::from(protected));
            }
            // A controller told to switch off gets no more GIP steps: the
            // handshake would tell it to stay on.
            let off = usize::from(wcid)
                .checked_sub(1)
                .and_then(|i| self.drivers.get(i))
                .is_some_and(|d| d.off.is_some());
            if !off {
                self.data(dev, port, wcid, protected, body);
            }
            return;
        }
        if !self.closing.is_open()
            && matches!(
                event,
                Event::Association(_) | Event::PairRequest(_) | Event::PairingButton
            )
        {
            limited!(dev_info!(
                dev,
                "{} ignored: the system is going down\n",
                event_name(event)
            ));
            return;
        }
        let leaving = match event {
            Event::Disassociation(wcid) | Event::ClientLost(wcid) => Some(wcid),
            _ => None,
        };
        if let Some(wcid) = leaving {
            // While the client is still in the tables.
            self.stop_rumble(dev, port, wcid, false, "as it left");
        }
        let handled = self.session.handle(port, event, now_ms());
        if handled.is_err() {
            self.session.close_later(now_ms());
        }
        if let Some(wcid) = leaving {
            self.channel_gone(dev, wcid);
            // Gone for the driver even if the firmware removal is still
            // pending (it is retried): no more input or rumble.
            if self.session.client(wcid).is_some() {
                self.log_frames(dev, wcid);
                self.drop_gip(dev, wcid);
            }
        }
        let outcome = match handled {
            Ok(outcome) => outcome,
            Err(e) => {
                limited!(dev_warn!(
                    dev,
                    "{:?}: failed ({:?})\n",
                    event_name(event),
                    e
                ));
                // A failed (repeated) association may leave a slot taken
                // until its removal works: the old controller is gone.
                let present = self.session.present_mask();
                self.channel
                    .remaining(present, now_ms(), &mut |note| log_channel(dev, note));
                for wcid in 1..=MAX_CLIENTS {
                    if self.session.removal_pending(wcid) {
                        self.log_frames(dev, wcid);
                        self.drop_gip(dev, wcid);
                    }
                }
                return;
            }
        };
        log_outcome(dev, outcome);
        match outcome {
            Outcome::Associated {
                wcid, repeat_of, ..
            } => {
                // Without its crypto the receiver has another warning, which
                // stays.
                if self.auth_allowed {
                    // SAFETY: the shim is live and this is its event work.
                    unsafe { ruxone_shim_heard(port.shim) };
                }
                // Whoever was there before.
                self.channel_gone(dev, repeat_of.unwrap_or(wcid));
                self.channel_gone(dev, wcid);
                // The old slot of a repeated request is empty now.
                self.sync_gip(dev);
                self.drop_gip(dev, wcid);
                self.log_frames(dev, wcid);
                match Controller::new(port.shim, wcid, self.session.is_paired(wcid)) {
                    Ok(c) => self.drivers[usize::from(wcid - 1)].controller = Some(c),
                    Err(e) => limited!(dev_warn!(
                        dev,
                        "client {}: no controller device ({:?})\n",
                        wcid,
                        e
                    )),
                }
                self.new_gip(dev, wcid);
                let address = self.session.client(wcid);
                let test = self
                    .tests
                    .iter_mut()
                    .flatten()
                    .find(|t| Some(t.address) == address);
                if let Some(test) = test {
                    test.wcid = Some(wcid);
                    if wcid > TEST_ON_AIR {
                        self.session.keep_off_air(wcid);
                    }
                    test.started = now_ms();
                    dev_info!(
                        dev,
                        "test: simulated controller in client {} announces itself\n",
                        wcid
                    );
                    let p = &*port;
                    test.loopback.announce(&mut |f| p.push_data(wcid, false, f));
                }
            }
            Outcome::Removed(_) => {
                self.sync_gip(dev);
                self.rejoin(dev, port);
            }
            Outcome::EncryptionEnabled(wcid) => {
                let test = self.tests.iter().flatten().find(|t| t.wcid == Some(wcid));
                if let Some(test) = test {
                    let stats = self.gip[usize::from(wcid - 1)]
                        .as_ref()
                        .map(|c| c.stats())
                        .unwrap_or_default();
                    dev_info!(
                        dev,
                        "test: GIP handshake and authentication against the simulated controller complete in {} ms: keys {}, simulated controller finished {}, encryption enabled, {} frames ({} ACKs sent), simulated controller saw {} frames with {} errors\n",
                        now_ms().saturating_sub(test.started),
                        match test.keys_agree {
                            Some(true) => "agree",
                            Some(false) => "DIFFER",
                            None => "not installed",
                        },
                        if test.loopback.complete() { "yes" } else { "NO" },
                        stats.frames,
                        stats.acks_sent,
                        test.loopback.seen,
                        test.loopback.errors
                    );
                    // It stays until a rumble stop after its input script
                    // (or the module's removal).
                }
                self.ask_serial(dev, port, wcid);
            }
            _ => {}
        }
    }

    /// The link of client `wcid` is protected now: ask for its serial
    /// number and power on its Chatpad.
    fn ask_serial(&mut self, dev: &device::Device, port: &mut Port<'_>, wcid: u8) {
        let i = usize::from(wcid - 1);
        let Some(client) = self.gip[i].as_mut() else {
            return;
        };
        let mut link = ReceiverLink {
            port,
            session: &mut self.session,
            wcid,
            test: test_at(&mut self.tests, wcid),
            dev,
            driver: &mut self.drivers[i],
            protected: false,
        };
        let asked = client.link_protected(&mut link, &mut |note| log_note(dev, wcid, note));
        if let Err(e) = asked {
            limited!(dev_warn!(
                dev,
                "client {}: serial number request or Chatpad start not sent ({:?})\n",
                wcid,
                e
            ));
        }
    }

    /// Not inlined: the client passes over the stack on its way to the heap,
    /// which should cost nothing while events are handled.
    #[inline(never)]
    fn new_gip(&mut self, dev: &device::Device, wcid: u8) {
        let client = KVec::from_elem(0u8, GIP_CHUNK_BUFFER, GFP_KERNEL)
            .map_err(Error::from)
            .and_then(|buffer| {
                let crypto = KernelCrypto::new()?;
                let mut client =
                    gip::Client::new(buffer, crypto, self.auth_allowed).map_err(|_| EINVAL)?;
                // SAFETY: only reads a module parameter.
                client.set_auth_must_fail(unsafe { ruxone_shim_param_test_auth_fail() });
                Ok(client)
            })
            .and_then(|c| KBox::new(c, GFP_KERNEL).map_err(Error::from));
        match client {
            Ok(c) => self.gip[usize::from(wcid - 1)] = Some(c),
            Err(e) => limited!(dev_warn!(dev, "client {}: no GIP state ({:?})\n", wcid, e)),
        }
    }

    /// Drop the GIP state of every slot without a client.
    fn sync_gip(&mut self, dev: &device::Device) {
        for wcid in 1..=MAX_CLIENTS {
            if self.session.client(wcid).is_none() {
                self.log_frames(dev, wcid);
                self.drop_gip(dev, wcid);
                for test in self.tests.iter_mut().flatten() {
                    if test.wcid == Some(wcid) {
                        test.wcid = None;
                    }
                }
            }
        }
    }

    /// Log and reset the data frame counts of slot `wcid`, if any.
    fn log_frames(&mut self, dev: &device::Device, wcid: u8) {
        let Some(f) = usize::from(wcid)
            .checked_sub(1)
            .and_then(|i| self.frames.get_mut(i))
        else {
            return;
        };
        if f.0 > 0 {
            limited!(dev_info!(
                dev,
                "client {}: {} data frames received, {} of them protected\n",
                wcid,
                f.0,
                f.1
            ));
        }
        *f = (0, 0);
    }

    fn drop_gip(&mut self, dev: &device::Device, wcid: u8) {
        let Some(i) = usize::from(wcid).checked_sub(1) else {
            return;
        };
        if let Some(slot) = self.gip.get_mut(i) {
            *slot = None;
        }
        if let Some(driver) = self.drivers.get_mut(i) {
            driver.plan = None;
            driver.battery = Battery::UNKNOWN;
            driver.battery_kind = Kind::Unknown;
            driver.serial = SerialState::Pending;
            driver.off = None;
            driver.idle = None;
            driver.typed = false;
            driver.plugs = 0;
            driver.chatpad = None;
            driver.keyboards = chatpad::Registrations::NONE;
            driver.types = false;
            driver.sound = None;
            driver.sound_failures = 0;
            if driver.light.take().is_some() {
                limited!(dev_info!(dev, "client {}: Guide light removed\n", wcid));
            }
            if driver.supply.take().is_some() {
                limited!(dev_info!(dev, "client {}: battery removed\n", wcid));
            }
            if let Some(pad) = driver.pad.take() {
                limited!(dev_info!(
                    dev,
                    "client {}: input device removed ({} reports, {} refused, {} rumble packets, {} failed)\n",
                    wcid,
                    pad.reports,
                    pad.refused,
                    pad.rumble_sent,
                    pad.rumble_failed
                ));
            }
            // After its children.
            driver.controller = None;
        }
    }

    /// Remove every input device (disconnect: the shim is stopped, the
    /// clients' GIP state is dropped with them). Returns how many there
    /// were.
    fn remove_pads(&mut self, dev: &device::Device) -> u32 {
        let pads = self.drivers.iter().filter(|d| d.pad.is_some()).count() as u32;
        for wcid in 1..=MAX_CLIENTS {
            self.drop_gip(dev, wcid);
        }
        pads
    }

    /// Send the rumble that games and the controllers' rumble files ask
    /// for, at most once per 10 ms per pad. Returns when to look again, if a pad has levels waiting.
    fn rumble(&mut self, dev: &device::Device, port: &mut Port<'_>) -> Option<u64> {
        let mut wait: Option<u64> = None;
        for i in 0..usize::from(MAX_CLIENTS) {
            if self.drivers[i].off.is_some() {
                continue;
            }
            // Checked before each: a send takes time.
            if let Some(ms) = self.channel.hold(now_ms()) {
                return Some(ms);
            }
            let driver = &mut self.drivers[i];
            let (Some(pad), Some(controller)) =
                (driver.pad.as_deref_mut(), driver.controller.as_mut())
            else {
                continue;
            };
            if !pad.gamepad.is_gamepad() {
                continue;
            }
            pad.take_rumble();
            let files = controller.take_rumble();
            let now = now_ms();
            pad.rumble.tests(&files, now);
            let motors = match pad.rumble.poll(&files, pad.pulled, now) {
                RumblePoll::Idle => continue,
                RumblePoll::Wait(ms) => {
                    wait = Some(wait.map_or(ms, |w| w.min(ms)));
                    continue;
                }
                RumblePoll::Send(motors) => motors,
            };
            if self.gip[i].is_none() {
                continue;
            }
            // 1..=MAX_CLIENTS.
            let wcid = i as u8 + 1;
            let sent = self.send_rumble(dev, port, wcid, motors);
            let reached = matches!(sent, Ok(true));
            let pad = self.drivers[i].pad.as_deref_mut();
            let Some(pad) = pad else { continue };
            // The gap counts from the end of the (synchronous) send, as
            // xone takes its time after sending.
            let now = now_ms();
            if pad.rumble.running() {
                // They ran until now.
                pad.controls.count();
            }
            pad.rumble.sent(motors, reached, now);
            if reached {
                pad.rumble_sent = pad.rumble_sent.wrapping_add(1);
            } else {
                pad.rumble_failed = pad.rumble_failed.wrapping_add(1);
                if pad.rumble_failed == 1 {
                    limited!(dev_warn!(
                        dev,
                        "client {}: rumble packet not sent ({:?})\n",
                        wcid,
                        sent
                    ));
                }
            }
            // The rest waits for the gap, or a test for its end.
            if let RumblePoll::Wait(ms) = pad.rumble.poll(&files, pad.pulled, now) {
                wait = Some(wait.map_or(ms, |w| w.min(ms)));
            }
        }
        wait
    }

    /// Send the Guide lights asked for through the LED devices. Returns
    /// when to look again, if one is waiting.
    fn lights(&mut self, dev: &device::Device, port: &mut Port<'_>) -> Option<u64> {
        let mut wait: Option<u64> = None;
        for wcid in 1..=MAX_CLIENTS {
            let i = usize::from(wcid - 1);
            if self.drivers[i].off.is_some() {
                continue;
            }
            // Checked before each: a send takes time.
            if let Some(ms) = self.channel.hold(now_ms()) {
                return Some(ms);
            }
            let Some(light) = self.drivers[i].light.as_mut() else {
                continue;
            };
            light.take();
            let key = self.gip[i]
                .as_ref()
                .is_some_and(|c| c.stage() == gip::Stage::Authenticated);
            if key && !self.session.is_protected(wcid) {
                // As ruxone-us: only once the link is encrypted. The
                // controller's request for that runs this again. A gamepad
                // used without authentication never asks.
                continue;
            }
            let want = match light.timer.poll(now_ms()) {
                LightPoll::Idle => continue,
                LightPoll::Wait(ms) => {
                    wait = Some(wait.map_or(ms, |w| w.min(ms)));
                    continue;
                }
                LightPoll::Send(want) => want,
            };
            let sent = self.send_driver(
                dev,
                port,
                wcid,
                light::CMD_LED,
                gip::option::INTERNAL,
                &want.payload(),
            );
            let reached = matches!(sent, Ok(true));
            if !reached {
                limited!(dev_warn!(
                    dev,
                    "client {}: Guide light not sent ({:?})\n",
                    wcid,
                    sent
                ));
            }
            let Some(light) = self.drivers[i].light.as_mut() else {
                continue;
            };
            let now = now_ms();
            light.timer.sent(want, reached, now);
            if light.timer.poll(now) != LightPoll::Idle {
                wait = Some(wait.map_or(light::GAP_MS, |w| w.min(light::GAP_MS)));
            }
        }
        wait
    }

    /// Start the headsets and set their volume. Returns when to look again,
    /// if one waits.
    fn headsets(&mut self, dev: &device::Device, port: &mut Port<'_>) -> Option<u64> {
        let mut wait: Option<u64> = None;
        for wcid in 1..=MAX_CLIENTS {
            let i = usize::from(wcid - 1);
            let found = self.gip[i].as_ref().is_some_and(|c| c.has_headset());
            if !found || !self.present(wcid) || self.drivers[i].off.is_some() {
                continue;
            }
            // Checked before each: a send takes time.
            if let Some(ms) = self.channel.hold(now_ms()) {
                return Some(ms);
            }
            let others = self.gip.iter().enumerate().filter(|(j, _)| *j != i);
            let room = Room::beside(others.filter_map(|(_, c)| c.as_ref()?.headset_channels()));
            let Some(client) = self.gip[i].as_mut() else {
                continue;
            };
            let driver = &mut self.drivers[i];
            if let Some(sound) = driver.sound.as_mut() {
                client.headset_want(sound.take());
            }
            let busy = client.headset_channels().is_some();
            let mut link = ReceiverLink {
                port,
                session: &mut self.session,
                wcid,
                test: test_at(&mut self.tests, wcid),
                dev,
                driver,
                protected: false,
            };
            let note = &mut |note| log_note(dev, wcid, note);
            let mut next = client.headset_step(room, now_ms(), &mut link, note);
            if let Some(headset) = client.running_headset() {
                next = [next, link.sound_step(headset)].into_iter().flatten().min();
            }
            if busy && client.headset_channels().is_none() {
                // Another one may have waited for its place.
                next = Some(1);
            }
            wait = [wait, next].into_iter().flatten().min();
        }
        wait
    }

    /// Send rumble at `motors` to the controller in slot `wcid` (not counted).
    /// `Ok(false)`: no controller in use there, nothing sent.
    fn send_rumble(
        &mut self,
        dev: &device::Device,
        port: &mut Port<'_>,
        wcid: u8,
        motors: Motors,
    ) -> Result<bool> {
        let payload = gamepad::rumble_payload(motors);
        self.send_driver(dev, port, wcid, gamepad::CMD_RUMBLE, 0, &payload)
    }

    /// Send a driver command to the controller in slot `wcid`. `Ok(false)`:
    /// no controller in use there, nothing sent.
    fn send_driver(
        &mut self,
        dev: &device::Device,
        port: &mut Port<'_>,
        wcid: u8,
        command: u8,
        options: u8,
        payload: &[u8],
    ) -> Result<bool> {
        let Some(Some(client)) = usize::from(wcid)
            .checked_sub(1)
            .and_then(|i| self.gip.get_mut(i))
        else {
            return Ok(false);
        };
        let mut link = ReceiverLink {
            port,
            session: &mut self.session,
            wcid,
            test: test_at(&mut self.tests, wcid),
            dev,
            driver: &mut Driver::new(),
            protected: false,
        };
        client.send_command(&mut link, command, options, payload)
    }

    /// Stop the motors of the pad in slot `wcid` now, without the rate
    /// limit: when its controller leaves (`always` false: only if the last
    /// levels sent run a motor) or at unbind (`always` true). Returns
    /// whether a stop reached the receiver.
    fn stop_rumble(
        &mut self,
        dev: &device::Device,
        port: &mut Port<'_>,
        wcid: u8,
        always: bool,
        when: &str,
    ) -> bool {
        let Some(i) = usize::from(wcid).checked_sub(1) else {
            return false;
        };
        let Some(pad) = self.drivers.get(i).and_then(|d| d.pad.as_deref()) else {
            return false;
        };
        if !pad.gamepad.is_gamepad() || (!always && !pad.rumble.running()) {
            return false;
        }
        let sent = self.send_rumble(dev, port, wcid, Motors::OFF);
        let reached = matches!(sent, Ok(true));
        if let Some(pad) = self.drivers[i].pad.as_deref_mut() {
            // Nothing older is sent after the stop.
            pad.rumble.clear();
            pad.rumble.sent(Motors::OFF, reached, now_ms());
            if reached {
                pad.rumble_sent = pad.rumble_sent.wrapping_add(1);
            } else {
                pad.rumble_failed = pad.rumble_failed.wrapping_add(1);
            }
        }
        match sent {
            Ok(true) => limited!(dev_info!(
                dev,
                "client {}: rumble stop sent {}\n",
                wcid,
                when
            )),
            other => limited!(dev_info!(
                dev,
                "client {}: rumble stop {} not sent ({:?})\n",
                wcid,
                when,
                other
            )),
        }
        reached
    }

    /// Unbind: stop the motors of every pad while the radio still sends.
    /// Returns how many stops reached the receiver.
    fn stop_all_rumble(&mut self, dev: &device::Device, port: &mut Port<'_>) -> u32 {
        let mut sent = 0;
        for wcid in 1..=MAX_CLIENTS {
            sent += u32::from(self.stop_rumble(dev, port, wcid, true, "at unbind"));
        }
        sent
    }

    /// Before a system power-off or sleep: switch every controller off, drop
    /// those that do not leave, then quiet the radio (power-off) or have the
    /// firmware wake the system (suspend, if the receiver may), and let the
    /// system go on. After a sleep that did not come, undo that. Returns
    /// when to look again.
    fn close(&mut self, dev: &device::Device, port: &mut Port<'_>) -> Option<u64> {
        let going = port.going();
        if going == Going::On {
            return self.stay(dev, port);
        }
        match self.closing.notice() {
            Notice::Begin => {
                limited!(dev_info!(
                    dev,
                    "system {}: switching off {} controllers\n",
                    match going {
                        Going::ToSleep => "suspend",
                        Going::ToHibernate => "hibernation",
                        _ => "power-off",
                    },
                    self.session.client_count()
                ));
                for wcid in 1..=MAX_CLIENTS {
                    if self.present(wcid) {
                        self.drivers[usize::from(wcid - 1)].switch_off();
                    }
                }
            }
            Notice::Continue => {}
            Notice::Done => {
                // Another notice after the first one.
                port.controllers_off();
                return None;
            }
        }
        if let Some(ms) = self.channel.hold(now_ms()) {
            // The controllers are changing the channel.
            return Some(ms);
        }
        let mut wait: Option<u64> = None;
        for wcid in 1..=MAX_CLIENTS {
            if let Some(ms) = self.switch_off(dev, port, wcid) {
                wait = Some(wait.map_or(ms, |w| w.min(ms)));
            }
        }
        // After a hibernation the receiver starts anew; nothing is left of
        // what its firmware was told.
        let arm = going == Going::ToSleep && port.may_wake();
        // A switch still to come would leave the channel armed for waking.
        let moving = self.channel.moving(now_ms());
        let wait = self.closing.finish(arm, wait, moving);
        if wait.is_none() {
            if going == Going::Off {
                // A receiver that keeps its USB power would go on beaconing,
                // and blinking if a pairing window is open.
                let quiet = radio::quiesce(port).is_ok();
                if quiet {
                    if let Err(e) = self.session.end_blink(port) {
                        limited!(dev_warn!(
                            dev,
                            "the receiver may go on blinking ({:?})\n",
                            e
                        ));
                    }
                }
                limited!(dev_info!(
                    dev,
                    "no controller left, radio {}\n",
                    if quiet { "stopped" } else { "not reachable" }
                ));
            } else {
                self.prepare_sleep(dev, port, arm);
            }
            port.controllers_off();
        }
        wait
    }

    /// No controller is left before a sleep: end an open pairing window and,
    /// if `arm`, have the firmware wake the system. The radio stays as it is until
    /// the unbind, which follows unless the sleep is called off.
    fn prepare_sleep(&mut self, dev: &device::Device, port: &mut Port<'_>, arm: bool) {
        if let Err(e) = self.session.disable_pairing(port, now_ms()) {
            limited!(dev_warn!(
                dev,
                "pairing not ended before sleep, the receiver will not wake the system ({:?})\n",
                e
            ));
            self.session.close_later(now_ms());
            return;
        }
        if !arm {
            limited!(dev_info!(
                dev,
                "no controller left, the receiver will not wake the system\n"
            ));
            return;
        }
        match radio::arm_wake(port, &self.session.radio) {
            Ok(()) => {
                self.closing.armed(true);
                limited!(dev_info!(
                    dev,
                    "no controller left, the receiver will wake the system (channel {})\n",
                    self.session.radio.current().index
                ));
            }
            Err(e) => {
                self.closing.armed(false);
                limited!(dev_warn!(
                    dev,
                    "the receiver will not wake the system ({:?})\n",
                    e
                ));
            }
        }
    }

    /// The system stays on after `close` got ready for a sleep that was
    /// called off: let controllers connect again. Returns when to look
    /// again.
    fn stay(&mut self, dev: &device::Device, port: &Port<'_>) -> Option<u64> {
        match self.closing.stay(now_ms()) {
            Stay::Nothing => None,
            Stay::Wait(ms) => Some(ms),
            Stay::Reset => {
                // Its radio does not come back otherwise. The reset unbinds
                // the driver; the USB core may give up on it without a word.
                limited!(dev_info!(dev, "sleep called off, resetting the receiver\n"));
                port.start_over();
                Some(RESET_RETRY_MS)
            }
            Stay::Resume => {
                // A controller not gone yet is still switched off
                // (`disconnects`).
                limited!(dev_info!(
                    dev,
                    "sleep called off, controllers may connect again\n"
                ));
                None
            }
        }
    }

    /// Open, restart or close the pairing window as asked for through the
    /// receiver's `pairing` file.
    fn pairing_asked(&mut self, dev: &device::Device, port: &mut Port<'_>) {
        let Some(seconds) = port.take_pairing() else {
            return;
        };
        if !self.closing.is_open() {
            return;
        }
        let now = now_ms();
        let done = if seconds == 0 {
            self.session.disable_pairing(port, now)
        } else {
            self.session
                .open_pairing(port, now, u64::from(seconds) * 1000)
        };
        if done.is_err() {
            self.session.close_later(now_ms());
        }
        match (seconds, done) {
            (0, Ok(true)) => limited!(dev_info!(dev, "pairing off, as asked\n")),
            (0, Ok(false)) => {}
            (_, Ok(true)) => limited!(dev_info!(dev, "pairing on for {} s, as asked\n", seconds)),
            (_, Ok(false)) => {
                limited!(dev_info!(
                    dev,
                    "pairing window ends in {} s now, as asked\n",
                    seconds
                ))
            }
            (_, Err(e)) => limited!(dev_warn!(
                dev,
                "pairing for {} s, as asked, failed ({:?})\n",
                seconds,
                e
            )),
        }
    }

    /// Switch off the controllers whose `disconnect` file was written, and
    /// drop those that do not leave. Returns when to look again. At a system
    /// power-off `close` does that for all.
    fn disconnects(&mut self, dev: &device::Device, port: &mut Port<'_>) -> Option<u64> {
        if !self.closing.is_open() {
            return None;
        }
        let mut waiting = false;
        for wcid in 1..=MAX_CLIENTS {
            let present = self.present(wcid);
            let driver = &mut self.drivers[usize::from(wcid - 1)];
            let asked = driver
                .controller
                .as_mut()
                .is_some_and(Controller::take_disconnect);
            if asked && present && driver.off.is_none() {
                limited!(dev_info!(dev, "client {}: switching off, as asked\n", wcid));
                driver.switch_off();
                // Its leaving says nothing about the channel.
                self.channel.leaving(wcid);
            }
            waiting |= driver.off.is_some();
        }
        if !waiting {
            return None;
        }
        if let Some(ms) = self.channel.hold(now_ms()) {
            // The controllers are changing the channel.
            return Some(ms);
        }
        let mut again: Option<u64> = None;
        for wcid in 1..=MAX_CLIENTS {
            let i = usize::from(wcid - 1);
            let was_off = self.drivers[i].off.is_some();
            let mut next = self.switch_off(dev, port, wcid);
            if was_off && self.drivers[i].off.is_none() {
                // Dropped after `tick` ran: run again, so that it sees a
                // removal or LED update that failed.
                next = Some(1);
            }
            again = match (again, next) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        again
    }

    /// Follow the controllers' `chatpad` files: remove the keyboard of a
    /// Chatpad that may not type any more, at once, and start one that may.
    /// Returns when to look again.
    fn chatpads(&mut self, dev: &device::Device, port: &mut Port<'_>) -> Option<u64> {
        let mut wait = None;
        for wcid in 1..=MAX_CLIENTS {
            let i = usize::from(wcid - 1);
            let driver = &mut self.drivers[i];
            let types = driver.may_type();
            let Some(client) = self.gip[i].as_mut() else {
                continue;
            };
            let changed = types != driver.types;
            if types {
                if !changed {
                    continue;
                }
                // A start is sent to the controller.
                if let Some(ms) = self.channel.hold(now_ms()) {
                    wait = Some(ms);
                    continue;
                }
            }
            driver.types = types;
            if changed {
                limited!(dev_info!(
                    dev,
                    "client {}: a Chatpad on it may {}\n",
                    wcid,
                    if types {
                        "type now"
                    } else {
                        "not type any more"
                    }
                ));
            }
            let mut link = ReceiverLink {
                port,
                session: &mut self.session,
                wcid,
                test: test_at(&mut self.tests, wcid),
                dev,
                driver,
                protected: false,
            };
            if !types {
                // Whatever `driver.types` said: a packet can have started one
                // since the last run. Does nothing if none runs.
                client.stop_accessories(&mut link);
            } else if let Err(e) = client.accessories_allowed(&mut link) {
                limited!(dev_warn!(
                    dev,
                    "client {}: Chatpad start not sent ({:?})\n",
                    wcid,
                    e
                ));
            }
        }
        wait
    }

    /// Have the controllers that nobody uses switched off, by the next
    /// [`Self::disconnects`]. After the rumble of this run was sent. Returns
    /// when to look again.
    fn idle(&mut self, dev: &device::Device) -> Option<u64> {
        if !self.closing.is_open() {
            return None;
        }
        // SAFETY: only reads the module parameter.
        let minutes = unsafe { ruxone_shim_param_idle_timeout() };
        let mut again: Option<u64> = None;
        for wcid in 1..=MAX_CLIENTS {
            if !self.present(wcid) {
                continue;
            }
            let driver = &mut self.drivers[usize::from(wcid - 1)];
            if driver.off.is_some() {
                continue;
            }
            // Each is asked, as that also forgets what was.
            let typed = core::mem::take(&mut driver.typed);
            let sound = driver.sound.as_mut().is_some_and(Sound::used);
            let pad = driver
                .pad
                .as_deref_mut()
                .is_some_and(|p| p.controls.take() || p.rumble.running());
            let now = now_ms();
            let idle = driver.idle.get_or_insert(Idle::new(minutes, now));
            let next = match idle.poll(minutes, typed || sound || pad, now) {
                IdlePoll::Never => continue,
                IdlePoll::Wait(ms) => ms,
                IdlePoll::Off => {
                    limited!(dev_info!(
                        dev,
                        "client {}: idle for {} min, switching off\n",
                        wcid,
                        minutes
                    ));
                    driver.switch_off();
                    // Its leaving says nothing about the channel.
                    self.channel.leaving(wcid);
                    1
                }
            };
            again = Some(again.map_or(next, |a| a.min(next)));
        }
        again
    }

    /// Remove the controllers that associated and never sent a GIP message:
    /// they would keep their slot and the light on, and take part in every
    /// channel move without answering. Returns when to look again.
    fn silent(&mut self, dev: &device::Device, port: &mut Port<'_>) -> Option<u64> {
        if !self.closing.is_open() {
            return None;
        }
        let wcid = match self.session.silent(now_ms()) {
            Ok(wcid) => wcid,
            Err(next) => return next,
        };
        if let Some(ms) = self.channel.hold(now_ms()) {
            // The controllers are changing the channel.
            return Some(ms);
        }
        limited!(dev_info!(
            dev,
            "client {}: sent nothing for {} s, removed\n",
            wcid,
            client::SILENT_MS / 1000
        ));
        self.session.give_up(wcid);
        // Its leaving says nothing about the channel.
        self.channel.leaving(wcid);
        self.handle(dev, port, Event::ClientLost(wcid), &[]);
        // There may be another, or a removal or light to try again.
        Some(1)
    }

    /// Repeat a failed command that encrypts a controller's link. Returns when
    /// to look again.
    fn encrypt(&mut self, dev: &device::Device, port: &mut Port<'_>) -> Option<u64> {
        if !self.closing.is_open() {
            return None;
        }
        let off = (0u16..)
            .zip(self.drivers.iter())
            .filter(|(_, d)| d.off.is_some())
            .fold(0, |mask, (i, _)| mask | 1 << i);
        match self.session.encrypt_due(off, now_ms()) {
            Ok(wcid) => {
                self.handle(dev, port, Event::EncryptionRequest(wcid), &[]);
                Some(1)
            }
            Err(next) => next,
        }
    }

    /// Go on with the messages and the authentication of controllers that
    /// stopped answering. Returns when to look again.
    fn authenticate(&mut self, dev: &device::Device, port: &mut Port<'_>) -> Option<u64> {
        if !self.closing.is_open() {
            return None;
        }
        let mut wait = None;
        for wcid in 1..=MAX_CLIENTS {
            let i = usize::from(wcid - 1);
            if !self.present(wcid) || self.drivers[i].off.is_some() {
                continue;
            }
            // Checked before each: a send takes time.
            if let Some(ms) = self.channel.hold(now_ms()) {
                return Some(ms);
            }
            let Some(client) = self.gip[i].as_mut() else {
                continue;
            };
            let mut link = ReceiverLink {
                port,
                session: &mut self.session,
                wcid,
                test: test_at(&mut self.tests, wcid),
                dev,
                driver: &mut self.drivers[i],
                protected: false,
            };
            let chunks = client.chunk_step(now_ms(), &mut link);
            let next = client.auth_step(now_ms(), &mut link, &mut |note| log_note(dev, wcid, note));
            wait = [wait, chunks, next].into_iter().flatten().min();
        }
        wait
    }

    /// Bring the status files up to date.
    fn publish(&mut self, port: &Port<'_>) {
        // While the system is going, no new controller may join any more.
        let open = self.closing.is_open();
        port.publish_pairing(self.session.pairing_until().filter(|_| open));
        for (driver, gip) in self.drivers.iter_mut().zip(&self.gip) {
            if let Some(controller) = driver.controller.as_mut() {
                controller.show(gip.as_ref().map_or(ControllerStatus::FAILED, |c| {
                    ControllerStatus::new(
                        c.stage(),
                        c.given_up(),
                        c.announced(),
                        driver.battery_kind,
                        driver.serial,
                    )
                }));
            }
        }
    }

    /// A client is in slot `wcid` and not just waiting for its removal.
    fn present(&self, wcid: u8) -> bool {
        self.session.client(wcid).is_some() && !self.session.removal_pending(wcid)
    }

    /// The next step of switching off the controller in slot `wcid`.
    /// Returns when to look again, `None` once it is gone (or was not told
    /// to switch off).
    fn switch_off(&mut self, dev: &device::Device, port: &mut Port<'_>, wcid: u8) -> Option<u64> {
        let i = usize::from(wcid - 1);
        loop {
            if !self.present(wcid) {
                return None;
            }
            match self.drivers[i].off?.poll(now_ms()) {
                PowerPoll::Wait(ms) => return Some(ms),
                PowerPoll::Drop => {
                    limited!(dev_info!(
                        dev,
                        "client {}: did not switch off, dropped\n",
                        wcid
                    ));
                    self.session.give_up(wcid);
                    self.handle(dev, port, Event::ClientLost(wcid), &[]);
                    return None;
                }
                PowerPoll::Send => {}
            }
            let Some(client) = self.gip[i].as_mut() else {
                // Nothing to tell it with.
                self.session.give_up(wcid);
                self.handle(dev, port, Event::ClientLost(wcid), &[]);
                return None;
            };
            let mut link = ReceiverLink {
                port,
                session: &mut self.session,
                wcid,
                test: test_at(&mut self.tests, wcid),
                dev,
                driver: &mut Driver::new(),
                protected: false,
            };
            let sent = client.power_off(&mut link);
            match sent {
                Ok(()) => limited!(dev_info!(dev, "client {}: power off sent\n", wcid)),
                Err(e) => limited!(dev_warn!(
                    dev,
                    "client {}: power off not sent ({:?})\n",
                    wcid,
                    e
                )),
            }
            if let Some(off) = self.drivers[i].off.as_mut() {
                off.sent(sent.is_ok(), now_ms());
            }
        }
    }

    /// `test_gip`: a simulated controller that left and whose removal is
    /// complete joins again as a fresh controller (same address), through a
    /// pair request if the pairing window is open.
    fn rejoin(&mut self, dev: &device::Device, port: &mut Port<'_>) {
        if !self.closing.is_open() {
            return;
        }
        let Some(test) = self
            .tests
            .iter_mut()
            .flatten()
            .find(|t| t.left && t.rejoins > 0 && t.wcid.is_none())
        else {
            return;
        };
        let fresh = KernelCrypto::new().and_then(|c| Loopback::new(c).map_err(Error::from_errno));
        match fresh {
            Ok(lb) => {
                test.loopback = lb
                    .leave(Leave::Never)
                    .with_model(test.loopback.model())
                    .with_accessory(test.loopback.accessory());
                test.rejoins -= 1;
                test.left = false;
                test.keys_agree = None;
                dev_info!(dev, "test: simulated controller that left joins again\n");
                if self.session.pairing() {
                    port.push(Event::PairRequest(test.address));
                }
                port.push(Event::Association(test.address));
            }
            Err(e) => dev_warn!(
                dev,
                "test: simulated controller cannot join again ({:?})\n",
                e
            ),
        }
    }

    fn data(
        &mut self,
        dev: &device::Device,
        port: &mut Port<'_>,
        wcid: u8,
        protected: bool,
        body: &[u8],
    ) {
        let Some(Some(client)) = usize::from(wcid)
            .checked_sub(1)
            .and_then(|i| self.gip.get_mut(i))
        else {
            return;
        };
        let test = test_at(&mut self.tests, wcid);
        let Some(driver) = self.drivers.get_mut(usize::from(wcid - 1)) else {
            return;
        };
        let mut link = ReceiverLink {
            port,
            session: &mut self.session,
            wcid,
            test,
            dev,
            driver,
            protected,
        };
        let result = client.receive(body, &mut link, &mut |note| log_note(dev, wcid, note));
        if let Err(e) = result {
            limited!(dev_warn!(
                dev,
                "client {}: sending to the receiver failed ({:?})\n",
                wcid,
                e
            ));
        }
    }
}

/// The `test_gip` controller in slot `wcid`, if any.
fn test_at(tests: &mut [Option<KBox<GipTest>>; TEST_PADS], wcid: u8) -> Option<&mut GipTest> {
    tests
        .iter_mut()
        .flatten()
        .map(|t| &mut **t)
        .find(|t| t.wcid == Some(wcid))
}

/// `test_gip`: the first simulated controller finds no network on any
/// channel, the others three on each, so that the advertised alternates
/// change; all accept a switch and are heard on the new channel.
fn simulate_channel(
    port: &Port<'_>,
    tests: &mut [Option<KBox<GipTest>>; TEST_PADS],
    note: channel::Note<Error>,
) {
    match note {
        channel::Note::SurveyAsked { wcid, channel } if test_at(tests, wcid).is_some() => {
            port.push(Event::SurveyReply {
                wcid,
                channel,
                networks: if wcid == 1 { 0 } else { 3 },
            });
        }
        channel::Note::Told {
            wcid,
            channel,
            target,
        } if test_at(tests, wcid).is_some() => {
            port.push(Event::SwitchReply {
                wcid,
                status: 0,
                channel,
                // The low word, as in a real reply's record.
                tsf_low: target as u32,
            });
        }
        channel::Note::Moved { .. } => {
            port.shared.epoch.add(1, Relaxed);
            for test in tests.iter_mut().flatten() {
                if let Some(wcid) = test.wcid {
                    test.loopback
                        .rest(&mut |frame| port.push_data(wcid, true, frame));
                }
            }
        }
        _ => {}
    }
}

/// Channel load and moves for the log.
fn log_channel(dev: &device::Device, note: channel::Note<Error>) {
    use channel::Note as N;
    match note {
        N::Busy { channel, busy } => dev_dbg!(
            dev,
            "channel {} busy {}.{:03} %\n",
            channel,
            busy / 1000,
            busy % 1000
        ),
        N::SampleFailed(e) => dev_dbg!(dev, "channel load not read ({:?})\n", e),
        N::SurveyAsked { wcid, channel } => {
            dev_dbg!(
                dev,
                "client {}: asked to survey channel {}\n",
                wcid,
                channel
            )
        }
        N::SurveyFailed { wcid, error } => {
            dev_dbg!(dev, "client {}: survey not asked ({:?})\n", wcid, error)
        }
        N::Networks {
            wcid,
            channel,
            networks,
        } => dev_dbg!(
            dev,
            "client {}: sees {} networks on channel {}\n",
            wcid,
            networks,
            channel
        ),
        N::Alternates(alternates) => {
            dev_dbg!(dev, "alternates now {:?}\n", alternates)
        }
        N::AlternatesFailed(e) => {
            limited!(dev_warn!(
                dev,
                "advertising new alternates failed ({:?}), trying again\n",
                e
            ))
        }
        N::Staying(channel) => limited!(dev_info!(
            dev,
            "channel {} stays busy, no quiet alternate to move to\n",
            channel
        )),
        N::GivenUp { to, error } => {
            limited!(dev_warn!(
                dev,
                "move to channel {} given up ({:?})\n",
                to,
                error
            ))
        }
        N::Told { wcid, channel, .. } => {
            limited!(dev_info!(
                dev,
                "client {}: told to move to channel {}\n",
                wcid,
                channel
            ))
        }
        N::NotTold { wcid, error } => limited!(dev_warn!(
            dev,
            "client {}: not told of the channel move ({:?})\n",
            wcid,
            error
        )),
        N::Scheduled { from, to } => limited!(dev_info!(
            dev,
            "channel {} stays busy: move to channel {} scheduled\n",
            from,
            to
        )),
        N::NotScheduled { from, to, error } => limited!(dev_warn!(
            dev,
            "channel {} stays busy: move to channel {} not scheduled ({:?}), switching late\n",
            from,
            to,
            error
        )),
        N::Answered { wcid, status } => limited!(dev_info!(
            dev,
            "client {}: answered the channel move, status {}\n",
            wcid,
            status
        )),
        N::Moved {
            from,
            to,
            alternates,
        } => limited!(dev_info!(
            dev,
            "moved from channel {} to {}, alternates {:?}\n",
            from,
            to,
            alternates
        )),
        N::MoveFailed { to, error } => limited!(dev_warn!(
            dev,
            "setting channel {} failed ({:?}), trying again\n",
            to,
            error
        )),
        N::Followed { wcid, channel, ms } => limited!(dev_info!(
            dev,
            "client {}: followed to channel {} (heard after {} ms)\n",
            wcid,
            channel,
            ms
        )),
        N::NotHeard { wcid, channel } => limited!(dev_info!(
            dev,
            "client {}: not heard on channel {} yet\n",
            wcid,
            channel
        )),
        N::DidNotFollow { wcid, channel } => limited!(dev_warn!(
            dev,
            "client {}: did not follow to channel {}; no move for 10 minutes\n",
            wcid,
            channel
        )),
    }
}

/// GIP steps for the log; nothing that identifies the controller.
fn log_note(dev: &device::Device, wcid: u8, note: Note) {
    match note {
        Note::Announce(Announce {
            vendor,
            product,
            firmware,
            ..
        }) => limited!(dev_info!(
            dev,
            "client {}: announce {:04x}:{:04x}, firmware {}.{}.{}.{}\n",
            wcid,
            vendor,
            product,
            firmware[0],
            firmware[1],
            firmware[2],
            firmware[3]
        )),
        Note::IdentifyRequested => limited!(dev_info!(dev, "client {}: identify requested\n", wcid)),
        Note::IdentifyStalled => {
            limited!(dev_info!(
                dev,
                "client {}: identify transfer stalled, requesting it again\n",
                wcid
            ))
        }
        Note::IdentifyComplete(len) => {
            limited!(dev_info!(
                dev,
                "client {}: identify reply complete ({} bytes)\n",
                wcid,
                len
            ))
        }
        Note::PowerAndLed => limited!(dev_info!(dev, "client {}: power on and LED sent\n", wcid)),
        Note::Restarted => limited!(dev_info!(dev, "client {}: announce again, starting over\n", wcid)),
        Note::AnnounceIgnored => limited!(dev_info!(
            dev,
            "client {}: announce after input startup ignored\n",
            wcid
        )),
        Note::AuthStarted(n) => limited!(dev_info!(dev, "client {}: authentication attempt {}\n", wcid, n)),
        Note::AuthStalled => limited!(dev_info!(dev, "client {}: authentication stalled\n", wcid)),
        Note::AuthFailed(e) => limited!(dev_warn!(dev, "client {}: authentication failed ({:?})\n", wcid, e)),
        Note::AuthGivenUp => limited!(dev_warn!(dev, "client {}: authentication given up\n", wcid)),
        Note::AuthDoneWithout => limited!(dev_warn!(
            dev,
            "client {}: authentication given up; the gamepad works without, its link is not encrypted\n",
            wcid
        )),
        Note::HeadsetWithout => limited!(dev_warn!(
            dev,
            "client {}: the headset plays without authentication, its link is not encrypted and its microphone stays off\n",
            wcid
        )),
        Note::AuthDisabled => limited!(dev_warn!(
            dev,
            "client {}: authentication off (crypto self-test failed)\n",
            wcid
        )),
        Note::KeyInstalled => {
            limited!(dev_info!(dev, "client {}: authenticated, link key installed\n", wcid))
        }
        Note::SerialRequested(n) => {
            dev_dbg!(dev, "client {}: serial number requested ({})\n", wcid, n)
        }
        Note::SerialKnown(len) => {
            limited!(dev_info!(
                dev,
                "client {}: serial number read ({} characters)\n",
                wcid,
                len
            ))
        }
        Note::SerialNone(why) => {
            limited!(dev_info!(dev, "client {}: no serial number ({:?})\n", wcid, why))
        }
        Note::SetupSilent => limited!(dev_info!(dev, "client {}: does not say what controls it has\n", wcid)),
        Note::SetupKnown => limited!(dev_info!(dev, "client {}: said what controls it has\n", wcid)),
        Note::AccessoryAsked(n) => {
            dev_dbg!(
                dev,
                "client {}: accessory {} asked to identify itself\n",
                wcid,
                n
            )
        }
        Note::AccessoryNoMemory(n) => {
            dev_dbg!(dev, "client {}: no memory for accessory {}\n", wcid, n)
        }
        Note::HeadsetFailed(why) => limited!(dev_warn!(
            dev,
            "client {}: headset without sound: {}\n",
            wcid,
            why
        )),
        Note::Parse(e) => dev_dbg!(dev, "client {}: GIP frame refused ({:?})\n", wcid, e),
        Note::Chunk(e) => dev_dbg!(dev, "client {}: GIP chunk refused ({:?})\n", wcid, e),
    }
}

fn event_name(event: Event) -> &'static str {
    match event {
        Event::PairingButton => "pair button",
        Event::ClientLost(_) => "client lost",
        Event::Association(_) => "association request",
        Event::Disassociation(_) => "disassociation",
        Event::PairRequest(_) => "pair request",
        Event::EncryptionRequest(_) => "encryption request",
        Event::Data { .. } => "data",
        Event::SwitchReply { .. } => "channel switch reply",
        Event::SurveyReply { .. } => "channel survey reply",
    }
}

/// Client addresses appear only as their last byte in logs.
fn log_outcome(dev: &device::Device, outcome: Outcome) {
    match outcome {
        Outcome::PairingOn => limited!(dev_info!(dev, "pair button: pairing on for 60 s\n")),
        Outcome::PairingAlreadyOn => limited!(dev_info!(dev, "pair button: pairing already on\n")),
        Outcome::PairResponse {
            last,
            pairing_ended,
        } => limited!(dev_info!(
            dev,
            "pair request from ..:{:02x}: pair response sent{}\n",
            last,
            if pairing_ended { ", pairing off" } else { "" }
        )),
        Outcome::Associated {
            wcid,
            last,
            repeat_of: None,
        } => limited!(dev_info!(dev, "association request from ..:{:02x}: client {} added, response sent\n", last, wcid)),
        Outcome::Associated {
            wcid,
            last,
            repeat_of: Some(old),
        } => limited!(dev_info!(
            dev,
            "repeated association request from ..:{:02x}: client {} removed, added as {}, response sent\n",
            last,
            old,
            wcid
        )),
        Outcome::Removed(wcid) => limited!(dev_info!(dev, "client {} left: removed\n", wcid)),
        Outcome::UnknownLoss(wcid) => limited!(dev_info!(dev, "loss of unknown client {}\n", wcid)),
        Outcome::EncryptionEnabled(wcid) => {
            limited!(dev_info!(dev, "client {}: encryption request: encryption enabled\n", wcid))
        }
        Outcome::EarlyEncryptionRequest(wcid) => limited!(dev_info!(
            dev,
            "client {}: encryption request without a link key ignored\n",
            wcid
        )),
        Outcome::UnknownEncryptionRequest(wcid) => {
            limited!(dev_info!(dev, "encryption request of unknown client {}\n", wcid))
        }
        Outcome::Data => {}
    }
}

/// # Safety
///
/// `ctx` is the `Shared` owned by the bound receiver and `shim` the shim
/// calling; the shim is stopped (no completion running or pending) before
/// that `Shared` is dropped. `data` is valid for `len` bytes when non-null.
unsafe extern "C" fn rx_trampoline(
    ctx: *const c_void,
    shim: *mut RawShim,
    ep: u8,
    class: u32,
    err: i32,
    data: *const u8,
    len: u32,
) -> u32 {
    // SAFETY: see the function's safety section.
    let shared = unsafe { &*ctx.cast::<Shared>() };
    let data = if data.is_null() || len == 0 {
        &[][..]
    } else {
        // SAFETY: the URB buffer holds `len` (= `actual_length`) valid bytes.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    shared.on_complete(shim, ep, class, err, data)
}

/// Hand a frame body that has nothing but samples of the running headset of
/// client `wcid` to its sound card. In completion context, so that sound
/// neither waits for the event work nor fills its queue. Returns whether it
/// was one. Only a protected frame counts, or one in the clear from a headset
/// whose microphone is off: the card drops its samples.
fn take_samples(shim: *mut RawShim, wcid: u8, protected: bool, body: &[u8]) -> bool {
    // SAFETY: called with the live shim, in any context.
    let Ok(headset) = u8::try_from(unsafe { ruxone_sound_running(shim, wcid, protected) }) else {
        return false;
    };
    if !gip::only_samples(body, headset) {
        return false;
    }
    for packet in gip::packets(body).flatten() {
        if let Some(samples) = gip::samples(packet.payload).filter(|s| !s.is_empty()) {
            // SAFETY: as above; the samples are copied.
            unsafe { ruxone_sound_samples(shim, wcid, samples.as_ptr(), len32(samples)) };
        }
    }
    true
}

/// `test_gip`: the microphone of the simulated headset hears what was sent to
/// it, as a frame from its controller.
///
/// # Safety
///
/// As [`rx_trampoline`]; called in softirq context from the sound's timer,
/// which the sound stops before it is freed, and that is before the shim and
/// its context. `packet` is valid for `len` bytes.
unsafe extern "C" fn sound_test(
    ctx: *const c_void,
    shim: *mut RawShim,
    wcid: u8,
    packet: *const u8,
    len: u32,
) {
    // SAFETY: see the function's safety section.
    let shared = unsafe { &*ctx.cast::<Shared>() };
    // SAFETY: see the function's safety section.
    let packet = unsafe { core::slice::from_raw_parts(packet, len as usize) };
    let mut heard = [0; loopback::MICROPHONE_MAX];
    let Some(body) = loopback::microphone(packet, &mut heard).and_then(|n| heard.get(..n)) else {
        return;
    };
    let port = Port { shim, shared };
    port.push_data(
        wcid,
        true,
        if take_samples(shim, wcid, true, body) {
            &[]
        } else {
            body
        },
    );
}

/// # Safety
///
/// As [`rx_trampoline`]; called in process context from the shim's event
/// work, which the shim cancels before the `Shared` is dropped. The same
/// work first starts the receiver.
unsafe extern "C" fn work_trampoline(ctx: *const c_void, shim: *mut RawShim) -> u32 {
    // SAFETY: see the function's safety section.
    let shared = unsafe { &*ctx.cast::<Shared>() };
    if shared.ready.load(Relaxed) == 0 {
        let Some(shim) = NonNull::new(shim) else {
            return 0;
        };
        // Borrowed: the shim belongs to the bound receiver.
        let shim = ManuallyDrop::new(Shim(shim));
        return Receiver::start(&shim, shared);
    }
    shared.run_events(Port { shim, shared })
}

/// Owns the C shim; dropping it stops and frees all URBs and work.
struct Shim(NonNull<RawShim>);

// SAFETY: the shim's functions may be called from any task context; its URB
// and queue state is protected by the USB core's anchor locks, a spinlock
// and atomics.
unsafe impl Send for Shim {}
// SAFETY: as above.
unsafe impl Sync for Shim {}

impl Shim {
    fn new(intf: &usb::Interface<Core<'_>>, shared: &Shared) -> Result<Self> {
        let mut raw = core::ptr::null_mut();
        // `usb::Interface::as_raw` is private; the type is
        // `#[repr(transparent)]` over `struct usb_interface`.
        let intf = core::ptr::from_ref(intf).cast_mut().cast();
        // SAFETY: `intf` is valid while bound; the shim is stopped in
        // disconnect. `shared` outlives the shim (field order in
        // `ReceiverData`).
        to_result(unsafe {
            ruxone_shim_new(
                intf,
                core::ptr::from_ref(shared).cast(),
                rx_trampoline,
                work_trampoline,
                &mut raw,
            )
        })?;
        NonNull::new(raw).map(Self).ok_or(ENOMEM)
    }

    fn raw(&self) -> *mut RawShim {
        self.0.as_ptr()
    }

    fn port<'a>(&self, shared: &'a Shared) -> Port<'a> {
        Port {
            shim: self.raw(),
            shared,
        }
    }

    fn start_in(&self, ep: u8, buf_len: u32) -> Result {
        // SAFETY: the shim is live; it validates the endpoint.
        to_result(unsafe { ruxone_shim_start_in(self.raw(), ep, buf_len, URBS_PER_EP) })
    }

    fn start_reading(&self) -> Result {
        self.start_in(EP_IN_WLAN, LEN_WLAN)?;
        self.start_in(EP_IN_CMD, LEN_CMD)
    }

    /// IN URBs in flight on `ep` (0: all endpoints), parked ones not counted.
    fn in_flight(&self, ep: u8) -> u32 {
        // SAFETY: the shim is live.
        unsafe { ruxone_shim_in_flight(self.raw(), ep) }
    }

    /// Parked IN URBs, recoveries run and halts cleared on `ep`.
    fn in_recovery(&self, ep: u8) -> [u32; 3] {
        // SAFETY: the shim is live.
        unsafe {
            [
                ruxone_shim_in_parked(self.raw(), ep),
                ruxone_shim_in_recoveries(self.raw(), ep),
                ruxone_shim_in_halts_cleared(self.raw(), ep),
            ]
        }
    }

    fn kill_in(&self) {
        // SAFETY: the shim is live; waits for all IN URBs to finish.
        unsafe { ruxone_shim_kill_in(self.raw()) }
    }

    fn inject_in_error(&self, err: i32) {
        // SAFETY: the shim is live; sleeps while the URBs are killed.
        unsafe { ruxone_shim_inject_in_error(self.raw(), err) }
    }

    fn push(&self, event: Event) -> bool {
        self.port_raw().push(event)
    }

    fn port_raw(&self) -> RawPort {
        RawPort(self.raw())
    }

    fn start_events(&self) {
        // SAFETY: the shim is live.
        unsafe { ruxone_shim_start_events(self.raw()) }
    }

    fn dropped(&self) -> u32 {
        // SAFETY: the shim is live.
        unsafe { ruxone_shim_dropped(self.raw()) }
    }

    fn stop(&self) {
        // SAFETY: the shim is live; stop is idempotent.
        unsafe { ruxone_shim_stop(self.raw()) }
    }
}

impl Shim {
    /// Start the receiver from the event work, soon.
    fn start(&self) {
        // SAFETY: the shim is live.
        unsafe { ruxone_shim_start(self.raw()) }
    }

    /// An attempt to start the receiver begins (event work only).
    fn begin_start(&self) {
        // SAFETY: as for `set_status`.
        unsafe { ruxone_shim_begin_start(self.raw()) }
    }

    /// Publish the receiver's state (event work only).
    fn set_status(&self, status: &ReceiverStatus) {
        // SAFETY: the shim is live and its status files exist until the
        // event work has stopped; `status` is copied, its texts are static.
        unsafe { ruxone_shim_set_status(self.raw(), status) }
    }

    /// Remove the status files and give the receiver's number back; no
    /// battery may be left.
    fn retire(&self) {
        // SAFETY: the shim is live; only disconnect calls this, after the
        // event work has stopped, so nothing else uses them.
        unsafe { ruxone_shim_retire(self.raw()) }
    }
}

impl Drop for Shim {
    fn drop(&mut self) {
        // SAFETY: we own the shim; it is not used after this.
        unsafe { ruxone_shim_free(self.raw()) }
    }
}

/// Synchronous register, command and packet access (may sleep). Borrowed
/// from a live shim for one sequence or one run of the event work.
#[derive(Clone, Copy)]
struct Port<'a> {
    shim: *mut RawShim,
    shared: &'a Shared,
}

/// Queue access of a live shim.
#[derive(Clone, Copy)]
struct RawPort(*mut RawShim);

impl RawPort {
    fn push(self, event: Event) -> bool {
        // From the slot's client, whoever that is.
        let rec = event.to_record(None);
        // SAFETY: the shim is live while a port exists; `rec` holds
        // EVENT_LEN bytes; no body.
        unsafe { ruxone_shim_push(self.0, rec.as_ptr(), core::ptr::null(), 0) }
    }
}

impl Port<'_> {
    /// Take the oldest queued event into `out` (at least RECORD_MAX
    /// bytes); returns its length, 0 if none.
    fn pop(&self, out: &mut [u8]) -> usize {
        if out.len() < RECORD_MAX {
            return 0;
        }
        // SAFETY: the shim is live while a port exists; `out` holds
        // RECORD_MAX bytes.
        unsafe { ruxone_shim_pop(self.shim, out.as_mut_ptr()) as usize }
    }

    fn push(&self, event: Event) -> bool {
        RawPort(self.shim).push(event)
    }

    /// The receiver is being unbound.
    fn stopping(&self) -> bool {
        // SAFETY: the shim is live while a port exists.
        unsafe { ruxone_shim_stopping(self.shim) }
    }

    /// Show `channel` in the receiver's status files (event work only).
    fn publish_channel(&self, channel: u8) {
        // SAFETY: as above; the files exist until the event work stopped.
        unsafe { ruxone_shim_set_channel(self.shim, channel) }
    }

    /// Show the end of the pairing window in the receiver's status files
    /// (event work only).
    fn publish_pairing(&self, until: Option<u64>) {
        // SAFETY: as for `publish_channel`.
        unsafe { ruxone_shim_set_pairing(self.shim, until.unwrap_or(0)) }
    }

    /// The pairing window asked for since the last call, in seconds (0:
    /// close it).
    fn take_pairing(&self) -> Option<u32> {
        // SAFETY: as for `publish_channel`.
        u32::try_from(unsafe { ruxone_shim_take_pairing(self.shim) }).ok()
    }

    /// Where the system is going.
    fn going(&self) -> Going {
        // SAFETY: the shim is live while a port exists.
        match unsafe { ruxone_shim_going(self.shim) } {
            0 => Going::On,
            2 => Going::ToSleep,
            3 => Going::ToHibernate,
            _ => Going::Off,
        }
    }

    /// The controllers are off: let the shutdown or suspend go on.
    fn controllers_off(&self) {
        // SAFETY: as above.
        unsafe { ruxone_shim_controllers_off(self.shim) }
    }

    /// Reset the receiver and bind it anew, soon.
    fn start_over(&self) {
        // SAFETY: as above.
        unsafe { ruxone_shim_start_over(self.shim) }
    }

    /// The receiver may wake the system from suspend.
    fn may_wake(&self) -> bool {
        // SAFETY: as above.
        unsafe { ruxone_shim_may_wake(self.shim) }
    }

    /// Queue a data frame from client `wcid` (the simulated controller),
    /// `protected` as a real one would send it now.
    fn push_data(&self, wcid: u8, protected: bool, body: &[u8]) {
        let Ok(len) = u16::try_from(body.len()) else {
            return;
        };
        let rec = Event::Data {
            wcid,
            protected,
            epoch: self.shared.epoch(),
            len,
        }
        .to_record(None);
        // SAFETY: the shim is live; `rec` holds EVENT_LEN bytes, `body` is
        // valid for its length (the shim refuses more than MAX_BODY).
        unsafe { ruxone_shim_push(self.shim, rec.as_ptr(), body.as_ptr(), len32(body)) };
    }

    fn read_reg(&mut self, address: u32) -> Result<u32> {
        let (request, address) = split(address, REQ_CFG_READ, REQ_READ);
        let mut bytes = [0u8; 4];
        // SAFETY: `bytes` is valid for 4 bytes; the call is synchronous.
        to_result(unsafe {
            ruxone_shim_control_in(
                self.shim,
                request,
                (address >> 16) as u16,
                address as u16,
                bytes.as_mut_ptr(),
                4,
                TIMEOUT_MS,
            )
        })?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn write_reg(&mut self, address: u32, value: u32) -> Result {
        let (request, address) = split(address, REQ_CFG_WRITE, REQ_WRITE);
        let bytes = value.to_le_bytes();
        // SAFETY: `bytes` is valid for 4 bytes; the shim copies it.
        to_result(unsafe {
            ruxone_shim_control_out(
                self.shim,
                request,
                (address >> 16) as u16,
                address as u16,
                bytes.as_ptr(),
                4,
                TIMEOUT_MS,
            )
        })
    }

    fn bulk(&mut self, data: &[u8]) -> Result {
        let len = u32::try_from(data.len()).map_err(|_| EINVAL)?;
        // SAFETY: `data` is valid for `len` bytes; the shim copies it.
        to_result(unsafe {
            ruxone_shim_bulk_out(self.shim, EP_OUT, data.as_ptr(), len, TIMEOUT_MS)
        })
    }

    fn send(&mut self, command: u8, seq: u8, payload: &[u8]) -> Result {
        let len = mcu::packet_len(payload.len());
        let mut packet = KVec::from_elem(0u8, len, GFP_KERNEL)?;
        let n = mcu::encode(command, seq, payload, &mut packet).map_err(|_| EINVAL)?;
        let result = self.bulk(&packet[..n]);
        // Key installs pass through here.
        auth::wipe(&mut packet);
        result
    }

    /// An MCU try got no answer. After two commands without any, nothing but a
    /// reset brings back a receiver that was in use. The reset unbinds the
    /// driver and probes it again; the USB core may drop it without a word, so
    /// it is asked for again after as many tries.
    fn unanswered(&self) {
        let s = self.shared;
        s.unanswered.add(1, Relaxed);
        if s.unanswered.load(Relaxed) < MCU_SILENT {
            return;
        }
        s.unanswered.store(0, Relaxed);
        if s.ready.load(Relaxed) != 0 && !self.stopping() {
            dev_warn!(s.dev, "the receiver stopped answering, resetting it\n");
            self.start_over();
        }
    }

    /// Send a numbered command and wait for its answer on 0x85: done is
    /// success, error fails, retry or no answer within 1 s sends it again
    /// with a new number (`tries` times in all).
    fn confirmed(&mut self, command: u8, payload: &[u8], tries: u32) -> Result {
        let s = self.shared;
        for _ in 0..tries {
            // Nothing reads the answers any more.
            if self.stopping() {
                return Err(ENODEV);
            }
            let seq = s.next_seq();
            s.answer.store(mcu::pending(seq), Relaxed);
            if let Err(e) = self.send(command, seq, payload) {
                s.answer.store(0, Relaxed);
                if e == ETIMEDOUT {
                    self.unanswered();
                }
                return Err(e);
            }
            let start = now_ms();
            let mut answer = 0;
            loop {
                let slot = s.answer.load(Relaxed) & 0xff;
                if slot != 0 {
                    answer = slot;
                    break;
                }
                if now_ms().saturating_sub(start) >= ANSWER_MS {
                    break;
                }
                if self.stopping() {
                    s.answer.store(0, Relaxed);
                    return Err(ENODEV);
                }
                fsleep(Delta::from_micros(500));
            }
            s.answer.store(0, Relaxed);
            // At most ANSWER_MS plus one sleep.
            let waited = now_ms().saturating_sub(start) as u32;
            if answer != 0 {
                s.unanswered.store(0, Relaxed);
            }
            match answer {
                1 => {
                    s.mcu.done.add(1, Relaxed);
                    if waited > s.mcu.max_ms.load(Relaxed) {
                        s.mcu.max_ms.store(waited, Relaxed);
                    }
                    return Ok(());
                }
                2 => {
                    s.mcu.errors.add(1, Relaxed);
                    dev_warn!(s.dev, "MCU command {:#04x}: answered error\n", command);
                    return Err(EIO);
                }
                3 => s.mcu.retries.add(1, Relaxed),
                _ => {
                    s.mcu.timeouts.add(1, Relaxed);
                    dev_warn!(
                        s.dev,
                        "MCU command {:#04x} seq {}: no answer in {} ms\n",
                        command,
                        seq,
                        waited
                    );
                    self.unanswered();
                }
            }
        }
        Err(ETIMEDOUT)
    }
}

/// Firmware start (`loader`).
impl Io for Port<'_> {
    type Error = Error;

    fn read(&mut self, address: u32) -> Result<u32> {
        self.read_reg(address)
    }

    fn write(&mut self, address: u32, value: u32) -> Result {
        self.write_reg(address, value)
    }

    fn command(&mut self, command: u8, seq: u8, payload: &[u8]) -> Result {
        self.send(command, seq, payload)
    }

    fn dev_mode(&mut self, value: u16) -> Result {
        // SAFETY: no data stage.
        to_result(unsafe {
            ruxone_shim_control_out(
                self.shim,
                REQ_DEV_MODE,
                value,
                0,
                core::ptr::null(),
                0,
                TIMEOUT_MS,
            )
        })
    }

    fn sleep_us(&mut self, us: u32) {
        fsleep(Delta::from_micros(i64::from(us)));
    }

    fn now_ms(&self) -> u64 {
        now_ms()
    }

    fn gone(&self, error: &Error) -> bool {
        // An unbind fails transfers too: no reason to go on either.
        *error == ENODEV || self.stopping()
    }
}

/// Radio and clients (`radio`, `client`): every MCU command is confirmed.
impl Mt for Port<'_> {
    type Error = Error;

    fn read(&mut self, address: u32) -> Result<u32> {
        self.read_reg(address)
    }

    fn write(&mut self, address: u32, value: u32) -> Result {
        self.write_reg(address, value)
    }

    fn mcu(&mut self, command: u8, payload: &[u8]) -> Result {
        self.confirmed(command, payload, MCU_TRIES)
    }

    fn mcu_once(&mut self, command: u8, payload: &[u8]) -> Result {
        self.confirmed(command, payload, 1)
    }

    fn packet(&mut self, message: &[u8]) -> Result {
        self.bulk(message)
    }

    fn sleep_ms(&mut self, ms: u32) {
        sleep_ms(i64::from(ms));
    }

    fn step(&mut self, name: &'static str) {
        let m = &self.shared.mcu;
        dev_info!(
            self.shared.dev,
            "radio init: {} (MCU answers so far: {} done, {} retries, {} timeouts, slowest {} ms)\n",
            name,
            m.done.load(Relaxed),
            m.retries.load(Relaxed),
            m.timeouts.load(Relaxed),
            m.max_ms.load(Relaxed)
        );
    }

    fn channels_elsewhere(&self) -> u16 {
        // SAFETY: the shim is live while a port exists.
        unsafe { ruxone_shim_channels_elsewhere(self.shim) }
    }

    fn take_channels(&mut self, channels: u16, seen: u16) -> bool {
        // SAFETY: as above.
        unsafe { ruxone_shim_take_channels(self.shim, channels, seen) }
    }
}

/// Request number and plain address for a register address.
fn split(address: u32, cfg_request: u8, request: u8) -> (u8, u32) {
    if address & loader::CFG != 0 {
        (cfg_request, address & !loader::CFG)
    } else {
        (request, address)
    }
}

fn load_err(dev: &device::Device, what: &str, e: LoadError<Error>) {
    match e {
        LoadError::Io(err) => dev_err!(dev, "{}: transfer failed ({:?})\n", what, err),
        other => dev_err!(dev, "{}: {:?}\n", what, other),
    }
}

/// Address registers as bytes (low word first, two bytes of the high word).
fn address_regs(port: &mut Port<'_>, dw0: u32, dw1: u32) -> Result<[u8; 6]> {
    let lo = port.read_reg(dw0)?.to_le_bytes();
    let hi = port.read_reg(dw1)?.to_le_bytes();
    Ok([lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]])
}

/// Beacons counted by `TX_STA_CNT0` bits 31:16 since its last read.
fn beacon_count(port: &mut Port<'_>) -> Result<(u32, u32)> {
    let value = port.read_reg(radio::TX_STA_CNT0)?;
    Ok((value >> 16, value & 0xffff))
}

const NO_CRYPTO: &CStr = c"the kernel's cryptography failed its test, so no controller can be used";

/// Seen once: a receiver answered everything and sent no beacon, so that no
/// controller could find it, until it was unplugged.
const NO_BEACONS: Failure = Failure::error(
    c"the radio seems to send no beacons; if no controller connects, unplug the receiver and plug it in again",
);

struct Receiver;

/// Per-interface data. Field order matters: `shim` drops (and stops all
/// URBs and work) before `shared`, which they reference.
struct ReceiverData {
    shim: Shim,
    shared: KBox<Shared>,
}

#[cfg(not(ruxone_k72))]
kernel::usb_device_table!(
    RECEIVER_IDS,
    <Receiver as usb::Driver>::IdInfo,
    [
        (
            usb::DeviceId::from_device_interface_number(0x045e, 0x02fe, 0),
            ()
        ),
        (
            usb::DeviceId::from_device_interface_number(0x045e, 0x02e6, 0),
            ()
        ),
        (
            usb::DeviceId::from_device_interface_number(0x045e, 0x02f9, 0),
            ()
        ),
        (
            usb::DeviceId::from_device_interface_number(0x045e, 0x091e, 0),
            ()
        )
    ]
);

#[cfg(ruxone_k72)]
kernel::usb_device_table!(
    RECEIVER_IDS,
    MODULE_RECEIVER_IDS,
    <Receiver as usb::Driver>::IdInfo,
    [
        (
            usb::DeviceId::from_device_interface_number(0x045e, 0x02fe, 0),
            ()
        ),
        (
            usb::DeviceId::from_device_interface_number(0x045e, 0x02e6, 0),
            ()
        ),
        (
            usb::DeviceId::from_device_interface_number(0x045e, 0x02f9, 0),
            ()
        ),
        (
            usb::DeviceId::from_device_interface_number(0x045e, 0x091e, 0),
            ()
        )
    ]
);

impl Receiver {
    /// The channel mode from the `channel` module parameter.
    fn channel_mode(dev: &device::Device) -> Result<ChannelMode> {
        // SAFETY: no arguments; reads a module parameter.
        let param = unsafe { ruxone_shim_param_channel() };
        if param == 0 {
            let preferred = radio::channel_index(radio::DEFAULT_CHANNEL).ok_or(EINVAL)?;
            return Ok(ChannelMode::Auto(preferred));
        }
        u8::try_from(param)
            .ok()
            .and_then(radio::channel_index)
            .map(ChannelMode::Fixed)
            .ok_or_else(|| {
                dev_err!(dev, "channel={} is not a supported channel\n", param);
                EINVAL
            })
    }

    /// The address that the `radio_address` module parameter sets for this
    /// receiver.
    fn given_address(
        dev: &device::Device,
        shim: &Shim,
    ) -> core::result::Result<Option<[u8; 6]>, Failure> {
        // SAFETY: no arguments; a NUL-terminated string that stays as it is
        // while the module is loaded.
        let text = unsafe { CStr::from_ptr(ruxone_shim_param_radio_address()) };
        // SAFETY: the shim is live; the USB device's name stays as it is
        // while its interface is bound.
        let port = unsafe { CStr::from_ptr(ruxone_shim_port(shim.raw())) };
        address::for_port(text.to_bytes(), port.to_bytes()).map_err(|(entry, problem)| {
            dev_err!(dev, "radio_address: entry {} is refused\n", entry);
            Failure::setting(problem.detail())
        })
    }

    /// Say if the radio's address was set by the user or is shared with
    /// another receiver; never the address itself.
    fn check_address(dev: &device::Device, shim: &Shim, address: &[u8; 6], given: bool) {
        if given {
            dev_info!(dev, "radio address set by radio_address; controllers paired before must be paired again\n");
        } else {
            let mut digest = [0u8; auth::DIGEST_LEN];
            // SAFETY: the address is valid for its length; `digest` holds a
            // digest.
            unsafe { ruxone_crypto_sha256(address.as_ptr(), len32(address), digest.as_mut_ptr()) };
            if address::is_counterfeit(&digest) {
                dev_warn!(dev, "counterfeit receivers are known to share this receiver's radio address; if another receiver nearby disturbs it, set one with radio_address\n");
            }
        }
        // SAFETY: the shim is live; `address` holds six bytes.
        let other = unsafe { ruxone_shim_set_address(shim.raw(), address.as_ptr()) };
        if other >= 0 {
            dev_warn!(dev, "rx{} has the same radio address, so controllers may connect to either; set one with radio_address\n", other);
        }
    }

    /// Read back what the radio init set and sample the beacon counter.
    /// Returns whether it counted any; without, it can look twice.
    fn check_radio(
        dev: &device::Device,
        port: &mut Port<'_>,
        address: [u8; 6],
        twice: bool,
    ) -> Result<bool> {
        let mac = address_regs(port, radio::MAC_ADDR_DW0, radio::MAC_ADDR_DW1)?;
        let bssid = address_regs(port, radio::MAC_BSSID_DW0, radio::MAC_BSSID_DW1)?;
        let timer = port.read_reg(radio::BEACON_TIME_CFG)?;
        let sys = port.read_reg(radio::MAC_SYS_CTRL)?;
        let filter = port.read_reg(radio::RX_FILTR_CFG)?;
        let verdict = |ok: bool| if ok { "match" } else { "DIFFER" };
        let mac_ok = verdict(mac == address);
        let bssid_ok = verdict(bssid == address);
        let mut offsets = [0u32; 4];
        for (o, (reg, _)) in offsets.iter_mut().zip(radio::BEACON_OFFSETS) {
            *o = port.read_reg(reg)?;
        }
        dev_info!(
            dev,
            "radio check: MAC address registers {}, BSSID registers {}, BEACON_TIME_CFG {:#010x}, MAC_SYS_CTRL {:#x}, RX_FILTR_CFG {:#x}, BCN_OFFSET {:#010x} {:#010x} {:#010x} {:#010x}\n",
            mac_ok,
            bssid_ok,
            timer,
            sys,
            filter,
            offsets[0],
            offsets[1],
            offsets[2],
            offsets[3]
        );
        for _ in 0..1 + u32::from(twice) {
            // Clear the counter, wait ten beacon intervals, read it again.
            let tsf0 = port.read_reg(radio::TSF_LOW)?;
            beacon_count(port)?;
            let start = now_ms();
            sleep_ms(BEACON_SAMPLE_MS);
            let (beacons, failed) = beacon_count(port)?;
            let tsf1 = port.read_reg(radio::TSF_LOW)?;
            let end = now_ms();
            port.shared.beacon_read_ms.store(end, Relaxed);
            dev_info!(
                dev,
                "beacon counter (TX_STA_CNT0, rt2800 layout assumed): {} beacons, {} failed TX in {} ms; TSF advanced {} us\n",
                beacons,
                failed,
                end.saturating_sub(start),
                tsf1.wrapping_sub(tsf0)
            );
            if beacons > 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Bind only; the event work then starts the receiver (`start`).
    fn bind(intf: &usb::Interface<Core<'_>>) -> Result<ReceiverData> {
        let dev: &device::Device<Core<'_>> = intf.as_ref();
        // SAFETY: `intf` is a live interface.
        let product = unsafe { ruxone_shim_product(core::ptr::from_ref(intf).cast_mut().cast()) };
        // Only for a product ID added through `new_id`.
        let Some(firmware) = fw::file_name(product) else {
            dev_err!(
                dev,
                "product {:04x} is no receiver with a known firmware\n",
                product
            );
            return Err(ENODEV);
        };
        let shared = KBox::new(
            Shared {
                dev: dev.into(),
                firmware,
                transfers: [Atomic::new(0), Atomic::new(0)],
                bytes: [Atomic::new(0), Atomic::new(0)],
                errors: Atomic::new(0),
                last_error: Atomic::new(0),
                streak: [Atomic::new(0), Atomic::new(0)],
                queued: Atomic::new(0),
                data_frames: Atomic::new(0),
                stale: Atomic::new(0),
                strangers: Atomic::new(0),
                answer: Atomic::new(0),
                seq: Atomic::new(0),
                mcu: McuStats {
                    done: Atomic::new(0),
                    retries: Atomic::new(0),
                    timeouts: Atomic::new(0),
                    errors: Atomic::new(0),
                    max_ms: Atomic::new(0),
                },
                unanswered: Atomic::new(0),
                beacon_read_ms: Atomic::new(0),
                radio_address: Atomic::new(0),
                epoch: Atomic::new(0),
                dropped_before_ready: Atomic::new(0),
                session: Exclusive::new(None),
                ready: Atomic::new(0),
                starts: Atomic::new(0),
                uploaded: Atomic::new(0),
                port_reset: Atomic::new(0),
                retry: Exclusive::new(Retry::new()),
                record: Exclusive::new(KVec::from_elem(0u8, RECORD_MAX, GFP_KERNEL)?),
            },
            GFP_KERNEL,
        )?;
        let shim = Shim::new(intf, &shared)?;
        shim.start();
        Ok(ReceiverData { shim, shared })
    }

    /// One attempt to start the receiver, from the event work, and its
    /// result in the status files. Returns the delay until the next attempt
    /// (0: none).
    ///
    /// Not inlined: in [`work_trampoline`] it would take stack from every
    /// event handled.
    #[inline(never)]
    fn start(shim: &Shim, shared: &Shared) -> u32 {
        let dev = &*shared.dev;
        shared.starts.add(1, Relaxed);
        shim.begin_start();
        let mut sha256 = None;
        let mut result = Self::bring_up(dev, shim, shared, &mut sha256);
        if matches!(&result, Err(f) if *f == NO_BEACONS) {
            // Loading the firmware again did not bring them back; this did
            // after the wake function was undone.
            dev_warn!(dev, "the radio sends no beacons, resetting the USB port\n");
            shim.kill_in();
            shim.port(shared).take_channels(0, 0);
            // SAFETY: the shim is live.
            unsafe { ruxone_shim_clear_address(shim.raw()) };
            // From now on it is used as it is.
            shared.port_reset.store(1, Relaxed);
            // SAFETY: the shim is live, this is its event work, and nobody
            // reads the receiver.
            let reset = unsafe { ruxone_shim_reset_port(shim.raw()) };
            if reset != 0 {
                dev_err!(dev, "USB port not reset ({})\n", reset);
            }
            result = Self::bring_up(dev, shim, shared, &mut sha256);
        }
        let (state, detail, channel) = match &result {
            Ok((channel, warning)) => (
                Phase::Ready,
                warning.map_or(core::ptr::null(), |w| w.as_ptr().cast()),
                *channel,
            ),
            Err(f) => (f.state, f.detail.as_ptr().cast(), 0),
        };
        if result.is_err() {
            // The next attempt starts from a receiver nobody reads.
            shim.kill_in();
            shim.port(shared).take_channels(0, 0);
            // SAFETY: the shim is live.
            unsafe { ruxone_shim_clear_address(shim.raw()) };
        }
        if shim.port(shared).stopping() {
            // Unbound or unplugged meanwhile: no failure to report.
            return 0;
        }
        shim.set_status(&ReceiverStatus {
            detail,
            firmware_name: shared.firmware.as_ptr().cast(),
            state: state as u8,
            channel,
            firmware_loaded: sha256.is_some(),
            firmware_sha256: sha256.unwrap_or_default(),
        });
        let failure = match result {
            Ok(_) => {
                // From now on this work handles events.
                shared.ready.store(1, Relaxed);
                shim.start_events();
                dev_info!(
                    dev,
                    "ready: IN URBs reading 0x84 {}, 0x85 {}; pairing with the receiver button\n",
                    shim.in_flight(EP_IN_WLAN),
                    shim.in_flight(EP_IN_CMD)
                );
                return 0;
            }
            Err(f) => f,
        };
        let (new, wait) = shared
            .retry
            .with(|r| r.failed(failure))
            .unwrap_or((true, Some(status::RETRY_MS)));
        match wait {
            Some(ms) if new => dev_err!(
                dev,
                "not started: {:?}; trying again, first in {} s\n",
                failure.detail,
                ms / 1000
            ),
            None if new => dev_err!(dev, "not started: {:?}\n", failure.detail),
            _ => {}
        }
        wait.unwrap_or(0)
    }

    /// Firmware, radio and session. `sha256` gets the firmware's digest.
    /// Returns the channel and a warning for the user, if any.
    ///
    /// Not inlined: its frame holds the new state, almost a third of the
    /// kernel's stack, and is gone while the port is reset.
    #[inline(never)]
    fn bring_up(
        dev: &device::Device,
        shim: &Shim,
        shared: &Shared,
        sha256: &mut Option<[u8; auth::DIGEST_LEN]>,
    ) -> core::result::Result<(u8, Option<&'static CStr>), Failure> {
        const NO_ANSWER: Failure = Failure::error(c"the receiver does not answer");
        const NO_FIRMWARE_START: Failure = Failure::error(c"the firmware did not start");
        const NO_RADIO: Failure = Failure::error(c"the radio did not start");
        const NO_MEMORY: Failure = Failure::error(c"out of memory");
        let no_reading = |e| if e == ENOMEM { NO_MEMORY } else { NO_ANSWER };

        let mode = Self::channel_mode(dev)
            .map_err(|_| Failure::setting(c"the channel parameter is not a supported channel"))?;
        let given = Self::given_address(dev, shim)?;
        let drivers = State::no_drivers().map_err(|_| NO_MEMORY)?;
        // Quiet: a missing file is looked for again and again.
        let file = Firmware::request_nowarn(shared.firmware, dev).map_err(|e| {
            Failure::no_firmware(if e == ENOENT {
                c"firmware file not found"
            } else {
                c"firmware file not readable"
            })
        })?;
        let image = fw::Image::parse(file.data())
            .map_err(|_| Failure::no_firmware(c"firmware file damaged"))?;
        let mut digest = [0u8; auth::DIGEST_LEN];
        // SAFETY: the image is valid for its length; `digest` holds a digest.
        unsafe {
            ruxone_crypto_sha256(
                file.data().as_ptr(),
                len32(file.data()),
                digest.as_mut_ptr(),
            )
        };
        *sha256 = Some(digest);
        let mut io = shim.port(shared);

        let mut fce = Err(EIO);
        for _ in 0..FIRST_READ_TRIES {
            fce = io.read_reg(loader::FCE_DMA_ADDR);
            if fce.is_ok() {
                break;
            }
            sleep_ms(10);
        }
        let fce = fce
            .inspect_err(|e| dev_err!(dev, "first register read failed ({:?})\n", e))
            .map_err(|_| NO_ANSWER)?;
        let mac = io.read_reg(loader::MAC_CSR0).map_err(|_| NO_ANSWER)?;
        // The register reads 0 after a start that did not come up, too, but
        // the MCU may have left its ROM then.
        let warm = fce != 0 || shared.uploaded.load(Relaxed) != 0;
        dev_info!(
            dev,
            "probe: FCE_DMA_ADDR {:#010x} ({}), MAC_CSR0 {:#010x}\n",
            fce,
            if warm { "warm" } else { "cold" },
            mac
        );

        dev_info!(
            dev,
            "firmware {:?}: {} bytes, ILM {} + DLM {}, build {:#06x}, version {:#06x}\n",
            shared.firmware,
            file.data().len(),
            image.ilm.len(),
            image.dlm.len(),
            image.build_version,
            image.firmware_version
        );

        let load = |what: &str, e| {
            load_err(dev, what, e);
            NO_FIRMWARE_START
        };
        if warm {
            // A warm receiver: keep both IN endpoints read while the MAC
            // stops, then stop reading and reset the MCU to ROM.
            shim.start_reading().map_err(no_reading)?;
            loader::stop_mac(&mut io).map_err(|e| load("MAC stop", e))?;
            sleep_ms(DRAIN_MS);
            shim.kill_in();
            let report = loader::reset_to_rom(&mut io).map_err(|e| load("warm reset", e))?;
            let after = io.read_reg(loader::FCE_DMA_ADDR).map_err(|_| NO_ANSWER)?;
            dev_info!(
                dev,
                "warm reset: drained {}+{} IN transfers, MTCMOS ack {}, MAC_CSR0 {:#010x}, FCE_DMA_ADDR now {:#010x}\n",
                shared.transfers[0].load(Relaxed),
                shared.transfers[1].load(Relaxed),
                report.mtcmos_ack,
                report.mac_csr0,
                after
            );
        }

        let chunks = loader::upload(&mut io, &image).map_err(|e| load("upload", e))?;
        // An upload that broke off needs no mark: the MCU is still in its
        // ROM, or the register holds the address of the last chunk.
        shared.uploaded.store(1, Relaxed);
        loader::start(&mut io).map_err(|e| load("firmware start", e))?;
        loader::settle(&mut io).map_err(|e| load("firmware start", e))?;
        let running = loader::wait_running(&mut io).map_err(|e| load("firmware start", e))?;
        let mac = io.read_reg(loader::MAC_CSR0).map_err(|_| NO_ANSWER)?;
        dev_info!(
            dev,
            "firmware running ({} path, {} chunks): FCE_DMA_ADDR {:#010x}, MAC_CSR0 {:#010x}\n",
            if warm { "ROM reset" } else { "cold" },
            chunks,
            running,
            mac
        );
        drop(file);

        shim.start_reading().map_err(no_reading)?;
        let started = now_ms();
        let radio = match radio::init(&mut io, mode, given) {
            Ok(radio) => radio,
            Err(e) => {
                let _ = radio::quiesce(&mut io);
                dev_err!(dev, "radio init failed: {:?}\n", e);
                return Err(NO_RADIO);
            }
        };
        let m = &shared.mcu;
        dev_info!(
            dev,
            "radio on: chip {:#06x}, channel {} ({}), alternates {:?}, {} MCU commands answered done ({} retries, {} timeouts, slowest {} ms), {} ms\n",
            radio.chip_id,
            radio.current().index,
            if matches!(mode, ChannelMode::Auto(_)) { "survey" } else { "fixed" },
            radio.alternates,
            m.done.load(Relaxed),
            m.retries.load(Relaxed),
            m.timeouts.load(Relaxed),
            m.max_ms.load(Relaxed),
            now_ms().saturating_sub(started)
        );
        if let Some(loads) = radio.loads {
            for (c, l) in radio::CHANNELS.iter().zip(loads) {
                dev_info!(
                    dev,
                    "survey channel {:3}: busy {}.{:03} % (idle {} us, busy {} us, ED-CCA {} us)\n",
                    c.index,
                    l.busy_milli_percent().unwrap_or(0) / 1000,
                    l.busy_milli_percent().unwrap_or(0) % 1000,
                    l.idle_us,
                    l.busy_us,
                    l.ed_cca_us
                );
            }
        }
        if io.channels_elsewhere() & radio::channel_bit(radio.channel) != 0 {
            dev_info!(
                dev,
                "another receiver is on channel {} too\n",
                radio.current().index
            );
        }
        Self::check_address(dev, shim, &radio.address, given.is_some());
        // What the counter says is known for this model only.
        let counted = fw::counts_beacons(shared.firmware);
        let checked = Self::check_radio(dev, &mut io, radio.address, counted);
        if matches!(checked, Ok(false)) {
            // After a port reset it is used all the same: a counter that
            // never moves does not prove a silent radio.
            if counted && shared.port_reset.load(Relaxed) == 0 {
                let _ = radio::quiesce(&mut io);
                return Err(NO_BEACONS);
            }
            dev_warn!(dev, "no beacons counted; if no controller connects, unplug the receiver and plug it in again\n");
        }
        // SAFETY: only reads a module parameter.
        if unsafe { ruxone_shim_param_test_auth_fail() } {
            dev_warn!(
                dev,
                "test_auth_fail is set: no controller can authenticate, their links are not encrypted\n"
            );
        }
        // SAFETY: no arguments; reads a module parameter.
        let refuse = unsafe { ruxone_shim_param_test_start_errors() };
        if checked.is_err() || shared.starts.load(Relaxed) <= refuse {
            let _ = radio::quiesce(&mut io);
            return Err(NO_RADIO);
        }

        // Events seen before now (the warm drain, the promiscuous survey)
        // are stale or not for us: drop them.
        let mut stale = 0u32;
        shared.record.with(|buf| {
            while io.pop(buf) > 0 {
                stale = stale.wrapping_add(1);
            }
        });
        // From here on association requests are matched to the radio address
        // and queued (before, they are ignored): after the drain, so that a
        // controller that already saw the beacon is answered.
        shared.set_radio_address(radio.address);
        let lost = shim.dropped();
        shared.dropped_before_ready.store(lost, Relaxed);
        if stale > 0 || lost > 0 {
            dev_info!(
                dev,
                "dropped {} events queued before ready ({} more lost to a full queue)\n",
                stale,
                lost
            );
        }
        let started = now_ms();
        let auth_allowed = match crypto_self_test() {
            Ok(()) => {
                dev_info!(
                    dev,
                    "crypto self-test passed (SHA-256, HMAC-SHA256, ECDH P-256, full authentication exchange with recorded values) in {} ms\n",
                    now_ms().saturating_sub(started)
                );
                true
            }
            Err(what) => {
                dev_err!(
                    dev,
                    "crypto self-test failed ({}): controllers will not be authenticated\n",
                    what
                );
                false
            }
        };
        // SAFETY: no arguments; reads a module parameter (at most 100).
        let busy = unsafe { ruxone_shim_param_test_busy() } * 1000;
        if busy > 0 {
            dev_info!(dev, "test: taking the channel as {} % busy\n", busy / 1000);
        }
        let policy = channel::Policy::new((busy > 0).then_some(busy)).rank_again();
        let channel = radio.current().index;
        let mut state = State::new(Session::new(radio), auth_allowed, policy, drivers);
        // SAFETY: no arguments; reads a module parameter.
        let pads = (unsafe { ruxone_shim_param_test_gip() } as usize).min(TEST_PADS);
        // SAFETY: no arguments; the parameter's text is NUL-terminated and
        // never changes.
        let models = unsafe { CStr::from_ptr(ruxone_shim_param_test_pads()) }.to_bytes();
        for (i, slot) in state.tests.iter_mut().enumerate().take(pads) {
            // One: it leaves at the rumble stop. More: the first leaves with
            // its motors running and joins again once, the others stay; the
            // second also when told to switch off, and it tells no serial
            // number.
            let (when, rejoins) = match (pads, i) {
                (1, _) => (Leave::AtStop, 0),
                (_, 0) => (Leave::WhileRunning, 1),
                _ => (Leave::Never, 0),
            };
            let (model, accessory) = loopback::from_list(models, i).unwrap_or_else(|| {
                dev_warn!(
                    dev,
                    "test_pads: entry {} is unknown, a Series S instead\n",
                    i + 1
                );
                (Model::SeriesS, None)
            });
            let mut address = TEST_GIP_ADDRESS;
            address[5] += i as u8;
            let test = KernelCrypto::new()
                .and_then(|c| Loopback::new(c).map_err(Error::from_errno))
                .and_then(|loopback| {
                    KBox::new(
                        GipTest {
                            loopback: loopback
                                .leave(when)
                                .with_model(model)
                                .with_accessory(accessory)
                                .ignore_power_off(i == 1)
                                .no_serial(i == 1),
                            address,
                            rejoins,
                            wcid: None,
                            keys_agree: None,
                            started: 0,
                            left: false,
                        },
                        GFP_KERNEL,
                    )
                    .map_err(Error::from)
                });
            match test {
                Ok(t) => *slot = Some(t),
                Err(e) => dev_err!(dev, "test: simulated controller not set up ({:?})\n", e),
            }
        }
        shared.session.with(|s| *s = Some(state));
        // SAFETY: no arguments; reads a module parameter.
        if unsafe { ruxone_shim_param_test_events() } {
            let test = [0x02, 0, 0, 0, 0, 0x01];
            dev_info!(dev, "test: queueing pair button, association, repeated association and disassociation of a test address\n");
            for e in [
                Event::PairingButton,
                Event::Association(test),
                Event::Association(test),
                // The repeated one gets another slot.
                Event::Disassociation(2),
            ] {
                shim.push(e);
            }
        }
        // After the `test_events` ones, which expect clients 1 and 2.
        let tests = shared
            .session
            .with(|s| {
                s.as_ref()
                    .map(|s| s.tests.each_ref().map(|t| t.as_ref().map(|t| t.address)))
            })
            .flatten()
            .unwrap_or_default();
        for address in tests.into_iter().flatten() {
            dev_info!(dev, "test: associating a simulated controller at a test address for the GIP handshake and authentication\n");
            shim.push(Event::Association(address));
        }
        // SAFETY: no arguments; reads a module parameter.
        let inject = unsafe { ruxone_shim_param_test_in_error() };
        if inject > 0 {
            // Before the event work starts, so no MCU command of the event
            // work waits on an endpoint under recovery.
            dev_info!(dev, "test: ending all IN URBs with error -{}\n", inject);
            shim.inject_in_error(-inject);
            let start = now_ms();
            while shim.in_flight(0) < 2 * URBS_PER_EP
                && now_ms().saturating_sub(start) < RECOVERY_WAIT_MS
            {
                sleep_ms(10);
            }
            dev_info!(
                dev,
                "test: IN URBs reading again after {} ms: 0x84 {}, 0x85 {}\n",
                now_ms().saturating_sub(start),
                shim.in_flight(EP_IN_WLAN),
                shim.in_flight(EP_IN_CMD)
            );
        }
        let beacons = !counted || !matches!(checked, Ok(false));
        let warning = if !auth_allowed {
            Some(NO_CRYPTO)
        } else {
            (!beacons).then_some(NO_BEACONS.detail)
        };
        Ok((channel, warning))
    }
}

impl usb::Driver for Receiver {
    type IdInfo = ();
    type Data<'bound> = ReceiverData;
    const ID_TABLE: usb::IdTable<Self::IdInfo> = &RECEIVER_IDS;

    #[cfg(not(ruxone_k72))]
    fn probe<'bound>(
        intf: &'bound usb::Interface<Core<'_>>,
        _id: &usb::DeviceId,
        _info: Option<&'bound Self::IdInfo>,
    ) -> impl PinInit<Self::Data<'bound>, Error> + 'bound {
        Self::bind(intf)
    }

    #[cfg(ruxone_k72)]
    fn probe<'bound>(
        intf: &'bound usb::Interface<Core<'_>>,
        _id: &usb::DeviceId,
        _info: &'bound Self::IdInfo,
    ) -> impl PinInit<Self::Data<'bound>, Error> + 'bound {
        Self::bind(intf)
    }

    fn disconnect<'bound>(intf: &'bound usb::Interface<Core<'_>>, data: Pin<&Self::Data<'bound>>) {
        // The shim asked for a soft unbind: on rmmod or a sysfs unbind the
        // endpoints stay enabled and the IN URBs run until `stop` below, so
        // the rumble stops can still go out as bulk OUT packets. After an
        // unplug the USB core has ended every transfer already; nonzero
        // counts then are completions still being given back, and the
        // sends below fail harmlessly.
        let at_disconnect = [
            data.shim.in_flight(EP_IN_WLAN),
            data.shim.in_flight(EP_IN_CMD),
        ];
        let recovery = [
            data.shim.in_recovery(EP_IN_WLAN),
            data.shim.in_recovery(EP_IN_CMD),
        ];
        let s = &*data.shared;
        let dropped = data
            .shim
            .dropped()
            .wrapping_sub(s.dropped_before_ready.load(Relaxed));
        // No completion, recovery or event work runs after this, so the
        // session is free for disconnect.
        data.shim.stop();
        let dev: &device::Device<Core<'_>> = intf.as_ref();
        let mut port = data.shim.port(s);
        // Stop every pad's motors while the radio still sends, then remove
        // the input devices (before the shim is freed: their FF callbacks
        // kick it) and the clients' GIP state.
        let session = s
            .session
            .with(|state| {
                state.as_mut().map(|x| {
                    let stops = x.stop_all_rumble(dev, &mut port);
                    for wcid in 1..=MAX_CLIENTS {
                        x.log_frames(dev, wcid);
                    }
                    let pads = x.remove_pads(dev);
                    let moves = (x.channel.stats, x.session.radio.current().index);
                    // Told so just before: keep the radio as it is.
                    let armed = x.closing.is_armed() && port.going() == Going::ToSleep;
                    (
                        x.session.stats,
                        x.session.client_count(),
                        stops,
                        pads,
                        moves,
                        armed,
                    )
                })
            })
            .flatten();
        // The batteries named after it are gone.
        data.shim.retire();
        if session.is_none() {
            // A start in progress gave up and stopped the radio itself.
            dev_info!(dev, "unbound before the receiver was ready\n");
            return;
        }
        if session.is_some_and(|(_, _, stops, ..)| stops > 0) {
            sleep_ms(STOP_AIR_MS);
        }
        let armed = session.is_some_and(|(.., armed)| armed);
        let beacons = if armed {
            None
        } else {
            beacon_count(&mut port).ok()
        };
        let since = now_ms().saturating_sub(s.beacon_read_ms.load(Relaxed));
        // Stop the beacon and receive with register writes; fails
        // harmlessly if the receiver was unplugged.
        let quiesced = !armed && radio::quiesce(&mut port).is_ok();
        if let Some((st, clients, stops, pads, (moves, channel), _)) = session {
            dev_info!(
                dev,
                "clients: {} buttons, {} pair responses, {} associations, {} repeats answered, {} removals, {} failures, {} still associated; at unbind {} rumble stops sent, {} input devices removed\n",
                st.buttons,
                st.pair_responses,
                st.associations,
                st.reassociations,
                st.removals,
                st.failures,
                clients,
                stops,
                pads
            );
            dev_info!(
                dev,
                "channel: on {} at the end, alternates advertised anew {} times, {} moves, {} controllers followed, {} lost by a move\n",
                channel,
                moves.refreshed,
                moves.moves,
                moves.followed,
                moves.lost
            );
        }
        if let Some((b, f)) = beacons {
            dev_info!(
                dev,
                "beacon counter: {} beacons, {} failed TX in the last {} ms\n",
                b,
                f,
                since
            );
        }
        let strangers = s.strangers.load(Relaxed);
        if strangers > 0 {
            dev_info!(
                dev,
                "{} frames ignored: from the controller that had the slot before\n",
                strangers
            );
        }
        dev_info!(
            dev,
            "unbound: IN 0x84 {} transfers/{} B, 0x85 {}/{} B, {} events queued ({} dropped after ready), {} data frames, {} stale answers, errors {} (last {}), MCU {} done/{} retries/{} timeouts/{} errors; IN 0x84 parked/recoveries/halts cleared {:?}, 0x85 {:?}; IN URBs in flight at disconnect {}+{}, after stop {}; radio {}\n",
            s.transfers[0].load(Relaxed),
            s.bytes[0].load(Relaxed),
            s.transfers[1].load(Relaxed),
            s.bytes[1].load(Relaxed),
            s.queued.load(Relaxed),
            dropped,
            s.data_frames.load(Relaxed),
            s.stale.load(Relaxed),
            s.errors.load(Relaxed),
            s.last_error.load(Relaxed),
            s.mcu.done.load(Relaxed),
            s.mcu.retries.load(Relaxed),
            s.mcu.timeouts.load(Relaxed),
            s.mcu.errors.load(Relaxed),
            recovery[0],
            recovery[1],
            at_disconnect[0],
            at_disconnect[1],
            data.shim.in_flight(0),
            match (armed, quiesced) {
                (true, _) => "waits for a controller to wake the system",
                (_, true) => "stopped",
                _ => "not reachable",
            }
        );
    }
}

/// The device class `/sys/class/ruxone`, there while the module is loaded.
struct Class;

impl Class {
    fn register() -> Result<Self> {
        // SAFETY: called once, from the module's init.
        to_result(unsafe { ruxone_class_register() })?;
        Ok(Self)
    }
}

impl Drop for Class {
    fn drop(&mut self) {
        // SAFETY: registered by `register`; no receiver is left.
        unsafe { ruxone_class_unregister() }
    }
}

/// What `module_usb_driver!` would define, and the class. Field order
/// matters: the driver, and with it every receiver, goes before the class.
#[pin_data]
struct RuxoneModule {
    #[pin]
    _driver: kernel::driver::Registration<usb::Adapter<Receiver>>,
    _class: Class,
}

impl kernel::InPlaceModule for RuxoneModule {
    fn init(module: &'static ThisModule) -> impl PinInit<Self, Error> {
        try_pin_init!(Self {
            _class: Class::register()?,
            _driver <- kernel::driver::Registration::new(
                <Self as kernel::ModuleMetadata>::NAME,
                module,
            ),
        })
    }
}

module! {
    type: RuxoneModule,
    name: "ruxone",
    authors: ["ruxone contributors"],
    description: "Xbox Wireless receivers (045e:02fe, 02e6, 02f9, 091e) and their controllers",
    license: "GPL",
    firmware: [
        "xone_dongle_02fe.bin",
        "xone_dongle_02e6.bin",
        "xone_dongle_02f9.bin",
        "xone_dongle_091e.bin",
    ],
}
