// SPDX-License-Identifier: GPL-2.0-or-later
//! Gamepad driver: what an identified controller is (class, interfaces,
//! paddles), the capabilities of its input device, GIP input reports and
//! the Guide button to Linux input events, and force-feedback rumble to the
//! GIP rumble packet with xone's rate limit.
//!
//! Above the GIP layer and independent of any transport. Layout and evdev
//! conventions follow xone `driver/gamepad.c` and `bus/protocol.c` via
//! ruxone-us `crates/controller` and `crates/protocol`, whose report layout
//! and button bits were checked with evdev on an Xbox One (`045e:02ea`) and
//! a Series S (`045e:0b12`). The Elite paddles and profiles follow xone and
//! mainline `xpad.c` from source; no Elite was tested. Pure `core` code,
//! unit-tested on the host.
//!
//! Unlike ruxone-us, which keeps the last value of every control for
//! uinput, the decoders here emit every control of a report: the kernel's
//! input core drops values that did not change.

use crate::gip::DeviceId;
use core::ffi::CStr;

#[path = "driver.rs"]
mod driver;
pub(crate) use driver::{Capabilities, GipDriver, Put};
#[path = "instrument.rs"]
mod instrument;
pub(crate) use instrument::Instrument;
#[path = "setup.rs"]
mod setup;
pub(crate) use setup::{Ask, Heard, Setup};
#[path = "stick.rs"]
mod stick;
pub(crate) use stick::ArcadeStick;
#[path = "wheel.rs"]
mod wheel;
pub(crate) use wheel::{Wheel, WheelSetup};

pub(crate) const EV_KEY: u16 = 0x01;
pub(crate) const EV_ABS: u16 = 0x03;

pub(crate) const KEY_RECORD: u16 = 0xa7;
pub(crate) const BTN_A: u16 = 0x130;
pub(crate) const BTN_B: u16 = 0x131;
pub(crate) const BTN_X: u16 = 0x133;
pub(crate) const BTN_Y: u16 = 0x134;
pub(crate) const BTN_TL: u16 = 0x136;
pub(crate) const BTN_TR: u16 = 0x137;
/// Only on arcade sticks.
pub(crate) const BTN_TL2: u16 = 0x138;
pub(crate) const BTN_TR2: u16 = 0x139;
pub(crate) const BTN_SELECT: u16 = 0x13a;
pub(crate) const BTN_START: u16 = 0x13b;
pub(crate) const BTN_MODE: u16 = 0x13c;
pub(crate) const BTN_THUMBL: u16 = 0x13d;
pub(crate) const BTN_THUMBR: u16 = 0x13e;
/// Elite paddles (mainline xpad): upper left, upper right, lower left,
/// lower right.
pub(crate) const BTN_GRIPL: u16 = 0x224;
pub(crate) const BTN_GRIPR: u16 = 0x225;
pub(crate) const BTN_GRIPL2: u16 = 0x226;
pub(crate) const BTN_GRIPR2: u16 = 0x227;

pub(crate) const ABS_X: u16 = 0x00;
pub(crate) const ABS_Y: u16 = 0x01;
pub(crate) const ABS_Z: u16 = 0x02;
pub(crate) const ABS_RX: u16 = 0x03;
pub(crate) const ABS_RY: u16 = 0x04;
pub(crate) const ABS_RZ: u16 = 0x05;
pub(crate) const ABS_WHEEL: u16 = 0x08;
pub(crate) const ABS_GAS: u16 = 0x09;
pub(crate) const ABS_BRAKE: u16 = 0x0a;
/// This and the next two are proposed with `xbox_gip` v7; no released
/// kernel names them, but every one passes the codes on.
pub(crate) const ABS_CLUTCH: u16 = 0x0b;
pub(crate) const ABS_HANDBRAKE: u16 = 0x0c;
pub(crate) const ABS_SHIFTER: u16 = 0x0d;
pub(crate) const ABS_HAT0X: u16 = 0x10;
pub(crate) const ABS_HAT0Y: u16 = 0x11;
/// Selected onboard profile (Elite, Adaptive).
pub(crate) const ABS_PROFILE: u16 = 0x21;

/// GIP input report (not INTERNAL).
pub(crate) const CMD_INPUT: u8 = 0x20;
/// Elite Series 2 raw report with the paddles, firmware 5.11 and later (not
/// INTERNAL; xone `GIP_CMD_FIRMWARE`).
pub(crate) const CMD_RAW_REPORT: u8 = 0x0c;
/// GIP system command carrying the Guide button (INTERNAL).
pub(crate) const CMD_VIRTUAL_KEY: u8 = 0x07;
/// GIP rumble command (xone `GIP_CMD_RUMBLE`).
pub(crate) const CMD_RUMBLE: u8 = 0x09;
/// Undocumented vendor command asking an Elite Series 2 for raw reports
/// (xone `gip_init_extra_data`, xpad `extra_input_packet_init`).
pub(crate) const CMD_RAW_REPORT_REQUEST: u8 = 0x4d;
pub(crate) const RAW_REPORT_REQUEST: [u8; 2] = [0x07, 0x00];
/// The only virtual key xone accepts (`GIP_VKEY_LEFT_WIN`).
pub(crate) const VIRTUAL_KEY_GUIDE: u8 = 0x5b;

/// xone registers its gamepads as `BUS_VIRTUAL`.
pub(crate) const BUS_VIRTUAL: u16 = 0x06;

/// xone `GIP_GP_NAME`.
const PAD_NAME: &CStr = c"Microsoft Xbox Controller";
const STICK_NAME: &CStr = c"Xbox Arcade Stick";
const WHEEL_NAME: &CStr = c"Xbox Racing Wheel";

const GUID_LENGTH: usize = 16;
/// Interface announcing the Share button (xone `gip_gamepad_guid_share`,
/// `ecddd2fe-d387-4294-bd96-1a712e3dc77d`), in wire byte order.
const GUID_SHARE: [u8; GUID_LENGTH] = [
    0xfe, 0xd2, 0xdd, 0xec, 0x87, 0xd3, 0x94, 0x42, 0xbd, 0x96, 0x1a, 0x71, 0x2e, 0x3d, 0xc7, 0x7d,
];
/// Interface announcing two trailing u32 counters in each input report
/// (xone `gip_gamepad_guid_dli`, `87f2e56b-c3bb-49b1-8265-fffff37799ee`).
const GUID_DLI: [u8; GUID_LENGTH] = [
    0x6b, 0xe5, 0xf2, 0x87, 0xbb, 0xc3, 0xb1, 0x49, 0x82, 0x65, 0xff, 0xff, 0xf3, 0x77, 0x99, 0xee,
];

/// Identify reply: a 16-byte header, then a table of 16-bit offsets.
const IDENTIFY_HEADER: usize = 16;
const IDENTIFY_CLASSES_FIELD: usize = 10;
const IDENTIFY_INTERFACES_FIELD: usize = 12;

/// Length of the common input prefix (xone `gip_gamepad_pkt_input`).
const INPUT_PREFIX: usize = 14;
/// The Share byte sits this far from the end of the report (xone
/// `GIP_GP_BTN_SHARE_OFFSET`), plus the DLI counters when present.
const SHARE_FROM_END: usize = 18;
const DLI_LENGTH: usize = 8;

const VENDOR_MICROSOFT: u16 = 0x045e;
const PRODUCT_ELITE: u16 = 0x02e3;
const PRODUCT_ELITE_2: u16 = 0x0b00;
const PRODUCT_ADAPTIVE: u16 = 0x0b0a;

/// Highest rumble level of a motor (xone `GIP_GP_RUMBLE_MAX`).
pub(crate) const RUMBLE_MAX: u8 = 100;
/// Minimum gap between two rumble packets (xone `GIP_GP_RUMBLE_DELAY`).
pub(crate) const RUMBLE_GAP_MS: u64 = 10;
/// Both main motors in the rumble test, and how long (ruxone-us).
pub(crate) const TEST_LEVEL: u8 = RUMBLE_MAX / 2;
pub(crate) const TEST_MS: u64 = 600;
/// A trigger pulled all the way.
const TRIGGER_MAX: u16 = 1023;
/// Change of a trigger motor's level that is sent for a moved trigger in
/// strong rumble.
const TRIGGER_STEP: u8 = 10;
/// Motor mask of xone's rumble packet: both triggers and both main motors.
const MOTORS_ALL: u8 = 0x0f;

/// Where an Elite controller reports its paddles and profile.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum Paddles {
    #[default]
    None,
    /// Elite (Series 1): byte 28 of the input report.
    Elite,
    /// Elite Series 2 before firmware 5.0: byte 14, profile in 15.
    Elite2Old,
    /// Elite Series 2, firmware 5.0 to 5.10: byte 18, profile in 19.
    Elite2Early5,
    /// Elite Series 2 from firmware 5.11: a raw report, sent once asked for.
    Elite2Raw,
}

/// What the identify reply and the announce say about the input report.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Features {
    /// Reports carry a Share button byte (seen on the Series S).
    pub(crate) share: bool,
    /// Reports end with two u32 counters (seen on the Xbox One and the
    /// Series S).
    pub(crate) dli: bool,
    pub(crate) paddles: Paddles,
    /// Adaptive Controller: reports carry the selected profile.
    pub(crate) adaptive: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IdentifyError {
    Truncated,
}

/// The table of a reassembled identify reply.
pub(crate) fn identify_table(identify: &[u8]) -> Result<&[u8], IdentifyError> {
    // xone: at least `sizeof(struct gip_pkt_identify)` (16 + 8 offsets).
    if identify.len() < IDENTIFY_HEADER + 16 {
        return Err(IdentifyError::Truncated);
    }
    Ok(&identify[IDENTIFY_HEADER..])
}

/// `table` must come from [`identify_table`], `field` be at most 14.
pub(crate) fn table_offset(table: &[u8], field: usize) -> usize {
    usize::from(u16::from_le_bytes([table[field], table[field + 1]]))
}

/// The interface GUIDs of an identify reply (xone `gip_parse_identify`).
fn interfaces(identify: &[u8]) -> Result<&[u8], IdentifyError> {
    let table = identify_table(identify)?;
    let offset = table_offset(table, IDENTIFY_INTERFACES_FIELD);
    if offset == 0 {
        return Ok(&[]);
    }
    let count = usize::from(*table.get(offset).ok_or(IdentifyError::Truncated)?);
    let start = offset + 1;
    table
        .get(start..start + count * GUID_LENGTH)
        .ok_or(IdentifyError::Truncated)
}

impl Features {
    /// Read the interface list of a reassembled identify reply.
    pub(crate) fn from_identify(identify: &[u8]) -> Result<Self, IdentifyError> {
        let mut features = Self::default();
        // `as_chunks` needs Rust 1.88; the host tests also build with older.
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for guid in interfaces(identify)?.chunks_exact(GUID_LENGTH) {
            features.share |= guid == GUID_SHARE;
            features.dli |= guid == GUID_DLI;
        }
        Ok(features)
    }

    /// Add what only the announced product and firmware tell.
    pub(crate) fn for_device(mut self, id: DeviceId) -> Self {
        if id.vendor != VENDOR_MICROSOFT {
            return self;
        }
        match id.product {
            PRODUCT_ELITE => {
                self.paddles = Paddles::Elite;
                // xbox_gip: it may list the interface but has no button.
                self.share = false;
            }
            PRODUCT_ELITE_2 => {
                self.paddles = match id.version {
                    ..=0x04ff => Paddles::Elite2Old,
                    0x0500..=0x050a => Paddles::Elite2Early5,
                    _ => Paddles::Elite2Raw,
                };
            }
            PRODUCT_ADAPTIVE => self.adaptive = true,
            _ => {}
        }
        self
    }

    /// Highest `ABS_PROFILE` value; `None` without a profile report.
    const fn profile_max(self) -> Option<i32> {
        match self.paddles {
            Paddles::None if self.adaptive => Some(3),
            Paddles::None => None,
            Paddles::Elite => Some(1),
            _ => Some(3),
        }
    }
}

/// What a device is, by the first class name in its identify reply that
/// is known (the names xone and xbox_gip register drivers for).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeviceClass {
    Gamepad,
    Headset,
    Chatpad,
    /// Mad Catz Rock Band 4 Stratocaster.
    GuitarStratocaster,
    /// PDP Rock Band 4 Jaguar.
    GuitarJaguar,
    /// Mad Catz Rock Band 4 drum kit.
    Drums,
    ArcadeStick,
    Wheel,
    /// A Logitech wheel with an extended report.
    TrueForceWheel,
    /// Names classes, but none of these.
    Other,
}

impl DeviceClass {
    fn from_name(name: &[u8]) -> Self {
        match name {
            b"Windows.Xbox.Input.Gamepad" => Self::Gamepad,
            b"Windows.Xbox.Input.Headset" => Self::Headset,
            b"Windows.Xbox.Input.Chatpad" => Self::Chatpad,
            b"MadCatz.Xbox.Guitar.Stratocaster" => Self::GuitarStratocaster,
            b"PDP.Xbox.Guitar.Jaguar" => Self::GuitarJaguar,
            b"MadCatz.Xbox.Drums.Glam" => Self::Drums,
            b"Windows.Xbox.Input.ArcadeStick" | b"Microsoft.Xbox.Input.ArcadeStick" => {
                Self::ArcadeStick
            }
            b"Windows.Xbox.Input.Wheel" | b"Microsoft.Xbox.Input.Wheel" => Self::Wheel,
            b"Logi.Xbox.Input.TrueForceWheel" => Self::TrueForceWheel,
            _ => Self::Other,
        }
    }

    /// For the log.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Gamepad => "gamepad",
            Self::Headset => "headset",
            Self::Chatpad => "Chatpad",
            Self::GuitarStratocaster | Self::GuitarJaguar => "guitar",
            Self::Drums => "drum kit",
            Self::ArcadeStick => "arcade stick",
            Self::Wheel | Self::TrueForceWheel => "racing wheel",
            Self::Other => "unknown device class",
        }
    }

    /// The class of an accessory. Without a readable one nothing can drive
    /// it.
    pub(crate) fn of_accessory(identify: &[u8]) -> Self {
        Self::from_identify(identify)
            .ok()
            .flatten()
            .unwrap_or(Self::Other)
    }

    /// The class of an identify reply; `None` if it lists none (ruxone-us
    /// then takes it as a gamepad). Damage after a readable known name
    /// does not matter.
    pub(crate) fn from_identify(identify: &[u8]) -> Result<Option<Self>, IdentifyError> {
        let table = identify_table(identify)?;
        let offset = table_offset(table, IDENTIFY_CLASSES_FIELD);
        if offset == 0 {
            return Ok(None);
        }
        let (&count, mut rest) = table
            .get(offset..)
            .and_then(<[u8]>::split_first)
            .ok_or(IdentifyError::Truncated)?;
        let mut found = None;
        for _ in 0..count {
            let name = rest
                .split_first_chunk::<2>()
                .and_then(|(len, tail)| {
                    tail.split_at_checked(usize::from(u16::from_le_bytes(*len)))
                })
                .filter(|(name, _)| !name.is_empty());
            let Some((name, tail)) = name else {
                if found.is_some() {
                    break;
                }
                return Err(IdentifyError::Truncated);
            };
            rest = tail;
            let class = Self::from_name(name);
            found = Some(class);
            if class != Self::Other {
                break;
            }
        }
        Ok(found)
    }
}

/// Range of one absolute axis (xone values).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub(crate) struct AbsAxis {
    pub(crate) code: u16,
    pub(crate) minimum: i32,
    pub(crate) maximum: i32,
    pub(crate) fuzz: i32,
    pub(crate) flat: i32,
}

const fn stick(code: u16) -> AbsAxis {
    AbsAxis {
        code,
        minimum: -32768,
        maximum: 32767,
        fuzz: 16,
        flat: 128,
    }
}

const fn trigger(code: u16) -> AbsAxis {
    AbsAxis {
        code,
        minimum: 0,
        maximum: 1023,
        fuzz: 0,
        flat: 0,
    }
}

const fn hat(code: u16) -> AbsAxis {
    AbsAxis {
        code,
        minimum: -1,
        maximum: 1,
        fuzz: 0,
        flat: 0,
    }
}

/// Absolute axes of every gamepad, in xone's order of registration.
const AXES: [AbsAxis; 8] = [
    stick(ABS_X),
    stick(ABS_RX),
    stick(ABS_Y),
    stick(ABS_RY),
    trigger(ABS_Z),
    trigger(ABS_RZ),
    HATS[0],
    HATS[1],
];

/// The D-pad, also a stick's lever.
const HATS: [AbsAxis; 2] = [hat(ABS_HAT0X), hat(ABS_HAT0Y)];

/// Keys of every gamepad (xone `gip_gamepad_init_input`).
const KEYS: [u16; 11] = [
    BTN_MODE, BTN_START, BTN_SELECT, BTN_A, BTN_B, BTN_X, BTN_Y, BTN_TL, BTN_TR, BTN_THUMBL,
    BTN_THUMBR,
];

const PADDLE_KEYS: [u16; 4] = [BTN_GRIPL, BTN_GRIPR, BTN_GRIPL2, BTN_GRIPR2];

/// Largest number of keys and axes a gamepad registers.
pub(crate) const MAX_KEYS: usize = KEYS.len() + 1 + PADDLE_KEYS.len();
pub(crate) const MAX_AXES: usize = AXES.len() + 1;

/// Report button bits (xone `enum gip_gamepad_button`) and their keys.
const BUTTON_KEYS: [(u8, u16); 10] = [
    (2, BTN_START),  // Menu
    (3, BTN_SELECT), // View
    (4, BTN_A),
    (5, BTN_B),
    (6, BTN_X),
    (7, BTN_Y),
    (12, BTN_TL),     // left bumper
    (13, BTN_TR),     // right bumper
    (14, BTN_THUMBL), // left stick click
    (15, BTN_THUMBR), // right stick click
];
const DPAD_UP: u8 = 8;
const DPAD_DOWN: u8 = 9;
const DPAD_LEFT: u8 = 10;
const DPAD_RIGHT: u8 = 11;

/// The first two bytes of a stick's or wheel's report: the buttons and the
/// D-pad of a gamepad, then "previous" and "next".
fn navigation(bytes: [u8; 2], previous: u16, next: u16, put: &mut impl FnMut(u16, u16, i32)) {
    let buttons = u16::from_le_bytes(bytes);
    let bit = |n: u8| i32::from(buttons >> n & 1);
    for (n, code) in BUTTON_KEYS.into_iter().take_while(|&(n, _)| n < 12) {
        put(EV_KEY, code, bit(n));
    }
    put(EV_KEY, previous, bit(12));
    put(EV_KEY, next, bit(13));
    put(EV_ABS, ABS_HAT0X, bit(DPAD_RIGHT) - bit(DPAD_LEFT));
    put(EV_ABS, ABS_HAT0Y, bit(DPAD_DOWN) - bit(DPAD_UP));
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InputError {
    /// Report shorter than the common prefix, or too short for its Share
    /// byte or (raw report) its paddles.
    Truncated,
    /// Virtual-key payload not exactly two bytes (xone rejects it too).
    VirtualKeyLength(usize),
    /// A virtual key other than the Guide button (xone rejects it too).
    VirtualKey(u8),
}

/// A device that is no gamepad but has an input device like one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Other {
    Instrument(Instrument),
    Stick(ArcadeStick),
    Wheel(Wheel),
}

/// The decoder of one gamepad, instrument, arcade stick or wheel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Gamepad {
    pub(crate) other: Option<Other>,
    features: Features,
}

impl Gamepad {
    pub(crate) const fn new(features: Features) -> Self {
        Self {
            features,
            other: None,
        }
    }

    fn other(other: Other) -> Self {
        Self {
            other: Some(other),
            features: Features::default(),
        }
    }

    pub(crate) fn stick(stick: ArcadeStick) -> Self {
        Self::other(Other::Stick(stick))
    }

    pub(crate) fn wheel(wheel: Wheel) -> Self {
        Self::other(Other::Wheel(wheel))
    }

    /// The driver of this kind of device, with what it knows of this one.
    pub(crate) fn driver(&self) -> &dyn GipDriver {
        match &self.other {
            None => &self.features,
            Some(Other::Instrument(i)) => i,
            Some(Other::Stick(s)) => s,
            Some(Other::Wheel(w)) => w,
        }
    }

    /// Every control as (kind, code): 0 lets go of it. The profile of an Elite
    /// is none.
    pub(crate) fn release(&self, mut put: impl FnMut(u16, u16)) {
        let mut has = Capabilities::new();
        self.driver().setup_input(&mut has);
        for &key in has.keys() {
            put(EV_KEY, key);
        }
        for axis in has.axes().iter().filter(|a| a.code != ABS_PROFILE) {
            put(EV_ABS, axis.code);
        }
    }

    /// It has a gamepad's motors and Guide light.
    pub(crate) const fn is_gamepad(&self) -> bool {
        self.other.is_none()
    }

    /// The gamepad an identify reply and announce describe; `None` for a
    /// device class without an input device here, and for a stick or wheel,
    /// which is asked what it has first ([`Setup`]). A reply whose interface
    /// list cannot be read gives a gamepad without extras (ruxone-us).
    pub(crate) fn identify(id: DeviceId, identify: &[u8]) -> Option<Self> {
        match DeviceClass::from_identify(identify) {
            Ok(Some(DeviceClass::Gamepad)) | Ok(None) | Err(_) => {}
            Ok(Some(class)) => {
                return Some(Self::other(Other::Instrument(Instrument::from_class(
                    class,
                )?)))
            }
        }
        let features = Features::from_identify(identify).unwrap_or_default();
        Some(Self::new(features.for_device(id)))
    }

    pub(crate) const fn features(&self) -> Features {
        self.features
    }

    /// A GIP command to send with POWER and LED: the raw report request of
    /// an Elite Series 2 from firmware 5.11 (xone, xpad).
    pub(crate) fn wants_raw_reports(&self) -> bool {
        self.features.paddles == Paddles::Elite2Raw
    }

    /// How far the triggers are pulled (left, right, 0..=1023) in the
    /// payload of an input report, if it is one.
    pub(crate) fn triggers(command: u8, payload: &[u8]) -> Option<(u16, u16)> {
        if command != CMD_INPUT || payload.len() < INPUT_PREFIX {
            return None;
        }
        let word = |i: usize| u16::from_le_bytes([payload[i], payload[i + 1]]);
        Some((word(2), word(4)))
    }

    /// Decode a virtual-key message (cmd 0x07, payload `[down, key]`): the
    /// Guide button (xone `gip_handle_pkt_virtual_key`).
    pub(crate) fn virtual_key(
        &self,
        payload: &[u8],
        mut put: impl FnMut(u16, u16, i32),
    ) -> Result<(), InputError> {
        let [down, key] = payload else {
            return Err(InputError::VirtualKeyLength(payload.len()));
        };
        if *key != VIRTUAL_KEY_GUIDE {
            return Err(InputError::VirtualKey(*key));
        }
        put(EV_KEY, BTN_MODE, i32::from(*down != 0));
        Ok(())
    }

    /// Decode one GIP message of the controller (input report, raw report
    /// or virtual key); other commands give nothing.
    pub(crate) fn message(
        &self,
        command: u8,
        payload: &[u8],
        mut put: impl FnMut(u16, u16, i32),
    ) -> Result<(), InputError> {
        match command {
            CMD_INPUT => self.driver().handle_input_report(payload, &mut put),
            CMD_RAW_REPORT => self.driver().handle_raw_report(payload, &mut put),
            CMD_VIRTUAL_KEY => self.virtual_key(payload, put),
            _ => Ok(()),
        }
    }
}

impl Features {
    fn profile(&self, put: &mut impl FnMut(u16, u16, i32), value: u8) {
        if let Some(max) = self.profile_max() {
            put(EV_ABS, ABS_PROFILE, i32::from(value).min(max));
        }
    }

    fn paddles(put: &mut impl FnMut(u16, u16, i32), pressed: [bool; 4]) {
        for (code, pressed) in PADDLE_KEYS.into_iter().zip(pressed) {
            put(EV_KEY, code, i32::from(pressed));
        }
    }

    /// Elite Series 2 paddle and profile bytes. In a stored profile (not
    /// 0) the controller applies its own paddle mapping, so the paddles
    /// are not reported as well (xpad, xbox_gip).
    fn elite2(&self, put: &mut impl FnMut(u16, u16, i32), bits: u8, profile: u8) {
        let profile = profile & 3;
        let bit = |n: u8| profile == 0 && bits & (1 << n) != 0;
        Self::paddles(put, [bit(2), bit(0), bit(3), bit(1)]);
        self.profile(put, profile);
    }

    /// Paddles and profile in the input report. A report too short for
    /// them reports nothing of them (xone).
    fn input_extras(&self, put: &mut impl FnMut(u16, u16, i32), payload: &[u8]) {
        let byte = |n: usize| payload.get(n).copied();
        match self.paddles {
            Paddles::Elite => {
                if let Some(p) = byte(28) {
                    // The report holds the mapped (0) and the raw (14)
                    // buttons; they differ when a paddle is mapped onto
                    // another button (xpad).
                    let raw = payload[0..2] == payload[14..16];
                    let bit = |n: u8| raw && p & (1 << n) != 0;
                    Self::paddles(put, [bit(0), bit(1), bit(2), bit(3)]);
                    self.profile(put, p >> 4);
                }
            }
            Paddles::Elite2Old => {
                if let Some(p) = byte(14) {
                    self.elite2(put, p, byte(15).unwrap_or(0));
                }
            }
            Paddles::Elite2Early5 => {
                if let Some(p) = byte(18) {
                    self.elite2(put, p, byte(19).unwrap_or(0));
                }
            }
            Paddles::None if self.adaptive => {
                if let Some(p) = byte(30) {
                    self.profile(put, p & 3);
                }
            }
            Paddles::None | Paddles::Elite2Raw => {}
        }
    }
}

/// The gamepad driver: reports as xone `gip_gamepad_op_input` reads them.
impl GipDriver for Features {
    fn name(&self) -> &'static CStr {
        PAD_NAME
    }

    /// `KEYS`, `KEY_RECORD` with Share (xone) and the paddles; `AXES` and the
    /// profile.
    fn setup_input(&self, input: &mut Capabilities) {
        let paddles = self.paddles != Paddles::None;
        let share = self.share.then_some(KEY_RECORD);
        KEYS.into_iter()
            .chain(share)
            .chain(PADDLE_KEYS.into_iter().filter(|_| paddles))
            .for_each(|code| input.key(code));
        let profile = self.profile_max().map(|maximum| AbsAxis {
            code: ABS_PROFILE,
            minimum: 0,
            maximum,
            fuzz: 0,
            flat: 0,
        });
        AXES.into_iter()
            .chain(profile)
            .for_each(|axis| input.abs(axis));
    }

    fn handle_input_report(&self, bytes: &[u8], mut put: Put<'_>) -> Result<(), InputError> {
        if bytes.len() < INPUT_PREFIX {
            return Err(InputError::Truncated);
        }
        let share = if self.share {
            let from_end = SHARE_FROM_END + if self.dli { DLI_LENGTH } else { 0 };
            let index = bytes
                .len()
                .checked_sub(from_end)
                .ok_or(InputError::Truncated)?;
            Some(bytes[index] != 0)
        } else {
            None
        };
        let word = |i: usize| u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        let buttons = word(0);
        let bit = |n: u8| i32::from(buttons >> n & 1);
        if let Some(pressed) = share {
            put(EV_KEY, KEY_RECORD, i32::from(pressed));
        }
        for (n, code) in BUTTON_KEYS {
            put(EV_KEY, code, bit(n));
        }
        // xone: Y axes are inverted with a bitwise NOT (-32768 <-> 32767).
        let axis = |i: usize| i32::from(word(i) as i16);
        let inverted = |i: usize| i32::from(!(word(i) as i16));
        put(EV_ABS, ABS_X, axis(6));
        put(EV_ABS, ABS_RX, axis(10));
        put(EV_ABS, ABS_Y, inverted(8));
        put(EV_ABS, ABS_RY, inverted(12));
        put(EV_ABS, ABS_Z, i32::from(word(2)));
        put(EV_ABS, ABS_RZ, i32::from(word(4)));
        put(EV_ABS, ABS_HAT0X, bit(DPAD_RIGHT) - bit(DPAD_LEFT));
        put(EV_ABS, ABS_HAT0Y, bit(DPAD_DOWN) - bit(DPAD_UP));
        self.input_extras(&mut put, bytes);
        Ok(())
    }

    fn handle_raw_report(&self, bytes: &[u8], mut put: Put<'_>) -> Result<(), InputError> {
        if self.paddles != Paddles::Elite2Raw {
            return Ok(());
        }
        let p = bytes.get(..16).ok_or(InputError::Truncated)?;
        self.elite2(&mut put, p[14], p[15]);
        Ok(())
    }
}

/// Motor level 0..=[`RUMBLE_MAX`] of an `FF_RUMBLE` magnitude, as xone
/// `gip_gamepad_queue_rumble` scales it (the memoryless FF helper has
/// already summed the playing effects and applied the gain).
pub(crate) fn rumble_level(magnitude: u16) -> u8 {
    // At most 100.
    (u32::from(magnitude) * u32::from(RUMBLE_MAX) / 0xffff) as u8
}

/// `level` at `strength` percent, rounded up so that a game's weak rumble
/// does not vanish above 0 % (ruxone-us).
fn scaled(level: u8, strength: u8) -> u8 {
    if strength >= 100 {
        return level;
    }
    // At most `level`.
    (u16::from(level) * u16::from(strength)).div_ceil(100) as u8
}

/// Levels of the four motors, 0..=[`RUMBLE_MAX`] each.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Motors {
    /// The strong main motor.
    pub(crate) left: u8,
    /// The weak main motor.
    pub(crate) right: u8,
    pub(crate) left_trigger: u8,
    pub(crate) right_trigger: u8,
}

impl Motors {
    pub(crate) const OFF: Self = Self {
        left: 0,
        right: 0,
        left_trigger: 0,
        right_trigger: 0,
    };
}

/// The payload of xone's rumble packet: all motors enabled, at `motors`
/// (clamped to [`RUMBLE_MAX`]; xone leaves the trigger motors at 0);
/// duration 0xff, delay 0, repeat 0xeb. All levels 0 stops the motors.
pub(crate) fn rumble_payload(motors: Motors) -> [u8; 9] {
    [
        0,
        MOTORS_ALL,
        motors.left_trigger.min(RUMBLE_MAX),
        motors.right_trigger.min(RUMBLE_MAX),
        motors.left.min(RUMBLE_MAX),
        motors.right.min(RUMBLE_MAX),
        0xff,
        0,
        0xeb,
    ]
}

/// Trigger motor level for body rumble at `level` with the trigger pulled
/// this far (0..=[`TRIGGER_MAX`]), as ruxone-us.
fn trigger_level(level: u8, pulled: u16) -> u8 {
    // At most `level`.
    (u32::from(level) * u32::from(pulled.min(TRIGGER_MAX)) / u32::from(TRIGGER_MAX)) as u8
}

/// Whether a trigger motor running at `sent` is worth a packet because its
/// trigger moved and it should run at `next`, with body rumble at `level`
/// (ruxone-us): always to stop it, otherwise only for a change that can be
/// felt. A trigger moves all the time and every packet takes air time.
fn trigger_moved(level: u8, sent: u8, next: u8) -> bool {
    // At least 2, so that a trembling trigger does not switch it on and off.
    let step = (level / 4).clamp(2, TRIGGER_STEP);
    (next == 0 && sent != 0) || sent.abs_diff(next) >= step
}

/// The rumble settings and tests written to a controller's status files.
/// Mirrors C `struct ruxone_controller_rumble`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RumbleFiles {
    /// Run the trigger motors at `left` and `right` for this many ms (with
    /// `triggers`).
    pub(crate) milliseconds: u16,
    pub(crate) left: u8,
    pub(crate) right: u8,
    /// Strength of a game's rumble in percent.
    pub(crate) strength: u8,
    /// A game's rumble plays on the trigger motors too.
    pub(crate) follow: bool,
    /// The rumble test was asked for since the last call.
    pub(crate) test: bool,
    /// A trigger test was asked for since the last call.
    pub(crate) triggers: bool,
}

impl RumbleFiles {
    /// As they are for a new controller.
    pub(crate) const NEW: Self = Self {
        milliseconds: 0,
        left: 0,
        right: 0,
        strength: 100,
        follow: false,
        test: false,
        triggers: false,
    };
}

/// What the rumble timer wants now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RumblePoll {
    /// Nothing to send.
    Idle,
    /// Send these levels now.
    Send(Motors),
    /// Levels are waiting, or a test ends; ask again after this many ms.
    Wait(u64),
}

/// The rumble of one pad: what its game, the rumble test and the trigger
/// test want, sent at most once per [`RUMBLE_GAP_MS`] (xone's rate limit).
/// One packet sets all four motors; requests in between replace each other.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct RumbleTimer {
    /// Main motors (left, right) as the game wants them, at full strength.
    game: (u8, u8),
    /// The rumble test runs the main motors, until then.
    test_until: Option<u64>,
    /// Trigger motors (left, right) of the trigger test, until then.
    triggers: Option<(u8, u8, u64)>,
    sent: Motors,
    /// Time of the last send attempt.
    sent_at: Option<u64>,
}

impl RumbleTimer {
    /// The FF helper asked for these magnitudes (strong, weak). Ends the
    /// rumble test.
    pub(crate) fn request(&mut self, strong: u16, weak: u16) {
        self.game = (rumble_level(strong), rumble_level(weak));
        self.test_until = None;
    }

    /// Start the tests that `files` asks for. The rumble test replaces a
    /// game's rumble until the game changes it; a trigger test at 0 and 0
    /// ends the one before.
    pub(crate) fn tests(&mut self, files: &RumbleFiles, now_ms: u64) {
        if files.test {
            self.game = (0, 0);
            self.test_until = Some(now_ms + TEST_MS);
        }
        if files.triggers {
            self.triggers = (files.left != 0 || files.right != 0).then_some((
                files.left,
                files.right,
                now_ms + u64::from(files.milliseconds),
            ));
        }
    }

    /// What to do now, with the strength of `files`. With its `follow` the
    /// trigger motors play the main motors' rumble too, as far as the
    /// triggers are `pulled`, unless a test runs them.
    pub(crate) fn poll(
        &mut self,
        files: &RumbleFiles,
        pulled: (u16, u16),
        now_ms: u64,
    ) -> RumblePoll {
        if self.test_until.is_some_and(|at| now_ms >= at) {
            self.test_until = None;
        }
        if self.triggers.is_some_and(|(_, _, at)| now_ms >= at) {
            self.triggers = None;
        }
        let (left, right) = match self.test_until {
            Some(_) => (TEST_LEVEL, TEST_LEVEL),
            None => (
                scaled(self.game.0, files.strength),
                scaled(self.game.1, files.strength),
            ),
        };
        let mut wanted = Motors {
            left,
            right,
            ..Motors::OFF
        };
        if let Some((left, right, _)) = self.triggers {
            (wanted.left_trigger, wanted.right_trigger) = (left, right);
        } else if files.follow {
            let level = wanted.left.max(wanted.right);
            wanted.left_trigger = trigger_level(level, pulled.0);
            wanted.right_trigger = trigger_level(level, pulled.1);
            let sent = self.sent;
            if (wanted.left, wanted.right) == (sent.left, sent.right)
                && !trigger_moved(level, sent.left_trigger, wanted.left_trigger)
                && !trigger_moved(level, sent.right_trigger, wanted.right_trigger)
            {
                wanted = sent;
            }
        }
        let gap = self.sent_at.map_or(0, |at| at + RUMBLE_GAP_MS);
        if wanted != self.sent {
            return if now_ms < gap {
                RumblePoll::Wait(gap - now_ms)
            } else {
                RumblePoll::Send(wanted)
            };
        }
        let ends = [self.test_until, self.triggers.map(|(_, _, at)| at)];
        match ends.into_iter().flatten().min() {
            Some(at) => RumblePoll::Wait(at - now_ms),
            None => RumblePoll::Idle,
        }
    }

    /// A send of `motors` was attempted at `now_ms`; it counts as sent
    /// only if it `reached` the receiver. A failed one is tried again
    /// after the gap.
    pub(crate) fn sent(&mut self, motors: Motors, reached: bool, now_ms: u64) {
        if reached {
            self.sent = motors;
        }
        self.sent_at = Some(now_ms);
    }

    /// Nobody wants rumble any more.
    pub(crate) fn clear(&mut self) {
        self.game = (0, 0);
        self.test_until = None;
        self.triggers = None;
    }

    /// The last levels that reached the receiver run a motor.
    pub(crate) fn running(&self) -> bool {
        self.sent != Motors::OFF
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::vec::Vec;

    const XBOX_ONE: Features = Features {
        share: false,
        dli: true,
        paddles: Paddles::None,
        adaptive: false,
    };
    const SERIES_S: Features = Features {
        share: true,
        ..XBOX_ONE
    };

    fn id(product: u16, version: u16) -> DeviceId {
        DeviceId {
            vendor: VENDOR_MICROSOFT,
            product,
            version,
        }
    }

    fn events(pad: Gamepad, command: u8, payload: &[u8]) -> Vec<(u16, u16, i32)> {
        let mut out = Vec::new();
        pad.message(command, payload, |t, c, v| out.push((t, c, v)))
            .unwrap();
        out
    }

    impl Gamepad {
        /// The keys and axes its input device gets.
        pub(crate) fn advertised(&self) -> (Vec<u16>, Vec<AbsAxis>) {
            let mut input = Capabilities::new();
            self.driver().setup_input(&mut input);
            (input.keys().to_vec(), input.axes().to_vec())
        }

        pub(crate) fn input(
            &self,
            payload: &[u8],
            put: impl FnMut(u16, u16, i32),
        ) -> Result<(), InputError> {
            self.message(CMD_INPUT, payload, put)
        }
    }

    /// The controls that an input report shows away from 0, by code. Every
    /// one of them, and every other in the report, must be advertised.
    pub(crate) fn shown(pad: Gamepad, payload: &[u8]) -> Vec<(u16, i32)> {
        let (keys, axes) = pad.advertised();
        let mut out = Vec::new();
        for (kind, code, value) in events(pad, CMD_INPUT, payload) {
            match kind {
                EV_KEY => assert!(keys.contains(&code) && (0..=1).contains(&value)),
                _ => assert!(axes
                    .iter()
                    .any(|a| a.code == code && (a.minimum..=a.maximum).contains(&value))),
            }
            if value != 0 {
                out.push((code, value));
            }
        }
        out.sort_unstable();
        out
    }

    fn value(events: &[(u16, u16, i32)], code: u16) -> Option<i32> {
        events.iter().find(|e| e.1 == code).map(|e| e.2)
    }

    #[test]
    fn families_by_product_and_firmware() {
        let f = |p, v| Features::default().for_device(id(p, v));
        assert_eq!(f(0x0b12, 0x0517), Features::default());
        assert_eq!(f(PRODUCT_ELITE, 0x0517).paddles, Paddles::Elite);
        for (version, paddles) in [
            (0x0408, Paddles::Elite2Old),
            (0x04ff, Paddles::Elite2Old),
            (0x0500, Paddles::Elite2Early5),
            (0x050a, Paddles::Elite2Early5),
            (0x050b, Paddles::Elite2Raw),
            (0x0517, Paddles::Elite2Raw),
        ] {
            assert_eq!(f(PRODUCT_ELITE_2, version).paddles, paddles);
        }
        assert!(f(PRODUCT_ADAPTIVE, 0x0517).adaptive);
        let other = DeviceId {
            vendor: 0x0e6f,
            ..id(PRODUCT_ELITE_2, 0x0517)
        };
        assert_eq!(SERIES_S.for_device(other), SERIES_S);
        assert!(!SERIES_S.for_device(id(PRODUCT_ELITE, 0x0517)).share);
    }

    #[test]
    fn capabilities_per_family() {
        for (f, keys, profile) in [
            (XBOX_ONE, 11, None),
            (SERIES_S, 12, None),
            (XBOX_ONE.for_device(id(PRODUCT_ELITE, 0x0517)), 15, Some(1)),
            (
                XBOX_ONE.for_device(id(PRODUCT_ELITE_2, 0x0517)),
                15,
                Some(3),
            ),
            (
                XBOX_ONE.for_device(id(PRODUCT_ADAPTIVE, 0x0517)),
                11,
                Some(3),
            ),
        ] {
            let pad = Gamepad::new(f);
            let (k, a) = pad.advertised();
            assert_eq!(k.len(), keys, "{f:?}");
            let max = a.iter().find(|a| a.code == ABS_PROFILE).map(|a| a.maximum);
            assert_eq!(max, profile, "{f:?}");
            assert_eq!(k.contains(&KEY_RECORD), f.share);
        }
        let (_, a) = Gamepad::new(SERIES_S).advertised();
        assert_eq!(a.len(), 8);
        assert_eq!(a[0], stick(ABS_X));
        assert_eq!(a[4], trigger(ABS_Z));
    }

    #[test]
    fn every_control_is_reported() {
        let mut p = [0u8; 44];
        p[0] = 0x10; // A
        let e = events(Gamepad::new(SERIES_S), CMD_INPUT, &p);
        // Share, ten buttons, six axes, two hat axes.
        assert_eq!(e.len(), 1 + 10 + 8);
        assert_eq!(value(&e, BTN_A), Some(1));
        assert_eq!(value(&e, ABS_Y), Some(-1));
        assert_eq!(value(&e, KEY_RECORD), Some(0));
        // The Xbox One has no Share.
        let e = events(Gamepad::new(XBOX_ONE), CMD_INPUT, &p);
        assert_eq!(value(&e, KEY_RECORD), None);
    }

    #[test]
    fn short_reports_are_refused() {
        let pad = Gamepad::new(SERIES_S);
        let mut n = 0;
        let r = pad.input(&[0; 13], |_, _, _| n += 1);
        assert_eq!(r, Err(InputError::Truncated));
        // Too short for the Share byte with DLI (26 from the end).
        assert_eq!(
            pad.input(&[0; 20], |_, _, _| n += 1),
            Err(InputError::Truncated)
        );
        assert_eq!(n, 0);
        assert_eq!(
            pad.virtual_key(&[1], |_, _, _| {}),
            Err(InputError::VirtualKeyLength(1))
        );
        assert_eq!(
            pad.virtual_key(&[1, 0x5c], |_, _, _| {}),
            Err(InputError::VirtualKey(0x5c))
        );
        let elite = Gamepad::new(XBOX_ONE.for_device(id(PRODUCT_ELITE_2, 0x0517)));
        assert_eq!(
            elite.message(CMD_RAW_REPORT, &[0; 15], |_, _, _| {}),
            Err(InputError::Truncated)
        );
        // Other pads ignore raw reports.
        assert_eq!(
            pad.message(CMD_RAW_REPORT, &[0; 2], |_, _, _| n += 1),
            Ok(())
        );
        assert_eq!(n, 0);
    }

    #[test]
    fn elite_1_paddles_only_when_unmapped() {
        let pad = Gamepad::new(XBOX_ONE.for_device(id(PRODUCT_ELITE, 0x0517)));
        let mut p = [0u8; 29];
        p[28] = 0x11; // paddle 0, profile 1
        let e = events(pad, CMD_INPUT, &p);
        assert_eq!(value(&e, BTN_GRIPL), Some(1));
        assert_eq!(value(&e, ABS_PROFILE), Some(1));
        // A paddle mapped to A: mapped and raw buttons differ.
        p[0] = 0x10;
        let e = events(pad, CMD_INPUT, &p);
        assert_eq!(value(&e, BTN_GRIPL), Some(0));
        // Too short for byte 28: no paddle events.
        let e = events(pad, CMD_INPUT, &p[..20]);
        assert_eq!(value(&e, BTN_GRIPL), None);
    }

    #[test]
    fn adaptive_profile() {
        let pad = Gamepad::new(XBOX_ONE.for_device(id(PRODUCT_ADAPTIVE, 0x0517)));
        let mut p = [0u8; 31];
        p[30] = 0x06;
        assert_eq!(value(&events(pad, CMD_INPUT, &p), ABS_PROFILE), Some(2));
    }

    #[test]
    fn identify_decides_the_device() {
        // Header and table, classes at table offset 0x10, interfaces at 0x2d.
        let mut ident = [0u8; 64];
        ident[IDENTIFY_HEADER + IDENTIFY_CLASSES_FIELD] = 0x10;
        let t = IDENTIFY_HEADER + 0x10;
        ident[t] = 1;
        let name = b"Windows.Xbox.Input.Headset";
        ident[t + 1] = name.len() as u8;
        ident[t + 3..t + 3 + name.len()].copy_from_slice(name);
        assert_eq!(
            DeviceClass::from_identify(&ident),
            Ok(Some(DeviceClass::Headset))
        );
        assert_eq!(DeviceClass::of_accessory(&ident), DeviceClass::Headset);
        assert_eq!(Gamepad::identify(id(0x0b12, 0x0517), &ident), None);
        // No class list: a gamepad without extras.
        let empty = [0u8; 32];
        assert_eq!(DeviceClass::from_identify(&empty), Ok(None));
        assert_eq!(DeviceClass::of_accessory(&empty), DeviceClass::Other);
        assert_eq!(DeviceClass::of_accessory(&[]), DeviceClass::Other);
        assert_eq!(
            Gamepad::identify(id(0x0b12, 0x0517), &empty),
            Some(Gamepad::new(Features::default()))
        );
        // Unreadable: a gamepad without extras too.
        assert_eq!(
            DeviceClass::from_identify(&[0; 8]),
            Err(IdentifyError::Truncated)
        );
        assert!(Gamepad::identify(id(0x0b12, 0x0517), &[0; 8]).is_some());
    }

    #[test]
    fn rumble_levels_and_payload() {
        assert_eq!(rumble_level(0xffff), 100);
        assert_eq!(rumble_level(0x8000), 50);
        assert_eq!(rumble_level(0x0100), 0);
        assert_eq!(
            rumble_payload(Motors {
                left: 150,
                right: 7,
                left_trigger: 200,
                right_trigger: 3,
            }),
            [0, 0x0f, 100, 3, 100, 7, 0xff, 0, 0xeb]
        );
        assert_eq!(
            rumble_payload(Motors::OFF),
            [0, 0x0f, 0, 0, 0, 0, 0xff, 0, 0xeb]
        );
        // The strength never silences a rumble above 0 %.
        assert_eq!(scaled(100, 100), 100);
        assert_eq!(scaled(100, 35), 35);
        assert_eq!((scaled(1, 1), scaled(0, 50), scaled(100, 0)), (1, 0, 0));
    }

    const fn motors(left: u8, right: u8, left_trigger: u8, right_trigger: u8) -> Motors {
        Motors {
            left,
            right,
            left_trigger,
            right_trigger,
        }
    }

    const REST: (u16, u16) = (0, 0);
    const PLAIN: &RumbleFiles = &RumbleFiles::NEW;
    const FOLLOW: &RumbleFiles = &RumbleFiles {
        follow: true,
        ..RumbleFiles::NEW
    };

    #[test]
    fn rumble_rate_limit() {
        let mut t = RumbleTimer::default();
        assert_eq!(t.poll(PLAIN, REST, 0), RumblePoll::Idle);
        assert!(!t.running());
        t.request(0xffff, 0);
        assert!(!t.running());
        let on = motors(100, 0, 0, 0);
        assert_eq!(t.poll(PLAIN, REST, 100), RumblePoll::Send(on));
        t.sent(on, true, 100);
        assert!(t.running());
        assert_eq!(t.poll(PLAIN, REST, 101), RumblePoll::Idle);
        // Two requests within the gap: only the last one is sent, after it.
        t.request(0, 0xffff);
        t.request(0, 0x8000);
        assert_eq!(t.poll(PLAIN, REST, 104), RumblePoll::Wait(6));
        let weak = motors(0, 50, 0, 0);
        assert_eq!(t.poll(PLAIN, REST, 110), RumblePoll::Send(weak));
        // A failed send is tried again after the gap.
        t.sent(weak, false, 110);
        assert_eq!(t.poll(PLAIN, REST, 115), RumblePoll::Wait(5));
        assert_eq!(t.poll(PLAIN, REST, 120), RumblePoll::Send(weak));
        t.sent(weak, true, 120);
        // Back to the sent levels before the gap: nothing to send.
        t.request(0, 0xffff);
        t.request(0, 0x8000);
        assert_eq!(t.poll(PLAIN, REST, 121), RumblePoll::Idle);
        t.request(0, 0);
        assert_eq!(t.poll(PLAIN, REST, 200), RumblePoll::Send(Motors::OFF));
        t.sent(Motors::OFF, true, 200);
        assert!(!t.running());
        // At a lower strength.
        t.request(0xffff, 0x8000);
        let weaker = RumbleFiles {
            strength: 30,
            ..RumbleFiles::NEW
        };
        assert_eq!(
            sends(&mut t, &weaker, REST, 300),
            Some(motors(30, 15, 0, 0))
        );
        // A new strength counts at once.
        assert_eq!(sends(&mut t, PLAIN, REST, 400), Some(motors(100, 50, 0, 0)));
    }

    /// Poll at `now` and take what it sends as sent.
    fn sends(
        t: &mut RumbleTimer,
        files: &RumbleFiles,
        pulled: (u16, u16),
        now: u64,
    ) -> Option<Motors> {
        match t.poll(files, pulled, now) {
            RumblePoll::Send(m) => {
                t.sent(m, true, now);
                Some(m)
            }
            _ => None,
        }
    }

    #[test]
    fn rumble_test_overrides_the_game_until_it_changes() {
        let test = RumbleFiles {
            test: true,
            ..RumbleFiles::NEW
        };
        let mut t = RumbleTimer::default();
        t.request(0xffff, 0xffff);
        assert_eq!(sends(&mut t, PLAIN, REST, 0), Some(motors(100, 100, 0, 0)));
        // Not scaled by the strength.
        let weaker = RumbleFiles {
            strength: 10,
            ..RumbleFiles::NEW
        };
        t.tests(&test, 100);
        assert_eq!(
            sends(&mut t, &weaker, REST, 100),
            Some(motors(50, 50, 0, 0))
        );
        assert_eq!(t.poll(PLAIN, REST, 101), RumblePoll::Wait(TEST_MS - 1));
        assert_eq!(sends(&mut t, PLAIN, REST, 100 + TEST_MS), Some(Motors::OFF));
        assert_eq!(t.poll(PLAIN, REST, 5000), RumblePoll::Idle);
        // The game changes its rumble during the test: the test is over.
        t.tests(&test, 6000);
        assert!(sends(&mut t, PLAIN, REST, 6000).is_some());
        t.request(0x8000, 0);
        assert_eq!(sends(&mut t, PLAIN, REST, 6100), Some(motors(50, 0, 0, 0)));
        assert_eq!(t.poll(PLAIN, REST, 6000 + TEST_MS), RumblePoll::Idle);
        // A test that could not be sent in time is not sent late.
        t.clear();
        assert!(sends(&mut t, PLAIN, REST, 7000).is_some());
        t.tests(&test, 8000);
        assert_eq!(t.poll(PLAIN, REST, 8000 + TEST_MS), RumblePoll::Idle);
    }

    #[test]
    fn trigger_test_runs_beside_the_game() {
        let ask = |left, right, milliseconds| RumbleFiles {
            milliseconds,
            left,
            right,
            triggers: true,
            ..RumbleFiles::NEW
        };
        let mut t = RumbleTimer::default();
        t.request(0xffff, 0);
        assert!(sends(&mut t, PLAIN, REST, 0).is_some());
        t.tests(&ask(60, 0, 1000), 100);
        // It replaces the following triggers.
        let pulled = (1023, 1023);
        assert_eq!(
            sends(&mut t, FOLLOW, pulled, 100),
            Some(motors(100, 0, 60, 0))
        );
        // A new one replaces it, with its own time.
        t.tests(&ask(0, 30, 500), 900);
        assert_eq!(
            sends(&mut t, FOLLOW, pulled, 900),
            Some(motors(100, 0, 0, 30))
        );
        assert_eq!(t.poll(FOLLOW, pulled, 1000), RumblePoll::Wait(400));
        assert_eq!(
            sends(&mut t, PLAIN, pulled, 1400),
            Some(motors(100, 0, 0, 0))
        );
        // 0 and 0 stops at once.
        t.tests(&ask(10, 10, 5000), 2000);
        assert!(sends(&mut t, PLAIN, REST, 2000).is_some());
        t.tests(&ask(0, 0, 5000), 2100);
        assert_eq!(sends(&mut t, PLAIN, REST, 2100), Some(motors(100, 0, 0, 0)));
        t.clear();
        assert_eq!(sends(&mut t, PLAIN, REST, 2200), Some(Motors::OFF));
    }

    #[test]
    fn triggers_follow_the_game_when_asked_to() {
        let mut t = RumbleTimer::default();
        t.request(0xffff, 0x8000);
        assert_eq!(
            sends(&mut t, FOLLOW, (512, 1023), 0),
            Some(motors(100, 50, 50, 100))
        );
        // Small movements are not sent, a released trigger always is.
        assert_eq!(sends(&mut t, FOLLOW, (600, 1023), 100), None);
        assert_eq!(
            sends(&mut t, FOLLOW, (700, 1023), 100),
            Some(motors(100, 50, 68, 100))
        );
        assert_eq!(
            sends(&mut t, FOLLOW, (700, 0), 200),
            Some(motors(100, 50, 68, 0))
        );
        // Turned off and on during the rumble.
        assert_eq!(
            sends(&mut t, PLAIN, (700, 0), 300),
            Some(motors(100, 50, 0, 0))
        );
        assert_eq!(
            sends(&mut t, FOLLOW, (700, 0), 400),
            Some(motors(100, 50, 68, 0))
        );
        // The game stops: so do the triggers.
        t.request(0, 0);
        assert_eq!(sends(&mut t, FOLLOW, (700, 0), 500), Some(Motors::OFF));
        assert_eq!(t.poll(FOLLOW, (1023, 1023), 600), RumblePoll::Idle);
        // Weak rumble can still start on a trigger pulled later.
        assert!(trigger_moved(5, 0, 5) && !trigger_moved(5, 5, 4));
        assert!(!trigger_moved(1, 0, 1) && trigger_moved(100, 3, 0));
    }

    #[test]
    fn trigger_positions_come_from_input_reports_only() {
        let mut report = [0u8; 44];
        report[2..6].copy_from_slice(&[0xff, 0x03, 0x01, 0x02]);
        assert_eq!(Gamepad::triggers(CMD_INPUT, &report), Some((1023, 0x0201)));
        assert_eq!(Gamepad::triggers(CMD_VIRTUAL_KEY, &report), None);
        assert_eq!(Gamepad::triggers(CMD_INPUT, &report[..5]), None);
    }
}
