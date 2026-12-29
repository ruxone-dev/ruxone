// SPDX-License-Identifier: GPL-2.0-or-later
//! A simulated controller for the GIP layer's self-test (`test_gip`
//! module parameter) and the host tests: it answers the host's frames the
//! way the controllers did on hardware and in a Windows USB capture, with
//! synthetic content. Announce, a 291-byte identify reply in 122-byte
//! chunks (the interface and class list of a Series S, padded with zeros),
//! STATUS after the first LED command, and the controller side of the
//! authentication ([`SimulatedClient`]) with a fixed private key. After
//! that it records the rumble packets it gets: the first one that runs a
//! motor makes it send its input script (Series S reports from the shared
//! fixtures, then the Guide button) and a STATUS with another battery
//! reading, and the first stop after that makes it leave ([`Leave`] chooses
//! another moment; one that stays pulls its triggers during later rumble).
//! It answers the request for its serial number (fourteen zeros) or refuses.
//! An [`Accessory`] can be plugged into it, which is unplugged and plugged
//! in again at the end of the input script. A headset agrees to one of its
//! formats, reports its volume once powered on and at each change, and its
//! [`microphone`] records what it plays.
//! Told to power off, it leaves, unless made deaf to that
//! ([`Loopback::ignore_power_off`]). It can be another [`Model`] than a
//! Series S, whose script then also has that model's paddles and profiles,
//! or a headset, arcade stick or wheel that is paired with the receiver
//! itself. The last two say what they have when asked and send one report.
//! Its own frames are the recorded layouts, the Elite's and the Adaptive
//! Controller's those that xone and xpad read; nothing in them comes from
//! a real controller. Pure `core` code, unit-tested on the host.

use crate::auth::{self, Crypto, SimulatedClient, MAX_CLIENT_MESSAGE};
use crate::gamepad::{Motors, CMD_RAW_REPORT, CMD_RAW_REPORT_REQUEST, RAW_REPORT_REQUEST};
use crate::gip::{self, command, option, Ack, Header};
use crate::headset::{Format, FORMAT, VOLUME, WRITABLE};

/// What somebody nearby could send in the clear in the name of accessory 1:
/// the C key, then unplugged.
pub(crate) const FORGED: [[u8; 12]; 2] = [
    [command::HID_REPORT, 0x21, 1, 8, 0, 0, 6, 0, 0, 0, 0, 0],
    [command::STATUS, 0x21, 2, 8, 0, 0, 0, 0, 0, 0, 0, 0],
];

/// Button A in the first byte of an input report.
const BUTTON_A: u8 = 0x10;
/// Length of the simulated serial numbers (as in a Windows USB capture).
pub(crate) const SERIAL_LEN: usize = 14;
/// Status of a refused serial number request.
const SERIAL_REFUSED: u8 = 0x01;
/// GIP rumble command.
const RUMBLE: u8 = 0x09;
/// Chunk size of the controllers' replies (seen on hardware).
const CHUNK: usize = 122;
/// Identify reply length of a Series S (seen on hardware).
pub(crate) const IDENTIFY_LEN: usize = 291;
/// Largest frame emitted: a 6-byte chunk header and one chunk.
pub(crate) const MAX_FRAME: usize = 6 + CHUNK;
/// The simulated client's private key and random (synthetic).
const PRIVATE: [u8; auth::PRIVATE_LEN] = [0x11; auth::PRIVATE_LEN];
const RANDOM: [u8; 32] = [0x80; 32];

/// When the simulated controller leaves, once its input script ran.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Leave {
    /// At the first rumble stop.
    AtStop,
    /// At the next rumble packet that runs a motor (the host must stop
    /// the motors of a controller that leaves).
    WhileRunning,
    /// Never: it stays until the host goes away.
    Never,
}

/// The controller simulated (`test_pads`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum Model {
    #[default]
    SeriesS,
    XboxOne,
    Elite,
    /// Elite Series 2 with firmware 4, 5.7 and 5.23: three layouts.
    Elite2Old,
    Elite2Early5,
    Elite2,
    Adaptive,
    /// No controller: paired itself.
    Headset,
    /// They send [`STICK_HELD`] and [`WHEEL_HELD`] once asked what they
    /// have, and get no rumble, so they run no script.
    Stick,
    Wheel,
}

impl Model {
    /// The names that `test_pads` takes.
    const NAMES: [(&'static [u8], Self); 10] = [
        (b"series-s", Self::SeriesS),
        (b"one", Self::XboxOne),
        (b"elite", Self::Elite),
        (b"elite2-fw4", Self::Elite2Old),
        (b"elite2-fw5.7", Self::Elite2Early5),
        (b"elite2", Self::Elite2),
        (b"adaptive", Self::Adaptive),
        (b"headset", Self::Headset),
        (b"stick", Self::Stick),
        (b"wheel", Self::Wheel),
    ];

    fn from_name(name: &[u8]) -> Option<Self> {
        if name.is_empty() {
            return Some(Self::SeriesS);
        }
        Self::NAMES.iter().find(|(n, _)| *n == name).map(|m| m.1)
    }

    /// Product ID and firmware major and minor version of the announce.
    const fn device(self) -> (u16, u8, u8) {
        match self {
            Self::SeriesS => (0x0b12, 5, 23),
            Self::XboxOne => (0x02ea, 5, 23),
            Self::Elite => (0x02e3, 5, 23),
            Self::Elite2Old => (0x0b00, 4, 8),
            Self::Elite2Early5 => (0x0b00, 5, 7),
            Self::Elite2 => (0x0b00, 5, 23),
            Self::Adaptive => (0x0b0a, 5, 23),
            // Made up.
            Self::Headset | Self::Stick | Self::Wheel => (0, 1, 0),
        }
    }

    /// What its input script has after the common part: paddle bits and
    /// profile. Each paddle alone, then all in another profile; or each
    /// profile.
    const fn extras(self) -> &'static [(u8, u8)] {
        match self {
            Self::SeriesS | Self::XboxOne | Self::Headset | Self::Stick | Self::Wheel => &[],
            Self::Elite => &[(1, 0), (2, 0), (4, 0), (8, 0), (0x0f, 1), (0, 0)],
            Self::Elite2Old | Self::Elite2Early5 | Self::Elite2 => &[
                (1, 0),
                (2, 0),
                (4, 0),
                (8, 0),
                (0x0f, 1),
                (0x0f, 2),
                (0x0f, 3),
                (0, 0),
            ],
            Self::Adaptive => &[(0, 1), (0, 2), (0, 3), (0, 0)],
        }
    }
}

/// What is plugged into the simulated controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Accessory {
    Headset,
    Chatpad,
}

impl Accessory {
    /// Its GIP client id.
    const CLIENT: u8 = 1;

    fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"headset" => Some(Self::Headset),
            b"chatpad" => Some(Self::Chatpad),
            _ => None,
        }
    }

    /// Its class name, as long as the gamepad's.
    const fn class(self) -> &'static [u8; CLASS_LEN] {
        match self {
            Self::Headset => b"Windows.Xbox.Input.Headset",
            Self::Chatpad => b"Windows.Xbox.Input.Chatpad",
        }
    }
}

/// Entry `index` of a comma-separated list (`test_pads`): a model and, after
/// a `+`, what is plugged into it. A Series S where the list is shorter or
/// the model left out, `None` for an unknown name.
pub(crate) fn from_list(list: &[u8], index: usize) -> Option<(Model, Option<Accessory>)> {
    let entry = list.split(|&b| b == b',').nth(index).unwrap_or_default();
    let mut names = entry.splitn(2, |&b| b == b'+');
    let model = Model::from_name(names.next().unwrap_or_default())?;
    match names.next() {
        Some(name) => Some((model, Some(Accessory::from_name(name)?))),
        None => Some((model, None)),
    }
}

/// Microphone and speakers, as a wired headset on real pads lists them.
const HEADSET_FORMATS: [[u8; 2]; 2] = [[0x09, 0x10], [0x09, 0x09]];
/// Its volume report, as that headset sends it: all may be changed.
const HEADSET_VOLUME: [u8; 8] = [VOLUME, 0x84, 0xe4, 0xb2, 0xe4, 0x80, 0, 0];

/// The simulated headset, on the jack or the device itself.
struct SimulatedHeadset {
    slept: bool,
    agreed: bool,
    volume: [u8; 8],
    /// Times it was powered on, and volumes it was sent.
    starts: u32,
    volumes: u32,
    /// It never reports its volume.
    mute: bool,
}

impl SimulatedHeadset {
    const NEW: Self = Self {
        slept: false,
        agreed: false,
        volume: HEADSET_VOLUME,
        starts: 0,
        volumes: 0,
        mute: false,
    };

    /// Plugged in or switched on.
    fn reset(&mut self) {
        *self = Self {
            starts: self.starts,
            volumes: self.volumes,
            mute: self.mute,
            ..Self::NEW
        };
    }

    fn report(&self) -> Option<([u8; 8], usize)> {
        (!self.mute).then_some((self.volume, 8))
    }

    /// Its answer to POWER or AUDIO_CONTROL, if it gives one. An error if the
    /// message or the order of the steps is not the known one.
    fn message(&mut self, cmd: u8, payload: &[u8]) -> Result<Option<([u8; 8], usize)>, ()> {
        match (cmd, payload) {
            (command::POWER, [1]) => {
                self.slept = true;
                Ok(None)
            }
            // Once it was told to sleep, only with a format.
            (command::POWER, [0]) if self.agreed || !self.slept => {
                self.starts += 1;
                Ok(self.report())
            }
            (command::AUDIO_CONTROL, &[FORMAT, input, output]) if self.slept && !self.agreed => {
                self.agreed = HEADSET_FORMATS.contains(&[input, output]);
                let [input, output] = if self.agreed {
                    [input, output]
                } else {
                    HEADSET_FORMATS[0]
                };
                Ok(Some(([FORMAT, input, output, 0, 0, 0, 0, 0], 3)))
            }
            (command::AUDIO_CONTROL, [VOLUME, levels @ ..])
                if levels.len() == 7
                    && self.starts > 0
                    && levels.iter().all(|v| v & WRITABLE == 0) =>
            {
                self.volumes += 1;
                for (own, new) in self.volume[1..6].iter_mut().zip(levels) {
                    *own = WRITABLE | new;
                }
                Ok(self.report())
            }
            _ => Err(()),
        }
    }
}

/// Add the audio formats to an identify reply.
fn describe_headset(d: &mut [u8; IDENTIFY_LEN]) {
    const AT: usize = 80;
    d[20] = AT as u8;
    d[16 + AT] = HEADSET_FORMATS.len() as u8;
    d[17 + AT..21 + AT].copy_from_slice(HEADSET_FORMATS.as_flattened());
}

/// Largest [`microphone`] packet here: 8 ms of 24 kHz in mono.
pub(crate) const MICROPHONE_MAX: usize = 8 + 384;

/// What the microphone of the headset records while it plays the samples in
/// `packet`: the first channel of them, at its own rate. Returns the length
/// of the GIP packet in `out`, `None` if `packet` is anything else than one
/// interval in one of its formats. Keeps no state, so that it may run in
/// atomic context.
pub(crate) fn microphone(packet: &[u8], out: &mut [u8; MICROPHONE_MAX]) -> Option<usize> {
    let (packet, _) = gip::parse_packet(packet).ok()?;
    let h = packet.header;
    if h.command != command::AUDIO_SAMPLES
        || h.options & !0x0f != option::INTERNAL
        || h.sequence == 0
    {
        return None;
    }
    let (input, output) = HEADSET_FORMATS
        .iter()
        .filter_map(|&[i, o]| Some((Format::new(i)?, Format::new(o)?)))
        .find(|(_, output)| output.bytes() as usize == h.length)?;
    let bytes = input.bytes() as usize;
    let size = bytes + 2;
    // Header with a padded two-byte length, the flow rate, the samples.
    let head = [
        h.command,
        h.options,
        h.sequence,
        0x80 | (size & 0x7f) as u8,
        0x80 | (size >> 7) as u8,
        0,
        0,
        0,
    ];
    let (header, samples) = out.get_mut(..head.len() + bytes)?.split_at_mut(head.len());
    header.copy_from_slice(&head);
    let played = 2 * output.channels() as usize;
    let recorded = 2 * input.channels() as usize;
    let frames = bytes / recorded;
    for (i, frame) in samples.chunks_exact_mut(recorded).enumerate() {
        let from = i * (h.length / played) / frames * played;
        let sample = packet.payload.get(from..from + 2)?;
        for channel in frame.as_chunks_mut::<2>().0 {
            channel.copy_from_slice(sample);
        }
    }
    Some(head.len() + bytes)
}

pub(crate) struct Loopback<C> {
    model: Model,
    accessory: Option<Accessory>,
    headset: SimulatedHeadset,
    /// It was powered on since it was plugged in.
    accessory_on: bool,
    /// Times the accessory was powered on.
    pub(crate) accessory_starts: u32,
    /// Times the accessory was asked to identify itself.
    pub(crate) accessory_asked: u32,
    /// An Elite Series 2 was asked for raw reports.
    raw_asked: bool,
    crypto: C,
    client: SimulatedClient,
    sequence: u8,
    /// A chunked host AUTH message being received.
    host: [u8; auth::MAX_HOST_MESSAGE],
    host_len: usize,
    host_total: usize,
    host_sequence: u8,
    /// Frames the host sent that this loopback understood.
    pub(crate) seen: u32,
    /// Something did not fit the expected exchange.
    pub(crate) errors: u32,
    /// Rumble packets received, and the levels of the last one not yet
    /// taken with [`Loopback::take_rumble`].
    pub(crate) rumbles: u32,
    rumble: Option<Motors>,
    /// The report with the triggers pulled went out for this rumble.
    pulled: bool,
    /// The serial number it tells; `None`: it refuses.
    serial: Option<[u8; SERIAL_LEN]>,
    /// LED packets received, and mode and brightness of the last one after
    /// the first (the handshake's), not yet taken.
    pub(crate) leds: u32,
    led: Option<(u8, u8)>,
    script_sent: bool,
    when: Leave,
    leave: bool,
    /// Power-off messages received.
    pub(crate) power_offs: u32,
    ignore_power_off: bool,
    off: bool,
}

/// The input script, Series S payloads (44 bytes: 14-byte prefix, Share
/// at 18, DLI counters at the end) as in the shared input fixtures: the
/// button word, triggers and sticks (bytes 0..14), and the Share byte.
pub(crate) const SCRIPT: [([u8; 14], u8); 8] = [
    // A
    ([0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0),
    // Every button of the prefix except the D-pad
    ([0xfc, 0xf0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0),
    // D-pad up and left
    ([0x00, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0),
    // D-pad down and right
    ([0x00, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0),
    // Both triggers fully pulled
    ([0, 0, 0xff, 0x03, 0xff, 0x03, 0, 0, 0, 0, 0, 0, 0, 0], 0),
    // Left stick full left and up, right stick full right and down
    (
        [
            0, 0, 0, 0, 0, 0, 0x00, 0x80, 0xff, 0x7f, 0xff, 0x7f, 0x00, 0x80,
        ],
        0,
    ),
    // Share
    ([0; 14], 1),
    // At rest
    ([0; 14], 0),
];
/// Length of a Series S input report payload.
pub(crate) const REPORT_LEN: usize = 44;
const SHARE_AT: usize = 18;
/// STATUS after the LED command: a standard battery, high (as both pads
/// sent on AA batteries).
pub(crate) const STATUS_FIRST: [u8; 4] = [0x86, 0, 0, 0];
/// STATUS at the end of the script: a rechargeable battery, normal,
/// charging (the charge bits were never seen from a controller).
pub(crate) const STATUS_SCRIPT: [u8; 4] = [0x99, 0, 0, 0];

/// Length of the class names of gamepads, headsets and Chatpads.
const CLASS_LEN: usize = 26;

/// An arcade stick with eight buttons and an analogue lever of 16 bits.
const STICK_CONFIG: [u8; 4] = [8, 0, 0, 16];
/// Its report: A and the seventh button held, the lever up (also as D-pad)
/// and an eighth to the right.
pub(crate) const STICK_HELD: [u8; 22] = [
    0x10, 0x01, 0x00, 0x90, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0,
];
/// A wheel of 16 bits, throttle and brake of 10, clutch and handbrake of 8.
const WHEEL_CONFIG: [u8; 11] = [16, 10, 10, 8, 8, 14, 1, 132, 3, 1, 0];
/// Its state: B held, turned a quarter to the left, half throttle, some
/// brake, clutch and handbrake, third of six gears, 900 degrees.
pub(crate) const WHEEL_HELD: [u8; 17] = [
    0x20, 0, 0x00, 0x40, 0x00, 0x02, 0x64, 0, 0x32, 0, 0x14, 0xa6, 3, 0x84, 0x03, 0, 0xf0,
];

/// An identify reply with one class name of at most [`CLASS_LEN`] bytes, or
/// a longer one of at most 90, and no interfaces.
fn identify_class(class: &[u8]) -> [u8; IDENTIFY_LEN] {
    let mut d = [0u8; IDENTIFY_LEN];
    // Table offsets (after the 16-byte header): classes at 0x10,
    // interfaces at 0x2d.
    d[26] = 0x10;
    d[28] = if class.len() <= CLASS_LEN { 0x2d } else { 0 };
    d[32] = 1;
    d[33] = class.len() as u8;
    d[35..35 + class.len()].copy_from_slice(class);
    d
}

/// A boot keyboard: eight modifier bits, a constant byte, six keys.
const KEYBOARD: [u8; 43] = [
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x06, 0x75, 0x08,
    0x15, 0x00, 0x25, 0x65, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0xc0,
];

/// Add the HID descriptor of that keyboard to an identify reply: not a real
/// Chatpad's, which was never captured.
fn describe_keyboard(d: &mut [u8; IDENTIFY_LEN]) {
    const AT: usize = 100;
    let head = [9, 0x21, 0x11, 1, 0, 1, 0x22, KEYBOARD.len() as u8, 0];
    d[30] = AT as u8;
    d[16 + AT] = (head.len() + KEYBOARD.len()) as u8;
    d[17 + AT..26 + AT].copy_from_slice(&head);
    d[26 + AT..26 + AT + KEYBOARD.len()].copy_from_slice(&KEYBOARD);
}

/// The Series S identify reply (shared fixture `gip.identify-series-s`):
/// a zero header, the class `Windows.Xbox.Input.Gamepad` and the Share and
/// DLI interfaces, padded with zeros to [`IDENTIFY_LEN`]; the Xbox One
/// lists DLI only (`gip.identify-xbox-one`).
fn identify(model: Model) -> [u8; IDENTIFY_LEN] {
    const SHARE: [u8; 16] = [
        0xfe, 0xd2, 0xdd, 0xec, 0x87, 0xd3, 0x94, 0x42, 0xbd, 0x96, 0x1a, 0x71, 0x2e, 0x3d, 0xc7,
        0x7d,
    ];
    const DLI: [u8; 16] = [
        0x6b, 0xe5, 0xf2, 0x87, 0xbb, 0xc3, 0xb1, 0x49, 0x82, 0x65, 0xff, 0xff, 0xf3, 0x77, 0x99,
        0xee,
    ];
    if model == Model::Headset {
        let mut d = identify_class(Accessory::Headset.class());
        describe_headset(&mut d);
        return d;
    }
    let class: &[u8] = match model {
        Model::Stick => b"Windows.Xbox.Input.ArcadeStick",
        Model::Wheel => b"Windows.Xbox.Input.Wheel",
        _ => b"Windows.Xbox.Input.Gamepad",
    };
    let mut d = identify_class(class);
    match model {
        Model::SeriesS => {
            d[61] = 2;
            d[62..78].copy_from_slice(&SHARE);
            d[78..94].copy_from_slice(&DLI);
        }
        Model::XboxOne => {
            d[61] = 1;
            d[62..78].copy_from_slice(&DLI);
        }
        // What the others list was never captured.
        _ => {}
    }
    d
}

impl<C: Crypto> Loopback<C> {
    pub(crate) fn new(mut crypto: C) -> Result<Self, i32> {
        let client = SimulatedClient::new(&mut crypto, &PRIVATE, &RANDOM)?;
        Ok(Self {
            model: Model::SeriesS,
            accessory: None,
            headset: SimulatedHeadset::NEW,
            accessory_on: false,
            accessory_starts: 0,
            accessory_asked: 0,
            raw_asked: false,
            crypto,
            client,
            sequence: 0,
            host: [0; auth::MAX_HOST_MESSAGE],
            host_len: 0,
            host_total: 0,
            host_sequence: 0,
            seen: 0,
            errors: 0,
            rumbles: 0,
            rumble: None,
            pulled: false,
            serial: Some([b'0'; SERIAL_LEN]),
            leds: 0,
            led: None,
            script_sent: false,
            when: Leave::AtStop,
            leave: false,
            power_offs: 0,
            ignore_power_off: false,
            off: false,
        })
    }

    /// Be another controller than a Series S.
    pub(crate) fn with_model(mut self, model: Model) -> Self {
        self.model = model;
        self
    }

    pub(crate) fn model(&self) -> Model {
        self.model
    }

    /// Have this plugged in.
    pub(crate) fn with_accessory(mut self, accessory: Option<Accessory>) -> Self {
        self.accessory = accessory;
        self
    }

    pub(crate) fn accessory(&self) -> Option<Accessory> {
        self.accessory
    }

    /// Leave at another moment than the first rumble stop.
    pub(crate) fn leave(mut self, when: Leave) -> Self {
        self.when = when;
        self
    }

    /// Stay on when told to power off (the host must drop it then).
    pub(crate) fn ignore_power_off(mut self, ignore: bool) -> Self {
        self.ignore_power_off = ignore;
        self
    }

    /// Refuse to tell the serial number.
    pub(crate) fn no_serial(mut self, refuse: bool) -> Self {
        if refuse {
            self.serial = None;
        }
        self
    }

    /// Told to power off, and it did: time to leave.
    pub(crate) fn powered_off(&self) -> bool {
        self.off
    }

    /// The host sent the control "complete".
    pub(crate) fn complete(&self) -> bool {
        self.client.is_complete()
    }

    /// Whether `key` equals the key this controller derived.
    pub(crate) fn key_matches(&mut self, key: &[u8; auth::KEY_LEN]) -> bool {
        let own = self.client.session_key(&mut self.crypto);
        auth::equal_ct(own.as_bytes(), key)
    }

    /// The levels of the last rumble packet, once.
    pub(crate) fn take_rumble(&mut self) -> Option<Motors> {
        self.rumble.take()
    }

    /// The mode and brightness of the last LED packet, once; not the
    /// handshake's.
    pub(crate) fn take_led(&mut self) -> Option<(u8, u8)> {
        self.led.take()
    }

    /// The script ran and the [`Leave`] moment came: time to leave.
    pub(crate) fn leaving(&self) -> bool {
        self.leave
    }

    /// Every input report of the script, then the Guide button pressed and
    /// released (virtual key 0x5b, INTERNAL with ACKNOWLEDGE as the pads
    /// send it), then the changed battery.
    fn script(&mut self, emit: &mut impl FnMut(&[u8])) {
        for (prefix, share) in SCRIPT {
            let mut p = [0u8; REPORT_LEN];
            p[..14].copy_from_slice(&prefix);
            if self.model == Model::SeriesS {
                p[SHARE_AT] = share;
            }
            if self.model == Model::Elite {
                // The buttons again, before the controller's mapping.
                p.copy_within(0..2, 14);
            }
            self.external(emit, command::INPUT, &p);
        }
        if self.model == Model::Elite {
            // The last paddle mapped onto A by the controller: A only in the mapped
            // buttons, so this is no paddle of its own.
            let mut p = [0u8; REPORT_LEN];
            p[0] = BUTTON_A;
            p[28] = 8;
            self.external(emit, command::INPUT, &p);
        }
        for &(paddles, profile) in self.model.extras() {
            let mut p = [0u8; REPORT_LEN];
            match self.model {
                Model::Elite => {
                    if profile != 0 {
                        // A button beside the paddles.
                        p[0] = BUTTON_A;
                    }
                    p.copy_within(0..2, 14);
                    p[28] = profile << 4 | paddles;
                }
                Model::Elite2Old => p[14..16].copy_from_slice(&[paddles, profile]),
                Model::Elite2Early5 => p[18..20].copy_from_slice(&[paddles, profile]),
                Model::Elite2 => {
                    if self.raw_asked {
                        let mut raw = [0u8; 16];
                        raw[14..].copy_from_slice(&[paddles, profile]);
                        self.external(emit, CMD_RAW_REPORT, &raw);
                    }
                    continue;
                }
                _ => p[30] = profile,
            }
            self.external(emit, command::INPUT, &p);
        }
        for down in [1, 0] {
            let sequence = self.next_sequence();
            let h = internal(command::VIRTUAL_KEY, option::ACKNOWLEDGE, sequence, 2, None);
            Self::frame(emit, h, &[down, 0x5b]);
        }
        self.status(emit, &STATUS_SCRIPT);
        if self.accessory.is_some() {
            if self.accessory_on {
                self.type_keys(emit);
            }
            self.accessory_frame(emit, command::STATUS, &[0; 4]);
            self.plug_in(emit);
        }
    }

    /// What the Chatpad types: A with Shift, its Guide button, then B, which
    /// is still held when it is unplugged.
    fn type_keys(&mut self, emit: &mut impl FnMut(&[u8])) {
        self.accessory_frame(emit, command::HID_REPORT, &[2, 0, 4, 0, 0, 0, 0, 0]);
        self.accessory_frame(emit, command::HID_REPORT, &[0; 8]);
        self.accessory_frame(emit, command::VIRTUAL_KEY, &[1, 0x5b]);
        self.accessory_frame(emit, command::VIRTUAL_KEY, &[0, 0x5b]);
        self.accessory_frame(emit, command::HID_REPORT, &[0, 0, 5, 0, 0, 0, 0, 0]);
    }

    /// One packet of the accessory that asks for no ACK.
    fn accessory_frame(&mut self, emit: &mut impl FnMut(&[u8]), cmd: u8, payload: &[u8]) {
        let sequence = self.next_sequence();
        let h = internal(cmd, Accessory::CLIENT, sequence, payload.len(), None);
        Self::frame(emit, h, payload);
    }

    /// The announce of what is plugged in, with a zero address and made-up
    /// ids.
    fn plug_in(&mut self, emit: &mut impl FnMut(&[u8])) {
        if self.accessory.is_none() {
            return;
        }
        self.accessory_on = false;
        self.headset.reset();
        let mut p = [0u8; 28];
        p[8..10].copy_from_slice(&0x045eu16.to_le_bytes());
        p[12] = 1;
        self.accessory_frame(emit, command::ANNOUNCE, &p);
    }

    fn status(&mut self, emit: &mut impl FnMut(&[u8]), payload: &[u8; 4]) {
        let sequence = self.next_sequence();
        let h = internal(command::STATUS, 0, sequence, payload.len(), None);
        Self::frame(emit, h, payload);
    }

    /// An input report at rest, as an idle controller sends now and then.
    pub(crate) fn rest(&mut self, emit: &mut impl FnMut(&[u8])) {
        self.triggers(emit, 0, 0);
    }

    /// An input report with only the triggers pulled this far.
    fn triggers(&mut self, emit: &mut impl FnMut(&[u8]), left: u16, right: u16) {
        let mut p = [0u8; REPORT_LEN];
        p[2..4].copy_from_slice(&left.to_le_bytes());
        p[4..6].copy_from_slice(&right.to_le_bytes());
        self.external(emit, command::INPUT, &p);
    }

    /// A message that is neither internal nor acknowledged.
    fn external(&mut self, emit: &mut impl FnMut(&[u8]), command: u8, payload: &[u8]) {
        let sequence = self.next_sequence();
        let h = Header {
            command,
            options: 0,
            sequence,
            length: payload.len(),
            chunk_offset: None,
        };
        Self::frame(emit, h, payload);
    }

    fn next_sequence(&mut self) -> u8 {
        self.sequence = self.sequence.wrapping_add(1).max(1);
        self.sequence
    }

    fn frame(emit: &mut impl FnMut(&[u8]), h: Header, payload: &[u8]) {
        let mut out = [0u8; MAX_FRAME];
        if let Ok(n) = gip::encode(h, payload, &mut out) {
            emit(&out[..n]);
        }
    }

    /// The first frame after association: an announce with the model's
    /// product and firmware (a Series S: 045e:0b12, 5.23.6.0) and a zero
    /// address.
    pub(crate) fn announce(&mut self, emit: &mut impl FnMut(&[u8])) {
        let mut p = [0u8; 28];
        let (product, major, minor) = self.model.device();
        p[8..10].copy_from_slice(&0x045eu16.to_le_bytes());
        p[10..12].copy_from_slice(&product.to_le_bytes());
        p[12] = major;
        p[14] = minor;
        p[16] = 6;
        // Hardware version 8.2.1.1, made up.
        for (at, value) in [(20, 8), (22, 2), (24, 1), (26, 1)] {
            p[at] = value;
        }
        let sequence = self.next_sequence();
        Self::frame(
            emit,
            internal(command::ANNOUNCE, 0, sequence, p.len(), None),
            &p,
        );
    }

    /// POWER or AUDIO_CONTROL for the headset with GIP client id `client`.
    fn headset_message(
        &mut self,
        client: u8,
        packet: gip::Packet<'_>,
        emit: &mut impl FnMut(&[u8]),
    ) {
        match self.headset.message(packet.header.command, packet.payload) {
            Ok(Some((answer, len))) => {
                let sequence = self.next_sequence();
                let h = internal(command::AUDIO_CONTROL, client, sequence, len, None);
                Self::frame(emit, h, &answer[..len]);
            }
            Ok(None) => {}
            Err(()) => self.errors += 1,
        }
    }

    fn send(&mut self, emit: &mut impl FnMut(&[u8]), cmd: u8, payload: &[u8]) {
        self.send_from(0, emit, cmd, payload);
    }

    /// A message of GIP client `client`: one packet asking for an ACK, or
    /// 122-byte chunks and the empty completion chunk.
    fn send_from(&mut self, client: u8, emit: &mut impl FnMut(&[u8]), cmd: u8, payload: &[u8]) {
        let sequence = self.next_sequence();
        if payload.len() <= CHUNK {
            let h = internal(
                cmd,
                client | option::ACKNOWLEDGE,
                sequence,
                payload.len(),
                None,
            );
            Self::frame(emit, h, payload);
            return;
        }
        for (i, chunk) in payload.chunks(CHUNK).enumerate() {
            let (opts, offset) = if i == 0 {
                (
                    option::CHUNK | option::CHUNK_START | option::ACKNOWLEDGE,
                    payload.len(),
                )
            } else {
                (option::CHUNK | option::ACKNOWLEDGE, i * CHUNK)
            };
            Self::frame(
                emit,
                internal(cmd, client | opts, sequence, chunk.len(), Some(offset)),
                chunk,
            );
        }
        let h = internal(
            cmd,
            client | option::CHUNK,
            sequence,
            0,
            Some(payload.len()),
        );
        Self::frame(emit, h, &[]);
    }

    fn ack(emit: &mut impl FnMut(&[u8]), cmd: u8, sequence: u8, length: usize, remaining: usize) {
        let ack = Ack {
            command: cmd,
            client_id: 0,
            sequence,
            // Host messages are at most 82 bytes.
            length: length as u16,
            remaining: remaining as u16,
        };
        let mut out = [0u8; 16];
        if let Ok(n) = ack.encode(&mut out) {
            emit(&out[..n]);
        }
    }

    /// Answer one frame from the host.
    pub(crate) fn receive(&mut self, frame: &[u8], emit: &mut impl FnMut(&[u8])) {
        for packet in gip::packets(frame) {
            let Ok(packet) = packet else {
                self.errors += 1;
                return;
            };
            let h = packet.header;
            if h.client_id() != 0 {
                match (self.accessory, h.command) {
                    (Some(a), command::IDENTIFY)
                        if h.client_id() == Accessory::CLIENT && h.length == 0 =>
                    {
                        self.accessory_asked += 1;
                        let mut reply = identify_class(a.class());
                        match a {
                            Accessory::Chatpad => describe_keyboard(&mut reply),
                            Accessory::Headset => describe_headset(&mut reply),
                        }
                        self.send_from(Accessory::CLIENT, emit, command::IDENTIFY, &reply);
                    }
                    (Some(_), command::ACKNOWLEDGE) => {}
                    (Some(Accessory::Chatpad), command::POWER)
                        if h.client_id() == Accessory::CLIENT && *packet.payload == [0] =>
                    {
                        self.accessory_on = true;
                        self.accessory_starts += 1;
                    }
                    (Some(Accessory::Headset), _) if h.client_id() == Accessory::CLIENT => {
                        self.headset_message(Accessory::CLIENT, packet, emit);
                    }
                    _ => self.errors += 1,
                }
                continue;
            }
            match h.command {
                command::POWER | command::AUDIO_CONTROL
                    if self.model == Model::Headset && packet.payload != [gip::POWER_OFF] =>
                {
                    self.seen += 1;
                    self.headset_message(0, packet, emit);
                }
                command::AUDIO_CONTROL => self.errors += 1,
                command::IDENTIFY if h.length == 0 => {
                    self.seen += 1;
                    self.headset.reset();
                    self.send(emit, command::IDENTIFY, &identify(self.model));
                }
                command::REPORT_REQUEST if h.options & option::INTERNAL == 0 => {
                    self.seen += 1;
                    self.describe(packet.payload, emit);
                }
                command::LED => {
                    self.seen += 1;
                    let &[_, mode, brightness] = packet.payload else {
                        self.errors += 1;
                        continue;
                    };
                    self.leds += 1;
                    if self.leds == 1 {
                        self.status(emit, &STATUS_FIRST);
                        self.plug_in(emit);
                    } else {
                        self.led = Some((mode, brightness));
                    }
                }
                command::POWER => {
                    self.seen += 1;
                    if packet.payload == [gip::POWER_OFF] {
                        self.power_offs += 1;
                        self.off = !self.ignore_power_off;
                    } else if matches!(self.model, Model::Stick | Model::Wheel) {
                        // No LED follows.
                        self.status(emit, &STATUS_FIRST);
                        self.plug_in(emit);
                    }
                }
                CMD_RAW_REPORT_REQUEST => {
                    self.seen += 1;
                    if self.model == Model::Elite2
                        && packet.payload == RAW_REPORT_REQUEST
                        && packet.header.options & option::ACKNOWLEDGE != 0
                    {
                        self.raw_asked = true;
                    } else {
                        self.errors += 1;
                    }
                }
                command::EXTENDED if packet.payload == [gip::GET_SERIAL] => {
                    self.seen += 1;
                    let mut p = [0u8; 2 + SERIAL_LEN];
                    p[0] = gip::GET_SERIAL;
                    let n = match self.serial {
                        Some(serial) => {
                            p[1] = gip::SERIAL_OK;
                            p[2..].copy_from_slice(&serial);
                            p.len()
                        }
                        None => {
                            p[1] = SERIAL_REFUSED;
                            2
                        }
                    };
                    Self::ack(emit, h.command, h.sequence, h.length, 0);
                    self.send(emit, command::EXTENDED, &p[..n]);
                }
                command::AUTHENTICATE => {
                    self.seen += 1;
                    self.auth_packet(h, packet.payload, emit);
                }
                RUMBLE => {
                    self.seen += 1;
                    let Some(&[_, _, left_trigger, right_trigger, left, right, ..]) =
                        packet.payload.get(..9)
                    else {
                        self.errors += 1;
                        continue;
                    };
                    self.rumbles += 1;
                    let motors = Motors {
                        left,
                        right,
                        left_trigger,
                        right_trigger,
                    };
                    self.rumble = Some(motors);
                    let running = motors != Motors::OFF;
                    if running && !self.script_sent {
                        self.script_sent = true;
                        self.script(emit);
                    } else if self.script_sent {
                        self.leave |= match self.when {
                            Leave::AtStop => !running,
                            Leave::WhileRunning => running,
                            Leave::Never => false,
                        };
                        if self.when == Leave::Never && running != self.pulled {
                            // One that stays pulls its triggers while it
                            // rumbles.
                            self.pulled = running;
                            let (left, right) = if running { (512, 1023) } else { (0, 0) };
                            self.triggers(emit, left, right);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// The answer of a stick or wheel to a report request: what it has, then
    /// what is held.
    fn describe(&mut self, request: &[u8], emit: &mut impl FnMut(&[u8])) {
        match (self.model, request) {
            (Model::Stick, [command::STATIC_CONFIG]) => {
                self.external(emit, command::STATIC_CONFIG, &STICK_CONFIG);
                self.external(emit, command::INPUT, &STICK_HELD);
            }
            (Model::Wheel, [0, 0, 0]) => {
                self.external(emit, command::STATIC_CONFIG, &WHEEL_CONFIG);
                self.external(emit, command::INPUT, &WHEEL_HELD);
            }
            _ => self.errors += 1,
        }
    }

    fn auth_packet(&mut self, h: Header, payload: &[u8], emit: &mut impl FnMut(&[u8])) {
        if h.options & option::CHUNK == 0 {
            if h.options & option::ACKNOWLEDGE != 0 {
                Self::ack(emit, command::AUTHENTICATE, h.sequence, payload.len(), 0);
            }
            self.answer(payload, emit);
            return;
        }
        let Some(offset) = h.chunk_offset else {
            self.errors += 1;
            return;
        };
        if h.options & option::CHUNK_START != 0 {
            if offset > self.host.len() {
                self.errors += 1;
                return;
            }
            self.host_total = offset;
            self.host_len = 0;
            self.host_sequence = h.sequence;
        } else if h.sequence != self.host_sequence || offset != self.host_len {
            self.errors += 1;
            return;
        }
        if payload.is_empty() {
            if self.host_len == self.host_total {
                let message = self.host;
                self.answer(&message[..self.host_total], emit);
            } else {
                self.errors += 1;
            }
            return;
        }
        let end = self.host_len + payload.len();
        if end > self.host_total {
            self.errors += 1;
            return;
        }
        self.host[self.host_len..end].copy_from_slice(payload);
        self.host_len = end;
        if h.options & option::ACKNOWLEDGE != 0 {
            let remaining = self.host_total - self.host_len;
            Self::ack(
                emit,
                command::AUTHENTICATE,
                h.sequence,
                self.host_len,
                remaining,
            );
        }
    }

    fn answer(&mut self, message: &[u8], emit: &mut impl FnMut(&[u8])) {
        let mut out = [0u8; MAX_CLIENT_MESSAGE];
        match self.client.respond(&mut self.crypto, message, &mut out) {
            Ok(0) => {}
            Ok(n) => self.send(emit, command::AUTHENTICATE, &out[..n]),
            Err(_) => self.errors += 1,
        }
    }
}

fn internal(
    cmd: u8,
    options: u8,
    sequence: u8,
    length: usize,
    chunk_offset: Option<usize>,
) -> Header {
    Header {
        command: cmd,
        options: options | option::INTERNAL,
        sequence,
        length,
        chunk_offset,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::TestCrypto;
    use crate::auth::SessionKey;
    use crate::gamepad::{self, DeviceClass, Gamepad, CMD_RUMBLE};
    use crate::gip::{Announce, Client, DeviceId, Events, Note, Request, Stage, Start, Transport};
    use crate::headset::{Headset, Room, Volume, Want};
    use crate::light::{Light, CMD_LED};
    use std::collections::VecDeque;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    #[derive(Default)]
    struct Wire {
        sent: Vec<Vec<u8>>,
        key: Option<[u8; 16]>,
        fail: bool,
        /// Fail the "complete" AUTH packet (`06 20 ..`) or the key install.
        fail_complete: bool,
        fail_key: bool,
        /// What the driver hooks got.
        identified: Option<(DeviceId, Vec<u8>)>,
        ready: u32,
        inputs: Vec<(u8, Vec<u8>)>,
        statuses: Vec<Vec<u8>>,
        serials: Vec<Option<Vec<u8>>>,
        /// The class of what was plugged in, `None` at an unplug.
        plugged: Vec<Option<DeviceClass>>,
        /// HID descriptor of the accessory, and what it typed.
        keyboard: Option<Vec<u8>>,
        typed: Vec<(u8, Vec<u8>)>,
        /// The headset: (O)n, of(F), vo(L)ume, (M)icrophone, and the last
        /// volume and samples.
        heard: String,
        level: Option<Volume>,
        samples: Vec<u8>,
        /// Frames come in the clear.
        clear: bool,
        /// What a stick or wheel has, and how many inputs came before.
        controls: Vec<(Gamepad, usize)>,
    }

    impl Transport for Wire {
        type Error = &'static str;
        fn send(&mut self, frame: &[u8]) -> Result<(), Self::Error> {
            if self.fail || (self.fail_complete && frame[..2] == [0x06, 0x20]) {
                return Err("stall");
            }
            self.sent.push(frame.to_vec());
            Ok(())
        }
        fn install_key(&mut self, key: &SessionKey) -> Result<(), Self::Error> {
            if self.fail_key {
                return Err("key");
            }
            self.key = Some(*key.as_bytes());
            Ok(())
        }
        fn frame_protected(&self) -> bool {
            !self.clear
        }
    }

    impl Events for Wire {
        fn identified(&mut self, id: DeviceId, identify: &[u8]) -> Option<Request> {
            self.identified = Some((id, identify.to_vec()));
            Gamepad::identify(id, identify)?
                .wants_raw_reports()
                .then_some(Request {
                    command: CMD_RAW_REPORT_REQUEST,
                    options: option::ACKNOWLEDGE,
                    payload: &RAW_REPORT_REQUEST,
                })
        }
        fn controls(&mut self, pad: Gamepad) {
            assert!(self.ready > 0);
            self.controls.push((pad, self.inputs.len()));
        }
        fn ready(&mut self) {
            self.ready += 1;
        }
        fn input(&mut self, command: u8, payload: &[u8]) {
            self.inputs.push((command, payload.to_vec()));
        }
        fn status(&mut self, payload: &[u8]) {
            self.statuses.push(payload.to_vec());
        }
        fn serial(&mut self, serial: Option<&[u8]>) {
            self.serials.push(serial.map(<[u8]>::to_vec));
        }
        fn accessory(
            &mut self,
            client: u8,
            _: Option<DeviceId>,
            identify: &[u8],
            headset: bool,
        ) -> bool {
            assert_eq!(client, Accessory::CLIENT);
            let class = DeviceClass::of_accessory(identify);
            assert_eq!(headset, class == DeviceClass::Headset);
            self.plugged.push(Some(class));
            self.keyboard = crate::chatpad::hid(identify).map(|hid| hid.report_descriptor.to_vec());
            self.keyboard.is_some()
        }
        fn accessory_start(&mut self, _: u8) -> Start {
            Start::Now
        }
        fn headset_on(&mut self, _: &Headset) {
            self.heard.push('O');
        }
        fn headset_off(&mut self) {
            self.heard.push('F');
        }
        fn headset_volume(&mut self, volume: Volume) {
            self.heard.push('L');
            self.level = Some(volume);
        }
        fn headset_samples(&mut self, samples: &[u8]) {
            self.heard.push('M');
            self.samples = samples.to_vec();
        }
        fn accessory_input(&mut self, _: u8, command: u8, payload: &[u8]) {
            self.typed.push((command, payload.to_vec()));
        }
        fn accessory_gone(&mut self, client: u8) {
            assert_eq!(client, Accessory::CLIENT);
            self.plugged.push(None);
        }
    }

    type TestClient = Client<Vec<u8>, TestCrypto>;

    fn client() -> TestClient {
        Client::new(std::vec![0u8; 0x2000], TestCrypto::new(3), true).unwrap()
    }

    /// Run host and loopback against each other until both are quiet.
    /// Returns every host frame, every note and the loopback.
    fn run(host: &mut TestClient) -> (Vec<Vec<u8>>, Vec<Note>, Loopback<TestCrypto>, Wire) {
        run_with(host, Wire::default())
    }

    /// As [`run`], over `wire`; send errors are ignored.
    fn run_with(
        host: &mut TestClient,
        wire: Wire,
    ) -> (Vec<Vec<u8>>, Vec<Note>, Loopback<TestCrypto>, Wire) {
        run_model(host, wire, Model::SeriesS)
    }

    fn run_model(
        host: &mut TestClient,
        wire: Wire,
        model: Model,
    ) -> (Vec<Vec<u8>>, Vec<Note>, Loopback<TestCrypto>, Wire) {
        let lb = Loopback::new(TestCrypto::new(77))
            .unwrap()
            .with_model(model);
        run_loopback(host, wire, lb)
    }

    fn run_loopback(
        host: &mut TestClient,
        mut wire: Wire,
        mut lb: Loopback<TestCrypto>,
    ) -> (Vec<Vec<u8>>, Vec<Note>, Loopback<TestCrypto>, Wire) {
        let mut to_host: VecDeque<Vec<u8>> = VecDeque::new();
        lb.announce(&mut |f| to_host.push_back(f.to_vec()));
        let mut notes = Vec::new();
        let mut all = Vec::new();
        let mut rounds = 0;
        while let Some(frame) = to_host.pop_front() {
            rounds += 1;
            assert!(rounds < 500, "does not converge");
            let _ = host.receive(&frame, &mut wire, &mut |n| notes.push(n));
            for f in core::mem::take(&mut wire.sent) {
                lb.receive(&f, &mut |r| to_host.push_back(r.to_vec()));
                all.push(f);
            }
        }
        (all, notes, lb, wire)
    }

    #[test]
    fn handshake_against_the_simulated_controller() {
        let mut host = client();
        let (frames, notes, mut lb, wire) = run(&mut host);
        assert_eq!(lb.errors, 0);
        assert!(lb.complete());
        assert_eq!(host.stage(), Stage::Authenticated);
        assert_eq!(
            host.announced(),
            Some(Announce {
                vendor: 0x045e,
                product: 0x0b12,
                firmware: [5, 23, 6, 0],
                hardware: [8, 2, 1, 1],
            })
        );
        let key = wire.key.expect("key installed");
        assert!(lb.key_matches(&key));
        // AUTH headers as Windows (USB capture): seq 1..6 opt 0x30, 7
        // chunked (f0, b0, a0), 8..9 opt 0x30, 10 opt 0x20 (`01 00`).
        let auth: Vec<(u8, u8)> = frames
            .iter()
            .filter(|f| f[0] == 0x06)
            .map(|f| (f[1], f[2]))
            .collect();
        assert_eq!(
            auth,
            std::vec![
                (0x30, 1),
                (0x30, 2),
                (0x30, 3),
                (0x30, 4),
                (0x30, 5),
                (0x30, 6),
                (0xf0, 7),
                (0xb0, 7),
                (0xa0, 7),
                (0x30, 8),
                (0x30, 9),
                (0x20, 10),
            ]
        );
        // The 82-byte key in 58 + 24 bytes.
        let chunks: Vec<&Vec<u8>> = frames
            .iter()
            .filter(|f| f[0] == 0x06 && f[1] & 0x80 != 0)
            .collect();
        assert_eq!(chunks[0][..6], [0x06, 0xf0, 0x07, 0xba, 0x00, 0x52][..]);
        assert_eq!(chunks[0].len(), 6 + 58);
        assert_eq!(chunks[1][..6], [0x06, 0xb0, 0x07, 0x98, 0x00, 0x3a][..]);
        assert_eq!(chunks[2][..], [0x06, 0xa0, 0x07, 0x80, 0x00, 0x52][..]);
        // Identify request, POWER and LED as on Windows.
        assert_eq!(frames[0], [0x04, 0x20, 0x01, 0x00]);
        assert!(frames.contains(&std::vec![0x05, 0x20, 0x02, 0x01, 0x00]));
        assert!(frames.contains(&std::vec![0x0a, 0x20, 0x03, 0x03, 0x00, 0x01, 0x14]));
        assert!(notes.contains(&Note::IdentifyComplete(IDENTIFY_LEN)));
        assert!(notes.contains(&Note::AuthStarted(1)));
        assert_eq!(notes.last(), Some(&Note::KeyInstalled));
        let stats = host.stats();
        assert_eq!(stats.errors, 0);
        assert_eq!(stats.status, 1);
    }

    #[test]
    fn handshake_stops_before_auth_when_disabled() {
        let mut host = Client::new(std::vec![0u8; 0x2000], TestCrypto::new(3), false).unwrap();
        let (frames, notes, lb, wire) = run(&mut host);
        assert!(frames.iter().all(|f| f[0] != 0x06));
        assert_eq!(host.stage(), Stage::PowerAndLedSent);
        assert!(notes.contains(&Note::AuthDisabled));
        assert!(!lb.complete());
        assert!(wire.key.is_none());
    }

    #[test]
    fn send_failures_reach_the_caller() {
        let mut host = client();
        let mut wire = Wire {
            fail: true,
            ..Wire::default()
        };
        let mut lb = Loopback::new(TestCrypto::new(77)).unwrap();
        let mut frames = Vec::new();
        lb.announce(&mut |f| frames.push(f.to_vec()));
        assert_eq!(
            host.receive(&frames[0], &mut wire, &mut |_| {}),
            Err("stall")
        );
    }

    #[test]
    fn small_chunk_buffer_refuses_the_certificate() {
        // 0x200 bytes take the identify reply but not the 778-byte
        // certificate: authentication fails and is retried at the
        // keep-alive, the receiver never overflows.
        let mut host = Client::new(std::vec![0u8; 0x200], TestCrypto::new(3), true).unwrap();
        let (_, notes, _, wire) = run(&mut host);
        assert!(notes.iter().any(|n| matches!(n, Note::Chunk(_))));
        assert!(wire.key.is_none());
        assert_eq!(host.stage(), Stage::AuthStarted);
    }

    const KEEPALIVE: [u8; 5] = [0x1f, 0x30, 0x05, 1, 0x06];

    #[test]
    fn announce_after_authentication_is_ignored() {
        let mut host = client();
        let (_, _, mut lb, mut wire) = run(&mut host);
        assert_eq!(host.stage(), Stage::Authenticated);
        let mut announce = Vec::new();
        lb.announce(&mut |f| announce.push(f.to_vec()));
        // Noted once, nothing sent.
        for expected in [std::vec![Note::AnnounceIgnored], Vec::new()] {
            let mut notes = Vec::new();
            host.receive(&announce[0], &mut wire, &mut |n| notes.push(n))
                .unwrap();
            assert!(wire.sent.is_empty());
            assert_eq!(notes, expected);
        }
        assert_eq!(host.stage(), Stage::Authenticated);
    }

    #[test]
    fn failed_complete_is_sent_at_the_keepalive() {
        let mut host = client();
        let wire = Wire {
            fail_complete: true,
            ..Wire::default()
        };
        let (_, notes, mut lb, mut wire) = run_with(&mut host, wire);
        assert!(!lb.complete(), "the complete message did not go out");
        assert!(wire.key.is_none());
        assert!(!notes.contains(&Note::KeyInstalled));
        assert_eq!(host.stage(), Stage::AuthStarted);
        wire.fail_complete = false;
        let mut notes = Vec::new();
        host.receive(&KEEPALIVE, &mut wire, &mut |n| notes.push(n))
            .unwrap();
        let complete: Vec<_> = wire
            .sent
            .iter()
            .filter(|f| f[..2] == [0x06, 0x20])
            .collect();
        assert_eq!(complete.len(), 1);
        assert_eq!(complete[0][2], 10, "the failed send's sequence again");
        assert_eq!(complete[0][4..], [0x01, 0x00]);
        assert_eq!(notes, std::vec![Note::KeyInstalled]);
        assert_eq!(host.stage(), Stage::Authenticated);
        for f in &wire.sent {
            lb.receive(f, &mut |_| {});
        }
        assert!(lb.complete());
        assert!(lb.key_matches(&wire.key.unwrap()));
    }

    #[test]
    fn failed_key_install_is_retried_without_a_second_complete() {
        let mut host = client();
        let wire = Wire {
            fail_key: true,
            ..Wire::default()
        };
        let (frames, _, _, mut wire) = run_with(&mut host, wire);
        assert_eq!(frames.iter().filter(|f| f[..2] == [0x06, 0x20]).count(), 1);
        assert_eq!(host.stage(), Stage::AuthStarted);
        // Still failing: kept for the next keep-alive.
        assert_eq!(host.receive(&KEEPALIVE, &mut wire, &mut |_| {}), Err("key"));
        wire.fail_key = false;
        wire.sent.clear();
        host.receive(&KEEPALIVE, &mut wire, &mut |_| {}).unwrap();
        assert!(wire.sent.iter().all(|f| f[0] != 0x06), "no AUTH resent");
        assert!(wire.key.is_some());
        assert_eq!(host.stage(), Stage::Authenticated);
    }

    #[test]
    fn key_install_that_keeps_failing_restarts_the_exchange() {
        let mut host = client();
        let wire = Wire {
            fail_key: true,
            ..Wire::default()
        };
        // The first try is in the run, the other two at keep-alives.
        let (_, _, _, mut wire) = run_with(&mut host, wire);
        let mut notes = Vec::new();
        for _ in 0..2 {
            let r = host.receive(&KEEPALIVE, &mut wire, &mut |n| notes.push(n));
            assert_eq!(r, Err("key"));
        }
        assert!(notes.is_empty());
        host.receive(&KEEPALIVE, &mut wire, &mut |n| notes.push(n))
            .unwrap();
        assert_eq!(notes, std::vec![Note::AuthStarted(2)]);
    }

    /// Three attempts that the controller lets stall, then it answers the
    /// last one after all: it is in use by then and gets its key.
    #[test]
    fn a_late_success_keeps_the_input_device() {
        let mut host = client();
        let mut wire = Wire::default();
        let mut lb = Loopback::new(TestCrypto::new(77)).unwrap();
        let mut to_host = VecDeque::new();
        lb.announce(&mut |f| to_host.push_back(f.to_vec()));
        // Its AUTH messages wait here until `late`.
        let mut held = VecDeque::new();
        let mut notes = Vec::new();
        let mut late = false;
        let mut keepalives = 0;
        for _ in 0..500 {
            let Some(frame) = to_host.pop_front() else {
                if late && wire.fail_key {
                    // The key could not be installed: nothing is lost, and
                    // the next keep-alive tries it again.
                    assert_eq!(host.stage(), Stage::Unauthenticated);
                    wire.fail_key = false;
                    to_host.push_back(KEEPALIVE.to_vec());
                    continue;
                }
                if late {
                    break;
                }
                if wire.ready == 1 {
                    late = true;
                    wire.fail_key = true;
                    assert_eq!(host.stage(), Stage::Unauthenticated);
                    assert_eq!(wire.serials, [None]);
                    to_host = core::mem::take(&mut held);
                } else {
                    keepalives += 1;
                    assert!(keepalives < 20);
                    // A new exchange: what is held belongs to the last one.
                    to_host.push_back(KEEPALIVE.to_vec());
                }
                continue;
            };
            let before = notes.len();
            let _ = host.receive(&frame, &mut wire, &mut |n| notes.push(n));
            if notes[before..]
                .iter()
                .any(|n| matches!(n, Note::AuthStarted(_)))
            {
                held.clear();
                lb = Loopback::new(TestCrypto::new(77)).unwrap();
            }
            for f in core::mem::take(&mut wire.sent) {
                lb.receive(&f, &mut |r| {
                    if r[0] == command::AUTHENTICATE && !late {
                        held.push_back(r.to_vec());
                    } else {
                        to_host.push_back(r.to_vec());
                    }
                });
            }
        }
        assert!(late);
        assert_eq!(host.stage(), Stage::Authenticated);
        assert_eq!(notes.last(), Some(&Note::KeyInstalled));
        assert!(lb.complete());
        assert!(lb.key_matches(&wire.key.unwrap()));
        assert_eq!(wire.ready, 1, "no second input device");
        // It is asked for its serial number now, motors as they are.
        host.link_protected(&mut wire, &mut |_| {}).unwrap();
        assert_eq!(wire.sent.len(), 1, "{:02x?}", wire.sent);
        assert_eq!(wire.sent[0][0], command::EXTENDED);
        let mut answer = Vec::new();
        lb.receive(&wire.sent[0], &mut |r| answer.push(r.to_vec()));
        for f in &answer {
            host.receive(f, &mut wire, &mut |_| {}).unwrap();
        }
        assert_eq!(wire.serials.len(), 2);
        assert!(wire.serials[1].is_some());
    }

    /// The `test_auth_fail` parameter.
    #[test]
    fn every_exchange_can_be_made_to_fail() {
        let mut host = client();
        host.set_auth_must_fail(true);
        let (_, _, mut lb, mut wire) = run(&mut host);
        assert_eq!(host.stage(), Stage::AuthFailed);
        for _ in 0..3 {
            let mut to_host: VecDeque<Vec<u8>> = [KEEPALIVE.to_vec()].into();
            while let Some(frame) = to_host.pop_front() {
                host.receive(&frame, &mut wire, &mut |_| {}).unwrap();
                for f in core::mem::take(&mut wire.sent) {
                    lb.receive(&f, &mut |r| to_host.push_back(r.to_vec()));
                }
            }
        }
        assert_eq!(host.stage(), Stage::Unauthenticated);
        assert!(wire.key.is_none());
        // Its input script starts at a rumble, not at the stop.
        assert!(wire.inputs.is_empty());
        let on = gamepad::rumble_payload(motors(100, 0));
        assert_eq!(host.send_command(&mut wire, CMD_RUMBLE, 0, &on), Ok(true));
        let mut reports = Vec::new();
        lb.receive(&wire.sent[0], &mut |r| reports.push(r.to_vec()));
        for f in &reports {
            host.receive(f, &mut wire, &mut |_| {}).unwrap();
        }
        assert!(!wire.inputs.is_empty());
    }

    /// The input device's state after `inputs`, from zero: every value
    /// that is not 0, sorted.
    fn state(pad: Gamepad, inputs: &[(u8, Vec<u8>)]) -> Vec<(u16, u16, i32)> {
        let mut state = std::collections::BTreeMap::new();
        for (cmd, payload) in inputs {
            pad.message(*cmd, payload, |t, c, v| {
                state.insert((t, c), v);
            })
            .unwrap();
        }
        state
            .into_iter()
            .filter(|&(_, v)| v != 0)
            .map(|((t, c), v)| (t, c, v))
            .collect()
    }

    fn motors(left: u8, right: u8) -> Motors {
        Motors {
            left,
            right,
            ..Motors::OFF
        }
    }

    /// Give the controller's answers to the frames in `wire` to the host.
    fn answer(host: &mut TestClient, lb: &mut Loopback<TestCrypto>, wire: &mut Wire) -> Vec<Note> {
        let mut notes = Vec::new();
        for frame in core::mem::take(&mut wire.sent) {
            let mut replies = Vec::new();
            lb.receive(&frame, &mut |f| replies.push(f.to_vec()));
            for r in replies {
                host.receive(&r, wire, &mut |n| notes.push(n)).unwrap();
            }
        }
        notes
    }

    /// One of our acknowledgements is lost: the same exchange still ends.
    #[test]
    fn a_lost_acknowledgement_is_repeated() {
        let mut lost = 0;
        loop {
            let mut host = client();
            let mut wire = Wire::default();
            let mut lb = Loopback::new(TestCrypto::new(77)).unwrap();
            let mut to_host: VecDeque<Vec<u8>> = VecDeque::new();
            lb.announce(&mut |f| to_host.push_back(f.to_vec()));
            let (mut acks, mut now, mut started) = (0, 0, 0);
            while host.stage() != Stage::Authenticated {
                match to_host.pop_front() {
                    Some(frame) => {
                        let count =
                            &mut |n| started += u32::from(matches!(n, Note::AuthStarted(_)));
                        let _ = host.receive(&frame, &mut wire, count);
                    }
                    None => now += 50,
                }
                assert!(now < 1000, "stands still without {lost}");
                host.chunk_step(now, &mut wire);
                for f in core::mem::take(&mut wire.sent) {
                    acks += usize::from(f[0] == gip::command::ACKNOWLEDGE);
                    if f[0] == gip::command::ACKNOWLEDGE && acks == lost + 1 {
                        continue;
                    }
                    lb.receive(&f, &mut |r| to_host.push_back(r.to_vec()));
                }
            }
            assert_eq!(started, 1);
            if acks <= lost {
                break;
            }
            lost += 1;
        }
        assert!(lost > 3);
    }

    #[test]
    fn serial_number_once_the_link_is_protected() {
        let mut host = client();
        let mut wire = Wire::default();
        // Not before authentication.
        host.link_protected(&mut wire, &mut |_| {}).unwrap();
        assert!(wire.sent.is_empty());
        let (_, _, mut lb, mut wire) = run(&mut host);
        assert!(wire.serials.is_empty());
        let mut notes = Vec::new();
        for _ in 0..2 {
            // A second report of the protected link asks nothing.
            host.link_protected(&mut wire, &mut |n| notes.push(n))
                .unwrap();
        }
        assert_eq!(notes, [Note::SerialRequested(1)]);
        // As in a Windows USB capture, on the data sequence.
        // The motors are stopped first, as in xone.
        assert_eq!(wire.sent.len(), 2);
        assert_eq!(wire.sent[0][..4], [CMD_RUMBLE, 0, 0x04, 9]);
        assert_eq!(wire.sent[0][4..], gamepad::rumble_payload(Motors::OFF));
        assert_eq!(wire.sent[1], [0x1e, 0x30, 0x05, 0x01, 0x04]);
        let notes = answer(&mut host, &mut lb, &mut wire);
        assert_eq!(notes, [Note::SerialKnown(SERIAL_LEN)]);
        assert_eq!(wire.serials, [Some(std::vec![b'0'; SERIAL_LEN])]);
        // The answer was acknowledged.
        assert_eq!(wire.sent.len(), 1);
        assert_eq!(wire.sent[0][0], 0x01);
        // Nothing more is asked.
        wire.sent.clear();
        for _ in 0..4 {
            host.receive(&KEEPALIVE, &mut wire, &mut |_| {}).unwrap();
        }
        assert!(wire.sent.iter().all(|f| f[0] != 0x1e));
        assert_eq!((wire.serials.len(), lb.errors), (1, 0));
    }

    #[test]
    fn serial_number_when_the_key_is_installed_late() {
        let mut host = client();
        let wire = Wire {
            fail_key: true,
            ..Wire::default()
        };
        let (_, _, _, mut wire) = run_with(&mut host, wire);
        assert_eq!(host.stage(), Stage::AuthStarted);
        // The controller has "complete" and asked for encryption already.
        let mut notes = Vec::new();
        host.link_protected(&mut wire, &mut |n| notes.push(n))
            .unwrap();
        assert!(notes.is_empty());
        wire.fail_key = false;
        for _ in 0..2 {
            host.receive(&KEEPALIVE, &mut wire, &mut |n| notes.push(n))
                .unwrap();
        }
        assert_eq!(notes, [Note::KeyInstalled, Note::SerialRequested(1)]);
    }

    #[test]
    fn refused_serial_number() {
        let mut host = client();
        let (_, _, lb, mut wire) = run(&mut host);
        let mut lb = lb.no_serial(true);
        host.link_protected(&mut wire, &mut |_| {}).unwrap();
        let notes = answer(&mut host, &mut lb, &mut wire);
        assert_eq!(
            notes,
            [Note::SerialNone(gip::NoSerial::Refused(SERIAL_REFUSED))]
        );
        assert_eq!(wire.serials, [None]);
    }

    #[test]
    fn serial_number_is_asked_for_three_times() {
        for (reply, why) in [
            (None, gip::NoSerial::NoAnswer),
            (Some([0x1e, 0x20, 9, 2, 4, 2]), gip::NoSerial::NotReady),
        ] {
            let mut host = client();
            let (_, _, _, mut wire) = run(&mut host);
            let mut notes = Vec::new();
            host.link_protected(&mut wire, &mut |n| notes.push(n))
                .unwrap();
            for _ in 0..10 {
                if let Some(reply) = reply {
                    host.receive(&reply, &mut wire, &mut |n| notes.push(n))
                        .unwrap();
                }
                host.receive(&KEEPALIVE, &mut wire, &mut |n| notes.push(n))
                    .unwrap();
            }
            assert_eq!(
                notes,
                [
                    Note::SerialRequested(1),
                    Note::SerialRequested(2),
                    Note::SerialRequested(3),
                    Note::SerialNone(why)
                ]
            );
            assert_eq!(wire.serials, [None]);
            // A late answer changes nothing.
            let mut late = std::vec![0x1e, 0x20, 10, 16, 4, 0];
            late.extend([b'1'; SERIAL_LEN]);
            host.receive(&late, &mut wire, &mut |n| notes.push(n))
                .unwrap();
            assert_eq!((wire.serials.len(), notes.len()), (1, 4));
        }
    }

    #[test]
    fn serial_number_bounds() {
        let ask = |serial: &[u8]| {
            let mut host = client();
            let (_, _, _, mut wire) = run(&mut host);
            host.link_protected(&mut wire, &mut |_| {}).unwrap();
            let mut reply = std::vec![0x1e, 0x20, 9, 2 + serial.len() as u8, 4, 0];
            reply.extend(serial);
            host.receive(&reply, &mut wire, &mut |_| {}).unwrap();
            wire.serials
        };
        let digits = |n: usize| std::vec![b'7'; n];
        for n in [gip::SERIAL_MIN, gip::SERIAL_MAX] {
            assert_eq!(ask(&digits(n)), [Some(digits(n))]);
        }
        for n in [0, gip::SERIAL_MIN - 1, gip::SERIAL_MAX + 1] {
            assert_eq!(ask(&digits(n)), [None]);
        }
        // Padded with zeros; not printable; a zero inside.
        let mut padded = digits(14);
        padded.extend([0; 4]);
        assert_eq!(ask(&padded), [Some(digits(14))]);
        assert_eq!(ask(&[b'\n'; 14]), [None]);
        padded[3] = 0;
        assert_eq!(ask(&padded), [None]);
    }

    #[test]
    fn a_controller_that_stays_pulls_its_triggers_in_later_rumble() {
        let mut host = client();
        let (_, _, lb, mut wire) = run(&mut host);
        let mut lb = lb.leave(Leave::Never);
        let mut pulled = Vec::new();
        for (l, r) in [(100, 0), (50, 0), (60, 0), (0, 0), (0, 0)] {
            wire.inputs.clear();
            let p = gamepad::rumble_payload(motors(l, r));
            host.send_command(&mut wire, CMD_RUMBLE, 0, &p).unwrap();
            let script = !lb.script_sent;
            answer(&mut host, &mut lb, &mut wire);
            if !script {
                pulled.push(
                    wire.inputs
                        .last()
                        .and_then(|(c, p)| Gamepad::triggers(*c, p)),
                );
            }
        }
        assert_eq!(pulled, [Some((512, 1023)), None, Some((0, 0)), None]);
        assert_eq!(lb.errors, 0);
    }

    #[test]
    fn an_accessory_is_unplugged_and_plugged_in_again() {
        for (accessory, class) in [
            (Accessory::Headset, DeviceClass::Headset),
            (Accessory::Chatpad, DeviceClass::Chatpad),
        ] {
            let mut host = client();
            let lb = Loopback::new(TestCrypto::new(77))
                .unwrap()
                .with_accessory(Some(accessory));
            let (_, notes, mut lb, mut wire) = run_loopback(&mut host, Wire::default(), lb);
            assert_eq!(notes.last(), Some(&Note::KeyInstalled));
            assert_eq!(wire.plugged, [Some(class)]);
            // A Chatpad is powered on with the encryption.
            let chatpad = accessory == Accessory::Chatpad;
            assert_eq!(lb.accessory_starts, 0);
            host.link_protected(&mut wire, &mut |_| {}).unwrap();
            answer(&mut host, &mut lb, &mut wire);
            assert_eq!(lb.accessory_starts, chatpad.into());
            assert_eq!(wire.keyboard.is_some(), chatpad);
            let mut frames = VecDeque::new();
            lb.script(&mut |f| frames.push_back(f.to_vec()));
            while let Some(frame) = frames.pop_front() {
                host.receive(&frame, &mut wire, &mut |_| {}).unwrap();
                for f in core::mem::take(&mut wire.sent) {
                    lb.receive(&f, &mut |r| frames.push_back(r.to_vec()));
                }
            }
            assert_eq!(wire.plugged, [Some(class), None, Some(class)]);
            assert_eq!((lb.accessory_asked, lb.errors), (2, 0));
            assert_eq!(lb.accessory_starts, 2 * u32::from(chatpad));
            let typed: Vec<u8> = wire.typed.iter().map(|t| t.0).collect();
            let expected: &[u8] = if chatpad { &[11, 11, 7, 7, 11] } else { &[] };
            assert_eq!(typed, expected);
            assert_eq!(wire.inputs.len(), SCRIPT.len() + 2);
        }
    }

    /// A host, its simulated controller or headset, and a clock (ms).
    struct Sound {
        host: TestClient,
        lb: Loopback<TestCrypto>,
        wire: Wire,
        frames: Vec<Vec<u8>>,
        notes: Vec<Note>,
        now: u64,
        room: Room,
        /// AUTH messages do not reach the headset; the last one is kept.
        hold: bool,
        held: Vec<u8>,
    }

    impl Sound {
        fn new(lb: Loopback<TestCrypto>) -> Self {
            Self::with(client(), lb)
        }

        /// Every exchange fails.
        fn failing(lb: Loopback<TestCrypto>) -> Self {
            let mut host = client();
            host.set_auth_must_fail(true);
            Self::with(host, lb)
        }

        fn with(mut host: TestClient, lb: Loopback<TestCrypto>) -> Self {
            let (frames, notes, lb, wire) = run_loopback(&mut host, Wire::default(), lb);
            Self {
                host,
                lb,
                wire,
                frames,
                notes,
                now: 0,
                room: Room::beside(core::iter::empty()),
                hold: false,
                held: Vec::new(),
            }
        }

        fn feed(&mut self, frame: &[u8]) {
            let notes = &mut self.notes;
            self.host
                .receive(frame, &mut self.wire, &mut |n| notes.push(n))
                .unwrap();
        }

        fn settle(&mut self) {
            while !self.wire.sent.is_empty() {
                for frame in core::mem::take(&mut self.wire.sent) {
                    if self.hold && frame[0] == command::AUTHENTICATE {
                        self.held = frame;
                        continue;
                    }
                    let mut replies = Vec::new();
                    self.lb.receive(&frame, &mut |f| replies.push(f.to_vec()));
                    self.frames.push(frame);
                    for reply in replies {
                        self.feed(&reply);
                    }
                }
            }
        }

        fn protect(&mut self) {
            self.host
                .link_protected(&mut self.wire, &mut |_| {})
                .unwrap();
            self.settle();
        }

        /// The timed steps until then, 10 ms apart.
        fn until(&mut self, end: u64) {
            while self.now <= end {
                let notes = &mut self.notes;
                self.host
                    .headset_step(self.room, self.now, &mut self.wire, &mut |n| notes.push(n));
                self.settle();
                self.host.chunk_step(self.now, &mut self.wire);
                self.settle();
                let notes = &mut self.notes;
                self.host
                    .auth_step(self.now, &mut self.wire, &mut |n| notes.push(n));
                self.settle();
                self.now += 10;
            }
        }
    }

    const SAMPLES: [u8; 10] = [0x60, 0x21, 1, 6, 0, 0, 1, 2, 3, 4];

    #[test]
    fn headset_on_the_jack() {
        let lb = Loopback::new(TestCrypto::new(77))
            .unwrap()
            .leave(Leave::Never)
            .with_accessory(Some(Accessory::Headset));
        let mut t = Sound::new(lb);
        // Nothing is sent to it in the clear.
        t.until(100);
        assert!(t.host.has_headset() && !t.lb.headset.slept);
        t.room.mono = false;
        t.room.stereo = false;
        t.protect();
        t.until(200);
        assert!(!t.lb.headset.slept);
        assert_eq!(t.host.headset_channels(), None);
        t.room = Room::beside(core::iter::empty());
        t.until(1000);
        assert_eq!(t.wire.heard, "OL");
        assert_eq!(t.host.headset_channels(), Some(2));
        assert_eq!((t.lb.headset.starts, t.lb.headset.volumes), (1, 0));
        assert_eq!(t.wire.level.unwrap().speaker, 0xe4);

        t.feed(&SAMPLES);
        // No samples; cut short; another id; not internal.
        t.feed(&[0x60, 0x21, 2, 2, 0, 0]);
        t.feed(&[0x60, 0x21, 2, 1, 0]);
        for (at, value) in [(1, 0x22), (1, 0x01)] {
            let mut other = SAMPLES;
            other[at] = value;
            t.feed(&other);
        }
        assert_eq!((&*t.wire.heard, &*t.wire.samples), ("OLM", &SAMPLES[6..]));
        // Somebody else in the clear.
        t.wire.clear = true;
        t.feed(&SAMPLES);
        t.feed(&[8, 0x21, 1, 8, 3, 0x84, 0x80, 0xb2, 0xe4, 0x80, 0, 0]);
        t.wire.clear = false;
        t.until(1100);
        assert_eq!(t.wire.heard, "OLM");

        t.host.headset_want(Want {
            speaker: Some(42),
            ..Want::default()
        });
        t.until(1200);
        assert_eq!(t.wire.heard, "OLML");
        assert_eq!(t.lb.headset.volumes, 1);
        assert_eq!(t.wire.level.unwrap().speaker, 0x80 | 42);

        // Unplugged and plugged in again.
        let mut frames = Vec::new();
        t.lb.script(&mut |f| frames.push(f.to_vec()));
        for frame in &frames {
            t.feed(frame);
        }
        assert_eq!(t.wire.heard, "OLMLF");
        t.until(2000);
        assert_eq!(t.wire.heard, "OLMLFOL");
        assert_eq!(t.wire.level.unwrap().speaker, 0xe4);

        // An announce of the same one: it may have restarted.
        frames.clear();
        t.lb.plug_in(&mut |f| frames.push(f.to_vec()));
        t.feed(&frames[0]);
        assert_eq!(t.wire.heard, "OLMLFOLF");
        t.until(3000);
        assert_eq!(t.wire.heard, "OLMLFOLFOL");
        assert_eq!(t.wire.plugged.len(), 3);
        assert_eq!(t.lb.errors, 0);
    }

    /// One paired itself: its format first, then the handshake.
    #[test]
    fn headset_of_its_own() {
        let mut lb = Loopback::new(TestCrypto::new(77))
            .unwrap()
            .with_model(Model::Headset);
        lb.headset.mute = true;
        let mut t = Sound::new(lb);
        assert!(t.host.has_headset());
        // Keep-alive and STATUS do not start the handshake before that.
        t.feed(&[0x1f, 0x20, 5, 1, 6]);
        t.feed(&[3, 0x20, 1, 4, 0x80, 0, 0, 0]);
        assert_eq!(t.host.stage(), Stage::Identified);
        t.until(240);
        assert_eq!(t.host.stage(), Stage::Identified);
        assert_eq!(t.lb.headset.starts, 1);
        t.until(5000);
        assert_eq!(t.host.stage(), Stage::Authenticated);
        assert_eq!(t.lb.headset.starts, 7);
        assert_eq!(t.wire.heard, "");
        let first = |want: &dyn Fn(&[u8]) -> bool| t.frames.iter().position(|f| want(f));
        let on = first(&|f| f[0] == command::POWER && f.last() == Some(&0));
        let auth = first(&|f| f[0] == command::AUTHENTICATE);
        assert!(on.is_some() && auth > on);
        assert_eq!(first(&|f| f[0] == command::LED), None);

        t.protect();
        t.until(5100);
        // It has controls of its own: no volume is set.
        assert_eq!((&*t.wire.heard, t.lb.headset.volumes), ("O", 0));
        let mut own = SAMPLES;
        own[1] = 0x20;
        t.feed(&own);
        t.wire.clear = true;
        t.feed(&own);
        assert_eq!(t.wire.heard, "OM");
        assert_eq!(t.lb.errors, 0);
    }

    /// One that cannot authenticate plays in the clear, once that is certain,
    /// with its microphone off.
    #[test]
    fn headset_of_its_own_without_a_key() {
        let lb = Loopback::new(TestCrypto::new(77))
            .unwrap()
            .with_model(Model::Headset);
        let mut t = Sound::new(lb);
        t.host.set_auth_must_fail(true);
        while t.host.stage() != Stage::Unauthenticated {
            t.until(t.now);
            assert_eq!((&*t.wire.heard, t.lb.headset.volumes), ("", 0));
            assert!(t.now < 20_000);
        }
        t.until(t.now + 10);
        assert_eq!(t.wire.heard, "OLL");
        let stop = |f: &Vec<u8>| f[0] == CMD_RUMBLE;
        assert!(!t.frames.iter().any(stop), "it has no motors");
        assert_eq!(t.notes.last(), Some(&Note::HeadsetWithout));
        // It was told once that its microphone is off, and says so.
        assert_eq!(t.lb.headset.volumes, 1);
        assert_eq!(t.lb.headset.volume[1..5], [0x85, 0xe4, 0xb2, 0x80]);
        assert_eq!(t.wire.level.unwrap().levels().value, [100, 1, 0, 0]);
        // What it sends all the same is dropped, and so is what programs want.
        let mut own = SAMPLES;
        own[1] = 0x20;
        t.wire.clear = true;
        t.feed(&own);
        t.host.headset_want(Want {
            speaker: Some(42),
            mic: Some(100),
            mic_on: Some(true),
            ..Want::default()
        });
        t.until(t.now + 10);
        assert_eq!(t.wire.heard, "OLLL");
        assert!(t.wire.samples.is_empty());
        assert_eq!(t.lb.headset.volume[1..5], [0x85, 0xaa, 0xb2, 0x80]);
        assert_eq!((t.wire.key, t.lb.errors), (None, 0));
    }

    /// One paired itself whose exchanges all stand still, just given up.
    fn stalled_headset() -> Sound {
        let lb = Loopback::new(TestCrypto::new(77))
            .unwrap()
            .with_model(Model::Headset);
        let mut t = Sound::new(lb);
        t.hold = true;
        while t.host.stage() != Stage::Unauthenticated {
            t.until(t.now);
            assert_eq!(&*t.wire.heard, "");
            assert!(t.now < 20_000);
        }
        assert_eq!(t.notes.last(), Some(&Note::AuthGivenUp));
        t
    }

    /// The last exchange may still end well: nothing starts before it has
    /// stood still long enough.
    #[test]
    fn headset_waits_for_its_last_exchange() {
        let mut t = stalled_headset();
        let end = t.now + 3000;
        t.until(end - 50);
        assert_eq!((&*t.wire.heard, t.lb.headset.volumes), ("", 0));
        t.until(end + 50);
        assert_eq!((&*t.wire.heard, t.lb.headset.volumes), ("OLL", 1));
        assert_eq!(t.notes.last(), Some(&Note::HeadsetWithout));
    }

    /// It does end well: an ordinary headset, with its microphone.
    #[test]
    fn headset_that_authenticates_late_has_its_microphone() {
        let mut t = stalled_headset();
        t.until(t.now + 1000);
        t.hold = false;
        let hello = core::mem::take(&mut t.held);
        t.wire.sent.push(hello);
        t.settle();
        assert_eq!(t.host.stage(), Stage::Authenticated);
        assert!(t.lb.key_matches(&t.wire.key.unwrap()));
        // Not before the link is encrypted.
        t.until(t.now + 100);
        assert_eq!(t.wire.heard, "");
        t.protect();
        t.until(t.now + 100);
        let mut own = SAMPLES;
        own[1] = 0x20;
        t.feed(&own);
        assert_eq!((&*t.wire.heard, t.lb.headset.volumes), ("OLM", 0));
        assert_eq!(&*t.wire.samples, &SAMPLES[6..]);
        assert!(!t.notes.contains(&Note::HeadsetWithout));
        assert_eq!(t.lb.errors, 0);
    }

    /// A link that was encrypted before is not used in the clear.
    #[test]
    fn headset_that_was_encrypted_needs_its_key() {
        let lb = Loopback::new(TestCrypto::new(77))
            .unwrap()
            .with_model(Model::Headset);
        let mut t = Sound::new(lb);
        t.hold = true;
        t.protect();
        t.until(20_000);
        assert_eq!(t.host.stage(), Stage::AuthFailed);
        assert_eq!((&*t.wire.heard, t.lb.headset.volumes), ("", 0));
    }

    /// Nor is one on the jack of a gamepad that is used without a key.
    #[test]
    fn headset_on_the_jack_needs_a_key() {
        let lb = Loopback::new(TestCrypto::new(77))
            .unwrap()
            .leave(Leave::Never)
            .with_accessory(Some(Accessory::Headset));
        let mut t = Sound::failing(lb);
        t.until(20_000);
        assert_eq!(t.host.stage(), Stage::Unauthenticated);
        assert_eq!(t.wire.heard, "");
        assert!(!t.lb.headset.slept);
    }

    /// One that agrees to no format is still authenticated.
    #[test]
    fn headset_without_a_common_format() {
        let lb = Loopback::new(TestCrypto::new(77))
            .unwrap()
            .with_model(Model::Headset);
        let mut t = Sound::new(lb);
        // Its suggestions stay without an answer.
        while t.now < 4000 {
            t.host.headset_step(t.room, t.now, &mut t.wire, &mut |_| {});
            t.wire.sent.clear();
            t.now += 10;
        }
        assert_eq!(t.host.headset_channels(), Some(2));
        t.until(4000);
        let failed = Note::HeadsetFailed("no common audio format");
        assert!(t.notes.contains(&failed));
        assert_eq!(t.host.headset_channels(), None);
        assert_eq!(t.host.stage(), Stage::Authenticated);
        t.protect();
        t.until(9000);
        assert_eq!(t.wire.heard, "");
    }

    #[test]
    fn frames_with_nothing_but_samples() {
        let two = [&SAMPLES[..], &[0x60, 0x21, 2, 2, 0, 0]].concat();
        assert!(gip::only_samples(&two, 1));
        assert!(!gip::only_samples(&two, 2));
        assert!(!gip::only_samples(&[], 1));
        assert!(!gip::only_samples(&two[..two.len() - 1], 1));
        let mixed = [&SAMPLES[..], &[0x1f, 0x20, 2, 1, 6]].concat();
        assert!(!gip::only_samples(&mixed, 1));

        // A packet of 48 kHz stereo, and what the simulation records.
        let mut out = [0; crate::client::AUDIO_MAX];
        let (len, at) =
            crate::client::audio_payload([1; 6], 3, [2; 6], true, 1, 1536, &mut out).unwrap();
        assert_eq!((len, at, out.len()), (56 + 1542, 56, len));
        assert_eq!((out[2], out[3], out[29]), (2, 2, 0x42));
        assert_eq!(out[at..at + 3], [0x60, 0x21, 0]);
        for (i, byte) in out[at + 6..].iter_mut().enumerate() {
            // The frame number, on both channels.
            *byte = (i / 4) as u8;
        }
        let mut heard = [0; MICROPHONE_MAX];
        assert_eq!(microphone(&out[at..], &mut heard), None);
        out[at + 2] = 7;
        assert_eq!(microphone(&out[at..], &mut heard), Some(8 + 384));
        assert!(gip::only_samples(&heard, 1));
        for (i, sample) in heard[8..].chunks(2).enumerate() {
            assert_eq!(sample, [(2 * i) as u8; 2]);
        }
        // Not one interval, and not samples.
        let short = [&SAMPLES[..3], &[4], &SAMPLES[4..8]].concat();
        assert_eq!(microphone(&short, &mut heard), None);
        out[at] = 0x08;
        assert_eq!(microphone(&out[at..], &mut heard), None);
    }

    /// An authenticated stick or wheel; its link is not protected yet.
    fn setup(host: &mut TestClient, name: &str) -> (Loopback<TestCrypto>, Wire) {
        let (model, _) = from_list(name.as_bytes(), 0).expect(name);
        let (_, notes, lb, mut wire) = run_model(host, Wire::default(), model);
        assert_eq!(host.stage(), Stage::Authenticated, "{name}");
        assert!(!notes.contains(&Note::PowerAndLed));
        assert_eq!((lb.errors, lb.leds, wire.ready), (0, 0, 1));
        let (id, identify) = wire.identified.clone().unwrap();
        assert_eq!(Gamepad::identify(id, &identify), None);
        wire.sent.clear();
        (lb, wire)
    }

    /// The report requests that `frame` makes the host send.
    fn requests(host: &mut TestClient, wire: &mut Wire, frame: &[u8]) -> (Vec<Vec<u8>>, Vec<Note>) {
        let mut notes = Vec::new();
        host.receive(frame, wire, &mut |n| notes.push(n)).unwrap();
        notes.retain(|n| matches!(n, Note::SetupSilent | Note::SetupKnown));
        let sent = core::mem::take(&mut wire.sent).into_iter();
        let asked = sent.filter(|f| f[..2] == [0x0a, 0]);
        (asked.map(|f| f[4..].to_vec()).collect(), notes)
    }

    fn external(cmd: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = std::vec![cmd, 0, 9, payload.len() as u8];
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn stick_and_wheel_say_what_they_have() {
        for (name, held) in [("stick", &STICK_HELD[..]), ("wheel", &WHEEL_HELD)] {
            let mut host = client();
            let (mut lb, mut wire) = setup(&mut host, name);
            // Nothing is asked or taken before the link is protected.
            for frame in [
                &KEEPALIVE[..],
                &external(0x21, &STICK_CONFIG),
                &external(0x21, &WHEEL_CONFIG),
                &external(0x20, held),
            ] {
                assert_eq!(requests(&mut host, &mut wire, frame), (vec![], vec![]));
            }
            assert!(wire.controls.is_empty() && wire.inputs.is_empty());

            host.link_protected(&mut wire, &mut |_| {}).unwrap();
            let asked = wire.sent.iter().filter(|f| f[..2] == [0x0a, 0]).count();
            assert_eq!(asked, 1);
            // A second notice asks nothing.
            let before = wire.sent.len();
            host.link_protected(&mut wire, &mut |_| {}).unwrap();
            assert_eq!(wire.sent.len(), before);
            // Nobody else can answer in the clear.
            let sent = core::mem::take(&mut wire.sent);
            wire.clear = true;
            for config in [&STICK_CONFIG[..], &WHEEL_CONFIG] {
                requests(&mut host, &mut wire, &external(0x21, config));
            }
            wire.clear = false;
            assert!(wire.controls.is_empty());
            wire.sent = sent;
            answer(&mut host, &mut lb, &mut wire);
            assert_eq!(lb.errors, 0);
            // Its input device first, then the report.
            assert_eq!(wire.controls.len(), 1);
            let (pad, before) = wire.controls[0];
            assert_eq!(before, 0);
            // That of a stick came before its answer: a first copy of it, as
            // far as it is read, was kept.
            let kept = &held[..held.len().min(19)];
            let count = if name == "stick" { 2 } else { 1 };
            assert_eq!(wire.inputs.len(), count);
            assert_eq!(wire.inputs[count - 1], (0x20, held.to_vec()));
            if name == "stick" {
                assert_eq!(wire.inputs[0], (0x20, kept.to_vec()));
            }
            let shown = gamepad::tests::shown(pad, held);
            if name == "stick" {
                let want = [(0, 4096), (1, -32768), (0x11, -1), (0x130, 1), (0x139, 1)];
                assert_eq!(shown, want);
            } else {
                let want = [
                    (8, -16384),
                    (9, 512),
                    (10, 100),
                    (11, 50),
                    (12, 20),
                    (13, 3),
                ];
                assert_eq!(shown[..6], want);
                assert_eq!(shown[6..], [(0x131, 1)]);
            }
            // Once only, and later reports are the input device's.
            wire.sent.clear();
            for frame in [&KEEPALIVE[..], &external(0x21, &STICK_CONFIG)] {
                assert_eq!(requests(&mut host, &mut wire, frame), (vec![], vec![]));
            }
            requests(&mut host, &mut wire, &external(0x20, held));
            assert_eq!((wire.controls.len(), wire.inputs.len()), (1, count + 1));
        }
    }

    #[test]
    fn silent_stick_is_used_anyway() {
        let report = external(0x20, &STICK_HELD);
        for (frame, per_request) in [(&KEEPALIVE[..], 1), (&report, 10)] {
            let mut host = client();
            let (_, mut wire) = setup(&mut host, "stick");
            host.link_protected(&mut wire, &mut |_| {}).unwrap();
            wire.sent.clear();
            for _ in 0..2 {
                for n in 1..=per_request {
                    let (asked, notes) = requests(&mut host, &mut wire, frame);
                    let due = usize::from(n == per_request);
                    assert_eq!(asked, vec![vec![0x21]; due]);
                    assert!(notes.is_empty());
                }
            }
            assert!(wire.controls.is_empty() && wire.inputs.is_empty());
            for n in 1..=per_request {
                let (asked, notes) = requests(&mut host, &mut wire, frame);
                assert!(asked.is_empty());
                assert_eq!(notes.len(), usize::from(n == per_request));
            }
            let plain = Gamepad::stick(gamepad::ArcadeStick::default());
            assert_eq!(wire.controls, [(plain, 0)]);
            // The latest report shows.
            assert_eq!(wire.inputs.len(), usize::from(per_request > 1));
            for _ in 0..30 {
                for frame in [&KEEPALIVE[..], &report] {
                    assert_eq!(requests(&mut host, &mut wire, frame), (vec![], vec![]));
                }
            }
            // A late answer replaces the input device, once.
            let config = external(0x21, &STICK_CONFIG);
            let shown = wire.inputs.len();
            let known = std::vec![Note::SetupKnown];
            assert_eq!(requests(&mut host, &mut wire, &config), (vec![], known));
            assert_eq!(requests(&mut host, &mut wire, &config), (vec![], vec![]));
            assert_eq!(wire.controls.len(), 2);
            assert_ne!(wire.controls[1].0, plain);
            // What is held shows on the new one too.
            assert_eq!(wire.controls[1].1, shown);
            assert_eq!(wire.inputs[shown..], [(0x20, STICK_HELD[..19].to_vec())]);
        }
    }

    /// A state without a shifter, sent by somebody else in the clear, does
    /// not hide the wheel's own.
    #[test]
    fn state_in_the_clear_does_not_count() {
        let mut host = client();
        let (_, mut wire) = setup(&mut host, "wheel");
        host.link_protected(&mut wire, &mut |_| {}).unwrap();
        let mut forged = WHEEL_HELD;
        forged[11] = 0;
        wire.clear = true;
        // Neither does it make the host ask again.
        wire.sent.clear();
        for _ in 0..120 {
            let heard = requests(&mut host, &mut wire, &external(0x20, &forged));
            assert_eq!(heard, (vec![], vec![]));
        }
        wire.clear = false;
        requests(&mut host, &mut wire, &external(0x21, &WHEEL_CONFIG));
        assert!(wire.controls.is_empty() && wire.inputs.is_empty());
        requests(&mut host, &mut wire, &external(0x20, &WHEEL_HELD));
        assert_eq!(wire.controls.len(), 1);
        let (pad, _) = wire.controls[0];
        let shown = gamepad::tests::shown(pad, &WHEEL_HELD);
        assert!(shown.contains(&(gamepad::ABS_SHIFTER, 3)));
        assert_eq!(wire.inputs, [(0x20, WHEEL_HELD.to_vec())]);
    }

    /// A report too short to read does not replace the one to show first.
    #[test]
    fn short_stick_report_is_not_kept() {
        let mut host = client();
        let (_, mut wire) = setup(&mut host, "stick");
        host.link_protected(&mut wire, &mut |_| {}).unwrap();
        requests(&mut host, &mut wire, &external(0x20, &STICK_HELD));
        for n in 0..=5 {
            requests(&mut host, &mut wire, &external(0x20, &[0; 5][..n]));
        }
        requests(&mut host, &mut wire, &external(0x21, &STICK_CONFIG));
        assert_eq!(wire.controls.len(), 1);
        assert_eq!(wire.inputs, [(0x20, STICK_HELD[..19].to_vec())]);
    }

    #[test]
    fn silent_wheel_is_asked_for_as_long_as_it_is_there() {
        let mut host = client();
        let (_, mut wire) = setup(&mut host, "wheel");
        host.link_protected(&mut wire, &mut |_| {}).unwrap();
        wire.sent.clear();
        let mut told = 0;
        for _ in 0..300 {
            let (asked, notes) = requests(&mut host, &mut wire, &KEEPALIVE);
            assert_eq!(asked, [[0, 0, 0]]);
            told += notes.len();
        }
        // Said once in the log.
        assert_eq!(told, 1);
        let mut asked = 0;
        for _ in 0..120 {
            asked += requests(&mut host, &mut wire, &external(0x20, &WHEEL_HELD))
                .0
                .len();
        }
        assert_eq!(asked, 2);
        assert!(wire.controls.is_empty() && wire.inputs.is_empty());
        // The state is known by now.
        requests(&mut host, &mut wire, &external(0x21, &WHEEL_CONFIG));
        assert_eq!(wire.controls.len(), 1);
    }

    /// The link was protected before the key was installed here, and the
    /// first request fails.
    #[test]
    fn setup_starts_late_and_survives_a_failed_send() {
        for name in ["stick", "wheel"] {
            let mut host = client();
            let (model, _) = from_list(name.as_bytes(), 0).unwrap();
            let wire = Wire {
                fail_key: true,
                ..Wire::default()
            };
            let (_, _, _, mut wire) = run_model(&mut host, wire, model);
            host.link_protected(&mut wire, &mut |_| {}).unwrap();
            wire.fail_key = false;
            host.receive(&KEEPALIVE, &mut wire, &mut |_| {}).unwrap();
            assert_eq!(host.stage(), Stage::Authenticated);
            wire.sent.clear();
            wire.fail = true;
            let report = external(0x20, &[0; 17]);
            assert!(host.receive(&report, &mut wire, &mut |_| {}).is_err());
            wire.fail = false;
            assert_eq!(requests(&mut host, &mut wire, &KEEPALIVE).0.len(), 1);
            // It leaves before it was ready: nothing was created.
            assert!(wire.controls.is_empty() && wire.inputs.is_empty());
        }
    }

    #[test]
    fn every_model_runs_its_script() {
        use gamepad::{ABS_PROFILE, BTN_GRIPL, BTN_GRIPL2, BTN_GRIPR, BTN_GRIPR2, KEY_RECORD};
        let elite1 = std::vec![BTN_GRIPL, BTN_GRIPR, BTN_GRIPL2, BTN_GRIPR2];
        let elite2 = std::vec![BTN_GRIPR, BTN_GRIPR2, BTN_GRIPL, BTN_GRIPL2];
        for (name, product, version, paddles, profiles, all_held) in [
            ("series-s", 0x0b12, 0x0517, std::vec![], std::vec![], 0),
            ("one", 0x02ea, 0x0517, std::vec![], std::vec![], 0),
            ("elite", 0x02e3, 0x0517, elite1, std::vec![1], 4),
            (
                "elite2-fw4",
                0x0b00,
                0x0408,
                elite2.clone(),
                std::vec![1, 2, 3],
                0,
            ),
            (
                "elite2-fw5.7",
                0x0b00,
                0x0507,
                elite2.clone(),
                std::vec![1, 2, 3],
                0,
            ),
            ("elite2", 0x0b00, 0x0517, elite2, std::vec![1, 2, 3], 0),
            (
                "adaptive",
                0x0b0a,
                0x0517,
                std::vec![],
                std::vec![1, 2, 3],
                0,
            ),
        ] {
            let list = std::format!("one,{name}");
            let (model, _) = from_list(list.as_bytes(), 1).expect(name);
            let mut host = client();
            let (_, _, mut lb, mut wire) = run_model(&mut host, Wire::default(), model);
            assert_eq!((lb.errors, lb.complete()), (0, true), "{name}");
            let (id, identify) = wire.identified.clone().expect(name);
            assert_eq!((id.product, id.version), (product, version), "{name}");
            let pad = Gamepad::identify(id, &identify).expect(name);
            let on = gamepad::rumble_payload(motors(100, 0));
            host.send_command(&mut wire, CMD_RUMBLE, 0, &on).unwrap();
            let frame = wire.sent.pop().unwrap();
            let mut to_host = Vec::new();
            lb.receive(&frame, &mut |f| to_host.push(f.to_vec()));
            for f in &to_host {
                host.receive(f, &mut wire, &mut |_| {}).unwrap();
            }
            // Every extra control in the order it was pressed, as changes.
            let mut last = std::collections::BTreeMap::new();
            let (mut pressed, mut seen, mut share, mut held) = (Vec::new(), Vec::new(), 0, 0);
            for (cmd, payload) in &wire.inputs {
                let mut changes = Vec::new();
                pad.message(*cmd, payload, |_, c, v| {
                    if last.insert(c, v).unwrap_or(0) != v && v != 0 {
                        changes.push((c, v));
                    }
                })
                .unwrap();
                let grips: Vec<u16> = changes
                    .iter()
                    .filter(|c| (BTN_GRIPL..=BTN_GRIPR2).contains(&c.0))
                    .map(|c| c.0)
                    .collect();
                if changes.iter().any(|c| c.0 == ABS_PROFILE) {
                    held = [BTN_GRIPL, BTN_GRIPR, BTN_GRIPL2, BTN_GRIPR2]
                        .iter()
                        .filter(|c| last.get(*c) == Some(&1))
                        .count()
                        .max(held);
                } else {
                    pressed.extend(grips);
                }
                seen.extend(changes.iter().filter(|c| c.0 == ABS_PROFILE).map(|c| c.1));
                share += changes.iter().filter(|c| c.0 == KEY_RECORD).count();
            }
            assert_eq!(pressed, paddles, "{name}");
            assert_eq!(seen, profiles, "{name}");
            assert_eq!(held, all_held, "{name}");
            assert_eq!(share, usize::from(name == "series-s"), "{name}");
            // At rest again.
            assert_eq!(state(pad, &wire.inputs).len(), 2, "{name}");
        }
        // Not asked for raw reports, an Elite Series 2 sends none.
        let mut lb = Loopback::new(TestCrypto::new(77))
            .unwrap()
            .with_model(Model::Elite2);
        let mut commands = Vec::new();
        lb.script(&mut |f| commands.push(f[0]));
        assert!(!commands.is_empty() && !commands.contains(&CMD_RAW_REPORT));
        // Only that model is asked, and the request wants an answer.
        let request = |model, options| {
            let mut lb = Loopback::new(TestCrypto::new(77))
                .unwrap()
                .with_model(model);
            let mut host = client();
            let (_, _, _, mut wire) = run(&mut host);
            let p = &RAW_REPORT_REQUEST;
            host.send_command(&mut wire, CMD_RAW_REPORT_REQUEST, options, p)
                .unwrap();
            lb.receive(&wire.sent.pop().unwrap(), &mut |_| {});
            (lb.raw_asked, lb.errors)
        };
        assert_eq!(request(Model::Elite2, option::ACKNOWLEDGE), (true, 0));
        assert_eq!(request(Model::Elite2, 0), (false, 1));
        assert_eq!(
            request(Model::Elite2Early5, option::ACKNOWLEDGE),
            (false, 1)
        );
        assert_eq!(from_list(b"", 0), Some((Model::SeriesS, None)));
        assert_eq!(from_list(b"one", 1), Some((Model::SeriesS, None)));
        assert_eq!(from_list(b"elite,two", 1), None);
        assert_eq!(
            from_list(b"one+headset", 0),
            Some((Model::XboxOne, Some(Accessory::Headset)))
        );
        assert_eq!(
            from_list(b"one,+chatpad", 1),
            Some((Model::SeriesS, Some(Accessory::Chatpad)))
        );
        assert_eq!(from_list(b"one+mouse", 0), None);
    }

    #[test]
    fn rumble_runs_the_input_script_through_the_driver_hooks() {
        let mut host = client();
        let (_, _, mut lb, mut wire) = run(&mut host);
        assert_eq!(wire.ready, 1);
        let (id, identify) = wire.identified.clone().expect("identified");
        assert_eq!(
            id,
            DeviceId {
                vendor: 0x045e,
                product: 0x0b12,
                version: 0x0517
            }
        );
        let pad = Gamepad::identify(id, &identify).expect("a gamepad");
        assert!(pad.features().share && pad.features().dli);
        assert!(wire.inputs.is_empty());
        // Rumble on: one packet on the data sequence (identify 1, POWER 2,
        // LED 3), then the script.
        let on = gamepad::rumble_payload(motors(100, 0));
        assert_eq!(host.send_command(&mut wire, CMD_RUMBLE, 0, &on), Ok(true));
        let frame = wire.sent.pop().unwrap();
        assert_eq!(
            frame,
            [0x09, 0x00, 0x04, 0x09, 0x00, 0x0f, 0x00, 0x00, 0x64, 0x00, 0xff, 0x00, 0xeb]
        );
        let mut to_host = Vec::new();
        lb.receive(&frame, &mut |f| to_host.push(f.to_vec()));
        assert_eq!(lb.take_rumble(), Some(motors(100, 0)));
        assert_eq!(lb.take_rumble(), None);
        assert_eq!(to_host.len(), SCRIPT.len() + 2 + 1);
        assert_eq!(wire.statuses, [STATUS_FIRST]);
        for (i, f) in to_host.iter().enumerate() {
            host.receive(f, &mut wire, &mut |_| {}).unwrap();
            if i == 0 {
                // A pressed, sticks at rest.
                assert_eq!(
                    state(pad, &wire.inputs),
                    std::vec![
                        (gamepad::EV_KEY, gamepad::BTN_A, 1),
                        (gamepad::EV_ABS, gamepad::ABS_Y, -1),
                        (gamepad::EV_ABS, gamepad::ABS_RY, -1),
                    ]
                );
            }
        }
        assert_eq!(wire.inputs.len(), SCRIPT.len() + 2);
        // The battery changed; a STATUS now starts nothing.
        assert_eq!(wire.statuses, [STATUS_FIRST, STATUS_SCRIPT]);
        assert_eq!(host.stage(), Stage::Authenticated);
        // The Guide packets asked for ACKs.
        assert_eq!(wire.sent.iter().filter(|f| f[0] == 0x01).count(), 2);
        let guide: Vec<i32> = wire
            .inputs
            .iter()
            .filter(|(c, _)| *c == gamepad::CMD_VIRTUAL_KEY)
            .map(|(c, p)| {
                let mut v = -1;
                pad.message(*c, p, |_, _, value| v = value).unwrap();
                v
            })
            .collect();
        assert_eq!(guide, std::vec![1, 0]);
        // At rest again.
        assert_eq!(
            state(pad, &wire.inputs),
            std::vec![
                (gamepad::EV_ABS, gamepad::ABS_Y, -1),
                (gamepad::EV_ABS, gamepad::ABS_RY, -1),
            ]
        );
        assert!(!lb.leaving());
        // A second level does not run the script again; stop makes it leave.
        let mut more = 0;
        for (l, r) in [(100, 50), (0, 0)] {
            let p = gamepad::rumble_payload(motors(l, r));
            host.send_command(&mut wire, CMD_RUMBLE, 0, &p).unwrap();
            let frame = wire.sent.pop().unwrap();
            lb.receive(&frame, &mut |_| more += 1);
            assert_eq!(lb.take_rumble(), Some(motors(l, r)));
        }
        assert_eq!(more, 0);
        assert!(lb.leaving());
        assert_eq!(lb.rumbles, 3);
        assert_eq!(lb.errors, 0);
    }

    #[test]
    fn guide_light_reaches_the_simulated_controller() {
        let mut host = client();
        let (_, _, mut lb, mut wire) = run(&mut host);
        assert_eq!((lb.leds, lb.take_led()), (1, None));
        let light = Light {
            mode: 3,
            brightness: 47,
        };
        assert_eq!(
            host.send_command(&mut wire, CMD_LED, option::INTERNAL, &light.payload()),
            Ok(true)
        );
        let frame = wire.sent.pop().unwrap();
        assert_eq!(frame, [0x0a, 0x20, 0x04, 0x03, 0x00, 0x03, 0x2f]);
        let mut answers = 0;
        lb.receive(&frame, &mut |_| answers += 1);
        assert_eq!((answers, lb.take_led(), lb.errors), (0, Some((3, 47)), 0));
    }

    #[test]
    fn leave_moments() {
        let levels = [(100, 0), (100, 50), (0, 0)];
        // The rumble packet after which each one leaves.
        for (when, leaves_at) in [
            (Leave::AtStop, Some(2)),
            (Leave::WhileRunning, Some(1)),
            (Leave::Never, None),
        ] {
            let mut host = client();
            let (_, _, lb, mut wire) = run(&mut host);
            let mut lb = lb.leave(when);
            let mut left = None;
            for (i, (l, r)) in levels.into_iter().enumerate() {
                let p = gamepad::rumble_payload(motors(l, r));
                host.send_command(&mut wire, CMD_RUMBLE, 0, &p).unwrap();
                let frame = wire.sent.pop().unwrap();
                lb.receive(&frame, &mut |_| {});
                if lb.leaving() && left.is_none() {
                    left = Some(i);
                }
            }
            assert_eq!(left, leaves_at, "{when:?}");
            assert_eq!(lb.errors, 0);
        }
    }

    #[test]
    fn power_off_reaches_the_controller_at_any_stage() {
        // Authenticated: INTERNAL, the next number of the data sequence.
        let mut host = client();
        let (frames, _, mut lb, mut wire) = run(&mut host);
        assert_eq!((lb.power_offs, lb.powered_off()), (0, false));
        let last = frames.iter().rev().find(|f| f[0] == 0x0a).unwrap()[2];
        host.power_off(&mut wire).unwrap();
        assert_eq!(wire.sent, [std::vec![0x05, 0x20, last + 1, 0x01, 0x04]]);
        lb.receive(&wire.sent[0], &mut |_| panic!("no answer expected"));
        assert_eq!((lb.power_offs, lb.powered_off()), (1, true));
        // One that does not listen stays.
        let mut deaf = Loopback::new(TestCrypto::new(1))
            .unwrap()
            .ignore_power_off(true);
        deaf.receive(&wire.sent[0], &mut |_| {});
        assert_eq!((deaf.power_offs, deaf.powered_off()), (1, false));
        // Before the announce.
        let mut host = client();
        let mut wire = Wire::default();
        host.power_off(&mut wire).unwrap();
        assert_eq!(wire.sent, [std::vec![0x05, 0x20, 0x01, 0x01, 0x04]]);
    }

    #[test]
    fn nothing_reaches_the_driver_before_authentication() {
        let mut host = client();
        let mut wire = Wire::default();
        assert_eq!(
            host.send_command(&mut wire, CMD_RUMBLE, 0, &[0; 9]),
            Ok(false)
        );
        assert!(wire.sent.is_empty());
        let mut report = std::vec![0x20, 0x00, 0x01, 44];
        report.extend_from_slice(&[0x10; 44]);
        host.receive(&report, &mut wire, &mut |_| {}).unwrap();
        assert!(wire.inputs.is_empty());
        assert_eq!(host.stats().input, 1);
        // Without authentication (self-test failed) there is no driver.
        let mut host = Client::new(std::vec![0u8; 0x2000], TestCrypto::new(3), false).unwrap();
        let (_, _, _, wire) = run(&mut host);
        assert!(wire.identified.is_some());
        assert_eq!(wire.ready, 0);
    }
}
