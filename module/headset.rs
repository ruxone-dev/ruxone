// SPDX-License-Identifier: GPL-2.0-or-later
//! Headset audio without receiver, GIP packet or ALSA code, as in xone's
//! `driver/headset.c` and `bus/protocol.c`, ported through ruxone-us: POWER
//! sleep and a suggested format; the headset confirms it or names another,
//! which is then suggested; POWER on every 500 ms until it reports its volume
//! or sends samples; then samples both ways.
//!
//! The volume message is the one of Microsoft's MS-GIPUSB, 3.2.5.1.1. Unlike
//! in xone, a headset that reports its volume keeps it. Pure `core` code,
//! unit-tested on the host.

use crate::gamepad::{identify_table, table_offset};
use crate::gip::{command, DeviceId};

/// Time between two packets of samples (xone).
pub(crate) const INTERVAL_MS: u32 = 8;
/// Format pairs kept of one headset.
const MAX_FORMATS: usize = 16;
/// Headsets one receiver carries at a time, and those in stereo (Microsoft's
/// documentation).
const MAX_HEADSETS: usize = 4;
const MAX_STEREO: usize = 2;

// AUDIO_CONTROL sub-commands.
const VOLUME_CHAT: u8 = 0;
const FORMAT_CHAT: u8 = 1;
pub(crate) const FORMAT: u8 = 2;
pub(crate) const VOLUME: u8 = 3;

/// The one format code the chat headset is sent (xone).
const CHAT_FORMAT: u8 = 4;
const CHAT_VENDOR: u16 = 0x045e;
const CHAT_PRODUCT: u16 = 0x0111;

const POWER_ON: u8 = 0x00;
const POWER_SLEEP: u8 = 0x01;

/// xone `GIP_HS_MAX_RETRIES` and `GIP_HS_START_DELAY`.
const START_TRIES: u8 = 7;
const START_MS: u64 = 500;
/// How long it waits for an encrypted link, from the first POWER on.
const KEY_MS: u64 = 30_000;
const FORMATS_REFUSED: u8 = 4;
/// A suggestion without an answer is repeated (xone waits for good).
const FORMAT_MS: u64 = 1000;
const FORMAT_TRIES: u8 = 4;
const VOLUME_MS: u64 = 500;
const VOLUME_TRIES: u8 = 2;
/// Times a microphone is turned off that does not say it is.
const MUTE_TRIES: u8 = 3;

/// Headsets that play nothing without authentication (xone
/// `GIP_HS_CHECK_AUTH_IDS`): Razer Thresher, Kaira Pro (two) and LucidSound
/// LS35X.
const NEEDS_KEY: [(u16, u16); 4] = [
    (0x1532, 0x0a16),
    (0x1532, 0x0a25),
    (0x1532, 0x0a27),
    (0x2f12, 0x0023),
];

/// Offset field of the audio formats in the identify table.
const IDENTIFY_FORMATS_FIELD: usize = 4;

/// A direction's sample format, a GIP code from 1 to 16: even ones are
/// stereo, odd ones mono. Samples are signed 16-bit little-endian.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Format(u8);

impl Format {
    pub(crate) fn new(code: u8) -> Option<Self> {
        (1..=16).contains(&code).then_some(Self(code))
    }

    pub(crate) const fn code(self) -> u8 {
        self.0
    }

    /// Samples per second and channel.
    pub(crate) const fn rate(self) -> u32 {
        match (self.0 - 1) / 2 {
            0 => 8000,
            1 => 12000,
            2 => 16000,
            3 => 20000,
            4 => 24000,
            5 => 32000,
            6 => 40000,
            _ => 48000,
        }
    }

    pub(crate) const fn channels(self) -> u32 {
        if self.0 & 1 == 0 {
            2
        } else {
            1
        }
    }

    /// Bytes of one interval, at most 1536.
    pub(crate) const fn bytes(self) -> u32 {
        self.rate() / 1000 * INTERVAL_MS * self.channels() * 2
    }
}

/// What a headset uses: `input` is its microphone, `output` its speakers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Formats {
    pub(crate) input: Format,
    pub(crate) output: Format,
}

impl Formats {
    fn new(input: u8, output: u8) -> Option<Self> {
        Some(Self {
            input: Format::new(input)?,
            output: Format::new(output)?,
        })
    }
}

// Bits of `Volume::flags`.
const MIC_MUTED: u8 = 0x01;
const SPEAKER_MUTED: u8 = 0x02;
const DETECTED: u8 = 0x04;
/// In the flags and in each level: the host may change it.
pub(crate) const WRITABLE: u8 = 0x80;

/// A volume report; levels are percentages.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Volume {
    pub(crate) flags: u8,
    pub(crate) speaker: u8,
    pub(crate) balance: u8,
    pub(crate) mic: u8,
    pub(crate) sidetone: u8,
}

/// What xone sets for a headset on the jack.
const PRESET: Volume = Volume {
    flags: DETECTED,
    speaker: 100,
    balance: 50,
    mic: 100,
    sidetone: 0,
};

/// The level in a field of a volume report.
fn level(field: u8) -> u8 {
    (field & !WRITABLE).min(100)
}

/// The mixer controls of a headset, in this order: speaker volume (0 to
/// 100) and switch (1: on), then the microphone's. Mirrors C
/// `struct ruxone_sound_levels`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Levels {
    pub(crate) value: [u8; 4],
    pub(crate) writable: [bool; 4],
}

/// What a program wants changed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Want {
    pub(crate) speaker: Option<u8>,
    pub(crate) speaker_on: Option<bool>,
    pub(crate) mic: Option<u8>,
    pub(crate) mic_on: Option<bool>,
}

impl Want {
    /// From the control values in the order of [`Levels`]; bit n of `set`:
    /// value n counts.
    pub(crate) fn from_controls(set: u32, value: [u8; 4]) -> Self {
        let field = |n: usize| (set & 1 << n != 0).then_some(value[n]);
        Self {
            speaker: field(0),
            speaker_on: field(1).map(|v| v != 0),
            mic: field(2),
            mic_on: field(3).map(|v| v != 0),
        }
    }

    /// This, and what `newer` changes.
    fn add(&mut self, newer: Self) {
        self.speaker = newer.speaker.or(self.speaker);
        self.speaker_on = newer.speaker_on.or(self.speaker_on);
        self.mic = newer.mic.or(self.mic);
        self.mic_on = newer.mic_on.or(self.mic_on);
    }

    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

impl Volume {
    /// Apply `want` to the fields that the host may change.
    fn apply(&mut self, want: Want) {
        if self.flags & WRITABLE != 0 {
            for (on, bit) in [(want.speaker_on, SPEAKER_MUTED), (want.mic_on, MIC_MUTED)] {
                match on {
                    Some(true) => self.flags &= !bit,
                    Some(false) => self.flags |= bit,
                    None => {}
                }
            }
        }
        for (field, wanted) in [(&mut self.speaker, want.speaker), (&mut self.mic, want.mic)] {
            if let Some(v) = wanted.filter(|_| *field & WRITABLE != 0) {
                *field = WRITABLE | v.min(100);
            }
        }
    }

    /// With the microphone muted and turned down.
    fn without_microphone(self) -> Self {
        Self {
            flags: self.flags | MIC_MUTED,
            mic: 0,
            ..self
        }
    }

    fn read_only(&mut self) {
        for field in [
            &mut self.flags,
            &mut self.speaker,
            &mut self.balance,
            &mut self.mic,
            &mut self.sidetone,
        ] {
            *field &= !WRITABLE;
        }
    }

    pub(crate) fn levels(&self) -> Levels {
        let may = |field: u8| field & WRITABLE != 0;
        Levels {
            value: [
                level(self.speaker),
                u8::from(self.flags & SPEAKER_MUTED == 0),
                level(self.mic),
                u8::from(self.flags & MIC_MUTED == 0),
            ],
            writable: [
                may(self.speaker),
                may(self.flags),
                may(self.mic),
                may(self.flags),
            ],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum State {
    /// Until it may be started.
    Waiting,
    /// On a format.
    Agreeing,
    /// Powered on, until it says so.
    Starting,
    Running,
    Failed,
}

/// A message to the headset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Message {
    pub(crate) command: u8,
    len: usize,
    data: [u8; 8],
}

impl Message {
    fn new(command: u8, payload: &[u8]) -> Self {
        let mut data = [0; 8];
        let len = payload.len().min(data.len());
        data[..len].copy_from_slice(&payload[..len]);
        Self { command, len, data }
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.data[..self.len]
    }

    fn volume(v: Volume) -> Self {
        Self::new(
            command::AUDIO_CONTROL,
            &[
                VOLUME,
                v.flags & !WRITABLE,
                level(v.speaker),
                level(v.balance),
                level(v.mic),
                level(v.sidetone),
                0,
                0,
            ],
        )
    }
}

/// What [`Headset::step`] tells its caller to do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Action {
    /// Nothing until so many ms later, or until a message, a volume request
    /// or a change of [`Allowed`].
    Wait(Option<u64>),
    /// Send it, then step again. If it cannot be sent, a later step
    /// repeats it.
    Send(Message),
    /// It runs now; step again.
    On,
    /// It failed.
    GiveUp,
}

/// Room for another headset on the receiver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Room {
    pub(crate) mono: bool,
    pub(crate) stereo: bool,
}

impl Room {
    /// Beside these, the output channels of each.
    pub(crate) fn beside(others: impl Iterator<Item = u32>) -> Self {
        let (mut all, mut stereo) = (0, 0);
        for channels in others {
            all += 1;
            stereo += usize::from(channels == 2);
        }
        Self {
            mono: all < MAX_HEADSETS,
            stereo: all < MAX_HEADSETS && stereo < MAX_STEREO,
        }
    }

    fn fits(self, formats: Formats) -> bool {
        match formats.output.channels() {
            2 => self.stereo,
            _ => self.mono,
        }
    }
}

/// What the rest of the driver allows now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Allowed {
    /// POWER and formats may be sent.
    pub(crate) start: bool,
    /// It may play: its link is authenticated and protected, or never will
    /// be ([`Headset::plays_without_key`]).
    pub(crate) sound: bool,
    /// Its microphone may be used too: only on a protected link, as anybody
    /// nearby could listen to it on another.
    pub(crate) microphone: bool,
    pub(crate) room: Room,
}

/// A volume request without an answer yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Asked {
    volume: Volume,
    until: u64,
}

pub(crate) struct Headset {
    state: State,
    /// Its GIP client id, 0 for one paired with the receiver itself.
    client: u8,
    /// Microsoft's chat headset.
    chat: bool,
    /// It plays nothing without authentication.
    needs_key: bool,
    /// Best first.
    list: [Option<Formats>; MAX_FORMATS],
    /// In use or suggested; `None` while waiting.
    formats: Option<Formats>,
    /// Tries of the current state.
    tries: u8,
    /// Formats it did not take.
    refused: u8,
    /// The next timed step is not before that.
    next: Option<u64>,
    /// First step in [`State::Starting`].
    began: u64,
    /// It failed for want of an encrypted link.
    keyless: bool,
    /// It sent samples.
    heard: bool,
    /// Its last volume report.
    volume: Option<Volume>,
    /// xone's volume is still to be sent.
    preset: bool,
    /// The driver has not been told of the volume.
    changed: bool,
    want: Want,
    asked: Option<Asked>,
    /// Requests in a row without an answer.
    unanswered: u8,
    /// Its microphone may be used; set when it starts to run.
    microphone: bool,
    /// If not: turn it off now, and how often that may still be sent.
    mute: bool,
    mutes_left: u8,
}

impl Headset {
    /// One that identified itself.
    pub(crate) fn new(client: u8, device: DeviceId, identify: &[u8]) -> Self {
        Self {
            chat: device.vendor == CHAT_VENDOR && device.product == CHAT_PRODUCT,
            needs_key: NEEDS_KEY.contains(&(device.vendor, device.product)),
            list: formats(identify),
            ..Self::waiting(client)
        }
    }

    fn waiting(client: u8) -> Self {
        Self {
            state: State::Waiting,
            client,
            chat: false,
            needs_key: false,
            list: [None; MAX_FORMATS],
            formats: None,
            tries: 0,
            refused: 0,
            next: None,
            began: 0,
            keyless: false,
            heard: false,
            volume: None,
            preset: false,
            changed: false,
            want: Want::default(),
            asked: None,
            unanswered: 0,
            microphone: false,
            mute: true,
            mutes_left: MUTE_TRIES,
        }
    }

    /// It announced itself again: from the start, with the same formats.
    pub(crate) fn restart(&mut self) {
        *self = Self {
            chat: self.chat,
            needs_key: self.needs_key,
            list: self.list,
            ..Self::waiting(self.client)
        };
    }

    pub(crate) fn client(&self) -> u8 {
        self.client
    }

    pub(crate) fn state(&self) -> State {
        self.state
    }

    pub(crate) fn formats(&self) -> Option<Formats> {
        self.formats
    }

    /// It listed no format that is known here.
    /// Why it stays without sound.
    pub(crate) fn failure(&self) -> &'static str {
        if self.keyless {
            "its link was not encrypted"
        } else if self.formatless() {
            "it lists no audio format"
        } else {
            "no common audio format"
        }
    }

    fn formatless(&self) -> bool {
        self.list[0].is_none()
    }

    /// Its output channels, if it takes part of the receiver's room.
    pub(crate) fn busy(&self) -> Option<u32> {
        match self.state {
            State::Waiting | State::Failed => None,
            _ => self.formats.map(|f| f.output.channels()),
        }
    }

    /// It may be used if its authentication fails: it plays, but its
    /// microphone stays off.
    pub(crate) fn plays_without_key(&self) -> bool {
        self.state != State::Failed && !self.needs_key
    }

    /// Its microphone may be used, while it runs.
    pub(crate) fn microphone(&self) -> bool {
        self.microphone
    }

    /// It sent samples.
    pub(crate) fn heard(&mut self) {
        self.heard = true;
    }

    /// When the first POWER on was sent.
    pub(crate) fn powered_since(&self) -> Option<u64> {
        (self.state == State::Starting && self.tries > 0).then_some(self.began)
    }

    /// Its volume, if it reported any.
    pub(crate) fn volume(&self) -> Option<Volume> {
        self.volume.map(|v| self.may_have(v))
    }

    /// `volume`, without the microphone if that is to stay off.
    fn may_have(&self, volume: Volume) -> Volume {
        if self.microphone {
            volume
        } else {
            volume.without_microphone()
        }
    }

    /// The volume, once after each change that is not under way any more.
    pub(crate) fn take_changed(&mut self) -> Option<Volume> {
        if self.state != State::Running || self.asked.is_some() {
            return None;
        }
        core::mem::take(&mut self.changed)
            .then(|| self.volume())
            .flatten()
    }

    /// A program wants the volume changed.
    pub(crate) fn want(&mut self, mut want: Want) {
        if !self.microphone {
            want.mic = None;
            want.mic_on = None;
        }
        if self.state == State::Running && self.volume.is_some() {
            self.want.add(want);
        }
    }

    fn reported(&mut self, mut volume: Volume) {
        if volume.flags & MIC_MUTED == 0 {
            self.mute = true;
        } else {
            self.mutes_left = MUTE_TRIES;
        }
        // It ignored our requests before: its own report changes nothing.
        if self.unanswered >= VOLUME_TRIES {
            volume.read_only();
        } else {
            self.unanswered = 0;
        }
        self.volume = Some(volume);
        self.asked = None;
        self.changed = true;
    }

    fn agreed(&mut self) {
        self.state = State::Starting;
        self.tries = 0;
        self.next = None;
    }

    /// Its answer to a suggested format: the same, or the one it wants.
    fn answered(&mut self, formats: Formats) {
        if self.refused > FORMATS_REFUSED {
            // Many may come before the step that gives up.
            return;
        }
        if self.formats == Some(formats) {
            self.agreed();
            return;
        }
        self.refused += 1;
        if self.refused > FORMATS_REFUSED {
            // The next step gives up.
            self.tries = FORMAT_TRIES;
        } else {
            self.formats = Some(formats);
            self.tries = 0;
        }
        self.next = None;
    }

    /// An AUDIO_CONTROL message of the headset; [`Headset::step`] follows.
    /// Unknown, short and unexpected ones are ignored.
    pub(crate) fn control(&mut self, payload: &[u8]) {
        let agreeing = self.state == State::Agreeing;
        match *payload {
            [VOLUME, flags, speaker, balance, mic, sidetone, _, _] => self.reported(Volume {
                flags,
                speaker,
                balance,
                mic,
                sidetone,
            }),
            // The chat headset has its own controls.
            [VOLUME_CHAT, flags, _, speaker, mic] => self.reported(Volume {
                flags: flags & !WRITABLE,
                speaker: level(speaker),
                balance: 50,
                mic: level(mic),
                sidetone: 0,
            }),
            // Once agreed, a format stays.
            [FORMAT_CHAT, CHAT_FORMAT] if agreeing && self.chat => self.agreed(),
            [FORMAT, input, output] if agreeing && !self.chat => {
                if let Some(formats) = Formats::new(input, output) {
                    self.answered(formats);
                }
            }
            _ => {}
        }
    }

    /// The volume request to send now, if any. One at a time: the headset
    /// answers each with a report. One that does not is left alone from then
    /// on.
    fn volume_step(&mut self, now: u64) -> Action {
        const IDLE: Action = Action::Wait(None);
        let Some(current) = self.volume else {
            return IDLE;
        };
        let mut next = match self.asked {
            Some(asked) if now < asked.until => return Action::Wait(Some(asked.until - now)),
            Some(asked) => {
                self.asked = None;
                self.unanswered += 1;
                if self.unanswered >= VOLUME_TRIES {
                    self.want = Want::default();
                    self.volume.as_mut().map(Volume::read_only);
                    self.changed = true;
                    return IDLE;
                }
                asked.volume
            }
            None if self.want.is_empty() => return IDLE,
            None => current,
        };
        next.apply(core::mem::take(&mut self.want));
        if next == current {
            // What the program set was refused.
            self.changed = true;
            return IDLE;
        }
        self.asked = Some(Asked {
            volume: next,
            until: now + VOLUME_MS,
        });
        Action::Send(Message::volume(self.may_have(next)))
    }

    /// What to send so that its microphone goes off, if that is due.
    fn mute_step(&mut self) -> Option<Action> {
        if self.microphone || !self.mute || self.mutes_left == 0 {
            return None;
        }
        self.mute = false;
        self.mutes_left -= 1;
        let volume = self.may_have(self.volume.unwrap_or(PRESET));
        Some(Action::Send(Message::volume(volume)))
    }

    /// How long until the next timed step is due, if it is not.
    fn early(&self, now: u64) -> Option<u64> {
        self.next.filter(|&next| now < next).map(|next| next - now)
    }

    fn fail(&mut self) -> Action {
        self.state = State::Failed;
        Action::GiveUp
    }

    fn suggestion(&self, formats: Formats) -> Message {
        if self.chat {
            return Message::new(command::AUDIO_CONTROL, &[FORMAT_CHAT, CHAT_FORMAT]);
        }
        let pair = [FORMAT, formats.input.code(), formats.output.code()];
        Message::new(command::AUDIO_CONTROL, &pair)
    }

    /// The next step.
    pub(crate) fn step(&mut self, allowed: Allowed, now: u64) -> Action {
        match self.state {
            State::Waiting => {
                if self.formatless() {
                    return self.fail();
                }
                let mut list = self.list.iter().flatten();
                let Some(&formats) = list
                    .find(|f| allowed.room.fits(**f))
                    .filter(|_| allowed.start)
                else {
                    return Action::Wait(None);
                };
                self.formats = Some(formats);
                self.state = State::Agreeing;
                Action::Send(Message::new(command::POWER, &[POWER_SLEEP]))
            }
            State::Agreeing => {
                if let Some(ms) = self.early(now) {
                    return Action::Wait(Some(ms));
                }
                // It may have named one that takes more room.
                let formats = self
                    .formats
                    .filter(|f| self.tries < FORMAT_TRIES && allowed.room.fits(*f));
                let Some(formats) = formats else {
                    return self.fail();
                };
                self.tries += 1;
                self.next = Some(now + FORMAT_MS);
                Action::Send(self.suggestion(formats))
            }
            State::Starting => {
                if self.tries == 0 {
                    self.began = now;
                }
                if let Some(ms) = self.early(now) {
                    return Action::Wait(Some(ms));
                }
                // At least one POWER on, and its delay, come first.
                let alive = self.heard || self.volume.is_some();
                if self.tries == 0 || (!alive && self.tries < START_TRIES) {
                    self.tries += 1;
                    self.next = Some(now + START_MS);
                    return Action::Send(Message::new(command::POWER, &[POWER_ON]));
                }
                if !allowed.sound {
                    // Another headset may be waiting for its place.
                    let due = self.began + KEY_MS;
                    if now >= due {
                        self.keyless = true;
                        return self.fail();
                    }
                    return Action::Wait(Some(due - now));
                }
                self.state = State::Running;
                self.microphone = allowed.microphone;
                // One that reported its volume keeps that.
                self.preset = self.client != 0 && !self.chat && self.volume.is_none();
                Action::On
            }
            State::Running if core::mem::take(&mut self.preset) => {
                Action::Send(Message::volume(PRESET))
            }
            State::Running => match self.mute_step() {
                Some(mute) => mute,
                None => self.volume_step(now),
            },
            State::Failed => Action::Wait(None),
        }
    }
}

/// The format pairs in an identify reply (xone `gip_parse_audio_formats`);
/// unknown codes are left out.
fn formats(identify: &[u8]) -> [Option<Formats>; MAX_FORMATS] {
    let mut out = [None; MAX_FORMATS];
    let pairs = || {
        let table = identify_table(identify).ok()?;
        let offset = table_offset(table, IDENTIFY_FORMATS_FIELD);
        // Zero: no list.
        let (&count, rest) = table.get(offset..).filter(|_| offset != 0)?.split_first()?;
        rest.get(..2 * usize::from(count))
    };
    let known = pairs()
        .unwrap_or_default()
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|&[input, output]| Formats::new(input, output));
    for (slot, formats) in out.iter_mut().zip(known) {
        *slot = Some(formats);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{format, string::String, vec::Vec};

    const ALL: Allowed = Allowed {
        start: true,
        sound: true,
        microphone: true,
        room: Room {
            mono: true,
            stereo: true,
        },
    };

    fn new(product: u16, pairs: &[u8]) -> Headset {
        let mut d = std::vec![0u8; 32];
        d[16 + 4] = 16;
        d.push((pairs.len() / 2) as u8);
        d.extend(pairs);
        let device = DeviceId {
            vendor: 0x045e,
            product,
            version: 0,
        };
        Headset::new(1, device, &d)
    }

    /// One step: what it does, the message as hex or the wait.
    fn step_if(h: &mut Headset, allowed: Allowed, now: u64) -> String {
        match h.step(allowed, now) {
            Action::Wait(ms) => format!("wait {}", ms.unwrap_or(0)),
            Action::Send(m) => {
                let hex: Vec<String> = m.payload().iter().map(|b| format!("{b:02x}")).collect();
                format!("{:02x}:{}", m.command, hex.concat())
            }
            Action::On => "on".into(),
            Action::GiveUp => "give up".into(),
        }
    }

    fn step(h: &mut Headset, now: u64) -> String {
        step_if(h, ALL, now)
    }

    #[test]
    fn format_codes() {
        for (code, rate, channels, bytes) in [
            (1, 8000, 1, 128),
            (2, 8000, 2, 256),
            (4, 12000, 2, 384),
            (9, 24000, 1, 384),
            (16, 48000, 2, 1536),
        ] {
            let f = Format::new(code).unwrap();
            assert_eq!((f.rate(), f.channels(), f.bytes()), (rate, channels, bytes));
        }
        assert_eq!((Format::new(0), Format::new(17)), (None, None));
    }

    #[test]
    fn listed_formats() {
        let h = new(1, &[0x09, 0x10, 0, 5, 5, 17, 0x09, 0x09]);
        let found: Vec<_> = h.list.iter().flatten().map(|f| f.output.code()).collect();
        assert_eq!(found, [0x10, 0x09]);
        assert_eq!(new(1, &[9; 80]).list, [Formats::new(9, 9); MAX_FORMATS]);
        // No list, one past the end, one cut off, a short reply.
        for (offset, len) in [(0, 40), (24, 40), (22, 40), (16, 21), (16, 0)] {
            let mut d = [0u8; 40];
            d[16 + 4] = offset;
            d[16 + 16] = 1;
            d[16 + 22] = 1;
            let mut h = Headset::new(1, DeviceId::default(), &d[..len]);
            assert_eq!(step(&mut h, 0), "give up");
            assert_eq!(step(&mut h, 0), "wait 0");
        }
    }

    #[test]
    fn starts_and_keeps_its_volume() {
        let mut h = new(1, &[0x09, 0x10, 0x09, 0x09]);
        let closed = Allowed {
            start: false,
            ..ALL
        };
        assert_eq!(step_if(&mut h, closed, 5), "wait 0");
        assert_eq!(h.busy(), None);
        assert_eq!(step(&mut h, 10), "05:01");
        assert_eq!(h.busy(), Some(2));
        assert_eq!(step(&mut h, 10), "08:020910");
        assert_eq!(step(&mut h, 20), "wait 990");
        // Short, unknown, the chat headset's: no answer.
        h.control(&[2, 9]);
        h.control(&[2, 9, 17]);
        h.control(&[1, 4]);
        assert_eq!(step(&mut h, 30), "wait 980");
        h.control(&[2, 0x09, 0x10]);
        assert_eq!(h.powered_since(), None);
        assert_eq!(step(&mut h, 40), "05:00");
        assert_eq!(h.powered_since(), Some(40));
        h.control(&[3, 0x84, 0xe4, 0xb2, 0xe4, 0x80, 0, 0]);
        // The format stays now, and the delay is kept.
        h.control(&[2, 0x09, 0x09]);
        assert_eq!(step(&mut h, 50), "wait 490");
        let silent = Allowed {
            sound: false,
            ..ALL
        };
        assert_eq!(step_if(&mut h, silent, 540), "wait 29500");
        assert_eq!(h.take_changed(), None);
        assert_eq!(step(&mut h, 600), "on");
        assert_eq!(h.formats(), Formats::new(0x09, 0x10));
        assert_eq!(step(&mut h, 600), "wait 0");
        assert_eq!(h.take_changed().unwrap().speaker, 0xe4);
        assert_eq!(h.take_changed(), None);

        h.restart();
        assert_eq!((h.busy(), h.volume()), (None, None));
        assert_eq!(step(&mut h, 700), "05:01");
        assert_eq!(step(&mut h, 700), "08:020910");
    }

    /// One without an encrypted link gives its place to another in the end.
    #[test]
    fn never_allowed() {
        let silent = Allowed {
            sound: false,
            ..ALL
        };
        let mut h = new(1, &[0x09, 0x10]);
        assert_eq!(step(&mut h, 10), "05:01");
        assert_eq!(step(&mut h, 10), "08:020910");
        h.control(&[2, 0x09, 0x10]);
        assert_eq!(step(&mut h, 40), "05:00");
        h.control(&[3, 0x84, 0xe4, 0xb2, 0xe4, 0x80, 0, 0]);
        assert_eq!(step_if(&mut h, silent, 30_039), "wait 1");
        assert_eq!(h.busy(), Some(2));
        assert_eq!(step_if(&mut h, silent, 30_040), "give up");
        assert_eq!(h.busy(), None);
        assert_eq!(h.failure(), "its link was not encrypted");
        // It announces itself again.
        h.restart();
        assert_eq!(step(&mut h, 40_000), "05:01");
        assert_eq!(h.failure(), "no common audio format");
    }

    /// One that says nothing once powered on gets xone's volume in the end.
    #[test]
    fn silent_start() {
        let mut h = new(1, &[0x09, 0x10]);
        assert_eq!(step(&mut h, 0), "05:01");
        assert_eq!(step(&mut h, 0), "08:020910");
        h.control(&[2, 0x09, 0x10]);
        for i in 0..7 {
            assert_eq!(step(&mut h, 500 * i), "05:00");
            assert_eq!(step(&mut h, 500 * i), "wait 500");
        }
        assert_eq!(step(&mut h, 3500), "on");
        assert_eq!(step(&mut h, 3500), "08:0304643264000000");
        assert_eq!(step(&mut h, 3500), "wait 0");

        // Samples are a sign of life too, but not before the delay.
        h.restart();
        step(&mut h, 0);
        step(&mut h, 0);
        h.control(&[2, 0x09, 0x10]);
        assert_eq!(step(&mut h, 0), "05:00");
        h.heard();
        assert_eq!(step(&mut h, 499), "wait 1");
        assert_eq!(step(&mut h, 500), "on");
    }

    #[test]
    fn names_another_format() {
        let pairs = [0x09, 0x10, 0x09, 0x09];
        let mut h = new(1, &pairs);
        step(&mut h, 0);
        assert_eq!(step(&mut h, 0), "08:020910");
        h.control(&[2, 5, 6]);
        assert_eq!(step(&mut h, 1), "08:020506");
        h.control(&[2, 5, 6]);
        assert_eq!(step(&mut h, 2), "05:00");

        // It cannot make up its mind.
        let mut h = new(1, &pairs);
        step(&mut h, 0);
        step(&mut h, 0);
        for _ in 0..2 {
            h.control(&[2, 5, 6]);
            assert_eq!(step(&mut h, 1), "08:020506");
            h.control(&[2, 5, 5]);
            assert_eq!(step(&mut h, 1), "08:020505");
        }
        // Any number of them before the next step.
        for i in 0..300u32 {
            h.control(&[2, 5, 6 + (i % 2) as u8]);
        }
        assert_eq!(step(&mut h, 1), "give up");
        assert_eq!(h.busy(), None);

        // No answer at all.
        let mut h = new(1, &pairs);
        step(&mut h, 0);
        for i in 0..4 {
            assert_eq!(step(&mut h, 1000 * i), "08:020910");
        }
        assert_eq!(step(&mut h, 3999), "wait 1");
        assert_eq!(step(&mut h, 4000), "give up");
    }

    #[test]
    fn room_on_the_receiver() {
        let room = |list: &[u32]| {
            let r = Room::beside(list.iter().copied());
            (r.mono, r.stereo)
        };
        assert_eq!(room(&[]), (true, true));
        assert_eq!(room(&[2, 1, 1]), (true, true));
        assert_eq!(room(&[2, 2]), (true, false));
        assert_eq!(room(&[1, 1, 1, 1]), (false, false));

        // For mono only, then it wants stereo.
        let with = |mono| Allowed {
            room: Room {
                mono,
                stereo: false,
            },
            ..ALL
        };
        let mut h = new(1, &[0x09, 0x10, 0x09, 0x09]);
        assert_eq!(step_if(&mut h, with(false), 0), "wait 0");
        assert_eq!(step_if(&mut h, with(true), 0), "05:01");
        assert_eq!(step_if(&mut h, with(true), 0), "08:020909");
        h.control(&[2, 9, 0x10]);
        assert_eq!(step_if(&mut h, with(true), 0), "give up");
    }

    /// The chat headset has messages of its own and keeps its volume.
    #[test]
    fn chat_headset() {
        let mut h = new(0x0111, &[9, 9]);
        step(&mut h, 0);
        assert_eq!(step(&mut h, 0), "08:0104");
        h.control(&[2, 9, 9]);
        assert_eq!(step(&mut h, 0), "wait 1000");
        h.control(&[1, 4]);
        assert_eq!(step(&mut h, 0), "05:00");
        h.heard();
        assert_eq!(step(&mut h, 500), "on");
        assert_eq!(step(&mut h, 500), "wait 0");
        h.control(&[0, 0x81, 9, 120, 60]);
        let levels = h.volume().unwrap().levels();
        assert_eq!(levels.value, [100, 1, 60, 0]);
        assert_eq!(levels.writable, [false; 4]);
        h.want(Want::from_controls(0xf, [5, 0, 5, 1]));
        assert_eq!(step(&mut h, 500), "wait 0");
    }

    #[test]
    fn volume_requests() {
        let mut h = new(1, &[9, 9]);
        h.state = State::Running;
        h.microphone = true;
        let want = |h: &mut Headset, n: usize, v: u8| {
            let mut value = [77; 4];
            value[n] = v;
            h.want(Want::from_controls(1 << n, value));
        };
        // Unknown yet: there is nothing to change.
        want(&mut h, 0, 10);
        assert_eq!(step(&mut h, 0), "wait 0");
        h.control(&[3, 0x84, 0xe4, 0xb2, 0xe4, 0x80, 0, 0]);
        assert_eq!(step(&mut h, 0), "wait 0");

        // One at a time; what comes meanwhile is merged.
        want(&mut h, 0, 10);
        assert_eq!(step(&mut h, 0), "08:03040a3264000000");
        want(&mut h, 0, 20);
        want(&mut h, 2, 30);
        want(&mut h, 3, 0);
        assert_eq!(step(&mut h, 100), "wait 400");
        assert_eq!(h.take_changed(), None);
        h.control(&[3, 0x84, 0x8a, 0xb2, 0xe4, 0x80, 0, 0]);
        assert_eq!(step(&mut h, 100), "08:030514321e000000");
        // Lost: repeated once with what is wanted by then.
        want(&mut h, 1, 0);
        assert_eq!(step(&mut h, 600), "08:030714321e000000");
        h.control(&[3, 0x87, 0x94, 0xb2, 0x9e, 0x80, 0, 0]);
        assert_eq!(h.unanswered, 0);
        assert_eq!(step(&mut h, 600), "wait 0");
        assert_eq!(h.take_changed().unwrap().levels().value, [20, 0, 30, 0]);
        // As it is already.
        want(&mut h, 0, 20);
        assert_eq!(step(&mut h, 600), "wait 0");
        want(&mut h, 1, 1);
        assert_eq!(step(&mut h, 600), "08:030514321e000000");

        // It answers no more: left alone, whatever it reports later.
        assert_eq!(step(&mut h, 1100), "08:030514321e000000");
        h.changed = false;
        assert_eq!(step(&mut h, 1600), "wait 0");
        let left = h.take_changed().unwrap().levels();
        assert_eq!((left.value[0], left.writable), (20, [false; 4]));
        h.control(&[3, 0x84, 0xe4, 0xb2, 0xe4, 0x80, 0, 0]);
        assert_eq!(h.volume().unwrap().levels().value[0], 100);
        want(&mut h, 0, 5);
        assert_eq!(step(&mut h, 1700), "wait 0");
    }

    /// Without a protected link it plays, but its microphone is turned off
    /// and stays off.
    #[test]
    fn microphone_off() {
        let without = Allowed {
            microphone: false,
            ..ALL
        };
        let start = |h: &mut Headset, report: Option<[u8; 8]>| {
            step_if(h, without, 0);
            step_if(h, without, 0);
            h.control(&[2, 9, 9]);
            step_if(h, without, 0);
            match report {
                Some(report) => h.control(&report),
                None => h.heard(),
            }
            assert_eq!(step_if(h, without, 500), "on");
        };
        const ON: [u8; 8] = [3, 0x84, 0xb2, 0xb2, 0xe4, 0x80, 0, 0];
        const OFF: [u8; 8] = [3, 0x85, 0xb2, 0xb2, 0x80, 0x80, 0, 0];
        let own = |vendor, product| {
            let mut d = std::vec![0u8; 32];
            d[16 + 4] = 16;
            d.extend([1, 9, 9]);
            let device = DeviceId {
                vendor,
                product,
                version: 0,
            };
            Headset::new(0, device, &d)
        };
        let mut h = own(0x045e, 1);
        assert!(h.plays_without_key());
        start(&mut h, Some(ON));
        assert!(!h.microphone());
        // Its speaker (50) stays.
        assert_eq!(step(&mut h, 500), "08:0305323200000000");
        assert_eq!(step(&mut h, 500), "wait 0");
        assert_eq!(h.volume().unwrap().levels().value, [50, 1, 0, 0]);
        assert_eq!(h.take_changed(), h.volume());
        h.control(&OFF);
        assert_eq!(step(&mut h, 500), "wait 0");

        // A program: louder, and the microphone on.
        h.want(Want::from_controls(0xf, [60, 1, 100, 1]));
        assert_eq!(step(&mut h, 500), "08:03053c3200000000");
        h.control(&[3, 0x85, 0xbc, 0xb2, 0x80, 0x80, 0, 0]);
        h.want(Want::from_controls(0xc, [0, 0, 100, 1]));
        assert_eq!(step(&mut h, 500), "wait 0");

        // One that turns it on again is told a few times, not for ever.
        for i in 0..10 {
            h.control(&ON);
            let told = step(&mut h, 500);
            assert_eq!(told == "wait 0", i >= 3, "{i}: {told}");
        }

        // No report at all: xone's levels.
        let mut h = own(0x045e, 1);
        start(&mut h, None);
        assert_eq!(step(&mut h, 500), "08:0305643200000000");
        assert_eq!(step(&mut h, 500), "wait 0");

        assert!(!own(0x1532, 0x0a16).plays_without_key());
        assert!(!own(0x2f12, 0x0023).plays_without_key());
    }
}
