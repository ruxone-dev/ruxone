// SPDX-License-Identifier: GPL-2.0-or-later
//! GIP layer: packet framing, chunk reassembly and sending, and the host
//! steps for one controller up to an installed link key.
//!
//! Independent of the receiver: a transport hands each client's frames to
//! [`Client::receive`] and gets packets to send and the key to install back
//! through [`Transport`]; the drivers above hear what happens through
//! [`Events`]. Creating and dropping a [`Client`] are the transport's
//! "client added" and "client removed". A wired USB transport could drive
//! the same code.
//!
//! Framing and chunking follow xone's `bus/protocol.c` via ruxone-us
//! `crates/protocol`; the host steps (identify on announce, POWER and LED
//! after identify, authentication from STATUS, restarts at the keep-alive)
//! ruxone-us `crates/session/src/gip.rs`, which matched a Windows USB
//! capture step by step. Every length is bounded. Pure `core` code,
//! unit-tested on the host.

use crate::auth::{self, AuthError, AuthSession, Crypto, HostMessage, SessionKey, Step};
use crate::gamepad::{self, Ask, DeviceClass, Gamepad, Heard, Instrument, Motors, Setup};
use crate::headset::{self, Action, Allowed, Headset, Room, Volume, Want};

/// Host send fragment size (xone `GIP_PKT_MAX_LENGTH`).
pub(crate) const MAX_SEND_PAYLOAD: usize = 58;
/// Largest received packet payload (one 802.11 MSDU); controllers send
/// 122-byte chunks.
pub(crate) const MAX_RECEIVE_PAYLOAD: usize = 2304;
/// Audio sample packets may be longer.
const MAX_AUDIO_PAYLOAD: usize = 4096;
/// A headset paired with the receiver itself is told its format before it
/// is powered on, and authenticates so long after that (xone
/// `GIP_HS_POWER_ON_DELAY`).
const HEADSET_AUTH_MS: u64 = 250;
/// GIP client ids per device (low nibble of the options).
const MAX_CLIENT_IDS: u8 = 16;
/// Packets taken from one frame (xone's send window; no larger frame was
/// seen on hardware).
const MAX_COALESCED: usize = 5;
/// Largest chunked transfer (the 16-bit offset field).
const MAX_CHUNKED: usize = 0xffff;
/// Largest frame the host sends: a 6-byte header and one fragment.
pub(crate) const MAX_FRAME_OUT: usize = 6 + MAX_SEND_PAYLOAD;
/// Authentication attempts per controller session.
const AUTH_ATTEMPTS: u8 = 3;
/// An announce this soon after an identify request repeats the one before (xone).
const ANNOUNCE_WAIT_MS: u64 = 100;
/// A transfer that stands still this long is acknowledged again, at most
/// [`CHUNK_REPEATS`] times (xone).
const CHUNK_WAIT_MS: u64 = 100;
const CHUNK_REPEATS: u8 = 5;
/// An exchange that has not moved for this long is started again,
/// also if the controller sends no keep-alives (as ruxone-us). Those come
/// every second and are quicker.
const AUTH_WAIT_MS: u64 = 3000;
/// The controller itself; accessories use other GIP client ids.
const CONTROLLER: u8 = 0;
/// Largest identify reply taken from an accessory.
const ACCESSORY_IDENTIFY: usize = 4096;
/// STATUS flag (xone `GIP_STATUS_CONNECTED`); an accessory that is
/// unplugged clears it.
const STATUS_CONNECTED: u8 = 0x80;

pub(crate) mod command {
    pub(crate) const ACKNOWLEDGE: u8 = 0x01;
    pub(crate) const ANNOUNCE: u8 = 0x02;
    pub(crate) const STATUS: u8 = 0x03;
    pub(crate) const IDENTIFY: u8 = 0x04;
    pub(crate) const POWER: u8 = 0x05;
    pub(crate) const AUTHENTICATE: u8 = 0x06;
    pub(crate) const VIRTUAL_KEY: u8 = 0x07;
    pub(crate) const AUDIO_CONTROL: u8 = 0x08;
    /// An input report of a Chatpad.
    pub(crate) const HID_REPORT: u8 = 0x0b;
    pub(crate) const LED: u8 = 0x0a;
    /// The same number without INTERNAL: asks an arcade stick or wheel for a
    /// report (`xbox_gip`).
    pub(crate) const REPORT_REQUEST: u8 = 0x0a;
    /// Sent by controllers about once a second (seen on hardware).
    pub(crate) const KEEPALIVE: u8 = 0x1f;
    /// xone `GIP_CMD_EXTENDED`: a sub-command in the first payload byte.
    pub(crate) const EXTENDED: u8 = 0x1e;
    pub(crate) const INPUT: u8 = 0x20;
    /// What an arcade stick or wheel has (not INTERNAL).
    pub(crate) const STATIC_CONFIG: u8 = 0x21;
    pub(crate) const RAW_REPORT: u8 = 0x0c;
    pub(crate) const AUDIO_SAMPLES: u8 = 0x60;
}

pub(crate) mod option {
    pub(crate) const ACKNOWLEDGE: u8 = 0x10;
    pub(crate) const INTERNAL: u8 = 0x20;
    pub(crate) const CHUNK_START: u8 = 0x40;
    pub(crate) const CHUNK: u8 = 0x80;
}

/// EXTENDED sub-command and status of the serial number, and its length
/// (xone `gip_extended_command`, `GIP_PKT_MIN_SERIAL_LENGTH`).
pub(crate) const GET_SERIAL: u8 = 0x04;
pub(crate) const SERIAL_OK: u8 = 0x00;
const SERIAL_NOT_READY: u8 = 0x02;
pub(crate) const SERIAL_MIN: usize = 12;
pub(crate) const SERIAL_MAX: usize = 32;
/// Serial number requests per controller session.
const SERIAL_ATTEMPTS: u8 = 3;

const POWER_ON: u8 = 0x00;
/// The controller turns itself off (xone `GIP_PWR_OFF`).
pub(crate) const POWER_OFF: u8 = 0x04;
const LED_ON: u8 = 0x01;
const LED_BRIGHTNESS_DEFAULT: u8 = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ParseError {
    Truncated,
    Overflow,
    Oversized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Header {
    pub(crate) command: u8,
    pub(crate) options: u8,
    pub(crate) sequence: u8,
    pub(crate) length: usize,
    pub(crate) chunk_offset: Option<usize>,
}

impl Header {
    pub(crate) const fn client_id(self) -> u8 {
        self.options & 0x0f
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Packet<'a> {
    pub(crate) header: Header,
    pub(crate) payload: &'a [u8],
}

/// Little-endian base-128 integer of at most four bytes plus a nibble
/// (xone `gip_decode_varint`). Returns the value and the bytes used.
fn varint(input: &[u8]) -> Result<(usize, usize), ParseError> {
    let mut value = 0usize;
    for (index, byte) in input.iter().copied().take(5).enumerate() {
        if index == 4 && byte > 0x0f {
            return Err(ParseError::Overflow);
        }
        value |= usize::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
    }
    if input.len() < 5 {
        Err(ParseError::Truncated)
    } else {
        Err(ParseError::Overflow)
    }
}

/// One packet at the start of `input`; returns it and the bytes used.
pub(crate) fn parse_packet(input: &[u8]) -> Result<(Packet<'_>, usize), ParseError> {
    if input.len() < 4 {
        return Err(ParseError::Truncated);
    }
    let options = input[1];
    let (length, len_bytes) = varint(&input[3..])?;
    let limit = if input[0] == command::AUDIO_SAMPLES {
        MAX_AUDIO_PAYLOAD
    } else {
        MAX_RECEIVE_PAYLOAD
    };
    if length > limit {
        return Err(ParseError::Oversized);
    }
    let mut header_len = 3 + len_bytes;
    let chunk_offset = if options & option::CHUNK != 0 {
        let (offset, used) = varint(input.get(header_len..).ok_or(ParseError::Truncated)?)?;
        header_len += used;
        if offset > MAX_CHUNKED {
            return Err(ParseError::Oversized);
        }
        Some(offset)
    } else {
        None
    };
    let end = header_len.checked_add(length).ok_or(ParseError::Overflow)?;
    let payload = input.get(header_len..end).ok_or(ParseError::Truncated)?;
    Ok((
        Packet {
            header: Header {
                command: input[0],
                options,
                sequence: input[2],
                length,
                chunk_offset,
            },
            payload,
        },
        end,
    ))
}

/// The packets of one frame, at most [`MAX_COALESCED`]; iteration stops at
/// the first error.
pub(crate) struct Packets<'a> {
    remaining: &'a [u8],
    count: usize,
    failed: bool,
}

pub(crate) fn packets(input: &[u8]) -> Packets<'_> {
    Packets {
        remaining: input,
        count: 0,
        failed: false,
    }
}

impl<'a> Iterator for Packets<'a> {
    type Item = Result<Packet<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining.is_empty() {
            return None;
        }
        if self.count == MAX_COALESCED {
            self.failed = true;
            return Some(Err(ParseError::Oversized));
        }
        match parse_packet(self.remaining) {
            Ok((packet, used)) => {
                self.remaining = &self.remaining[used..];
                self.count += 1;
                Some(Ok(packet))
            }
            Err(error) => {
                self.failed = true;
                Some(Err(error))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ChunkError {
    InvalidClient,
    InvalidSequence,
    InvalidHeader,
    InvalidLength,
    MissingStart,
    ConflictingChunk,
    OutOfOrder,
    BufferTooSmall,
    InvalidAck,
    RetryLimit,
}

fn valid_client(id: u8) -> Result<u8, ChunkError> {
    if id < MAX_CLIENT_IDS {
        Ok(id)
    } else {
        Err(ChunkError::InvalidClient)
    }
}

fn put_varint(buf: &mut [u8], mut value: usize) -> usize {
    let mut used = 0;
    loop {
        // Masked to seven bits.
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf[used] = byte;
        used += 1;
        if value == 0 {
            return used;
        }
    }
}

/// Where [`encode`] puts the sequence number.
pub(crate) const SEQUENCE_AT: u32 = 2;

/// Encode a packet as xone `gip_encode_header` does: the header is padded
/// to an even length by extending the length varint. Returns the bytes used.
pub(crate) fn encode(
    header: Header,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, ChunkError> {
    if payload.len() >= 1 << 14 {
        return Err(ChunkError::InvalidLength);
    }
    let length_bytes = if payload.len() < 128 { 1 } else { 2 };
    let offset_bytes = header.chunk_offset.map_or(0, |n| {
        if n < 128 {
            1
        } else if n < 16384 {
            2
        } else {
            3
        }
    });
    let actual = 3 + length_bytes + offset_bytes;
    let header_len = actual + (actual & 1);
    let total = header_len + payload.len();
    if output.len() < total {
        return Err(ChunkError::BufferTooSmall);
    }
    output[..3].copy_from_slice(&[header.command, header.options, header.sequence]);
    let mut cursor = 3 + put_varint(&mut output[3..], payload.len());
    if actual & 1 != 0 {
        output[cursor - 1] |= 0x80;
        output[cursor] = 0;
        cursor += 1;
    }
    if let Some(offset) = header.chunk_offset {
        cursor += put_varint(&mut output[cursor..], offset);
    }
    output[cursor..cursor + payload.len()].copy_from_slice(payload);
    Ok(total)
}

/// The samples in an [`command::AUDIO_SAMPLES`] packet from a headset, after
/// a 16-bit flow rate.
pub(crate) fn samples(payload: &[u8]) -> Option<&[u8]> {
    payload.get(2..)
}

/// Whether a frame has nothing but samples of the headset with GIP client id
/// `client`. Such a frame may go past [`Client::receive`].
pub(crate) fn only_samples(frame: &[u8], client: u8) -> bool {
    !frame.is_empty()
        && packets(frame).all(|p| {
            p.is_ok_and(|p| {
                p.header.command == command::AUDIO_SAMPLES
                    && p.header.options == option::INTERNAL | client
                    && samples(p.payload).is_some()
            })
        })
}

/// GIP acknowledgement (xone `gip_acknowledge_pkt`): `length` bytes of the
/// transfer received, `remaining` still to come.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Ack {
    pub(crate) command: u8,
    pub(crate) client_id: u8,
    pub(crate) sequence: u8,
    pub(crate) length: u16,
    pub(crate) remaining: u16,
}

impl Ack {
    pub(crate) fn parse(packet: Packet<'_>) -> Result<Self, ChunkError> {
        if packet.header.command != command::ACKNOWLEDGE
            || packet.payload.len() != 9
            || packet.header.options & 0xf0 != option::INTERNAL
        {
            return Err(ChunkError::InvalidAck);
        }
        let p = packet.payload;
        if p[2] != (packet.header.client_id() | option::INTERNAL) {
            return Err(ChunkError::InvalidAck);
        }
        Ok(Self {
            command: p[1],
            client_id: packet.header.client_id(),
            sequence: packet.header.sequence,
            length: u16::from_le_bytes([p[3], p[4]]),
            remaining: u16::from_le_bytes([p[7], p[8]]),
        })
    }

    pub(crate) fn encode(self, output: &mut [u8]) -> Result<usize, ChunkError> {
        valid_client(self.client_id)?;
        let options = self.client_id | option::INTERNAL;
        let length = self.length.to_le_bytes();
        let remaining = self.remaining.to_le_bytes();
        let payload = [
            0,
            self.command,
            options,
            length[0],
            length[1],
            0,
            0,
            remaining[0],
            remaining[1],
        ];
        encode(
            Header {
                command: command::ACKNOWLEDGE,
                options,
                sequence: self.sequence,
                length: 9,
                chunk_offset: None,
            },
            &payload,
            output,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SendEvent {
    /// A packet of this length was written to the output.
    Packet(usize),
    /// Wait for the client's acknowledgement.
    AwaitAck,
    /// Everything was sent, including the empty completion chunk.
    Complete,
}

/// Sends one host message longer than [`MAX_SEND_PAYLOAD`] in chunks (xone
/// `gip_send_pkt` with `GIP_OPT_CHUNK`): the first chunk carries the total
/// length and asks for an acknowledgement, later ones carry their offset,
/// a window of [`MAX_COALESCED`] chunks goes out per acknowledgement, and
/// an empty chunk completes the transfer. Only AUTH messages need it.
pub(crate) struct ChunkSender {
    payload: [u8; auth::MAX_HOST_MESSAGE],
    len: usize,
    command: u8,
    options: u8,
    sequence: u8,
    sent: usize,
    acknowledged: usize,
    allowed: usize,
    retries: u8,
    waiting: bool,
    finished: bool,
}

impl ChunkSender {
    pub(crate) fn new(
        command: u8,
        client_id: u8,
        sequence: u8,
        internal: bool,
        payload: &[u8],
    ) -> Result<Self, ChunkError> {
        valid_client(client_id)?;
        if sequence == 0 {
            return Err(ChunkError::InvalidSequence);
        }
        if payload.len() <= MAX_SEND_PAYLOAD || payload.len() > auth::MAX_HOST_MESSAGE {
            return Err(ChunkError::InvalidLength);
        }
        let mut bytes = [0u8; auth::MAX_HOST_MESSAGE];
        bytes[..payload.len()].copy_from_slice(payload);
        Ok(Self {
            payload: bytes,
            len: payload.len(),
            command,
            options: client_id | if internal { option::INTERNAL } else { 0 },
            sequence,
            sent: 0,
            acknowledged: 0,
            allowed: MAX_SEND_PAYLOAD,
            retries: 0,
            waiting: false,
            finished: false,
        })
    }

    /// The next packet to send, if any.
    pub(crate) fn next_packet(&mut self, output: &mut [u8]) -> Result<SendEvent, ChunkError> {
        if self.finished {
            return Ok(SendEvent::Complete);
        }
        if self.waiting {
            return Ok(SendEvent::AwaitAck);
        }
        if self.sent == self.len {
            let header = Header {
                command: self.command,
                options: self.options | option::CHUNK,
                sequence: self.sequence,
                length: 0,
                chunk_offset: Some(self.sent),
            };
            let len = encode(header, &[], output)?;
            self.finished = true;
            return Ok(SendEvent::Packet(len));
        }
        let first = self.sent == 0;
        let end = self.len.min(self.sent + MAX_SEND_PAYLOAD).min(self.allowed);
        let mut options = self.options | option::CHUNK;
        if first {
            options |= option::CHUNK_START | option::ACKNOWLEDGE;
        }
        if end == self.len || end == self.allowed {
            options |= option::ACKNOWLEDGE;
        }
        let header = Header {
            command: self.command,
            options,
            sequence: self.sequence,
            length: end - self.sent,
            chunk_offset: Some(if first { self.len } else { self.sent }),
        };
        let len = encode(header, &self.payload[self.sent..end], output)?;
        self.sent = end;
        self.waiting = options & option::ACKNOWLEDGE != 0;
        Ok(SendEvent::Packet(len))
    }

    /// The client acknowledged `ack.length` bytes; a repeated offset counts
    /// as a retry (at most three, then the transfer is given up).
    pub(crate) fn acknowledge(&mut self, ack: Ack) -> Result<(), ChunkError> {
        if !self.waiting
            || ack.command != self.command
            || ack.client_id != self.options & 0x0f
            || ack.sequence != self.sequence
            || usize::from(ack.length) > self.sent
            || usize::from(ack.length) < self.acknowledged
            || usize::from(ack.remaining) != self.len - usize::from(ack.length)
        {
            return Err(ChunkError::InvalidAck);
        }
        let offset = usize::from(ack.length);
        if offset <= self.acknowledged {
            self.retries += 1;
            if self.retries > 3 {
                self.finished = true;
                self.waiting = false;
                return Err(ChunkError::RetryLimit);
            }
        } else {
            self.retries = 0;
        }
        self.acknowledged = offset;
        self.sent = offset;
        self.waiting = false;
        self.allowed = (self.sent + MAX_COALESCED * MAX_SEND_PAYLOAD).min(self.len);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReceiveEvent<'a> {
    Pending,
    Acknowledge(Ack),
    Complete(&'a [u8]),
}

/// Reassembles one chunked transfer from a client into `B` (its length is
/// the largest transfer accepted). Acknowledges as Windows does (USB
/// capture): every data chunk that asks for it and the last one; the empty
/// completion chunk is not acknowledged. An empty `B` only counts: the
/// transfer is acknowledged but its bytes are not kept (what an accessory
/// sends once it is attached, or before its announce). If a chunk is missing,
/// what came before it is acknowledged again, once.
pub(crate) struct ChunkReceiver<B> {
    client_id: u8,
    data: B,
    active: bool,
    len: usize,
    received: usize,
    command: u8,
    options: u8,
    sequence: u8,
    /// The client was told where a chunk is missing and sends again from there.
    asked: bool,
    /// Acknowledgements repeated since the last progress.
    repeats: u8,
    /// Since when it waits for the next chunk; `None` after each one until
    /// [`ChunkReceiver::again`] looks.
    since: Option<u64>,
}

impl<B: core::ops::DerefMut<Target = [u8]>> ChunkReceiver<B> {
    pub(crate) fn new(client_id: u8, data: B) -> Result<Self, ChunkError> {
        valid_client(client_id)?;
        Ok(Self {
            client_id,
            data,
            active: false,
            len: 0,
            received: 0,
            command: 0,
            options: 0,
            sequence: 0,
            asked: false,
            repeats: 0,
            since: None,
        })
    }

    fn stores(&self) -> bool {
        !self.data.is_empty()
    }

    /// Largest transfer accepted.
    fn limit(&self) -> usize {
        if self.stores() {
            self.data.len()
        } else {
            MAX_CHUNKED
        }
    }

    pub(crate) fn clear(&mut self) {
        let received = self.received;
        if self.stores() {
            self.data[..received].fill(0);
        }
        self.active = false;
        self.len = 0;
        self.received = 0;
        self.asked = false;
        self.repeats = 0;
        self.since = None;
    }

    pub(crate) fn is_active(&self) -> bool {
        self.active
    }

    /// The transfer that [`ReceiveEvent::Complete`] told of.
    fn completed(&self) -> &[u8] {
        self.data.get(..self.len).unwrap_or_default()
    }

    /// Tells the client how far it got; it goes on from there.
    fn acknowledgement(&mut self) -> Ack {
        self.since = None;
        // Both at most MAX_CHUNKED.
        Ack {
            command: self.command,
            client_id: self.client_id,
            sequence: self.sequence,
            length: self.received as u16,
            remaining: (self.len - self.received) as u16,
        }
    }

    /// A chunk is missing; what comes is not kept until it is there.
    fn is_behind(&self) -> bool {
        self.asked
    }

    /// A chunk is missing before this one. The client sends everything after
    /// the acknowledged part again (xone), so this one is not kept. Those that
    /// were on their way already bring no further acknowledgement, or it would
    /// start over for each; [`ChunkReceiver::again`] repeats a lost one.
    fn gap(&mut self) -> Option<Ack> {
        (!core::mem::replace(&mut self.asked, true)).then(|| self.acknowledgement())
    }

    /// The acknowledgement to repeat if the transfer stands still, and after
    /// how many ms to ask again, if before the next chunk. A client waits for
    /// the acknowledgement of a chunk before it goes on, some after every one,
    /// and all of them before the empty chunk that ends a transfer. If the
    /// chunk or the acknowledgement was lost, it waits forever (xone).
    fn again(&mut self, now: u64) -> (Option<Ack>, Option<u64>) {
        if !self.active || self.repeats >= CHUNK_REPEATS {
            return (None, None);
        }
        let due = *self.since.get_or_insert(now) + CHUNK_WAIT_MS;
        if now < due {
            return (None, Some(due - now));
        }
        self.repeats += 1;
        let ack = self.acknowledgement();
        self.since = Some(now);
        let more = self.repeats < CHUNK_REPEATS;
        (Some(ack), more.then_some(CHUNK_WAIT_MS))
    }

    /// A resent chunk matches what was received (a counting receiver
    /// trusts the range).
    fn same(&self, offset: usize, payload: &[u8]) -> bool {
        !self.stores() || self.data[offset..offset + payload.len()] == *payload
    }

    pub(crate) fn accept(&mut self, packet: Packet<'_>) -> Result<ReceiveEvent<'_>, ChunkError> {
        let h = packet.header;
        if h.client_id() != self.client_id {
            return Err(ChunkError::InvalidHeader);
        }
        match self.accept_inner(h, packet.payload) {
            Ok(Some(ack)) => Ok(ReceiveEvent::Acknowledge(ack)),
            Ok(None) if !self.active => Ok(ReceiveEvent::Complete(self.completed())),
            Ok(None) => Ok(ReceiveEvent::Pending),
            Err(error) => {
                self.clear();
                Err(error)
            }
        }
    }

    fn accept_inner(&mut self, h: Header, payload: &[u8]) -> Result<Option<Ack>, ChunkError> {
        use option::{ACKNOWLEDGE as ACK, CHUNK, CHUNK_START as START};
        if h.options & CHUNK == 0 {
            return Err(ChunkError::InvalidHeader);
        }
        let start = h.options & START != 0;
        let offset = h.chunk_offset.ok_or(ChunkError::InvalidHeader)?;
        if start {
            // The client resent its first chunk (our ACK was lost).
            if self.active
                && offset == self.len
                && h.command == self.command
                && h.sequence == self.sequence
                && h.options & !(START | ACK) == self.options
                && !payload.is_empty()
                && payload.len() <= self.received
                && self.same(0, payload)
            {
                return Ok((!self.asked).then(|| self.acknowledgement()));
            }
            // Any other first chunk starts a new transfer and drops an
            // unfinished one (xone `gip_init_chunk_buffer` replaces the
            // buffer too).
            self.clear();
            if offset == 0 || offset > self.limit() || payload.len() > offset {
                return Err(ChunkError::InvalidLength);
            }
            self.active = true;
            self.len = offset;
            self.command = h.command;
            self.options = h.options & !(START | ACK);
            self.sequence = h.sequence;
        } else if !self.active {
            return Err(ChunkError::MissingStart);
        } else if h.command != self.command
            || h.sequence != self.sequence
            || h.options & !(START | ACK) != self.options
        {
            return Err(ChunkError::ConflictingChunk);
        }
        let offset = if start { 0 } else { offset };
        if payload.is_empty() {
            if start {
                return Err(ChunkError::InvalidLength);
            }
            // Not by its offset: some devices send a wrong one (xone).
            if self.received != self.len {
                return Ok(self.gap());
            }
            self.active = false;
            return Ok(None);
        }
        let end = offset
            .checked_add(payload.len())
            .filter(|&end| end <= self.len)
            .ok_or(ChunkError::InvalidLength)?;
        // A resent chunk we already have.
        if end <= self.received && self.same(offset, payload) {
            return Ok((!self.asked).then(|| self.acknowledgement()));
        }
        if offset > self.received {
            return Ok(self.gap());
        }
        if offset < self.received {
            return Err(ChunkError::OutOfOrder);
        }
        if self.stores() {
            self.data[offset..end].copy_from_slice(payload);
        }
        self.received = end;
        self.asked = false;
        self.repeats = 0;
        self.since = None;
        if h.options & ACK != 0 || end == self.len {
            Ok(Some(self.acknowledgement()))
        } else {
            Ok(None)
        }
    }
}

/// Memory for one transfer.
pub(crate) trait Buffer: core::ops::DerefMut<Target = [u8]> + Sized {
    /// No memory, length 0.
    fn empty() -> Self;
    /// `len` zero bytes; `None` without memory.
    fn zeroed(len: usize) -> Option<Self>;
}

#[cfg(test)]
impl Buffer for std::vec::Vec<u8> {
    fn empty() -> Self {
        Self::new()
    }
    fn zeroed(len: usize) -> Option<Self> {
        Some(std::vec![0; len])
    }
}

impl<B: Buffer> ChunkReceiver<B> {
    /// A receiver that acknowledges transfers but keeps no bytes;
    /// `client_id` must be a valid client id.
    fn counting(client_id: u8) -> Self {
        Self {
            client_id,
            data: B::empty(),
            active: false,
            len: 0,
            received: 0,
            command: 0,
            options: 0,
            sequence: 0,
            asked: false,
            repeats: 0,
            since: None,
        }
    }
}

/// What the GIP layer needs from the transport that carries it, per client.
/// Another transport (a cable) would bring its own.
pub(crate) trait Transport {
    type Error;
    /// Send one GIP frame to the client.
    fn send(&mut self, frame: &[u8]) -> Result<(), Self::Error>;
    /// Install the client's link key, after the frames sent before.
    fn install_key(&mut self, key: &SessionKey) -> Result<(), Self::Error>;
    /// Whether the frame being received came protected. Once the link is,
    /// packets of accessories in others are dropped.
    fn frame_protected(&self) -> bool {
        false
    }
}

/// What the GIP layer tells the drivers above it, per client. The defaults
/// ignore everything. What depends on the kind of device is in its
/// [`GipDriver`](crate::gamepad::GipDriver).
pub(crate) trait Events {
    /// The identify reply is complete; `id` is from the announce. Returns
    /// a command to send between POWER and LED, if the device needs one.
    fn identified(&mut self, _id: DeviceId, _identify: &[u8]) -> Option<Request> {
        None
    }
    /// Input can start. Mad Catz instruments have no link key, nor has a
    /// gamepad whose authentication failed. Once per session.
    fn ready(&mut self) {}
    /// After `ready`: what an arcade stick or wheel has is known now, so its
    /// input device can be created. Once more if a stick answers late.
    fn controls(&mut self, _pad: Gamepad) {}
    /// A STATUS message of the controller (battery), also before `ready`.
    fn status(&mut self, _payload: &[u8]) {}
    /// The controller's serial number (12 to 32 printable ASCII
    /// characters), or `None` if it has none to give. Once per session;
    /// again if it was used without authentication and that succeeds late.
    /// It identifies the controller: never log it.
    fn serial(&mut self, _serial: Option<&[u8]>) {}
    /// An input message of a ready controller: an input report
    /// (0x20), an Elite raw report (0x0c) or a virtual key (0x07).
    fn input(&mut self, _command: u8, _payload: &[u8]) {}

    /// An accessory plugged into the controller (GIP client id `client`, 1
    /// to 15) identified itself; `id` is from its announce, if that could
    /// be read, and `headset` tells whether it is the headset used from now
    /// on. Returns whether the driver wants it powered on (a headset has
    /// steps of its own).
    fn accessory(
        &mut self,
        _client: u8,
        _id: Option<DeviceId>,
        _identify: &[u8],
        _headset: bool,
    ) -> bool {
        false
    }
    /// A wanted one is about to be powered on: the controller is
    /// authenticated and its link protected.
    fn accessory_start(&mut self, _client: u8) -> Start {
        Start::Never
    }
    /// It announced itself again or could not be powered on: nothing it
    /// reported counts any more. [`Events::accessory_start`] follows.
    fn accessory_stopped(&mut self, _client: u8) {}
    /// A HID report (0x0b) or virtual key (0x07) of one that is on. This is
    /// what somebody types: never log it.
    fn accessory_input(&mut self, _client: u8, _command: u8, _payload: &[u8]) {}
    /// It was unplugged or replaced, or the controller starts over. Not
    /// called when the whole [`Client`] goes: its accessories go with it.
    fn accessory_gone(&mut self, _client: u8) {}

    // A headset, plugged into the controller or the device itself.

    /// Samples may go both ways from now on, until [`Events::headset_off`].
    fn headset_on(&mut self, _headset: &Headset) {}
    fn headset_off(&mut self) {}
    /// Its volume, at each change.
    fn headset_volume(&mut self, _volume: Volume) {}
    /// What its microphone recorded.
    fn headset_samples(&mut self, _samples: &[u8]) {}
}

/// A client's place between the two: one value that is both.
pub(crate) trait Link: Transport + Events {}
impl<T: Transport + Events> Link for T {}

/// The driver's answer to [`Events::accessory_start`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Start {
    Now,
    /// Not yet: asked again when the accessory sends something or at the
    /// controller's next keep-alive.
    Later,
    Never,
}

/// Who a device claims to be (xone `gip_init_input`): vendor and product
/// from the announce, version = firmware major << 8 | minor.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct DeviceId {
    pub(crate) vendor: u16,
    pub(crate) product: u16,
    pub(crate) version: u16,
}

/// What a device says of itself in its announce (xone `gip_pkt_announce`,
/// without the radio address).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Announce {
    pub(crate) vendor: u16,
    pub(crate) product: u16,
    /// Major, minor, build and revision.
    pub(crate) firmware: [u16; 4],
    pub(crate) hardware: [u16; 4],
}

impl Announce {
    /// xone `gip_pkt_announce`: address, unknown, vendor, product, firmware
    /// and hardware versions as little-endian 16-bit words.
    fn parse(payload: &[u8]) -> Option<Self> {
        let p = payload.get(..28)?;
        let w = |i: usize| u16::from_le_bytes([p[i], p[i + 1]]);
        Some(Self {
            vendor: w(8),
            product: w(10),
            firmware: [w(12), w(14), w(16), w(18)],
            hardware: [w(20), w(22), w(24), w(26)],
        })
    }

    pub(crate) fn id(&self) -> DeviceId {
        DeviceId {
            vendor: self.vendor,
            product: self.product,
            // Major and minor fit a byte each on every controller seen.
            version: (self.firmware[0] << 8) | (self.firmware[1] & 0xff),
        }
    }
}

/// A command for the controller (client id 0) on the data sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Request {
    pub(crate) command: u8,
    /// Options without the client id.
    pub(crate) options: u8,
    pub(crate) payload: &'static [u8],
}

/// Progress of the host steps for one client.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub(crate) enum Stage {
    New,
    IdentifyRequested,
    Identified,
    PowerAndLedSent,
    AuthStarted,
    AuthFailed,
    /// In use without a session key: a Mad Catz instrument, or a gamepad
    /// whose authentication failed. Input, and a gamepad's motors and Guide
    /// light; nothing that needs a protected link.
    Unauthenticated,
    Authenticated,
}

/// Steps worth a log line. Nothing in them identifies the controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Note {
    Announce(Announce),
    IdentifyRequested,
    /// An announce with no chunk since the previous one: the identify
    /// transfer stalled and is requested again.
    IdentifyStalled,
    IdentifyComplete(usize),
    PowerAndLed,
    /// An announce after identify: the controller restarted its session.
    Restarted,
    /// An announce after authentication, ignored (noted once).
    AnnounceIgnored,
    AuthStarted(u8),
    AuthStalled,
    AuthFailed(AuthError),
    AuthGivenUp,
    /// The same, but it is a gamepad and used without.
    AuthDoneWithout,
    /// A headset plays without authentication: its microphone stays off.
    HeadsetWithout,
    /// Authentication is off (the crypto self-test failed).
    AuthDisabled,
    KeyInstalled,
    /// The serial number was asked for, the how many-th time.
    SerialRequested(u8),
    /// It came, this long.
    SerialKnown(usize),
    /// The controller gave none.
    SerialNone(NoSerial),
    /// An arcade stick or wheel does not say what it has.
    SetupSilent,
    /// It did.
    SetupKnown,
    /// An accessory was asked to identify itself.
    AccessoryAsked(u8),
    /// No memory for an accessory's identify reply.
    AccessoryNoMemory(u8),
    /// The headset stays without sound, and why.
    HeadsetFailed(&'static str),
    Parse(ParseError),
    Chunk(ChunkError),
}

/// Why a controller has no serial number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NoSerial {
    NoAnswer,
    NotReady,
    /// Refused with this status.
    Refused(u8),
    /// Too short, too long or not printable.
    Invalid,
}

/// Progress of the serial number request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SerialStep {
    /// Not asked yet; it waits for the protected link.
    Wait,
    Asked {
        attempts: u8,
        /// A keep-alive passed since: the next one asks again.
        keepalive: bool,
        not_ready: bool,
    },
    Done,
}

/// Counters for the log.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Stats {
    pub(crate) frames: u32,
    pub(crate) packets: u32,
    pub(crate) acks_sent: u32,
    pub(crate) status: u32,
    pub(crate) keepalives: u32,
    /// Input reports, raw reports and virtual keys.
    pub(crate) input: u32,
    /// Packets of other GIP client ids (accessories).
    pub(crate) accessory: u32,
    pub(crate) errors: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Power {
    Unwanted,
    Wanted,
    On,
}

/// The headset in use, if any: an accessory or the device itself. A second
/// one is not used.
#[derive(Default)]
struct HeadsetSlot(Option<Headset>);

impl HeadsetSlot {
    fn of(&mut self, client: u8) -> Option<&mut Headset> {
        self.0.as_mut().filter(|h| h.client() == client)
    }

    /// One identified itself. Returns whether it is the one in use now.
    fn found(&mut self, client: u8, device: Option<DeviceId>, identify: &[u8]) -> bool {
        if self.0.is_some() || DeviceClass::of_accessory(identify) != DeviceClass::Headset {
            return false;
        }
        self.0 = Some(Headset::new(client, device.unwrap_or_default(), identify));
        true
    }

    /// An internal message; returns whether it was the headset's.
    fn message<L: Link>(&mut self, client: u8, cmd: u8, data: &[u8], link: &mut L) -> bool {
        let Some(headset) = self.of(client) else {
            return false;
        };
        match cmd {
            command::AUDIO_CONTROL => headset.control(data),
            command::AUDIO_SAMPLES => {
                headset.heard();
                // Without a key its microphone is off, whatever it sends.
                if headset.state() == headset::State::Running && headset.microphone() {
                    if let Some(samples) = samples(data).filter(|s| !s.is_empty()) {
                        link.headset_samples(samples);
                    }
                }
            }
            _ => return false,
        }
        true
    }

    /// It announced itself again and may have restarted.
    fn restart<L: Link>(&mut self, client: u8, link: &mut L) {
        if let Some(headset) = self.of(client) {
            if headset.state() == headset::State::Running {
                link.headset_off();
            }
            headset.restart();
        }
    }

    /// It is gone.
    fn drop<L: Link>(&mut self, client: u8, link: &mut L) {
        self.restart(client, link);
        if self.of(client).is_some() {
            self.0 = None;
        }
    }
}

/// Whether an identify request went out less than [`ANNOUNCE_WAIT_MS`] ago. An
/// announce then repeats the one before it: the LucidSound LS35X announces
/// itself twice within a few ms, and a second request makes it start over and
/// leave after 2 s (xone). A later one can mean that the request was lost.
#[derive(Default)]
struct JustAsked {
    recent: bool,
    /// Since when; `None` until [`JustAsked::poll`] looks.
    since: Option<u64>,
}

impl JustAsked {
    fn now() -> Self {
        Self {
            recent: true,
            since: None,
        }
    }

    fn is_recent(&self) -> bool {
        self.recent
    }

    /// Returns after how many ms to call it again.
    fn poll(&mut self, now: u64) -> Option<u64> {
        if !self.recent {
            return None;
        }
        let due = *self.since.get_or_insert(now) + ANNOUNCE_WAIT_MS;
        self.recent = now < due;
        self.recent.then(|| due - now)
    }
}

/// An accessory plugged into the controller (headset, Chatpad): it has its
/// own GIP client id behind the controller's radio link and shares the
/// controller's data sequence, as in xone. Announce, identify request,
/// identify reply: attached; a STATUS without the connected flag: gone.
/// One the driver wants is powered on once the controller is authenticated
/// and its link protected.
struct Accessory<B> {
    /// Only an announce makes it known; until then its packets are only
    /// acknowledged.
    announced: bool,
    device: Option<DeviceId>,
    /// Its identify reply arrived and the driver knows it.
    attached: bool,
    power: Power,
    /// Has memory only from the announce to the identify reply.
    chunks: ChunkReceiver<B>,
    /// As for the controller.
    chunk_since_announce: bool,
    chunk_progress: Option<Ack>,
    asked: JustAsked,
}

impl<B: Buffer> Accessory<B> {
    /// `client` must be a valid client id.
    fn new(client: u8) -> Self {
        Self {
            announced: false,
            device: None,
            attached: false,
            power: Power::Unwanted,
            chunks: ChunkReceiver::counting(client),
            chunk_since_announce: false,
            chunk_progress: None,
            asked: JustAsked::default(),
        }
    }

    /// Returns whether to ask it to identify itself.
    fn announce<L: Link>(
        &mut self,
        payload: &[u8],
        headset: &mut HeadsetSlot,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> bool {
        let device = Announce::parse(payload).map(|a| a.id());
        if self.asked.is_recent() && self.announced && self.device == device {
            return false;
        }
        if self.announced
            && !self.attached
            && self.chunks.is_active()
            && core::mem::take(&mut self.chunk_since_announce)
        {
            // The identify reply is still arriving.
            return false;
        }
        // The same one again stays attached and is asked again, as in xone
        // (which ignores the reply). Otherwise it is new or another
        // one, or its identify reply was lost.
        if self.attached && self.device == device {
            if self.power == Power::On {
                // It may have restarted: no key stays down.
                self.power = Power::Wanted;
                link.accessory_stopped(self.chunks.client_id);
            }
            headset.restart(self.chunks.client_id, link);
            return true;
        }
        self.detach(headset, link);
        self.announced = true;
        self.device = device;
        match B::zeroed(ACCESSORY_IDENTIFY) {
            Some(memory) => self.chunks.data = memory,
            None => note(Note::AccessoryNoMemory(self.chunks.client_id)),
        }
        true
    }

    /// A complete message (chunked or not) other than an announce.
    fn message<L: Link>(
        &mut self,
        h: Header,
        data: &[u8],
        headset: &mut HeadsetSlot,
        link: &mut L,
    ) {
        if !self.announced || h.options & option::INTERNAL == 0 {
            return;
        }
        match h.command {
            command::IDENTIFY if !self.attached => {
                self.attached = true;
                self.chunks = ChunkReceiver::counting(h.client_id());
                let found = headset.found(h.client_id(), self.device, data);
                if link.accessory(h.client_id(), self.device, data, found) {
                    self.power = Power::Wanted;
                }
            }
            command::STATUS if data.len() >= 4 && data[0] & STATUS_CONNECTED == 0 => {
                self.detach(headset, link);
            }
            command::AUDIO_CONTROL | command::AUDIO_SAMPLES => {
                headset.message(h.client_id(), h.command, data, link);
            }
            // Empty also if it came in chunks: those are not kept.
            command::HID_REPORT | command::VIRTUAL_KEY
                if self.power == Power::On && !data.is_empty() =>
            {
                link.accessory_input(h.client_id(), h.command, data);
            }
            _ => {}
        }
    }

    /// Forget it; the driver hears of it only if it was attached.
    fn detach<L: Link>(&mut self, headset: &mut HeadsetSlot, link: &mut L) {
        let client = self.chunks.client_id;
        headset.drop(client, link);
        let attached = self.attached;
        *self = Self::new(client);
        if attached {
            link.accessory_gone(client);
        }
    }
}

/// The host side of one controller: chunk buffer `B` (its length is the
/// largest transfer accepted from the controller) and the crypto instance
/// `C` for its authentication.
pub(crate) struct Client<B, C> {
    chunks: ChunkReceiver<B>,
    /// A chunk arrived since the last announce; without one, an announce
    /// means the identify transfer stalled.
    chunk_since_announce: bool,
    /// The last chunk acknowledgement: only a chunk that changes it counts
    /// as progress (a resent first chunk does not).
    chunk_progress: Option<Ack>,
    asked: JustAsked,
    /// GIP client ids 1 to 15.
    accessories: [Accessory<B>; MAX_CLIENT_IDS as usize - 1],
    host: Host<C>,
}

/// The last steps of a successful exchange: the "complete" message (until
/// it was sent) and the link key to install after it.
struct Finish {
    message: Option<HostMessage>,
    key: SessionKey,
    /// Failed tries, at most [`AUTH_ATTEMPTS`].
    failures: u8,
}

/// Everything of a [`Client`] but its chunk receiver (so a reassembled
/// message can be handled while the receiver holds it).
struct Host<C> {
    sequence: u8,
    /// AUTH packets use their own sequence counter on Windows (USB capture:
    /// 1..10 after LED 3), and so here; xone uses the shared data sequence.
    auth_sequence: u8,
    stage: Stage,
    auth: Option<AuthSession>,
    /// A host AUTH message longer than one packet (the 82-byte public key).
    auth_sender: Option<ChunkSender>,
    /// Sequence of the last controller AUTH message handled: a repeat (our
    /// ACK was lost) is acknowledged again but not processed twice.
    last_controller_auth: Option<u8>,
    /// Stall detection without timers: AUTH messages handled so far and
    /// the count seen at the previous keep-alive (~1 s apart).
    auth_progress: u32,
    auth_progress_at_keepalive: Option<u32>,
    auth_attempts: u8,
    auth_allowed: bool,
    auth_disabled_noted: bool,
    announce_ignored_noted: bool,
    /// The end of a successful exchange that has not reached the receiver
    /// yet (a send failed): retried at the next keep-alive.
    finish: Option<Finish>,
    /// The last attempt failed; stays set if that one succeeds late.
    gave_up: bool,
    /// Tests: every exchange fails.
    auth_must_fail: bool,
    /// What [`Client::auth_step`] saw last, and since when.
    auth_seen: Option<((Stage, u8, u32), u64)>,
    /// Sent with POWER and LED (asked for by the driver at identify).
    extra: Option<Request>,
    /// It has a gamepad's motors and Guide light.
    gamepad: bool,
    /// Its identify reply says so, not just nothing else.
    named_gamepad: bool,
    instrument: Option<Instrument>,
    /// An arcade stick or wheel until it said what it has.
    setup: Option<Setup>,
    /// Set when an authentication exchange starts or ends early: the
    /// client clears its chunk receiver.
    restart_chunks: bool,
    announce: Option<Announce>,
    serial: SerialStep,
    headset: HeadsetSlot,
    /// The transport protects the link.
    protected: bool,
    crypto: C,
    stats: Stats,
}

impl<B: Buffer, C: Crypto> Client<B, C> {
    /// A new client. `auth_allowed` is false when the crypto self-test
    /// failed: the client then stops before authentication.
    pub(crate) fn new(buffer: B, crypto: C, auth_allowed: bool) -> Result<Self, ChunkError> {
        Ok(Self {
            chunks: ChunkReceiver::new(CONTROLLER, buffer)?,
            chunk_since_announce: false,
            chunk_progress: None,
            asked: JustAsked::default(),
            // Ids 1..15, all valid.
            accessories: core::array::from_fn(|i| Accessory::new(i as u8 + 1)),
            host: Host {
                sequence: 0,
                auth_sequence: 0,
                stage: Stage::New,
                auth: None,
                auth_sender: None,
                last_controller_auth: None,
                auth_progress: 0,
                auth_progress_at_keepalive: None,
                auth_attempts: 0,
                auth_allowed,
                auth_disabled_noted: false,
                announce_ignored_noted: false,
                finish: None,
                gave_up: false,
                auth_must_fail: false,
                auth_seen: None,
                extra: None,
                gamepad: false,
                named_gamepad: false,
                instrument: None,
                setup: None,
                restart_chunks: false,
                announce: None,
                serial: SerialStep::Wait,
                headset: HeadsetSlot::default(),
                protected: false,
                crypto,
                stats: Stats::default(),
            },
        })
    }

    pub(crate) fn stage(&self) -> Stage {
        self.host.stage
    }

    /// Once there was one.
    pub(crate) fn announced(&self) -> Option<Announce> {
        self.host.announce
    }

    /// Tests: let every authentication fail, as with a controller that
    /// cannot do it.
    pub(crate) fn set_auth_must_fail(&mut self, fail: bool) {
        self.host.auth_must_fail = fail;
    }

    /// Tests: as if the last identify requests were long ago.
    #[cfg(test)]
    pub(crate) fn later(&mut self) {
        self.asked = JustAsked::default();
        for accessory in &mut self.accessories {
            accessory.asked = JustAsked::default();
        }
    }

    /// Authentication was given up in this session.
    pub(crate) fn given_up(&self) -> bool {
        self.host.gave_up || self.host.auth_disabled_noted
    }

    pub(crate) fn stats(&self) -> Stats {
        self.host.stats
    }

    /// Send a command (`options` without the client id) to an
    /// authenticated controller, or a gamepad used without, on the data
    /// sequence, as xone sends rumble. `Ok(false)`: neither, nothing sent.
    pub(crate) fn send_command<L: Link>(
        &mut self,
        link: &mut L,
        cmd: u8,
        options: u8,
        payload: &[u8],
    ) -> Result<bool, L::Error> {
        match self.host.stage {
            Stage::Authenticated => {}
            Stage::Unauthenticated if self.host.gamepad => {}
            _ => return Ok(false),
        }
        self.host.command(link, cmd, options, payload)?;
        Ok(true)
    }

    /// The transport protects the link from now on: ask for the serial
    /// number, as Windows does about then (USB capture). Repeated at the
    /// keep-alive.
    pub(crate) fn link_protected<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        // Seen before the key was installed here: the keep-alive asks then.
        self.host.protected = true;
        let asked =
            if self.host.stage != Stage::Authenticated || self.host.serial != SerialStep::Wait {
                Ok(())
            } else {
                self.host.request_serial(link, note, 1, false)
            };
        // Repeated at its reports and keep-alives, not by a second notice.
        let setup = if self.host.setup.as_ref().is_some_and(Setup::asked) {
            Ok(())
        } else {
            self.host.request_setup(link, note)
        };
        asked.and(setup).and(self.start_accessories(link))
    }

    /// Power on the accessories the driver wants. Unlike in xone only on a
    /// protected link: a keyboard is one of them.
    fn start_accessories<L: Link>(&mut self, link: &mut L) -> Result<(), L::Error> {
        if self.host.stage != Stage::Authenticated || !self.host.protected {
            return Ok(());
        }
        let mut result = Ok(());
        for accessory in &mut self.accessories {
            if accessory.power != Power::Wanted {
                continue;
            }
            let client = accessory.chunks.client_id;
            match link.accessory_start(client) {
                Start::Now => {}
                Start::Later => continue,
                Start::Never => {
                    accessory.power = Power::Unwanted;
                    continue;
                }
            }
            let options = client | option::INTERNAL;
            let sent = self
                .host
                .command(link, command::POWER, options, &[POWER_ON]);
            match sent {
                Ok(()) => accessory.power = Power::On,
                Err(_) => link.accessory_stopped(client),
            }
            result = result.and(sent);
        }
        result
    }

    /// The driver may start a Chatpad now that had to wait.
    pub(crate) fn accessories_allowed<L: Link>(&mut self, link: &mut L) -> Result<(), L::Error> {
        self.start_accessories(link)
    }

    /// Those that are on may not be any more: nothing they send counts until
    /// they are started again. They are not told.
    pub(crate) fn stop_accessories<L: Link>(&mut self, link: &mut L) {
        for accessory in &mut self.accessories {
            if accessory.power == Power::On {
                accessory.power = Power::Wanted;
                link.accessory_stopped(accessory.chunks.client_id);
            }
        }
    }

    /// The output channels of its headset, if that takes part of the
    /// receiver's room.
    pub(crate) fn headset_channels(&self) -> Option<u32> {
        self.host.headset.0.as_ref().and_then(Headset::busy)
    }

    /// It, once it runs.
    pub(crate) fn running_headset(&self) -> Option<&Headset> {
        let headset = self.host.headset.0.as_ref();
        headset.filter(|h| h.state() == headset::State::Running)
    }

    pub(crate) fn has_headset(&self) -> bool {
        self.host.headset.0.is_some()
    }

    /// A program wants the headset's volume changed;
    /// [`Client::headset_step`] follows.
    pub(crate) fn headset_want(&mut self, want: Want) {
        if let Some(headset) = self.host.headset.0.as_mut() {
            headset.want(want);
        }
    }

    /// Start the headset or set its volume: the steps that are due at `now`
    /// (ms). Returns after how many ms to call it again; also after every
    /// frame and whenever the link or `room` changes. Does nothing without
    /// a headset.
    pub(crate) fn headset_step<L: Link>(
        &mut self,
        room: Room,
        now: u64,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Option<u64> {
        let host = &mut self.host;
        let secure = host.protected && host.stage == Stage::Authenticated;
        // Not before its last exchange is over: until then it can become an
        // ordinary one.
        let without =
            host.stage == Stage::Unauthenticated && host.auth.is_none() && host.finish.is_none();
        let wait = loop {
            let headset = host.headset.0.as_mut()?;
            let client = headset.client();
            let own = client == CONTROLLER;
            let allowed = Allowed {
                start: own || secure,
                sound: secure || own && without,
                microphone: secure,
                room,
            };
            match headset.step(allowed, now) {
                Action::Send(m) => {
                    // One that fails is repeated like one not answered.
                    let options = client | option::INTERNAL;
                    let _ = host.command(link, m.command, options, m.payload());
                }
                Action::On => {
                    if !headset.microphone() {
                        note(Note::HeadsetWithout);
                    }
                    link.headset_on(headset);
                }
                Action::GiveUp => {
                    note(Note::HeadsetFailed(headset.failure()));
                    if own && host.stage == Stage::Identified {
                        // The device itself is still authenticated. Tried
                        // again at the keep-alive.
                        let _ = host.power_and_led(link, note);
                    }
                    return None;
                }
                Action::Wait(wait) => {
                    if let Some(volume) = headset.take_changed() {
                        link.headset_volume(volume);
                    }
                    break wait;
                }
            }
        };
        let auth = host.headset_auth(now, link, note);
        self.drop_chunks();
        [wait, auth].into_iter().flatten().min()
    }

    /// Acknowledge again what the controller or an accessory stopped sending in
    /// the middle of ([`ChunkReceiver::again`]). Returns after how many ms to
    /// call it again; also after every frame.
    pub(crate) fn chunk_step<L: Link>(&mut self, now: u64, link: &mut L) -> Option<u64> {
        let host = &mut self.host;
        let mut wait = self.asked.poll(now);
        let mut look = |(ack, next): (Option<Ack>, Option<u64>)| {
            if let Some(ack) = ack {
                // One that fails counts, too.
                let _ = host.send_ack(ack, link);
            }
            wait = [wait, next].into_iter().flatten().min();
        };
        look(self.chunks.again(now));
        for accessory in &mut self.accessories {
            look(accessory.chunks.again(now));
            look((None, accessory.asked.poll(now)));
        }
        wait
    }

    /// An authentication that has not moved for [`AUTH_WAIT_MS`]:
    /// start it, start it again or give it up, as at a keep-alive. Not every
    /// controller sends those. Returns after how many ms to call it again;
    /// also after every frame.
    pub(crate) fn auth_step<L: Link>(
        &mut self,
        now: u64,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Option<u64> {
        let host = &mut self.host;
        let waits = match host.stage {
            Stage::PowerAndLedSent | Stage::AuthStarted | Stage::AuthFailed => !host.gave_up,
            // The last exchange may still end well.
            Stage::Unauthenticated => host.auth.is_some() || host.finish.is_some(),
            _ => false,
        };
        if !waits || !host.auth_allowed {
            host.auth_seen = None;
            return None;
        }
        let seen = (host.stage, host.auth_attempts, host.auth_progress);
        let since = match host.auth_seen {
            Some((before, since)) if before == seen => since,
            _ => now,
        };
        host.auth_seen = Some((seen, since));
        let due = since + AUTH_WAIT_MS;
        if now < due {
            return Some(due - now);
        }
        host.auth_seen = None;
        // What could not be sent is tried again the next time.
        let _ = match host.stage {
            Stage::PowerAndLedSent => host.start_auth(link, note),
            Stage::Unauthenticated => {
                // Too late now: whoever answers this is not the controller.
                host.auth = None;
                host.auth_sender = None;
                host.finish = None;
                host.restart_chunks = true;
                Ok(())
            }
            _ => host.continue_auth(link, note),
        };
        self.drop_chunks();
        Some(1)
    }

    /// Tell the controller to turn itself off, at any stage.
    pub(crate) fn power_off<L: Link>(&mut self, link: &mut L) -> Result<(), L::Error> {
        self.host.internal(link, command::POWER, &[POWER_OFF])
    }

    /// Start over after a controller restart; the data sequence continues.
    fn reset(&mut self) {
        let h = &mut self.host;
        h.stage = Stage::New;
        h.auth = None;
        h.auth_sender = None;
        h.finish = None;
        h.last_controller_auth = None;
        h.announce_ignored_noted = false;
        h.auth_progress = 0;
        h.auth_progress_at_keepalive = None;
        h.auth_attempts = 0;
        h.gave_up = false;
        h.auth_seen = None;
        h.gamepad = false;
        h.auth_sequence = 0;
        h.announce = None;
        h.serial = SerialStep::Wait;
        h.extra = None;
        h.instrument = None;
        h.setup = None;
        self.chunks.clear();
        self.chunk_since_announce = false;
        self.chunk_progress = None;
        self.asked = JustAsked::default();
    }

    /// Handle one frame from the controller: acknowledge what asks for it,
    /// reassemble chunks and take the host steps. A failed send does not
    /// skip the frame's other packets; the first error is returned.
    pub(crate) fn receive<L: Link>(
        &mut self,
        frame: &[u8],
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        let stats = &mut self.host.stats;
        stats.frames = stats.frames.wrapping_add(1);
        let mut first_error = None;
        for packet in packets(frame) {
            let packet = match packet {
                Ok(packet) => packet,
                Err(e) => {
                    self.host.stats.errors = self.host.stats.errors.wrapping_add(1);
                    note(Note::Parse(e));
                    break;
                }
            };
            self.host.stats.packets = self.host.stats.packets.wrapping_add(1);
            let result = self.packet(packet, link, note);
            self.drop_chunks();
            if let Err(e) = result {
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// After a new authentication exchange began (or none is left): drop a
    /// half-received transfer of the previous one, also when a send failed.
    fn drop_chunks(&mut self) {
        if core::mem::take(&mut self.host.restart_chunks) {
            self.chunks.clear();
            self.chunk_progress = None;
        }
    }

    fn packet<L: Link>(
        &mut self,
        packet: Packet<'_>,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        let h = packet.header;
        let chunked = h.options & option::CHUNK != 0;
        // Anybody can send in the clear in the controller's name. Its own
        // frames are all encrypted once it asked for that (on hardware).
        if self.host.protected && !link.frame_protected() {
            return Ok(());
        }
        if h.client_id() != CONTROLLER {
            self.host.stats.accessory = self.host.stats.accessory.wrapping_add(1);
            let handled = self.accessory(packet, link, note);
            return handled.and(self.start_accessories(link));
        }
        if chunked {
            return self.chunk(packet, link, note);
        }
        // A failed ACK does not stop the packet from being handled.
        let acked = if h.options & option::ACKNOWLEDGE != 0 {
            self.host.single_ack(h, link)
        } else {
            Ok(())
        };
        let internal = h.options & option::INTERNAL != 0;
        let handled = match h.command {
            command::ACKNOWLEDGE => self.host.controller_ack(packet, link, note),
            // xone handles announces only with the INTERNAL bit and the
            // full payload.
            command::ANNOUNCE if internal => match Announce::parse(packet.payload) {
                Some(a) => self.announce(a, link, note),
                None => {
                    self.host.stats.errors = self.host.stats.errors.wrapping_add(1);
                    note(Note::Parse(ParseError::Truncated));
                    Ok(())
                }
            },
            _ => self.host.message(h, packet.payload, link, note),
        };
        let started = if internal && h.command == command::KEEPALIVE {
            self.start_accessories(link)
        } else {
            Ok(())
        };
        acked.and(handled).and(started)
    }

    /// One packet of an accessory. Nothing in it reaches the controller's
    /// own state.
    fn accessory<L: Link>(
        &mut self,
        packet: Packet<'_>,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        let h = packet.header;
        let Some(accessory) = usize::from(h.client_id())
            .checked_sub(1)
            .and_then(|i| self.accessories.get_mut(i))
        else {
            return Ok(());
        };
        if h.options & option::CHUNK != 0 {
            return match accessory.chunks.accept(packet) {
                Ok(ReceiveEvent::Acknowledge(ack)) => {
                    if accessory.chunk_progress != Some(ack) {
                        accessory.chunk_progress = Some(ack);
                        accessory.chunk_since_announce = true;
                    }
                    self.host.send_ack(ack, link)
                }
                Ok(ReceiveEvent::Complete(_)) => {
                    // Out of the receiver, so that its memory goes after
                    // this message.
                    let empty = ChunkReceiver::counting(h.client_id());
                    let done = core::mem::replace(&mut accessory.chunks, empty);
                    // Without memory for the identify reply its next
                    // announce asks for it again.
                    if done.stores() || h.command != command::IDENTIFY {
                        accessory.message(h, done.completed(), &mut self.host.headset, link);
                    }
                    if accessory.announced && !accessory.attached {
                        // Another message than the identify reply.
                        accessory.chunks = done;
                    }
                    Ok(())
                }
                Ok(ReceiveEvent::Pending) => {
                    accessory.chunk_since_announce |= !accessory.chunks.is_behind();
                    Ok(())
                }
                Err(e) => {
                    self.host.stats.errors = self.host.stats.errors.wrapping_add(1);
                    note(Note::Chunk(e));
                    Ok(())
                }
            };
        }
        // As for the controller: a failed ACK does not stop the packet.
        let acked = if h.options & option::ACKNOWLEDGE != 0 {
            self.host.single_ack(h, link)
        } else {
            Ok(())
        };
        if h.command == command::ANNOUNCE && h.options & option::INTERNAL != 0 {
            let asked = if accessory.announce(packet.payload, &mut self.host.headset, link, note) {
                let options = h.client_id() | option::INTERNAL;
                let sent = self.host.command(link, command::IDENTIFY, options, &[]);
                if sent.is_ok() {
                    accessory.asked = JustAsked::now();
                    note(Note::AccessoryAsked(h.client_id()));
                }
                sent
            } else {
                Ok(())
            };
            return acked.and(asked);
        }
        accessory.message(h, packet.payload, &mut self.host.headset, link);
        acked
    }

    /// One chunk from the controller; a completed transfer is handled as a
    /// message.
    fn chunk<L: Link>(
        &mut self,
        packet: Packet<'_>,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        let h = packet.header;
        match self.chunks.accept(packet) {
            Ok(ReceiveEvent::Acknowledge(ack)) => {
                if self.chunk_progress != Some(ack) {
                    self.chunk_progress = Some(ack);
                    self.chunk_since_announce = true;
                    self.host.chunk_progress(h);
                }
                self.host.send_ack(ack, link)
            }
            Ok(ReceiveEvent::Complete(data)) => {
                self.chunk_since_announce = true;
                self.host.message(h, data, link, note)
            }
            Ok(ReceiveEvent::Pending) => {
                // One that was not kept is no progress.
                if !self.chunks.is_behind() {
                    self.chunk_since_announce = true;
                    self.host.chunk_progress(h);
                }
                Ok(())
            }
            Err(e) => {
                self.host.stats.errors = self.host.stats.errors.wrapping_add(1);
                note(Note::Chunk(e));
                Ok(())
            }
        }
    }

    fn announce<L: Link>(
        &mut self,
        announce: Announce,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        if self.host.stage < Stage::Unauthenticated && self.asked.is_recent() {
            return Ok(());
        }
        // xone requests identification on every announce. Not while a
        // reply is being reassembled and still moving: a second request
        // would restart it. An announce with no chunk since the previous
        // one means the transfer stalled (seen on hardware: stuck at
        // 122/275 for 100 s): start over.
        let transferring = self.chunks.is_active() && self.host.stage < Stage::Identified;
        let stalled = transferring && !self.chunk_since_announce;
        if transferring && !stalled {
            self.chunk_since_announce = false;
            return Ok(());
        }
        if matches!(
            self.host.stage,
            Stage::Authenticated | Stage::Unauthenticated
        ) {
            // Never replace a live input device on a repeated announce.
            // For authenticated controllers the receiver holds the key and
            // frames are protected: starting over in the clear
            // would not reach it. xone ignores every announce after the
            // first; a controller that really restarts associates again,
            // which gives a new client.
            if !self.host.announce_ignored_noted {
                self.host.announce_ignored_noted = true;
                note(Note::AnnounceIgnored);
            }
            return Ok(());
        }
        if stalled {
            self.reset();
            note(Note::IdentifyStalled);
        }
        if self.host.stage >= Stage::Identified {
            // Also during a chunked transfer: the controller restarted.
            self.reset();
            note(Note::Restarted);
            // They announce themselves again too.
            for accessory in &mut self.accessories {
                accessory.detach(&mut self.host.headset, link);
            }
            self.host.headset.drop(CONTROLLER, link);
        }
        self.host.announce = Some(announce);
        note(Note::Announce(announce));
        self.host.internal(link, command::IDENTIFY, &[])?;
        self.asked = JustAsked::now();
        self.host.stage = Stage::IdentifyRequested;
        note(Note::IdentifyRequested);
        Ok(())
    }
}

impl<C: Crypto> Host<C> {
    /// xone: the data sequence, never zero.
    fn next_sequence(&mut self) -> u8 {
        self.sequence = self.sequence.wrapping_add(1).max(1);
        self.sequence
    }

    fn next_auth_sequence(&mut self) -> u8 {
        self.auth_sequence = self.auth_sequence.wrapping_add(1).max(1);
        self.auth_sequence
    }

    fn send<L: Link>(&mut self, link: &mut L, h: Header, payload: &[u8]) -> Result<(), L::Error> {
        let mut out = [0u8; MAX_FRAME_OUT];
        // Every header and payload built here fits MAX_FRAME_OUT.
        if let Ok(n) = encode(h, payload, &mut out) {
            link.send(&out[..n])?;
        }
        Ok(())
    }

    /// xone `gip_acknowledge_pkt` for a packet that is not chunked.
    fn single_ack<L: Link>(&mut self, h: Header, link: &mut L) -> Result<(), L::Error> {
        let ack = Ack {
            command: h.command,
            client_id: h.client_id(),
            sequence: h.sequence,
            // At most MAX_AUDIO_PAYLOAD.
            length: h.length as u16,
            remaining: 0,
        };
        self.send_ack(ack, link)
    }

    fn send_ack<L: Link>(&mut self, ack: Ack, link: &mut L) -> Result<(), L::Error> {
        let mut out = [0u8; 16];
        if let Ok(n) = ack.encode(&mut out) {
            link.send(&out[..n])?;
            self.stats.acks_sent = self.stats.acks_sent.wrapping_add(1);
        }
        Ok(())
    }

    fn internal<L: Link>(&mut self, link: &mut L, cmd: u8, payload: &[u8]) -> Result<(), L::Error> {
        self.command(link, cmd, option::INTERNAL, payload)
    }

    /// One packet on the data sequence, to the controller unless `options`
    /// has the client id of an accessory. `payload` is at most
    /// [`MAX_SEND_PAYLOAD`] bytes (longer ones are not sent).
    fn command<L: Link>(
        &mut self,
        link: &mut L,
        cmd: u8,
        options: u8,
        payload: &[u8],
    ) -> Result<(), L::Error> {
        if payload.len() > MAX_SEND_PAYLOAD {
            return Ok(());
        }
        let sequence = self.next_sequence();
        self.send(
            link,
            Header {
                command: cmd,
                options: CONTROLLER | options,
                sequence,
                length: payload.len(),
                chunk_offset: None,
            },
            payload,
        )
    }

    /// A new chunk arrived: an AUTH transfer (the certificate) may take
    /// more than one keep-alive. A message already handled, sent again, is
    /// no progress.
    fn chunk_progress(&mut self, h: Header) {
        if h.command == command::AUTHENTICATE && self.last_controller_auth != Some(h.sequence) {
            self.auth_progress = self.auth_progress.wrapping_add(1);
        }
    }

    /// A complete message from the controller (chunked or not).
    fn message<L: Link>(
        &mut self,
        h: Header,
        data: &[u8],
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        // xone dispatches system commands only with the INTERNAL bit; input
        // reports come without it.
        if h.options & option::INTERNAL == 0 {
            return match h.command {
                command::INPUT => self.input_report(data, link, note),
                command::RAW_REPORT => {
                    self.input(h.command, data, link);
                    Ok(())
                }
                command::STATIC_CONFIG => {
                    self.static_config(data, link, note);
                    Ok(())
                }
                _ => Ok(()),
            };
        }
        match h.command {
            command::AUDIO_CONTROL | command::AUDIO_SAMPLES => {
                self.headset.message(CONTROLLER, h.command, data, link);
            }
            command::IDENTIFY if self.stage < Stage::Identified => {
                note(Note::IdentifyComplete(data.len()));
                self.stage = Stage::Identified;
                let (class, id) = (
                    DeviceClass::of_accessory(data),
                    self.announce.unwrap_or_default().id(),
                );
                self.instrument = Instrument::from_class(class);
                self.gamepad = Gamepad::identify(id, data).is_some_and(|g| g.is_gamepad());
                self.named_gamepad = matches!(
                    DeviceClass::from_identify(data),
                    Ok(Some(DeviceClass::Gamepad))
                );
                self.setup = Setup::new(class, id);
                self.extra = link.identified(id, data);
                // A headset is powered on once its format is agreed.
                if !self
                    .headset
                    .found(CONTROLLER, self.announce.map(|a| a.id()), data)
                {
                    self.power_and_led(link, note)?;
                }
            }
            command::VIRTUAL_KEY => self.input(h.command, data, link),
            command::STATUS => {
                self.stats.status = self.stats.status.wrapping_add(1);
                link.status(data);
                // Windows starts authentication right after STATUS (USB
                // capture).
                self.start_auth(link, note)?;
            }
            command::KEEPALIVE => {
                self.stats.keepalives = self.stats.keepalives.wrapping_add(1);
                self.keepalive(link, note)?;
            }
            command::EXTENDED => self.extended(data, link, note),
            command::AUTHENTICATE => {
                if self.last_controller_auth == Some(h.sequence) {
                    return Ok(());
                }
                self.last_controller_auth = Some(h.sequence);
                self.auth_progress = self.auth_progress.wrapping_add(1);
                self.auth_message(data, link, note)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// An input message: to the driver once ready (the device
    /// is its own only then), counted always.
    fn input<L: Link>(&mut self, cmd: u8, data: &[u8], link: &mut L) {
        self.stats.input = self.stats.input.wrapping_add(1);
        if matches!(self.stage, Stage::Authenticated | Stage::Unauthenticated) {
            link.input(cmd, data);
        }
    }

    /// An input report. One of a stick or wheel in setup is dealt with here,
    /// unless its input device exists by then.
    fn input_report<L: Link>(
        &mut self,
        data: &[u8],
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        let mut asked = Ok(());
        if self.stage == Stage::Authenticated {
            let heard = self.setup.as_mut().map_or(Heard::Input, |s| s.report(data));
            let show = match heard {
                Heard::Input => true,
                Heard::Ready(pad) => {
                    self.setup_known(pad, link, note);
                    true
                }
                Heard::Wait => false,
                Heard::Ask => {
                    asked = self.request_setup(link, note);
                    false
                }
            };
            if !show {
                self.stats.input = self.stats.input.wrapping_add(1);
                return asked;
            }
        }
        self.input(command::INPUT, data, link);
        asked
    }

    /// A stick or wheel says what it has.
    fn static_config<L: Link>(&mut self, data: &[u8], link: &mut L, note: &mut impl FnMut(Note)) {
        if self.stage != Stage::Authenticated {
            return;
        }
        if let Some(pad) = self.setup.as_mut().and_then(|s| s.config(data)) {
            self.setup_known(pad, link, note);
        }
    }

    fn setup_known<L: Link>(&mut self, pad: Gamepad, link: &mut L, note: &mut impl FnMut(Note)) {
        let setup = self.setup.take();
        note(Note::SetupKnown);
        link.controls(pad);
        // Controls held since before are not reported again.
        if let Some(last) = setup.as_ref().map(Setup::last).filter(|l| !l.is_empty()) {
            link.input(command::INPUT, last);
        }
    }

    /// Ask a stick or wheel what it has, or ask again: only once it is
    /// authenticated and its link protected. A failed send counts as an
    /// attempt.
    fn request_setup<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        if self.stage != Stage::Authenticated || !self.protected {
            return Ok(());
        }
        match self.setup.as_mut().map_or(Ask::Nothing, Setup::ask) {
            Ask::Nothing => Ok(()),
            Ask::Send { request, silent } => {
                if silent {
                    note(Note::SetupSilent);
                }
                self.command(link, command::REPORT_REQUEST, 0, request)
            }
            Ask::Assume(pad) => {
                note(Note::SetupSilent);
                // `setup` stays, for a late answer.
                link.controls(pad);
                if let Some(last) = self
                    .setup
                    .as_ref()
                    .map(Setup::last)
                    .filter(|l| !l.is_empty())
                {
                    link.input(command::INPUT, last);
                }
                Ok(())
            }
        }
    }

    /// POWER on and LED after identify, and the driver's extra command
    /// between them (ruxone-us order). A failed send leaves the stage at
    /// `Identified`; the next keep-alive tries again.
    fn power_and_led<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        self.internal(link, command::POWER, &[POWER_ON])?;
        if let Some(r) = self.extra {
            self.command(link, r.command, r.options, r.payload)?;
        }
        if let Some(instrument) = self.instrument {
            // xone powers these on without a gamepad LED command. Only
            // Jaguar performs the handshake. Keep the others out of all
            // authenticated paths, even if the transport reports protection.
            if !instrument.authenticates() {
                self.send_auth(&HostMessage::complete(), link)?;
                self.stage = Stage::Unauthenticated;
                self.serial = SerialStep::Done;
                link.serial(None);
                link.ready();
                return Ok(());
            }
            self.stage = Stage::PowerAndLedSent;
            return self.start_auth(link, note);
        }
        if self.setup.is_some() {
            // Only gamepads have the light (xone, ruxone-us).
            self.stage = Stage::PowerAndLedSent;
            return Ok(());
        }
        self.internal(link, command::LED, &[0, LED_ON, LED_BRIGHTNESS_DEFAULT])?;
        self.stage = Stage::PowerAndLedSent;
        note(Note::PowerAndLed);
        Ok(())
    }

    /// The device is a headset itself.
    fn is_headset(&self) -> bool {
        let headset = self.headset.0.as_ref();
        headset.is_some_and(|h| h.client() == CONTROLLER)
    }

    /// The device is a headset itself that may be used without a key.
    fn headset_plays_without_key(&self) -> bool {
        let headset = self.headset.0.as_ref();
        headset.is_some_and(|h| h.client() == CONTROLLER && h.plays_without_key())
    }

    /// The device is a headset itself that gets or has sound: its own steps
    /// power it on.
    fn headset_starts(&self) -> bool {
        self.headset
            .0
            .as_ref()
            .is_some_and(|h| h.client() == CONTROLLER && h.state() != headset::State::Failed)
    }

    /// Authenticate a headset that is the device itself, once that is due.
    /// Returns how long until then, if it is to come.
    fn headset_auth<L: Link>(
        &mut self,
        now: u64,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Option<u64> {
        let since = self.headset.of(CONTROLLER)?.powered_since()?;
        if self.stage != Stage::Identified {
            return None;
        }
        let due = since + HEADSET_AUTH_MS;
        if now < due {
            return Some(due - now);
        }
        self.stage = Stage::PowerAndLedSent;
        // A failed send is repeated at the keep-alives.
        let _ = self.start_auth(link, note);
        None
    }

    fn start_auth<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        if self.stage != Stage::PowerAndLedSent {
            return Ok(());
        }
        if !self.auth_allowed {
            if !self.auth_disabled_noted {
                self.auth_disabled_noted = true;
                note(Note::AuthDisabled);
            }
            return Ok(());
        }
        self.begin_auth(link, note)
    }

    fn begin_auth<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        let (session, message) = AuthSession::start(&mut self.crypto);
        self.auth = Some(session);
        self.auth_sender = None;
        self.finish = None;
        self.last_controller_auth = None;
        self.auth_progress_at_keepalive = None;
        self.auth_attempts += 1;
        self.restart_chunks = true;
        self.stage = Stage::AuthStarted;
        note(Note::AuthStarted(self.auth_attempts));
        self.send_auth(&message, link)
    }

    /// The controller's keep-alive (~1 s): an exchange without progress
    /// between two of them, or a failed one, starts again, at most
    /// [`AUTH_ATTEMPTS`] times per controller session.
    fn keepalive<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        match self.stage {
            Stage::Identified if self.headset_starts() => Ok(()),
            Stage::Identified => self.power_and_led(link, note),
            Stage::PowerAndLedSent => self.start_auth(link, note),
            Stage::AuthStarted if self.finish.is_none() => {
                let stalled = self.auth_progress_at_keepalive == Some(self.auth_progress);
                self.auth_progress_at_keepalive = Some(self.auth_progress);
                if !stalled {
                    return Ok(());
                }
                self.continue_auth(link, note)
            }
            Stage::AuthStarted | Stage::AuthFailed => self.continue_auth(link, note),
            // A late success that could not be sent.
            Stage::Unauthenticated if self.finish_fails() => {
                self.finish = None;
                Ok(())
            }
            Stage::Unauthenticated => self.finish_auth(link, note),
            Stage::Authenticated => {
                let serial = self.retry_serial(link, note);
                serial.and(self.request_setup(link, note))
            }
            _ => Ok(()),
        }
    }

    /// Stop all motors. xone sends that as soon as a gamepad is ready: some
    /// licensed ones need it before they report any input.
    fn stop_motors<L: Link>(&mut self, link: &mut L) -> Result<(), L::Error> {
        let stop = gamepad::rumble_payload(Motors::OFF);
        self.command(link, gamepad::CMD_RUMBLE, 0, &stop)
    }

    /// Ask for the serial number as Windows does (USB capture): options
    /// INTERNAL and ACKNOWLEDGE (xone leaves the latter out), payload `04`.
    /// A failed send counts as an attempt. A gamepad's motors are stopped
    /// before the first one (as ruxone-us), unless they were already.
    fn request_serial<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
        attempts: u8,
        not_ready: bool,
    ) -> Result<(), L::Error> {
        self.serial = SerialStep::Asked {
            attempts,
            keepalive: false,
            not_ready,
        };
        let stopped = if attempts == 1 && self.gamepad && !self.gave_up {
            self.stop_motors(link)
        } else {
            Ok(())
        };
        note(Note::SerialRequested(attempts));
        let asked = self.command(
            link,
            command::EXTENDED,
            option::INTERNAL | option::ACKNOWLEDGE,
            &[GET_SERIAL],
        );
        stopped.and(asked)
    }

    /// At a keep-alive: a request without an answer for a whole interval is
    /// repeated, at most [`SERIAL_ATTEMPTS`] in all (ruxone-us). The
    /// keep-alive right after a request only starts the interval.
    fn retry_serial<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        if self.serial == SerialStep::Wait && self.protected {
            return self.request_serial(link, note, 1, false);
        }
        let SerialStep::Asked {
            attempts,
            keepalive,
            not_ready,
        } = &mut self.serial
        else {
            return Ok(());
        };
        if !*keepalive {
            *keepalive = true;
            return Ok(());
        }
        let (attempts, not_ready) = (*attempts, *not_ready);
        if attempts < SERIAL_ATTEMPTS {
            return self.request_serial(link, note, attempts + 1, not_ready);
        }
        let why = if not_ready {
            NoSerial::NotReady
        } else {
            NoSerial::NoAnswer
        };
        self.no_serial(why, link, note);
        Ok(())
    }

    fn no_serial<L: Link>(&mut self, why: NoSerial, link: &mut L, note: &mut impl FnMut(Note)) {
        self.serial = SerialStep::Done;
        note(Note::SerialNone(why));
        link.serial(None);
    }

    /// An EXTENDED message of the controller (xone
    /// `gip_handle_pkt_extended`): sub-command, status, serial number.
    /// Only the answer to our request counts. The serial number never goes
    /// into a note.
    fn extended<L: Link>(&mut self, data: &[u8], link: &mut L, note: &mut impl FnMut(Note)) {
        let SerialStep::Asked { not_ready, .. } = &mut self.serial else {
            return;
        };
        let &[GET_SERIAL, status, ref serial @ ..] = data else {
            return;
        };
        match status {
            SERIAL_OK => {
                let end = serial.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
                let serial = &serial[..end];
                if (SERIAL_MIN..=SERIAL_MAX).contains(&end)
                    && serial.iter().all(u8::is_ascii_graphic)
                {
                    self.serial = SerialStep::Done;
                    note(Note::SerialKnown(end));
                    link.serial(Some(serial));
                } else {
                    self.no_serial(NoSerial::Invalid, link, note);
                }
            }
            // Asked again after the next keep-alive interval.
            SERIAL_NOT_READY => *not_ready = true,
            status => self.no_serial(NoSerial::Refused(status), link, note),
        }
    }

    /// The end of a successful exchange failed as often as it is tried.
    fn finish_fails(&self) -> bool {
        self.finish
            .as_ref()
            .is_some_and(|f| f.failures >= AUTH_ATTEMPTS)
    }

    /// The exchange does not move or failed: finish it if only its end is
    /// missing, else start it again or give up.
    fn continue_auth<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        if self.finish.is_some() && !self.finish_fails() {
            return self.finish_auth(link, note);
        }
        if self.stage == Stage::AuthStarted && self.finish.is_none() {
            note(Note::AuthStalled);
        }
        self.retry_auth(link, note)
    }

    fn retry_auth<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        if self.auth_attempts >= AUTH_ATTEMPTS {
            let usable = self.named_gamepad || self.headset_plays_without_key();
            if usable && !self.protected && !self.gave_up {
                return self.use_unauthenticated(link, note);
            }
            self.stage = Stage::AuthFailed;
            self.auth = None;
            self.auth_sender = None;
            self.finish = None;
            self.restart_chunks = true;
            if !self.gave_up {
                self.gave_up = true;
                note(Note::AuthGivenUp);
            }
            return Ok(());
        }
        self.begin_auth(link, note)
    }

    /// The last attempt failed: a gamepad is used all the same (xone does
    /// not even wait for the exchange), without a key or a serial number, and
    /// so is a headset of its own, without its microphone. Somebody nearby
    /// could send button presses over such a link and listen in, so nothing
    /// else is: not what is plugged into a gamepad, and nothing whose link was
    /// protected before. An exchange still under way is kept
    /// until it stops moving ([`Client::auth_step`]), as it may end well.
    fn use_unauthenticated<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        self.gave_up = true;
        self.stage = Stage::Unauthenticated;
        if let Some(finish) = self.finish.as_mut() {
            finish.failures = 0;
        }
        // A headset may still become an ordinary one: what comes of it is
        // noted when it starts.
        note(if self.is_headset() {
            Note::AuthGivenUp
        } else {
            Note::AuthDoneWithout
        });
        self.serial = SerialStep::Done;
        link.serial(None);
        link.ready();
        if self.is_headset() {
            return Ok(());
        }
        self.stop_motors(link)
    }

    fn auth_message<L: Link>(
        &mut self,
        data: &[u8],
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        let Some(session) = self.auth.as_mut() else {
            return Ok(());
        };
        let step = if self.auth_must_fail {
            Err(AuthError::TestOption)
        } else {
            session.receive(&mut self.crypto, data)
        };
        match step {
            Ok(Step::Send(message)) => self.send_auth(&message, link),
            Ok(Step::Complete { message, key }) => {
                self.auth = None;
                self.finish = Some(Finish {
                    message: Some(message),
                    key,
                    failures: 0,
                });
                self.finish_auth(link, note)
            }
            Err(e) => {
                self.auth = None;
                self.auth_sender = None;
                if self.stage != Stage::Unauthenticated {
                    self.stage = Stage::AuthFailed;
                }
                note(Note::AuthFailed(e));
                Ok(())
            }
        }
    }

    /// Send the "complete" message, then install the key. A failed step is
    /// kept and tried again at the next keep-alive (a failed send with the
    /// same sequence), [`AUTH_ATTEMPTS`] times before the exchange starts
    /// again; the message is not sent twice.
    fn finish_auth<L: Link>(
        &mut self,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        let Some(mut finish) = self.finish.take() else {
            return Ok(());
        };
        if let Some(message) = finish.message.as_ref() {
            let sequence = self.auth_sequence;
            if let Err(e) = self.send_auth(message, link) {
                self.auth_sequence = sequence;
                finish.failures += 1;
                self.finish = Some(finish);
                return Err(e);
            }
            finish.message = None;
        }
        if let Err(e) = link.install_key(&finish.key) {
            finish.failures += 1;
            self.finish = Some(finish);
            return Err(e);
        }
        let late = self.stage == Stage::Unauthenticated;
        self.stage = Stage::Authenticated;
        note(Note::KeyInstalled);
        if late {
            // In use already; it can give its serial number now.
            self.serial = SerialStep::Wait;
        } else {
            link.ready();
        }
        Ok(())
    }

    /// Send one AUTH payload: one packet, or chunks for the 82-byte key.
    fn send_auth<L: Link>(&mut self, message: &HostMessage, link: &mut L) -> Result<(), L::Error> {
        let bytes = message.as_bytes();
        let sequence = self.next_auth_sequence();
        if bytes.len() > MAX_SEND_PAYLOAD {
            // Lengths are checked by the type: 59..=82 bytes, valid ids.
            if let Ok(sender) =
                ChunkSender::new(command::AUTHENTICATE, CONTROLLER, sequence, true, bytes)
            {
                self.auth_sender = Some(sender);
            }
            return self.pump_auth(link);
        }
        let mut options = CONTROLLER | option::INTERNAL;
        if message.wants_ack() {
            options |= option::ACKNOWLEDGE;
        }
        self.send(
            link,
            Header {
                command: command::AUTHENTICATE,
                options,
                sequence,
                length: bytes.len(),
                chunk_offset: None,
            },
            bytes,
        )
    }

    /// Send chunks of the pending AUTH transfer until it waits for an ACK.
    fn pump_auth<L: Link>(&mut self, link: &mut L) -> Result<(), L::Error> {
        let mut out = [0u8; MAX_FRAME_OUT];
        loop {
            let Some(sender) = self.auth_sender.as_mut() else {
                return Ok(());
            };
            match sender.next_packet(&mut out) {
                Ok(SendEvent::Packet(n)) => link.send(&out[..n])?,
                Ok(SendEvent::AwaitAck) => return Ok(()),
                Ok(SendEvent::Complete) | Err(_) => {
                    self.auth_sender = None;
                    return Ok(());
                }
            }
        }
    }

    /// A GIP acknowledgement from the controller: drives a chunked host
    /// transfer (xone does not track ACKs of single packets either).
    fn controller_ack<L: Link>(
        &mut self,
        packet: Packet<'_>,
        link: &mut L,
        note: &mut impl FnMut(Note),
    ) -> Result<(), L::Error> {
        let Ok(ack) = Ack::parse(packet) else {
            return Ok(());
        };
        if ack.command != command::AUTHENTICATE {
            return Ok(());
        }
        let Some(sender) = self.auth_sender.as_mut() else {
            return Ok(());
        };
        if let Err(e) = sender.acknowledge(ack) {
            if e == ChunkError::RetryLimit {
                self.auth_sender = None;
                note(Note::Chunk(e));
            }
            return Ok(());
        }
        self.auth_progress = self.auth_progress.wrapping_add(1);
        self.pump_auth(link)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::TestCrypto;
    use std::vec::Vec;

    #[derive(Default)]
    struct Wire {
        sent: Vec<Vec<u8>>,
        keys: u32,
        /// Fail sends of this GIP command.
        fail: Option<u8>,
        plugged: Vec<Plug>,
        inputs: u32,
        ready: u32,
        /// Answers about the serial number, also that there is none.
        serials: u32,
        /// What the driver answers when an accessory identified itself and
        /// when it is to start, and what it heard from it.
        start: Option<Start>,
        chatpad: Vec<Key>,
        /// The frame came in the clear.
        clear: bool,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum Key {
        Start(u8),
        Stop(u8),
        Input(u8, u8, Vec<u8>),
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum Plug {
        In(u8, Option<u16>, Vec<u8>),
        Out(u8),
    }

    /// Memory that can be had only if a test says so.
    struct Scarce(Vec<u8>);

    std::thread_local! {
        static MEMORY: core::cell::Cell<bool> = const { core::cell::Cell::new(true) };
    }

    impl core::ops::Deref for Scarce {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            &self.0
        }
    }

    impl core::ops::DerefMut for Scarce {
        fn deref_mut(&mut self) -> &mut [u8] {
            &mut self.0
        }
    }

    impl Buffer for Scarce {
        fn empty() -> Self {
            Self(Vec::new())
        }
        fn zeroed(len: usize) -> Option<Self> {
            MEMORY.get().then(|| Self(std::vec![0; len]))
        }
    }

    impl Transport for Wire {
        type Error = ();
        fn send(&mut self, frame: &[u8]) -> Result<(), ()> {
            if self.fail == Some(frame[0]) {
                return Err(());
            }
            self.sent.push(frame.to_vec());
            Ok(())
        }
        fn install_key(&mut self, _: &SessionKey) -> Result<(), ()> {
            self.keys += 1;
            Ok(())
        }
        fn frame_protected(&self) -> bool {
            !self.clear
        }
    }

    impl Events for Wire {
        fn ready(&mut self) {
            self.ready += 1;
        }
        fn serial(&mut self, _: Option<&[u8]>) {
            self.serials += 1;
        }
        fn input(&mut self, _: u8, _: &[u8]) {
            self.inputs += 1;
        }
        fn accessory(
            &mut self,
            client: u8,
            id: Option<DeviceId>,
            identify: &[u8],
            _: bool,
        ) -> bool {
            let product = id.map(|id| id.product);
            self.plugged
                .push(Plug::In(client, product, identify.to_vec()));
            self.start.is_some()
        }
        fn accessory_start(&mut self, client: u8) -> Start {
            self.chatpad.push(Key::Start(client));
            self.start.unwrap()
        }
        fn accessory_stopped(&mut self, client: u8) {
            self.chatpad.push(Key::Stop(client));
        }
        fn accessory_input(&mut self, client: u8, command: u8, payload: &[u8]) {
            self.chatpad
                .push(Key::Input(client, command, payload.to_vec()));
        }
        fn accessory_gone(&mut self, client: u8) {
            self.plugged.push(Plug::Out(client));
        }
    }

    type TestClient = Client<Vec<u8>, TestCrypto>;

    fn client() -> TestClient {
        Client::new(std::vec![0u8; 0x2000], TestCrypto::new(3), true).unwrap()
    }

    fn step(c: &mut TestClient, frame: &[u8]) -> (Vec<Vec<u8>>, Vec<Note>) {
        let mut wire = Wire::default();
        let mut notes = Vec::new();
        if frame[0] == command::ANNOUNCE {
            c.later();
        }
        c.receive(frame, &mut wire, &mut |n| notes.push(n)).unwrap();
        (wire.sent, notes)
    }

    fn with(h: &[u8], p: &[u8]) -> Vec<u8> {
        [h, p].concat()
    }

    const ANNOUNCE: [u8; 4] = [0x02, 0x20, 0x01, 28];
    const STATUS: [u8; 8] = [0x03, 0x20, 0x03, 4, 0x80, 0, 0, 0];
    const KEEPALIVE: [u8; 5] = [0x1f, 0x30, 0x05, 1, 0x06];
    const CONTROLLER_AUTH_ACK: [u8; 10] = [0x06, 0x30, 0x01, 6, 0, 0xc1, 0, 1, 0, 0];

    #[test]
    fn instrument_sessions() {
        for name in [
            &b"MadCatz.Xbox.Guitar.Stratocaster"[..],
            b"MadCatz.Xbox.Drums.Glam",
            b"PDP.Xbox.Guitar.Jaguar",
        ] {
            let mut c = client();
            step(&mut c, &with(&ANNOUNCE, &[0x11; 28]));
            let mut ident = [0; 80];
            ident[26] = 16;
            ident[32] = 1;
            ident[33] = name.len() as u8;
            ident[35..35 + name.len()].copy_from_slice(name);
            let mut wire = Wire::default();
            let frame = with(&[command::IDENTIFY, 0x20, 2, 80], &ident);
            let jaguar = name.starts_with(b"PDP.");
            if !jaguar {
                wire.fail = Some(command::AUTHENTICATE);
                assert!(c.receive(&frame, &mut wire, &mut |_| {}).is_err());
                assert_eq!(c.stage(), Stage::Identified);
                wire = Wire::default();
                c.receive(&[command::KEEPALIVE, 0x20, 5, 1, 6], &mut wire, &mut |_| {})
                    .unwrap();
            } else {
                c.receive(&frame, &mut wire, &mut |_| {}).unwrap();
            }
            assert_eq!(wire.sent[0][0], command::POWER);
            assert_eq!(wire.sent[1][0], command::AUTHENTICATE);
            let input = [command::INPUT, 0, 3, 4, 0, 0, 0, 0];
            c.receive(&input, &mut wire, &mut |_| {}).unwrap();
            if jaguar {
                assert_eq!(c.stage(), Stage::AuthStarted);
                assert_eq!(wire.inputs, 0);
                continue;
            }
            assert_eq!(&wire.sent[1][4..], &[1, 0]);
            assert_eq!(wire.inputs, 1);
            wire.sent.clear();
            c.link_protected(&mut wire, &mut |_| {}).unwrap();
            for frame in [
                &STATUS[..],
                &[command::KEEPALIVE, 0x20, 5, 1, 6],
                &with(&ANNOUNCE, &[0x11; 28]),
            ] {
                c.receive(frame, &mut wire, &mut |_| {}).unwrap();
            }
            assert_eq!(c.stage(), Stage::Unauthenticated);
            assert_eq!(wire.keys, 0);
            assert!(wire.sent.is_empty());
            assert!(!c.send_command(&mut wire, 9, 0, &[]).unwrap());
        }
    }

    fn identified() -> TestClient {
        let mut c = client();
        step(&mut c, &with(&ANNOUNCE, &[0x11; 28]));
        step(&mut c, &gamepad_identify());
        assert_eq!(c.stage(), Stage::PowerAndLedSent);
        c
    }

    fn gamepad_identify() -> Vec<u8> {
        let name = b"Windows.Xbox.Input.Gamepad";
        let mut ident = [0; 80];
        ident[26] = 16;
        ident[32] = 1;
        ident[33] = name.len() as u8;
        ident[35..35 + name.len()].copy_from_slice(name);
        with(&[command::IDENTIFY, 0x20, 2, 80], &ident)
    }

    #[test]
    fn varints_and_headers() {
        assert_eq!(varint(&[0x7a]), Ok((122, 1)));
        assert_eq!(varint(&[0xfa, 0x00]), Ok((122, 2)));
        assert_eq!(varint(&[0x93, 0x02]), Ok((275, 2)));
        assert_eq!(varint(&[0x80, 0x80]), Err(ParseError::Truncated));
        assert_eq!(
            varint(&[0xff, 0xff, 0xff, 0xff, 0x1f]),
            Err(ParseError::Overflow)
        );
        // The identify reply's start chunk as captured.
        let frame = with(&[0x04, 0xf0, 0x02, 0x7a, 0x93, 0x02], &[0; 122]);
        let (packet, used) = parse_packet(&frame).unwrap();
        assert_eq!(used, frame.len());
        assert_eq!(packet.header.length, 122);
        assert_eq!(packet.header.chunk_offset, Some(275));
        assert_eq!(packet.header.client_id(), 0);
        // Length beyond the bound; truncated payload.
        assert_eq!(
            parse_packet(&[0x04, 0x20, 1, 0x81, 0x12]).err(),
            Some(ParseError::Oversized)
        );
        assert_eq!(
            parse_packet(&[0x04, 0x20, 1, 5, 0]).err(),
            Some(ParseError::Truncated)
        );
        // Audio packets may be longer.
        assert!(matches!(
            parse_packet(&[0x60, 0x20, 1, 0x81, 0x12]),
            Err(ParseError::Truncated)
        ));
        // Encode pads odd headers.
        let mut out = [0u8; 16];
        let n = encode(
            Header {
                command: 6,
                options: 0xa0,
                sequence: 7,
                length: 0,
                chunk_offset: Some(82),
            },
            &[],
            &mut out,
        )
        .unwrap();
        assert_eq!(out[..n], [0x06, 0xa0, 0x07, 0x80, 0x00, 0x52]);
        assert_eq!(
            encode(
                Header {
                    command: 1,
                    options: 0x20,
                    sequence: 1,
                    length: 9,
                    chunk_offset: None
                },
                &[0; 9],
                &mut out[..12]
            ),
            Err(ChunkError::BufferTooSmall)
        );
    }

    #[test]
    fn coalesced_packets_are_bounded() {
        let one = [0x20u8, 0x00, 0x01, 2, 0, 0];
        let five = one.repeat(5);
        assert_eq!(packets(&five).count(), 5);
        let six = one.repeat(6);
        assert_eq!(packets(&six).last(), Some(Err(ParseError::Oversized)));
        let mut short = one.repeat(2);
        short.extend_from_slice(&[0x20, 0]);
        assert_eq!(packets(&short).last(), Some(Err(ParseError::Truncated)));
    }

    #[test]
    fn host_key_chunks_like_windows() {
        let payload: Vec<u8> = (0..82u8).collect();
        let mut tx = ChunkSender::new(0x06, 0, 7, true, &payload).unwrap();
        let mut wire = [0u8; MAX_FRAME_OUT];
        let ack = |bytes: &[u8]| Ack::parse(parse_packet(bytes).unwrap().0).unwrap();
        let SendEvent::Packet(n) = tx.next_packet(&mut wire).unwrap() else {
            panic!("first chunk")
        };
        assert_eq!(wire[..6], [0x06, 0xf0, 0x07, 0xba, 0x00, 0x52]);
        assert_eq!(wire[6..n], payload[..58]);
        assert_eq!(tx.next_packet(&mut wire), Ok(SendEvent::AwaitAck));
        // Wrong sequence and impossible lengths are refused.
        assert_eq!(
            tx.acknowledge(ack(&[1, 0x20, 8, 9, 0, 6, 0x20, 0x3a, 0, 0, 0, 0x18, 0])),
            Err(ChunkError::InvalidAck)
        );
        assert_eq!(
            tx.acknowledge(ack(&[1, 0x20, 7, 9, 0, 6, 0x20, 0x50, 0, 0, 0, 0x02, 0])),
            Err(ChunkError::InvalidAck)
        );
        tx.acknowledge(ack(&[1, 0x20, 7, 9, 0, 6, 0x20, 0x3a, 0, 0, 0, 0x18, 0]))
            .unwrap();
        let SendEvent::Packet(n) = tx.next_packet(&mut wire).unwrap() else {
            panic!("second chunk")
        };
        assert_eq!(wire[..6], [0x06, 0xb0, 0x07, 0x98, 0x00, 0x3a]);
        assert_eq!(wire[6..n], payload[58..]);
        tx.acknowledge(ack(&[1, 0x20, 7, 9, 0, 6, 0x20, 0x52, 0, 0, 0, 0, 0]))
            .unwrap();
        let SendEvent::Packet(n) = tx.next_packet(&mut wire).unwrap() else {
            panic!("completion")
        };
        assert_eq!(wire[..n], [0x06, 0xa0, 0x07, 0x80, 0x00, 0x52]);
        assert_eq!(tx.next_packet(&mut wire), Ok(SendEvent::Complete));
        assert!(ChunkSender::new(6, 0, 7, true, &[0; 58]).is_err());
        assert!(ChunkSender::new(6, 0, 0, true, &[0; 60]).is_err());
        assert!(ChunkSender::new(6, 16, 1, true, &[0; 60]).is_err());
    }

    #[test]
    fn repeated_acks_give_up_after_three_retries() {
        let mut tx = ChunkSender::new(0x06, 0, 7, true, &[0u8; 82]).unwrap();
        let mut wire = [0u8; MAX_FRAME_OUT];
        let same = Ack {
            command: 6,
            client_id: 0,
            sequence: 7,
            length: 0,
            remaining: 82,
        };
        for _ in 0..3 {
            tx.next_packet(&mut wire).unwrap();
            tx.acknowledge(same).unwrap();
        }
        tx.next_packet(&mut wire).unwrap();
        assert_eq!(tx.acknowledge(same), Err(ChunkError::RetryLimit));
        assert_eq!(tx.next_packet(&mut wire), Ok(SendEvent::Complete));
    }

    #[test]
    fn chunk_receiver_bounds_and_order() {
        let mut rx = ChunkReceiver::new(0, std::vec![0u8; 300]).unwrap();
        let h = |options, offset, len| Header {
            command: 4,
            options,
            sequence: 2,
            length: len,
            chunk_offset: Some(offset),
        };
        let p = |header, payload: &'static [u8]| Packet { header, payload };
        // Larger than the buffer.
        assert_eq!(
            rx.accept(p(h(0xf0, 301, 1), &[1])),
            Err(ChunkError::InvalidLength)
        );
        // Continuation without a start.
        assert_eq!(
            rx.accept(p(h(0xb0, 1, 1), &[1])),
            Err(ChunkError::MissingStart)
        );
        // Start, then a gap.
        assert!(matches!(
            rx.accept(p(h(0xf0, 4, 2), &[1, 2])),
            Ok(ReceiveEvent::Acknowledge(Ack {
                length: 2,
                remaining: 2,
                ..
            }))
        ));
        assert!(matches!(
            rx.accept(p(h(0xb0, 3, 1), &[3])),
            Ok(ReceiveEvent::Acknowledge(Ack { length: 2, .. }))
        ));
        // Other bytes for a part that is there.
        assert_eq!(
            rx.accept(p(h(0xb0, 1, 1), &[3])),
            Err(ChunkError::OutOfOrder)
        );
        assert!(!rx.is_active());
        // Past the announced length.
        rx.accept(p(h(0xf0, 4, 2), &[1, 2])).unwrap();
        assert_eq!(
            rx.accept(p(h(0xb0, 2, 3), &[3, 4, 5])),
            Err(ChunkError::InvalidLength)
        );
        // Complete only when everything arrived.
        rx.accept(p(h(0xf0, 4, 2), &[1, 2])).unwrap();
        assert!(matches!(
            rx.accept(p(h(0xa0, 2, 0), &[])),
            Ok(ReceiveEvent::Acknowledge(Ack { length: 2, .. }))
        ));
        rx.clear();
        rx.accept(p(h(0xf0, 4, 2), &[1, 2])).unwrap();
        // A resent first chunk is acknowledged again.
        assert!(matches!(
            rx.accept(p(h(0xf0, 4, 2), &[1, 2])),
            Ok(ReceiveEvent::Acknowledge(Ack { length: 2, .. }))
        ));
        assert!(matches!(
            rx.accept(p(h(0xb0, 2, 2), &[3, 4])),
            Ok(ReceiveEvent::Acknowledge(Ack {
                length: 4,
                remaining: 0,
                ..
            }))
        ));
        assert!(matches!(
            rx.accept(p(h(0xa0, 4, 0), &[])),
            Ok(ReceiveEvent::Complete(&[1, 2, 3, 4]))
        ));
        // Another client's chunk.
        let mut other = h(0xf1, 4, 1);
        other.options = 0xf1;
        assert_eq!(rx.accept(p(other, &[1])), Err(ChunkError::InvalidHeader));
    }

    /// A chunk is missing in the middle, as with a device that goes on without
    /// waiting (xone, LucidSound LS35X).
    #[test]
    fn missing_chunk_is_asked_for_once() {
        let data: Vec<u8> = (0..275u16).map(|n| (n * 7 + 3) as u8).collect();
        let first = with(&[0x04, 0xf0, 0x02, 0x7a, 0x93, 0x02], &data[..122]);
        let second = with(&[0x04, 0xb0, 0x02, 0xfa, 0x00, 0x7a], &data[122..244]);
        let third = with(&[0x04, 0xb0, 0x02, 0x1f, 0xf4, 0x01], &data[244..]);
        let end = [0x04, 0xa0, 0x02, 0x00, 0x93, 0x02];
        // The offset of the end does not count.
        let wrong = [0x04, 0xa0, 0x02, 0x00, 0x90, 0x00];
        let mut rx = ChunkReceiver::new(0, std::vec![0u8; 512]).unwrap();
        for (frame, acked) in [
            (&first[..], Some(122)),
            (&third, Some(122)),
            (&third, None),
            (&first, None),
            (&end, None),
            (&second, Some(244)),
            (&end, Some(244)),
            (&third, Some(275)),
        ] {
            let got = match rx.accept(parse_packet(frame).unwrap().0).unwrap() {
                ReceiveEvent::Acknowledge(ack) => {
                    assert_eq!(ack.length + ack.remaining, 275);
                    Some(ack.length)
                }
                ReceiveEvent::Pending => None,
                ReceiveEvent::Complete(_) => panic!("not complete"),
            };
            assert_eq!(got, acked);
        }
        assert_eq!(
            rx.accept(parse_packet(&wrong).unwrap().0),
            Ok(ReceiveEvent::Complete(&data[..]))
        );
    }

    /// Chunks after a lost one are not kept, so they neither hold up a new
    /// identify request nor a new try of the authentication.
    #[test]
    fn chunks_after_a_lost_one_are_no_progress() {
        // 122 and 366 of 488 bytes; 122 to 366 are missing.
        let part = |command: u8, options: u8, offset: [u8; 2]| {
            with(
                &[command, options, 0x02, 0x7a, offset[0], offset[1]],
                &[0x22; 122],
            )
        };
        let mut c = client();
        let announce = with(&ANNOUNCE, &[0x11; 28]);
        step(&mut c, &announce);
        step(&mut c, &part(0x04, 0xf0, [0xe8, 0x03]));
        step(&mut c, &part(0x04, 0xb0, [0xee, 0x02]));
        step(&mut c, &announce);
        step(&mut c, &part(0x04, 0xb0, [0xee, 0x02]));
        let (sent, _) = step(&mut c, &announce);
        assert_eq!(sent.last().map(|f| f[0]), Some(command::IDENTIFY));
        step(&mut c, &part(0x06, 0xf0, [0xe8, 0x03]));
        step(&mut c, &part(0x06, 0xb0, [0xee, 0x02]));
        let progress = c.host.auth_progress;
        step(&mut c, &part(0x06, 0xb0, [0xee, 0x02]));
        assert_eq!(c.host.auth_progress, progress);
    }

    /// Five times at most, counted anew after each chunk.
    #[test]
    fn standing_transfer_is_acknowledged_again() {
        let first = with(&[0x04, 0xf0, 0x02, 0x7a, 0x93, 0x02], &[0; 122]);
        let second = with(&[0x04, 0xb0, 0x02, 0xfa, 0x00, 0x7a], &[0; 122]);
        let mut rx = ChunkReceiver::new(0, std::vec![0u8; 512]).unwrap();
        assert_eq!(rx.again(0), (None, None));
        rx.accept(parse_packet(&first).unwrap().0).unwrap();
        assert_eq!(rx.again(1000), (None, Some(100)));
        assert_eq!(rx.again(1060), (None, Some(40)));
        for i in 1..4 {
            let (ack, wait) = rx.again(1000 + i * 100);
            let ack = ack.unwrap();
            assert_eq!((ack.length, ack.remaining, wait), (122, 153, Some(100)));
        }
        rx.accept(parse_packet(&second).unwrap().0).unwrap();
        assert_eq!(rx.again(2000), (None, Some(100)));
        for i in 1..=5 {
            let (ack, wait) = rx.again(2000 + i * 100);
            assert_eq!(ack.unwrap().length, 244);
            assert_eq!(wait, (i < 5).then_some(100));
        }
        assert_eq!(rx.again(9000), (None, None));
        assert!(rx.is_active());
    }

    /// As the LucidSound LS35X does (xone).
    #[test]
    fn second_announce_at_once_asks_for_nothing() {
        fn asked(c: &mut TestClient, frame: &[u8]) -> usize {
            let mut wire = Wire::default();
            let _ = c.receive(frame, &mut wire, &mut |_| {});
            wire.sent.len()
        }
        let mut c = client();
        let mut wire = Wire::default();
        let frame = with(&ANNOUNCE, &[0x11; 28]);
        assert_eq!(asked(&mut c, &frame), 1);
        assert_eq!(asked(&mut c, &frame), 0);
        assert_eq!(c.chunk_step(1000, &mut wire), Some(100));
        assert_eq!(c.chunk_step(1099, &mut wire), Some(1));
        assert_eq!(asked(&mut c, &frame), 0);
        // The request may have been lost.
        assert_eq!(c.chunk_step(1100, &mut wire), None);
        assert_eq!(asked(&mut c, &frame), 1);
        // The same once it identified itself: not started over.
        c.host.stage = Stage::PowerAndLedSent;
        assert_eq!(asked(&mut c, &frame), 0);
        assert_eq!(c.stage(), Stage::PowerAndLedSent);
        c.later();
        assert_eq!(asked(&mut c, &frame), 1);
        assert_eq!(c.stage(), Stage::IdentifyRequested);
        // A request that was not sent does not count.
        c.later();
        let mut broken = Wire {
            fail: Some(command::IDENTIFY),
            ..Wire::default()
        };
        assert!(c.receive(&frame, &mut broken, &mut |_| {}).is_err());
        assert_eq!(asked(&mut c, &frame), 1);
        // An accessory: the same one, not another one in its place.
        assert_eq!(asked(&mut c, &accessory_announce(2, 7)), 1);
        assert_eq!(asked(&mut c, &accessory_announce(2, 7)), 0);
        assert_eq!(asked(&mut c, &accessory_announce(2, 8)), 1);
    }

    /// The captured Windows sequence up to the first AUTH message, with
    /// the controller's payload bytes replaced by synthetic ones. Host
    /// packets and ACKs must match the captured bytes.
    #[test]
    fn steps_follow_windows_sequence() {
        let mut c = client();
        let (out, notes) = step(&mut c, &with(&ANNOUNCE, &[0x11; 28]));
        assert_eq!(out, std::vec![std::vec![0x04, 0x20, 0x01, 0x00]]);
        assert!(notes.contains(&Note::IdentifyRequested));
        assert_eq!(c.stage(), Stage::IdentifyRequested);
        let data: Vec<u8> = (0..275u16).map(|n| n as u8 ^ 0x5a).collect();
        let chunks = [
            with(&[0x04, 0xf0, 0x02, 0x7a, 0x93, 0x02], &data[..122]),
            with(&[0x04, 0xb0, 0x02, 0xfa, 0x00, 0x7a], &data[122..244]),
            with(&[0x04, 0xb0, 0x02, 0x1f, 0xf4, 0x01], &data[244..]),
        ];
        let acks = [
            [1, 0x20, 2, 9, 0, 4, 0x20, 0x7a, 0, 0, 0, 0x99, 0],
            [1, 0x20, 2, 9, 0, 4, 0x20, 0xf4, 0, 0, 0, 0x1f, 0],
            [1, 0x20, 2, 9, 0, 4, 0x20, 0x13, 1, 0, 0, 0, 0],
        ];
        for (chunk, ack) in chunks.into_iter().zip(acks) {
            let (out, _) = step(&mut c, &chunk);
            assert_eq!(out, std::vec![ack.to_vec()]);
        }
        let (out, notes) = step(&mut c, &[0x04, 0xa0, 0x02, 0x00, 0x93, 0x02]);
        assert_eq!(
            out,
            std::vec![
                std::vec![0x05, 0x20, 0x02, 0x01, 0x00],
                std::vec![0x0a, 0x20, 0x03, 0x03, 0x00, 0x01, 0x14],
            ]
        );
        assert!(notes.contains(&Note::IdentifyComplete(275)));
        assert_eq!(c.stage(), Stage::PowerAndLedSent);
        // STATUS (no ACK requested) -> AUTH seq 1, opt 0x30, v1 hello.
        let (out, _) = step(&mut c, &STATUS);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0][..4], [0x06, 0x30, 0x01, 0x3a]);
        assert_eq!(
            out[0][4..14],
            [0x00, 0x41, 0x00, 0x01, 0x00, 0x2c, 0x01, 0x01, 0x00, 0x28]
        );
        assert_eq!(c.stage(), Stage::AuthStarted);
        // The controller's auth-level ack -> GIP ACK, then the request for
        // the client hello (AUTH seq 2).
        let (out, _) = step(&mut c, &CONTROLLER_AUTH_ACK);
        assert_eq!(out[0], [1, 0x20, 1, 9, 0, 6, 0x20, 6, 0, 0, 0, 0, 0]);
        assert_eq!(
            out[1],
            [0x06, 0x30, 0x02, 0x0e, 0, 0x42, 0, 0x02, 0, 0x54, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        // A new announce after identify restarts, continuing the sequence.
        let (out, notes) = step(&mut c, &with(&ANNOUNCE, &[0x11; 28]));
        assert_eq!(out, std::vec![std::vec![0x04, 0x20, 0x04, 0x00]]);
        assert!(notes.contains(&Note::Restarted));
        assert_eq!(c.stage(), Stage::IdentifyRequested);
    }

    #[test]
    fn repeated_controller_auth_is_acked_not_processed() {
        let mut c = identified();
        step(&mut c, &STATUS);
        let (out, _) = step(&mut c, &CONTROLLER_AUTH_ACK);
        assert_eq!(out.len(), 2, "GIP ACK + request");
        let (out, _) = step(&mut c, &CONTROLLER_AUTH_ACK);
        assert_eq!(
            out,
            std::vec![std::vec![1, 0x20, 1, 9, 0, 6, 0x20, 6, 0, 0, 0, 0, 0]]
        );
        assert_eq!(c.stage(), Stage::AuthStarted);
    }

    #[test]
    fn stalled_auth_restarts_on_keepalive_then_gives_up() {
        let mut c = identified();
        // A keep-alive without STATUS starts authentication.
        let (out, _) = step(&mut c, &KEEPALIVE);
        let auth: Vec<_> = out.iter().filter(|p| p[0] == 0x06).collect();
        assert_eq!(auth.len(), 1);
        assert_eq!(auth[0][..3], [0x06, 0x30, 0x01]);
        // The first keep-alive records progress; the next one without
        // progress restarts (new hello, AUTH seq 2).
        let (out, _) = step(&mut c, &KEEPALIVE);
        assert!(out.iter().all(|p| p[0] != 0x06));
        let (out, notes) = step(&mut c, &KEEPALIVE);
        assert!(notes.contains(&Note::AuthStalled));
        assert!(notes.contains(&Note::AuthStarted(2)));
        assert_eq!(out.iter().filter(|p| p[0] == 0x06).count(), 1);
        // Progress prevents a restart.
        step(&mut c, &KEEPALIVE);
        step(&mut c, &[0x06, 0x30, 0x05, 6, 0, 0xc1, 0, 1, 0, 0]);
        let (out, _) = step(&mut c, &KEEPALIVE);
        assert!(out.iter().all(|p| p[0] != 0x06));
        // Two more stalls: attempt 3, then give up, once.
        step(&mut c, &KEEPALIVE);
        step(&mut c, &KEEPALIVE);
        let (_, notes) = step(&mut c, &KEEPALIVE);
        assert!(notes.contains(&Note::AuthDoneWithout), "{notes:?}");
        assert_eq!(c.stage(), Stage::Unauthenticated);
        let (out, notes) = step(&mut c, &KEEPALIVE);
        assert!(out.iter().all(|p| p[0] != 0x06));
        assert!(notes.is_empty());
    }

    /// Keep-alives until every attempt has stalled.
    fn stall(c: &mut TestClient, wire: &mut Wire) -> Vec<Note> {
        let mut notes = Vec::new();
        for _ in 0..20 {
            wire.sent.clear();
            c.receive(&KEEPALIVE, wire, &mut |n| notes.push(n)).unwrap();
            if matches!(
                notes.last(),
                Some(Note::AuthDoneWithout | Note::AuthGivenUp)
            ) {
                assert_eq!(c.host.auth_attempts, AUTH_ATTEMPTS);
                return notes;
            }
            assert_eq!(wire.ready, 0);
        }
        panic!("never given up");
    }

    const INPUT: [u8; 8] = [command::INPUT, 0, 3, 4, 0, 0, 0, 0];

    /// A gamepad that never finishes the exchange is used all the same, but
    /// nothing on it that needs a protected link.
    #[test]
    fn a_gamepad_works_after_the_last_failed_attempt() {
        let mut c = identified();
        let mut wire = Wire {
            start: Some(Start::Now),
            ..Wire::default()
        };
        c.receive(&accessory_announce(1, 1), &mut wire, &mut |_| {})
            .unwrap();
        c.receive(&[0x04, 0x21, 1, 2, 0xaa, 0xbb], &mut wire, &mut |_| {})
            .unwrap();
        assert_eq!(wire.plugged.len(), 1);
        c.receive(&INPUT, &mut wire, &mut |_| {}).unwrap();
        assert_eq!(wire.inputs, 0);
        stall(&mut c, &mut wire);
        assert_eq!((wire.ready, wire.keys, wire.serials), (1, 0, 1));
        // The first packet stops the motors (after the keep-alive's ACK).
        let last = wire.sent.last().unwrap();
        assert_eq!(last[..2], [0x09, 0x00]);
        assert_eq!(last[4..], [0, 0x0f, 0, 0, 0, 0, 0xff, 0, 0xeb]);
        assert!(wire.sent[..wire.sent.len() - 1].iter().all(|p| p[0] == 1));

        c.receive(&INPUT, &mut wire, &mut |_| {}).unwrap();
        assert_eq!(wire.inputs, 1);
        assert!(c.send_command(&mut wire, 9, 0, &[0; 9]).unwrap());
        // Nothing more is tried or started, and no answer taken.
        wire.sent.clear();
        let serial = with(&[0x1e, 0x20, 9, 16, 0x04, 0x00], b"12345678901234");
        for frame in [
            &KEEPALIVE[..],
            &KEEPALIVE,
            &STATUS,
            &serial,
            &with(&ANNOUNCE, &[0x11; 28]),
        ] {
            c.receive(frame, &mut wire, &mut |_| {}).unwrap();
        }
        assert!(wire.sent.iter().all(|p| p[0] == 1), "{:02x?}", wire.sent);
        assert!(wire.chatpad.is_empty(), "{:?}", wire.chatpad);
        assert_eq!((wire.ready, wire.keys, wire.serials), (1, 0, 1));
        // The last exchange is over once it stopped moving for good.
        assert!(c.host.auth.is_some());
        assert_eq!(c.auth_step(0, &mut wire, &mut |_| {}), Some(3000));
        assert_eq!(c.auth_step(2999, &mut wire, &mut |_| {}), Some(1));
        assert!(c.host.auth.is_some());
        assert_eq!(c.auth_step(3000, &mut wire, &mut |_| {}), Some(1));
        assert!(c.host.auth.is_none());
        assert_eq!(c.auth_step(3001, &mut wire, &mut |_| {}), None);
        assert_eq!(c.stage(), Stage::Unauthenticated);
        assert_eq!((wire.ready, wire.keys), (1, 0));
    }

    /// An error after the last attempt changes nothing any more.
    #[test]
    fn a_late_failure_leaves_the_gamepad_in_use() {
        let mut c = identified();
        let mut wire = Wire::default();
        stall(&mut c, &mut wire);
        c.set_auth_must_fail(true);
        let (_, notes) = step(&mut c, &CONTROLLER_AUTH_ACK);
        assert!(matches!(notes[..], [Note::AuthFailed(_)]), "{notes:?}");
        assert!(c.host.auth.is_none());
        assert_eq!(c.stage(), Stage::Unauthenticated);
        c.receive(&INPUT, &mut wire, &mut |_| {}).unwrap();
        assert_eq!(wire.inputs, 1);
    }

    /// Frames in the clear count until the link is protected.
    #[test]
    fn frames_in_the_clear_do_not_count_on_a_protected_link() {
        let mut c = identified();
        let mut wire = Wire {
            clear: true,
            ..Wire::default()
        };
        stall(&mut c, &mut wire);
        c.receive(&INPUT, &mut wire, &mut |_| {}).unwrap();
        assert_eq!(wire.inputs, 1);
        // As after a late success.
        c.host.stage = Stage::Authenticated;
        c.link_protected(&mut wire, &mut |_| {}).unwrap();
        wire.sent.clear();
        for frame in [&INPUT[..], &KEEPALIVE, &STATUS] {
            c.receive(frame, &mut wire, &mut |_| {}).unwrap();
        }
        assert_eq!(wire.inputs, 1);
        assert!(wire.sent.is_empty());
        wire.clear = false;
        c.receive(&INPUT, &mut wire, &mut |_| {}).unwrap();
        assert_eq!(wire.inputs, 2);
    }

    /// Errors instead of silence: an old controller answers as version 1.
    #[test]
    fn a_gamepad_with_version_1_works() {
        let mut c = identified();
        step(&mut c, &STATUS);
        let mut hello = std::vec![0x06, 0x30, 0, 90, 0x00, 0xc2, 0, 0x02, 0, 84, 0x02, 1, 0, 80];
        hello.extend([0; 80]);
        let (mut errors, mut done, mut sequence) = (0, false, 0);
        for _ in 0..8 {
            for frame in [&CONTROLLER_AUTH_ACK[..], &hello] {
                let mut frame = frame.to_vec();
                sequence += 1;
                frame[2] = sequence;
                let (_, notes) = step(&mut c, &frame);
                errors += notes
                    .iter()
                    .filter(|n| matches!(n, Note::AuthFailed(AuthError::UnsupportedVersion1)))
                    .count();
            }
            done |= step(&mut c, &KEEPALIVE).1.contains(&Note::AuthDoneWithout);
        }
        assert!(done);
        assert_eq!(errors, 3);
        assert_eq!(c.stage(), Stage::Unauthenticated);
    }

    /// Without keep-alives and STATUS the time does it.
    #[test]
    fn a_silent_gamepad_is_tried_again_after_a_while() {
        let mut c = identified();
        let mut wire = Wire::default();
        let mut notes = Vec::new();
        let (mut now, mut started) = (1000, Vec::new());
        while c.stage() != Stage::Unauthenticated {
            let next = c.auth_step(now, &mut wire, &mut |n| {
                if let Note::AuthStarted(n) = n {
                    started.push((now, n));
                }
                notes.push(n);
            });
            now += next.unwrap();
            assert!(now < 20_000);
        }
        assert_eq!(started, [(4000, 1), (7001, 2), (10_002, 3)]);
        assert_eq!(notes.last(), Some(&Note::AuthDoneWithout));
        assert_eq!(wire.ready, 1);

        // A sign of life starts the wait anew.
        let mut c = identified();
        step(&mut c, &STATUS);
        assert_eq!(c.auth_step(0, &mut wire, &mut |_| {}), Some(3000));
        assert_eq!(c.auth_step(2900, &mut wire, &mut |_| {}), Some(100));
        step(&mut c, &CONTROLLER_AUTH_ACK);
        assert_eq!(c.auth_step(2901, &mut wire, &mut |_| {}), Some(3000));
        // The crypto self-test failed: there is nothing to try.
        let mut c = Client::new(std::vec![0u8; 0x2000], TestCrypto::new(3), false).unwrap();
        step(&mut c, &with(&ANNOUNCE, &[0x11; 28]));
        step(&mut c, &[0x04, 0x20, 0x02, 2, 0xaa, 0xbb]);
        assert_eq!(c.auth_step(0, &mut wire, &mut |_| {}), None);
    }

    /// The same for an arcade stick, wheel or guitar, which is given up then.
    #[test]
    fn a_silent_stick_is_tried_again_after_a_while() {
        let mut c = identified();
        c.host.gamepad = false;
        c.host.named_gamepad = false;
        let mut wire = Wire::default();
        let mut notes = Vec::new();
        let mut now = 1000;
        while let Some(next) = c.auth_step(now, &mut wire, &mut |n| notes.push(n)) {
            now += next;
            assert!(now < 20_000);
        }
        let started = |n: &&Note| matches!(n, Note::AuthStarted(_));
        assert_eq!(notes.iter().filter(started).count(), 3);
        assert_eq!(notes.last(), Some(&Note::AuthGivenUp));
        assert_eq!((c.stage(), wire.ready), (Stage::AuthFailed, 0));
    }

    /// Neither anything but a gamepad nor one whose link was protected.
    #[test]
    fn nothing_else_is_used_without_authentication() {
        let mut c = client();
        step(&mut c, &with(&ANNOUNCE, &[0x11; 28]));
        let name = b"PDP.Xbox.Guitar.Jaguar";
        let mut ident = [0; 80];
        ident[26] = 16;
        ident[32] = 1;
        ident[33] = name.len() as u8;
        ident[35..35 + name.len()].copy_from_slice(name);
        step(&mut c, &with(&[command::IDENTIFY, 0x20, 2, 80], &ident));
        assert_eq!(c.stage(), Stage::AuthStarted);
        let mut linked = identified();
        step(&mut linked, &STATUS);
        linked
            .link_protected(&mut Wire::default(), &mut |_| {})
            .unwrap();
        let mut nameless = client();
        step(&mut nameless, &with(&ANNOUNCE, &[0x11; 28]));
        step(&mut nameless, &[0x04, 0x20, 0x02, 2, 0xaa, 0xbb]);
        for mut c in [c, linked, nameless] {
            let mut wire = Wire::default();
            assert_eq!(stall(&mut c, &mut wire).last(), Some(&Note::AuthGivenUp));
            assert_eq!(c.stage(), Stage::AuthFailed);
            c.receive(&INPUT, &mut wire, &mut |_| {}).unwrap();
            assert_eq!((wire.ready, wire.inputs, wire.serials), (0, 0, 0));
            assert!(!c.send_command(&mut wire, 9, 0, &[0; 9]).unwrap());
            assert_eq!(c.auth_step(0, &mut wire, &mut |_| {}), None);
        }
    }

    #[test]
    fn failed_exchange_is_retried_at_the_keepalive() {
        let mut c = identified();
        step(&mut c, &STATUS);
        // The controller rejects the hello.
        let (_, notes) = step(&mut c, &[0x06, 0x30, 0x01, 6, 0, 0xc1, 0, 9, 0, 0]);
        assert!(matches!(
            notes[..],
            [Note::AuthFailed(AuthError::Rejected(9))]
        ));
        assert_eq!(c.stage(), Stage::AuthFailed);
        let (out, notes) = step(&mut c, &KEEPALIVE);
        assert!(notes.contains(&Note::AuthStarted(2)));
        assert_eq!(out.iter().filter(|p| p[0] == 0x06).count(), 1);
    }

    #[test]
    fn announce_during_auth_transfer_resets_client() {
        let mut c = identified();
        step(&mut c, &STATUS);
        let start = with(&[0x06, 0xf0, 0x02, 0x7a, 0xb6, 0x01], &[0x22; 122]);
        step(&mut c, &start);
        let (out, _) = step(&mut c, &with(&ANNOUNCE, &[0x11; 28]));
        assert_eq!(out.last().map(|p| p[0]), Some(0x04));
        assert_eq!(c.stage(), Stage::IdentifyRequested);
        assert!(!c.chunks.is_active());
    }

    #[test]
    fn status_without_internal_bit_is_ignored() {
        let mut c = identified();
        let (out, _) = step(&mut c, &[0x03, 0x00, 0x03, 4, 0x80, 0, 0, 0]);
        assert!(out.is_empty());
        assert_eq!(c.stage(), Stage::PowerAndLedSent);
        // Input reports are counted only.
        step(&mut c, &[0x20, 0x00, 0x04, 2, 0, 0]);
        assert_eq!(c.stats().input, 1);
    }

    #[test]
    fn early_status_does_not_skip_power_and_led() {
        let mut c = client();
        step(&mut c, &with(&ANNOUNCE, &[0x11; 28]));
        let (out, _) = step(&mut c, &STATUS);
        assert!(out.is_empty());
        let (out, _) = step(&mut c, &[0x04, 0x20, 0x02, 2, 0xaa, 0xbb]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0][0], 0x05);
        assert_eq!(out[1][0], 0x0a);
        assert_eq!(c.stage(), Stage::PowerAndLedSent);
    }

    #[test]
    fn announce_during_identify_transfer_is_not_answered() {
        let mut c = client();
        let announce = with(&ANNOUNCE, &[0x11; 28]);
        step(&mut c, &announce);
        let start = with(&[0x04, 0xf0, 0x02, 0x7a, 0x93, 0x02], &[0x33; 122]);
        let (out, _) = step(&mut c, &start);
        assert_eq!(out.len(), 1, "start chunk is acknowledged");
        let (out, _) = step(&mut c, &announce);
        assert!(out.is_empty());
        let next = with(&[0x04, 0xb0, 0x02, 0xfa, 0x00, 0x7a], &[0x33; 122]);
        step(&mut c, &next);
        let (out, _) = step(&mut c, &announce);
        assert!(out.is_empty());
    }

    #[test]
    fn stalled_identify_transfer_is_requested_again() {
        let mut c = client();
        let announce = with(&ANNOUNCE, &[0x11; 28]);
        step(&mut c, &announce);
        let start = with(&[0x04, 0xf0, 0x02, 0x7a, 0x93, 0x02], &[0x33; 122]);
        step(&mut c, &start);
        // A resent first chunk (our ACK lost) is no progress.
        step(&mut c, &start);
        let (out, _) = step(&mut c, &announce);
        assert!(out.is_empty(), "first announce after a chunk: wait");
        step(&mut c, &start);
        let (out, notes) = step(&mut c, &announce);
        assert_eq!(out, std::vec![std::vec![0x04, 0x20, 0x02, 0x00]]);
        assert!(notes.contains(&Note::IdentifyStalled));
        assert_eq!(c.stage(), Stage::IdentifyRequested);
    }

    #[test]
    fn other_gip_clients_are_acknowledged_only() {
        let mut c = client();
        let (out, _) = step(&mut c, &[0x04, 0x31, 0x05, 2, 0xaa, 0xbb]);
        assert_eq!(
            out,
            std::vec![std::vec![1, 0x21, 5, 9, 0, 4, 0x21, 2, 0, 0, 0, 0, 0]]
        );
        assert_eq!(c.stage(), Stage::New);
        assert_eq!(c.stats().accessory, 1);
    }

    #[test]
    fn garbage_is_counted_not_fatal() {
        let mut c = client();
        let (out, notes) = step(&mut c, &[0x02, 0x20]);
        assert!(out.is_empty());
        assert_eq!(notes, std::vec![Note::Parse(ParseError::Truncated)]);
        let (_, notes) = step(&mut c, &[0x04, 0xb0, 0x02, 0x01, 0x05, 9]);
        assert_eq!(notes, std::vec![Note::Chunk(ChunkError::MissingStart)]);
        assert_eq!(c.stats().errors, 2);
        // Short announces and announces without the INTERNAL bit change
        // nothing (as in xone).
        let (out, notes) = step(&mut c, &[0x02, 0x20, 0x01, 2, 0, 0]);
        assert!(out.is_empty());
        assert_eq!(notes, std::vec![Note::Parse(ParseError::Truncated)]);
        let (out, notes) = step(&mut c, &with(&[0x02, 0x00, 0x01, 28], &[0x11; 28]));
        assert!(out.is_empty() && notes.is_empty());
        assert_eq!(c.announced(), None);
        assert_eq!(c.stage(), Stage::New);
    }

    #[test]
    fn failed_power_or_led_is_retried_at_the_keepalive() {
        let mut c = client();
        step(&mut c, &with(&ANNOUNCE, &[0x11; 28]));
        let mut wire = Wire {
            fail: Some(command::LED),
            ..Wire::default()
        };
        let identify = [0x04, 0x20, 0x02, 2, 0xaa, 0xbb];
        assert_eq!(c.receive(&identify, &mut wire, &mut |_| {}), Err(()));
        assert_eq!(c.stage(), Stage::Identified);
        // STATUS does not start authentication yet; the keep-alive sends
        // POWER and LED again.
        let (out, _) = step(&mut c, &STATUS);
        assert!(out.is_empty());
        let (out, notes) = step(&mut c, &KEEPALIVE);
        assert_eq!(out.len(), 3, "keep-alive ACK, POWER, LED");
        assert_eq!((out[1][0], out[2][0]), (command::POWER, command::LED));
        assert!(notes.contains(&Note::PowerAndLed));
        assert_eq!(c.stage(), Stage::PowerAndLedSent);
    }

    #[test]
    fn auth_restart_with_a_failed_send_still_drops_the_transfer() {
        let mut c = identified();
        step(&mut c, &STATUS);
        let start = with(&[0x06, 0xf0, 0x02, 0x7a, 0xb6, 0x01], &[0x22; 122]);
        step(&mut c, &start);
        step(&mut c, &KEEPALIVE);
        let mut wire = Wire {
            fail: Some(command::AUTHENTICATE),
            ..Wire::default()
        };
        assert_eq!(c.receive(&KEEPALIVE, &mut wire, &mut |_| {}), Err(()));
        assert!(!c.chunks.is_active());
    }

    #[test]
    fn auth_restart_drops_a_half_received_transfer() {
        let mut c = identified();
        step(&mut c, &STATUS);
        // Half of a chunked AUTH message, then the exchange stalls.
        let start = with(&[0x06, 0xf0, 0x02, 0x7a, 0xb6, 0x01], &[0x22; 122]);
        step(&mut c, &start);
        assert!(c.chunks.is_active());
        step(&mut c, &KEEPALIVE);
        let (_, notes) = step(&mut c, &KEEPALIVE);
        assert!(notes.contains(&Note::AuthStarted(2)));
        assert!(!c.chunks.is_active());
        // The new exchange's first chunk (another sequence) is accepted.
        let start = with(&[0x06, 0xf0, 0x03, 0x7a, 0xb6, 0x01], &[0x33; 122]);
        let (out, notes) = step(&mut c, &start);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(out.len(), 1, "acknowledged");
    }

    #[test]
    fn auth_chunks_are_progress_between_keepalives() {
        let mut c = identified();
        step(&mut c, &STATUS);
        let start = with(&[0x06, 0xf0, 0x02, 0x7a, 0xb6, 0x01], &[0x22; 122]);
        let next = with(&[0x06, 0xb0, 0x02, 0x10, 0x7a], &[0x22; 16]);
        step(&mut c, &start);
        step(&mut c, &KEEPALIVE);
        step(&mut c, &next);
        let (_, notes) = step(&mut c, &KEEPALIVE);
        assert!(notes.is_empty(), "{notes:?}");
        assert!(c.chunks.is_active());
        // The same chunk again is no progress.
        step(&mut c, &next);
        let (_, notes) = step(&mut c, &KEEPALIVE);
        assert!(notes.contains(&Note::AuthStalled));
    }

    #[test]
    fn replacing_identify_transfer_is_progress() {
        let mut c = client();
        let announce = with(&ANNOUNCE, &[0x11; 28]);
        step(&mut c, &announce);
        let first = with(&[0x04, 0xf0, 0x02, 0x7a, 0x93, 0x02], &[0x33; 122]);
        step(&mut c, &first);
        let (out, _) = step(&mut c, &announce);
        assert!(out.is_empty());
        // Another transfer with a first chunk of the same length.
        let second = with(&[0x04, 0xf0, 0x03, 0x7a, 0x93, 0x02], &[0x33; 122]);
        step(&mut c, &second);
        let (out, notes) = step(&mut c, &announce);
        assert!(out.is_empty() && notes.is_empty(), "{notes:?}");
        assert!(c.chunks.is_active());
    }

    #[test]
    fn new_first_chunk_replaces_an_unfinished_transfer() {
        let mut rx = ChunkReceiver::new(0, std::vec![0u8; 300]).unwrap();
        let h = |options, sequence, offset, len| Header {
            command: 4,
            options,
            sequence,
            length: len,
            chunk_offset: Some(offset),
        };
        let p = |header, payload: &'static [u8]| Packet { header, payload };
        rx.accept(p(h(0xf0, 2, 4, 2), &[1, 2])).unwrap();
        // Another transfer starts before the first one ended: it wins.
        assert!(matches!(
            rx.accept(p(h(0xf0, 3, 3, 2), &[7, 8])),
            Ok(ReceiveEvent::Acknowledge(Ack {
                sequence: 3,
                length: 2,
                remaining: 1,
                ..
            }))
        ));
        assert_eq!(
            rx.accept(p(h(0xb0, 2, 2, 2), &[3, 4])),
            Err(ChunkError::ConflictingChunk)
        );
        rx.accept(p(h(0xf0, 3, 3, 2), &[7, 8])).unwrap();
        rx.accept(p(h(0xb0, 3, 2, 1), &[9])).unwrap();
        assert!(matches!(
            rx.accept(p(h(0xa0, 3, 3, 0), &[])),
            Ok(ReceiveEvent::Complete(&[7, 8, 9]))
        ));
    }

    #[test]
    fn accessory_chunks_are_acknowledged() {
        let mut c = client();
        let (out, _) = step(&mut c, &[0x04, 0xf1, 0x05, 2, 4, 0xaa, 0xbb]);
        assert_eq!(
            out,
            std::vec![std::vec![1, 0x21, 5, 9, 0, 4, 0x21, 2, 0, 0, 0, 2, 0]]
        );
        // A resent first chunk is acknowledged again.
        let (out, _) = step(&mut c, &[0x04, 0xf1, 0x05, 2, 4, 0xaa, 0xbb]);
        assert_eq!(out.len(), 1);
        let (out, _) = step(&mut c, &[0x04, 0xb1, 0x05, 2, 2, 0xcc, 0xdd]);
        assert_eq!(
            out,
            std::vec![std::vec![1, 0x21, 5, 9, 0, 4, 0x21, 4, 0, 0, 0, 0, 0]]
        );
        let (out, notes) = step(&mut c, &[0x04, 0xa1, 0x05, 0, 4]);
        assert!(out.is_empty() && notes.is_empty(), "{notes:?}");
        // Chunks of another accessory and the controller are separate.
        let (_, notes) = step(&mut c, &[0x04, 0xb2, 0x05, 2, 2, 0xcc, 0xdd]);
        assert_eq!(notes, std::vec![Note::Chunk(ChunkError::MissingStart)]);
        assert_eq!(c.stage(), Stage::New);
        assert!(!c.chunks.is_active());
        assert_eq!(c.stats().accessory, 5);
    }

    /// What the driver hears of accessories and the frames sent.
    fn plug(c: &mut TestClient, frame: &[u8]) -> (Vec<Plug>, Vec<Vec<u8>>) {
        let mut wire = Wire::default();
        if frame[0] == command::ANNOUNCE {
            c.later();
        }
        c.receive(frame, &mut wire, &mut |_| {}).unwrap();
        (wire.plugged, wire.sent)
    }

    fn accessory_announce(client: u8, product: u8) -> Vec<u8> {
        let mut p = [0u8; 28];
        p[10] = product;
        with(&[0x02, 0x20 | client, 0x01, 28], &p)
    }

    #[test]
    fn accessory_attaches_and_detaches() {
        let mut c = identified();
        let sequence = c.host.sequence;
        let reply = [0x04, 0x21, 0x09, 2, 0xaa, 0xbb];
        // Not announced: nothing it sends makes it known.
        assert!(plug(&mut c, &reply).0.is_empty());
        for round in 1..=2 {
            let (plugged, sent) = plug(&mut c, &accessory_announce(1, 7));
            assert!(plugged.is_empty());
            assert_eq!(sent, [std::vec![0x04, 0x21, sequence + round, 0]]);
            let attached = Plug::In(1, Some(7), std::vec![0xaa, 0xbb]);
            assert_eq!(plug(&mut c, &reply).0, [attached]);
            // A second reply, a status while connected, a short one and one
            // without the INTERNAL bit change nothing.
            assert!(plug(&mut c, &reply).0.is_empty());
            for status in [
                &[0x03, 0x21, 0x0a, 4, 0x80, 0, 0, 0][..],
                &[0x03, 0x21, 0x0a, 3, 0, 0, 0],
                &[0x03, 0x01, 0x0a, 4, 0, 0, 0, 0],
            ] {
                assert!(plug(&mut c, status).0.is_empty());
            }
            let gone = [0x03, 0x21, 0x0a, 4, 0, 0, 0, 0];
            assert_eq!(plug(&mut c, &gone).0, [Plug::Out(1)]);
            assert!(plug(&mut c, &gone).0.is_empty());
        }
        assert_eq!(c.stage(), Stage::PowerAndLedSent);
        assert_eq!(c.stats().status, 0);
    }

    #[test]
    fn accessory_packets_stay_off_the_controller() {
        let mut c = identified();
        step(&mut c, &STATUS);
        c.host.stage = Stage::Authenticated;
        plug(&mut c, &accessory_announce(2, 7));
        plug(&mut c, &[0x04, 0x22, 0x09, 2, 0xaa, 0xbb]);
        let (progress, last) = (c.host.auth_progress, c.host.last_controller_auth);
        let mut wire = Wire::default();
        for frame in [
            &[0x20, 0x02, 0x0b, 2, 0x10, 0][..],
            &[0x07, 0x22, 0x0c, 2, 1, 0x5b],
            &[0x06, 0x22, 0x70, 2, 0, 0],
            &[0x1f, 0x22, 0x0d, 1, 0x06],
        ] {
            c.receive(frame, &mut wire, &mut |_| {}).unwrap();
        }
        assert!(wire.sent.is_empty() && wire.plugged.is_empty());
        assert_eq!(wire.inputs, 0);
        assert_eq!(c.host.auth_progress, progress);
        assert_eq!(c.host.last_controller_auth, last);
        assert_eq!(c.stats().keepalives, 0);
        // The same report from the controller does arrive.
        c.receive(&[0x20, 0x00, 0x0b, 2, 0x10, 0], &mut wire, &mut |_| {})
            .unwrap();
        assert_eq!(wire.inputs, 1);
    }

    #[test]
    fn accessory_identify_in_chunks() {
        let mut c = client();
        let announce = accessory_announce(1, 7);
        step(&mut c, &with(&ANNOUNCE, &[0x11; 28]));
        // The controller's own reply is arriving too.
        step(&mut c, &with(&[0x04, 0xf0, 0x02, 2, 4], &[1, 2]));
        assert_eq!(plug(&mut c, &announce).1.len(), 1);
        let first = [0x04, 0xf1, 0x05, 2, 4, 0xaa, 0xbb];
        plug(&mut c, &first);
        assert!(plug(&mut c, &announce).1.is_empty(), "still moving");
        // A resent first chunk is no progress.
        plug(&mut c, &first);
        let (_, sent) = plug(&mut c, &announce);
        assert_eq!(sent.len(), 1, "stalled: asked again");
        plug(&mut c, &first);
        plug(&mut c, &[0x04, 0xb1, 0x05, 2, 2, 0xcc, 0xdd]);
        assert_eq!(c.accessories[0].chunks.data.len(), ACCESSORY_IDENTIFY);
        let (plugged, _) = plug(&mut c, &[0x04, 0xa1, 0x05, 0, 4]);
        let identify = std::vec![0xaa, 0xbb, 0xcc, 0xdd];
        assert_eq!(plugged, [Plug::In(1, Some(7), identify)]);
        assert!(c.accessories[0].chunks.data.is_empty(), "memory given back");
        assert!(c.chunks.is_active(), "the controller's transfer goes on");
    }

    #[test]
    fn accessory_replaced_and_dropped_with_the_session() {
        let mut c = identified();
        for client in [1, 15] {
            plug(&mut c, &accessory_announce(client, 7));
            plug(&mut c, &[0x04, 0x20 | client, 0x09, 1, 0xaa]);
        }
        // The same one again stays; another one replaces it.
        let (plugged, sent) = plug(&mut c, &accessory_announce(1, 7));
        assert!(plugged.is_empty() && sent.len() == 1);
        assert!(plug(&mut c, &[0x04, 0x21, 0x09, 1, 0xaa]).0.is_empty());
        let (plugged, sent) = plug(&mut c, &accessory_announce(1, 8));
        assert_eq!((plugged, sent.len()), (std::vec![Plug::Out(1)], 1));
        plug(&mut c, &[0x04, 0x21, 0x09, 1, 0xaa]);
        // A restart of the controller detaches all.
        let (plugged, _) = plug(&mut c, &with(&ANNOUNCE, &[0x11; 28]));
        assert_eq!(plugged, [Plug::Out(1), Plug::Out(15)]);
        assert!(c.accessories.iter().all(|a| !a.announced));
    }

    #[test]
    fn accessory_messages_before_the_identify_reply() {
        let mut c = identified();
        // An announce without the INTERNAL bit is none.
        let mut plain = accessory_announce(1, 7);
        plain[1] = 1;
        assert!(plug(&mut c, &plain).1.is_empty());
        plug(&mut c, &accessory_announce(1, 7));
        // Another chunked message first: the memory stays for the reply.
        plug(&mut c, &[0x21, 0xd1, 0x05, 2, 2, 1, 2]);
        assert!(plug(&mut c, &[0x21, 0x91, 0x05, 0, 2]).0.is_empty());
        plug(&mut c, &[0x04, 0xf1, 0x06, 1, 2, 0xaa]);
        plug(&mut c, &[0x04, 0xb1, 0x06, 1, 1, 0xbb]);
        let (plugged, _) = plug(&mut c, &[0x04, 0xa1, 0x06, 0, 2]);
        let identify = std::vec![0xaa, 0xbb];
        assert_eq!(plugged, [Plug::In(1, Some(7), identify)]);
        // Also a reply in one packet gives the memory back.
        plug(&mut c, &accessory_announce(2, 7));
        assert!(c.accessories[1].chunks.stores());
        plug(&mut c, &[0x04, 0x22, 0x09, 1, 0xaa]);
        assert!(c.accessories[1].attached && !c.accessories[1].chunks.stores());
    }

    #[test]
    fn accessory_chunk_that_asks_for_no_ack_is_progress() {
        let mut c = identified();
        let announce = accessory_announce(1, 7);
        plug(&mut c, &announce);
        plug(&mut c, &[0x04, 0xf1, 0x05, 1, 3, 0xaa]);
        assert!(plug(&mut c, &announce).1.is_empty());
        plug(&mut c, &[0x04, 0xa1, 0x05, 1, 1, 0xbb]);
        assert!(plug(&mut c, &announce).1.is_empty());
        assert_eq!(plug(&mut c, &announce).1.len(), 1);
    }

    #[test]
    fn accessory_survives_failed_sends() {
        let mut c = identified();
        let announce = accessory_announce(1, 7);
        let mut wire = Wire {
            fail: Some(command::IDENTIFY),
            ..Wire::default()
        };
        let mut notes = Vec::new();
        let sent = c.receive(&announce, &mut wire, &mut |n| notes.push(n));
        assert_eq!((sent, notes), (Err(()), Vec::new()));
        assert_eq!(plug(&mut c, &announce).1.len(), 1, "asked again");
        // The reply's ACK fails: it counts all the same.
        wire.fail = Some(command::ACKNOWLEDGE);
        let reply = [0x04, 0x31, 0x09, 1, 0xaa];
        assert_eq!(c.receive(&reply, &mut wire, &mut |_| {}), Err(()));
        assert_eq!(wire.plugged, [Plug::In(1, Some(7), std::vec![0xaa])]);
    }

    #[test]
    fn accessory_without_memory_is_asked_again() {
        let mut c: Client<Scarce, TestCrypto> =
            Client::new(Scarce(std::vec![0; 64]), TestCrypto::new(3), true).unwrap();
        let mut wire = Wire::default();
        let mut notes = Vec::new();
        for memory in [false, true] {
            MEMORY.set(memory);
            c.later();
            for frame in [
                &accessory_announce(1, 7)[..],
                &[0x04, 0xf1, 0x05, 2, 2, 0xaa, 0xbb],
                &[0x04, 0xa1, 0x05, 0, 2],
            ] {
                c.receive(frame, &mut wire, &mut |n| notes.push(n)).unwrap();
            }
            assert_eq!(wire.plugged.len(), usize::from(memory));
        }
        let identify = std::vec![0xaa, 0xbb];
        assert_eq!(wire.plugged, [Plug::In(1, Some(7), identify)]);
        let asked = Note::AccessoryAsked(1);
        assert_eq!(notes, [Note::AccessoryNoMemory(1), asked, asked]);
    }

    /// One frame with a driver that answers `start`: what it heard and the
    /// POWER packets sent.
    fn chatpad(c: &mut TestClient, frame: &[u8], start: Start) -> (Vec<Key>, Vec<Vec<u8>>) {
        let mut wire = Wire {
            start: Some(start),
            ..Wire::default()
        };
        if frame[0] == command::ANNOUNCE {
            c.later();
        }
        c.receive(frame, &mut wire, &mut |_| {}).unwrap();
        wire.sent.retain(|f| f[0] == command::POWER);
        (wire.chatpad, wire.sent)
    }

    const REPLY: [u8; 5] = [0x04, 0x22, 0x09, 1, 0xaa];
    const REPORT: [u8; 7] = [0x0b, 0x22, 5, 3, 2, 0, 4];

    /// Authenticated, with a protected link if asked for.
    fn linked(protected: bool) -> TestClient {
        let mut c = identified();
        c.host.stage = Stage::Authenticated;
        c.host.serial = SerialStep::Done;
        c.host.protected = protected;
        c
    }

    #[test]
    fn chatpad_types_until_it_is_unplugged() {
        let now = Start::Now;
        let mut c = linked(true);
        chatpad(&mut c, &accessory_announce(2, 7), now);
        assert!(chatpad(&mut c, &REPORT, now).0.is_empty(), "not attached");
        let (keys, power) = chatpad(&mut c, &REPLY, now);
        assert_eq!(keys, [Key::Start(2)]);
        assert_eq!(power.len(), 1);
        assert_eq!((power[0][1], &power[0][3..]), (0x22, &[1, 0][..]));
        let (keys, power) = chatpad(&mut c, &REPORT, now);
        assert_eq!(keys, [Key::Input(2, 0x0b, std::vec![2, 0, 4])]);
        assert!(power.is_empty(), "powered on once");
        let (keys, _) = chatpad(&mut c, &[0x07, 0x22, 6, 2, 1, 0x5b], now);
        assert_eq!(keys, [Key::Input(2, 0x07, std::vec![1, 0x5b])]);
        // Without the INTERNAL bit, from another client or the controller,
        // another command, or in chunks (not kept).
        for options in [0x02, 0x23, 0x20] {
            let mut other = REPORT;
            other[1] = options;
            assert!(chatpad(&mut c, &other, now).0.is_empty());
        }
        assert!(chatpad(&mut c, &[0x0c, 0x22, 5, 1, 2], now).0.is_empty());
        for chunk in [&[0x0b, 0xe2, 7, 1, 1, 4][..], &[0x0b, 0xa2, 7, 0, 1]] {
            assert!(chatpad(&mut c, chunk, now).0.is_empty());
        }
        chatpad(&mut c, &[0x03, 0x22, 6, 4, 0, 0, 0, 0], now);
        assert!(chatpad(&mut c, &REPORT, now).0.is_empty(), "unplugged");
    }

    #[test]
    fn chatpad_waits_for_a_protected_link() {
        let now = Start::Now;
        for (authenticated, protected) in [(false, true), (true, false)] {
            let mut c = linked(protected);
            if !authenticated {
                c.host.stage = Stage::PowerAndLedSent;
            }
            chatpad(&mut c, &accessory_announce(2, 7), now);
            for frame in [&REPLY[..], &REPORT, &KEEPALIVE] {
                let heard = chatpad(&mut c, frame, now);
                assert_eq!(heard, (Vec::new(), Vec::new()));
            }
            c.host.stage = Stage::Authenticated;
            let mut wire = Wire {
                start: Some(now),
                ..Wire::default()
            };
            c.link_protected(&mut wire, &mut |_| {}).unwrap();
            assert_eq!(wire.chatpad, [Key::Start(2)]);
            assert_eq!(wire.sent.last().unwrap()[..2], [command::POWER, 0x22]);
        }
    }

    #[test]
    fn accessories_in_the_clear_do_not_count_on_a_protected_link() {
        let hear = |c: &mut TestClient, frame: &[u8]| {
            let mut wire = Wire {
                start: Some(Start::Now),
                clear: true,
                ..Wire::default()
            };
            c.receive(frame, &mut wire, &mut |_| {}).unwrap();
            (wire.plugged, wire.chatpad, wire.sent)
        };
        let nothing = (Vec::new(), Vec::new(), Vec::new());
        let gone = [0x03, 0x22, 6, 4, 0, 0, 0, 0];
        // Before the link is protected they do.
        let mut c = linked(false);
        assert_eq!(hear(&mut c, &accessory_announce(2, 7)).2.len(), 1);
        assert_eq!(hear(&mut c, &REPLY).0.len(), 1);
        let mut wire = Wire {
            start: Some(Start::Now),
            ..Wire::default()
        };
        c.link_protected(&mut wire, &mut |_| {}).unwrap();
        for frame in [&REPORT[..], &gone, &accessory_announce(2, 8), &REPLY] {
            assert_eq!(hear(&mut c, frame), nothing);
        }
        assert_eq!(chatpad(&mut c, &REPORT, Start::Now).0.len(), 1);
        // Nor does one get plugged in.
        assert_eq!(hear(&mut c, &accessory_announce(3, 7)), nothing);
    }

    #[test]
    fn chatpad_starts_though_something_else_is_not_sent() {
        // The serial number request fails.
        let mut c = linked(false);
        c.host.serial = SerialStep::Wait;
        chatpad(&mut c, &accessory_announce(2, 7), Start::Now);
        chatpad(&mut c, &REPLY, Start::Now);
        let mut wire = Wire {
            start: Some(Start::Now),
            fail: Some(command::EXTENDED),
            ..Wire::default()
        };
        assert_eq!(c.link_protected(&mut wire, &mut |_| {}), Err(()));
        assert_eq!(wire.chatpad, [Key::Start(2)]);
        assert_eq!(wire.sent.last().unwrap()[0], command::POWER);
        // The ACK of the keep-alive fails.
        let mut c = linked(true);
        chatpad(&mut c, &accessory_announce(2, 7), Start::Later);
        chatpad(&mut c, &REPLY, Start::Later);
        wire.fail = Some(command::ACKNOWLEDGE);
        wire.sent.clear();
        assert_eq!(c.receive(&KEEPALIVE, &mut wire, &mut |_| {}), Err(()));
        assert_eq!(wire.sent.last().unwrap()[0], command::POWER);
    }

    #[test]
    fn chatpad_starts_later_or_never() {
        let start = [Key::Start(2)];
        let mut c = linked(true);
        chatpad(&mut c, &accessory_announce(2, 7), Start::Now);
        for frame in [&REPLY[..], &REPORT, &KEEPALIVE] {
            let (keys, power) = chatpad(&mut c, frame, Start::Later);
            assert_eq!((keys, power.len()), (start.to_vec(), 0));
        }
        // Not with every packet of the controller.
        let mut other = KEEPALIVE;
        other[1] &= !option::INTERNAL;
        for frame in [&STATUS[..], &other] {
            assert!(chatpad(&mut c, frame, Start::Now).0.is_empty());
        }
        // The POWER packet fails: again at the next keep-alive.
        let mut wire = Wire {
            start: Some(Start::Now),
            fail: Some(command::POWER),
            ..Wire::default()
        };
        assert_eq!(c.receive(&KEEPALIVE, &mut wire, &mut |_| {}), Err(()));
        assert_eq!(wire.chatpad, [Key::Start(2), Key::Stop(2)]);
        let (keys, power) = chatpad(&mut c, &KEEPALIVE, Start::Now);
        assert_eq!((keys, power.len()), (start.to_vec(), 1));
        // Announced again: what it held is released before the new start.
        let again = [Key::Stop(2), Key::Start(2)];
        let (keys, power) = chatpad(&mut c, &accessory_announce(2, 7), Start::Later);
        assert_eq!((keys, power.len()), (again.to_vec(), 0));
        assert_eq!(chatpad(&mut c, &REPORT, Start::Never).0, start);
        for frame in [&REPORT[..], &KEEPALIVE] {
            assert!(chatpad(&mut c, frame, Start::Now).0.is_empty(), "never");
        }
    }

    #[test]
    fn chatpad_is_switched_on_and_off() {
        let mut c = linked(true);
        chatpad(&mut c, &accessory_announce(2, 7), Start::Now);
        chatpad(&mut c, &REPLY, Start::Later);
        let mut wire = Wire {
            start: Some(Start::Now),
            ..Wire::default()
        };
        // One that is not on is not stopped.
        c.stop_accessories(&mut wire);
        assert!(wire.chatpad.is_empty());
        for _ in 0..2 {
            wire.sent.clear();
            c.accessories_allowed(&mut wire).unwrap();
            assert_eq!(core::mem::take(&mut wire.chatpad), [Key::Start(2)]);
            assert_eq!(wire.sent.len(), 1);
            assert_eq!(wire.sent[0][..2], [command::POWER, 0x22]);
            wire.sent.clear();
            c.stop_accessories(&mut wire);
            c.stop_accessories(&mut wire);
            assert_eq!(core::mem::take(&mut wire.chatpad), [Key::Stop(2)]);
            assert!(wire.sent.is_empty());
            // What it goes on sending is not typed.
            let (keys, power) = chatpad(&mut c, &REPORT, Start::Later);
            assert_eq!((keys, power.len()), (std::vec![Key::Start(2)], 0));
        }
        // Not on a link that is not protected.
        c.host.protected = false;
        c.accessories_allowed(&mut wire).unwrap();
        assert!(wire.chatpad.is_empty());
    }

    #[test]
    fn accessory_with_an_unreadable_announce_still_attaches() {
        let mut c = identified();
        plug(&mut c, &[0x02, 0x23, 0x01, 1, 0]);
        let (plugged, _) = plug(&mut c, &[0x04, 0x23, 0x02, 1, 0xaa]);
        assert_eq!(plugged, [Plug::In(3, None, std::vec![0xaa])]);
    }

    #[test]
    fn a_failed_send_does_not_skip_the_rest_of_the_frame() {
        let mut c = identified();
        let mut wire = Wire {
            fail: Some(command::ACKNOWLEDGE),
            ..Wire::default()
        };
        // A virtual key and STATUS, both asking for an ACK that fails:
        // STATUS still starts authentication.
        let frame = [
            &[0x07, 0x30, 0x04, 2, 1, 0x5b][..],
            &[0x03, 0x30, 0x05, 4, 0x80, 0, 0, 0][..],
        ]
        .concat();
        assert_eq!(c.receive(&frame, &mut wire, &mut |_| {}), Err(()));
        assert_eq!(c.stats().status, 1);
        assert_eq!(c.stage(), Stage::AuthStarted);
        assert_eq!(wire.sent.len(), 1);
        assert_eq!(wire.sent[0][0], command::AUTHENTICATE);
    }
}
