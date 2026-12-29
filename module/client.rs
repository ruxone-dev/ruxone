// SPDX-License-Identifier: GPL-2.0-or-later
//! Pairing, association and removal of controllers on the receiver.
//!
//! Frames and MCU commands follow xone's `transport/mt76.c`
//! (`xone_mt76_pair_client`, `xone_mt76_associate_client`,
//! `xone_mt76_remove_client`, `xone_mt76_set_led_mode`,
//! `xone_mt76_send_wlan`) and the event handling its `transport/dongle.c`,
//! via ruxone-us `crates/mt76/src/client.rs` and `crates/session`. One
//! difference from xone, taken from ruxone-us: an association request from
//! a known address removes the client and associates it again (as Windows
//! does after a loss) instead of being ignored. Pure `core` code over
//! [`Mt`], unit-tested on the host.

use crate::event::{Event, MAX_CLIENTS};
use crate::gip;
use crate::mcu;
use crate::radio::{self, Buf, Mt, Radio, RadioError, R};

/// xone's pairing window.
pub(crate) const PAIRING_MS: u64 = 60_000;
/// Delay before a failed client removal, encryption or closing of the pairing
/// window is tried again.
const RETRY_MS: u64 = 1000;
/// Tries to encrypt a client's link, [`RETRY_MS`] apart.
const ENCRYPT_TRIES: u8 = 5;
/// A client that has sent no GIP message this long after it associated is
/// removed (xone `XONE_DONGLE_HANDSHAKE_TIMEOUT`).
pub(crate) const SILENT_MS: u64 = 30_000;
/// A slot given up without the receiver reporting a loss is not used again for
/// this long if another is free: a late report of the old client's loss would
/// remove the new one.
const SLOT_REST_MS: u64 = 1000;
/// Time after a pair response in which an association counts as newly
/// paired (as ruxone-us).
const PAIRED_MS: u64 = 10_000;
/// Pair responses remembered for that.
const PAIR_ANSWERS: usize = 4;

/// DPORT=WLAN, QSEL=EDCA, WIV, 802.11 (`xone_mt76_send_wlan`).
const TXD_INFO_WLAN: u32 = 0x0508_0000;
const TXWI_FLAGS_MPDU_DENSITY_4: u16 = 5 << 5;
const TXWI_RATE_OFDM: u16 = 1 << 13;
const TXWI_ACK_CTL_REQ: u8 = 0x01;
const FC_MGMT_RESERVED: u16 = 0x0070;
const FC_MGMT_ASSOC_RESP: u16 = 0x0010;
const FC_QOS_DATA_FROMDS: u16 = 0x0088 | 0x0200;
const FC_PROTECTED: u16 = 0x4000;
/// `XONE_DONGLE_QUEUE_DATA`.
const QUEUE_DATA: u8 = 0x00;
/// `XONE_DONGLE_QUEUE_AUDIO`.
const QUEUE_AUDIO: u8 = 0x02;
const WLAN_RESERVED: u8 = 0x70;
/// Client command "switch the channel at this time" (xone
/// `XONE_MT76_CLIENT_CHANGE_CHANNEL`).
const CLIENT_CHANGE_CHANNEL: u8 = 0x03;
/// Client command "survey a channel" (xone `XONE_MT76_CLIENT_SCAN_CHANNEL`).
const CLIENT_SURVEY_CHANNEL: u8 = 0x07;
/// Client command "enable encryption" (`XONE_MT76_CLIENT_ENABLE_ENCRYPTION`).
const CLIENT_ENABLE_ENCRYPTION: u8 = 0x10;
const WCID_ATTR_AES_PAIRWISE: u32 = 0x9;
const KEY_LENGTH: usize = 16;
/// Largest GIP frame sent to a client.
pub(crate) const MAX_GIP: usize = 64;
/// Largest MCU command 0 payload sent here: info, TXWI, QoS data header,
/// QoS control, padding and the GIP frame.
const DATA_MAX: usize = 8 + 20 + 24 + 2 + 2 + MAX_GIP;
/// Largest client command sent here: info, TXWI, header, command and the
/// switch notice's 18 bytes.
const COMMAND_MAX: usize = 8 + 20 + 24 + 2 + 18;
/// Largest WLAN message sent here: info, TXWI, header, body, trailer.
const PACKET_MAX: usize = 4 + 20 + 24 + 16 + 4;

/// Receiver LED modes (`CMD_LED_MODE_OP`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Led {
    Blink = 0,
    On = 1,
    Off = 2,
}

pub(crate) const fn wcid_addr(wcid: u8) -> u32 {
    0x1800 + 8 * wcid as u32
}
const fn wcid_key(wcid: u8) -> u32 {
    0x8000 + 32 * wcid as u32
}
const fn wcid_iv(wcid: u8) -> u32 {
    0xa000 + 8 * wcid as u32
}
const fn wcid_attr(wcid: u8) -> u32 {
    0xa800 + 4 * wcid as u32
}

fn header(fc: u16, da: [u8; 6], sa: [u8; 6]) -> [u8; 24] {
    let mut h = [0u8; 24];
    h[0..2].copy_from_slice(&fc.to_le_bytes());
    h[4..10].copy_from_slice(&da);
    h[10..16].copy_from_slice(&sa);
    h[16..22].copy_from_slice(&sa);
    h
}

/// `xone_mt76_send_wlan` framing: info word, TXWI (ack requested, wcid
/// 0xff), the frame, padding to a word and four zero bytes.
pub(crate) fn wlan_packet(frame: &[u8]) -> Buf<PACKET_MAX> {
    let padded = (20 + frame.len() + 3) & !3;
    let mut p = Buf::<PACKET_MAX>::new();
    // Below PACKET_MAX.
    p.push_u32(TXD_INFO_WLAN | padded as u32)
        .push(&TXWI_FLAGS_MPDU_DENSITY_4.to_le_bytes())
        .push(&TXWI_RATE_OFDM.to_le_bytes())
        .push(&[TXWI_ACK_CTL_REQ, 0xff])
        .push(&(frame.len() as u16).to_le_bytes())
        .push(&[0; 12])
        .push(frame);
    let pad = padded - 20 - frame.len();
    p.push(&[0; 3][..pad]).push(&[0; 4]);
    p
}

/// TXWI requesting acknowledgement for `slot` (`wcid - 1`).
fn txwi_ack(slot: u8, len: usize) -> [u8; 20] {
    let mut txwi = [0u8; 20];
    txwi[0..2].copy_from_slice(&TXWI_FLAGS_MPDU_DENSITY_4.to_le_bytes());
    txwi[2..4].copy_from_slice(&TXWI_RATE_OFDM.to_le_bytes());
    txwi[4] = TXWI_ACK_CTL_REQ;
    txwi[5] = slot;
    // At most DATA_MAX.
    txwi[6..8].copy_from_slice(&(len as u16).to_le_bytes());
    txwi
}

/// What stands before the GIP frame in [`gip_payload`].
const GIP_HEAD: usize = 8 + 20 + 26 + 2;

fn gip_head(
    receiver: [u8; 6],
    wcid: u8,
    client: [u8; 6],
    protected: bool,
    queue: u8,
    gip_len: usize,
) -> [u8; GIP_HEAD] {
    let slot = wcid.wrapping_sub(1);
    let mut fc = FC_QOS_DATA_FROMDS;
    if protected {
        fc |= FC_PROTECTED;
    }
    let mut h = header(fc, client, receiver);
    h[2..4].copy_from_slice(&144u16.to_le_bytes());
    let mut head = [0; GIP_HEAD];
    head[2..4].copy_from_slice(&[queue, slot]);
    head[8..28].copy_from_slice(&txwi_ack(slot, 26 + gip_len));
    head[28..52].copy_from_slice(&h);
    head
}

/// Largest [`audio_payload`]: 8 ms of 48 kHz stereo after a 6-byte header.
pub(crate) const AUDIO_MAX: usize = GIP_HEAD + 6 + SAMPLES_MAX;
const SAMPLES_MAX: usize = 1536;
static SILENCE: [u8; SAMPLES_MAX] = [0; SAMPLES_MAX];

/// As [`gip_payload`], on the receiver's audio queue (xone), with one GIP
/// packet of `samples` bytes of silence for the headset with GIP client id
/// `headset`. Returns its length and where the GIP packet starts; the samples
/// are the end of it.
pub(crate) fn audio_payload(
    receiver: [u8; 6],
    wcid: u8,
    client: [u8; 6],
    protected: bool,
    headset: u8,
    samples: usize,
    out: &mut [u8],
) -> Option<(usize, usize)> {
    let header = gip::Header {
        command: gip::command::AUDIO_SAMPLES,
        options: gip::option::INTERNAL | headset,
        sequence: 0,
        length: samples,
        chunk_offset: None,
    };
    let (head, packet) = out.get_mut(..AUDIO_MAX)?.split_at_mut(GIP_HEAD);
    let len = gip::encode(header, SILENCE.get(..samples)?, packet).ok()?;
    head.copy_from_slice(&gip_head(
        receiver,
        wcid,
        client,
        protected,
        QUEUE_AUDIO,
        len,
    ));
    Some((GIP_HEAD + len, GIP_HEAD))
}

/// `xone_dongle_prep_packet` payload for MCU command 0: 8-byte info, TXWI,
/// 26-byte QoS data header from the DS (duration 144, protected bit once
/// the client asked for encryption), two bytes of padding, the GIP frame.
pub(crate) fn gip_payload(
    receiver: [u8; 6],
    wcid: u8,
    client: [u8; 6],
    protected: bool,
    gip: &[u8],
) -> Option<Buf<DATA_MAX>> {
    if gip.len() > MAX_GIP {
        return None;
    }
    let mut p = Buf::<DATA_MAX>::new();
    p.push(&gip_head(
        receiver,
        wcid,
        client,
        protected,
        QUEUE_DATA,
        gip.len(),
    ))
    .push(gip);
    Some(p)
}

/// `xone_mt76_send_client_command` payload (MCU command 0): info, TXWI,
/// a reserved management frame with `70 <command>` and `data`.
pub(crate) fn client_command_payload(
    receiver: [u8; 6],
    wcid: u8,
    client: [u8; 6],
    command: u8,
    data: &[u8],
) -> Buf<COMMAND_MAX> {
    let slot = wcid.wrapping_sub(1);
    let mut p = Buf::<COMMAND_MAX>::new();
    p.push(&[0, 0, 0, slot, 0, 0, 0, 0])
        .push(&txwi_ack(slot, 24 + 2 + data.len()))
        .push(&header(FC_MGMT_RESERVED, client, receiver))
        .push(&[WLAN_RESERVED, command])
        .push(data);
    p
}

/// Send an MCU command 0 (a frame for a client): sequence 0, which the
/// firmware does not answer (`xone_mt76_prep_command` with no sequence).
fn post<M: Mt>(mt: &mut M, payload: &[u8]) -> R<(), M::Error> {
    let mut out = [0u8; mcu::packet_len(DATA_MAX)];
    let n = mcu::encode(0, 0, payload, &mut out).map_err(|_| RadioError::Oversized)?;
    mt.packet(&out[..n]).map_err(RadioError::Io)
}

/// Install the client's link key: key, IV `01 00 00 20 ..` and the AES
/// pairwise attribute (`xone_mt76_set_client_key`).
pub(crate) fn set_key<M: Mt>(mt: &mut M, wcid: u8, key: &[u8; KEY_LENGTH]) -> R<(), M::Error> {
    radio::burst_secret(mt, wcid_key(wcid), key)?;
    radio::burst(mt, wcid_iv(wcid), &[0x01, 0x00, 0x00, 0x20, 0, 0, 0, 0])?;
    radio::burst(mt, wcid_attr(wcid), &WCID_ATTR_AES_PAIRWISE.to_le_bytes())
}

/// `xone_mt76_pair_client` frame.
pub(crate) fn pair_response_frame(receiver: [u8; 6], client: [u8; 6]) -> Buf<35> {
    let mut f = Buf::<35>::new();
    f.push(&header(FC_MGMT_RESERVED, client, receiver))
        .push(&[0x70, 0x02])
        .push(&[0x00, 0x45, 0x55, 0x01, 0x0f, 0x8f, 0xff, 0x87, 0x1f]);
    f
}

/// `xone_mt76_associate_client` response: capability 0, status 0x0110,
/// AID 0x0f00, eight zero bytes.
pub(crate) fn association_response_frame(receiver: [u8; 6], client: [u8; 6]) -> Buf<38> {
    let mut f = Buf::<38>::new();
    f.push(&header(FC_MGMT_ASSOC_RESP, client, receiver))
        .push(&0u16.to_le_bytes())
        .push(&0x0110u16.to_le_bytes())
        .push(&0x0f00u16.to_le_bytes())
        .push(&[0; 8]);
    f
}

pub(crate) fn set_led<M: Mt>(mt: &mut M, led: Led) -> R<(), M::Error> {
    mt.mcu(radio::CMD_LED_MODE_OP, &(led as u32).to_le_bytes())
        .map_err(RadioError::Io)
}

/// Register `client` in slot `wcid` and send the association response.
pub(crate) fn associate<M: Mt>(
    mt: &mut M,
    receiver: [u8; 6],
    wcid: u8,
    client: [u8; 6],
) -> R<(), M::Error> {
    radio::burst(mt, wcid_addr(wcid), &client)?;
    radio::ms_command(
        mt,
        radio::MS_ADD_CLIENT,
        &[wcid.wrapping_sub(1), 0, 0, 0, 0x40, 0x1f, 0, 0],
    )?;
    let frame = association_response_frame(receiver, client);
    mt.packet(wlan_packet(frame.as_slice()).as_slice())
        .map_err(RadioError::Io)
}

/// `REMOVE_CLIENT` and cleared WCID entries.
pub(crate) fn remove<M: Mt>(mt: &mut M, wcid: u8) -> R<(), M::Error> {
    radio::ms_command(
        mt,
        radio::MS_REMOVE_CLIENT,
        &[wcid.wrapping_sub(1), 0, 0, 0],
    )?;
    radio::burst(mt, wcid_addr(wcid), &[0; 6])?;
    radio::burst(mt, wcid_iv(wcid), &[0; 8])?;
    radio::burst(mt, wcid_attr(wcid), &[0; 4])?;
    radio::burst(mt, wcid_key(wcid), &[0; KEY_LENGTH])
}

/// What handling an event did (for the log).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    PairingOn,
    PairingAlreadyOn,
    PairResponse {
        last: u8,
        pairing_ended: bool,
    },
    Associated {
        wcid: u8,
        last: u8,
        repeat_of: Option<u8>,
    },
    Removed(u8),
    UnknownLoss(u8),
    /// The client asked for encryption: enabled, frames to it are now
    /// protected (xone `xone_dongle_enable_client_encryption`).
    EncryptionEnabled(u8),
    /// Encryption request of a slot with no client.
    UnknownEncryptionRequest(u8),
    /// Encryption request of a client without a link key: ignored.
    EarlyEncryptionRequest(u8),
    /// Not for the client table (data, channel replies).
    Data,
}

/// Counters for the log.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Stats {
    pub(crate) buttons: u32,
    pub(crate) pair_responses: u32,
    pub(crate) associations: u32,
    pub(crate) reassociations: u32,
    pub(crate) removals: u32,
    pub(crate) failures: u32,
}

/// Receiver state after radio init: clients and the pairing window.
pub(crate) struct Session {
    pub(crate) radio: Radio,
    clients: [Option<[u8; 6]>; MAX_CLIENTS as usize],
    /// End of the pairing window (ms on the caller's clock), if open.
    pairing_until: Option<u64>,
    /// The window should be closed, but that failed: `pairing_until` is when
    /// `tick` tries again.
    closing: bool,
    /// The last attempt to close it failed and [`Session::close_later`] was
    /// not called since.
    close_failed: bool,
    /// Addresses answered inside a pairing window, and when.
    pair_answers: [Option<([u8; 6], u64)>; PAIR_ANSWERS],
    /// Slots whose association followed such an answer (bit `wcid - 1`).
    paired: u16,
    /// Slots whose firmware removal failed (bit `wcid - 1`).
    pending_removal: u16,
    /// Slots whose client has sent no GIP message (bit `wcid - 1`).
    silent: u16,
    /// Slots given up without the receiver reporting a loss (bit `wcid - 1`),
    /// until another client associates there.
    given_up: u16,
    /// When the slot's client associated or, of a free slot that was given
    /// up, when it was freed.
    since: [u64; MAX_CLIENTS as usize],
    /// The LED does not show the clients yet (its update failed): `tick`
    /// sets it again.
    led_due: bool,
    /// Earliest time of the next retry of either: `tick` also runs after
    /// every batch of events, and a failing command can take seconds.
    retry_at: u64,
    /// Slots whose client asked for encryption (bit `wcid - 1`): frames to
    /// them carry the protected bit (xone `encryption_enabled`).
    protected: u16,
    /// Bit `wcid - 1`: the link key of that client is installed.
    keyed: u16,
    /// Bit `wcid - 1`: the last install of that key failed.
    key_failed: u16,
    /// Bit `wcid - 1`: that client asked for encryption meanwhile.
    asked: u16,
    /// Bit `wcid - 1`: encrypting that client's link failed and is tried
    /// again at [`Session::encrypt_at`], as it may not ask again.
    encrypt_again: u16,
    encrypt_at: u64,
    /// Failed tries per slot, at most [`ENCRYPT_TRIES`].
    encrypt_failures: [u8; MAX_CLIENTS as usize],
    /// Test only: slots whose client is simulated and gets nothing on air
    /// (bit `wcid - 1`).
    off_air: u16,
    pub(crate) stats: Stats,
}

impl Session {
    pub(crate) fn new(radio: Radio) -> Self {
        Self {
            radio,
            clients: [None; MAX_CLIENTS as usize],
            pairing_until: None,
            closing: false,
            close_failed: false,
            pair_answers: [None; PAIR_ANSWERS],
            paired: 0,
            pending_removal: 0,
            silent: 0,
            given_up: 0,
            since: [0; MAX_CLIENTS as usize],
            led_due: false,
            retry_at: 0,
            protected: 0,
            keyed: 0,
            key_failed: 0,
            asked: 0,
            encrypt_again: 0,
            encrypt_at: 0,
            encrypt_failures: [0; MAX_CLIENTS as usize],
            off_air: 0,
            stats: Stats::default(),
        }
    }

    pub(crate) fn pairing(&self) -> bool {
        self.pairing_until.is_some()
    }

    /// When the pairing window ends, if it is open.
    pub(crate) fn pairing_until(&self) -> Option<u64> {
        self.pairing_until
    }

    /// The client in slot `wcid` was paired just before it associated.
    pub(crate) fn is_paired(&self, wcid: u8) -> bool {
        (1..=MAX_CLIENTS).contains(&wcid) && self.paired & (1 << (wcid - 1)) != 0
    }

    /// `address` got a pair response inside a pairing window.
    fn pair_answered(&mut self, address: [u8; 6], now: u64) {
        let same = |a: &Option<([u8; 6], u64)>| a.is_some_and(|(a, _)| a == address);
        let i = self.pair_answers.iter().position(same).or_else(|| {
            // An empty entry first, then the oldest.
            (0..PAIR_ANSWERS).min_by_key(|&i| self.pair_answers[i].map(|(_, at)| at))
        });
        if let Some(answer) = i.and_then(|i| self.pair_answers.get_mut(i)) {
            *answer = Some((address, now));
        }
    }

    pub(crate) fn client_count(&self) -> usize {
        self.clients.iter().filter(|c| c.is_some()).count()
    }

    /// The client in slot `wcid`.
    pub(crate) fn client(&self, wcid: u8) -> Option<[u8; 6]> {
        let slot = usize::from(wcid).checked_sub(1)?;
        *self.clients.get(slot)?
    }

    /// The client in slot `wcid` is gone but the firmware may still hold
    /// it (its removal is retried).
    pub(crate) fn removal_pending(&self, wcid: u8) -> bool {
        (1..=MAX_CLIENTS).contains(&wcid) && self.pending_removal & (1 << (wcid - 1)) != 0
    }

    /// Whether a frame for `event`'s slot came from another controller than the
    /// one that has the slot now.
    pub(crate) fn is_stranger(&self, event: Event, sender: Option<[u8; 6]>) -> bool {
        match (event.slot().and_then(|wcid| self.client(wcid)), sender) {
            (Some(client), Some(sender)) => client != sender,
            _ => false,
        }
    }

    /// The client in slot `wcid` sent a GIP message.
    pub(crate) fn heard(&mut self, wcid: u8) {
        if (1..=MAX_CLIENTS).contains(&wcid) {
            self.silent &= !(1 << (wcid - 1));
        }
    }

    /// The first client that has been here for [`SILENT_MS`] without sending a
    /// GIP message, or the milliseconds until there may be one. One that has
    /// sent anything stays, whatever became of its authentication:
    /// instruments do not authenticate.
    pub(crate) fn silent(&self, now: u64) -> Result<u8, Option<u64>> {
        let mut next: Option<u64> = None;
        let silent = self.silent & !self.pending_removal;
        for (slot, &since) in self.since.iter().enumerate() {
            if silent & (1 << slot) == 0 {
                continue;
            }
            let left = SILENT_MS.saturating_sub(now.saturating_sub(since));
            if left == 0 {
                // At most MAX_CLIENTS.
                return Ok(slot as u8 + 1);
            }
            next = Some(next.map_or(left, |n| n.min(left)));
        }
        Err(next)
    }

    /// The client in slot `wcid` is about to be removed although the receiver
    /// did not report its loss: let the slot rest afterwards.
    pub(crate) fn give_up(&mut self, wcid: u8) {
        if self.client(wcid).is_some() {
            self.given_up |= 1 << (wcid - 1);
        }
    }

    /// Its key is installed, or there is no client in slot `wcid`.
    fn is_keyed(&self, wcid: u8) -> bool {
        self.client(wcid).is_none() || self.keyed & (1 << (wcid - 1)) != 0
    }

    /// The client in slot `wcid` asked for encryption while its key could not
    /// be installed, and may not ask again: handle the request now. Once.
    pub(crate) fn take_asked(&mut self, wcid: u8) -> bool {
        let bit = 1 << (wcid - 1);
        let asked = self.asked & bit != 0;
        self.asked &= !bit;
        asked
    }

    /// After an attempt to encrypt the link of the client in slot `wcid`.
    fn encrypt_later(&mut self, wcid: u8, failed: bool, now: u64) {
        let bit = 1 << (wcid - 1);
        self.encrypt_again &= !bit;
        let Some(failures) = self.encrypt_failures.get_mut(usize::from(wcid - 1)) else {
            return;
        };
        *failures = if failed { *failures + 1 } else { 0 };
        if failed && *failures < ENCRYPT_TRIES {
            self.encrypt_again |= bit;
            self.encrypt_at = now.saturating_add(RETRY_MS);
        } else {
            *failures = 0;
        }
    }

    /// The first client whose link could not be encrypted and that is tried
    /// again now, as if it asked, or the milliseconds until then. Not one of
    /// `off`, which were told to switch off (bit `wcid - 1`).
    pub(crate) fn encrypt_due(&self, off: u16, now: u64) -> Result<u8, Option<u64>> {
        let due = self.encrypt_again & !self.pending_removal & !off;
        if due == 0 {
            return Err(None);
        }
        match self.encrypt_at.saturating_sub(now) {
            // At most MAX_CLIENTS.
            0 => Ok(due.trailing_zeros() as u8 + 1),
            left => Err(Some(left)),
        }
    }

    /// Frames to slot `wcid` are encrypted.
    pub(crate) fn is_protected(&self, wcid: u8) -> bool {
        (1..=MAX_CLIENTS).contains(&wcid) && self.protected & (1 << (wcid - 1)) != 0
    }

    /// Test only: no GIP frame and no client command goes on air any more
    /// to the simulated client in slot `wcid`, until it is removed; they
    /// count as sent. Its association response has gone out already.
    pub(crate) fn keep_off_air(&mut self, wcid: u8) {
        if (1..=MAX_CLIENTS).contains(&wcid) {
            self.off_air |= 1 << (wcid - 1);
        }
    }

    pub(crate) fn is_off_air(&self, wcid: u8) -> bool {
        (1..=MAX_CLIENTS).contains(&wcid) && self.off_air & (1 << (wcid - 1)) != 0
    }

    /// Send a GIP frame to the client in slot `wcid` (protected once it
    /// asked for encryption). Returns false if the slot is empty.
    pub(crate) fn send_gip<M: Mt>(
        &mut self,
        mt: &mut M,
        wcid: u8,
        gip: &[u8],
    ) -> R<bool, M::Error> {
        let Some(client) = self.client(wcid) else {
            return Ok(false);
        };
        let payload = gip_payload(
            self.radio.address,
            wcid,
            client,
            self.is_protected(wcid),
            gip,
        )
        .ok_or(RadioError::Oversized)?;
        if !self.is_off_air(wcid) {
            post(mt, payload.as_slice())?;
        }
        Ok(true)
    }

    /// [`audio_payload`] for the headset `headset` of the client in slot
    /// `wcid`.
    pub(crate) fn audio_payload(
        &self,
        wcid: u8,
        headset: u8,
        samples: usize,
        out: &mut [u8],
    ) -> Option<(usize, usize)> {
        audio_payload(
            self.radio.address,
            wcid,
            self.client(wcid)?,
            self.is_protected(wcid),
            headset,
            samples,
            out,
        )
    }

    /// Install the link key of the client in slot `wcid`. A request for
    /// encryption between a failed try and this one: [`Session::take_asked`].
    pub(crate) fn install_key<M: Mt>(
        &mut self,
        mt: &mut M,
        wcid: u8,
        key: &[u8; KEY_LENGTH],
    ) -> R<bool, M::Error> {
        if self.client(wcid).is_none() {
            return Ok(false);
        }
        let bit = 1 << (wcid - 1);
        self.key_failed |= bit;
        set_key(mt, wcid, key)?;
        self.key_failed &= !bit;
        self.keyed |= bit;
        Ok(true)
    }

    /// Bit `wcid - 1` per slot with a client, also one waiting for its
    /// removal.
    pub(crate) fn client_mask(&self) -> u16 {
        (0..self.clients.len())
            .filter(|&i| self.clients[i].is_some())
            .fold(0, |m, i| m | 1 << i)
    }

    /// [`Session::client_mask`] without those waiting for their removal.
    pub(crate) fn present_mask(&self) -> u16 {
        self.client_mask() & !self.pending_removal
    }

    /// Send a client command to slot `wcid`. Returns false if it is empty.
    fn command<M: Mt>(&self, mt: &mut M, wcid: u8, command: u8, data: &[u8]) -> R<bool, M::Error> {
        let Some(client) = self.client(wcid) else {
            return Ok(false);
        };
        let p = client_command_payload(self.radio.address, wcid, client, command, data);
        if !self.is_off_air(wcid) {
            post(mt, p.as_slice())?;
        }
        Ok(true)
    }

    /// Ask the client in slot `wcid` which networks it sees on `channel`.
    pub(crate) fn ask_survey<M: Mt>(&self, mt: &mut M, wcid: u8, channel: u8) -> R<bool, M::Error> {
        self.command(mt, wcid, CLIENT_SURVEY_CHANNEL, &[channel, 0])
    }

    /// Tell the client in slot `wcid` to be on `channel` from the receiver
    /// time `target`; `now` is that clock now.
    pub(crate) fn tell_switch<M: Mt>(
        &self,
        mt: &mut M,
        wcid: u8,
        channel: u8,
        now: u64,
        target: u64,
    ) -> R<bool, M::Error> {
        let mut data = [0u8; 18];
        data[..8].copy_from_slice(&now.to_le_bytes());
        data[8] = channel;
        data[9..17].copy_from_slice(&target.to_le_bytes());
        self.command(mt, wcid, CLIENT_CHANGE_CHANNEL, &data)
    }

    fn find(&self, address: &[u8; 6]) -> Option<u8> {
        // At most MAX_CLIENTS.
        self.clients
            .iter()
            .position(|c| c.as_ref() == Some(address))
            .map(|i| i as u8 + 1)
    }

    fn idle_led(&self) -> Led {
        if self.client_count() > 0 {
            Led::On
        } else {
            Led::Off
        }
    }

    /// Outside a pairing window, set the LED for the clients there are now.
    /// A failure only counts; `tick` tries again.
    fn update_led<M: Mt>(&mut self, mt: &mut M) {
        if self.pairing() {
            return;
        }
        self.led_due = set_led(mt, self.idle_led()).is_err();
        if self.led_due {
            self.stats.failures = self.stats.failures.wrapping_add(1);
        }
    }

    /// Open the pairing window for `window` ms, or let an open one end that
    /// long from now. Returns whether it was closed before.
    pub(crate) fn open_pairing<M: Mt>(
        &mut self,
        mt: &mut M,
        now: u64,
        window: u64,
    ) -> R<bool, M::Error> {
        let opened = self.enable_pairing(mt, now, window)?;
        if !opened {
            self.pairing_until = Some(now.saturating_add(window));
        }
        Ok(opened)
    }

    /// Open the pairing window for `window` ms (xone `toggle_pairing(true)`);
    /// no-op if open.
    fn enable_pairing<M: Mt>(&mut self, mt: &mut M, now: u64, window: u64) -> R<bool, M::Error> {
        if self.pairing() && !self.closing {
            return Ok(false);
        }
        self.pairing_until = Some(now.saturating_add(window));
        self.closing = false;
        if let Err(e) =
            radio::set_pairing(mt, &self.radio, true).and_then(|()| set_led(mt, Led::Blink))
        {
            // Undo, so that the next button press tries again. If the undo
            // fails too, `tick` closes the window (RX filter and beacon).
            let _ = self.disable_pairing(mt, now);
            return Err(e);
        }
        Ok(true)
    }

    /// After a failure, with the time it is now: if closing the window just
    /// failed, it is tried again [`RETRY_MS`] from here. The failed commands
    /// may have taken longer than that, and other work needs its turn. Other
    /// failures do not put it off.
    pub(crate) fn close_later(&mut self, now: u64) {
        if core::mem::take(&mut self.close_failed) && self.closing {
            self.pairing_until = Some(now.saturating_add(RETRY_MS));
        }
    }

    /// Close the pairing window; no-op if closed.
    pub(crate) fn disable_pairing<M: Mt>(&mut self, mt: &mut M, now: u64) -> R<bool, M::Error> {
        if !self.pairing() {
            return Ok(false);
        }
        let idle = self.idle_led();
        if let Err(e) = radio::set_pairing(mt, &self.radio, false).and_then(|()| set_led(mt, idle))
        {
            // Open until both steps worked; `tick` tries again soon.
            self.closing = true;
            self.close_failed = true;
            self.pairing_until = Some(now.saturating_add(RETRY_MS));
            return Err(e);
        }
        self.pairing_until = None;
        self.closing = false;
        self.led_due = false;
        Ok(true)
    }

    /// At a system power-off, with the radio stopped: end an open pairing
    /// window by turning the LED off. The filter and the beacon stay as the
    /// stop left them.
    pub(crate) fn end_blink<M: Mt>(&mut self, mt: &mut M) -> R<(), M::Error> {
        if self.pairing() {
            set_led(mt, Led::Off)?;
            self.pairing_until = None;
            self.closing = false;
            self.led_due = false;
        }
        Ok(())
    }

    /// Remove `wcid` from the firmware (first) and the table.
    fn forget<M: Mt>(&mut self, mt: &mut M, wcid: u8, now: u64) -> R<bool, M::Error> {
        let Some(slot) = usize::from(wcid)
            .checked_sub(1)
            .filter(|&s| s < self.clients.len())
        else {
            return Ok(false);
        };
        if self.clients[slot].is_none() {
            return Ok(false);
        }
        // On failure the slot stays taken and `tick` retries the removal.
        self.pending_removal |= 1 << slot;
        remove(mt, wcid)?;
        self.pending_removal &= !(1 << slot);
        self.protected &= !(1 << slot);
        self.keyed &= !(1 << slot);
        self.key_failed &= !(1 << slot);
        self.asked &= !(1 << slot);
        self.encrypt_again &= !(1 << slot);
        self.encrypt_failures[slot] = 0;
        self.off_air &= !(1 << slot);
        self.paired &= !(1 << slot);
        if self.given_up & (1 << slot) != 0 {
            self.since[slot] = now;
        }
        self.silent &= !(1 << slot);
        self.clients[slot] = None;
        self.stats.removals = self.stats.removals.wrapping_add(1);
        Ok(true)
    }

    /// Answer one event as xone does (with the repeat rule above).
    pub(crate) fn handle<M: Mt>(
        &mut self,
        mt: &mut M,
        event: Event,
        now: u64,
    ) -> R<Outcome, M::Error> {
        let result = self.handle_inner(mt, event, now);
        if result.is_err() {
            self.stats.failures = self.stats.failures.wrapping_add(1);
        }
        result
    }

    fn handle_inner<M: Mt>(&mut self, mt: &mut M, event: Event, now: u64) -> R<Outcome, M::Error> {
        Ok(match event {
            Event::PairingButton => {
                self.stats.buttons = self.stats.buttons.wrapping_add(1);
                if self.enable_pairing(mt, now, PAIRING_MS)? {
                    Outcome::PairingOn
                } else {
                    Outcome::PairingAlreadyOn
                }
            }
            Event::PairRequest(address) => {
                let frame = pair_response_frame(self.radio.address, address);
                mt.packet(wlan_packet(frame.as_slice()).as_slice())
                    .map_err(RadioError::Io)?;
                self.stats.pair_responses = self.stats.pair_responses.wrapping_add(1);
                if self.pairing() {
                    self.pair_answered(address, now);
                }
                let pairing_ended = self.disable_pairing(mt, now)?;
                Outcome::PairResponse {
                    last: address[5],
                    pairing_ended,
                }
            }
            Event::Association(address) => self.associate(mt, address, now)?,
            Event::ClientLost(wcid) | Event::Disassociation(wcid) => {
                if self.forget(mt, wcid, now)? {
                    // The client is gone even if the LED fails.
                    self.update_led(mt);
                    Outcome::Removed(wcid)
                } else {
                    Outcome::UnknownLoss(wcid)
                }
            }
            // Without a key nothing would reach the client any more.
            Event::EncryptionRequest(wcid) if !self.is_keyed(wcid) => {
                self.asked |= self.key_failed & (1 << (wcid - 1));
                Outcome::EarlyEncryptionRequest(wcid)
            }
            Event::EncryptionRequest(wcid) => match self.client(wcid) {
                Some(client) => {
                    let p = client_command_payload(
                        self.radio.address,
                        wcid,
                        client,
                        CLIENT_ENABLE_ENCRYPTION,
                        &[0, 0],
                    );
                    if !self.is_off_air(wcid) {
                        let sent = post(mt, p.as_slice());
                        self.encrypt_later(wcid, sent.is_err(), now);
                        sent?;
                    }
                    self.protected |= 1 << (wcid - 1);
                    Outcome::EncryptionEnabled(wcid)
                }
                None => Outcome::UnknownEncryptionRequest(wcid),
            },
            Event::Data { .. } | Event::SwitchReply { .. } | Event::SurveyReply { .. } => {
                Outcome::Data
            }
        })
    }

    fn associate<M: Mt>(&mut self, mt: &mut M, address: [u8; 6], now: u64) -> R<Outcome, M::Error> {
        // A request from a known address: the controller did not get our
        // response, or restarted. Start over.
        let repeat_of = match self.find(&address) {
            Some(wcid) => {
                // The receiver may still report the loss of the old link.
                self.give_up(wcid);
                self.forget(mt, wcid, now)?;
                Some(wcid)
            }
            None => None,
        };
        let free = |slot: &usize| self.clients[*slot].is_none();
        let rested = |slot: &usize| {
            self.given_up & (1 << *slot) == 0
                || now.saturating_sub(self.since[*slot]) >= SLOT_REST_MS
        };
        let slot = (0..self.clients.len())
            .find(|slot| free(slot) && rested(slot))
            .or_else(|| (0..self.clients.len()).find(free))
            .ok_or(RadioError::TableFull)?;
        // At most MAX_CLIENTS.
        let wcid = slot as u8 + 1;
        if let Err(e) = associate(mt, self.radio.address, wcid, address) {
            self.given_up |= 1 << slot;
            self.since[slot] = now;
            // ADD_CLIENT may have gone through before the failure.
            if remove(mt, wcid).is_err() {
                // The firmware may still hold it: the slot stays taken and
                // `tick` retries the removal.
                self.clients[slot] = Some(address);
                self.pending_removal |= 1 << slot;
            }
            // A repeat may have removed the only client.
            self.led_due |= repeat_of.is_some();
            return Err(e);
        }
        self.clients[slot] = Some(address);
        self.silent |= 1 << slot;
        self.given_up &= !(1 << slot);
        self.since[slot] = now;
        self.protected &= !(1 << slot);
        self.keyed &= !(1 << slot);
        self.key_failed &= !(1 << slot);
        self.asked &= !(1 << slot);
        self.encrypt_again &= !(1 << slot);
        self.encrypt_failures[slot] = 0;
        self.off_air &= !(1 << slot);
        self.paired &= !(1 << slot);
        // The answer is kept: the controller may have missed this response
        // and associate again.
        if self
            .pair_answers
            .iter()
            .flatten()
            .any(|&(a, at)| a == address && now.saturating_sub(at) < PAIRED_MS)
        {
            self.paired |= 1 << slot;
        }
        if repeat_of.is_some() {
            self.stats.reassociations = self.stats.reassociations.wrapping_add(1);
        } else {
            self.stats.associations = self.stats.associations.wrapping_add(1);
        }
        // The client is in the table even if the LED fails.
        self.update_led(mt);
        Ok(Outcome::Associated {
            wcid,
            last: address[5],
            repeat_of,
        })
    }

    /// Retry failed client removals and LED updates (a failure only counts
    /// and is retried after [`RETRY_MS`], however often this is called) and
    /// close an expired pairing window. Returns whether the window closed
    /// now and the milliseconds until the next call is due, if any.
    pub(crate) fn tick<M: Mt>(&mut self, mt: &mut M, now: u64) -> R<(bool, Option<u64>), M::Error> {
        let mut removed = false;
        let retry = (self.pending_removal != 0 || self.led_due) && now >= self.retry_at;
        if retry {
            self.retry_at = now.saturating_add(RETRY_MS);
        }
        for slot in 0..self.clients.len() {
            if retry && self.pending_removal & (1 << slot) != 0 {
                // At most MAX_CLIENTS.
                match self.forget(mt, slot as u8 + 1, now) {
                    Ok(r) => removed |= r,
                    Err(_) => self.stats.failures = self.stats.failures.wrapping_add(1),
                }
            }
        }
        let (closed, left) = match self.pairing_until {
            Some(end) if now >= end => (self.disable_pairing(mt, now)?, None),
            Some(end) => (false, Some(end - now)),
            None => (false, None),
        };
        // A late removal may have taken the last client (closing the window
        // sets the LED itself).
        if (removed || (retry && self.led_due)) && !closed {
            self.update_led(mt);
        }
        let due = self.pending_removal != 0 || (self.led_due && !self.pairing());
        let retry = due.then(|| self.retry_at.saturating_sub(now).max(1));
        Ok((
            closed,
            match (left, retry) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::radio::{CHANNELS, CMD_BURST_WRITE, CMD_INIT_GAIN_OP, CMD_LED_MODE_OP};
    use std::vec::Vec;

    const RX: [u8; 6] = [0x62, 0x45, 0xbd, 1, 2, 3];
    const PAD_A: [u8; 6] = [0x7e, 0xed, 0, 0, 0, 0x81];
    const PAD_B: [u8; 6] = [0x7e, 0xed, 0, 0, 0, 0x89];

    #[derive(Default)]
    struct Rec {
        ops: Vec<std::string::String>,
        fail_packets: bool,
        fail_mcu: bool,
        fail_led: bool,
        fail_blink: bool,
    }

    impl Mt for Rec {
        type Error = &'static str;
        fn read(&mut self, _: u32) -> Result<u32, Self::Error> {
            Ok(0)
        }
        fn write(&mut self, a: u32, v: u32) -> Result<(), Self::Error> {
            self.ops.push(std::format!("w {a:#x}={v:#x}"));
            Ok(())
        }
        fn mcu(&mut self, c: u8, p: &[u8]) -> Result<(), Self::Error> {
            let led = c == CMD_LED_MODE_OP;
            if self.fail_mcu || (led && (self.fail_led || (self.fail_blink && p[0] == 0))) {
                return Err("timeout");
            }
            let op = match c {
                CMD_BURST_WRITE => std::format!(
                    "burst {:#x}",
                    u32::from_le_bytes([p[0], p[1], p[2], p[3]]) - 0x41_0000
                ),
                CMD_INIT_GAIN_OP => std::format!("ms {} {}", p[0], p[4]),
                CMD_LED_MODE_OP => std::format!("led {}", p[0]),
                _ => std::format!("mcu {c}"),
            };
            self.ops.push(op);
            Ok(())
        }
        fn packet(&mut self, m: &[u8]) -> Result<(), Self::Error> {
            if self.fail_packets {
                return Err("usb");
            }
            // Frame control of the 802.11 frame after info and TXWI.
            self.ops.push(std::format!("packet {:#x}", m[24]));
            Ok(())
        }
        fn sleep_ms(&mut self, _: u32) {}
    }

    fn session() -> Session {
        Session::new(Radio {
            chip_id: 0x7613,
            address: RX,
            channels: CHANNELS,
            channel: 11,
            loads: None,
            alternates: [165, 48, 153],
        })
    }

    #[test]
    fn frames_match_xone() {
        let f = pair_response_frame(RX, PAD_A);
        let p = wlan_packet(f.as_slice());
        let p = p.as_slice();
        assert_eq!(&p[..4], &(0x0508_0000u32 | 56).to_le_bytes());
        assert_eq!(&p[4..12], &[0xa0, 0x00, 0x00, 0x20, 0x01, 0xff, 35, 0]);
        assert_eq!(&p[24..26], &[0x70, 0x00]);
        assert_eq!(&p[28..34], &PAD_A);
        assert_eq!(&p[34..40], &RX);
        assert_eq!(
            &p[48..59],
            &[0x70, 0x02, 0, 0x45, 0x55, 1, 0x0f, 0x8f, 0xff, 0x87, 0x1f]
        );
        assert_eq!(p.len(), 4 + 56 + 4);
        let a = association_response_frame(RX, PAD_A);
        assert_eq!(&a.as_slice()[24..30], &[0, 0, 0x10, 0x01, 0x00, 0x0f]);
        assert_eq!(wlan_packet(a.as_slice()).as_slice().len(), 4 + 60 + 4);
        assert_eq!(
            (wcid_addr(2), wcid_key(2), wcid_iv(2), wcid_attr(2)),
            (0x1810, 0x8040, 0xa010, 0xa808)
        );
    }

    #[test]
    fn button_pairs_then_request_closes_the_window() {
        let mut s = session();
        let mut io = Rec::default();
        assert_eq!(
            s.handle(&mut io, Event::PairingButton, 1000),
            Ok(Outcome::PairingOn)
        );
        assert_eq!(
            io.ops,
            [
                "w 0x1400=0x14f13",
                "burst 0xc000",
                "w 0x1114=0x1f0640",
                "led 0"
            ]
        );
        assert_eq!(
            s.handle(&mut io, Event::PairingButton, 2000),
            Ok(Outcome::PairingAlreadyOn)
        );
        assert_eq!(s.tick(&mut io, 30_000), Ok((false, Some(31_000))));
        io.ops.clear();
        assert_eq!(
            s.handle(&mut io, Event::PairRequest(PAD_A), 3000),
            Ok(Outcome::PairResponse {
                last: 0x81,
                pairing_ended: true
            })
        );
        assert_eq!(
            io.ops,
            [
                "packet 0x70",
                "w 0x1400=0x17f17",
                "burst 0xc000",
                "w 0x1114=0x1f0640",
                "led 2"
            ]
        );
        assert!(!s.pairing());
        // Outside a window: answered, nothing else.
        io.ops.clear();
        s.handle(&mut io, Event::PairRequest(PAD_A), 4000).unwrap();
        assert_eq!(io.ops, ["packet 0x70"]);
    }

    #[test]
    fn pairing_window_times_out() {
        let mut s = session();
        let mut io = Rec::default();
        s.handle(&mut io, Event::PairingButton, 0).unwrap();
        assert_eq!(s.tick(&mut io, PAIRING_MS - 1), Ok((false, Some(1))));
        assert_eq!(s.tick(&mut io, PAIRING_MS), Ok((true, None)));
        assert_eq!(s.tick(&mut io, PAIRING_MS + 1), Ok((false, None)));
        assert!(!s.pairing());
    }

    #[test]
    fn a_window_asked_for_opens_restarts_and_closes() {
        let mut s = session();
        let mut io = Rec::default();
        assert_eq!(s.disable_pairing(&mut io, 0), Ok(false));
        assert!(io.ops.is_empty());
        assert_eq!(s.open_pairing(&mut io, 1000, 30_000), Ok(true));
        assert_eq!(s.pairing_until(), Some(31_000));
        io.ops.clear();
        // Longer or shorter: only the end moves.
        assert_eq!(s.open_pairing(&mut io, 2000, 3_600_000), Ok(false));
        assert_eq!(s.pairing_until(), Some(3_602_000));
        assert_eq!(s.open_pairing(&mut io, 3000, 1000), Ok(false));
        // The button does not change an open window.
        s.handle(&mut io, Event::PairingButton, 3500).unwrap();
        assert_eq!(s.pairing_until(), Some(4000));
        assert!(io.ops.is_empty());
        assert_eq!(s.tick(&mut io, 4000), Ok((true, None)));
        s.open_pairing(&mut io, 5000, 1000).unwrap();
        assert_eq!(s.disable_pairing(&mut io, 5100), Ok(true));
        assert_eq!(s.pairing_until(), None);
    }

    #[test]
    fn a_power_off_ends_the_blinking_of_an_open_window() {
        let mut s = session();
        let mut io = Rec::default();
        s.end_blink(&mut io).unwrap();
        assert!(io.ops.is_empty(), "no window, nothing to end");
        s.handle(&mut io, Event::PairingButton, 0).unwrap();
        assert_eq!(io.ops.last().map(|s| s.as_str()), Some("led 0"));
        io.ops.clear();
        io.fail_led = true;
        assert!(s.end_blink(&mut io).is_err() && s.pairing());
        io.fail_led = false;
        s.end_blink(&mut io).unwrap();
        // Only the LED: the beacon timer was stopped before.
        assert_eq!(io.ops, ["led 2"]);
        assert!(!s.pairing());
        // The same for one whose closing failed.
        s.handle(&mut io, Event::PairingButton, 10).unwrap();
        io.fail_led = true;
        assert!(s.disable_pairing(&mut io, 20).is_err());
        io.fail_led = false;
        io.ops.clear();
        s.end_blink(&mut io).unwrap();
        assert_eq!(io.ops, ["led 2"]);
    }

    #[test]
    fn only_an_association_after_an_answer_in_the_window_is_paired() {
        let mut s = session();
        let mut io = Rec::default();
        // Answered outside a window.
        s.handle(&mut io, Event::PairRequest(PAD_A), 0).unwrap();
        s.handle(&mut io, Event::Association(PAD_A), 100).unwrap();
        assert!(!s.is_paired(1));
        // Inside; another controller that only reconnects is not.
        s.handle(&mut io, Event::PairingButton, 1000).unwrap();
        s.handle(&mut io, Event::PairRequest(PAD_A), 2000).unwrap();
        assert!(!s.pairing());
        s.handle(&mut io, Event::Association(PAD_B), 2100).unwrap();
        assert!(!s.is_paired(2));
        // A repeated association counts too, for 10 s.
        for at in [2200, 2000 + PAIRED_MS - 1] {
            s.handle(&mut io, Event::Association(PAD_A), at).unwrap();
            let pad = s.find(&PAD_A).unwrap();
            assert!(s.is_paired(pad) && !s.is_paired(2));
        }
        s.handle(&mut io, Event::Disassociation(1), 5000).unwrap();
        assert!(!s.is_paired(1));
        s.handle(&mut io, Event::Association(PAD_A), 2000 + PAIRED_MS)
            .unwrap();
        assert!(!s.is_paired(1));
        assert!(!s.is_paired(0) && !s.is_paired(MAX_CLIENTS + 1));
        // More answers than are kept: the oldest goes.
        for i in 0..=PAIR_ANSWERS as u8 {
            s.pair_answered([i; 6], 20_000 + u64::from(i));
        }
        let kept = |a: [u8; 6]| s.pair_answers.iter().flatten().any(|x| x.0 == a);
        assert!(!kept([0; 6]) && (1..=PAIR_ANSWERS as u8).all(|i| kept([i; 6])));
    }

    #[test]
    fn association_order_slots_and_led() {
        let mut s = session();
        let mut io = Rec::default();
        assert_eq!(
            s.handle(&mut io, Event::Association(PAD_A), 0),
            Ok(Outcome::Associated {
                wcid: 1,
                last: 0x81,
                repeat_of: None
            })
        );
        assert_eq!(io.ops, ["burst 0x1808", "ms 1 0", "packet 0x10", "led 1"]);
        assert_eq!(
            s.handle(&mut io, Event::Association(PAD_B), 0),
            Ok(Outcome::Associated {
                wcid: 2,
                last: 0x89,
                repeat_of: None
            })
        );
        assert_eq!(s.client_count(), 2);
        assert_eq!(s.stats.associations, 2);
    }

    /// The controller may not ask again.
    #[test]
    fn failed_encryption_is_repeated() {
        let mut s = session();
        let mut io = Rec::default();
        let ask = Event::EncryptionRequest(1);
        s.handle(&mut io, Event::Association(PAD_A), 0).unwrap();
        s.install_key(&mut io, 1, &[7; KEY_LENGTH]).unwrap();
        assert_eq!(s.encrypt_due(0, 0), Err(None));
        io.fail_packets = true;
        for i in 1..=u64::from(ENCRYPT_TRIES) {
            let now = i * RETRY_MS;
            assert!(s.handle(&mut io, ask, now).is_err());
            assert!(!s.is_protected(1));
            if i == u64::from(ENCRYPT_TRIES) {
                break;
            }
            assert_eq!(s.encrypt_due(0, now + 1), Err(Some(RETRY_MS - 1)));
            assert_eq!(s.encrypt_due(0, now + RETRY_MS), Ok(1));
            // One that was told to switch off.
            assert_eq!(s.encrypt_due(1, now + RETRY_MS), Err(None));
        }
        // Given up until it asks again.
        assert_eq!(s.encrypt_due(0, 60_000), Err(None));
        assert!(s.handle(&mut io, ask, 60_000).is_err());
        assert_eq!(s.encrypt_due(0, 61_000), Ok(1));
        io.fail_packets = false;
        assert_eq!(
            s.handle(&mut io, ask, 61_000),
            Ok(Outcome::EncryptionEnabled(1))
        );
        assert_eq!(s.encrypt_due(0, 62_000), Err(None));
        // It does not outlive the client.
        io.fail_packets = true;
        assert!(s.handle(&mut io, ask, 63_000).is_err());
        io.fail_packets = false;
        s.handle(&mut io, Event::ClientLost(1), 63_000).unwrap();
        assert_eq!(s.encrypt_due(0, 70_000), Err(None));
    }

    #[test]
    fn repeated_request_removes_then_associates_again() {
        let mut s = session();
        let mut io = Rec::default();
        s.handle(&mut io, Event::Association(PAD_A), 0).unwrap();
        io.ops.clear();
        assert_eq!(
            s.handle(&mut io, Event::Association(PAD_A), 300),
            Ok(Outcome::Associated {
                wcid: 2,
                last: 0x81,
                repeat_of: Some(1)
            })
        );
        assert_eq!(
            io.ops,
            [
                "ms 2 0",
                "burst 0x1808",
                "burst 0xa008",
                "burst 0xa804",
                "burst 0x8020",
                "burst 0x1810",
                "ms 1 1",
                "packet 0x10",
                "led 1"
            ]
        );
        assert_eq!(
            (
                s.stats.associations,
                s.stats.reassociations,
                s.client_count()
            ),
            (1, 1, 1)
        );
    }

    /// A late report of the old link's loss does not remove the new one.
    #[test]
    fn repeated_request_leaves_its_slot() {
        let mut s = session();
        let mut io = Rec::default();
        s.handle(&mut io, Event::Association(PAD_A), 0).unwrap();
        s.handle(&mut io, Event::Association(PAD_A), 300).unwrap();
        assert_eq!(
            s.handle(&mut io, Event::ClientLost(1), 350),
            Ok(Outcome::UnknownLoss(1))
        );
        assert_eq!(s.client(2), Some(PAD_A));
    }

    #[test]
    fn loss_removes_known_clients_only() {
        let mut s = session();
        let mut io = Rec::default();
        s.handle(&mut io, Event::Association(PAD_A), 0).unwrap();
        io.ops.clear();
        assert_eq!(
            s.handle(&mut io, Event::Disassociation(1), 0),
            Ok(Outcome::Removed(1))
        );
        assert_eq!(io.ops.first().map(|s| s.as_str()), Some("ms 2 0"));
        assert_eq!(io.ops.last().map(|s| s.as_str()), Some("led 2"));
        io.ops.clear();
        assert_eq!(
            s.handle(&mut io, Event::ClientLost(1), 0),
            Ok(Outcome::UnknownLoss(1))
        );
        assert!(io.ops.is_empty());
        assert_eq!(s.client_count(), 0);
    }

    #[test]
    fn failures_leave_retries_not_stuck_state() {
        let mut s = session();
        let mut io = Rec::default();
        // Opening fails and so does the undo: the deadline stays.
        io.fail_mcu = true;
        assert!(s.handle(&mut io, Event::PairingButton, 0).is_err());
        assert!(s.pairing());
        io.fail_mcu = false;
        assert_eq!(s.tick(&mut io, PAIRING_MS), Ok((true, None)));
        // Only the blink fails: the window is closed again (normal RX
        // filter and beacon, idle LED) and the next press tries again.
        io.fail_blink = true;
        io.ops.clear();
        assert!(s.handle(&mut io, Event::PairingButton, 0).is_err());
        assert!(!s.pairing());
        assert!(io.ops.iter().any(|o| o == "w 0x1400=0x17f17"));
        assert_eq!(io.ops.last().map(|s| s.as_str()), Some("led 2"));
        io.fail_blink = false;
        assert_eq!(
            s.handle(&mut io, Event::PairingButton, 0),
            Ok(Outcome::PairingOn)
        );
        assert_eq!(s.tick(&mut io, PAIRING_MS), Ok((true, None)));
        // Every LED command fails: the undo cannot restore the LED, so `tick`
        // retries the close until it works, soon and not at the window's end.
        io.fail_led = true;
        assert!(s.handle(&mut io, Event::PairingButton, 0).is_err());
        assert_eq!(s.pairing_until(), Some(RETRY_MS));
        assert!(s.tick(&mut io, RETRY_MS).is_err());
        assert_eq!(s.pairing_until(), Some(2 * RETRY_MS));
        // Nor more often than that.
        assert_eq!(
            s.tick(&mut io, RETRY_MS + 1),
            Ok((false, Some(RETRY_MS - 1)))
        );
        // The wait starts when the failed commands were over.
        s.close_later(5 * RETRY_MS);
        assert_eq!(
            s.tick(&mut io, 5 * RETRY_MS + 1),
            Ok((false, Some(RETRY_MS - 1)))
        );
        // A failure of something else does not put it off.
        s.close_later(5 * RETRY_MS + 1);
        assert_eq!(s.pairing_until(), Some(6 * RETRY_MS));
        io.fail_led = false;
        assert_eq!(s.tick(&mut io, 6 * RETRY_MS), Ok((true, None)));
        // Nothing to close: nothing happens.
        s.close_later(6 * RETRY_MS);
        assert!(!s.pairing());
        // A window that could not be closed is opened anew, not extended.
        io.fail_led = true;
        assert!(s.open_pairing(&mut io, 0, PAIRING_MS).is_err());
        io.fail_led = false;
        io.ops.clear();
        assert_eq!(s.open_pairing(&mut io, 10, PAIRING_MS), Ok(true));
        assert_eq!(io.ops.last().map(|s| s.as_str()), Some("led 0"));
        assert_eq!(s.pairing_until(), Some(10 + PAIRING_MS));
        assert_eq!(s.disable_pairing(&mut io, 20), Ok(true));
        // Removal fails: the slot stays taken and tick retries it.
        s.handle(&mut io, Event::Association(PAD_A), 0).unwrap();
        io.fail_mcu = true;
        assert!(s.handle(&mut io, Event::ClientLost(1), 0).is_err());
        assert_eq!(s.client_count(), 1);
        assert_eq!(s.tick(&mut io, 0), Ok((false, Some(RETRY_MS))));
        // A failing retry does not keep a pairing window open.
        s.pairing_until = Some(0);
        assert_eq!(s.tick(&mut io, 0), Err(RadioError::Io("timeout")));
        assert!(s.pairing(), "closing failed, window kept for the next try");
        io.fail_mcu = false;
        // Removal retried first, then the window closes in the same call.
        assert_eq!(s.tick(&mut io, RETRY_MS), Ok((true, None)));
        assert_eq!((s.client_count(), s.stats.removals), (0, 1));
        // A late removal of the last client outside a window turns the LED off.
        s.handle(&mut io, Event::Association(PAD_A), 0).unwrap();
        io.fail_mcu = true;
        let _ = s.handle(&mut io, Event::ClientLost(1), 0);
        io.fail_mcu = false;
        io.ops.clear();
        assert_eq!(s.tick(&mut io, 2 * RETRY_MS), Ok((false, None)));
        assert_eq!(io.ops.last().map(|s| s.as_str()), Some("led 2"));
        // While a removal is pending, tick asks to run again.
        s.handle(&mut io, Event::Association(PAD_A), 0).unwrap();
        io.fail_mcu = true;
        let _ = s.handle(&mut io, Event::Disassociation(1), 0);
        let _ = s.tick(&mut io, 0);
        io.fail_mcu = false;
        assert_eq!(s.pending_removal, 1);
    }

    #[test]
    fn failed_response_rolls_back_and_full_table_is_reported() {
        let mut s = session();
        let mut io = Rec {
            fail_packets: true,
            ..Rec::default()
        };
        assert_eq!(
            s.handle(&mut io, Event::Association(PAD_A), 0),
            Err(RadioError::Io("usb"))
        );
        assert_eq!(io.ops[2], "ms 2 0", "rollback removes the firmware client");
        assert_eq!((s.client_count(), s.stats.failures), (0, 1));
        // The rollback fails too: the slot stays taken until it worked.
        let mut s = session();
        io.fail_mcu = true;
        assert!(s.handle(&mut io, Event::Association(PAD_A), 0).is_err());
        assert_eq!((s.client_count(), s.pending_removal), (1, 1));
        assert_eq!(s.tick(&mut io, 0), Ok((false, Some(RETRY_MS))));
        assert!(s.removal_pending(1) && !s.removal_pending(2));
        // Not again before the retry is due, however often tick runs.
        let failures = s.stats.failures;
        assert_eq!(s.tick(&mut io, RETRY_MS - 1), Ok((false, Some(1))));
        assert_eq!(s.stats.failures, failures);
        io.fail_mcu = false;
        assert_eq!(s.tick(&mut io, RETRY_MS), Ok((false, None)));
        assert_eq!((s.client_count(), s.pending_removal), (0, 0));
        let mut s = session();
        let mut io = Rec::default();
        for i in 0..MAX_CLIENTS {
            let mut a = PAD_A;
            a[5] = i;
            s.handle(&mut io, Event::Association(a), 0).unwrap();
        }
        assert_eq!(
            s.handle(&mut io, Event::Association(PAD_B), 0),
            Err(RadioError::TableFull)
        );
    }

    #[test]
    fn a_client_that_says_nothing_is_due_after_the_time() {
        let mut s = session();
        let mut io = Rec::default();
        assert_eq!(s.silent(0), Err(None));
        s.handle(&mut io, Event::Association(PAD_A), 1000).unwrap();
        s.handle(&mut io, Event::Association(PAD_B), 6000).unwrap();
        let end = 1000 + SILENT_MS;
        assert_eq!(s.silent(1000), Err(Some(SILENT_MS)));
        assert_eq!(s.silent(end - 1), Err(Some(1)));
        assert_eq!(s.silent(end), Ok(1));
        // Removed as when the receiver reports a loss; the light is still
        // for the other one.
        io.ops.clear();
        s.give_up(1);
        assert_eq!(
            s.handle(&mut io, Event::ClientLost(1), end),
            Ok(Outcome::Removed(1))
        );
        assert_eq!(io.ops.first().map(|s| s.as_str()), Some("ms 2 0"));
        assert_eq!(io.ops.last().map(|s| s.as_str()), Some("led 1"));
        assert_eq!(s.silent(end), Err(Some(5000)));
        // One message is enough, whatever comes after it.
        s.heard(2);
        assert_eq!(s.silent(u64::MAX), Err(None));
        // Nobody: nothing happens.
        s.heard(0);
        s.heard(1);
        s.heard(MAX_CLIENTS + 1);
        // Joining again starts the time again.
        s.handle(&mut io, Event::Association(PAD_B), 90_000)
            .unwrap();
        assert_eq!(s.silent(90_000 + SILENT_MS), Ok(1));
        io.ops.clear();
        s.handle(&mut io, Event::ClientLost(1), 90_000 + SILENT_MS)
            .unwrap();
        assert_eq!(io.ops.last().map(|s| s.as_str()), Some("led 2"));
        assert_eq!(s.silent(u64::MAX), Err(None));
    }

    #[test]
    fn a_failed_removal_of_a_silent_client_is_left_to_tick() {
        let mut s = session();
        let mut io = Rec::default();
        s.handle(&mut io, Event::Association(PAD_A), 0).unwrap();
        io.fail_mcu = true;
        s.give_up(1);
        assert!(s.handle(&mut io, Event::ClientLost(1), SILENT_MS).is_err());
        assert_eq!(s.silent(SILENT_MS), Err(None), "not removed twice");
        io.fail_mcu = false;
        assert_eq!(s.tick(&mut io, 40_000), Ok((false, None)));
        assert_eq!(s.client_count(), 0);
        assert_eq!(io.ops.last().map(|s| s.as_str()), Some("led 2"));
        // The slot rests from then on.
        s.handle(
            &mut io,
            Event::Association(PAD_A),
            40_000 + SLOT_REST_MS - 1,
        )
        .unwrap();
        assert_eq!((s.client(1), s.client(2)), (None, Some(PAD_A)));
    }

    #[test]
    fn a_slot_given_up_rests_while_another_is_free() {
        let mut s = session();
        let mut io = Rec::default();
        s.handle(&mut io, Event::Association(PAD_A), 0).unwrap();
        s.give_up(1);
        s.handle(&mut io, Event::ClientLost(1), 5000).unwrap();
        s.handle(&mut io, Event::Association(PAD_B), 5000).unwrap();
        // The late report hits nobody.
        assert_eq!(
            s.handle(&mut io, Event::ClientLost(1), 5001),
            Ok(Outcome::UnknownLoss(1))
        );
        assert_eq!(s.client(2), Some(PAD_B));
        s.handle(&mut io, Event::Association(PAD_A), 5000 + SLOT_REST_MS)
            .unwrap();
        assert_eq!(s.client(1), Some(PAD_A));
        // One that left by itself is free at once.
        s.handle(&mut io, Event::ClientLost(1), 7000).unwrap();
        s.handle(&mut io, Event::Association(PAD_A), 7000).unwrap();
        assert_eq!(s.client(1), Some(PAD_A));

        // So does the slot of a failed association.
        let mut s = session();
        io.fail_packets = true;
        assert!(s.handle(&mut io, Event::Association(PAD_A), 0).is_err());
        io.fail_packets = false;
        s.handle(&mut io, Event::Association(PAD_A), 1).unwrap();
        assert_eq!((s.client(1), s.client(2)), (None, Some(PAD_A)));
        // It is better than none.
        for i in 0..MAX_CLIENTS - 1 {
            s.handle(&mut io, Event::Association([2, 0, 0, 0, 0, i]), 2)
                .unwrap();
        }
        assert_eq!(s.client_count(), usize::from(MAX_CLIENTS));
    }

    #[test]
    fn frames_of_the_client_before_are_a_strangers() {
        let mut s = session();
        let mut io = Rec::default();
        let data = Event::Data {
            wcid: 1,
            protected: false,
            epoch: 0,
            len: 4,
        };
        assert!(!s.is_stranger(data, Some(PAD_A)), "an empty slot");
        s.handle(&mut io, Event::Association(PAD_B), 0).unwrap();
        for event in [
            data,
            Event::Disassociation(1),
            Event::EncryptionRequest(1),
            Event::SurveyReply {
                wcid: 1,
                channel: 36,
                networks: 0,
            },
        ] {
            assert!(s.is_stranger(event, Some(PAD_A)), "{event:?}");
            assert!(!s.is_stranger(event, Some(PAD_B)) && !s.is_stranger(event, None));
        }
        assert!(!s.is_stranger(Event::ClientLost(1), Some(PAD_A)));
        assert!(!s.is_stranger(Event::Association(PAD_A), Some(PAD_A)));
    }

    #[test]
    fn gip_and_command_payloads_match_xone() {
        let gip = [0x04, 0x20, 0x01, 0x00];
        let p = gip_payload(RX, 2, PAD_A, false, &gip).unwrap();
        let p = p.as_slice();
        assert_eq!(&p[..8], &[0, 0, 0, 1, 0, 0, 0, 0], "queue 0, slot wcid-1");
        assert_eq!(&p[8..16], &[0xa0, 0x00, 0x00, 0x20, 0x01, 0x01, 30, 0]);
        let h = &p[28..];
        assert_eq!(&h[0..4], &[0x88, 0x02, 144, 0]);
        assert_eq!(&h[4..10], &PAD_A);
        assert_eq!(&h[10..16], &RX);
        assert_eq!(&h[16..22], &RX);
        assert_eq!(&h[22..28], &[0; 6]);
        assert_eq!(&h[28..], &gip);
        let protected = gip_payload(RX, 2, PAD_A, true, &gip).unwrap();
        assert_eq!(&protected.as_slice()[28..30], &[0x88, 0x42]);
        assert!(gip_payload(RX, 2, PAD_A, false, &[0; MAX_GIP + 1]).is_none());
        let c = client_command_payload(RX, 1, PAD_A, CLIENT_ENABLE_ENCRYPTION, &[0, 0]);
        let c = c.as_slice();
        assert_eq!(&c[..8], &[0; 8]);
        assert_eq!(&c[8..16], &[0xa0, 0x00, 0x00, 0x20, 0x01, 0x00, 28, 0]);
        assert_eq!(&c[28..30], &[0x70, 0x00]);
        assert_eq!(&c[52..], &[0x70, 0x10, 0, 0]);
    }

    #[derive(Default)]
    struct Raw {
        mcu: Vec<(u8, Vec<u8>)>,
        packets: Vec<Vec<u8>>,
    }

    impl Mt for Raw {
        type Error = ();
        fn read(&mut self, _: u32) -> Result<u32, ()> {
            Ok(0)
        }
        fn write(&mut self, _: u32, _: u32) -> Result<(), ()> {
            Ok(())
        }
        fn mcu(&mut self, c: u8, p: &[u8]) -> Result<(), ()> {
            self.mcu.push((c, p.to_vec()));
            Ok(())
        }
        fn packet(&mut self, m: &[u8]) -> Result<(), ()> {
            self.packets.push(m.to_vec());
            Ok(())
        }
        fn sleep_ms(&mut self, _: u32) {}
    }

    #[test]
    fn a_simulated_client_can_stay_off_the_air() {
        let mut s = session();
        let mut mt = Raw::default();
        s.handle(&mut mt, Event::Association(PAD_A), 0).unwrap();
        s.handle(&mut mt, Event::Association(PAD_B), 0).unwrap();
        s.keep_off_air(2);
        assert_eq!(s.install_key(&mut mt, 2, &[7; 16]), Ok(true));
        mt = Raw::default();
        assert_eq!(s.send_gip(&mut mt, 2, &[1]), Ok(true));
        assert_eq!(s.ask_survey(&mut mt, 2, 36), Ok(true));
        assert_eq!(
            s.handle(&mut mt, Event::EncryptionRequest(2), 0),
            Ok(Outcome::EncryptionEnabled(2))
        );
        assert!(s.is_protected(2) && mt.packets.is_empty());
        assert_eq!(s.send_gip(&mut mt, 1, &[1]), Ok(true));
        assert_eq!(mt.packets.len(), 1);
        // The next one in the slot is another client.
        s.handle(&mut mt, Event::Disassociation(2), 0).unwrap();
        s.handle(&mut mt, Event::Association(PAD_B), 0).unwrap();
        let before = mt.packets.len();
        s.send_gip(&mut mt, 2, &[1]).unwrap();
        assert_eq!(mt.packets.len(), before + 1);
    }

    #[test]
    fn an_encryption_request_waits_for_a_key_that_failed() {
        let mut s = session();
        let mut io = Rec::default();
        s.handle(&mut io, Event::Association(PAD_A), 0).unwrap();
        let ask = Event::EncryptionRequest(1);
        let early = Ok(Outcome::EarlyEncryptionRequest(1));
        // Before any try it is only refused.
        assert_eq!(s.handle(&mut io, ask, 0), early);
        assert!(!s.take_asked(1));
        io.fail_mcu = true;
        assert!(s.install_key(&mut io, 1, &[7; 16]).is_err());
        assert_eq!(s.handle(&mut io, ask, 0), early);
        io.fail_mcu = false;
        assert_eq!(s.install_key(&mut io, 1, &[7; 16]), Ok(true));
        assert!(s.take_asked(1) && !s.take_asked(1));
        assert_eq!(s.handle(&mut io, ask, 0), Ok(Outcome::EncryptionEnabled(1)));
    }

    #[test]
    fn gip_key_and_encryption_on_an_associated_client() {
        let mut s = session();
        let mut mt = Raw::default();
        // Nothing for an empty slot.
        assert_eq!(s.send_gip(&mut mt, 1, &[1, 2]), Ok(false));
        assert_eq!(s.install_key(&mut mt, 1, &[7; 16]), Ok(false));
        assert_eq!(
            s.handle(&mut mt, Event::EncryptionRequest(1), 0),
            Ok(Outcome::UnknownEncryptionRequest(1))
        );
        assert!(mt.packets.is_empty() && mt.mcu.is_empty());
        s.handle(&mut mt, Event::Association(PAD_A), 0).unwrap();
        mt = Raw::default();
        let gip = [0x04, 0x20, 0x01, 0x00];
        assert_eq!(s.send_gip(&mut mt, 1, &gip), Ok(true));
        // MCU command 0, sequence 0: type command, CPU TX port, length.
        let m = &mt.packets[0];
        let len = 8 + 20 + 28 + gip.len();
        assert_eq!(&m[..4], &(0x5000_0000u32 | len as u32).to_le_bytes());
        assert_eq!(&m[4 + 28..4 + 30], &[0x88, 0x02]);
        assert_eq!(m.len(), mcu::packet_len(len));
        assert_eq!(
            s.handle(&mut mt, Event::EncryptionRequest(1), 0),
            Ok(Outcome::EarlyEncryptionRequest(1))
        );
        assert!(!s.is_protected(1) && mt.packets.len() == 1);
        assert_eq!(s.install_key(&mut mt, 1, &[7; 16]), Ok(true));
        assert_eq!(mt.mcu.len(), 3);
        assert_eq!(&mt.mcu[0].1[..4], &(0x8020u32 + 0x41_0000).to_le_bytes());
        assert_eq!(&mt.mcu[0].1[4..], &[7; 16]);
        assert_eq!(&mt.mcu[1].1[4..], &[1, 0, 0, 0x20, 0, 0, 0, 0]);
        assert_eq!(&mt.mcu[2].1[4..], &[9, 0, 0, 0]);
        assert_eq!(
            s.handle(&mut mt, Event::EncryptionRequest(1), 0),
            Ok(Outcome::EncryptionEnabled(1))
        );
        let c = mt.packets.last().unwrap();
        assert_eq!(&c[4 + 52..4 + 56], &[0x70, 0x10, 0, 0]);
        s.send_gip(&mut mt, 1, &gip).unwrap();
        assert_eq!(&mt.packets.last().unwrap()[4 + 28..4 + 30], &[0x88, 0x42]);
        // A new client in the slot starts unprotected.
        s.handle(&mut mt, Event::Disassociation(1), 0).unwrap();
        s.handle(&mut mt, Event::Association(PAD_B), 0).unwrap();
        s.send_gip(&mut mt, 1, &gip).unwrap();
        assert_eq!(&mt.packets.last().unwrap()[4 + 28..4 + 30], &[0x88, 0x02]);
    }

    #[test]
    fn led_failure_does_not_undo_association_or_removal() {
        let mut s = session();
        let mut io = Rec {
            fail_led: true,
            ..Rec::default()
        };
        assert_eq!(
            s.handle(&mut io, Event::Association(PAD_A), 0),
            Ok(Outcome::Associated {
                wcid: 1,
                last: 0x81,
                repeat_of: None
            })
        );
        assert_eq!(s.client(1), Some(PAD_A));
        assert_eq!(
            s.handle(&mut io, Event::ClientLost(1), 0),
            Ok(Outcome::Removed(1))
        );
        assert_eq!(s.client(1), None);
        assert_eq!(s.stats.failures, 2);
        // The LED is set again until it worked.
        assert_eq!(s.tick(&mut io, 0), Ok((false, Some(RETRY_MS))));
        assert_eq!(s.tick(&mut io, 1), Ok((false, Some(RETRY_MS - 1))));
        assert_eq!(s.stats.failures, 3);
        io.fail_led = false;
        io.ops.clear();
        assert_eq!(s.tick(&mut io, RETRY_MS), Ok((false, None)));
        assert_eq!(io.ops, ["led 2"]);
        io.ops.clear();
        assert_eq!(s.tick(&mut io, 2 * RETRY_MS), Ok((false, None)));
        assert!(io.ops.is_empty());
    }
}
