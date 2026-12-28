// SPDX-License-Identifier: GPL-2.0-or-later
//! Decoding of the receiver's IN messages into client events.
//!
//! Layouts follow xone's `transport/mt76.c` and `transport/dongle.c`
//! (`xone_mt76_*` event and WLAN receive paths) via ruxone-us
//! `crates/radio`. Every offset is bounds-checked; anything not understood
//! decodes to `None`. Pure `core` code, unit-tested on the host. Runs in URB
//! completion context, so it must stay allocation-free and bounded.

use crate::mcu;

/// Client slots (WCID 1..=16).
pub(crate) const MAX_CLIENTS: u8 = 16;
/// Size of an event in its record.
const EVENT_LEN: usize = 8;
/// Size of an event record: the event and the sender of its frame (zero if
/// not known); a data record is followed by its body.
pub(crate) const RECORD_LEN: usize = EVENT_LEN + 6;
/// Largest data body passed on (one 802.11 MSDU, the GIP layer's bound).
pub(crate) const MAX_BODY: usize = 2304;
/// Largest message the receiver sends (one bulk IN buffer).
const MAX_MESSAGE: usize = 0x8400;
const FCE_LENGTH: usize = 4;
const RXWI_LENGTH: usize = 32;

const EVT_BUTTON: u32 = 0x04;
const EVT_PACKET_RX: u32 = 0x0c;
const EVT_CLIENT_LOST: u32 = 0x0e;

/// What a message means to the client logic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Event {
    /// The receiver's pair button was pressed.
    PairingButton,
    /// The firmware lost a client.
    ClientLost(u8),
    /// Association request from an address.
    Association([u8; 6]),
    /// A client disassociated.
    Disassociation(u8),
    /// Pair request (Microsoft management frame `70 01`).
    PairRequest([u8; 6]),
    /// A client asks for encryption (`70 10`).
    EncryptionRequest(u8),
    /// Data frame from a client with `len` bytes of GIP data (the frame
    /// body, which follows the record in the event queue). `epoch` is the
    /// number of channel moves finished when it was received (wraps).
    Data {
        wcid: u8,
        protected: bool,
        epoch: u8,
        len: u16,
    },
    /// A client's answer to a channel switch notice (`70 04`): its status
    /// (0: accepted), the channel and the low word of the switch time.
    SwitchReply {
        wcid: u8,
        status: u8,
        channel: u8,
        tsf_low: u32,
    },
    /// A client's answer to a survey request (`70 08`): how many networks
    /// it found on the channel.
    SurveyReply { wcid: u8, channel: u8, networks: u8 },
}

impl Event {
    /// The client slot a frame came in for; `None` for an event that is not a
    /// client's frame.
    pub(crate) fn slot(self) -> Option<u8> {
        match self {
            Self::Disassociation(wcid)
            | Self::EncryptionRequest(wcid)
            | Self::Data { wcid, .. }
            | Self::SwitchReply { wcid, .. }
            | Self::SurveyReply { wcid, .. } => Some(wcid),
            _ => None,
        }
    }

    /// Fixed-size record for the shim's event queue; `sender`: see
    /// [`Received::sender`].
    pub(crate) fn to_record(self, sender: Option<[u8; 6]>) -> [u8; RECORD_LEN] {
        let mut record = [0u8; RECORD_LEN];
        let (r, from) = record.split_at_mut(EVENT_LEN);
        from.copy_from_slice(&sender.unwrap_or_default());
        match self {
            Self::PairingButton => r[0] = 1,
            Self::ClientLost(w) => r[..2].copy_from_slice(&[2, w]),
            Self::Association(a) => {
                r[0] = 3;
                r[2..].copy_from_slice(&a);
            }
            Self::Disassociation(w) => r[..2].copy_from_slice(&[4, w]),
            Self::PairRequest(a) => {
                r[0] = 5;
                r[2..].copy_from_slice(&a);
            }
            Self::EncryptionRequest(w) => r[..2].copy_from_slice(&[6, w]),
            Self::Data {
                wcid,
                protected,
                epoch,
                len,
            } => {
                // RUXONE_EVENT_DATA in ruxone_shim.h.
                r[..4].copy_from_slice(&[7, wcid, u8::from(protected), epoch]);
                r[4..6].copy_from_slice(&len.to_le_bytes());
            }
            Self::SwitchReply {
                wcid,
                status,
                channel,
                tsf_low,
            } => {
                r[..4].copy_from_slice(&[8, wcid, status, channel]);
                r[4..].copy_from_slice(&tsf_low.to_le_bytes());
            }
            Self::SurveyReply {
                wcid,
                channel,
                networks,
            } => r[..4].copy_from_slice(&[9, wcid, channel, networks]),
        }
        record
    }

    pub(crate) fn from_record(record: [u8; RECORD_LEN]) -> Option<(Self, Option<[u8; 6]>)> {
        let (r, from) = record.split_at(EVENT_LEN);
        let mut a = [0u8; 6];
        a.copy_from_slice(from);
        let sender = unicast(a);
        a.copy_from_slice(&r[2..]);
        let event = match r[0] {
            1 => Self::PairingButton,
            2 => Self::ClientLost(r[1]),
            3 => Self::Association(a),
            4 => Self::Disassociation(r[1]),
            5 => Self::PairRequest(a),
            6 => Self::EncryptionRequest(r[1]),
            7 => Self::Data {
                wcid: r[1],
                protected: r[2] != 0,
                epoch: r[3],
                len: u16::from_le_bytes([r[4], r[5]]),
            },
            8 => Self::SwitchReply {
                wcid: r[1],
                status: r[2],
                channel: r[3],
                tsf_low: u32::from_le_bytes([r[4], r[5], r[6], r[7]]),
            },
            9 => Self::SurveyReply {
                wcid: r[1],
                channel: r[2],
                networks: r[3],
            },
            _ => return None,
        };
        Some((event, sender))
    }
}

/// A decoded message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Received<'a> {
    pub(crate) event: Event,
    /// Who sent the frame (address 2), for the events with a
    /// [slot](Event::slot): the receiver may still deliver a frame of the
    /// controller that had the slot before.
    pub(crate) sender: Option<[u8; 6]>,
    /// Of a data frame, else empty.
    pub(crate) body: &'a [u8],
}

impl From<Event> for Received<'_> {
    fn from(event: Event) -> Self {
        Self {
            event,
            sender: None,
            body: &[],
        }
    }
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn wcid(w: u8) -> Option<u8> {
    (1..=MAX_CLIENTS).contains(&w).then_some(w)
}

fn unicast(a: [u8; 6]) -> Option<[u8; 6]> {
    (a != [0; 6] && a[0] & 1 == 0).then_some(a)
}

/// Decode one complete IN transfer (either endpoint) into an event and,
/// for a data frame, its body (empty otherwise). Answers to numbered MCU
/// commands are not events (see [`mcu::classify_answer`]). `radio` is the
/// receiver's address once the radio is up: association requests count
/// only when addressed to it (RA or BSSID), since the promiscuous RX filter
/// of the pairing window also passes other networks' requests. Without it
/// they are dropped. Data bodies longer than [`MAX_BODY`] are dropped.
pub(crate) fn decode(message: &[u8], radio: Option<[u8; 6]>) -> Option<Received<'_>> {
    if message.len() > MAX_MESSAGE || message.len() < FCE_LENGTH * 2 {
        return None;
    }
    if mcu::classify_answer(message).is_some() {
        return None;
    }
    let info = le32(message);
    let payload = &message[FCE_LENGTH..message.len() - FCE_LENGTH];
    match (info >> 27) & 0x07 {
        0 => decode_wlan(payload, radio),
        1 => match (info >> 20) & 0x0f {
            EVT_BUTTON => Some(Event::PairingButton.into()),
            EVT_PACKET_RX => decode_wlan(payload, radio),
            EVT_CLIENT_LOST => Some(Event::ClientLost(wcid(*payload.first()?)?).into()),
            _ => None,
        },
        _ => None,
    }
}

/// RX information word (bits as in mt76): the receiver decrypted the frame.
const RXINFO_DECRYPT: u32 = 1 << 16;
/// ICV or MIC error.
const RXINFO_ERRORS: u32 = 1 << 9 | 1 << 10;

fn decode_wlan(input: &[u8], radio: Option<[u8; 6]>) -> Option<Received<'_>> {
    let rxwi = input.get(..RXWI_LENGTH)?;
    let rxinfo = le32(rxwi);
    let control = le32(&rxwi[4..]);
    // Masked to eight bits.
    let w = (control & 0xff) as u8;
    let frame_length = ((control >> 16) & 0x3fff) as usize;
    let pad = if rxinfo & (1 << 14) != 0 { 2 } else { 0 };
    let frame = &input[RXWI_LENGTH..];
    // Control frames and frames longer than the delivered data (the
    // receiver's own beacon loopback, seen in userspace) are dropped, as in xone.
    if frame_length < 24 || frame.len() < frame_length + pad {
        return None;
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    if fc & 0x0300 == 0x0300 || fc & 0x8000 != 0 {
        return None;
    }
    let kind = fc & 0x00fc;
    let header = if kind == 0x88 { 26 } else { 24 };
    if frame_length < header {
        return None;
    }
    let body = &frame[header + pad..frame_length + pad];
    let mut address = [0u8; 6];
    address.copy_from_slice(&frame[10..16]);
    let event = match kind {
        0x88 => {
            if body.len() > MAX_BODY {
                return None;
            }
            // Anybody can set the header's bit. Every protected frame in USB
            // captures had the receiver's word that it was decrypted, and
            // none an error.
            let protected = fc & 0x4000 != 0;
            if protected && rxinfo & RXINFO_ERRORS != 0 {
                return None;
            }
            return Some(Received {
                event: Event::Data {
                    wcid: wcid(w)?,
                    protected: protected && rxinfo & RXINFO_DECRYPT != 0,
                    // Set by the caller.
                    epoch: 0,
                    // At most MAX_BODY.
                    len: body.len() as u16,
                },
                sender: Some(unicast(address)?),
                body,
            });
        }
        0x00 => {
            let radio = radio?;
            if frame[4..10] != radio && frame[16..22] != radio {
                return None;
            }
            Event::Association(unicast(address)?)
        }
        0xa0 => Event::Disassociation(wcid(w)?),
        0x70 => match body {
            [0x70, 0x01, ..] => Event::PairRequest(unicast(address)?),
            [0x70, 0x10, ..] => Event::EncryptionRequest(wcid(w)?),
            [0x70, 0x04, status, channel, a, b, c, d, _, _, _, _] => Event::SwitchReply {
                wcid: wcid(w)?,
                status: *status,
                channel: *channel,
                tsf_low: u32::from_le_bytes([*a, *b, *c, *d]),
            },
            [0x70, 0x08, rest @ ..] => {
                let (channel, networks) = survey_reply(rest)?;
                Event::SurveyReply {
                    wcid: wcid(w)?,
                    channel,
                    networks,
                }
            }
            _ => return None,
        },
        _ => return None,
    };
    Some(Received {
        event,
        // A frame that names nobody is nobody's.
        sender: match event.slot() {
            Some(_) => Some(unicast(address)?),
            None => None,
        },
        body: &[],
    })
}

/// Channel and network count of a survey reply (after `70 08`). The list
/// form has nine bytes per network and one trailing byte. The short form
/// was also seen with a nonzero count and no list: that says nothing, so it
/// only counts when it found no network.
fn survey_reply(body: &[u8]) -> Option<(u8, u8)> {
    match body {
        [0, channel, 1, count, list @ ..] if list.len() == 9 * usize::from(*count) + 1 => {
            Some((*channel, *count))
        }
        [0, channel, 3, 0, _] => Some((*channel, 0)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const PAD: [u8; 6] = [0x7e, 0xed, 0, 0x0a, 0x0b, 0x0c];
    const RX: [u8; 6] = [0x62, 0x45, 0xbd, 1, 2, 3];
    const OTHER: [u8; 6] = [0x62, 0x45, 0xbd, 9, 9, 9];

    fn decode(message: &[u8]) -> Option<Event> {
        super::decode(message, Some(RX)).map(|r| r.event)
    }

    fn wlan(port_event: u32, w: u8, fc: u16, body: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&fc.to_le_bytes());
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&RX);
        frame.extend_from_slice(&PAD);
        frame.extend_from_slice(&RX);
        frame.extend_from_slice(&[0; 2]);
        if fc & 0xfc == 0x88 {
            frame.extend_from_slice(&[0; 2]);
        }
        frame.extend_from_slice(body);
        let mut m = Vec::new();
        m.extend_from_slice(&port_event.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&(u32::from(w) | ((frame.len() as u32) << 16)).to_le_bytes());
        m.extend_from_slice(&[0; 24]);
        m.extend_from_slice(&frame);
        m.extend_from_slice(&[0; 4]);
        m
    }

    #[test]
    fn decodes_client_events() {
        assert_eq!(
            decode(&wlan(0, 0xff, 0x0000, &[0; 8])),
            Some(Event::Association(PAD))
        );
        assert_eq!(
            decode(&wlan(0, 0, 0x0070, &[0x70, 0x01, 0])),
            Some(Event::PairRequest(PAD))
        );
        assert_eq!(
            decode(&wlan(0, 2, 0x0070, &[0x70, 0x10])),
            Some(Event::EncryptionRequest(2))
        );
        assert_eq!(
            decode(&wlan(0, 3, 0x00a0, &[2, 0])),
            Some(Event::Disassociation(3))
        );
        // Protected: the header's bit and the receiver's word (bit 16); an
        // ICV or MIC error (bits 9 and 10) drops the frame.
        let data = |fc, rxinfo: u32| {
            let mut m = wlan(0, 1, fc, &[1, 2, 3]);
            m[4..8].copy_from_slice(&rxinfo.to_le_bytes());
            match super::decode(&m, Some(RX)) {
                Some(Received {
                    event:
                        Event::Data {
                            wcid: 1,
                            protected,
                            epoch: 0,
                            len: 3,
                        },
                    sender: Some(PAD),
                    body: [1, 2, 3],
                }) => Some(protected),
                None => None,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(data(0x4288, 1 << 16), Some(true));
        assert_eq!(data(0x4288, 0), Some(false));
        assert_eq!(data(0x0288, 1 << 16), Some(false));
        assert_eq!(data(0x4288, 1 << 16 | 1 << 9), None);
        assert_eq!(data(0x4288, 1 << 16 | 1 << 10), None);
        // Padded data (RXWI L2PAD): the padding is not part of the body.
        let mut m = wlan(0, 2, 0x0088, &[9, 9, 0x20, 0, 1, 0]);
        m[5] |= 1 << 6;
        let control = u32::from_le_bytes([m[8], m[9], m[10], m[11]]) - (2 << 16);
        m[8..12].copy_from_slice(&control.to_le_bytes());
        assert_eq!(
            super::decode(&m, Some(RX)).map(|r| r.body.to_vec()),
            Some(std::vec![0x20, 0, 1, 0])
        );
        // Bodies beyond MAX_BODY are dropped.
        assert_eq!(decode(&wlan(0, 1, 0x0088, &[0; MAX_BODY + 1])), None);
        assert!(decode(&wlan(0, 1, 0x0088, &[0; MAX_BODY])).is_some());
        // WLAN through the command endpoint (event 0x0c on port 1).
        let cmd = (1 << 27) | (EVT_PACKET_RX << 20);
        assert_eq!(
            decode(&wlan(cmd, 0xff, 0x0000, &[0; 8])),
            Some(Event::Association(PAD))
        );
        let mut button = [0u8; 8];
        button[..4].copy_from_slice(&((1u32 << 27) | (EVT_BUTTON << 20)).to_le_bytes());
        assert_eq!(decode(&button), Some(Event::PairingButton));
        let mut lost = [0u8; 12];
        lost[..4].copy_from_slice(&((1u32 << 27) | (EVT_CLIENT_LOST << 20)).to_le_bytes());
        lost[4] = 5;
        assert_eq!(decode(&lost), Some(Event::ClientLost(5)));
    }

    #[test]
    fn ignores_answers_and_malformed_input() {
        // Answer to numbered command 3 (done).
        let mut answer = [0u8; 8];
        answer[..4].copy_from_slice(&((1u32 << 27) | (3 << 16)).to_le_bytes());
        assert_eq!(decode(&answer), None);
        assert_eq!(decode(&[0; 4]), None);
        assert_eq!(decode(&std::vec![0u8; MAX_MESSAGE + 1]), None);
        // Bad slot, multicast address, control frame, unknown subtype.
        assert_eq!(decode(&wlan(0, 0, 0x00a0, &[])), None);
        assert_eq!(decode(&wlan(0, 17, 0x0088, &[])), None);
        let mut m = wlan(0, 0, 0x0000, &[0; 8]);
        m[4 + 32 + 10] |= 1;
        assert_eq!(decode(&m), None);
        assert_eq!(decode(&wlan(0, 1, 0x0080, &[0; 12])), None);
        assert_eq!(decode(&wlan(0, 1, 0x0070, &[0x70, 0x07])), None);
        assert_eq!(decode(&wlan(0, 1, 0x0388, &[])), None);
        // RXWI length beyond the delivered data.
        let mut m = wlan(0, 0, 0x0000, &[0; 8]);
        m[4 + 6] = 0xff;
        assert_eq!(decode(&m), None);
        // Lost client 0 and an empty lost message.
        let mut lost = [0u8; 12];
        lost[..4].copy_from_slice(&((1u32 << 27) | (EVT_CLIENT_LOST << 20)).to_le_bytes());
        assert_eq!(decode(&lost), None);
        assert_eq!(decode(&lost[..8]), None);
    }

    #[test]
    fn decodes_channel_replies() {
        let tsf = 0x1_0203_0405u64.to_le_bytes();
        let mut switch = std::vec![0x70, 4, 0, 153];
        switch.extend(tsf);
        assert_eq!(
            decode(&wlan(0, 2, 0x0070, &switch)),
            Some(Event::SwitchReply {
                wcid: 2,
                status: 0,
                channel: 153,
                tsf_low: 0x0203_0405
            })
        );
        assert_eq!(decode(&wlan(0, 2, 0x0070, &switch[..11])), None);
        assert_eq!(decode(&wlan(0, 0, 0x0070, &switch)), None);
        let survey = |body: &[u8]| match decode(&wlan(0, 1, 0x0070, body)) {
            Some(Event::SurveyReply {
                wcid: 1,
                channel,
                networks,
            }) => Some((channel, networks)),
            None => None,
            other => panic!("{other:?}"),
        };
        assert_eq!(survey(&[0x70, 8, 0, 153, 3, 0, 0xa0]), Some((153, 0)));
        assert_eq!(survey(&[0x70, 8, 0, 153, 1, 0, 0xa0]), Some((153, 0)));
        let mut one = std::vec![0x70, 8, 0, 48, 1, 1];
        one.extend([0; 10]);
        assert_eq!(survey(&one), Some((48, 1)));
        assert_eq!(survey(&one[..15]), None);
        // A count without its list, a failed survey, too short.
        assert_eq!(survey(&[0x70, 8, 0, 153, 3, 22, 0xa0]), None);
        assert_eq!(survey(&[0x70, 8, 1, 153, 3, 0, 0xa0]), None);
        assert_eq!(survey(&[0x70, 8]), None);
    }

    #[test]
    fn association_requests_only_for_the_receiver() {
        let at = |ra: [u8; 6], bssid: [u8; 6]| {
            let mut m = wlan(0, 0xff, 0x0000, &[0; 8]);
            m[4 + 32 + 4..4 + 32 + 10].copy_from_slice(&ra);
            m[4 + 32 + 16..4 + 32 + 22].copy_from_slice(&bssid);
            m
        };
        assert_eq!(decode(&at(OTHER, OTHER)), None);
        assert_eq!(decode(&at(RX, OTHER)), Some(Event::Association(PAD)));
        assert_eq!(decode(&at(OTHER, RX)), Some(Event::Association(PAD)));
        // Before the radio is up nothing is addressed to it.
        assert_eq!(super::decode(&at(RX, RX), None), None);
        // Pair requests are not filtered (their RA is not established).
        let mut m = wlan(0, 0, 0x0070, &[0x70, 0x01, 0]);
        m[4 + 32 + 4..4 + 32 + 10].copy_from_slice(&OTHER);
        assert_eq!(decode(&m), Some(Event::PairRequest(PAD)));
    }

    #[test]
    fn records_round_trip() {
        for e in [
            Event::PairingButton,
            Event::ClientLost(16),
            Event::Association(PAD),
            Event::Disassociation(1),
            Event::PairRequest(PAD),
            Event::EncryptionRequest(2),
            Event::Data {
                wcid: 3,
                protected: true,
                epoch: 255,
                len: 2304,
            },
            Event::SwitchReply {
                wcid: 16,
                status: 1,
                channel: 165,
                tsf_low: 0x8000_0001,
            },
            Event::SurveyReply {
                wcid: 1,
                channel: 36,
                networks: 200,
            },
        ] {
            for sender in [None, Some(PAD)] {
                assert_eq!(Event::from_record(e.to_record(sender)), Some((e, sender)));
            }
        }
        assert_eq!(Event::from_record([0; RECORD_LEN]), None);
    }

    #[test]
    fn frames_of_a_slot_name_their_sender() {
        let sender = |m: &[u8]| super::decode(m, Some(RX)).map(|r| (r.event.slot(), r.sender));
        let mut switch = std::vec![0x70, 4, 0, 153];
        switch.extend([0; 8]);
        let of_a_slot = [
            wlan(0, 3, 0x0088, &[0x20, 0, 1, 0]),
            wlan(0, 3, 0x00a0, &[2, 0]),
            wlan(0, 3, 0x0070, &[0x70, 0x10]),
            wlan(0, 3, 0x0070, &switch),
            wlan(0, 3, 0x0070, &[0x70, 8, 0, 153, 3, 0, 0xa0]),
        ];
        for mut m in of_a_slot {
            assert_eq!(sender(&m), Some((Some(3), Some(PAD))));
            // From nobody.
            m[4 + 32 + 10..4 + 32 + 16].fill(0);
            assert_eq!(sender(&m), None);
        }
        assert_eq!(
            sender(&wlan(0, 0, 0x0070, &[0x70, 0x01, 0])),
            Some((None, None))
        );
    }
}
