// SPDX-License-Identifier: GPL-2.0-or-later
//! MCU command envelope and the firmware's answers.
//!
//! A command goes to bulk OUT 0x04 as a 32-bit header (type command, CPU TX
//! port 2, command id, sequence, padded length), the payload padded to whole
//! words, and four zero bytes. Commands numbered 1..=15 are answered on bulk
//! IN 0x85 with a message whose first word carries CPU RX port 1, the same
//! sequence and an event type (0 done, 1 error, 2 retry); sequence 0 is never
//! answered. Pure `core` code, unit-tested on the host.

/// Largest payload of one command (one firmware upload chunk).
pub(crate) const MAX_PAYLOAD: usize = 0x3800;
/// Command id of firmware upload data.
pub(crate) const CMD_FW_DATA: u8 = 0x00;

/// Length of the header in front of the payload.
pub(crate) const HEADER: usize = 4;

const TYPE_CMD: u32 = 1 << 30;
const PORT_CPU_TX: u32 = 2;
const PORT_CPU_RX: u32 = 1;

/// Why a command could not be encoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EncodeError {
    /// Command id above 0x7f, sequence above 15 or payload too long.
    Invalid,
    /// The output buffer is shorter than [`packet_len`].
    BufferTooSmall,
}

/// Length of the encoded command for a payload of `payload_len` bytes.
pub(crate) const fn packet_len(payload_len: usize) -> usize {
    4 + ((payload_len + 3) & !3) + 4
}

/// Encode a command into `out`; returns the bytes used.
pub(crate) fn encode(
    command: u8,
    seq: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    if command > 0x7f || seq > 0x0f || payload.len() > MAX_PAYLOAD {
        return Err(EncodeError::Invalid);
    }
    let len = packet_len(payload.len());
    let out = out.get_mut(..len).ok_or(EncodeError::BufferTooSmall)?;
    let padded = len - 8;
    let header = TYPE_CMD
        | (PORT_CPU_TX << 27)
        | (u32::from(command) << 20)
        | (u32::from(seq) << 16)
        // At most MAX_PAYLOAD, fits the 16-bit length field.
        | padded as u32;
    out.fill(0);
    out[..4].copy_from_slice(&header.to_le_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    Ok(len)
}

/// The firmware's answer to a numbered command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Answer {
    /// Command done.
    Done,
    /// Command failed.
    Error,
    /// Firmware asks for a resend.
    Retry,
}

impl Answer {
    /// Small code for logs and atomics: 1 done, 2 error, 3 retry.
    pub(crate) const fn code(self) -> u32 {
        match self {
            Self::Done => 1,
            Self::Error => 2,
            Self::Retry => 3,
        }
    }
}

/// `Some((seq, answer))` when a message from bulk IN 0x85 answers a numbered
/// command: CPU RX port, nonzero sequence, event type 0..=2.
pub(crate) fn classify_answer(message: &[u8]) -> Option<(u8, Answer)> {
    let b = message.get(..4)?;
    let info = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let port = (info >> 27) & 0x07;
    // Masked to four bits.
    let seq = ((info >> 16) & 0x0f) as u8;
    if port != PORT_CPU_RX || seq == 0 {
        return None;
    }
    let answer = match (info >> 20) & 0x0f {
        0 => Answer::Done,
        1 => Answer::Error,
        2 => Answer::Retry,
        _ => return None,
    };
    Some((seq, answer))
}

/// Answer slot value while command `seq` waits for its answer. The slot is
/// `seq << 8` while pending and `seq << 8 | Answer::code()` once answered;
/// 0 means nothing is awaited.
pub(crate) const fn pending(seq: u8) -> u32 {
    (seq as u32) << 8
}

/// The new slot value when `message` is the first answer to the command the
/// slot waits for; `None` for anything else (events, stale or repeated
/// answers), which leaves the slot unchanged.
pub(crate) fn accept(slot: u32, message: &[u8]) -> Option<u32> {
    if slot == 0 || slot & 0xff != 0 {
        return None;
    }
    let (seq, answer) = classify_answer(message)?;
    (u32::from(seq) == slot >> 8).then_some(slot | answer.code())
}

/// The sequence number after `prev`: 1..=15 rolling (0 means "no answer
/// wanted" and is never used).
pub(crate) const fn next_seq(prev: u8) -> u8 {
    prev % 15 + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_like_the_userspace_driver() {
        // FUN_SET_OP Q_SELECT 1, sequence 1.
        let mut payload = [0u8; 8];
        payload[..4].copy_from_slice(&1u32.to_le_bytes());
        payload[4..].copy_from_slice(&1u32.to_le_bytes());
        let mut out = [0xffu8; 32];
        let n = encode(0x01, 1, &payload, &mut out).unwrap();
        assert_eq!(n, 16);
        assert_eq!(&out[..4], &0x5011_0008u32.to_le_bytes());
        assert_eq!(&out[4..12], &payload);
        assert_eq!(&out[12..16], &[0, 0, 0, 0]);
        // Empty firmware-data envelope (sequence 0).
        let n = encode(CMD_FW_DATA, 0, &[], &mut out).unwrap();
        assert_eq!(&out[..n], &[0, 0, 0, 0x50, 0, 0, 0, 0]);
        // Padding of an odd payload.
        let n = encode(CMD_FW_DATA, 0, &[1, 2, 3, 4, 5], &mut out).unwrap();
        assert_eq!(n, 16);
        assert_eq!(&out[..4], &0x5000_0008u32.to_le_bytes());
        assert_eq!(&out[4..12], &[1, 2, 3, 4, 5, 0, 0, 0]);
    }

    #[test]
    fn refuses_bad_commands() {
        let mut out = [0u8; 16];
        assert_eq!(encode(0x80, 0, &[], &mut out), Err(EncodeError::Invalid));
        assert_eq!(encode(1, 16, &[], &mut out), Err(EncodeError::Invalid));
        assert_eq!(
            encode(1, 1, &[0; 9], &mut out),
            Err(EncodeError::BufferTooSmall)
        );
        let big = [0u8; MAX_PAYLOAD + 1];
        let mut out = [0u8; MAX_PAYLOAD + 16];
        assert_eq!(encode(0, 0, &big, &mut out), Err(EncodeError::Invalid));
        assert_eq!(packet_len(MAX_PAYLOAD), MAX_PAYLOAD + 8);
    }

    #[test]
    fn classifies_answers() {
        let msg = |info: u32| {
            let mut m = [0u8; 8];
            m[..4].copy_from_slice(&info.to_le_bytes());
            m
        };
        let cpu = 1u32 << 27;
        assert_eq!(
            classify_answer(&msg(cpu | (5 << 16))),
            Some((5, Answer::Done))
        );
        assert_eq!(
            classify_answer(&msg(cpu | (1 << 20) | (3 << 16))),
            Some((3, Answer::Error))
        );
        assert_eq!(
            classify_answer(&msg(cpu | (2 << 20) | (15 << 16))),
            Some((15, Answer::Retry))
        );
        assert_eq!(classify_answer(&msg(cpu)), None);
        assert_eq!(classify_answer(&msg(cpu | (4 << 20) | (2 << 16))), None);
        assert_eq!(classify_answer(&msg(0x4ac1_0048)), None);
        assert_eq!(classify_answer(&msg(5 << 16)), None);
        assert_eq!(classify_answer(&[1, 2]), None);
    }

    #[test]
    fn slot_takes_only_the_first_answer_to_its_sequence() {
        let msg = |seq: u32, event: u32| {
            let mut m = [0u8; 8];
            m[..4].copy_from_slice(&((1 << 27) | (event << 20) | (seq << 16)).to_le_bytes());
            m
        };
        let slot = pending(2);
        // A late answer to sequence 1 does not fill the slot of sequence 2.
        assert_eq!(accept(slot, &msg(1, 0)), None);
        let done = accept(slot, &msg(2, 0)).unwrap();
        assert_eq!(done, 2 << 8 | Answer::Done.code());
        // Once answered, later messages (stale or repeated) change nothing.
        assert_eq!(accept(done, &msg(2, 1)), None);
        assert_eq!(accept(done, &msg(1, 0)), None);
        // Nothing awaited, and non-answers.
        assert_eq!(accept(0, &msg(1, 0)), None);
        assert_eq!(accept(slot, &msg(0, 0)), None);
        assert_eq!(accept(slot, &[1, 2]), None);
        assert_eq!(
            accept(pending(15), &msg(15, 2)),
            Some(15 << 8 | Answer::Retry.code())
        );
    }

    #[test]
    fn sequence_skips_zero_and_wraps() {
        let mut seq = 0;
        let first: std::vec::Vec<u8> = (0..16)
            .map(|_| {
                seq = next_seq(seq);
                seq
            })
            .collect();
        assert_eq!(first[0], 1);
        assert_eq!(first[14], 15);
        assert_eq!(first[15], 1);
        assert!(!first.contains(&0));
    }
}
