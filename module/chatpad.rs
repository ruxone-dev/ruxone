// SPDX-License-Identifier: GPL-2.0-or-later
//! The Chatpad, a keyboard plugged into a controller, as in xone
//! `driver/chatpad.c`: its identify reply carries a HID report descriptor,
//! and the kernel's HID layer turns its reports into keys. Its Guide button
//! is a virtual key, as the controller's. No I/O here.

use crate::gamepad::{identify_table, table_offset, VIRTUAL_KEY_GUIDE};

/// Offset field of the HID descriptor in the identify table.
const IDENTIFY_HID_FIELD: usize = 14;
/// `struct hid_descriptor` with one class descriptor (linux/hid.h).
const HID_DESCRIPTOR: usize = 9;
/// Time between two keyboards of one controller: registering one is slow and
/// logs lines, and a loose plug announces the Chatpad again and again.
const GAP_MS: u64 = 1000;
/// The gap after `QUICK` keyboards without such a long one between them.
const LONG_GAP_MS: u64 = 60_000;
const QUICK: u32 = 8;

/// What the Chatpad says about its keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Hid<'a> {
    pub(crate) country: u8,
    /// 1 to 246 bytes.
    pub(crate) report_descriptor: &'a [u8],
}

/// The HID descriptor of an identify reply (a length byte, the descriptor,
/// the report descriptor), or `None` if there is none or it is not valid.
pub(crate) fn hid(identify: &[u8]) -> Option<Hid<'_>> {
    let table = identify_table(identify).ok()?;
    let offset = table_offset(table, IDENTIFY_HID_FIELD);
    if offset == 0 {
        return None;
    }
    let (&length, rest) = table.get(offset..)?.split_first()?;
    let (descriptor, report_descriptor) = rest
        .get(..usize::from(length))?
        .split_first_chunk::<HID_DESCRIPTOR>()?;
    let valid = usize::from(descriptor[0]) >= HID_DESCRIPTOR
        && descriptor[5] == 1
        && !report_descriptor.is_empty();
    valid.then_some(Hid {
        country: descriptor[4],
        report_descriptor,
    })
}

/// The Guide button of a virtual key message: whether it is down.
pub(crate) fn guide(payload: &[u8]) -> Option<bool> {
    match payload {
        [down, VIRTUAL_KEY_GUIDE] => Some(*down != 0),
        _ => None,
    }
}

/// When the keyboards of one controller were registered (or tried).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Registrations {
    /// Time of the last one (ms).
    last: Option<u64>,
    /// When one was last asked for, also in vain (ms).
    asked: u64,
    /// How many since nobody asked for a long gap; counted up to `QUICK`.
    recent: u32,
}

impl Registrations {
    pub(crate) const NONE: Self = Self {
        last: None,
        asked: 0,
        recent: 0,
    };

    /// Whether one may be registered at `now` (ms); if so it is counted.
    pub(crate) fn take(&mut self, now: u64) -> bool {
        // One that waits keeps asking, so its wait is no quiet time.
        if now.saturating_sub(self.asked) >= LONG_GAP_MS {
            self.recent = 0;
        }
        self.asked = now;
        if let Some(last) = self.last.filter(|_| self.recent > 0) {
            let since = now.saturating_sub(last);
            let gap = if self.recent < QUICK {
                GAP_MS
            } else {
                LONG_GAP_MS
            };
            if since < gap {
                return false;
            }
        }
        self.last = Some(now);
        self.recent = QUICK.min(self.recent + 1);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// An identify reply whose HID descriptor follows the offset table.
    fn identify(descriptor: &[u8]) -> Vec<u8> {
        let mut d = std::vec![0u8; 32];
        d[30] = 16;
        d.push(descriptor.len() as u8);
        d.extend(descriptor);
        d
    }

    const GOOD: [u8; 11] = [9, 0x21, 0x11, 1, 33, 1, 0x22, 2, 0, 0xaa, 0xbb];

    #[test]
    fn hid_descriptors() {
        let reply = identify(&GOOD);
        let found = hid(&reply).unwrap();
        assert_eq!((found.country, found.report_descriptor), (33, &GOOD[9..]));
        // Cut short anywhere, without a report descriptor, too small, with
        // two class descriptors, or none at all.
        for n in 0..reply.len() {
            assert_eq!(hid(&reply[..n]), None, "{n}");
        }
        assert_eq!(hid(&identify(&GOOD[..9])), None);
        for (at, value) in [(0, 8), (5, 2), (5, 0)] {
            let mut bad = GOOD;
            bad[at] = value;
            assert_eq!(hid(&identify(&bad)), None);
        }
        let mut none = reply;
        none[30] = 0;
        assert_eq!(hid(&none), None);
        none[30..32].fill(0xff);
        assert_eq!(hid(&none), None);
    }

    #[test]
    fn guide_button() {
        assert_eq!(guide(&[1, 0x5b]), Some(true));
        assert_eq!(guide(&[0, 0x5b]), Some(false));
        for other in [&[1, 0x5c][..], &[1], &[1, 0x5b, 0], &[]] {
            assert_eq!(guide(other), None);
        }
    }

    #[test]
    fn one_keyboard_a_second_then_one_a_minute() {
        let mut r = Registrations::NONE;
        let mut now = 5000;
        assert!(r.take(now));
        for _ in 1..QUICK {
            assert!(!r.take(now) && !r.take(now + 999));
            now += 1000;
            assert!(r.take(now));
        }
        // One that keeps asking gets one a minute, for as long as it does.
        for i in 1..=600 {
            assert_eq!(r.take(now + i * 1000), i % 60 == 0);
        }
        now += 600_000;
        // Nobody asked for a minute: quick again.
        assert!(!r.take(now + 1));
        assert!(r.take(now + 60_001));
        assert!(!r.take(now + 61_000));
        assert!(r.take(now + 61_001));
    }
}
