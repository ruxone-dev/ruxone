// SPDX-License-Identifier: GPL-2.0-or-later
//! Arcade sticks: report layout and input codes of the `xbox_gip` v7
//! series (`gip-arcade-stick.c`), via ruxone-us. None has been tested on
//! hardware.

use super::{
    navigation, AbsAxis, Capabilities, GipDriver, InputError, Put, ABS_X, ABS_Y, BTN_A, BTN_B,
    BTN_MODE, BTN_SELECT, BTN_START, BTN_TL, BTN_TL2, BTN_TR, BTN_TR2, BTN_X, BTN_Y, EV_ABS,
    EV_KEY, HATS,
};

/// The last two are there with at least seven and eight buttons.
const KEYS: [u16; 11] = [
    BTN_MODE, BTN_START, BTN_SELECT, BTN_A, BTN_B, BTN_X, BTN_Y, BTN_TL, BTN_TR, BTN_TR2, BTN_TL2,
];

/// What a stick's static configuration says. The default, six buttons and
/// a switched lever, is for a stick that does not send one.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ArcadeStick {
    /// Buttons beyond the six that every stick has, at most 2.
    extra: usize,
    /// Centre reading of an analogue lever; 0 for a switched one.
    centre: i32,
}

impl ArcadeStick {
    /// Shortest report that can be read.
    pub(crate) const SHORTEST: usize = 6;

    /// Read the static configuration (cmd 0x21).
    pub(crate) fn from_config(payload: &[u8]) -> Option<Self> {
        let &[buttons, _, _, bits] = payload.first_chunk()?;
        Some(Self {
            extra: usize::from(buttons).saturating_sub(6).min(2),
            centre: match bits.min(16) {
                0 => 0,
                bits => 1 << (bits - 1),
            },
        })
    }

    fn keys(self) -> &'static [u16] {
        &KEYS[..KEYS.len() - 2 + self.extra]
    }

    fn axis(self, index: usize) -> Option<AbsAxis> {
        let code = match index {
            0 | 1 => return HATS.get(index).copied(),
            2 if self.centre > 0 => ABS_X,
            3 if self.centre > 0 => ABS_Y,
            _ => return None,
        };
        Some(AbsAxis {
            code,
            minimum: -self.centre,
            maximum: self.centre - 1,
            fuzz: 0,
            flat: 0,
        })
    }

    /// Decode an input report: every control as (kind, code, value). A
    /// report that is too short gives an error and nothing else; one
    /// without byte 18 nothing about the buttons beyond six.
    fn decode(self, payload: &[u8], mut put: impl FnMut(u16, u16, i32)) -> Result<(), InputError> {
        let p: &[u8; Self::SHORTEST] = payload.first_chunk().ok_or(InputError::Truncated)?;
        // "Previous" is the right one (xbox_gip).
        navigation([p[0], p[1]], BTN_TR, BTN_TL, &mut put);
        if self.centre > 0 {
            for (code, low, high) in [(ABS_X, p[2], p[3]), (ABS_Y, p[4], p[5])] {
                let reading = i32::from(u16::from_le_bytes([low, high]));
                let value = (reading - self.centre).min(self.centre - 1);
                put(EV_ABS, code, value);
            }
        }
        if let Some(&buttons) = payload.get(18) {
            for (code, n) in [(BTN_TR2, 6), (BTN_TL2, 7)].into_iter().take(self.extra) {
                put(EV_KEY, code, (buttons >> n & 1).into());
            }
        }
        Ok(())
    }
}

impl GipDriver for ArcadeStick {
    fn name(&self) -> &'static core::ffi::CStr {
        super::STICK_NAME
    }

    fn setup_input(&self, input: &mut Capabilities) {
        self.keys().iter().for_each(|&code| input.key(code));
        (0..)
            .map_while(|n| self.axis(n))
            .for_each(|axis| input.abs(axis));
    }

    fn handle_input_report(&self, bytes: &[u8], put: Put<'_>) -> Result<(), InputError> {
        self.decode(bytes, put)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{tests::shown, Gamepad, ABS_HAT0X, ABS_HAT0Y, VIRTUAL_KEY_GUIDE};
    use super::*;
    use std::vec::Vec;

    fn stick(config: [u8; 4]) -> Gamepad {
        Gamepad::stick(ArcadeStick::from_config(&config).unwrap())
    }

    #[test]
    fn capabilities_follow_the_configuration() {
        let six = [
            0x13c, 0x13b, 0x13a, 0x130, 0x131, 0x133, 0x134, 0x136, 0x137,
        ];
        for (buttons, extra) in [
            (0, &[][..]),
            (6, &[]),
            (7, &[0x139]),
            (8, &[0x139, 0x138]),
            (255, &[0x139, 0x138]),
        ] {
            let (keys, axes) = stick([buttons, 0, 0, 0]).advertised();
            assert_eq!(keys, [&six[..], extra].concat());
            assert_eq!(axes.len(), 2);
        }
        for (bits, limits) in [
            (1, (-1, 0)),
            (10, (-512, 511)),
            (16, (-32768, 32767)),
            (255, (-32768, 32767)),
        ] {
            let (_, axes) = stick([8, 0, 0, bits]).advertised();
            let axes: Vec<_> = axes[2..]
                .iter()
                .map(|a| (a.code, (a.minimum, a.maximum)))
                .collect();
            assert_eq!(axes, [(0, limits), (1, limits)]);
        }
        assert_eq!(ArcadeStick::from_config(&[8, 0, 0]), None);
        assert!(ArcadeStick::from_config(&[8, 0, 0, 0, 1]).is_some());
        assert!(!stick([8, 0, 0, 0]).is_gamepad());
    }

    #[test]
    fn buttons_and_lever() {
        let pad = stick([8, 0, 0, 0]);
        for (byte, bit, code, value) in [
            (0, 2, BTN_START, 1),
            (0, 3, BTN_SELECT, 1),
            (0, 4, BTN_A, 1),
            (0, 5, BTN_B, 1),
            (0, 6, BTN_X, 1),
            (0, 7, BTN_Y, 1),
            (1, 0, ABS_HAT0Y, -1),
            (1, 1, ABS_HAT0Y, 1),
            (1, 2, ABS_HAT0X, -1),
            (1, 3, ABS_HAT0X, 1),
            (1, 4, BTN_TR, 1),
            (1, 5, BTN_TL, 1),
            (18, 6, BTN_TR2, 1),
            (18, 7, BTN_TL2, 1),
        ] {
            let mut p = [0u8; 22];
            p[byte] = 1 << bit;
            assert_eq!(shown(pad, &p), [(code, value)]);
        }
        // Several at once; the six are repeated in byte 18.
        let mut p = [0u8; 22];
        p[0] = 0x30;
        p[1] = 0x09;
        p[18] = 0x43;
        assert_eq!(
            shown(pad, &p),
            [
                (ABS_HAT0X, 1),
                (ABS_HAT0Y, -1),
                (BTN_A, 1),
                (BTN_B, 1),
                (BTN_TR2, 1),
            ]
        );
        // Buttons the stick does not have, and a report without them.
        p = [0xff; 22];
        let six = shown(stick([6, 0, 0, 0]), &p);
        assert!(!six.iter().any(|c| [BTN_TR2, BTN_TL2].contains(&c.0)));
        assert_eq!(shown(pad, &[0x10, 0, 0, 0, 0, 0]), [(BTN_A, 1)]);

        assert_eq!(
            pad.input(&[0xff; 5], |_, _, _| panic!()),
            Err(InputError::Truncated)
        );
        let mut guide = Vec::new();
        pad.virtual_key(&[1, VIRTUAL_KEY_GUIDE], |t, c, v| guide.push((t, c, v)))
            .unwrap();
        assert_eq!(guide, [(EV_KEY, BTN_MODE, 1)]);
    }

    #[test]
    fn analogue_lever() {
        let pad = stick([6, 0, 0, 10]);
        // Left and up are 0, the centre 512.
        assert_eq!(shown(pad, &[0, 0, 0, 2, 0, 2]), []);
        assert_eq!(
            shown(pad, &[0, 0, 0, 0, 0xff, 3]),
            [(ABS_X, -512), (ABS_Y, 511)]
        );
        // More than the stick said it would send.
        assert_eq!(shown(pad, &[0, 0, 0xff, 0xff, 0, 2]), [(ABS_X, 511)]);
    }
}
