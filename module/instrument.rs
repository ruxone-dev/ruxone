// SPDX-License-Identifier: GPL-2.0-or-later
//! Rock Band 4 instruments: report layouts, names and input codes of xone
//! `driver/madcatz_strat.c`, `pdp_jaguar.c` and `madcatz_glam.c`. None has
//! been tested on hardware.

use super::{
    hat, AbsAxis, Capabilities, DeviceClass, GipDriver, InputError, Put, ABS_HAT0X, ABS_HAT0Y,
    ABS_X, ABS_Y, ABS_Z, BTN_A, BTN_B, BTN_MODE, BTN_SELECT, BTN_START, BTN_X, BTN_Y, DPAD_DOWN,
    DPAD_LEFT, DPAD_RIGHT, DPAD_UP, EV_ABS, EV_KEY,
};

/// The first of the `BTN_TRIGGER_HAPPY` codes.
const BTN_TRIGGER_HAPPY1: u16 = 0x2c0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Instrument {
    /// Mad Catz Stratocaster (guitar).
    Stratocaster,
    /// PDP Jaguar (guitar).
    Jaguar,
    /// Mad Catz drum kit.
    Drums,
}

const fn happy(n: u16) -> u16 {
    BTN_TRIGGER_HAPPY1 + n - 1
}

/// Upper frets green, red, yellow, blue, orange, then the lower ones.
const GUITAR_KEYS: [u16; 13] = [
    BTN_MODE,
    BTN_START,
    BTN_SELECT,
    happy(1),
    happy(2),
    happy(3),
    happy(4),
    happy(5),
    happy(6),
    happy(7),
    happy(8),
    happy(9),
    happy(10),
];

/// The happy keys: two kick pedals; pads red, yellow, blue, green; cymbals
/// yellow, blue, green.
const DRUM_KEYS: [u16; 16] = [
    BTN_MODE,
    BTN_START,
    BTN_SELECT,
    BTN_A,
    BTN_B,
    BTN_X,
    BTN_Y,
    happy(1),
    happy(2),
    happy(3),
    happy(4),
    happy(5),
    happy(6),
    happy(7),
    happy(8),
    happy(9),
];

const fn lever(code: u16, maximum: i32) -> AbsAxis {
    AbsAxis {
        code,
        minimum: 0,
        maximum,
        fuzz: 0,
        flat: 0,
    }
}

/// Pickup slider, whammy bar, tilt; the strum bar is the D-pad.
const STRATOCASTER_AXES: [AbsAxis; 5] = [
    hat(ABS_HAT0X),
    hat(ABS_HAT0Y),
    lever(ABS_X, 64),
    lever(ABS_Y, 255),
    lever(ABS_Z, 255),
];
/// Whammy bar, tilt.
const JAGUAR_AXES: [AbsAxis; 4] = [
    hat(ABS_HAT0X),
    hat(ABS_HAT0Y),
    lever(ABS_Y, 255),
    lever(ABS_Z, 255),
];
const DRUM_AXES: [AbsAxis; 2] = [hat(ABS_HAT0X), hat(ABS_HAT0Y)];

impl Instrument {
    pub(crate) const fn from_class(class: DeviceClass) -> Option<Self> {
        match class {
            DeviceClass::GuitarStratocaster => Some(Self::Stratocaster),
            DeviceClass::GuitarJaguar => Some(Self::Jaguar),
            DeviceClass::Drums => Some(Self::Drums),
            _ => None,
        }
    }

    /// Input device name (xone).
    const fn device_name(self) -> &'static core::ffi::CStr {
        match self {
            Self::Stratocaster => c"Mad Catz Rock Band 4 Stratocaster",
            Self::Jaguar => c"PDP Rock Band 4 Jaguar",
            Self::Drums => c"Mad Catz Rock Band 4 Drum Kit",
        }
    }

    /// Whether to run the authentication handshake. xone: the Mad Catz
    /// instruments wait for an acknowledgement they do not ask for, and work
    /// without the handshake once told that it is complete.
    pub(crate) const fn authenticates(self) -> bool {
        matches!(self, Self::Jaguar)
    }

    const fn keys(self) -> &'static [u16] {
        match self {
            Self::Stratocaster | Self::Jaguar => &GUITAR_KEYS,
            Self::Drums => &DRUM_KEYS,
        }
    }

    const fn axes(self) -> &'static [AbsAxis] {
        match self {
            Self::Stratocaster => &STRATOCASTER_AXES,
            Self::Jaguar => &JAGUAR_AXES,
            Self::Drums => &DRUM_AXES,
        }
    }

    /// Decode an input report: every control as (kind, code, value). A
    /// report that is too short gives an error and nothing else.
    fn decode(self, payload: &[u8], mut put: impl FnMut(u16, u16, i32)) -> Result<(), InputError> {
        let length = match self {
            Self::Stratocaster => 7,
            Self::Jaguar => 4,
            Self::Drums => 6,
        };
        let p = payload.get(..length).ok_or(InputError::Truncated)?;
        let buttons = u16::from_le_bytes([p[0], p[1]]);
        let bit = |n: u8| buttons & (1 << n) != 0;
        put(EV_KEY, BTN_START, bit(2).into());
        put(EV_KEY, BTN_SELECT, bit(3).into());
        let axis = |plus, minus| i32::from(bit(plus)) - i32::from(bit(minus));
        put(EV_ABS, ABS_HAT0X, axis(DPAD_RIGHT, DPAD_LEFT));
        put(EV_ABS, ABS_HAT0Y, axis(DPAD_DOWN, DPAD_UP));
        match self {
            Self::Stratocaster => {
                for (n, code) in (0..5).zip(happy(1)..) {
                    put(EV_KEY, code, (p[5] >> n & 1).into());
                    put(EV_KEY, code + 5, (p[6] >> n & 1).into());
                }
                put(EV_ABS, ABS_X, p[4].into());
                put(EV_ABS, ABS_Y, p[3].into());
                put(EV_ABS, ABS_Z, p[2].into());
            }
            Self::Jaguar => {
                let lower = bit(14);
                // Blue comes before yellow in the report.
                for (n, code) in [4, 5, 7, 6, 12].into_iter().zip(happy(1)..) {
                    put(EV_KEY, code, (bit(n) && !lower).into());
                    put(EV_KEY, code + 5, (bit(n) && lower).into());
                }
                put(EV_ABS, ABS_Y, p[3].into());
                put(EV_ABS, ABS_Z, p[2].into());
            }
            Self::Drums => {
                // X and Y are swapped in the report.
                for (n, code) in [(4, BTN_A), (5, BTN_B), (7, BTN_X), (6, BTN_Y)] {
                    put(EV_KEY, code, bit(n).into());
                }
                put(EV_KEY, happy(1), bit(12).into());
                put(EV_KEY, happy(2), bit(13).into());
                // One nibble per pad and cymbal; xone uses its lower three
                // bits, any of them a hit.
                let hit = |byte: usize, shift: u8| i32::from(p[byte] >> shift & 7 != 0);
                let places = [
                    (2, 4), // red pad
                    (2, 0), // yellow pad
                    (3, 4), // blue pad
                    (3, 0), // green pad
                    (4, 4), // yellow cymbal
                    (4, 0), // blue cymbal
                    (5, 4), // green cymbal
                ];
                for ((byte, shift), code) in places.into_iter().zip(happy(3)..) {
                    put(EV_KEY, code, hit(byte, shift));
                }
            }
        }
        Ok(())
    }
}

impl GipDriver for Instrument {
    fn name(&self) -> &'static core::ffi::CStr {
        self.device_name()
    }

    fn setup_input(&self, input: &mut Capabilities) {
        self.keys().iter().for_each(|&code| input.key(code));
        self.axes().iter().for_each(|&axis| input.abs(axis));
    }

    fn handle_input_report(&self, bytes: &[u8], put: Put<'_>) -> Result<(), InputError> {
        self.decode(bytes, put)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Gamepad, Other, CMD_INPUT, VIRTUAL_KEY_GUIDE};
    use super::*;
    use crate::gip::DeviceId;
    use std::vec::Vec;

    fn pad(instrument: Instrument) -> Gamepad {
        let name: &[u8] = match instrument {
            Instrument::Stratocaster => b"MadCatz.Xbox.Guitar.Stratocaster",
            Instrument::Jaguar => b"PDP.Xbox.Guitar.Jaguar",
            Instrument::Drums => b"MadCatz.Xbox.Drums.Glam",
        };
        let mut ident = [0; 80];
        ident[26] = 16;
        ident[32] = 1;
        ident[33] = name.len() as u8;
        ident[35..35 + name.len()].copy_from_slice(name);
        let pad = Gamepad::identify(DeviceId::default(), &ident).unwrap();
        assert_eq!(pad.other, Some(Other::Instrument(instrument)));
        pad
    }

    fn report(instrument: Instrument, payload: &[u8]) -> Vec<(u16, i32)> {
        let mut events = Vec::new();
        pad(instrument)
            .message(CMD_INPUT, payload, |_, code, value| {
                if value != 0 {
                    events.push((code, value));
                }
            })
            .unwrap();
        events
    }

    fn key(i: Instrument, p: &[u8], code: u16) {
        assert_eq!(report(i, p), [(code, 1)]);
    }

    #[test]
    fn capabilities_and_reports() {
        for (i, len, keys, axes) in [
            (Instrument::Stratocaster, 7, 13, 5),
            (Instrument::Jaguar, 4, 13, 4),
            (Instrument::Drums, 6, 16, 2),
        ] {
            let pad = pad(i);
            let (k, a) = pad.advertised();
            assert_eq!((k.len(), a.len()), (keys, axes));
            for n in 0..len {
                assert_eq!(
                    pad.input(&[0; 7][..n], |_, _, _| panic!()),
                    Err(InputError::Truncated)
                );
            }
            let mut events = Vec::new();
            pad.input(&[0; 7][..len], |kind, code, _| events.push((kind, code)))
                .unwrap();
            pad.virtual_key(&[1, VIRTUAL_KEY_GUIDE], |kind, code, v| {
                assert_eq!((kind, code, v), (EV_KEY, BTN_MODE, 1));
                events.push((kind, code));
            })
            .unwrap();
            let mut advertised: Vec<_> = k[..keys]
                .iter()
                .map(|&code| (EV_KEY, code))
                .chain(a[..axes].iter().map(|axis| (EV_ABS, axis.code)))
                .collect();
            advertised.sort_unstable();
            events.sort_unstable();
            assert_eq!(events, advertised);
            assert_eq!(
                report(i, &[12, 9, 0, 0, 0, 0, 0]),
                [
                    (BTN_START, 1),
                    (BTN_SELECT, 1),
                    (ABS_HAT0X, 1),
                    (ABS_HAT0Y, -1)
                ]
            );
        }
    }

    #[test]
    fn stratocaster() {
        let guitar = Instrument::Stratocaster;
        for n in 0..5 {
            let mut p = [0u8; 7];
            p[5] = 1 << n;
            key(guitar, &p, 0x2c0 + n);
            p[6] = p[5];
            p[5] = 0;
            key(guitar, &p, 0x2c5 + n);
        }
        // Tilt, whammy, slider.
        assert_eq!(
            report(guitar, &[0, 0, 11, 22, 33, 0, 0]),
            [(ABS_X, 33), (ABS_Y, 22), (ABS_Z, 11)]
        );
    }

    #[test]
    fn jaguar() {
        let guitar = Instrument::Jaguar;
        // Green, red, yellow, blue, orange.
        for (n, bit) in (0u16..).zip([4u16, 5, 7, 6, 12]) {
            let [a, b] = (1u16 << bit).to_le_bytes();
            key(guitar, &[a, b, 0, 0], 0x2c0 + n);
            key(guitar, &[a, b | 0x40, 0, 0], 0x2c5 + n);
        }
        // The lower flag alone is no fret; tilt, whammy.
        assert_eq!(
            report(guitar, &[0, 0x40, 11, 22]),
            [(ABS_Y, 22), (ABS_Z, 11)]
        );
    }

    #[test]
    fn drums() {
        let drums = Instrument::Drums;
        for (bit, code) in [
            (4u16, BTN_A),
            (5, BTN_B),
            (7, BTN_X),
            (6, BTN_Y),
            (12, 0x2c0),
            (13, 0x2c1),
        ] {
            let [a, b] = (1u16 << bit).to_le_bytes();
            key(drums, &[a, b, 0, 0, 0, 0], code);
        }
        // xone's masks of the little-endian pad and cymbal words.
        for (at, mask, code) in [
            (2, 0x0070u16, 0x2c2), // red pad
            (2, 0x0007, 0x2c3),    // yellow pad
            (2, 0x7000, 0x2c4),    // blue pad
            (2, 0x0700, 0x2c5),    // green pad
            (4, 0x0070, 0x2c6),    // yellow cymbal
            (4, 0x0007, 0x2c7),    // blue cymbal
            (4, 0x7000, 0x2c8),    // green cymbal
        ] {
            for bit in (0..16).filter(|n| mask & (1 << n) != 0) {
                let mut p = [0u8; 6];
                p[at..at + 2].copy_from_slice(&(1u16 << bit).to_le_bytes());
                key(drums, &p, code);
            }
        }
        // Bits outside them are nothing.
        assert_eq!(report(drums, &[0, 0, 0x88, 0x88, 0x88, 0x8f]), []);
    }
}
