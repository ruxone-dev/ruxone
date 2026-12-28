// SPDX-License-Identifier: GPL-2.0-or-later
//! Switching a controller off that nobody uses, to save its batteries: what
//! counts as use, and when the time is over.
//!
//! As xone's `idle_timeout`, an axis is compared with where it was when it
//! last counted, so that a drifting stick does not keep a controller on.
//! Unlike there, a held control, running motors, headset sound and the
//! Chatpad count too. Pure `core` code, unit-tested on the host.

use crate::gamepad::{
    Capabilities, Gamepad, Other, ABS_HAT0X, ABS_HAT0Y, ABS_RX, ABS_RY, ABS_RZ, ABS_X, ABS_Y,
    ABS_Z, EV_KEY, MAX_AXES, MAX_KEYS,
};

const MINUTE_MS: u64 = 60_000;
/// An axis counts once it moved by this part of its range (xone: 4096 of
/// 65536 for a stick, 64 of 1024 for a trigger); a D-pad with any change.
const STEP: i32 = 16;

/// What to do with a controller now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IdlePoll {
    /// It stays on however long it is idle.
    Never,
    /// Ask again after this many ms.
    Wait(u64),
    /// Its time is over.
    Off,
}

/// The time of one controller, from its association on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Idle {
    minutes: u32,
    used_at: u64,
}

impl Idle {
    pub(crate) const fn new(minutes: u32, now_ms: u64) -> Self {
        Self {
            minutes,
            used_at: now_ms,
        }
    }

    /// `used`: since the last call, or right now. `minutes`: the setting,
    /// 0 for never; the time starts again when that changes, so that no
    /// controller goes off at once.
    pub(crate) fn poll(&mut self, minutes: u32, used: bool, now_ms: u64) -> IdlePoll {
        if used || self.minutes != minutes {
            *self = Self::new(minutes, now_ms);
        }
        if minutes == 0 {
            return IdlePoll::Never;
        }
        match (self.used_at + u64::from(minutes) * MINUTE_MS).checked_sub(now_ms) {
            None | Some(0) => IdlePoll::Off,
            Some(left) => IdlePoll::Wait(left),
        }
    }
}

#[derive(Clone, Copy)]
struct Axis {
    code: u16,
    /// A change that counts.
    step: i32,
    /// Where it is held: beyond these.
    held: Option<(i32, i32)>,
    value: i32,
    /// Where it was when it last counted.
    from: Option<i32>,
}

/// The controls of one input device, before anything else judges them.
pub(crate) struct Controls {
    keys: [(u16, bool); MAX_KEYS],
    nkeys: usize,
    axes: [Axis; MAX_AXES],
    naxes: usize,
    used: bool,
}

impl Controls {
    pub(crate) fn new(gamepad: &Gamepad, input: &Capabilities) -> Self {
        // A wheel's gear lever or a guitar lying on its side stays where it
        // is for hours.
        let holds = matches!(gamepad.other, None | Some(Other::Stick(_)));
        let mut controls = Self {
            keys: [(0, false); MAX_KEYS],
            nkeys: input.keys().len(),
            axes: [Axis {
                code: 0,
                step: 1,
                held: None,
                value: 0,
                from: None,
            }; MAX_AXES],
            naxes: input.axes().len(),
            used: false,
        };
        for (slot, &code) in controls.keys.iter_mut().zip(input.keys()) {
            slot.0 = code;
        }
        for (slot, axis) in controls.axes.iter_mut().zip(input.axes()) {
            slot.code = axis.code;
            slot.step = ((axis.maximum - axis.minimum + 1) / STEP).max(1);
            slot.held = match axis.code {
                ABS_HAT0X | ABS_HAT0Y => Some((0, 0)),
                ABS_X | ABS_Y | ABS_RX | ABS_RY if holds => {
                    Some((axis.minimum / 2, axis.maximum / 2))
                }
                ABS_Z | ABS_RZ if holds => Some((axis.minimum, axis.maximum / 2)),
                _ => None,
            };
        }
        controls
    }

    /// One control of a report.
    pub(crate) fn put(&mut self, kind: u16, code: u16, value: i32) {
        if kind == EV_KEY {
            let mut keys = self.keys[..self.nkeys].iter_mut();
            if let Some(key) = keys.find(|k| k.0 == code) {
                let down = value != 0;
                self.used |= key.1 != down;
                key.1 = down;
            }
            return;
        }
        let mut axes = self.axes[..self.naxes].iter_mut();
        if let Some(axis) = axes.find(|a| a.code == code) {
            axis.value = value;
            // The first one only says where it is: an untouched controller
            // may send that long after it connected.
            let from = *axis.from.get_or_insert(value);
            if value.abs_diff(from) >= axis.step.unsigned_abs() {
                axis.from = Some(value);
                self.used = true;
            }
        }
    }

    /// Something else counts as use: the motors ran until now.
    pub(crate) fn count(&mut self) {
        self.used = true;
    }

    /// Whether a control was used since the last call or is held.
    pub(crate) fn take(&mut self) -> bool {
        core::mem::take(&mut self.used)
            || self.keys[..self.nkeys].iter().any(|k| k.1)
            || self.axes[..self.naxes].iter().any(|a| {
                a.held
                    .is_some_and(|(low, high)| a.value < low || a.value > high)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gamepad::{
        tests::shown, DeviceClass, Features, Instrument, WheelSetup, ABS_SHIFTER, ABS_WHEEL, BTN_A,
        BTN_MODE, CMD_INPUT, CMD_VIRTUAL_KEY, EV_ABS, VIRTUAL_KEY_GUIDE,
    };
    use crate::gip::DeviceId;

    const QUARTER: u64 = 15 * MINUTE_MS;

    fn controls(pad: &Gamepad) -> Controls {
        let mut input = Capabilities::new();
        pad.driver().setup_input(&mut input);
        Controls::new(pad, &input)
    }

    fn gamepad() -> Controls {
        controls(&Gamepad::new(Features::default()))
    }

    #[test]
    fn goes_off_after_the_time_and_not_before() {
        let mut idle = Idle::new(15, 1000);
        assert_eq!(idle.poll(15, false, 1000), IdlePoll::Wait(QUARTER));
        assert_eq!(idle.poll(15, false, 1000 + QUARTER - 1), IdlePoll::Wait(1));
        assert_eq!(idle.poll(15, false, 1000 + QUARTER), IdlePoll::Off);
        // Use starts the time again.
        let mut idle = Idle::new(15, 1000);
        assert_eq!(idle.poll(15, true, QUARTER), IdlePoll::Wait(QUARTER));
        assert_eq!(idle.poll(15, false, 2 * QUARTER - 1), IdlePoll::Wait(1));
        assert_eq!(idle.poll(15, false, 2 * QUARTER + 5), IdlePoll::Off);
    }

    #[test]
    fn never_and_a_changed_time() {
        let mut idle = Idle::new(0, 0);
        assert_eq!(idle.poll(0, false, 100 * QUARTER), IdlePoll::Never);
        // Switched on or shortened: the time starts then.
        let now = 100 * QUARTER;
        assert_eq!(idle.poll(15, false, now), IdlePoll::Wait(QUARTER));
        let now = now + QUARTER - 1;
        assert_eq!(idle.poll(1, false, now), IdlePoll::Wait(MINUTE_MS));
        assert_eq!(idle.poll(1, false, now + MINUTE_MS), IdlePoll::Off);
        assert_eq!(idle.poll(0, false, now + MINUTE_MS), IdlePoll::Never);
        // No setting is too long for the clock.
        assert_eq!(
            idle.poll(u32::MAX, false, now),
            IdlePoll::Wait(u64::from(u32::MAX) * MINUTE_MS)
        );
    }

    #[test]
    fn buttons_count_when_they_change_and_while_down() {
        let mut c = gamepad();
        c.put(EV_KEY, BTN_A, 0);
        assert!(!c.take());
        c.put(EV_KEY, BTN_A, 1);
        for _ in 0..3 {
            assert!(c.take());
        }
        c.put(EV_KEY, BTN_A, 0);
        assert!(c.take());
        assert!(!c.take());
        // One it does not have.
        c.put(EV_KEY, 0x2c0, 1);
        assert!(!c.take());
        // The Guide button comes in its own message.
        let pad = Gamepad::new(Features::default());
        for (down, held) in [(1, true), (0, false)] {
            pad.message(CMD_VIRTUAL_KEY, &[down, VIRTUAL_KEY_GUIDE], |k, code, v| {
                assert_eq!(code, BTN_MODE);
                c.put(k, code, v)
            })
            .unwrap();
            assert!(c.take());
            assert_eq!(c.take(), held);
        }
    }

    #[test]
    fn the_d_pad_counts_with_any_change() {
        let mut c = gamepad();
        c.put(EV_ABS, ABS_HAT0X, 0);
        assert!(!c.take());
        c.put(EV_ABS, ABS_HAT0X, -1);
        assert!(c.take() && c.take());
        c.put(EV_ABS, ABS_HAT0X, 0);
        assert!(c.take());
        assert!(!c.take());
    }

    #[test]
    fn a_drifting_stick_does_not_count_but_a_moved_one_does() {
        let mut c = gamepad();
        // The first value, wherever it is.
        c.put(EV_ABS, ABS_X, 3000);
        assert!(!c.take());
        // It trembles by almost the step for hours.
        for n in 0..10_000 {
            c.put(EV_ABS, ABS_X, 3000 + if n % 2 == 0 { 4095 } else { -4095 });
            assert!(!c.take());
        }
        // Small steps add up from where it last counted.
        c.put(EV_ABS, ABS_X, 3000 + 4096);
        assert!(c.take());
        c.put(EV_ABS, ABS_X, 3000 + 1);
        assert!(!c.take());
        c.put(EV_ABS, ABS_X, 3000);
        assert!(c.take());
        // Triggers have a smaller range.
        c.put(EV_ABS, ABS_Z, 0);
        c.put(EV_ABS, ABS_Z, 63);
        assert!(!c.take());
        c.put(EV_ABS, ABS_Z, 64);
        assert!(c.take());
        assert!(!c.take());
    }

    #[test]
    fn a_held_stick_or_trigger_counts_until_it_is_let_go() {
        for (code, held, not) in [
            (ABS_X, 20_000, 16_000),
            (ABS_X, -20_000, -16_000),
            (ABS_RY, -32_768, -16_384),
            (ABS_RZ, 512, 511),
        ] {
            let mut c = gamepad();
            c.put(EV_ABS, code, held);
            for _ in 0..3 {
                assert!(c.take());
            }
            c.put(EV_ABS, code, not);
            c.take();
            assert!(!c.take(), "{code}: {not}");
        }
    }

    #[test]
    fn a_whole_report_of_an_untouched_gamepad_does_not_count() {
        let pad = Gamepad::new(Features::default());
        let mut c = controls(&pad);
        let mut report = [0; 14];
        report[6..8].copy_from_slice(&(-900i16).to_le_bytes());
        for _ in 0..2 {
            pad.message(CMD_INPUT, &report, |k, code, v| c.put(k, code, v))
                .unwrap();
            assert!(!c.take());
        }
        report[0] = 1 << 4;
        pad.message(CMD_INPUT, &report, |k, code, v| c.put(k, code, v))
            .unwrap();
        assert!(c.take());
        assert!(shown(pad, &report).contains(&(BTN_A, 1)));
    }

    /// What stays where it is put does not count as held.
    #[test]
    fn a_gear_or_a_tilted_guitar_does_not_count_as_held() {
        let config = [16, 10, 10, 8, 8, 14, 1, 132, 3, 1, 0];
        let mut state = [0u8; 18];
        state[3] = 0x80;
        state[11] = 5 << 5 | 6;
        state[13] = 1;
        state[16] = 0xf0;
        let mut setup = WheelSetup::new(DeviceClass::Wheel, DeviceId::default());
        assert!(setup.config(&config).is_none());
        let mut c = controls(&Gamepad::wheel(setup.state(&state).unwrap()));
        c.put(EV_ABS, ABS_SHIFTER, 0);
        c.put(EV_ABS, ABS_WHEEL, 30_000);
        assert!(!c.take());
        c.put(EV_ABS, ABS_SHIFTER, 3);
        assert!(c.take());
        assert!(!c.take());

        let mut guitar = Gamepad::new(Features::default());
        guitar.other = Some(Other::Instrument(Instrument::Jaguar));
        let mut c = controls(&guitar);
        c.put(EV_ABS, ABS_Z, 0);
        c.put(EV_ABS, ABS_Z, 255);
        assert!(c.take());
        assert!(!c.take());
    }
}
