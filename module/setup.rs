// SPDX-License-Identifier: GPL-2.0-or-later
//! Arcade sticks and wheels: ask for what they have before their input
//! device can be created (`xbox_gip` v7), as ruxone-us does. Decides what to
//! ask and when; the GIP layer sends it. No such device has been tested.

use super::{ArcadeStick, DeviceClass, Gamepad, WheelSetup};
use crate::gip::DeviceId;

/// Requests without an answer before a stick is used as it is, and before
/// the log tells about a wheel.
const ATTEMPTS: u8 = 3;
/// Input reports without an answer until the request is repeated; a
/// keep-alive repeats it too. A stick reports only changes, a wheel all
/// the time.
const STICK_REPORTS: u8 = 10;
const WHEEL_REPORTS: u8 = 50;

/// Asks a stick for its static configuration, and a wheel for that and its
/// state.
const STICK_REQUEST: &[u8] = &[crate::gip::command::STATIC_CONFIG];
const WHEEL_REQUEST: &[u8] = &[0; 3];

/// A device that waits for its input device, or a stick that got one
/// without having answered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Setup {
    kind: Kind,
    attempts: u8,
    /// Input reports since the last request.
    reports: u8,
    /// A stick that has its input device already.
    used: bool,
    /// The latest readable report of a stick, with its length: it reports only
    /// changes, so a new input device starts with this one.
    last: ([u8; STICK_LENGTH], u8),
}

/// What is read of a stick's report.
const STICK_LENGTH: usize = 19;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Stick,
    Wheel(WheelSetup),
}

/// What to do when it is time to ask (again).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Ask {
    Nothing,
    /// Send this request. `silent`: for the log, once: it did not answer the
    /// ones before.
    Send {
        request: &'static [u8],
        silent: bool,
    },
    /// Use it as this; an answer may still come.
    Assume(Gamepad),
}

/// What an input report means to the setup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Heard {
    /// It is for the input device.
    Input,
    /// It completed the setup, and is the first one to show.
    Ready(Gamepad),
    /// Nothing yet.
    Wait,
    /// It is time to ask.
    Ask,
}

impl Setup {
    /// `None` for a class that needs no setup.
    pub(crate) fn new(class: DeviceClass, device: DeviceId) -> Option<Self> {
        let kind = match class {
            DeviceClass::ArcadeStick => Kind::Stick,
            DeviceClass::Wheel | DeviceClass::TrueForceWheel => {
                Kind::Wheel(WheelSetup::new(class, device))
            }
            _ => return None,
        };
        Some(Self {
            kind,
            attempts: 0,
            reports: 0,
            used: false,
            last: ([0; STICK_LENGTH], 0),
        })
    }

    /// The name its input device will have.
    pub(crate) const fn name(&self) -> &'static core::ffi::CStr {
        match self.kind {
            Kind::Stick => super::STICK_NAME,
            Kind::Wheel(_) => super::WHEEL_NAME,
        }
    }

    /// It was asked at least once.
    pub(crate) fn asked(&self) -> bool {
        self.attempts > 0
    }

    /// What a new input device shows first; empty if there is nothing.
    pub(crate) fn last(&self) -> &[u8] {
        self.last.0.get(..self.last.1.into()).unwrap_or(&[])
    }

    /// Ask, or ask again. A stick that never answers is used as a plain
    /// one; a wheel cannot be used without its ranges, so it is asked for
    /// as long as it is there.
    pub(crate) fn ask(&mut self) -> Ask {
        if self.used {
            return Ask::Nothing;
        }
        let request = match self.kind {
            Kind::Stick if self.attempts >= ATTEMPTS => {
                self.used = true;
                return Ask::Assume(Gamepad::stick(ArcadeStick::default()));
            }
            Kind::Stick => STICK_REQUEST,
            Kind::Wheel(_) => WHEEL_REQUEST,
        };
        let silent = self.attempts == ATTEMPTS;
        self.attempts = self.attempts.saturating_add(1);
        self.reports = 0;
        Ask::Send { request, silent }
    }

    /// An input report (cmd 0x20).
    pub(crate) fn report(&mut self, payload: &[u8]) -> Heard {
        // One that cannot be read does not replace the kept one.
        if self.kind == Kind::Stick && payload.len() >= ArcadeStick::SHORTEST {
            let n = payload.len().min(STICK_LENGTH);
            self.last.0[..n].copy_from_slice(&payload[..n]);
            self.last.1 = n as u8;
        }
        if self.used {
            return Heard::Input;
        }
        // Nothing is taken from a device that was not asked.
        if !self.asked() {
            return Heard::Ask;
        }
        let limit = match &mut self.kind {
            Kind::Stick => STICK_REPORTS,
            Kind::Wheel(wheel) => {
                if let Some(wheel) = wheel.state(payload) {
                    return Heard::Ready(Gamepad::wheel(wheel));
                }
                WHEEL_REPORTS
            }
        };
        self.reports = self.reports.saturating_add(1);
        if self.reports >= limit {
            Heard::Ask
        } else {
            Heard::Wait
        }
    }

    /// A static configuration (cmd 0x21); what it is once all is known.
    pub(crate) fn config(&mut self, payload: &[u8]) -> Option<Gamepad> {
        if !self.asked() {
            return None;
        }
        match &mut self.kind {
            Kind::Stick => ArcadeStick::from_config(payload).map(Gamepad::stick),
            Kind::Wheel(wheel) => wheel.config(payload).map(Gamepad::wheel),
        }
    }
}
