// SPDX-License-Identifier: GPL-2.0-or-later
//! What the devices in `/sys/class/ruxone` report: the receiver's about its
//! start, with when a failed start is tried again, and the controllers'.
//!
//! A start that fails keeps the driver bound: without a usable firmware file
//! the receiver is in `no-firmware` and the file is looked for every 5 s,
//! after any other failure it is in `error` and the next attempts come at
//! growing intervals. Pure `core` code: built into the module and
//! unit-tested on the host.

use core::ffi::CStr;

use crate::battery::Kind;
use crate::gip::{Announce, Stage};

/// Time between two looks for the firmware file, and before the first new
/// attempt after another failure (as ruxone-us).
pub(crate) const RETRY_MS: u32 = 5_000;
/// Longest time between two attempts.
pub(crate) const RETRY_MAX_MS: u32 = 60_000;

/// State of the receiver; mirrors `enum ruxone_receiver_state`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum State {
    Ready = 1,
    NoFirmware = 2,
    Error = 3,
}

/// Why a start failed. `detail` is shown to the user.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Failure {
    pub(crate) state: State,
    pub(crate) detail: &'static CStr,
    /// Another attempt can end differently.
    retry: bool,
}

impl Failure {
    /// No usable firmware file.
    pub(crate) const fn no_firmware(detail: &'static CStr) -> Self {
        Self {
            state: State::NoFirmware,
            detail,
            retry: true,
        }
    }

    /// The receiver did not start.
    pub(crate) const fn error(detail: &'static CStr) -> Self {
        Self {
            state: State::Error,
            detail,
            retry: true,
        }
    }

    /// A setting that stays wrong until the module is loaded again.
    pub(crate) const fn setting(detail: &'static CStr) -> Self {
        Self {
            state: State::Error,
            detail,
            retry: false,
        }
    }
}

/// The failed starts so far.
#[derive(Debug, Default)]
pub(crate) struct Retry {
    last: Option<Failure>,
    /// Attempts in a row that ended in `error`.
    errors: u32,
}

impl Retry {
    pub(crate) const fn new() -> Self {
        Self {
            last: None,
            errors: 0,
        }
    }

    /// Note a failed start. Returns whether it differs from the one before
    /// (worth a log line) and the time until the next attempt, `None` for
    /// no further one.
    pub(crate) fn failed(&mut self, failure: Failure) -> (bool, Option<u32>) {
        let new = self.last.replace(failure) != Some(failure);
        let wait = if failure.state == State::Error {
            let doublings = self.errors.min(8);
            self.errors = self.errors.saturating_add(1);
            (RETRY_MS << doublings).min(RETRY_MAX_MS)
        } else {
            self.errors = 0;
            RETRY_MS
        };
        (new, failure.retry.then_some(wait))
    }
}

/// State of a controller; mirrors `enum ruxone_controller_state`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ControllerState {
    Connecting = 0,
    Authenticating = 1,
    Connected = 2,
    /// Not authenticated, and not tried again until it joins anew.
    Failed = 3,
}

/// What is known of a controller's serial number. Mirrors C `enum
/// ruxone_serial_state`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SerialState {
    /// Not answered yet.
    Pending = 0,
    Known = 1,
    /// The controller gives none.
    None = 2,
}

/// What a controller's files say. Mirrors C `struct
/// ruxone_controller_status`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ControllerStatus {
    vendor: u16,
    product: u16,
    firmware: [u16; 4],
    hardware: [u16; 4],
    state: ControllerState,
    battery: Kind,
    announced: bool,
    serial: SerialState,
    /// Its link is encrypted with a key it proved to have.
    authenticated: bool,
}

impl ControllerStatus {
    /// Right after the association.
    pub(crate) const NEW: Self = Self {
        vendor: 0,
        product: 0,
        firmware: [0; 4],
        hardware: [0; 4],
        state: ControllerState::Connecting,
        battery: Kind::Unknown,
        announced: false,
        serial: SerialState::Pending,
        authenticated: false,
    };

    /// From the GIP session: its stage, whether it was given up, the
    /// announce if there was one, the last battery reading, and what is
    /// known of the serial number.
    pub(crate) fn new(
        stage: Stage,
        given_up: bool,
        announce: Option<Announce>,
        battery: Kind,
        serial: SerialState,
    ) -> Self {
        let id = announce.unwrap_or_default();
        Self {
            vendor: id.vendor,
            product: id.product,
            firmware: id.firmware,
            hardware: id.hardware,
            state: match stage {
                Stage::Authenticated | Stage::Unauthenticated => ControllerState::Connected,
                _ if given_up => ControllerState::Failed,
                // A failed exchange is tried again at the next keep-alive.
                Stage::AuthStarted | Stage::AuthFailed => ControllerState::Authenticating,
                _ => ControllerState::Connecting,
            },
            battery,
            announced: announce.is_some(),
            serial,
            authenticated: stage == Stage::Authenticated,
        }
    }

    /// Without a GIP session nothing more will come of it.
    pub(crate) const FAILED: Self = Self {
        state: ControllerState::Failed,
        ..Self::NEW
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controller_states_follow_the_session() {
        let state = |stage, given_up| {
            ControllerStatus::new(stage, given_up, None, Kind::Unknown, SerialState::Pending).state
        };
        for stage in [
            Stage::New,
            Stage::IdentifyRequested,
            Stage::Identified,
            Stage::PowerAndLedSent,
        ] {
            assert_eq!(state(stage, false), ControllerState::Connecting);
        }
        for stage in [Stage::AuthStarted, Stage::AuthFailed] {
            assert_eq!(state(stage, false), ControllerState::Authenticating);
        }
        assert_eq!(state(Stage::AuthFailed, true), ControllerState::Failed);
        // The crypto self-test failed: it stops before authentication.
        assert_eq!(state(Stage::PowerAndLedSent, true), ControllerState::Failed);
        for (stage, given_up) in [
            (Stage::Authenticated, false),
            (Stage::Authenticated, true),
            (Stage::Unauthenticated, false),
            (Stage::Unauthenticated, true),
        ] {
            let s =
                ControllerStatus::new(stage, given_up, None, Kind::Unknown, SerialState::Pending);
            assert_eq!(s.state, ControllerState::Connected);
            assert_eq!(s.authenticated, stage == Stage::Authenticated);
        }
        assert_eq!(
            ControllerStatus::new(Stage::New, false, None, Kind::Unknown, SerialState::Pending),
            ControllerStatus::NEW
        );
        let announce = Announce {
            vendor: 0x045e,
            product: 0x0b12,
            firmware: [5, 23, 6, 0],
            hardware: [8, 2, 1, 1],
        };
        let s = ControllerStatus::new(
            Stage::IdentifyRequested,
            false,
            Some(announce),
            Kind::Unknown,
            SerialState::Pending,
        );
        assert!(s.announced);
        assert_eq!((s.vendor, s.product), (0x045e, 0x0b12));
        assert_eq!((s.firmware, s.hardware), ([5, 23, 6, 0], [8, 2, 1, 1]));
    }

    const MISSING: Failure = Failure::no_firmware(c"missing");
    const RADIO: Failure = Failure::error(c"radio");

    #[test]
    fn looks_for_the_firmware_at_a_steady_pace_and_logs_once() {
        let mut r = Retry::new();
        assert_eq!(r.failed(MISSING), (true, Some(RETRY_MS)));
        for _ in 0..20 {
            assert_eq!(r.failed(MISSING), (false, Some(RETRY_MS)));
        }
        let damaged = Failure::no_firmware(c"damaged");
        assert_eq!(r.failed(damaged), (true, Some(RETRY_MS)));
    }

    #[test]
    fn backs_off_after_errors() {
        let mut r = Retry::new();
        let waits: std::vec::Vec<_> = (0..40).map(|_| r.failed(RADIO).1.unwrap()).collect();
        assert_eq!(waits[..6], [5_000, 10_000, 20_000, 40_000, 60_000, 60_000]);
        assert!(waits[6..].iter().all(|&w| w == RETRY_MAX_MS));
        // A missing file in between starts over.
        r.failed(MISSING);
        assert_eq!(r.failed(RADIO), (true, Some(RETRY_MS)));
    }

    #[test]
    fn does_not_retry_a_wrong_setting() {
        let mut r = Retry::new();
        assert_eq!(r.failed(Failure::setting(c"channel")), (true, None));
    }
}
