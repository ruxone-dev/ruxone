// SPDX-License-Identifier: GPL-2.0-or-later
//! Switching a controller off: when to send the power-off message and when
//! to drop a controller that does not leave.
//!
//! The message is the GIP POWER command with mode "off" (xone
//! `GIP_PWR_OFF`); the controller turns itself off and leaves. The time it
//! gets follows ruxone-us. Pure `core` code, unit-tested on the host.

/// Time a controller has to leave before the receiver drops it.
pub(crate) const GRACE_MS: u64 = 3000;
/// Gap between two tries of a message that did not reach the receiver.
pub(crate) const RETRY_MS: u64 = 100;
const TRIES: u8 = 3;

/// What to do now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PowerPoll {
    Send,
    /// Ask again after this many ms.
    Wait(u64),
    /// It did not leave in time, or could not be told.
    Drop,
}

/// The power-off of one controller, from the request until it left.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PowerOff {
    asked_at: u64,
    tried_at: Option<u64>,
    tries: u8,
    reached: bool,
}

impl PowerOff {
    pub(crate) const fn new(now_ms: u64) -> Self {
        Self {
            asked_at: now_ms,
            tried_at: None,
            tries: 0,
            reached: false,
        }
    }

    pub(crate) fn poll(&self, now_ms: u64) -> PowerPoll {
        let left = (self.asked_at + GRACE_MS).saturating_sub(now_ms);
        if left == 0 || (!self.reached && self.tries >= TRIES) {
            return PowerPoll::Drop;
        }
        if self.reached {
            return PowerPoll::Wait(left);
        }
        match self.tried_at {
            Some(at) if now_ms < at + RETRY_MS => {
                PowerPoll::Wait((at + RETRY_MS - now_ms).min(left))
            }
            _ => PowerPoll::Send,
        }
    }

    /// A send was attempted at `now_ms`; `reached`: the receiver took it.
    pub(crate) fn sent(&mut self, reached: bool, now_ms: u64) {
        self.reached = reached;
        self.tries = self.tries.saturating_add(1);
        self.tried_at = Some(now_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sent_once_then_dropped_after_the_grace_time() {
        let mut p = PowerOff::new(1000);
        assert_eq!(p.poll(1000), PowerPoll::Send);
        p.sent(true, 1002);
        assert_eq!(p.poll(1002), PowerPoll::Wait(GRACE_MS - 2));
        assert_eq!(p.poll(1000 + GRACE_MS - 1), PowerPoll::Wait(1));
        assert_eq!(p.poll(1000 + GRACE_MS), PowerPoll::Drop);
    }

    #[test]
    fn a_failed_send_is_tried_again_within_the_grace_time() {
        let mut p = PowerOff::new(0);
        let mut now = 0;
        for _ in 0..TRIES {
            assert_eq!(p.poll(now), PowerPoll::Send);
            p.sent(false, now);
            if p.tries < TRIES {
                assert_eq!(p.poll(now), PowerPoll::Wait(RETRY_MS));
            }
            now += RETRY_MS;
        }
        // It was never told: no use in waiting for it.
        assert_eq!(p.poll(now), PowerPoll::Drop);
        // A slow failing send does not extend it.
        let mut p = PowerOff::new(0);
        p.sent(false, GRACE_MS - 10);
        assert_eq!(p.poll(GRACE_MS - 10), PowerPoll::Wait(10));
        assert_eq!(p.poll(GRACE_MS), PowerPoll::Drop);
    }
}
