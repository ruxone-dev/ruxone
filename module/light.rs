// SPDX-License-Identifier: GPL-2.0-or-later
//! Guide light (the lit Xbox button): the LED message and when to send it.
//!
//! Above the GIP layer and independent of any transport. The packet, the
//! modes and the highest brightness follow xone (`gip_set_led_mode`,
//! `driver/common.c`) via ruxone-us `crates/protocol`. Pure `core` code,
//! unit-tested on the host.

/// GIP LED command (INTERNAL).
pub(crate) const CMD_LED: u8 = 0x0a;

/// Shortest time between two LED messages to a pad: LED triggers can ask
/// for changes at any rate, and only the latest one matters.
pub(crate) const GAP_MS: u64 = 50;
/// Failed sends in a row before a setting is given up.
const TRIES: u8 = 3;

/// One setting of the light. `mode` is the GIP mode (C `enum
/// ruxone_led_mode`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Light {
    pub(crate) mode: u8,
    pub(crate) brightness: u8,
}

impl Light {
    /// Steady at brightness 20: what the GIP layer sends at connect.
    pub(crate) const CONNECT: Self = Self {
        mode: 1,
        brightness: 20,
    };

    /// LED payload (xone `gip_pkt_led`: unknown 0, mode, brightness).
    pub(crate) const fn payload(self) -> [u8; 3] {
        [0, self.mode, self.brightness]
    }
}

/// What the light timer wants now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LightPoll {
    Idle,
    Send(Light),
    /// A setting is waiting; ask again after this many ms.
    Wait(u64),
}

/// The wanted and the last sent setting of one pad's light.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LightTimer {
    wanted: Light,
    sent: Light,
    /// The last send failed: the pad may have either light.
    unsure: bool,
    /// Time of the last send attempt.
    sent_at: Option<u64>,
    failures: u8,
}

impl LightTimer {
    /// After the handshake, which set [`Light::CONNECT`].
    pub(crate) const fn new() -> Self {
        Self {
            wanted: Light::CONNECT,
            sent: Light::CONNECT,
            unsure: false,
            sent_at: None,
            failures: 0,
        }
    }

    pub(crate) fn request(&mut self, light: Light) {
        self.wanted = light;
        self.failures = 0;
    }

    pub(crate) fn poll(&self, now_ms: u64) -> LightPoll {
        if (self.wanted == self.sent && !self.unsure) || self.failures >= TRIES {
            return LightPoll::Idle;
        }
        match self.sent_at {
            Some(at) if now_ms < at + GAP_MS => LightPoll::Wait(at + GAP_MS - now_ms),
            _ => LightPoll::Send(self.wanted),
        }
    }

    /// A send of `light` was attempted at `now_ms`; it counts as sent only
    /// if it `reached` the receiver. One that failed may have arrived too, so
    /// after it the next setting is always sent.
    pub(crate) fn sent(&mut self, light: Light, reached: bool, now_ms: u64) {
        self.unsure = !reached;
        if reached {
            self.sent = light;
            self.failures = 0;
        } else {
            self.failures = self.failures.saturating_add(1);
        }
        self.sent_at = Some(now_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLINK: Light = Light {
        mode: 3,
        brightness: 47,
    };
    const OFF: Light = Light {
        mode: 0,
        brightness: 0,
    };

    #[test]
    fn only_changes_are_sent_and_the_latest_wins() {
        let mut t = LightTimer::new();
        assert_eq!(t.poll(0), LightPoll::Idle);
        t.request(Light::CONNECT);
        assert_eq!(t.poll(0), LightPoll::Idle);
        t.request(BLINK);
        assert_eq!(t.poll(1000), LightPoll::Send(BLINK));
        t.sent(BLINK, true, 1000);
        assert_eq!(t.poll(1000), LightPoll::Idle);
        t.request(Light::CONNECT);
        t.request(OFF);
        assert_eq!(t.poll(1010), LightPoll::Wait(GAP_MS - 10));
        assert_eq!(t.poll(1000 + GAP_MS), LightPoll::Send(OFF));
        // Back to what is lit: nothing to send.
        t.request(BLINK);
        assert_eq!(t.poll(1000 + GAP_MS), LightPoll::Idle);
    }

    #[test]
    fn failed_sends_are_retried_then_given_up() {
        let mut t = LightTimer::new();
        t.request(OFF);
        let mut now = 0;
        for _ in 0..TRIES {
            assert_eq!(t.poll(now), LightPoll::Send(OFF));
            t.sent(OFF, false, now);
            now += GAP_MS;
        }
        assert_eq!(t.poll(now), LightPoll::Idle);
        // A new write tries again.
        t.request(OFF);
        assert_eq!(t.poll(now), LightPoll::Send(OFF));
    }

    #[test]
    fn after_a_failed_send_the_setting_before_it_is_sent_again() {
        for failed in 1..=TRIES {
            let mut t = LightTimer::new();
            t.request(BLINK);
            t.sent(BLINK, true, 0);
            t.request(OFF);
            let mut now = GAP_MS;
            for _ in 0..failed {
                t.sent(OFF, false, now);
                now += GAP_MS;
            }
            // It may have arrived, so the light may be off.
            t.request(BLINK);
            assert_eq!(t.poll(now - 1), LightPoll::Wait(1));
            assert_eq!(t.poll(now), LightPoll::Send(BLINK));
            t.sent(BLINK, true, now);
            assert_eq!(t.poll(now + GAP_MS), LightPoll::Idle);
        }
    }
}
