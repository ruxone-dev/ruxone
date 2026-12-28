// SPDX-License-Identifier: GPL-2.0-or-later
//! The steps before a system power-off or sleep, and back when a sleep is
//! called off.
//!
//! Pure `core` code, unit-tested on the host. What the steps do to the
//! controllers and the receiver is in `ruxone_main.rs`.

/// Time until a receiver's reset is asked for again.
pub(crate) const RESET_RETRY_MS: u64 = 5000;

/// Where the system is going. Mirrors C `enum ruxone_going`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Going {
    On,
    Off,
    ToSleep,
    ToHibernate,
}

/// Whether the receiver's firmware is told to wake the system.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Wake {
    No,
    Armed,
    /// Arming failed half way.
    Unsure,
    /// The sleep was called off; the receiver is being reset. If it is
    /// still bound at this time, again.
    Undone(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    /// The system stays on.
    No,
    /// The controllers are being switched off; no new one may join.
    Waiting,
    /// None is left. Before a power-off the radio is quiet too.
    Done,
}

/// What a notice that the system is going asks for now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Notice {
    /// Tell every controller to switch off, then as `Continue`.
    Begin,
    /// Wait until none is left, then do the last steps.
    Continue,
    /// All done: let the system go on.
    Done,
}

/// What to do when the system stays on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stay {
    Nothing,
    /// Look again after this many ms.
    Wait(u64),
    /// The receiver has to start over; look again after `RESET_RETRY_MS`.
    Reset,
    /// Controllers may connect again.
    Resume,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Closing {
    step: Step,
    wake: Wake,
}

impl Closing {
    pub(crate) const fn new() -> Self {
        Self {
            step: Step::No,
            wake: Wake::No,
        }
    }

    /// The system stays on, as far as was seen.
    pub(crate) fn is_open(&self) -> bool {
        self.step == Step::No
    }

    /// The last steps are done.
    pub(crate) fn is_done(&self) -> bool {
        self.step == Step::Done
    }

    /// The firmware wakes the system when a controller calls.
    pub(crate) fn is_armed(&self) -> bool {
        self.wake == Wake::Armed
    }

    /// The system is going down or to sleep.
    pub(crate) fn notice(&mut self) -> Notice {
        match self.step {
            Step::No => {
                self.step = Step::Waiting;
                Notice::Begin
            }
            Step::Waiting => Notice::Continue,
            Step::Done => Notice::Done,
        }
    }

    /// Whether the last steps can follow now: returns how long they still
    /// have to wait, `None` if they are to be done at once. They wait for the
    /// controllers (`pads`), and if the receiver is then to be armed (`arm`)
    /// also for a channel move (`moving`): it wakes on the channel it is
    /// armed for.
    pub(crate) fn finish(
        &mut self,
        arm: bool,
        pads: Option<u64>,
        moving: Option<u64>,
    ) -> Option<u64> {
        let wait = pads.or(moving.filter(|_| arm));
        if wait.is_none() {
            self.step = Step::Done;
        }
        wait
    }

    /// The firmware was told to wake the system; `ok`: it took all of it.
    pub(crate) fn armed(&mut self, ok: bool) {
        self.wake = if ok { Wake::Armed } else { Wake::Unsure };
    }

    /// The system stays on, perhaps after a sleep that was called off.
    pub(crate) fn stay(&mut self, now_ms: u64) -> Stay {
        if self.step == Step::No {
            return Stay::Nothing;
        }
        match self.wake {
            Wake::No => {
                self.step = Step::No;
                Stay::Resume
            }
            Wake::Undone(at) if now_ms < at => Stay::Wait(at - now_ms),
            Wake::Armed | Wake::Unsure | Wake::Undone(_) => {
                self.wake = Wake::Undone(now_ms + RESET_RETRY_MS);
                // Until the reset no controller may join, but the next
                // power-off or sleep needs the last steps again.
                self.step = Step::Waiting;
                Stay::Reset
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sleep for which the receiver was armed.
    fn asleep() -> Closing {
        let mut c = Closing::new();
        assert_eq!(c.notice(), Notice::Begin);
        assert_eq!(c.notice(), Notice::Continue);
        assert_eq!(c.finish(true, None, None), None);
        c.armed(true);
        assert_eq!(c.notice(), Notice::Done);
        assert!(c.is_armed() && c.is_done());
        c
    }

    #[test]
    fn a_sleep_without_waking_is_undone_at_once() {
        let mut c = Closing::new();
        assert_eq!(c.stay(0), Stay::Nothing);
        c.notice();
        assert!(!c.is_open());
        // Called off while the controllers are switched off, or after it.
        assert_eq!(c.stay(10), Stay::Resume);
        assert!(c.is_open());
        c.notice();
        assert_eq!(c.finish(true, None, None), None);
        assert_eq!(c.stay(20), Stay::Resume);
        assert_eq!(c.stay(30), Stay::Nothing);
        assert_eq!(c.notice(), Notice::Begin);
    }

    #[test]
    fn an_armed_receiver_is_reset_until_it_is_gone() {
        let mut c = asleep();
        assert_eq!(c.stay(1000), Stay::Reset);
        assert!(!c.is_open() && !c.is_armed());
        assert_eq!(c.stay(1001), Stay::Wait(RESET_RETRY_MS - 1));
        // The USB core dropped it.
        assert_eq!(c.stay(1000 + RESET_RETRY_MS), Stay::Reset);
        // Arming that failed half way needs it too.
        let mut c = Closing::new();
        c.notice();
        assert_eq!(c.finish(true, None, None), None);
        c.armed(false);
        assert!(!c.is_armed());
        assert_eq!(c.stay(0), Stay::Reset);
    }

    #[test]
    fn a_second_sleep_before_the_reset_arms_again() {
        // The reset is due, or was dropped and is asked for again.
        for looks in [1, 2] {
            let mut c = asleep();
            for i in 0..looks {
                assert_eq!(c.stay(i * RESET_RETRY_MS), Stay::Reset);
            }
            assert_eq!(c.notice(), Notice::Continue);
            assert!(!c.is_done() && !c.is_armed());
            assert_eq!(c.finish(true, None, None), None);
            c.armed(true);
            assert!(c.is_armed());
            assert_eq!(c.notice(), Notice::Done);
            // Called off as well.
            assert_eq!(c.stay(20_000), Stay::Reset);
        }
    }

    #[test]
    fn only_arming_waits_for_a_channel_move() {
        let mut c = Closing::new();
        c.notice();
        assert_eq!(c.finish(true, Some(3), Some(200)), Some(3));
        assert_eq!(c.finish(true, None, Some(200)), Some(200));
        assert!(!c.is_done());
        assert_eq!(c.notice(), Notice::Continue);
        assert_eq!(c.finish(true, None, None), None);
        assert!(c.is_done());
        let mut c = Closing::new();
        c.notice();
        assert_eq!(c.finish(false, Some(3), None), Some(3));
        assert!(!c.is_done());
        assert_eq!(c.finish(false, None, Some(200)), None);
        assert!(c.is_done());
    }
}
