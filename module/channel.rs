// SPDX-License-Identifier: GPL-2.0-or-later
//! Moving to another channel while the current one stays busy.
//!
//! Only with the automatic channel choice, and only while every client is an
//! authenticated controller with an encrypted link. Every 5 s the radio's
//! channel counters are read. Every 10 s, and at every reading while the
//! channel is busy, one controller is asked which networks it sees on one of
//! the channels that were quiet when last measured. The answers rank the
//! alternates advertised in the beacon, which is written again when the list
//! changes. After three busy samples in a row the receiver moves to an
//! advertised alternate on which a controller found no network. Otherwise it
//! stays.
//!
//! Channels that the driver's other receivers use are never a destination and
//! are advertised last. A receiver takes the new channel before it tells
//! anyone, so that two of them cannot move to the same one.
//!
//! The move follows Windows (USB capture) through ruxone-us
//! `crates/session/src/channel.rs`: the beacon's switch flag, a notice with
//! one common receiver time to every controller, and a timed switch command.
//! Differences from ruxone-us: only channels that were quiet are surveyed,
//! faster while the channel is busy, and nothing restarts the receiver. Once a controller was told,
//! the receiver goes to the new channel whatever fails in between, since
//! that is where the controller will be. A controller that does not follow
//! is left to the firmware, which reports it lost; it then joins again like
//! after any loss, and the next move waits longer. Pure `core` code over
//! [`Mt`], unit-tested on the host.

use crate::client::Session;
use crate::event::MAX_CLIENTS;
use crate::radio::{
    self, alternate_channels, channel_bit, channel_index, count_elsewhere, ChannelLoad, Mt, Radio,
    RadioError, BUSY_LIMIT, CHANNELS, FIRST_FIVE, NETWORKS_UNKNOWN,
};

/// Time between two readings of the channel counters.
pub(crate) const SAMPLE_MS: u64 = 5000;
/// Busy share from which a sample counts, in thousandths of a percent.
const BUSY: u32 = 35_000;
/// Busy samples in a row before a move.
const BUSY_SAMPLES: u8 = 3;
/// Time between two surveys while the channel is not busy; then every
/// channel's result is replaced before it is too old.
const ASK_MS: u64 = 10_000;
/// From a failed write of the alternates to the next try. One that the MCU
/// does not answer blocks the event work for seconds.
const REWRITE_MS: u64 = 10_000;
/// How long a survey reply is awaited, and how long it counts.
const SURVEY_WAIT_MS: u64 = 1000;
const SURVEY_VALID_MS: u64 = 120_000;
/// From the first notice to the switch, in receiver time.
const LEAD_US: u64 = 200_000;
/// Least time before the switch for a notice or the timed command.
const MIN_LEAD_US: u64 = 25_000;
/// From the planned switch until the channel is set once more.
const SETTLE_MS: u64 = 26;
/// Nothing is sent to the controllers from this long before the switch.
const QUIET_MS: u64 = 30;
/// Time for frames from the old channel to arrive before any counts as
/// received on the new one.
const DRAIN_MS: u32 = 20;
/// Gap between two tries of a failed step after the switch.
const RETRY_MS: u64 = 1000;
/// When to say that a controller was not heard on the new channel.
const HEARD_MS: u64 = 3000;
/// Least time between two moves, and after one a controller did not follow.
pub(crate) const MOVE_GAP_MS: u64 = 30_000;
pub(crate) const FAILED_GAP_MS: u64 = 600_000;

const fn bit(wcid: u8) -> u16 {
    if wcid >= 1 && wcid <= MAX_CLIENTS {
        1 << (wcid - 1)
    } else {
        0
    }
}

/// Channel number of a table index.
fn number(index: usize) -> u8 {
    CHANNELS[index].index
}

/// What happened, for the log and the simulated controllers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Note<E> {
    /// A busy sample of the current channel (thousandths of a percent).
    Busy {
        channel: u8,
        busy: u32,
    },
    SampleFailed(RadioError<E>),
    /// A controller was asked for a survey.
    SurveyAsked {
        wcid: u8,
        channel: u8,
    },
    SurveyFailed {
        wcid: u8,
        error: RadioError<E>,
    },
    /// Its reply.
    Networks {
        wcid: u8,
        channel: u8,
        networks: u8,
    },
    /// The beacon now advertises these.
    Alternates([u8; 3]),
    AlternatesFailed(RadioError<E>),
    /// Busy long enough, but no channel to go to.
    Staying(u8),
    /// The move was given up before any controller was told.
    GivenUp {
        to: u8,
        error: Option<RadioError<E>>,
    },
    Told {
        wcid: u8,
        channel: u8,
        target: u64,
    },
    NotTold {
        wcid: u8,
        error: Option<RadioError<E>>,
    },
    /// The timed switch command; not sent if the time ran out.
    Scheduled {
        from: u8,
        to: u8,
    },
    NotScheduled {
        from: u8,
        to: u8,
        error: Option<RadioError<E>>,
    },
    /// A controller's answer to the notice.
    Answered {
        wcid: u8,
        status: u8,
    },
    /// The receiver is on the new channel.
    Moved {
        from: u8,
        to: u8,
        alternates: [u8; 3],
    },
    MoveFailed {
        to: u8,
        error: RadioError<E>,
    },
    /// First encrypted frame of a controller on the new channel.
    Followed {
        wcid: u8,
        channel: u8,
        ms: u64,
    },
    /// None yet: it is silent, or did not follow.
    NotHeard {
        wcid: u8,
        channel: u8,
    },
    /// Lost without one.
    DidNotFollow {
        wcid: u8,
        channel: u8,
    },
}

/// What [`Policy::step`] is told about the rest of the driver.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Context {
    /// Slots with an authenticated controller on an encrypted link.
    pub(crate) linked: u16,
    /// False: finish a move that is under way, start nothing.
    pub(crate) allowed: bool,
}

#[derive(Clone, Copy, Debug)]
struct Survey {
    wcid: u8,
    channel: usize,
    until: u64,
}

/// A move whose notices are out.
#[derive(Clone, Copy, Debug)]
struct Move {
    from: usize,
    to: usize,
    target: u64,
    /// When to set the channel (again); moved on after a failure.
    at: u64,
    tuned: bool,
    failed: bool,
    /// Controllers told and still there.
    told: u16,
    alternates: [u8; 3],
}

/// After a move: the controllers not heard yet.
#[derive(Clone, Copy, Debug)]
struct Watch {
    channel: u8,
    since: u64,
    silent: u16,
    said: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Stats {
    /// Alternates advertised anew without a move.
    pub(crate) refreshed: u32,
    pub(crate) moves: u32,
    pub(crate) followed: u32,
    pub(crate) lost: u32,
}

pub(crate) struct Policy {
    next_sample: Option<u64>,
    busy_samples: u8,
    survey: Option<Survey>,
    last_wcid: u8,
    next_ask: u64,
    /// Channels of the other receivers when last looked at.
    elsewhere: u16,
    /// A survey result came in since the alternates were last ranked.
    refresh: bool,
    /// A beacon write failed: what it advertises is not known.
    unsure: bool,
    next_refresh: u64,
    /// Per channel: when a survey was last asked for, and the networks found.
    asked: [Option<u64>; 12],
    networks: [Option<(u64, u8)>; 12],
    change: Option<Move>,
    watch: Option<Watch>,
    next_move: u64,
    next_staying: u64,
    /// Test only: busy share to take for the current channel.
    pretend: Option<u32>,
    pub(crate) stats: Stats,
}

/// The sooner of two waits.
fn sooner(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    [a, b].into_iter().flatten().min()
}

impl Policy {
    /// `pretend`: test only, a busy share (thousandths of a percent) used
    /// for the current channel instead of the measured one.
    pub(crate) const fn new(pretend: Option<u32>) -> Self {
        Self {
            next_sample: None,
            busy_samples: 0,
            survey: None,
            last_wcid: 0,
            next_ask: 0,
            elsewhere: 0,
            refresh: false,
            unsure: false,
            next_refresh: 0,
            asked: [None; 12],
            networks: [None; 12],
            change: None,
            watch: None,
            next_move: 0,
            next_staying: 0,
            pretend,
            stats: Stats {
                refreshed: 0,
                moves: 0,
                followed: 0,
                lost: 0,
            },
        }
    }

    /// Look at the alternates at the first step: another receiver may have
    /// gone or changed its channel since they were chosen at the start.
    pub(crate) const fn rank_again(mut self) -> Self {
        self.refresh = true;
        self
    }

    /// Around the switch nothing should go to the controllers: how long
    /// still to wait, if it is that time.
    pub(crate) fn hold(&self, now: u64) -> Option<u64> {
        let m = self.change.filter(|m| !m.tuned && !m.failed)?;
        (now + QUIET_MS + SETTLE_MS >= m.at).then(|| m.at.saturating_sub(now).max(1))
    }

    /// A move is announced and the channel not set yet: how long until that
    /// is due (again). Unlike [`Self::hold`] also long before the switch and
    /// after a failure, when the timed switch may still come or has come.
    pub(crate) fn moving(&self, now: u64) -> Option<u64> {
        let m = self.change.filter(|m| !m.tuned)?;
        Some(m.at.saturating_sub(now).max(1))
    }

    /// A survey reply of the controller in slot `wcid`.
    pub(crate) fn surveyed<E>(
        &mut self,
        wcid: u8,
        channel: u8,
        networks: u8,
        now: u64,
        note: &mut impl FnMut(Note<E>),
    ) {
        let Some(s) = self.survey else { return };
        if s.wcid == wcid && number(s.channel) == channel && now <= s.until {
            self.survey = None;
            self.networks[s.channel] = Some((now, networks));
            self.refresh = true;
            note(Note::Networks {
                wcid,
                channel,
                networks,
            });
        }
    }

    /// The answer to the switch notice. It changes nothing: the notice is
    /// out, and the frames on the new channel tell who followed.
    pub(crate) fn answered<E>(
        &mut self,
        wcid: u8,
        status: u8,
        channel: u8,
        tsf_low: u32,
        note: &mut impl FnMut(Note<E>),
    ) {
        let expected = self
            .change
            .is_some_and(|m| number(m.to) == channel && m.target as u32 == tsf_low);
        if expected {
            note(Note::Answered { wcid, status });
        }
    }

    /// An encrypted frame from slot `wcid`, received after the last move.
    pub(crate) fn heard<E>(&mut self, wcid: u8, now: u64, note: &mut impl FnMut(Note<E>)) {
        let Some(w) = self.watch.as_mut() else { return };
        if w.silent & bit(wcid) == 0 {
            return;
        }
        w.silent &= !bit(wcid);
        self.stats.followed = self.stats.followed.wrapping_add(1);
        note(Note::Followed {
            wcid,
            channel: w.channel,
            ms: now.saturating_sub(w.since),
        });
        if w.silent == 0 {
            self.watch = None;
        }
    }

    /// The client in slot `wcid` is gone or starts over.
    pub(crate) fn gone<E>(&mut self, wcid: u8, now: u64, note: &mut impl FnMut(Note<E>)) {
        if let Some(m) = self.change.as_mut() {
            // Before the switch a loss has another reason.
            let late = m.failed || m.tuned || now + SETTLE_MS >= m.at;
            if late && m.told & bit(wcid) != 0 {
                self.stats.lost = self.stats.lost.wrapping_add(1);
                self.next_move = now + FAILED_GAP_MS;
                note(Note::DidNotFollow {
                    wcid,
                    channel: number(m.to),
                });
            }
            m.told &= !bit(wcid);
        }
        if self.survey.is_some_and(|s| s.wcid == wcid) {
            self.survey = None;
        }
        let Some(w) = self.watch.as_mut() else { return };
        if w.silent & bit(wcid) == 0 {
            return;
        }
        w.silent &= !bit(wcid);
        self.stats.lost = self.stats.lost.wrapping_add(1);
        self.next_move = now + FAILED_GAP_MS;
        note(Note::DidNotFollow {
            wcid,
            channel: w.channel,
        });
        if w.silent == 0 {
            self.watch = None;
        }
    }

    /// The client in slot `wcid` is told to switch off: from now on its
    /// silence or loss is no sign that it did not follow a move.
    pub(crate) fn leaving(&mut self, wcid: u8) {
        if let Some(m) = self.change.as_mut() {
            m.told &= !bit(wcid);
        }
        if let Some(w) = self.watch.as_mut() {
            w.silent &= !bit(wcid);
            if w.silent == 0 {
                self.watch = None;
            }
        }
    }

    /// After a failed event: the clients in `present` are left. A failed
    /// repeated association may have emptied a slot.
    pub(crate) fn remaining<E>(&mut self, present: u16, now: u64, note: &mut impl FnMut(Note<E>)) {
        for wcid in (1..=MAX_CLIENTS).filter(|&w| present & bit(w) == 0) {
            self.gone(wcid, now, note);
        }
    }

    /// Do what is due. `clock` is the caller's clock in ms. Returns when to
    /// call again, if without an event.
    pub(crate) fn step<M: Mt>(
        &mut self,
        mt: &mut M,
        session: &mut Session,
        context: Context,
        clock: &impl Fn() -> u64,
        note: &mut impl FnMut(Note<M::Error>),
    ) -> Option<u64> {
        if let Some(m) = self.change {
            let now = clock();
            if now < m.at {
                return Some(m.at - now);
            }
            self.finish(mt, session, m, clock, note);
            if let Some(m) = self.change {
                return Some(m.at.saturating_sub(clock()).max(1));
            }
        }
        let mut wait = self.report(clock(), note);
        let elsewhere = mt.channels_elsewhere();
        if elsewhere != self.elsewhere {
            self.elsewhere = elsewhere;
            self.refresh = true;
        }
        if context.allowed && session.radio.loads.is_some() && !session.pairing() {
            // Also without controllers: a given-up move may have left the
            // switch flag on air.
            if (self.refresh || self.unsure) && clock() >= self.next_refresh {
                self.advertise(mt, &mut session.radio, clock, note);
            }
            if self.unsure {
                let again = self.next_refresh.saturating_sub(clock()).max(1);
                wait = sooner(wait, Some(again));
            }
        }
        let clients = session.client_mask();
        if !context.allowed
            || session.radio.loads.is_none()
            || session.pairing()
            || clients == 0
            || context.linked != clients
        {
            self.next_sample = None;
            self.busy_samples = 0;
            self.survey = None;
            return wait;
        }
        let now = clock();
        match self.next_sample {
            None => self.start_sampling(mt, now),
            Some(at) if now < at => {}
            Some(_) => {
                self.next_sample = Some(now + SAMPLE_MS);
                self.sample(mt, session, now, note);
                // Not while the list on air is not known.
                if self.busy_samples >= BUSY_SAMPLES && now >= self.next_move && !self.unsure {
                    if let Some(to) = self.destination(&session.radio, now) {
                        self.start(mt, session, context.linked, to, clock, note);
                        if let Some(m) = self.change {
                            return Some(m.at.saturating_sub(clock()).max(1));
                        }
                    } else if now >= self.next_staying {
                        self.next_staying = now + MOVE_GAP_MS;
                        note(Note::Staying(session.radio.current().index));
                    }
                }
                if self.busy_samples > 0 || now >= self.next_ask {
                    self.ask(mt, session, context.linked, now, note);
                }
            }
        }
        let sample = self.next_sample.map(|at| at.saturating_sub(clock()).max(1));
        sooner(wait, sample)
    }

    /// Clear the counters (reading does) and sample from now on.
    fn start_sampling<M: Mt>(&mut self, mt: &mut M, now: u64) {
        // If this fails the first sample only covers more time.
        let _ = ChannelLoad::read(mt);
        self.busy_samples = 0;
        self.next_sample = Some(now + SAMPLE_MS);
    }

    fn sample<M: Mt>(
        &mut self,
        mt: &mut M,
        session: &mut Session,
        now: u64,
        note: &mut impl FnMut(Note<M::Error>),
    ) {
        if self.survey.is_some_and(|s| now > s.until) {
            self.survey = None;
        }
        let mut load = match ChannelLoad::read(mt) {
            Ok(load) => load,
            Err(e) => {
                self.busy_samples = 0;
                note(Note::SampleFailed(e));
                return;
            }
        };
        if let Some(busy_us) = self.pretend {
            load.idle_us = 100_000u32.saturating_sub(busy_us);
            load.busy_us = busy_us;
        }
        let Some(busy) = load.busy_milli_percent() else {
            self.busy_samples = 0;
            return;
        };
        let current = session.radio.channel;
        if let Some(loads) = session.radio.loads.as_mut() {
            loads[current] = load;
        }
        if busy < BUSY {
            self.busy_samples = 0;
            return;
        }
        self.busy_samples = self.busy_samples.saturating_add(1);
        note(Note::Busy {
            channel: number(current),
            busy,
        });
    }

    /// Networks found on a channel, if a controller looked lately.
    fn recent_networks(&self, index: usize, now: u64) -> Option<u8> {
        self.networks[index]
            .filter(|&(at, _)| now.saturating_sub(at) <= SURVEY_VALID_MS)
            .map(|(_, networks)| networks)
    }

    /// The alternates to advertise on `channel`, by what is known now.
    fn alternates(&self, loads: &[ChannelLoad; 12], channel: usize, now: u64) -> [u8; 3] {
        let busy = loads.map(|l| l.busy_milli_percent().unwrap_or(u32::MAX));
        let busy = count_elsewhere(&busy, self.elsewhere);
        let networks =
            core::array::from_fn(|i| self.recent_networks(i, now).unwrap_or(NETWORKS_UNKNOWN));
        alternate_channels(&busy, &networks, self.elsewhere, channel)
    }

    /// Rank the alternates again and write the beacon if they changed. Only
    /// outside a move and a pairing window, so both beacon flags are clear.
    fn advertise<M: Mt>(
        &mut self,
        mt: &mut M,
        radio: &mut Radio,
        clock: &impl Fn() -> u64,
        note: &mut impl FnMut(Note<M::Error>),
    ) {
        let Some(loads) = radio.loads.as_ref() else {
            return;
        };
        let alternates = self.alternates(loads, radio.channel, clock());
        if self.unsure || alternates != radio.alternates {
            if let Err(e) = radio::update_beacon(mt, radio, false, false, alternates) {
                // From now on: the failed write took its time.
                self.next_refresh = clock() + REWRITE_MS;
                if !self.unsure {
                    note(Note::AlternatesFailed(e));
                }
                self.unsure = true;
                return;
            }
            self.unsure = false;
            radio.alternates = alternates;
            self.stats.refreshed = self.stats.refreshed.wrapping_add(1);
            note(Note::Alternates(alternates));
        }
        self.refresh = false;
    }

    /// Not the operating channel nor another receiver's, and quiet when last
    /// measured.
    fn quiet(&self, radio: &Radio, index: usize) -> bool {
        index != radio.channel
            && self.elsewhere & channel_bit(index) == 0
            && radio
                .loads
                .and_then(|l| l[index].busy_milli_percent())
                .is_some_and(|busy| busy <= BUSY_LIMIT)
    }

    /// The first advertised quiet 5 GHz alternate on which a controller
    /// lately found no network.
    fn destination(&self, radio: &Radio, now: u64) -> Option<usize> {
        radio
            .alternates
            .iter()
            .filter_map(|&n| channel_index(n))
            .find(|&i| {
                i >= FIRST_FIVE
                    && radio.channel >= FIRST_FIVE
                    && self.quiet(radio, i)
                    && self.recent_networks(i, now) == Some(0)
            })
    }

    /// Ask the next controller about the quiet channel asked about longest
    /// ago, the advertised ones first; while the channel is busy only about
    /// 5 GHz channels, where the receiver could go.
    fn ask<M: Mt>(
        &mut self,
        mt: &mut M,
        session: &Session,
        linked: u16,
        now: u64,
        note: &mut impl FnMut(Note<M::Error>),
    ) {
        let radio = &session.radio;
        let first = if self.busy_samples > 0 { FIRST_FIVE } else { 0 };
        let advertised = |i: usize| radio.alternates.iter().position(|&n| n == number(i));
        let Some(index) = (first..CHANNELS.len())
            .filter(|&i| self.quiet(radio, i))
            .min_by_key(|&i| (self.asked[i], advertised(i).unwrap_or(3)))
        else {
            return;
        };
        let next = (1..=MAX_CLIENTS)
            .map(|n| (self.last_wcid + n - 1) % MAX_CLIENTS + 1)
            .find(|&w| linked & bit(w) != 0);
        let Some(wcid) = next else { return };
        self.last_wcid = wcid;
        self.asked[index] = Some(now);
        self.next_ask = now + ASK_MS;
        let channel = number(index);
        match session.ask_survey(mt, wcid, channel) {
            Ok(_) => {
                self.survey = Some(Survey {
                    wcid,
                    channel: index,
                    until: now + SURVEY_WAIT_MS,
                });
                note(Note::SurveyAsked { wcid, channel });
            }
            Err(error) => note(Note::SurveyFailed { wcid, error }),
        }
    }

    /// Announce the move to every controller and schedule the switch.
    fn start<M: Mt>(
        &mut self,
        mt: &mut M,
        session: &Session,
        linked: u16,
        to: usize,
        clock: &impl Fn() -> u64,
        note: &mut impl FnMut(Note<M::Error>),
    ) {
        let radio = &session.radio;
        let Some(loads) = radio.loads.as_ref() else {
            return;
        };
        let here = channel_bit(radio.channel);
        if !mt.take_channels(here | channel_bit(to), self.elsewhere) {
            // Another receiver just took it: look again at the next sample.
            return;
        }
        let alternates = self.alternates(loads, to, clock());
        let channel = radio.channels[to];
        self.next_move = clock() + MOVE_GAP_MS;
        self.busy_samples = 0;
        self.survey = None;
        let begun = radio::update_beacon(mt, radio, false, true, alternates)
            .and_then(|()| radio::read_tsf(mt));
        // Not before the receiver time just read.
        let at = clock() + LEAD_US / 1000 + SETTLE_MS;
        let mut told = 0;
        let mut target = 0;
        let mut error = None;
        match begun {
            Ok(tsf) => {
                target = tsf.saturating_add(LEAD_US);
                for wcid in (1..=MAX_CLIENTS).filter(|&w| linked & bit(w) != 0) {
                    let sent = match radio::read_tsf(mt) {
                        Ok(now) if target.saturating_sub(now) >= MIN_LEAD_US => session
                            .tell_switch(mt, wcid, channel.index, now, target)
                            .map_err(Some),
                        Ok(_) => Err(None),
                        Err(e) => Err(Some(e)),
                    };
                    match sent {
                        Ok(_) => {
                            told |= bit(wcid);
                            note(Note::Told {
                                wcid,
                                channel: channel.index,
                                target,
                            });
                        }
                        Err(error) => note(Note::NotTold { wcid, error }),
                    }
                }
            }
            Err(e) => error = Some(e),
        }
        if told == 0 {
            // Nobody leaves: stay, and take the flag back.
            mt.take_channels(here, u16::MAX);
            let restored = radio::update_beacon(mt, radio, false, false, radio.alternates);
            // Otherwise `advertise` takes the flag back later.
            self.unsure = restored.is_err();
            self.next_refresh = clock() + REWRITE_MS;
            note(Note::GivenUp {
                to: channel.index,
                error: error.or(restored.err()),
            });
            return;
        }
        let (from, to_number) = (radio.current().index, channel.index);
        let scheduled = match radio::read_tsf(mt) {
            Ok(now) => {
                let delay = target.saturating_sub(now);
                if (MIN_LEAD_US..=LEAD_US).contains(&delay) {
                    // The clock's low word and at most LEAD_US.
                    radio::schedule_switch(mt, &channel, now as u32, delay as u32).map_err(Some)
                } else {
                    Err(None)
                }
            }
            Err(e) => Err(Some(e)),
        };
        // Without it `finish` switches, a little later.
        note(match scheduled {
            Ok(()) => Note::Scheduled {
                from,
                to: to_number,
            },
            Err(error) => Note::NotScheduled {
                from,
                to: to_number,
                error,
            },
        });
        self.change = Some(Move {
            from: radio.channel,
            to,
            target,
            at,
            tuned: false,
            failed: false,
            told,
            alternates,
        });
    }

    /// The switch time has passed: set the channel with an ordinary command
    /// (the answer to the timed one only says that it was scheduled) and
    /// write the settled beacon. A failed step is tried again.
    fn finish<M: Mt>(
        &mut self,
        mt: &mut M,
        session: &mut Session,
        mut m: Move,
        clock: &impl Fn() -> u64,
        note: &mut impl FnMut(Note<M::Error>),
    ) {
        let mut result = Ok(());
        if !m.tuned {
            result = radio::tune(mt, session.radio.channels[m.to]);
            if result.is_ok() {
                m.tuned = true;
                mt.take_channels(channel_bit(m.to), u16::MAX);
                session.radio.channel = m.to;
                session.radio.alternates = m.alternates;
            }
        }
        // A pairing window may have opened since the notices.
        let pair = session.pairing();
        let result = result
            .and_then(|()| radio::update_beacon(mt, &session.radio, pair, false, m.alternates));
        let now = clock();
        if let Err(error) = result {
            if !m.failed {
                note(Note::MoveFailed {
                    to: number(m.to),
                    error,
                });
            }
            m.failed = true;
            m.at = now + RETRY_MS;
            self.change = Some(m);
            return;
        }
        mt.sleep_ms(DRAIN_MS);
        self.change = None;
        self.unsure = false;
        self.stats.moves = self.stats.moves.wrapping_add(1);
        self.watch = (m.told != 0).then_some(Watch {
            channel: number(m.to),
            since: now,
            silent: m.told,
            said: false,
        });
        self.start_sampling(mt, now);
        note(Note::Moved {
            from: number(m.from),
            to: number(m.to),
            alternates: m.alternates,
        });
    }

    /// Say once which controllers were not heard, and stop waiting before
    /// the next move may come. Returns when to look again.
    fn report<E>(&mut self, now: u64, note: &mut impl FnMut(Note<E>)) -> Option<u64> {
        let w = self.watch.as_mut()?;
        let passed = now.saturating_sub(w.since);
        if passed < HEARD_MS {
            return Some(HEARD_MS - passed);
        }
        if !w.said {
            w.said = true;
            for wcid in (1..=MAX_CLIENTS).filter(|&n| w.silent & bit(n) != 0) {
                note(Note::NotHeard {
                    wcid,
                    channel: w.channel,
                });
            }
        }
        if passed >= MOVE_GAP_MS {
            self.watch = None;
            return None;
        }
        Some(MOVE_GAP_MS - passed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Event;
    use crate::radio::{CMD_BURST_WRITE, CMD_SWITCH_CHANNEL_OP, TSF_HIGH, TSF_LOW};
    use std::cell::Cell;
    use std::vec::Vec;

    const RX: [u8; 6] = [0x62, 0x45, 0xbd, 1, 2, 3];
    const PAD: [u8; 6] = [0x7e, 0xed, 0, 0, 0, 0x81];
    const PAD_B: [u8; 6] = [0x7e, 0xed, 0, 0, 0, 0x89];
    type N = Note<&'static str>;

    /// A receiver with a clock: every register read takes `read_us`.
    struct Rx<'a> {
        us: &'a Cell<u64>,
        read_us: u64,
        busy_us: u32,
        mcu: Vec<(u8, Vec<u8>)>,
        packets: Vec<Vec<u8>>,
        fail_mcu: bool,
        fail_us: u64,
        fail_mcu_from: Option<usize>,
        fail_packet: Option<usize>,
        fail_read: bool,
        /// Commands sent once only.
        once: u32,
        elsewhere: u16,
        /// Taken by another receiver right after the last look.
        late: u16,
        taken: Vec<u16>,
    }

    impl Mt for Rx<'_> {
        type Error = &'static str;
        fn read(&mut self, address: u32) -> Result<u32, Self::Error> {
            if self.fail_read {
                return Err("read");
            }
            self.us.set(self.us.get() + self.read_us);
            Ok(match address {
                TSF_LOW => self.us.get() as u32,
                TSF_HIGH => (self.us.get() >> 32) as u32,
                radio::CH_BUSY => self.busy_us,
                radio::CH_IDLE => 100_000 - self.busy_us,
                _ => 0,
            })
        }
        fn write(&mut self, _: u32, _: u32) -> Result<(), Self::Error> {
            Ok(())
        }
        fn mcu(&mut self, command: u8, payload: &[u8]) -> Result<(), Self::Error> {
            if self.fail_mcu || self.fail_mcu_from.is_some_and(|n| self.mcu.len() >= n) {
                self.us.set(self.us.get() + self.fail_us);
                return Err("mcu");
            }
            self.mcu.push((command, payload.to_vec()));
            Ok(())
        }
        fn mcu_once(&mut self, command: u8, payload: &[u8]) -> Result<(), Self::Error> {
            self.once += 1;
            self.mcu(command, payload)
        }
        fn packet(&mut self, message: &[u8]) -> Result<(), Self::Error> {
            if self.fail_packet == Some(self.packets.len()) {
                self.packets.push(Vec::new());
                return Err("packet");
            }
            self.packets.push(message.to_vec());
            Ok(())
        }
        fn sleep_ms(&mut self, _: u32) {}
        fn channels_elsewhere(&self) -> u16 {
            self.elsewhere
        }
        fn take_channels(&mut self, channels: u16, seen: u16) -> bool {
            self.elsewhere |= core::mem::take(&mut self.late);
            let free = self.elsewhere & !seen & channels == 0;
            if free {
                self.taken.push(channels);
            }
            free
        }
    }

    struct Rig<'a> {
        rx: Rx<'a>,
        session: Session,
        policy: Policy,
        notes: Vec<N>,
        linked: u16,
        allowed: bool,
    }

    /// Start of the receiver clock: its low word wraps during the tests.
    const START_US: u64 = 0xffff_0000;

    fn quiet() -> ChannelLoad {
        ChannelLoad {
            idle_us: 100_000,
            busy_us: 0,
            ed_cca_us: 0,
        }
    }

    impl<'a> Rig<'a> {
        fn new(us: &'a Cell<u64>, pads: &[[u8; 6]]) -> Self {
            us.set(START_US);
            let radio = Radio {
                chip_id: 0x7613,
                address: RX,
                channels: CHANNELS,
                channel: 11,
                loads: Some([quiet(); 12]),
                alternates: [161, 157, 6],
            };
            let mut rig = Self {
                rx: Rx {
                    us,
                    read_us: 500,
                    busy_us: 50_000,
                    mcu: Vec::new(),
                    packets: Vec::new(),
                    fail_mcu: false,
                    fail_us: 0,
                    fail_mcu_from: None,
                    fail_packet: None,
                    fail_read: false,
                    once: 0,
                    elsewhere: 0,
                    late: 0,
                    taken: Vec::new(),
                },
                session: Session::new(radio),
                policy: Policy::new(None),
                notes: Vec::new(),
                linked: 0,
                allowed: true,
            };
            for pad in pads {
                rig.session
                    .handle(&mut rig.rx, Event::Association(*pad), 0)
                    .unwrap();
            }
            rig.linked = rig.session.client_mask();
            rig.rx.mcu.clear();
            rig.rx.packets.clear();
            rig
        }

        fn now(&self) -> u64 {
            self.rx.us.get() / 1000
        }

        fn step(&mut self) -> Option<u64> {
            let us = self.rx.us;
            let notes = &mut self.notes;
            self.policy.step(
                &mut self.rx,
                &mut self.session,
                Context {
                    linked: self.linked,
                    allowed: self.allowed,
                },
                &|| us.get() / 1000,
                &mut |n| notes.push(n),
            )
        }

        /// Pass `ms` and step.
        fn after(&mut self, ms: u64) -> Option<u64> {
            self.rx.us.set(self.rx.us.get() + ms * 1000);
            self.step()
        }

        fn reply(&mut self, wcid: u8, channel: u8, networks: u8) {
            let now = self.now();
            let notes = &mut self.notes;
            self.policy
                .surveyed(wcid, channel, networks, now, &mut |n: N| notes.push(n));
        }

        fn heard(&mut self, wcid: u8) {
            let now = self.now();
            let notes = &mut self.notes;
            self.policy.heard(wcid, now, &mut |n: N| notes.push(n));
        }

        fn gone(&mut self, wcid: u8) {
            let now = self.now();
            let notes = &mut self.notes;
            self.policy.gone(wcid, now, &mut |n: N| notes.push(n));
        }

        /// Two busy samples, the survey of 161 answered as empty.
        fn ready_to_move(&mut self) {
            assert!(self.step().is_some_and(|ms| ms + 5 > SAMPLE_MS));
            self.after(SAMPLE_MS);
            assert_eq!(
                self.notes.last(),
                Some(&Note::SurveyAsked {
                    wcid: 1,
                    channel: 161
                })
            );
            self.reply(1, 161, 0);
            self.after(SAMPLE_MS);
            assert!(self.policy.change.is_none());
            self.rx.mcu.clear();
            self.rx.packets.clear();
            self.notes.clear();
        }
    }

    /// Body of a client command packet (after `70`).
    fn command(packet: &[u8]) -> &[u8] {
        assert_eq!(packet[4 + 52], 0x70);
        &packet[4 + 53..]
    }

    #[test]
    fn sustained_load_moves_every_controller_at_one_time() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD, PAD_B]);
        rig.ready_to_move();
        let wait = rig.after(SAMPLE_MS).unwrap();
        assert!((200..=226).contains(&wait), "{wait}");
        // Beacon with the switch flag on the old channel, new alternates.
        let (c, beacon) = &rig.rx.mcu[0];
        assert_eq!(*c, CMD_BURST_WRITE);
        assert_eq!(&beacon[..4], &(0x41_c000u32 + 56).to_le_bytes());
        assert_eq!(&beacon[4 + 10..4 + 15], &[0x08, 149, 153, 157, 165]);
        // Both got the same channel and time, each with its own "now".
        assert_eq!(rig.rx.packets.len(), 2);
        let a = command(&rig.rx.packets[0]);
        let b = command(&rig.rx.packets[1]);
        let le64 = |s: &[u8]| u64::from_le_bytes(s.try_into().unwrap());
        assert_eq!((a[0], a[9], b[0], b[9]), (3, 161, 3, 161));
        let target = le64(&a[10..18]);
        assert_eq!(target, le64(&b[10..18]));
        assert!(target > 1 << 32, "the clock's high word is used");
        let (sent_a, sent_b) = (le64(&a[1..9]), le64(&b[1..9]));
        assert!(sent_a < sent_b && target - sent_b >= MIN_LEAD_US);
        // One timed command for that time.
        assert_eq!((rig.rx.mcu.len(), rig.rx.once), (2, 1));
        let (c, timed) = &rig.rx.mcu[1];
        assert_eq!((*c, timed[0], timed[7]), (CMD_SWITCH_CHANNEL_OP, 161, 2));
        let low = u32::from_le_bytes(timed[8..12].try_into().unwrap());
        let delay = u32::from_le_bytes(timed[12..16].try_into().unwrap());
        assert_eq!(low.wrapping_add(delay), target as u32);
        assert_eq!(rig.session.radio.current().index, 165);
        // Answers are only noted.
        let notes = &mut rig.notes;
        rig.policy
            .answered(2, 1, 161, target as u32, &mut |n: N| notes.push(n));
        assert_eq!(
            rig.notes.last(),
            Some(&Note::Answered { wcid: 2, status: 1 })
        );
        // Nothing is sent around the switch; before it nothing happens.
        assert_eq!(rig.policy.hold(rig.now()), None);
        assert!(rig.after(wait - 1).is_some());
        assert_eq!(rig.policy.hold(rig.now()), Some(1));
        assert_eq!(rig.rx.mcu.len(), 2);
        rig.after(1);
        assert_eq!(rig.policy.hold(rig.now()), None);
        let (c, tune) = &rig.rx.mcu[2];
        assert_eq!((*c, tune[0], tune[7]), (CMD_SWITCH_CHANNEL_OP, 161, 0));
        assert_eq!(
            &rig.rx.mcu[3].1[4 + 10..4 + 15],
            &[0x00, 149, 153, 157, 161]
        );
        assert_eq!(rig.session.radio.current().index, 161);
        assert_eq!(rig.session.radio.alternates, [149, 153, 157]);
        rig.after(40);
        rig.heard(1);
        assert!(matches!(
            rig.notes.last(),
            Some(Note::Followed {
                wcid: 1,
                channel: 161,
                ..
            })
        ));
        // The other stays silent: said once.
        rig.notes.clear();
        rig.rx.busy_us = 0;
        rig.after(HEARD_MS);
        rig.after(100);
        assert_eq!(
            rig.notes,
            [Note::NotHeard {
                wcid: 2,
                channel: 161
            }]
        );
        rig.heard(2);
        assert_eq!(
            rig.policy.stats,
            Stats {
                refreshed: 1,
                moves: 1,
                followed: 2,
                lost: 0
            }
        );
    }

    /// Step to the next survey and answer it.
    fn answer(rig: &mut Rig<'_>, networks: impl Fn(u8) -> u8) -> u8 {
        for _ in 0..4 {
            rig.after(SAMPLE_MS);
            if let Some(s) = rig.policy.survey {
                let channel = number(s.channel);
                rig.reply(s.wcid, channel, networks(channel));
                rig.step();
                return channel;
            }
        }
        panic!("no survey");
    }

    #[test]
    fn surveys_refresh_the_advertised_alternates() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD, PAD_B]);
        rig.rx.busy_us = 0;
        // 157 was busy at the start: never asked about nor advertised.
        rig.session.radio.loads.as_mut().unwrap()[9].busy_us = 50_000;
        rig.session.radio.alternates = [161, 153, 6];
        rig.step();
        let begin = rig.now();
        // Networks on 161 and 153: both go, unknown channels come in.
        let found = |n| if n == 161 || n == 153 { 3 } else { 0 };
        assert_eq!(answer(&mut rig, found), 161);
        let (c, beacon) = rig.rx.mcu.last().unwrap();
        assert_eq!(*c, CMD_BURST_WRITE);
        // No flag, the operating channel unchanged.
        assert_eq!(&beacon[4 + 10..4 + 15], &[0x00, 149, 153, 36, 165]);
        assert_eq!(rig.session.radio.alternates, [149, 153, 36]);
        assert_eq!(rig.notes.last(), Some(&Note::Alternates([149, 153, 36])));
        assert_eq!(answer(&mut rig, found), 149);
        let written = rig.rx.mcu.len();
        assert_eq!(answer(&mut rig, found), 153);
        assert_eq!(rig.session.radio.alternates, [149, 36, 40]);
        assert_eq!(rig.rx.mcu.len(), written + 1);
        // Every quiet channel in turn, 10 s apart, 2.4 GHz too.
        let mut seen: Vec<u8> = (0..7).map(|_| answer(&mut rig, found)).collect();
        seen.sort_unstable();
        assert_eq!(seen, [1, 6, 11, 36, 40, 44, 48]);
        let passed = rig.now() - begin;
        assert!((95_000..96_000).contains(&passed), "{passed}");
        // The same answers again: nothing to write, also when the first
        // results would have become too old.
        let list = rig.session.radio.alternates;
        let written = rig.rx.mcu.len();
        for _ in 0..20 {
            answer(&mut rig, found);
        }
        assert_eq!(rig.session.radio.alternates, list);
        assert_eq!(rig.rx.mcu.len(), written);
        assert_eq!(rig.policy.stats.moves, 0);
        assert!(rig.rx.packets.len() >= 30);
    }

    #[test]
    fn a_move_takes_the_channel_first() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD]);
        rig.ready_to_move();
        // 161 (index 10) goes to another receiver at this moment.
        rig.rx.late = channel_bit(10);
        rig.after(SAMPLE_MS);
        assert!(rig.policy.change.is_none());
        assert!(rig.rx.taken.is_empty());
        assert!(!rig.notes.iter().any(|n| matches!(n, Note::Told { .. })));
        // Then 161 is no longer advertised, asked about or moved to.
        rig.notes.clear();
        rig.step();
        assert_eq!(rig.session.radio.alternates, [149, 153, 157]);
        let mut to = 0;
        for _ in 0..40 {
            if let Some(m) = rig.policy.change {
                to = m.to;
                break;
            }
            rig.after(SAMPLE_MS);
            if let Some(s) = rig.policy.survey {
                assert_ne!(number(s.channel), 161);
                rig.reply(s.wcid, number(s.channel), 0);
            }
        }
        assert!([7, 8, 9].contains(&to), "{to}");
        assert_eq!(rig.rx.taken, [channel_bit(11) | channel_bit(to)]);
        rig.after(300);
        assert_eq!(rig.session.radio.channel, to);
        assert_eq!(rig.rx.taken[1..], [channel_bit(to)]);
        // The other receiver leaves: 161 comes back.
        rig.rx.busy_us = 0;
        rig.rx.elsewhere = 0;
        rig.step();
        assert!(rig.session.radio.alternates.contains(&161));
    }

    #[test]
    fn never_moves_to_a_channel_in_use() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD]);
        // 161 was just found empty; then everything but 36 is taken, so
        // that 161 stays advertised.
        rig.ready_to_move();
        rig.rx.elsewhere = 0xfff & !(channel_bit(11) | channel_bit(FIRST_FIVE));
        for _ in 0..20 {
            rig.after(SAMPLE_MS);
            assert!(rig.policy.change.is_none());
        }
        assert_eq!(rig.session.radio.channel, 11);
        assert!(rig.rx.taken.is_empty());
    }

    #[test]
    fn a_move_given_up_frees_the_channel() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD]);
        rig.ready_to_move();
        rig.rx.fail_packet = Some(0);
        rig.after(SAMPLE_MS);
        assert!(rig.policy.change.is_none());
        let (old, new) = (channel_bit(11), channel_bit(10));
        assert_eq!(rig.rx.taken, [old | new, old]);
    }

    #[test]
    fn alternates_of_the_start_are_ranked_again() {
        let us = Cell::new(0);
        // Another receiver was on 149 when they were chosen, and has gone.
        for (again, writes) in [(false, 0), (true, 1)] {
            let mut rig = Rig::new(&us, &[]);
            rig.session.radio.alternates = [153, 157, 161];
            if again {
                rig.policy = Policy::new(None).rank_again();
            }
            rig.step();
            assert_eq!(rig.rx.mcu.len(), writes);
            let first = if again { 149 } else { 153 };
            assert_eq!(rig.session.radio.alternates[0], first);
        }
    }

    #[test]
    fn a_failed_refresh_is_tried_again() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD]);
        rig.rx.busy_us = 0;
        rig.step();
        rig.after(SAMPLE_MS);
        // An unanswered command blocks for 3 s; the gap starts after it.
        rig.rx.fail_mcu = true;
        rig.rx.fail_us = 3_000_000;
        rig.reply(1, 161, 3);
        let begin = rig.now();
        rig.step();
        assert_eq!(rig.now() - begin, 3000);
        for _ in 0..9 {
            rig.after(1000);
        }
        assert!(rig.now() - begin < 12_100, "one write only");
        rig.after(1000);
        assert!(rig.now() - begin >= 16_000, "then the next");
        let failed = |n: &&N| matches!(n, Note::AlternatesFailed(_));
        assert_eq!(rig.notes.iter().filter(failed).count(), 1);
        assert_eq!(rig.session.radio.alternates, [161, 157, 6]);
        // Not in a pairing window, whose beacon has its own flag.
        rig.rx.fail_mcu = false;
        rig.session
            .handle(&mut rig.rx, Event::PairingButton, 0)
            .unwrap();
        let written = rig.rx.mcu.len();
        rig.after(REWRITE_MS);
        assert_eq!(rig.rx.mcu.len(), written);
        rig.session.disable_pairing(&mut rig.rx, 0).unwrap();
        rig.after(RETRY_MS);
        assert_eq!(rig.session.radio.alternates, [149, 153, 157]);
        assert!(!rig.policy.refresh && !rig.policy.unsure);
        // The first write may have arrived: even the old list is written.
        rig.policy.unsure = true;
        let written = rig.rx.mcu.len();
        rig.after(RETRY_MS);
        assert_eq!(rig.rx.mcu.len(), written + 1);
    }

    #[test]
    fn a_survey_after_a_slow_write_is_awaited_from_its_own_start() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD]);
        rig.rx.busy_us = 0;
        rig.step();
        rig.after(SAMPLE_MS);
        rig.reply(1, 161, 3);
        rig.rx.fail_mcu = true;
        rig.rx.fail_us = 3_000_000;
        // The write, a reading and a survey are due at once.
        rig.after(ASK_MS);
        let until = rig.policy.survey.unwrap().until;
        assert!(until > rig.now() && until + 10 > rig.now() + SURVEY_WAIT_MS);
    }

    #[test]
    fn a_switch_flag_left_behind_is_taken_back() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD]);
        rig.ready_to_move();
        // The notice fails, and then the write that takes the flag back.
        rig.rx.fail_packet = Some(0);
        rig.rx.fail_mcu_from = Some(1);
        rig.after(SAMPLE_MS);
        assert_eq!(rig.rx.mcu.len(), 1);
        assert_eq!(rig.rx.mcu[0].1[4 + 10], 0x08);
        assert!(rig.policy.change.is_none() && rig.policy.unsure);
        // Busy for long and the gap over, but no move from an unknown list.
        rig.policy.next_move = 0;
        rig.policy.busy_samples = BUSY_SAMPLES;
        rig.after(SAMPLE_MS);
        assert!(rig.policy.change.is_none());
        assert_eq!(rig.rx.mcu.len(), 1);
        // Also once the controller has left, without another event.
        rig.linked = 0;
        rig.rx.fail_mcu_from = None;
        let wait = rig.step().unwrap();
        assert!(wait <= REWRITE_MS - SAMPLE_MS);
        assert_eq!(rig.after(wait), None);
        assert_eq!(rig.rx.mcu.len(), 2);
        assert_eq!(
            &rig.rx.mcu[1].1[4 + 10..4 + 15],
            &[0x00, 161, 149, 153, 165]
        );
        assert!(!rig.policy.unsure);
    }

    #[test]
    fn stays_without_a_surveyed_quiet_alternate() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD, PAD_B]);
        // All but 157 and 161 were busy at the start; 2.4 GHz is no place
        // to go.
        let loads = rig.session.radio.loads.as_mut().unwrap();
        for i in (FIRST_FIVE..9).chain([11]) {
            loads[i].busy_us = 50_000;
        }
        rig.step();
        for (wcid, channel) in [(1, 161), (2, 157), (1, 161), (2, 157)] {
            rig.after(SAMPLE_MS);
            assert_eq!(rig.notes.last(), Some(&Note::SurveyAsked { wcid, channel }));
            // Another slot's or channel's reply, and a network found.
            rig.reply(3 - wcid, channel, 0);
            rig.reply(wcid, 153, 0);
            rig.reply(wcid, channel, 1);
        }
        assert_eq!(
            rig.notes
                .iter()
                .filter(|n| **n == Note::Staying(165))
                .count(),
            1
        );
        assert!(rig.policy.change.is_none());
        // A late reply does not count either.
        rig.after(SAMPLE_MS);
        us.set(us.get() + (SURVEY_WAIT_MS + 1) * 1000);
        rig.reply(1, 161, 0);
        rig.after(SAMPLE_MS);
        assert!(rig.policy.change.is_none());
        // Nor one that is too old.
        rig.after(SAMPLE_MS);
        let asked = rig.policy.survey.unwrap();
        rig.reply(asked.wcid, number(asked.channel), 0);
        let now = rig.now();
        let radio = &rig.session.radio;
        let at = |now| rig.policy.destination(radio, now);
        assert_eq!(at(now + SURVEY_VALID_MS - 10), Some(asked.channel));
        assert_eq!(at(now + SURVEY_VALID_MS + 10), None);
    }

    #[test]
    fn a_quiet_sample_or_an_unfinished_controller_starts_over() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD]);
        rig.ready_to_move();
        rig.rx.busy_us = 34_000;
        rig.after(SAMPLE_MS);
        rig.rx.busy_us = 50_000;
        rig.after(SAMPLE_MS);
        rig.after(SAMPLE_MS);
        assert_eq!(rig.policy.busy_samples, 2);
        // A controller still joining: no samples at all.
        rig.linked = 0;
        assert_eq!(rig.after(SAMPLE_MS), None);
        rig.linked = 1;
        assert!(rig.step().is_some_and(|ms| ms + 5 > SAMPLE_MS));
        assert_eq!(rig.policy.busy_samples, 0);
        // Pairing, a fixed channel or a shutdown: the same.
        rig.allowed = false;
        assert_eq!(rig.after(SAMPLE_MS), None);
        rig.allowed = true;
        rig.session
            .handle(&mut rig.rx, Event::PairingButton, 0)
            .unwrap();
        assert_eq!(rig.after(SAMPLE_MS), None);
        rig.session.disable_pairing(&mut rig.rx, 0).unwrap();
        assert!(rig.after(SAMPLE_MS).is_some());
        rig.session.radio.loads = None;
        assert_eq!(rig.after(SAMPLE_MS), None);
    }

    #[test]
    fn given_up_only_while_nobody_was_told() {
        let us = Cell::new(0);
        // No packet goes out: stays, flag taken back, next try after a gap.
        let mut rig = Rig::new(&us, &[PAD]);
        rig.ready_to_move();
        rig.rx.fail_packet = Some(0);
        rig.after(SAMPLE_MS);
        assert!(rig.policy.change.is_none());
        assert_eq!(rig.rx.mcu.len(), 2);
        assert_eq!(
            &rig.rx.mcu[1].1[4 + 10..4 + 15],
            &[0x00, 161, 149, 153, 165]
        );
        assert!(rig
            .notes
            .iter()
            .any(|n| matches!(n, Note::GivenUp { to: 161, .. })));
        assert_eq!(rig.session.radio.current().index, 165);
        // Register reads too slow for any notice.
        let mut rig = Rig::new(&us, &[PAD]);
        rig.ready_to_move();
        rig.rx.read_us = 60_000;
        rig.after(SAMPLE_MS);
        assert!(rig.policy.change.is_none() && rig.rx.packets.len() <= 1);
        assert_eq!(rig.rx.once, 0);
        // The second of two fails: the move goes on.
        let mut rig = Rig::new(&us, &[PAD, PAD_B]);
        rig.ready_to_move();
        rig.rx.fail_packet = Some(1);
        let wait = rig.after(SAMPLE_MS).unwrap();
        assert!(rig.notes.contains(&Note::NotTold {
            wcid: 2,
            error: Some(RadioError::Io("packet"))
        }));
        rig.after(wait);
        assert_eq!(rig.session.radio.current().index, 161);
        // Its loss does not count against the move.
        rig.gone(2);
        assert_eq!(rig.policy.stats.lost, 0);
    }

    #[test]
    fn after_a_notice_the_receiver_follows_until_it_works() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD]);
        rig.ready_to_move();
        let wait = rig.after(SAMPLE_MS).unwrap();
        // A shutdown begins and the MCU does not answer.
        rig.allowed = false;
        rig.rx.fail_mcu = true;
        assert_eq!(rig.after(wait), Some(RETRY_MS));
        assert_eq!(rig.policy.hold(rig.now()), None, "sends go on");
        assert_eq!(rig.after(RETRY_MS), Some(RETRY_MS));
        assert_eq!(rig.session.radio.current().index, 165);
        assert_eq!(
            rig.notes
                .iter()
                .filter(|n| matches!(n, Note::MoveFailed { .. }))
                .count(),
            1
        );
        rig.rx.fail_mcu = false;
        // A pairing window opened meanwhile stays in the beacon.
        rig.session
            .handle(&mut rig.rx, Event::PairingButton, 0)
            .unwrap();
        rig.after(RETRY_MS);
        assert_eq!(rig.session.radio.current().index, 161);
        let beacon = &rig.rx.mcu.last().unwrap().1;
        assert_eq!((beacon[4 + 10], beacon[4 + 14]), (1, 161));
        assert_eq!(rig.policy.stats.moves, 1);
    }

    #[test]
    fn a_sleep_waits_for_an_announced_move() {
        use crate::closing::Closing;
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD]);
        rig.ready_to_move();
        assert_eq!(rig.policy.moving(rig.now()), None);
        let wait = rig.after(SAMPLE_MS).unwrap();
        // The notice of a sleep comes, and the controller leaves at once.
        rig.allowed = false;
        rig.gone(1);
        rig.session
            .handle(&mut rig.rx, Event::ClientLost(1), 0)
            .unwrap();
        rig.linked = 0;
        // Too early for the hold; the receiver is still on the old channel.
        let mut closing = Closing::new();
        closing.notice();
        let mut arming_waits =
            |rig: &Rig<'_>| closing.finish(true, None, rig.policy.moving(rig.now()));
        assert_eq!(rig.policy.hold(rig.now()), None);
        assert!(arming_waits(&rig).is_some_and(|ms| ms <= wait));
        assert_eq!(rig.session.radio.current().index, 165);
        // Setting the channel fails: the hold ends, the wait does not.
        rig.rx.fail_mcu = true;
        assert_eq!(rig.after(wait), Some(RETRY_MS));
        assert_eq!(rig.policy.hold(rig.now()), None);
        assert_eq!(arming_waits(&rig), Some(RETRY_MS));
        rig.rx.fail_mcu = false;
        rig.after(RETRY_MS);
        assert_eq!(arming_waits(&rig), None);
        assert_eq!(rig.session.radio.current().index, 161);
    }

    #[test]
    fn the_next_move_waits_and_longer_after_a_loss() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD]);
        rig.ready_to_move();
        let wait = rig.after(SAMPLE_MS).unwrap();
        rig.after(wait);
        let moved = rig.now();
        rig.heard(1);
        // The new channel is as busy: on to the next once the gap is over.
        let mut steps = 0;
        while rig.policy.change.is_none() {
            let wait = rig.step().unwrap();
            rig.after(wait);
            if let Some(s) = rig.policy.survey {
                rig.reply(1, number(s.channel), 0);
            }
            steps += 1;
            assert!(steps < 30);
        }
        let gap = rig.now() - moved;
        assert!((MOVE_GAP_MS - 300..MOVE_GAP_MS + SAMPLE_MS).contains(&gap));
        let to = rig.policy.change.unwrap().to;
        assert!(to != 11 && to != 10, "neither busy channel");
        rig.after(300);
        rig.gone(1);
        assert!(matches!(
            rig.notes.last(),
            Some(Note::DidNotFollow { wcid: 1, .. })
        ));
        assert_eq!(rig.policy.next_move, rig.now() + FAILED_GAP_MS);
        assert!(rig.policy.watch.is_none());
        // A controller that leaves later, or between moves, is no loss.
        rig.gone(1);
        assert_eq!(rig.policy.stats.lost, 1);
    }

    #[test]
    fn one_switched_off_on_request_is_no_loss() {
        let us = Cell::new(0);
        // Asked for while the move is under way, and right after it.
        for during in [true, false] {
            let mut rig = Rig::new(&us, &[PAD]);
            rig.ready_to_move();
            let wait = rig.after(SAMPLE_MS).unwrap();
            let gap = rig.policy.next_move;
            if during {
                rig.policy.leaving(1);
            }
            rig.after(wait);
            rig.after(300);
            assert_eq!(rig.session.radio.current().index, 161);
            assert_eq!(rig.policy.watch.is_none(), during);
            rig.policy.leaving(1);
            assert!(rig.policy.watch.is_none());
            rig.gone(1);
            assert_eq!(rig.policy.stats.lost, 0);
            assert!(rig.policy.next_move < gap + FAILED_GAP_MS);
        }
    }

    #[test]
    fn a_loss_counts_from_the_switch_on_and_without_an_event() {
        let us = Cell::new(0);
        // From the switch itself on, not only once the channel is set.
        for (early, lost) in [(5, 0), (0, 1)] {
            let mut rig = Rig::new(&us, &[PAD]);
            rig.ready_to_move();
            let wait = rig.after(SAMPLE_MS).unwrap();
            rig.after(wait - SETTLE_MS - early);
            assert!(rig.policy.change.is_some_and(|m| !m.tuned));
            rig.gone(1);
            assert_eq!(rig.policy.stats.lost, lost);
        }
        let mut rig = Rig::new(&us, &[PAD, PAD_B]);
        rig.ready_to_move();
        let wait = rig.after(SAMPLE_MS).unwrap();
        let gap = rig.policy.next_move;
        // Before the switch it has another reason.
        rig.gone(2);
        assert_eq!((rig.policy.stats.lost, rig.policy.next_move), (0, gap));
        // While setting the channel fails, the controller is elsewhere.
        rig.rx.fail_mcu = true;
        rig.after(wait);
        rig.gone(1);
        assert_eq!(rig.policy.stats.lost, 1);
        assert_eq!(rig.policy.next_move, rig.now() + FAILED_GAP_MS);
        rig.rx.fail_mcu = false;
        rig.after(RETRY_MS);
        assert_eq!(rig.session.radio.current().index, 161);
        assert!(rig.policy.watch.is_none());
        assert_eq!(rig.policy.stats.lost, 1);
        // A repeated association that fails empties the slot: no frame of
        // a later client there counts for the one that was told.
        let mut rig = Rig::new(&us, &[PAD]);
        rig.ready_to_move();
        let wait = rig.after(SAMPLE_MS).unwrap();
        rig.after(wait);
        rig.rx.fail_packet = Some(rig.rx.packets.len());
        assert!(rig
            .session
            .handle(&mut rig.rx, Event::Association(PAD), 0)
            .is_err());
        let (present, now) = (rig.session.present_mask(), rig.now());
        let notes = &mut rig.notes;
        rig.policy
            .remaining(present, now, &mut |n: N| notes.push(n));
        rig.heard(1);
        assert_eq!((rig.policy.stats.lost, rig.policy.stats.followed), (1, 0));
    }

    #[test]
    fn a_pretended_load_replaces_the_measured_one() {
        let us = Cell::new(0);
        let mut rig = Rig::new(&us, &[PAD]);
        rig.rx.busy_us = 0;
        rig.policy = Policy::new(Some(60_000));
        rig.step();
        rig.after(SAMPLE_MS);
        assert_eq!(
            rig.notes.first(),
            Some(&Note::Busy {
                channel: 165,
                busy: 60_000
            })
        );
    }
}
