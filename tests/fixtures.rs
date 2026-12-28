// SPDX-License-Identifier: GPL-2.0-or-later
//! The module's GIP layer and gamepad driver against the shared protocol
//! fixtures: the text
//! files that ruxone, ruxone-c and the userspace driver must all produce or
//! decode the same way (format: ruxone-tools `docs/fixtures.md`).
//!
//! `RUXONE_FIXTURES` names the directory with `gip.txt` and `auth.txt`
//! (ruxone-tools `fixtures/`); `scripts/test-protocol.sh` sets it when that
//! checkout sits beside this one. Without it these tests only say that
//! they were skipped, or fail with `RUXONE_REQUIRE_FIXTURES=1`.
//!
//! Not covered: the AUTH payloads of `auth.exchange`, which need P-256 on
//! the host; the module's crypto self-test checks a whole exchange with
//! the kernel's crypto instead.

use crate::auth::tests::TestCrypto;
use crate::auth::{HostMessage, SessionKey};
use crate::battery::Battery;
use crate::gamepad::{
    self, DeviceClass, Features, Gamepad, Motors, Paddles, RumbleFiles, RumblePoll, RumbleTimer,
};
use crate::gip::{self, Ack, ChunkSender, Client, Events, Note, SendEvent, Stage, Transport};
use crate::light::{self, Light};
use crate::loopback::Loopback;
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::string::String;
use std::vec::Vec;

/// One case: its data lines as (kind, rest of the line).
struct Case {
    lines: Vec<(String, String)>,
}

impl Case {
    /// The byte lines of these kinds, in file order.
    fn steps(&self, kinds: &[&str]) -> Vec<(String, Vec<u8>)> {
        self.lines
            .iter()
            .filter(|(kind, _)| kinds.contains(&kind.as_str()))
            .map(|(kind, rest)| (kind.clone(), hex(rest)))
            .collect()
    }

    fn bytes(&self, kind: &str) -> Vec<Vec<u8>> {
        self.steps(&[kind]).into_iter().map(|(_, b)| b).collect()
    }

    /// The words after `expect <name>` (or `param <name>`).
    fn value(&self, kind: &str, name: &str) -> Vec<String> {
        self.lines
            .iter()
            .filter(|(k, _)| k == kind)
            .filter_map(|(_, rest)| {
                let mut words = rest.split(' ');
                (words.next() == Some(name)).then(|| words.map(String::from).collect())
            })
            .next()
            .unwrap_or_else(|| panic!("no {kind} {name}"))
    }
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn number(s: &str) -> u32 {
    match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).expect("hex number"),
        None => s.parse().expect("number"),
    }
}

/// The case `id` from `file`, or None (and a note) without fixtures.
fn case(file: &str, id: &str) -> Option<Case> {
    let all = cases(file)?;
    let found = all.into_iter().find(|(name, _)| name == id).map(|(_, c)| c);
    Some(found.unwrap_or_else(|| panic!("{file}: no case {id}")))
}

/// Every case of `file` with its id, or None (and a note) without
/// fixtures.
fn cases(file: &str) -> Option<Vec<(String, Case)>> {
    let Some(dir) = std::env::var_os("RUXONE_FIXTURES") else {
        assert!(
            std::env::var_os("RUXONE_REQUIRE_FIXTURES").is_none(),
            "RUXONE_REQUIRE_FIXTURES is set but RUXONE_FIXTURES is not"
        );
        std::eprintln!("RUXONE_FIXTURES not set: fixture cases of {file} skipped");
        return None;
    };
    let path = PathBuf::from(dir).join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut version = None;
    let mut current: Option<(String, Case)> = None;
    let mut all = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
        match kind {
            "format" => version = Some(rest.to_string()),
            "case" => {
                assert_eq!(version.as_deref(), Some("1"), "{file}: format 1 only");
                all.extend(current.take());
                current = Some((rest.to_string(), Case { lines: Vec::new() }));
            }
            _ => {
                let (_, c) = current.as_mut().expect("line outside a case");
                c.lines.push((kind.to_string(), rest.to_string()));
            }
        }
    }
    all.extend(current);
    Some(all)
}

#[derive(Default)]
struct Wire {
    sent: Vec<Vec<u8>>,
    key: bool,
}

impl Transport for Wire {
    type Error = ();
    fn send(&mut self, frame: &[u8]) -> Result<(), ()> {
        self.sent.push(frame.to_vec());
        Ok(())
    }
    fn install_key(&mut self, _: &SessionKey) -> Result<(), ()> {
        self.key = true;
        Ok(())
    }
}

impl Events for Wire {}

type TestClient = Client<Vec<u8>, TestCrypto>;

fn client() -> TestClient {
    Client::new(std::vec![0u8; 0x2000], TestCrypto::new(3), true).unwrap()
}

/// Feed `frame` to the client; returns what it sent and noted.
fn step(c: &mut TestClient, frame: &[u8]) -> (Vec<Vec<u8>>, Vec<Note>) {
    let mut wire = Wire::default();
    let mut notes = Vec::new();
    c.receive(frame, &mut wire, &mut |n| notes.push(n)).unwrap();
    (wire.sent, notes)
}

/// Announce, the 291-byte identify reply in 122-byte chunks, then POWER
/// and LED: the host packets and ACKs byte for byte.
#[test]
fn fixture_announce_identify_power_led() {
    let Some(announce) = case("gip.txt", "gip.announce") else {
        return;
    };
    let identify_request = case("gip.txt", "gip.identify-request").unwrap();
    let identify = case("gip.txt", "gip.chunked-device-identify").unwrap();
    let power = case("gip.txt", "gip.power-on").unwrap();
    let led = case("gip.txt", "gip.led-on").unwrap();

    let mut c = client();
    let (out, notes) = step(&mut c, &announce.bytes("device")[0]);
    assert_eq!(out, identify_request.bytes("host"));
    let firmware: Vec<u16> = announce.value("expect", "firmware")[0]
        .split('.')
        .map(|n| n.parse().unwrap())
        .collect();
    assert!(notes.contains(&Note::Announce(gip::Announce {
        vendor: number(&announce.value("expect", "vendor")[0]) as u16,
        product: number(&announce.value("expect", "product")[0]) as u16,
        firmware: [firmware[0], firmware[1], firmware[2], firmware[3]],
        hardware: [0; 4],
    })));

    // Each device chunk, then the host lines that follow it.
    let steps = identify.steps(&["device", "host"]);
    let mut i = 0;
    let mut last = Vec::new();
    while i < steps.len() {
        assert_eq!(steps[i].0, "device");
        let (out, notes) = step(&mut c, &steps[i].1);
        i += 1;
        let mut want = Vec::new();
        while i < steps.len() && steps[i].0 == "host" {
            want.push(steps[i].1.clone());
            i += 1;
        }
        if i < steps.len() {
            assert_eq!(out, want);
        } else {
            // The completion chunk: no ACK, then POWER and LED.
            assert!(want.is_empty());
            let length = number(&identify.value("param", "payload-length")[0]) as usize;
            assert!(notes.contains(&Note::IdentifyComplete(length)));
            last = out;
        }
    }
    assert_eq!(last, [power.bytes("host"), led.bytes("host")].concat());
    assert_eq!(c.stage(), Stage::PowerAndLedSent);
}

#[test]
fn fixture_ack_of_a_single_packet() {
    let Some(ack) = case("gip.txt", "gip.ack-virtual-key") else {
        return;
    };
    let mut c = client();
    let (out, _) = step(&mut c, &ack.bytes("device")[0]);
    assert_eq!(out, ack.bytes("host"));
}

/// The battery reading of each STATUS form.
#[test]
fn fixture_status_battery() {
    for name in ["gip.status-battery", "gip.status-battery-long"] {
        let Some(status) = case("gip.txt", name) else {
            return;
        };
        let expected = |field: &str| number(&status.value("expect", field)[0]) as u8;
        assert_eq!(expected("connected"), 1);
        let frame = &status.bytes("device")[0];
        let (packet, _) = gip::parse_packet(frame).unwrap();
        assert_eq!(packet.header.command, gip::command::STATUS);
        let byte = 0x80
            | expected("battery-charge") << 4
            | expected("battery-kind") << 2
            | expected("battery-level");
        assert_eq!(
            Battery::from_status(packet.payload),
            Battery::from_status(&[byte, 0, 0, 0])
        );
        assert_ne!(Battery::from_status(packet.payload), Some(Battery::UNKNOWN));
    }
}

/// The Guide light packets.
#[test]
fn fixture_guide_light() {
    for name in ["gip.led-on", "gip.led-off", "gip.led-on-max"] {
        let Some(led) = case("gip.txt", name) else {
            return;
        };
        let param = |field: &str| number(&led.value("param", field)[0]) as u8;
        let light = Light {
            mode: param("mode"),
            brightness: param("brightness"),
        };
        let payload = light.payload();
        let h = gip::Header {
            command: light::CMD_LED,
            options: gip::option::INTERNAL,
            sequence: param("sequence"),
            length: payload.len(),
            chunk_offset: None,
        };
        let mut out = [0u8; 32];
        let n = gip::encode(h, &payload, &mut out).unwrap();
        assert_eq!(out[..n], led.bytes("host")[0][..], "{name}");
    }
}

#[test]
fn fixture_coalesced_packets() {
    let Some(coalesced) = case("gip.txt", "gip.coalesced") else {
        return;
    };
    let frame = &coalesced.bytes("device")[0];
    let got: Vec<_> = gip::packets(frame).map(|p| p.unwrap().header).collect();
    let want: Vec<_> = coalesced
        .lines
        .iter()
        .filter(|(k, rest)| k == "expect" && rest.starts_with("packet "))
        .map(|(_, rest)| {
            let w: Vec<&str> = rest.split(' ').collect();
            (number(w[2]), number(w[4]), number(w[6]), number(w[8]))
        })
        .collect();
    assert_eq!(got.len(), want.len());
    for (h, (command, options, sequence, length)) in got.iter().zip(want) {
        assert_eq!(
            (h.command, h.options, h.sequence, h.length),
            (
                command as u8,
                options as u8,
                sequence as u8,
                length as usize
            )
        );
    }
}

/// The host's 58-byte chunks of an 82-byte AUTH payload, driven by the
/// device's acknowledgements.
#[test]
fn fixture_chunked_host_send() {
    let Some(chunked) = case("gip.txt", "gip.chunked-host-82") else {
        return;
    };
    let payload = hex(&chunked.value("param", "payload")[0]);
    let sequence = number(&chunked.value("param", "sequence")[0]) as u8;
    let command = number(&chunked.value("param", "command")[0]) as u8;
    let mut tx = ChunkSender::new(command, 0, sequence, true, &payload).unwrap();
    let mut out = [0u8; gip::MAX_FRAME_OUT];
    for (kind, bytes) in chunked.steps(&["host", "device"]) {
        if kind == "host" {
            let SendEvent::Packet(n) = tx.next_packet(&mut out).unwrap() else {
                panic!("no packet where the fixture has one");
            };
            assert_eq!(out[..n], bytes[..]);
        } else {
            assert_eq!(tx.next_packet(&mut out), Ok(SendEvent::AwaitAck));
            let (packet, _) = gip::parse_packet(&bytes).unwrap();
            tx.acknowledge(Ack::parse(packet).unwrap()).unwrap();
        }
    }
    assert_eq!(tx.next_packet(&mut out), Ok(SendEvent::Complete));
}

#[test]
fn fixture_complete_message() {
    let Some(complete) = case("auth.txt", "auth.complete-only") else {
        return;
    };
    assert_eq!(
        HostMessage::complete().as_bytes(),
        &complete.bytes("host")[0][..]
    );
}

/// The host's AUTH packets in a whole exchange (with the simulated
/// controller and the host-test crypto, so the payload bytes differ):
/// every header (sequence 1..10, options, chunk offsets) and length as
/// in the fixture.
#[test]
fn fixture_auth_packet_framing() {
    let Some(packets) = case("auth.txt", "auth.host-packets") else {
        return;
    };
    let mut host = client();
    let mut lb = Loopback::new(TestCrypto::new(77)).unwrap();
    let mut to_host: VecDeque<Vec<u8>> = VecDeque::new();
    lb.announce(&mut |f| to_host.push_back(f.to_vec()));
    let mut wire = Wire::default();
    let mut auth = Vec::new();
    while let Some(frame) = to_host.pop_front() {
        assert!(auth.len() < 100, "does not converge");
        host.receive(&frame, &mut wire, &mut |_| {}).unwrap();
        for f in core::mem::take(&mut wire.sent) {
            lb.receive(&f, &mut |r| to_host.push_back(r.to_vec()));
            if f[0] == gip::command::AUTHENTICATE {
                auth.push(f);
            }
        }
    }
    assert!(wire.key);
    let want = packets.bytes("host");
    assert_eq!(auth.len(), want.len());
    for (got, want) in auth.iter().zip(&want) {
        let (g, _) = gip::parse_packet(got).unwrap();
        let (w, _) = gip::parse_packet(want).unwrap();
        assert_eq!(g.header, w.header);
        assert_eq!(got.len(), want.len());
    }
}

// The gamepad driver (`gamepad.rs`) against `input.txt`, `rumble.txt` and
// the rumble, raw report and identify cases of `gip.txt`.

/// Features from a case's `param features` line.
fn features(c: &Case) -> Features {
    let mut f = Features::default();
    for word in c.value("param", "features") {
        let (name, value) = word.split_once('=').expect("name=value");
        match name {
            "share" => f.share = value == "1",
            "dli" => f.dli = value == "1",
            "adaptive" => f.adaptive = value == "1",
            "paddles" => {
                f.paddles = match value {
                    "none" => Paddles::None,
                    "elite" => Paddles::Elite,
                    "elite2-old" => Paddles::Elite2Old,
                    "elite2-early5" => Paddles::Elite2Early5,
                    "elite2-raw" => Paddles::Elite2Raw,
                    other => panic!("paddles {other}"),
                }
            }
            other => panic!("feature {other}"),
        }
    }
    f
}

#[test]
fn fixture_input_reports() {
    let Some(all) = cases("input.txt") else {
        return;
    };
    assert!(all.len() >= 20, "{} input cases", all.len());
    for (id, c) in all {
        let pad = Gamepad::new(features(&c));
        let mut state = BTreeMap::new();
        for device in c.bytes("device") {
            let (p, _) = gip::parse_packet(&device).expect("packet");
            pad.message(p.header.command, p.payload, |t, code, v| {
                state.insert((t, code), v);
            })
            .unwrap_or_else(|e| panic!("{id}: {e:?}"));
        }
        let got: Vec<(u16, u16, i32)> = state
            .into_iter()
            .filter(|&(_, v)| v != 0)
            .map(|((t, code), v)| (t, code, v))
            .collect();
        let want: Vec<(u16, u16, i32)> = c
            .lines
            .iter()
            .filter(|(k, _)| k == "event")
            .map(|(_, rest)| {
                let w: Vec<&str> = rest.split(' ').collect();
                (
                    number(w[0]) as u16,
                    number(w[1]) as u16,
                    w[2].parse().expect("value"),
                )
            })
            .collect();
        assert_eq!(got, want, "{id}");
    }
}

/// `value * gain / 0xffff` per effect, summed and clamped, as the
/// kernel's memoryless FF helper combines rumble effects.
fn memless(effects: &[(u32, u32)], gain: u32) -> (u16, u16) {
    let (mut strong, mut weak) = (0u32, 0u32);
    for &(s, w) in effects {
        strong = (strong + s * gain / 0xffff).min(0xffff);
        weak = (weak + w * gain / 0xffff).min(0xffff);
    }
    (strong as u16, weak as u16)
}

fn rumble_packet(sequence: u8, motors: Motors) -> Vec<u8> {
    let payload = gamepad::rumble_payload(motors);
    let h = gip::Header {
        command: gamepad::CMD_RUMBLE,
        options: 0,
        sequence,
        length: payload.len(),
        chunk_offset: None,
    };
    let mut out = [0u8; 32];
    let n = gip::encode(h, &payload, &mut out).unwrap();
    out[..n].to_vec()
}

#[test]
fn fixture_rumble_effects() {
    let Some(all) = cases("rumble.txt") else {
        return;
    };
    assert!(all.len() >= 6);
    for (id, c) in all {
        let gain = number(&c.value("param", "gain")[0]);
        let effects: Vec<(u32, u32)> = c
            .lines
            .iter()
            .filter(|(k, rest)| k == "param" && rest.starts_with("effect "))
            .map(|(_, rest)| {
                let mut e = (0, 0);
                for word in rest.split(' ').skip(1) {
                    let (name, value) = word.split_once('=').unwrap();
                    match name {
                        "strong" => e.0 = number(value),
                        "weak" => e.1 = number(value),
                        "length" => assert_eq!(value, "0", "{id}"),
                        _ => panic!("{id}: {name}"),
                    }
                }
                e
            })
            .collect();
        let (strong, weak) = memless(&effects, gain);
        let mut timer = RumbleTimer::default();
        timer.request(strong, weak);
        let RumblePoll::Send(motors) = timer.poll(&RumbleFiles::NEW, (0, 0), 0) else {
            panic!("{id}: nothing to send");
        };
        assert_eq!(
            u32::from(motors.left),
            number(&c.value("expect", "left")[0]),
            "{id}"
        );
        assert_eq!(
            u32::from(motors.right),
            number(&c.value("expect", "right")[0]),
            "{id}"
        );
        assert_eq!(rumble_packet(1, motors), c.bytes("host")[0], "{id}");
    }
}

#[test]
fn fixture_rumble_packets() {
    // Levels as the cases' descriptions give them.
    for (id, [left, right, left_trigger, right_trigger]) in [
        ("gip.rumble", [100, 50, 0, 0]),
        ("gip.rumble-clamped", [200, 255, 0, 0]),
        ("gip.rumble-stop", [0; 4]),
        ("gip.rumble-triggers", [0, 0, 40, 60]),
    ] {
        let motors = Motors {
            left,
            right,
            left_trigger,
            right_trigger,
        };
        let Some(c) = case("gip.txt", id) else {
            return;
        };
        let sequence = number(&c.value("param", "sequence")[0]) as u8;
        assert_eq!(rumble_packet(sequence, motors), c.bytes("host")[0], "{id}");
    }
}

#[test]
fn fixture_identify_replies() {
    for (id, share) in [
        ("gip.identify-series-s", true),
        ("gip.identify-xbox-one", false),
    ] {
        let Some(c) = case("gip.txt", id) else {
            return;
        };
        let identify = &c.bytes("identify")[0];
        assert_eq!(c.value("expect", "class"), ["gamepad"]);
        assert_eq!(
            DeviceClass::from_identify(identify),
            Ok(Some(DeviceClass::Gamepad))
        );
        let f = Features::from_identify(identify).unwrap();
        assert_eq!(f.share, share, "{id}");
        assert_eq!(f.share, c.value("expect", "share") == ["1"]);
        assert_eq!(f.dli, c.value("expect", "dli") == ["1"]);
    }
}

/// A link whose driver asks for the Elite Series 2 raw report request.
#[derive(Default)]
struct EliteWire {
    sent: Vec<Vec<u8>>,
}

impl Transport for EliteWire {
    type Error = ();
    fn send(&mut self, frame: &[u8]) -> Result<(), ()> {
        self.sent.push(frame.to_vec());
        Ok(())
    }
    fn install_key(&mut self, _: &SessionKey) -> Result<(), ()> {
        Ok(())
    }
}

impl Events for EliteWire {
    fn identified(&mut self, id: gip::DeviceId, identify: &[u8]) -> Option<gip::Request> {
        let pad = Gamepad::identify(id, identify)?;
        pad.wants_raw_reports().then_some(gip::Request {
            command: gamepad::CMD_RAW_REPORT_REQUEST,
            options: gip::option::ACKNOWLEDGE,
            payload: &gamepad::RAW_REPORT_REQUEST,
        })
    }
}

#[test]
fn fixture_raw_report_request() {
    let Some(c) = case("gip.txt", "gip.elite2-raw-report-request") else {
        return;
    };
    let want = &c.bytes("host")[0];
    // An Elite Series 2 with firmware 5.17 announces, then identifies
    // (the Xbox One identify reply): POWER, the request, LED.
    let mut announce = std::vec![0x02, 0x20, 0x01, 0x1c];
    let mut p = [0u8; 28];
    p[8..12].copy_from_slice(&[0x5e, 0x04, 0x00, 0x0b]);
    p[12] = 5;
    p[14] = 17;
    announce.extend_from_slice(&p);
    let Some(ident) = case("gip.txt", "gip.identify-xbox-one") else {
        return;
    };
    let identify = &ident.bytes("identify")[0];
    let mut reply = std::vec![0x04, 0x30, 0x02, identify.len() as u8];
    reply.extend_from_slice(identify);
    let mut host = client();
    let mut wire = EliteWire::default();
    host.receive(&announce, &mut wire, &mut |_| {}).unwrap();
    host.receive(&reply, &mut wire, &mut |_| {}).unwrap();
    let commands: Vec<u8> = wire.sent.iter().map(|f| f[0]).collect();
    // Identify request, ACK of the reply, POWER, raw report request, LED.
    assert_eq!(commands, [0x04, 0x01, 0x05, 0x4d, 0x0a]);
    let mut got = wire.sent[3].clone();
    // Same packet but for the example sequence.
    assert_eq!(got[2], 3);
    got[2] = want[2];
    assert_eq!(&got, want);
}
