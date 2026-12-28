// SPDX-License-Identifier: GPL-2.0-or-later
//! Radio initialisation, channel choice and beacon after the firmware start.
//!
//! The sequence, register table, beacon frame and channel table follow
//! xone's `transport/mt76.c` (`xone_mt76_init_radio`, `xone_mt76_set_pairing`
//! and helpers); the beacon slot offsets and the three template frames
//! follow a Windows USB capture (a cold receiver beacons only after the
//! templates are written, seen on hardware); the channel survey and its
//! load rule follow ruxone-us. See `NOTICE.md`. Pure `core` code over the
//! [`Mt`] trait, unit-tested on the host; no allocation.

use core::cmp::Ordering;

use crate::loader::CFG;

/// Register, MCU and packet access the radio needs.
pub(crate) trait Mt {
    /// Transfer error.
    type Error;
    /// Read a 32-bit register (CFG space when [`CFG`] is set).
    fn read(&mut self, address: u32) -> Result<u32, Self::Error>;
    /// Write a 32-bit register.
    fn write(&mut self, address: u32, value: u32) -> Result<(), Self::Error>;
    /// Send an MCU command and wait for the firmware to answer it.
    fn mcu(&mut self, command: u8, payload: &[u8]) -> Result<(), Self::Error>;
    /// Send an already framed message on bulk OUT (WLAN transmit).
    fn packet(&mut self, message: &[u8]) -> Result<(), Self::Error>;
    /// Sleep at least `ms` milliseconds.
    fn sleep_ms(&mut self, ms: u32);
    /// As [`Mt::mcu`], but sent only once: for a command whose repetition
    /// would come too late.
    fn mcu_once(&mut self, command: u8, payload: &[u8]) -> Result<(), Self::Error> {
        self.mcu(command, payload)
    }

    /// A named step of a sequence was reached (for logs).
    fn step(&mut self, _name: &'static str) {}

    /// The channels that the driver's other receivers use or are moving to
    /// (bits of [`channel_bit`]).
    fn channels_elsewhere(&self) -> u16 {
        0
    }

    /// From now on this receiver uses `channels`. False, and nothing is
    /// changed, if another receiver uses one of them that is not in `seen`,
    /// the result of [`Mt::channels_elsewhere`] that the choice was based on.
    fn take_channels(&mut self, _channels: u16, _seen: u16) -> bool {
        true
    }
}

// MCU command ids (mt76 `enum mt76_mcu_cmd`).
pub(crate) const CMD_FUN_SET_OP: u8 = 0x01;
const CMD_LOAD_CR: u8 = 0x02;
pub(crate) const CMD_INIT_GAIN_OP: u8 = 0x03;
pub(crate) const CMD_BURST_WRITE: u8 = 0x08;
pub(crate) const CMD_LED_MODE_OP: u8 = 0x10;
const CMD_POWER_SAVING_OP: u8 = 0x14;
const CMD_WOW_FEATURE: u8 = 0x18;
pub(crate) const CMD_SWITCH_CHANNEL_OP: u8 = 0x1e;
const CMD_CALIBRATION_OP: u8 = 0x1f;

const Q_SELECT: u32 = 0x01;
const RF_BBP_CR: u8 = 0x02;
const RADIO_OFF: u32 = 0x30;
const RADIO_ON: u32 = 0x31;
const CAL_TEMP_SENSOR: u32 = 0x02;
const CAL_RXDCOC: u32 = 0x03;
const CAL_RC: u32 = 0x04;

// Microsoft firmware sub-commands of CMD_INIT_GAIN_OP.
const MS_SET_MAC_ADDRESS: u32 = 0x00;
pub(crate) const MS_ADD_CLIENT: u32 = 0x01;
pub(crate) const MS_REMOVE_CLIENT: u32 = 0x02;
const MS_SET_IDLE_TIME: u32 = 0x05;
const MS_SET_CHAN_CANDIDATES: u32 = 0x07;

const WOW_ENABLE: u32 = 0x01;
const WOW_TRAFFIC: u32 = 0x03;

// EFUSE.
const EFUSE_CTRL: u32 = 0x0024;
const EFUSE_DATA_BASE: u32 = 0x0028;
const EFUSE_CTRL_AIN: u32 = 0x03ff_0000;
const EFUSE_CTRL_MODE: u32 = 0x0000_00c0;
const EFUSE_CTRL_KICK: u32 = 1 << 30;
const EE_CHIP_ID: u16 = 0x0000;
const EE_MAC_ADDR: u16 = 0x0004;
const EE_XTAL_TRIM_1: u16 = 0x003a;
const EE_XTAL_TRIM_2: u16 = 0x009e;
const EE_TX_POWER_0_START_2G: u16 = 0x0056;
const EE_TX_POWER_0_START_5G: u16 = 0x0062;
const TX_POWER_GROUP_SIZE_5G: u16 = 5;

// Registers.
pub(crate) const RX_FILTR_CFG: u32 = 0x1400;
const XO_CTRL5: u32 = CFG | 0x0114;
const XO_CTRL6: u32 = CFG | 0x0118;
const XO_CTRL5_C2_VAL: u32 = 0x7f00;
const XO_CTRL6_C2_CTRL: u32 = 0x7f00;
const CMB_CTRL: u32 = 0x0020;
const BBP_AGC_8: u32 = 0x2320;
const BBP_AGC_9: u32 = 0x2324;
const CH_TIME_CFG: u32 = 0x110c;
const CH_TIME_ENABLE_AND_CLEAR: u32 = 0x015f;
/// Read-and-clear channel counters in microseconds.
pub(crate) const CH_IDLE: u32 = 0x1130;
pub(crate) const CH_BUSY: u32 = 0x1134;
pub(crate) const ED_CCA_TIMER: u32 = 0x1140;
pub(crate) const MAC_SYS_CTRL: u32 = 0x1004;
pub(crate) const MAC_SYS_CTRL_ENABLE_RX_TX: u32 = 0x0c;
const RF_BYPASS_0: u32 = 0x0504;
const RF_SETTING_0: u32 = 0x050c;
pub(crate) const MAC_ADDR_DW0: u32 = 0x1008;
pub(crate) const MAC_ADDR_DW1: u32 = 0x100c;
pub(crate) const MAC_BSSID_DW0: u32 = 0x1010;
pub(crate) const MAC_BSSID_DW1: u32 = 0x1014;
const BEACON_BASE: u32 = 0xc000;
/// Offset of the elements in the beacon (after TXWI and header), of the
/// flags in them, and the flag of a coming channel switch.
const BEACON_ELEMENTS: usize = 56;
const BEACON_FLAGS: usize = 10;
const BEACON_SWITCHING: u8 = 0x08;
/// Byte 7 of a switch command: the switch is timed.
const TIMED_SWITCH: u8 = 2;
const MCU_MEMMAP_WLAN: u32 = 0x0041_0000;
pub(crate) const BEACON_TIME_CFG: u32 = 0x1114;
/// BEACON_TX | TBTT_EN | SYNC_MODE (AP) | TIMER_EN | interval 0x0640 (100 TU).
pub(crate) const BEACON_TIME_CFG_ACTIVE: u32 = 0x001f_0640;
/// TSF timer, low word (microseconds).
pub(crate) const TSF_LOW: u32 = 0x111c;
/// Its high word.
pub(crate) const TSF_HIGH: u32 = 0x1120;
/// `TX_STA_CNT0`: on the rt2800 MAC family, bits 31:16 count transmitted
/// beacons and bits 15:0 failed transmissions (read clears). Whether this
/// MAC keeps that layout is not established.
pub(crate) const TX_STA_CNT0: u32 = 0x170c;
pub(crate) const RX_FILTER_PROMISCUOUS: u32 = 0x0001_4f13;
pub(crate) const RX_FILTER_NORMAL: u32 = 0x0001_7f17;

const POLLS: u32 = 50;
const POLL_MS: u32 = 10;
const RADIO_CYCLE_MS: u32 = 50;
/// xone: "mandatory delay after channel change".
const CHANNEL_SETTLE_MS: u32 = 1000;
const SURVEY_SETTLE_MS: u32 = 5;
const SURVEY_DWELL_MS: u32 = 50;
/// Busy share limit in thousandths of a percent (10 %).
pub(crate) const BUSY_LIMIT: u32 = 10_000;

/// `xone_mt76_init_registers`, in order (address, value).
pub(crate) const INIT_REGISTERS: [(u32, u32); 65] = [
    (0x1004, 0x3),
    (0x0238, 0x0),
    (0x1004, 0x0),
    (0x1204, 0x0),
    (0x0070, 0x6b00_6464),
    (0x0208, 0x70),
    (0x0214, 0x2273),
    (0x0218, 0x2344),
    (0x021c, 0x34aa),
    (0x0230, 0x0004_1200),
    (0x0250, 0x0),
    (0x0400, 0x0008_0c00),
    (0x0408, 0x1fbf_1f1f),
    (0x0800, 0x1),
    (0x1004, 0xc),
    (0x1404, 0x13),
    (0x1018, 0x003e_3fff),
    (0x1030, 0xfffc_9855),
    (0x1034, 0xff),
    (0x1104, 0x0109),
    (0x1204, 0x0),
    (0x1300, 0x0006_4320),
    (0x1304, 0x000a_4700),
    (0x1308, 0x0004_3238),
    (0x130c, 0x0003_212f),
    (0x1328, 0x0015_0f0f),
    (0x1330, 0x0010_1001),
    (0x1334, 0x0001_0000),
    (0x1340, 0x0010_583f),
    (0x1348, 0x000a_0f90),
    (0x134c, 0x47d0_1f0f),
    (0x1364, 0x03f4_0003),
    (0x1368, 0x03f4_0003),
    (0x136c, 0x0174_2004),
    (0x1374, 0x0174_2004),
    (0x1378, 0x03f4_2084),
    (0x1380, 0x002c_00dc),
    (0x13a8, 0x2216_0a00),
    (0x13ac, 0x2216_0a76),
    (0x13b0, 0x3f3f_1818),
    (0x13c0, 0x0606),
    (0x13ec, 0x0006_0fff),
    (0x1400, 0x0001_7f17),
    (0x1408, 0x017f),
    (0x140c, 0x8003),
    (0x150c, 0x2),
    (0x1608, 0x2),
    (0x13e0, 0xe3f4_2004),
    (0x13e4, 0xe3f4_2084),
    (0x13e8, 0xe3f4_2104),
    (0x1264, 0x0),
    (0x1228, 0xee00_0000),
    (0x122c, 0xee00_0000),
    (0x13a0, 0x0f3c_3c3c),
    (0x13a4, 0x0f3c_3c3c),
    (0x0404, 0x1efe_bcf5),
    (0x0a38, 0xa),
    (0x0504, 0x7f00_0000),
    (0x050c, 0x1a80_0000),
    (0x1100, 0x33a4_0e0a),
    (0x080c, 0x03ff_0223),
    (0x1344, 0x0),
    (0x1114, 0x0640),
    (0x141c, 0xf0e4),
    (CH_TIME_CFG, CH_TIME_ENABLE_AND_CLEAR),
];

/// Beacon slot offsets `BCN_OFFSET0..3` as Windows writes them (equal to
/// the power-on values): slot 0 at 0xc000 (beacon), slots 8 to 10 at
/// 0xd000/0xd200/0xd400 (templates).
pub(crate) const BEACON_OFFSETS: [(u32, u32); 4] = [
    (0x041c, 0x1810_0800),
    (0x0420, 0x3830_2820),
    (0x0424, 0x5850_4840),
    (0x0428, 0x7870_6860),
];
const BCN_OFFSET0: u32 = 0x041c;
const BCN_OFFSET2: u32 = 0x0424;
const BCN_OFFSET0_WINDOWS: u32 = 0x0000_c000;
const TEMPLATE_PROBE_REQUEST: u32 = 0xd000;
const TEMPLATE_PAIR: u32 = 0xd200;
const TEMPLATE_ASSOC_RESPONSE: u32 = 0xd400;
/// Alternative-channel bytes of Windows' first 0xd200 template (153, 44).
const FIXED_TEMPLATE_CHANNELS: [u8; 2] = [0x99, 0x2c];
pub(crate) const TEMPLATE_LEN: usize = 56;
/// Beacon alternates xone advertises when no survey was made.
const XONE_ALTERNATES: [u8; 3] = [165, 48, 153];
pub(crate) const BEACON_LEN: usize = 20 + 36 + 20;

/// Largest burst write payload this file sends (address + beacon).
const BURST_MAX: usize = 4 + BEACON_LEN;

/// The key tables in the receiver's memory (address, length in bytes): for
/// the slots 0 to 16 the attributes, the IVs and the keys, then both banks of
/// shared keys (8 BSS with 4 keys each) and of their modes. The slots 1 to 16
/// are the clients'. Addresses from xone's `transport/mt76_defs.h`.
const KEY_TABLES: [(u32, u32); 7] = [
    (0xa800, 17 * 4),
    (0xa000, 17 * 8),
    (0x8000, 17 * 32),
    (0xac00, 8 * 4 * 32),
    (0xb400, 8 * 4 * 32),
    (0xb000, 4 * 4),
    (0xb3f0, 4 * 4),
];
/// Bytes of one write to them, as xone sends.
const KEY_TABLE_BURST: u32 = 32;

/// Fixed-capacity byte buffer.
pub(crate) struct Buf<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Buf<N> {
    pub(crate) const fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }

    /// Append `data`; the buffers here are sized for their largest content,
    /// so an overflow is a programming error and truncates.
    pub(crate) fn push(&mut self, data: &[u8]) -> &mut Self {
        let n = data.len().min(N - self.len);
        self.bytes[self.len..self.len + n].copy_from_slice(&data[..n]);
        self.len += n;
        self
    }

    pub(crate) fn push_u32(&mut self, value: u32) -> &mut Self {
        self.push(&value.to_le_bytes())
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Overwrite the contents with zeros in a way the compiler keeps (for
    /// buffers that held a key).
    pub(crate) fn wipe(&mut self) {
        for b in self.bytes.iter_mut() {
            // SAFETY: `b` is a valid, aligned, exclusive reference to a `u8`.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.len = 0;
    }
}

/// Why a radio step failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RadioError<E> {
    /// A transfer or command failed.
    Io(E),
    /// Not a channel of [`CHANNELS`].
    InvalidChannel(u8),
    /// A survey sample covered no time.
    EmptySample(u8),
    /// An EFUSE read did not finish.
    EfuseTimeout(u16),
    /// The client table has no free slot.
    TableFull,
    /// A message longer than its buffer.
    Oversized,
}

pub(crate) type R<T, E> = Result<T, RadioError<E>>;

fn io<T, E>(result: Result<T, E>) -> R<T, E> {
    result.map_err(RadioError::Io)
}

/// Write `data` at `offset` of the WLAN memory map through the MCU.
pub(crate) fn burst<M: Mt>(mt: &mut M, offset: u32, data: &[u8]) -> R<(), M::Error> {
    let mut payload = Buf::<BURST_MAX>::new();
    payload.push_u32(offset + MCU_MEMMAP_WLAN).push(data);
    io(mt.mcu(CMD_BURST_WRITE, payload.as_slice()))
}

/// [`burst`] of secret data: the copy is wiped afterwards (the transport
/// wipes its own copies).
pub(crate) fn burst_secret<M: Mt>(mt: &mut M, offset: u32, data: &[u8]) -> R<(), M::Error> {
    let mut payload = Buf::<BURST_MAX>::new();
    payload.push_u32(offset + MCU_MEMMAP_WLAN).push(data);
    let result = io(mt.mcu(CMD_BURST_WRITE, payload.as_slice()));
    payload.wipe();
    result
}

/// Clear [`KEY_TABLES`] (`xone_mt76_clear_keys`). The firmware never does:
/// after power-on they hold random values, and without a power cycle what the
/// last start left. In a slot that looks encrypted the receiver drops a new
/// controller's first message, so it connects and then nothing happens.
/// Written only: reading the attributes right after a cold firmware start
/// made a receiver leave the bus.
fn clear_keys<M: Mt>(mt: &mut M) -> R<(), M::Error> {
    const ZERO: [u8; KEY_TABLE_BURST as usize] = [0; KEY_TABLE_BURST as usize];
    for (start, len) in KEY_TABLES {
        let mut offset = 0;
        while offset < len {
            let n = (len - offset).min(KEY_TABLE_BURST);
            burst(mt, start + offset, &ZERO[..n as usize])?;
            offset += n;
        }
    }
    Ok(())
}

/// A Microsoft firmware sub-command (`CMD_INIT_GAIN_OP`).
pub(crate) fn ms_command<M: Mt>(mt: &mut M, command: u32, data: &[u8]) -> R<(), M::Error> {
    let mut payload = Buf::<64>::new();
    payload.push_u32(command).push(data);
    io(mt.mcu(CMD_INIT_GAIN_OP, payload.as_slice()))
}

fn mcu_words<M: Mt>(mt: &mut M, command: u8, words: &[u32]) -> R<(), M::Error> {
    let mut payload = Buf::<16>::new();
    for w in words {
        payload.push_u32(*w);
    }
    io(mt.mcu(command, payload.as_slice()))
}

/// TXWI (OFDM, no timestamp) and 802.11 header of a template frame.
fn template(
    ack_ctl: u8,
    kind: u16,
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    body: &[u8],
) -> [u8; TEMPLATE_LEN] {
    let mut f = Buf::<TEMPLATE_LEN>::new();
    f.push(&0u16.to_le_bytes())
        .push(&(1u16 << 13).to_le_bytes())
        .push(&[ack_ctl, 0x00])
        // At most TEMPLATE_LEN.
        .push(&((24 + body.len()) as u16).to_le_bytes())
        .push(&[0; 12])
        .push(&kind.to_le_bytes())
        .push(&[0; 2])
        .push(&da)
        .push(&sa)
        .push(&bssid)
        .push(&[0; 2])
        .push(body);
    f.bytes
}

/// 0xd000: broadcast probe request, empty SSID, OFDM rates.
pub(crate) fn probe_request_template(address: [u8; 6]) -> [u8; TEMPLATE_LEN] {
    let body = [
        0x00, 0x00, 0x01, 0x08, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c,
    ];
    template(0x02, 0x0040, [0xff; 6], address, [0xff; 6], &body)
}

/// 0xd200: Microsoft management frame (subtype 7, `70 0f 10 00 c1 c2`).
pub(crate) fn pair_template(address: [u8; 6], [c1, c2]: [u8; 2]) -> [u8; TEMPLATE_LEN] {
    let body = [0x70, 0x0f, 0x10, 0x00, c1, c2, 0x00, 0x00, 0x00, 0x00];
    template(0x02, 0x0070, [0xff; 6], address, address, &body)
}

/// 0xd400: association response with xone's body bytes.
pub(crate) fn assoc_response_template(address: [u8; 6]) -> [u8; TEMPLATE_LEN] {
    let body = [
        0x00, 0x00, 0x10, 0x01, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    template(0x03, 0x0010, [0; 6], address, address, &body)
}

/// Windows' template writes in its relative order, all through the MCU.
pub(crate) fn write_templates<M: Mt>(mt: &mut M, address: [u8; 6]) -> R<(), M::Error> {
    let offset2 = BEACON_OFFSETS[2].1.to_le_bytes();
    burst(mt, BCN_OFFSET2, &offset2)?;
    burst(
        mt,
        TEMPLATE_ASSOC_RESPONSE,
        &assoc_response_template(address),
    )?;
    burst(mt, BCN_OFFSET0, &BCN_OFFSET0_WINDOWS.to_le_bytes())?;
    burst(mt, BCN_OFFSET2, &offset2)?;
    burst(
        mt,
        TEMPLATE_PAIR,
        &pair_template(address, FIXED_TEMPLATE_CHANNELS),
    )?;
    burst(mt, BCN_OFFSET2, &offset2)?;
    burst(mt, TEMPLATE_PROBE_REQUEST, &probe_request_template(address))
}

const BW_20: u8 = 0;
const BW_40: u8 = 1;
const BW_80: u8 = 2;
const UNII_1: u8 = 1;
const UNII_3: u8 = 5;

/// One channel of xone's table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Channel {
    pub(crate) index: u8,
    band: u8,
    bandwidth: u8,
    group: u8,
    scan: bool,
    pub(crate) power: u8,
}

const fn ch(index: u8, band: u8, bandwidth: u8, group: u8, scan: bool) -> Channel {
    Channel {
        index,
        band,
        bandwidth,
        group,
        scan,
        power: 0,
    }
}

/// `xone_mt76_channels`: three 2.4 GHz and nine 5 GHz candidates.
pub(crate) const CHANNELS: [Channel; 12] = [
    ch(1, 1, BW_20, 0, true),
    ch(6, 2, BW_20, 0, true),
    ch(11, 3, BW_20, 0, true),
    ch(36, 1, BW_40, UNII_1, true),
    ch(40, 1, BW_40, UNII_1, false),
    ch(44, 2, BW_40, UNII_1, true),
    ch(48, 2, BW_40, UNII_1, false),
    ch(149, 1, BW_80, UNII_3, true),
    ch(153, 1, BW_80, UNII_3, false),
    ch(157, 2, BW_80, UNII_3, true),
    ch(161, 2, BW_80, UNII_3, false),
    ch(165, 2, BW_80, UNII_3, false),
];
pub(crate) const FIRST_FIVE: usize = 3;
/// Default operating channel and auto-mode preference.
pub(crate) const DEFAULT_CHANNEL: u8 = 165;

/// Index in [`CHANNELS`] of a channel number.
pub(crate) fn channel_index(number: u8) -> Option<usize> {
    CHANNELS.iter().position(|c| c.index == number)
}

/// How the operating channel is chosen.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ChannelMode {
    /// This channel (index into [`CHANNELS`]), no survey.
    Fixed(usize),
    /// Survey every channel; keep the preferred one (index) while quiet.
    Auto(usize),
}

/// One interval of the read-and-clear channel counters, in microseconds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ChannelLoad {
    pub(crate) idle_us: u32,
    pub(crate) busy_us: u32,
    pub(crate) ed_cca_us: u32,
}

impl ChannelLoad {
    /// Busy share in thousandths of a percent; `None` for an empty sample.
    pub(crate) fn busy_milli_percent(self) -> Option<u32> {
        let total = u64::from(self.idle_us) + u64::from(self.busy_us);
        // At most 100_000.
        (total > 0).then(|| (u64::from(self.busy_us) * 100_000 / total) as u32)
    }

    pub(crate) fn read<M: Mt>(mt: &mut M) -> R<Self, M::Error> {
        Ok(Self {
            idle_us: io(mt.read(CH_IDLE))?,
            busy_us: io(mt.read(CH_BUSY))?,
            ed_cca_us: io(mt.read(ED_CCA_TIMER))?,
        })
    }
}

/// Radio state learned or chosen during initialisation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Radio {
    pub(crate) chip_id: u16,
    pub(crate) address: [u8; 6],
    pub(crate) channels: [Channel; 12],
    pub(crate) channel: usize,
    /// Survey samples in [`CHANNELS`] order (auto mode only).
    pub(crate) loads: Option<[ChannelLoad; 12]>,
    /// Alternate channels advertised in the beacon.
    pub(crate) alternates: [u8; 3],
}

impl Radio {
    pub(crate) fn current(&self) -> Channel {
        self.channels[self.channel]
    }
}

/// The bit of a channel (index in [`CHANNELS`]) in a set of channels.
pub(crate) const fn channel_bit(index: usize) -> u16 {
    1 << index
}

/// Raise the load of the channels in `elsewhere`, which other receivers of
/// this driver use, so far that a quiet free channel is preferred to them.
pub(crate) fn count_elsewhere(loads: &[u32; 12], elsewhere: u16) -> [u32; 12] {
    core::array::from_fn(|i| {
        if elsewhere & channel_bit(i) != 0 {
            loads[i].max(2 * BUSY_LIMIT)
        } else {
            loads[i]
        }
    })
}

fn compare_load(loads: &[u32; 12], a: usize, b: usize) -> Ordering {
    loads[a]
        .cmp(&loads[b])
        .then_with(|| CHANNELS[b].group.cmp(&CHANNELS[a].group))
}

/// The ruxone-us load rule: keep the preferred channel at up to 10 % busy
/// (a 2.4 GHz preference only when every 5 GHz channel is busier), else the
/// quietest 5 GHz channel (upper band on ties), else a quieter 2.4 GHz one.
pub(crate) fn pick_by_load(loads: &[u32; 12], preferred: usize) -> usize {
    let quieter = |best: usize, next: usize| {
        if compare_load(loads, next, best).is_lt() {
            next
        } else {
            best
        }
    };
    let best_five = (FIRST_FIVE + 1..CHANNELS.len()).fold(FIRST_FIVE, quieter);
    let five_busy = loads[best_five] > BUSY_LIMIT;
    if loads[preferred] <= BUSY_LIMIT && (preferred >= FIRST_FIVE || five_busy) {
        return preferred;
    }
    if five_busy {
        let best_two = (1..FIRST_FIVE).fold(0, quieter);
        if loads[best_two] < loads[best_five] {
            return best_two;
        }
    }
    best_five
}

/// `networks` of [`alternate_channels`] for a channel no controller looked
/// at lately: after the empty ones, like one with a single network.
pub(crate) const NETWORKS_UNKNOWN: u8 = 1;

/// Up to three alternates: quiet channels first, among them those on which
/// controllers found the fewest `networks`, then the quietest; at most one
/// 2.4 GHz channel and only a quiet one. 0 marks an empty slot. Channels in
/// `elsewhere`, which other receivers of this driver use, come last; their
/// loads are raised as by [`count_elsewhere`].
pub(crate) fn alternate_channels(
    loads: &[u32; 12],
    networks: &[u8; 12],
    elsewhere: u16,
    chosen: usize,
) -> [u8; 3] {
    let mut ranked = [0usize; 12];
    for (i, r) in ranked.iter_mut().enumerate() {
        *r = i;
    }
    let rank = |i: usize| {
        let taken = elsewhere & channel_bit(i) != 0;
        (taken, loads[i] > BUSY_LIMIT, networks[i])
    };
    ranked.sort_unstable_by(|&a, &b| {
        rank(a)
            .cmp(&rank(b))
            .then_with(|| compare_load(loads, a, b))
            .then(a.cmp(&b))
    });
    let mut used_two = false;
    let mut out = [0u8; 3];
    let mut n = 0;
    for i in ranked {
        if n == out.len() {
            break;
        }
        if i == chosen {
            continue;
        }
        if i < FIRST_FIVE {
            if used_two || loads[i] > BUSY_LIMIT {
                continue;
            }
            used_two = true;
        }
        out[n] = CHANNELS[i].index;
        n += 1;
    }
    out
}

/// `xone_mt76_read_efuse` (the data offset uses only bits 3:2).
pub(crate) fn read_efuse<M: Mt>(mt: &mut M, address: u16, out: &mut [u8]) -> R<(), M::Error> {
    let mut ctrl = io(mt.read(EFUSE_CTRL))?;
    ctrl &= !(EFUSE_CTRL_AIN | EFUSE_CTRL_MODE);
    ctrl |= EFUSE_CTRL_KICK;
    ctrl |= (u32::from(address & !0x0f) << 16) & EFUSE_CTRL_AIN;
    io(mt.write(EFUSE_CTRL, ctrl))?;
    let mut done = false;
    for _ in 0..POLLS {
        if io(mt.read(EFUSE_CTRL))? & EFUSE_CTRL_KICK == 0 {
            done = true;
            break;
        }
        mt.sleep_ms(POLL_MS);
    }
    if !done {
        return Err(RadioError::EfuseTimeout(address));
    }
    for (i, chunk) in out.chunks_mut(4).enumerate() {
        // `out` is at most 8 bytes here.
        let offset = u32::from(address & 0x0c) + 4 * i as u32;
        let value = io(mt.read(EFUSE_DATA_BASE + offset))?.to_le_bytes();
        chunk.copy_from_slice(&value[..chunk.len()]);
    }
    Ok(())
}

/// `xone_mt76_msg_switch_channel` payload.
pub(crate) fn switch_channel_payload(channel: &Channel) -> [u8; 20] {
    let mut msg = [0u8; 20];
    msg[0] = channel.index;
    msg[4..6].copy_from_slice(&0x0101u16.to_le_bytes());
    msg[16] = channel.bandwidth;
    msg[17] = channel.power;
    msg[18] = u8::from(channel.scan);
    msg
}

fn switch_channel<M: Mt>(mt: &mut M, channel: &Channel) -> R<(), M::Error> {
    io(mt.mcu(CMD_SWITCH_CHANNEL_OP, &switch_channel_payload(channel)))
}

/// Tune to `channel` now, without the firmware's scan.
pub(crate) fn tune<M: Mt>(mt: &mut M, mut channel: Channel) -> R<(), M::Error> {
    channel.scan = false;
    switch_channel(mt, &channel)
}

/// Payload of a switch that the firmware makes `delay_us` after the
/// receiver time `tsf_low`, as Windows sends it (USB capture).
pub(crate) fn timed_switch_payload(channel: &Channel, tsf_low: u32, delay_us: u32) -> [u8; 20] {
    let mut msg = switch_channel_payload(channel);
    msg[7] = TIMED_SWITCH;
    msg[8..12].copy_from_slice(&tsf_low.to_le_bytes());
    msg[12..16].copy_from_slice(&delay_us.to_le_bytes());
    // Windows set the scan byte for the move to 153, not for 157, 161, 165.
    msg[18] = u8::from(channel.index == 153);
    msg
}

/// Have the firmware switch later; sent once. "Done" confirms only that it
/// is scheduled.
pub(crate) fn schedule_switch<M: Mt>(
    mt: &mut M,
    channel: &Channel,
    tsf_low: u32,
    delay_us: u32,
) -> R<(), M::Error> {
    io(mt.mcu_once(
        CMD_SWITCH_CHANNEL_OP,
        &timed_switch_payload(channel, tsf_low, delay_us),
    ))
}

/// The receiver's clock in microseconds; read again if the low word wraps
/// in between.
pub(crate) fn read_tsf<M: Mt>(mt: &mut M) -> R<u64, M::Error> {
    let before = io(mt.read(TSF_HIGH))?;
    let mut low = io(mt.read(TSF_LOW))?;
    let high = io(mt.read(TSF_HIGH))?;
    if high != before {
        low = io(mt.read(TSF_LOW))?;
    }
    Ok(u64::from(high) << 32 | u64::from(low))
}

/// `xone_mt76_get_channel_power` from an 8-byte EFUSE entry.
pub(crate) fn channel_power(channel: &Channel, entry: &[u8; 8]) -> u8 {
    let index = if channel.bandwidth == BW_20 { 4 } else { 5 };
    let target = entry[index];
    let offset = entry[index + usize::from(channel.band)];
    if offset & 0x80 == 0 {
        target
    } else if offset & 0x40 != 0 {
        target.wrapping_add(offset & 0x3f)
    } else {
        target.wrapping_sub(offset & 0x3f)
    }
}

fn power_entry_address(channel: &Channel) -> u16 {
    if channel.bandwidth == BW_20 {
        EE_TX_POWER_0_START_2G
    } else {
        EE_TX_POWER_0_START_5G + u16::from(channel.group) * TX_POWER_GROUP_SIZE_5G
    }
}

/// `SET_CHAN_CANDIDATES` payload: flag, current channel, count, the others.
pub(crate) fn candidates_payload(channels: &[Channel; 12], current: u8, flag: u32) -> Buf<56> {
    let mut b = Buf::<56>::new();
    b.push_u32(flag).push_u32(u32::from(current)).push_u32(11);
    for c in channels.iter().filter(|c| c.index != current) {
        b.push_u32(u32::from(c.index));
    }
    b
}

/// `xone_mt76_calibrate_crystal` value from the two trim words.
pub(crate) fn crystal_trim(trim2: [u8; 4], trim1: Option<[u8; 4]>) -> u16 {
    let mut value = u16::from(trim2[3]) << 8 | u16::from(trim2[2]);
    // Masked to seven bits.
    let mut offset = (value & 0x7f) as i8;
    if value & 0xff == 0xff {
        offset = 0;
    } else if value & 0x80 != 0 {
        offset = -offset;
    }
    value >>= 8;
    if value == 0 || value == 0xff {
        value = trim1.map_or(0, |t| (u16::from(t[3]) << 8 | u16::from(t[2])) & 0xff);
        if value == 0 || value == 0xff {
            value = 0x14;
        }
    }
    // xone's arithmetic, including its wrap for a negative result.
    (i32::from(value & 0x7f) + i32::from(offset)) as u16
}

/// `xone_mt76_init_address`: controllers only connect to 62:45:bX:…
pub(crate) fn receiver_address(fuse: [u8; 6]) -> [u8; 6] {
    let mut address = fuse;
    if address[0] != 0x62 {
        address[..3].copy_from_slice(&[0x62, 0x45, 0xbd]);
    }
    address
}

/// Beacon: TXWI, 802.11 beacon header, Microsoft vendor element
/// (`xone_mt76_write_beacon`); `alternates` as advertised channels.
pub(crate) fn beacon_frame(
    address: [u8; 6],
    channel: u8,
    pair: bool,
    alternates: [u8; 3],
) -> [u8; BEACON_LEN] {
    let mut ie = [
        0x00, 0x00, 0xdd, 0x10, 0x00, 0x50, 0xf2, 0x11, 0x01, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    ie[10] = u8::from(pair);
    ie[11..14].copy_from_slice(&alternates);
    ie[14] = channel;
    let mut f = Buf::<BEACON_LEN>::new();
    // TXWI: flags = timestamp, rate = OFDM, ack_ctl = NSEQ, length.
    f.push(&0x0008u16.to_le_bytes())
        .push(&(1u16 << 13).to_le_bytes())
        .push(&[0x02, 0x00])
        .push(&((36 + ie.len()) as u16).to_le_bytes())
        .push(&[0; 12])
        // Beacon header: frame control, duration, DA broadcast, SA, BSSID, seq.
        .push(&0x0080u16.to_le_bytes())
        .push(&[0; 2])
        .push(&[0xff; 6])
        .push(&address)
        .push(&address)
        .push(&[0; 2])
        // Timestamp (hardware), interval 100 TU, capability 0xc631.
        .push(&[0; 8])
        .push(&100u16.to_le_bytes())
        .push(&0xc631u16.to_le_bytes())
        .push(&ie);
    f.bytes
}

/// Rewrite the beacon's elements while the radio runs, leaving its header
/// and timer alone: `switching` is the flag Windows sets from the notice of
/// a channel switch until the switch is over.
pub(crate) fn update_beacon<M: Mt>(
    mt: &mut M,
    radio: &Radio,
    pair: bool,
    switching: bool,
    alternates: [u8; 3],
) -> R<(), M::Error> {
    let mut beacon = beacon_frame(radio.address, radio.current().index, pair, alternates);
    if switching {
        beacon[BEACON_ELEMENTS + BEACON_FLAGS] |= BEACON_SWITCHING;
    }
    burst(
        mt,
        BEACON_BASE + BEACON_ELEMENTS as u32,
        &beacon[BEACON_ELEMENTS..],
    )
}

/// `xone_mt76_set_pairing`: RX filter, beacon with the pair flag, beacon timer.
pub(crate) fn set_pairing<M: Mt>(mt: &mut M, radio: &Radio, enable: bool) -> R<(), M::Error> {
    let filter = if enable {
        RX_FILTER_PROMISCUOUS
    } else {
        RX_FILTER_NORMAL
    };
    io(mt.write(RX_FILTR_CFG, filter))?;
    let beacon = beacon_frame(
        radio.address,
        radio.current().index,
        enable,
        radio.alternates,
    );
    burst(mt, BEACON_BASE, &beacon)?;
    io(mt.write(BEACON_TIME_CFG, BEACON_TIME_CFG_ACTIVE))
}

/// Stop RX/TX, restore the normal RX filter and stop the beacon timer (not
/// in xone): register writes only, usable when bulk transfers are not.
pub(crate) fn quiesce<M: Mt>(mt: &mut M) -> R<(), M::Error> {
    io(mt.write(MAC_SYS_CTRL, 0))?;
    io(mt.write(RX_FILTR_CFG, RX_FILTER_NORMAL))?;
    io(mt.write(BEACON_TIME_CFG, 0))
}

fn calibrate_crystal<M: Mt>(mt: &mut M) -> R<(), M::Error> {
    let mut trim2 = [0u8; 4];
    read_efuse(mt, EE_XTAL_TRIM_2, &mut trim2)?;
    let trim1 = if matches!(trim2[3], 0 | 0xff) {
        let mut trim1 = [0u8; 4];
        read_efuse(mt, EE_XTAL_TRIM_1, &mut trim1)?;
        Some(trim1)
    } else {
        None
    };
    let value = crystal_trim(trim2, trim1);
    let ctrl = io(mt.read(XO_CTRL5))?;
    io(mt.write(
        XO_CTRL5,
        (ctrl & !XO_CTRL5_C2_VAL) | (u32::from(value) << 8),
    ))?;
    io(mt.write(XO_CTRL6, XO_CTRL6_C2_CTRL))?;
    io(mt.write(CMB_CTRL, 0x0091_a7ff))
}

fn calibrate_radio<M: Mt>(mt: &mut M) -> R<(), M::Error> {
    io(mt.write(BBP_AGC_8, 0x1836_5efa))?;
    io(mt.write(BBP_AGC_9, 0x1836_5efa))?;
    io(mt.write(MAC_SYS_CTRL, 0))?;
    io(mt.write(RF_BYPASS_0, 0))?;
    io(mt.write(RF_SETTING_0, 0))?;
    mcu_words(mt, CMD_CALIBRATION_OP, &[CAL_TEMP_SENSOR, 0])?;
    mcu_words(mt, CMD_CALIBRATION_OP, &[CAL_RXDCOC, 1])?;
    mcu_words(mt, CMD_CALIBRATION_OP, &[CAL_RC, 0])?;
    io(mt.write(MAC_SYS_CTRL, MAC_SYS_CTRL_ENABLE_RX_TX))
}

fn init_channels<M: Mt>(mt: &mut M, radio: &mut Radio, mode: ChannelMode) -> R<(), M::Error> {
    io(mt.write(RX_FILTR_CFG, RX_FILTER_PROMISCUOUS))?;
    let survey = matches!(mode, ChannelMode::Auto(_));
    if survey {
        io(mt.write(CH_TIME_CFG, CH_TIME_ENABLE_AND_CLEAR))?;
    }
    let mut loads = [ChannelLoad::default(); 12];
    let mut busy = [0u32; 12];
    for i in 0..CHANNELS.len() {
        let mut entry = [0u8; 8];
        read_efuse(mt, power_entry_address(&radio.channels[i]), &mut entry)?;
        radio.channels[i].power = channel_power(&radio.channels[i], &entry);
        switch_channel(mt, &radio.channels[i])?;
        if survey {
            mt.sleep_ms(SURVEY_SETTLE_MS);
            // Discard the switch tail, then sample one dwell.
            ChannelLoad::read(mt)?;
            mt.sleep_ms(SURVEY_DWELL_MS);
            loads[i] = ChannelLoad::read(mt)?;
            busy[i] = loads[i]
                .busy_milli_percent()
                .ok_or(RadioError::EmptySample(CHANNELS[i].index))?;
        }
    }
    let flag = match mode {
        ChannelMode::Auto(preferred) => {
            // Another receiver may take the same channel at this moment: then
            // choose again, the last time whatever the others do.
            for last in [false, false, false, true] {
                let elsewhere = mt.channels_elsewhere();
                let loads = count_elsewhere(&busy, elsewhere);
                radio.channel = pick_by_load(&loads, preferred);
                radio.alternates =
                    alternate_channels(&loads, &[NETWORKS_UNKNOWN; 12], elsewhere, radio.channel);
                let seen = if last { u16::MAX } else { elsewhere };
                if mt.take_channels(channel_bit(radio.channel), seen) {
                    break;
                }
            }
            radio.loads = Some(loads);
            0
        }
        ChannelMode::Fixed(index) => {
            radio.channel = index;
            mt.take_channels(channel_bit(index), u16::MAX);
            1
        }
    };
    io(mt.write(RX_FILTR_CFG, RX_FILTER_NORMAL))?;
    let current = radio.channel;
    radio.channels[current].scan = true;
    switch_channel(mt, &radio.channels[current])?;
    mcu_words(mt, CMD_POWER_SAVING_OP, &[RADIO_OFF])?;
    mt.sleep_ms(RADIO_CYCLE_MS);
    mcu_words(mt, CMD_POWER_SAVING_OP, &[RADIO_ON])?;
    radio.channels[current].scan = false;
    switch_channel(mt, &radio.channels[current])?;
    if radio.loads.is_some() {
        let [first, second, _] = radio.alternates;
        burst(
            mt,
            TEMPLATE_PAIR,
            &pair_template(radio.address, [first, second]),
        )?;
    }
    let payload = candidates_payload(&radio.channels, radio.current().index, flag);
    ms_command(mt, MS_SET_CHAN_CANDIDATES, payload.as_slice())
}

/// Where received traffic goes: to the host or (normally) to the firmware.
fn wake_route<M: Mt>(mt: &mut M, to_host: bool) -> R<(), M::Error> {
    let [a, b, c, d] = WOW_TRAFFIC.to_le_bytes();
    io(mt.mcu(CMD_WOW_FEATURE, &[a, b, c, d, u8::from(to_host)]))
}

fn wake_enable<M: Mt>(mt: &mut M, channel: u8, on: bool) -> R<(), M::Error> {
    let [a, b, c, d] = WOW_ENABLE.to_le_bytes();
    io(mt.mcu(CMD_WOW_FEATURE, &[a, b, c, d, u8::from(on), channel]))
}

/// Before system sleep, with every controller off: have the firmware wake
/// the host when a controller calls on the current channel (ruxone-us,
/// whose order and commands woke a PC on hardware). The receiver sends no
/// beacon afterwards, also when these commands are undone (seen on
/// hardware): it has to start again. If a command fails, waking is turned
/// off again as far as the firmware answers.
pub(crate) fn arm_wake<M: Mt>(mt: &mut M, radio: &Radio) -> R<(), M::Error> {
    io(mt.write(MAC_SYS_CTRL, 0))?;
    let channel = radio.current().index;
    let armed = wake_enable(mt, channel, true).and_then(|()| wake_route(mt, true));
    if armed.is_err() {
        let _ = wake_route(mt, false);
        let _ = wake_enable(mt, channel, false);
    }
    armed
}

/// xone's radio init with the Windows-like beacon offsets and templates
/// and the given channel choice. `address` replaces the EFUSE's until the
/// next start (xone's `override_mac`). Requires running firmware. Ends with
/// the beacon active and pairing off.
pub(crate) fn init<M: Mt>(
    mt: &mut M,
    mode: ChannelMode,
    address: Option<[u8; 6]>,
) -> R<Radio, M::Error> {
    let (ChannelMode::Fixed(i) | ChannelMode::Auto(i)) = mode;
    if i >= CHANNELS.len() {
        return Err(RadioError::InvalidChannel(
            u8::try_from(i).unwrap_or(u8::MAX),
        ));
    }
    let mut id = [0u8; 4];
    read_efuse(mt, EE_CHIP_ID, &mut id)?;
    let mut radio = Radio {
        chip_id: u16::from(id[1]) << 8 | u16::from(id[2]),
        address: [0; 6],
        channels: CHANNELS,
        channel: 0,
        loads: None,
        alternates: XONE_ALTERNATES,
    };
    mt.step("firmware setup");
    mcu_words(mt, CMD_FUN_SET_OP, &[Q_SELECT, 1])?;
    mcu_words(mt, CMD_POWER_SAVING_OP, &[RADIO_ON])?;
    io(mt.mcu(CMD_LOAD_CR, &[RF_BBP_CR, 0, 0, 0]))?;
    for (address, value) in INIT_REGISTERS {
        io(mt.write(address, value))?;
    }
    for (address, value) in BEACON_OFFSETS {
        io(mt.write(address, value))?;
    }
    mt.step("key tables");
    clear_keys(mt)?;
    mt.step("crystal");
    calibrate_crystal(mt)?;

    mt.step("address");
    let mut fuse = [0u8; 6];
    read_efuse(mt, EE_MAC_ADDR, &mut fuse)?;
    radio.address = address.unwrap_or(receiver_address(fuse));
    burst(mt, MAC_ADDR_DW0, &radio.address)?;
    burst(mt, MAC_BSSID_DW0, &radio.address)?;
    ms_command(mt, MS_SET_MAC_ADDRESS, &radio.address)?;
    ms_command(mt, MS_SET_IDLE_TIME, &64u32.to_le_bytes())?;
    mt.step("templates");
    write_templates(mt, radio.address)?;

    mt.step("calibration");
    calibrate_radio(mt)?;
    mt.step("channels");
    init_channels(mt, &mut radio, mode)?;
    mt.sleep_ms(CHANNEL_SETTLE_MS);

    mt.step("beacon");
    wake_route(mt, false)?;
    wake_enable(mt, radio.current().index, false)?;
    set_pairing(mt, &radio, false)?;
    Ok(radio)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::vec::Vec;

    const UNKNOWN: [u8; 12] = [NETWORKS_UNKNOWN; 12];

    #[derive(Default)]
    pub(crate) struct Rec {
        pub(crate) writes: Vec<(u32, u32)>,
        pub(crate) mcu: Vec<(u8, Vec<u8>)>,
        pub(crate) packets: Vec<Vec<u8>>,
        pub(crate) counters: VecDeque<u32>,
        pub(crate) efuse_busy: u32,
        pub(crate) fail_mcu_at: Option<usize>,
        /// Channels of other receivers, and one that comes up right after
        /// the first look at them.
        pub(crate) elsewhere: u16,
        pub(crate) late: u16,
        /// Another receiver always takes the wanted channel first.
        pub(crate) beaten: bool,
        pub(crate) taken: Vec<u16>,
    }

    impl Mt for Rec {
        type Error = &'static str;
        fn read(&mut self, address: u32) -> Result<u32, Self::Error> {
            Ok(match address {
                CH_IDLE | CH_BUSY | ED_CCA_TIMER => self.counters.pop_front().unwrap_or(0),
                EFUSE_CTRL if self.efuse_busy > 0 => {
                    self.efuse_busy -= 1;
                    EFUSE_CTRL_KICK
                }
                EFUSE_CTRL => 0,
                // Chip id word: 76 13 at bytes 1..3; address bytes.
                a if a == EFUSE_DATA_BASE => 0x0013_7600,
                a if a == EFUSE_DATA_BASE + 4 => 0x11bd_4562,
                _ => 0,
            })
        }
        fn write(&mut self, address: u32, value: u32) -> Result<(), Self::Error> {
            self.writes.push((address, value));
            Ok(())
        }
        fn mcu(&mut self, command: u8, payload: &[u8]) -> Result<(), Self::Error> {
            if self.fail_mcu_at == Some(self.mcu.len()) {
                return Err("timeout");
            }
            self.mcu.push((command, payload.to_vec()));
            Ok(())
        }
        fn packet(&mut self, message: &[u8]) -> Result<(), Self::Error> {
            self.packets.push(message.to_vec());
            Ok(())
        }
        fn sleep_ms(&mut self, _: u32) {}
        fn channels_elsewhere(&self) -> u16 {
            self.elsewhere
        }
        fn take_channels(&mut self, channels: u16, seen: u16) -> bool {
            self.elsewhere |= core::mem::take(&mut self.late);
            if self.beaten {
                self.elsewhere |= channels;
            }
            let free = self.elsewhere & !seen & channels == 0;
            if free {
                self.taken.push(channels);
            }
            free
        }
    }

    const RX: [u8; 6] = [0x62, 0x45, 0xbd, 1, 2, 3];

    #[test]
    fn beacon_matches_xone_layout() {
        let frame = beacon_frame(RX, 36, true, XONE_ALTERNATES);
        assert_eq!(frame.len(), 76);
        assert_eq!(&frame[..6], &[0x08, 0x00, 0x00, 0x20, 0x02, 0x00]);
        assert_eq!(u16::from_le_bytes([frame[6], frame[7]]), 56);
        assert_eq!(&frame[20..22], &[0x80, 0x00]);
        assert_eq!(&frame[24..30], &[0xff; 6]);
        assert_eq!(&frame[30..36], &RX);
        assert_eq!(&frame[52..56], &[100, 0, 0x31, 0xc6]);
        assert_eq!(
            &frame[56..66],
            &[0, 0, 0xdd, 0x10, 0, 0x50, 0xf2, 0x11, 1, 0x10]
        );
        assert_eq!(frame[66], 1, "pair flag");
        assert_eq!(&frame[67..70], &[165, 48, 153]);
        assert_eq!(frame[70], 36, "channel");
    }

    #[test]
    fn templates_match_the_windows_frames() {
        let p = probe_request_template(RX);
        assert_eq!(&p[..8], &[0, 0, 0, 0x20, 0x02, 0, 36, 0]);
        assert_eq!(&p[20..22], &[0x40, 0x00]);
        assert_eq!(&p[24..30], &[0xff; 6]);
        assert_eq!(&p[30..36], &RX);
        assert_eq!(&p[36..42], &[0xff; 6]);
        assert_eq!(
            &p[44..56],
            &[0, 0, 1, 8, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c]
        );
        let t = pair_template(RX, [0x99, 0x2c]);
        assert_eq!(&t[4..8], &[0x02, 0, 34, 0]);
        assert_eq!(&t[20..22], &[0x70, 0x00]);
        assert_eq!(&t[44..54], &[0x70, 0x0f, 0x10, 0, 0x99, 0x2c, 0, 0, 0, 0]);
        let a = assoc_response_template(RX);
        assert_eq!(&a[4..8], &[0x03, 0, 36, 0]);
        assert_eq!(&a[24..30], &[0; 6]);
        assert_eq!(&a[44..50], &[0, 0, 0x10, 0x01, 0, 0x0f]);
    }

    #[test]
    fn wake_is_armed_for_the_channel() {
        let radio = Radio {
            chip_id: 0x7612,
            address: RX,
            channels: CHANNELS,
            channel: 11,
            loads: None,
            alternates: XONE_ALTERNATES,
        };
        let channel = radio.current().index;
        let mut rec = Rec::default();
        arm_wake(&mut rec, &radio).unwrap();
        assert_eq!(rec.writes, [(MAC_SYS_CTRL, 0)]);
        assert_eq!(
            rec.mcu,
            [
                (CMD_WOW_FEATURE, std::vec![1, 0, 0, 0, 1, channel]),
                (CMD_WOW_FEATURE, std::vec![3, 0, 0, 0, 1]),
            ]
        );
    }

    #[test]
    fn template_burst_order() {
        let mut rec = Rec::default();
        write_templates(&mut rec, RX).unwrap();
        let targets: Vec<u32> = rec
            .mcu
            .iter()
            .map(|(c, p)| {
                assert_eq!(*c, CMD_BURST_WRITE);
                u32::from_le_bytes([p[0], p[1], p[2], p[3]]) - MCU_MEMMAP_WLAN
            })
            .collect();
        assert_eq!(
            targets,
            [0x424, 0xd400, 0x41c, 0x424, 0xd200, 0x424, 0xd000]
        );
        assert_eq!(&rec.mcu[2].1[4..], &0xc000u32.to_le_bytes());
        assert_eq!(rec.mcu[6].1.len(), 4 + TEMPLATE_LEN);
    }

    #[test]
    fn load_rule_follows_recorded_surveys() {
        // Two Windows surveys (µs busy in ~15 ms): quiet, and Wi-Fi on 165.
        let pct = |busy: [u32; 12]| busy.map(|us| us * 100_000 / 15_000);
        let quiet = pct([5493, 2966, 477, 185, 322, 296, 643, 90, 81, 90, 86, 86]);
        let busy = pct([
            13727, 5333, 959, 271, 627, 180, 262, 6529, 157, 1745, 274, 9082,
        ]);
        assert_eq!(CHANNELS[pick_by_load(&quiet, 11)].index, 165);
        assert_eq!(CHANNELS[pick_by_load(&busy, 11)].index, 153);
        assert_eq!(alternate_channels(&busy, &UNKNOWN, 0, 8), [44, 48, 36]);
        // Networks count before load, but only among the quiet channels.
        let mut networks = UNKNOWN;
        networks[4] = 2;
        networks[3] = 0;
        assert_eq!(alternate_channels(&busy, &networks, 0, 8)[0], 36);
        assert!(!alternate_channels(&busy, &networks, 0, 8).contains(&40));
        // 52 % and 43 % busy, no network: still behind every quiet one.
        let mut loaded = busy;
        loaded[9] = 52_000;
        loaded[10] = 43_000;
        networks[9] = 0;
        networks[10] = 0;
        let list = alternate_channels(&loaded, &networks, 0, 8);
        assert!(!list.contains(&157) && !list.contains(&161), "{list:?}");
    }

    #[test]
    fn load_rule_gates_24_ghz_and_breaks_ties() {
        let mut busy = [20_000u32; 12];
        busy[..3].copy_from_slice(&[11_000, 0, 1_000]);
        busy[3] = 10_000;
        busy[7] = 10_000;
        assert_eq!(CHANNELS[pick_by_load(&busy, 11)].index, 149);
        assert_eq!(CHANNELS[pick_by_load(&busy, 1)].index, 149);
        assert_eq!(alternate_channels(&busy, &UNKNOWN, 0, 7), [6, 36, 153]);
        busy[11] = 10_000;
        assert_eq!(CHANNELS[pick_by_load(&busy, 11)].index, 165);
        busy[3..].fill(11_000);
        assert_eq!(CHANNELS[pick_by_load(&busy, 11)].index, 6);
        busy[..3].fill(12_000);
        assert_eq!(CHANNELS[pick_by_load(&busy, 11)].index, 149);
    }

    #[test]
    fn helpers_match_xone() {
        assert_eq!(crystal_trim([0, 0, 0x05, 0x20], None), 0x25);
        assert_eq!(crystal_trim([0, 0, 0x85, 0x20], None), 0x1b);
        assert_eq!(
            crystal_trim([0, 0, 0xff, 0xff], Some([0, 0, 0x30, 0])),
            0x30
        );
        assert_eq!(crystal_trim([0, 0, 0xff, 0xff], None), 0x14);
        let entry = [0, 0, 0, 0, 0x10, 0x20, 0x83, 0xc2];
        assert_eq!(channel_power(&CHANNELS[0], &entry), 0x10);
        assert_eq!(channel_power(&CHANNELS[3], &entry), 0x1d);
        assert_eq!(channel_power(&CHANNELS[5], &entry), 0x22);
        assert_eq!(
            receiver_address([0x62, 0x45, 0xbc, 1, 2, 3]),
            [0x62, 0x45, 0xbc, 1, 2, 3]
        );
        assert_eq!(receiver_address([0x00, 0x11, 0x22, 1, 2, 3]), RX);
        let p = switch_channel_payload(&CHANNELS[11]);
        assert_eq!(p[0], 165);
        assert_eq!(&p[4..6], &[1, 1]);
        assert_eq!((p[16], p[18]), (BW_80, 0));
        let c = candidates_payload(&CHANNELS, 165, 1);
        let words: Vec<u32> = c
            .as_slice()
            .chunks(4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
            .collect();
        assert_eq!(
            words,
            [1, 165, 11, 1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161]
        );
    }

    #[test]
    fn efuse_timeout_and_addressing() {
        let mut rec = Rec {
            efuse_busy: 2,
            ..Rec::default()
        };
        let mut out = [0u8; 4];
        read_efuse(&mut rec, EE_CHIP_ID, &mut out).unwrap();
        assert_eq!(out, [0, 0x76, 0x13, 0]);
        let mut rec = Rec {
            efuse_busy: POLLS + 1,
            ..Rec::default()
        };
        assert_eq!(
            read_efuse(&mut rec, 0x9e, &mut out),
            Err(RadioError::EfuseTimeout(0x9e))
        );
        assert_eq!(rec.writes[0], (EFUSE_CTRL, EFUSE_CTRL_KICK | (0x90 << 16)));
    }

    /// The zeros written to the key tables, as (start, end) of each run of
    /// writes that follow each other.
    fn cleared(bursts: &[(u8, Vec<u8>)]) -> Vec<(u32, u32)> {
        let mut runs: Vec<(u32, u32)> = Vec::new();
        for (command, p) in bursts {
            assert_eq!(*command, CMD_BURST_WRITE);
            assert!(p.len() <= 4 + KEY_TABLE_BURST as usize && p.len() % 4 == 0);
            assert!(p[4..].iter().all(|b| *b == 0));
            let at = u32::from_le_bytes([p[0], p[1], p[2], p[3]]) - MCU_MEMMAP_WLAN;
            let end = at + p.len() as u32 - 4;
            match runs.last_mut() {
                Some(run) if run.1 == at => run.1 = end,
                _ => runs.push((at, end)),
            }
        }
        runs
    }

    /// Slots 0 to 16: attributes, IVs, keys; shared keys; their modes.
    const CLEARED: [(u32, u32); 7] = [
        (0xa800, 0xa844),
        (0xa000, 0xa088),
        (0x8000, 0x8220),
        (0xac00, 0xb000),
        (0xb400, 0xb800),
        (0xb000, 0xb010),
        (0xb3f0, 0xb400),
    ];
    const CLEAR_WRITES: usize = 91;

    #[test]
    fn a_failed_clear_stops_the_start() {
        for at in [3, 3 + CLEAR_WRITES - 1] {
            let mut rec = Rec {
                fail_mcu_at: Some(at),
                ..Rec::default()
            };
            let got = init(&mut rec, ChannelMode::Fixed(11), None).err();
            assert_eq!(got, Some(RadioError::Io("timeout")));
            assert_eq!(rec.mcu.len(), at);
        }
    }

    #[test]
    fn fixed_init_order_and_beacon() {
        let mut rec = Rec::default();
        let radio = init(&mut rec, ChannelMode::Fixed(11), None).unwrap();
        assert_eq!(radio.chip_id, 0x7613);
        assert_eq!(radio.address, [0x62, 0x45, 0xbd, 0x11, 0, 0]);
        assert_eq!(radio.current().index, 165);
        assert_eq!(radio.loads, None);
        assert_eq!(
            rec.mcu[0],
            (CMD_FUN_SET_OP, std::vec![1, 0, 0, 0, 1, 0, 0, 0])
        );
        assert_eq!(rec.mcu[1], (CMD_POWER_SAVING_OP, std::vec![0x31, 0, 0, 0]));
        assert_eq!(rec.mcu[2], (CMD_LOAD_CR, std::vec![2, 0, 0, 0]));
        // The key tables next, before the address and the beacon.
        assert_eq!(cleared(&rec.mcu[3..3 + CLEAR_WRITES]), CLEARED);
        rec.mcu.drain(3..3 + CLEAR_WRITES);
        // MAC, BSSID, SET_MAC_ADDRESS, SET_IDLE_TIME, then seven templates.
        assert_eq!(rec.mcu[3].0, CMD_BURST_WRITE);
        assert_eq!(rec.mcu[5].1[..4], [0, 0, 0, 0]);
        assert_eq!(rec.mcu[6].1, std::vec![5, 0, 0, 0, 64, 0, 0, 0]);
        assert_eq!(
            &rec.mcu[13].1[..4],
            &(0xd000 + MCU_MEMMAP_WLAN).to_le_bytes()
        );
        // Twelve channel switches, then scan switch, radio off/on, switch.
        let switches: Vec<u8> = rec
            .mcu
            .iter()
            .filter(|(c, _)| *c == CMD_SWITCH_CHANNEL_OP)
            .map(|(_, p)| p[0])
            .collect();
        assert_eq!(switches.len(), 14);
        assert_eq!(&switches[12..], &[165, 165]);
        let cand = rec
            .mcu
            .iter()
            .find(|(c, p)| *c == CMD_INIT_GAIN_OP && p[0] == 7)
            .unwrap();
        assert_eq!(&cand.1[4..12], &[1, 0, 0, 0, 165, 0, 0, 0]);
        // Last: RX filter normal, beacon at 0xc000 with pair 0, timer on.
        let (last_cmd, beacon) = rec.mcu.last().unwrap();
        assert_eq!(*last_cmd, CMD_BURST_WRITE);
        assert_eq!(&beacon[..4], &(BEACON_BASE + MCU_MEMMAP_WLAN).to_le_bytes());
        assert_eq!(beacon[4 + 66], 0);
        assert_eq!(beacon[4 + 70], 165);
        assert_eq!(
            rec.writes.last(),
            Some(&(BEACON_TIME_CFG, BEACON_TIME_CFG_ACTIVE))
        );
        assert!(rec.writes.contains(&(0x041c, 0x1810_0800)));
    }

    #[test]
    fn auto_init_measures_and_moves_off_a_busy_165() {
        let mut rec = Rec::default();
        for c in CHANNELS {
            let busy = if c.index == 165 { 20_000 } else { 1000 };
            rec.counters.extend([7, 90_000, 0, 50_000 - busy, busy, 10]);
        }
        let radio = init(&mut rec, ChannelMode::Auto(11), None).unwrap();
        assert_ne!(radio.current().index, 165);
        assert!(radio.current().index > 14);
        assert!(!radio.alternates.contains(&165));
        assert_eq!(radio.loads.unwrap()[11].busy_us, 20_000);
        let cand = rec
            .mcu
            .iter()
            .find(|(c, p)| *c == CMD_INIT_GAIN_OP && p[0] == 7)
            .unwrap();
        assert_eq!(cand.1[4], 0, "survey flag");
    }

    /// Auto init with all channels idle but `busy` (number, busy time).
    fn auto_init(rec: &mut Rec, busy: &[(u8, u32)]) -> Radio {
        for c in CHANNELS {
            let busy = busy.iter().find(|b| b.0 == c.index).map_or(0, |b| b.1);
            rec.counters.extend([0, 0, 0, 50_000 - busy, busy, 0]);
        }
        init(rec, ChannelMode::Auto(11), None).unwrap()
    }

    #[test]
    fn other_receivers_channels_are_avoided() {
        // 165 is quiet but taken.
        let mut rec = Rec {
            elsewhere: channel_bit(11),
            ..Rec::default()
        };
        let radio = auto_init(&mut rec, &[]);
        assert_eq!(radio.current().index, 149);
        assert!(!radio.alternates.contains(&165));
        assert_eq!(rec.taken, [channel_bit(7)]);
        // The measured load is kept as it was.
        assert_eq!(radio.loads.unwrap()[11].busy_us, 0);
        // Another receiver takes 165 while this one chooses it.
        let mut rec = Rec {
            late: channel_bit(11),
            ..Rec::default()
        };
        assert_eq!(auto_init(&mut rec, &[]).current().index, 149);
        assert_eq!(rec.taken, [channel_bit(7)]);
        // After losing every race it still says which channel it uses.
        let mut rec = Rec {
            beaten: true,
            ..Rec::default()
        };
        let radio = auto_init(&mut rec, &[]);
        assert_eq!(rec.taken, [channel_bit(radio.channel)]);
        // Everything else is busier than the shared channel: share it.
        let busy: Vec<(u8, u32)> = CHANNELS
            .iter()
            .filter(|c| c.index != 165)
            .map(|c| (c.index, 25_000))
            .collect();
        let mut rec = Rec {
            elsewhere: channel_bit(11),
            ..Rec::default()
        };
        assert_eq!(auto_init(&mut rec, &busy).current().index, 165);
        // But a channel in use is advertised last, however busy the others.
        let loads: [u32; 12] = core::array::from_fn(|i| if i == 10 { 20_000 } else { 25_000 });
        let mut networks = [NETWORKS_UNKNOWN; 12];
        networks[10] = 0;
        let alternates = |elsewhere| alternate_channels(&loads, &networks, elsewhere, 11);
        assert_eq!(alternates(0), [161, 149, 153]);
        assert_eq!(alternates(channel_bit(10)), [149, 153, 157]);
        // A fixed channel is kept, and the others are told.
        let mut rec = Rec {
            elsewhere: channel_bit(11),
            ..Rec::default()
        };
        let radio = init(&mut rec, ChannelMode::Fixed(11), None).unwrap();
        assert_eq!(radio.current().index, 165);
        assert_eq!(rec.taken, [channel_bit(11)]);
    }

    #[test]
    fn a_given_address_replaces_the_fuse_address_everywhere() {
        let given = [0x62, 0x45, 0xb1, 7, 8, 9];
        let own = [0x62, 0x45, 0xbd, 0x11, 0, 0];
        let mut rec = Rec::default();
        let radio = init(&mut rec, ChannelMode::Fixed(11), Some(given)).unwrap();
        assert_eq!(radio.address, given);
        let count = |rec: &Rec, address: [u8; 6]| {
            rec.mcu
                .iter()
                .map(|(_, p)| p.windows(6).filter(|w| *w == address).count())
                .sum::<usize>()
        };
        let mut plain = Rec::default();
        init(&mut plain, ChannelMode::Fixed(11), None).unwrap();
        assert_eq!(count(&rec, given), count(&plain, own));
        assert_eq!(count(&rec, own), 0);
        // MAC, BSSID and SET_MAC_ADDRESS, then templates and beacon.
        assert!(count(&rec, given) > 3);
    }

    #[test]
    fn empty_sample_and_command_failure_stop_init() {
        let mut rec = Rec::default();
        assert_eq!(
            init(&mut rec, ChannelMode::Auto(11), None),
            Err(RadioError::EmptySample(1))
        );
        let mut rec = Rec {
            fail_mcu_at: Some(9),
            ..Rec::default()
        };
        assert_eq!(
            init(&mut rec, ChannelMode::Fixed(11), None),
            Err(RadioError::Io("timeout"))
        );
        assert_eq!(rec.mcu.len(), 9);
        assert!(init(&mut Rec::default(), ChannelMode::Fixed(12), None).is_err());
    }
}
