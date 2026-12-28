// SPDX-License-Identifier: GPL-2.0-or-later
//! Receiver firmware start: cold upload, warm reset to ROM, start, check.
//!
//! The upload sequence and register values follow xone's `transport/mt76.c`
//! (`xone_mt76_load_firmware`, `xone_mt76_send_firmware`); the warm reset
//! follows the xonedo fork of xone, which mirrors mainline mt76
//! (`mt76x2_reset_wlan`, `mt76x2u_power_on`, `mt76x2u_power_on_rf`,
//! `mt76x02_wait_for_mac`, `mt76x02u_mcu_fw_reset`). See `NOTICE.md`.
//! Every loop is bounded by an attempt count; every transfer by its timeout.
//! Pure `core` code over the [`Io`] trait, unit-tested on the host.

use crate::fw::Image;
use crate::mcu;

/// Register space selector: CFG registers use the 0x46/0x47 requests.
pub(crate) const CFG: u32 = 1 << 30;
/// `FCE_DMA_ADDR`: 0 on a cold receiver, bit 0 once the firmware runs.
pub(crate) const FCE_DMA_ADDR: u32 = CFG | 0x0230;
/// `FCE_DMA_LEN`: chunk length in, completion flags out.
pub(crate) const FCE_DMA_LEN: u32 = CFG | 0x0234;
/// `MAC_CSR0`: ASIC version; 0 or all-ones while the MAC is down.
pub(crate) const MAC_CSR0: u32 = 0x1000;
/// `MAC_SYS_CTRL`: 0 stops MAC RX and TX.
pub(crate) const MAC_SYS_CTRL: u32 = 0x1004;

const RF_CTRL: u32 = CFG | 0x0130;
const RF_PATCH_BIT: u32 = 1 << 19;
const DMA_CONFIG: u32 = CFG | 0x9018;
const WLAN_FUN_CTRL: u32 = 0x0080;
const WLAN_EN: u32 = 1 << 0;
const WLAN_CLK_EN: u32 = 1 << 1;
const WLAN_RESET_RF: u32 = 1 << 2;
const FRC_WL_ANT_SEL: u32 = 1 << 5;
const MTC_CTRL: u32 = CFG | 0x0148;
const MTC_PWR_UP: u32 = 1 << 0;
const MTC_ACK: u32 = (1 << 28) | (1 << 12) | (1 << 13);

/// Vendor `DEV_MODE` value that resets the MCU to its ROM.
pub(crate) const DEV_MODE_ROM: u16 = 0x01;
/// Vendor `DEV_MODE` value that starts the uploaded firmware (IVB).
pub(crate) const DEV_MODE_START: u16 = 0x12;

const DMA_POLLS: u32 = 50;
const MTC_POLLS: u32 = 50;
const MAC_POLLS: u32 = 100;
/// Polls of `FCE_DMA_ADDR` after the start, 10 ms apart (3 s).
const RUN_POLLS: u32 = 300;
/// Time between two reads while the firmware starts.
const POLL_US: u32 = 10_000;
/// Time the firmware gets before the first poll that counts.
const SETTLE_MS: u64 = 500;

/// Register and transfer access to the receiver.
pub(crate) trait Io {
    /// Transfer error.
    type Error;
    /// Read a 32-bit register (CFG space when [`CFG`] is set).
    fn read(&mut self, address: u32) -> Result<u32, Self::Error>;
    /// Write a 32-bit register.
    fn write(&mut self, address: u32, value: u32) -> Result<(), Self::Error>;
    /// Send an MCU command (see [`mcu::encode`]) on bulk OUT.
    fn command(&mut self, command: u8, seq: u8, payload: &[u8]) -> Result<(), Self::Error>;
    /// Vendor `DEV_MODE` request.
    fn dev_mode(&mut self, value: u16) -> Result<(), Self::Error>;
    /// Sleep at least `us` microseconds.
    fn sleep_us(&mut self, us: u32);
    /// Milliseconds of a clock that only goes forward.
    fn now_ms(&self) -> u64;
    /// Whether `error` says that the receiver is no longer there.
    fn gone(&self, error: &Self::Error) -> bool;
}

/// Why the firmware could not be started.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum LoadError<E> {
    /// A transfer failed.
    Io(E),
    /// A chunk's DMA did not complete.
    DmaTimeout {
        /// Destination of the chunk.
        address: u32,
    },
    /// `MAC_CSR0` stayed 0 or all-ones after power-up.
    MacNotReady,
    /// `FCE_DMA_ADDR` bit 0 did not come up after the start.
    NotRunning {
        /// Last value read.
        last: u32,
    },
}

type R<T, E> = Result<T, LoadError<E>>;

fn rd<IO: Io>(io: &mut IO, address: u32) -> R<u32, IO::Error> {
    io.read(address).map_err(LoadError::Io)
}

fn wr<IO: Io>(io: &mut IO, address: u32, value: u32) -> R<(), IO::Error> {
    io.write(address, value).map_err(LoadError::Io)
}

fn rmw<IO: Io>(io: &mut IO, address: u32, clear: u32, set: u32) -> R<(), IO::Error> {
    let value = rd(io, address)?;
    wr(io, address, (value & !clear) | set)
}

/// What the warm reset observed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WarmReport {
    /// MTCMOS power-up acknowledged (advisory, as in xonedo).
    pub(crate) mtcmos_ack: bool,
    /// `MAC_CSR0` after power-up.
    pub(crate) mac_csr0: u32,
}

/// Stop MAC RX/TX. Step one of the warm reset; the caller then drains both
/// bulk IN endpoints and stops reading them before [`reset_to_rom`].
pub(crate) fn stop_mac<IO: Io>(io: &mut IO) -> R<(), IO::Error> {
    wr(io, MAC_SYS_CTRL, 0)?;
    io.sleep_us(20_000);
    Ok(())
}

/// `mt76x2_reset_wlan(dev, true)`.
fn reset_wlan<IO: Io>(io: &mut IO) -> R<(), IO::Error> {
    let value = rd(io, WLAN_FUN_CTRL)? & !FRC_WL_ANT_SEL;
    if value & WLAN_EN != 0 {
        wr(io, WLAN_FUN_CTRL, value | WLAN_RESET_RF)?;
        io.sleep_us(20);
    }
    wr(io, WLAN_FUN_CTRL, value)?;
    io.sleep_us(20);
    wr(io, WLAN_FUN_CTRL, value | WLAN_EN | WLAN_CLK_EN)?;
    io.sleep_us(20);
    Ok(())
}

/// `mt76x2u_power_on_rf()` with its RF patch, for one unit.
fn power_on_rf<IO: Io>(io: &mut IO, unit: u32) -> R<(), IO::Error> {
    let shift = if unit == 0 { 0 } else { 8 };
    rmw(io, RF_CTRL, 0, 1 << shift)?;
    io.sleep_us(20);
    rmw(
        io,
        RF_CTRL,
        0,
        ((1 << 1) | (1 << 3) | (1 << 4) | (1 << 5)) << shift,
    )?;
    io.sleep_us(20);
    rmw(io, RF_CTRL, 1 << (2 + shift), 0)?;
    io.sleep_us(20);
    rmw(io, RF_CTRL, 0, (1 << 0) | (1 << 16))?;
    io.sleep_us(1);
    rmw(io, CFG | 0x001c, 0xff, 0)?;
    rmw(io, CFG | 0x001c, 0, 0x30)?;
    wr(io, CFG | 0x0014, 0x484f)?;
    io.sleep_us(1);
    rmw(io, RF_CTRL, 0, 1 << 17)?;
    io.sleep_us(200);
    rmw(io, RF_CTRL, 1 << 16, 0)?;
    io.sleep_us(100);
    rmw(io, CFG | 0x014c, 0, (1 << 19) | (1 << 20))?;
    rmw(io, 0x0530, 0, 0x0f)
}

/// `mt76x2u_power_on()`; returns whether MTCMOS acknowledged.
fn power_on<IO: Io>(io: &mut IO) -> R<bool, IO::Error> {
    rmw(io, MTC_CTRL, 0, MTC_PWR_UP)?;
    let mut ack = false;
    for _ in 0..MTC_POLLS {
        if rd(io, MTC_CTRL)? & MTC_ACK == MTC_ACK {
            ack = true;
            break;
        }
        io.sleep_us(10_000);
    }
    rmw(io, MTC_CTRL, 0x7f << 16, 0)?;
    io.sleep_us(20);
    rmw(io, MTC_CTRL, 0xf << 24, 0)?;
    io.sleep_us(20);
    rmw(io, MTC_CTRL, 0, 0xf << 24)?;
    rmw(io, MTC_CTRL, 0xfff, 0)?;
    rmw(io, CFG | 0x1204, 1 << 3, 0)?;
    rmw(io, CFG | 0x0080, 0, 1 << 0)?;
    rmw(io, CFG | 0x0064, 1 << 18, 0)?;
    power_on_rf(io, 0)?;
    power_on_rf(io, 1)?;
    Ok(ack)
}

/// Reset a warm receiver to ROM: WLAN reset, power-up, wait for the MAC,
/// `DEV_MODE` ROM. Call after [`stop_mac`] and the IN drain; upload the
/// firmware in full afterwards.
pub(crate) fn reset_to_rom<IO: Io>(io: &mut IO) -> R<WarmReport, IO::Error> {
    reset_wlan(io)?;
    let mtcmos_ack = power_on(io)?;
    let mut mac_csr0 = None;
    for _ in 0..MAC_POLLS {
        let value = rd(io, MAC_CSR0)?;
        if value != 0 && value != u32::MAX {
            mac_csr0 = Some(value);
            break;
        }
        io.sleep_us(5_000);
    }
    let mac_csr0 = mac_csr0.ok_or(LoadError::MacNotReady)?;
    io.dev_mode(DEV_MODE_ROM).map_err(LoadError::Io)?;
    io.sleep_us(10_000);
    Ok(WarmReport {
        mtcmos_ack,
        mac_csr0,
    })
}

/// Upload both segments to a receiver in ROM state (cold, or after
/// [`reset_to_rom`]). Returns the number of chunks sent.
pub(crate) fn upload<IO: Io>(io: &mut IO, image: &Image<'_>) -> R<u32, IO::Error> {
    for (address, value) in [
        (DMA_CONFIG, (1 << 23) | (1 << 22)),
        (0x0800, 1),
        (0x09a0, 0x0040_0230),
        (0x09a4, 1),
        (0x09a8, 1),
        (0x09c4, 0x44),
        (0x0a6c, 3),
    ] {
        wr(io, address, value)?;
    }
    let mut sent = 0;
    for chunk in image.chunks() {
        // A chunk is at most CHUNK_SIZE (0x3800) bytes.
        let len = chunk.padded_len() as u32;
        wr(io, FCE_DMA_ADDR, chunk.address)?;
        wr(io, FCE_DMA_LEN, len << 16)?;
        io.command(mcu::CMD_FW_DATA, 0, chunk.data)
            .map_err(LoadError::Io)?;
        let expected = 0xc000_0000 | (len << 16);
        let mut done = false;
        for _ in 0..DMA_POLLS {
            if rd(io, FCE_DMA_LEN)? == expected {
                done = true;
                break;
            }
            io.sleep_us(10_000);
        }
        if !done {
            return Err(LoadError::DmaTimeout {
                address: chunk.address,
            });
        }
        sent += 1;
    }
    Ok(sent)
}

/// Start the uploaded firmware: clear the DMA address, apply xone's RF
/// patch, `DEV_MODE` start (IVB). A failed start request may still have
/// reached the receiver; [`wait_running`] tells.
pub(crate) fn start<IO: Io>(io: &mut IO) -> R<(), IO::Error> {
    wr(io, FCE_DMA_ADDR, 0)?;
    rmw(io, RF_CTRL, RF_PATCH_BIT, 0)?;
    io.dev_mode(DEV_MODE_START).map_err(LoadError::Io)
}

/// Give the started firmware [`SETTLE_MS`] before the first poll that counts,
/// with a register read every 10 ms. xone found that a receiver that kept its
/// power over a warm reboot can drop off the bus at the first access after a
/// pause of some hundred milliseconds, with USB 2 link power management on.
///
/// Neither what is read matters nor whether a read fails, as in xone, unless
/// the receiver is gone.
pub(crate) fn settle<IO: Io>(io: &mut IO) -> R<(), IO::Error> {
    let end = io.now_ms().saturating_add(SETTLE_MS);
    while io.now_ms() < end {
        if let Err(e) = io.read(FCE_DMA_ADDR) {
            if io.gone(&e) {
                return Err(LoadError::Io(e));
            }
        }
        io.sleep_us(POLL_US);
    }
    Ok(())
}

/// Wait up to 3 s for `FCE_DMA_ADDR` bit 0 (firmware running).
pub(crate) fn wait_running<IO: Io>(io: &mut IO) -> R<u32, IO::Error> {
    let mut last = 0;
    for _ in 0..RUN_POLLS {
        last = rd(io, FCE_DMA_ADDR)?;
        if last & 1 != 0 {
            return Ok(last);
        }
        io.sleep_us(POLL_US);
    }
    Err(LoadError::NotRunning { last })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::string::String;
    use std::vec::Vec;

    #[derive(Default)]
    struct Chip {
        regs: HashMap<u32, u32>,
        ops: Vec<String>,
        mac: u32,
        mtc_ack: bool,
        dma_never_completes: bool,
        running_after: Option<u32>,
        dma_reads: u32,
        fail_reads: bool,
        /// Of the reads of `FCE_DMA_ADDR`, those that fail.
        failing: std::ops::Range<u32>,
        /// The first read that finds it unplugged.
        gone_at: Option<u32>,
        /// How long a failed read takes.
        timeout_ms: u64,
        read_ms: u64,
        sleeps: Vec<u32>,
    }

    impl Io for Chip {
        type Error = &'static str;
        fn read(&mut self, address: u32) -> Result<u32, Self::Error> {
            if self.fail_reads {
                return Err("io");
            }
            Ok(match address {
                MAC_CSR0 => self.mac,
                MTC_CTRL if self.mtc_ack => self.regs.get(&address).copied().unwrap_or(0) | MTC_ACK,
                FCE_DMA_LEN if self.dma_never_completes => 0,
                FCE_DMA_LEN => 0xc000_0000 | self.regs.get(&address).copied().unwrap_or(0),
                FCE_DMA_ADDR => {
                    self.dma_reads += 1;
                    if self.gone_at.is_some_and(|n| self.dma_reads >= n) {
                        return Err("gone");
                    }
                    if self.failing.contains(&self.dma_reads) {
                        self.read_ms += self.timeout_ms;
                        return Err("io");
                    }
                    match self.running_after {
                        Some(n) if self.dma_reads >= n => 1,
                        _ => self.regs.get(&address).copied().unwrap_or(0),
                    }
                }
                _ => self.regs.get(&address).copied().unwrap_or(0),
            })
        }
        fn write(&mut self, address: u32, value: u32) -> Result<(), Self::Error> {
            self.ops.push(std::format!("w {address:#x}={value:#x}"));
            self.regs.insert(address, value);
            Ok(())
        }
        fn command(&mut self, command: u8, seq: u8, payload: &[u8]) -> Result<(), Self::Error> {
            self.ops
                .push(std::format!("cmd {command} {seq} {}", payload.len()));
            Ok(())
        }
        fn dev_mode(&mut self, value: u16) -> Result<(), Self::Error> {
            self.ops.push(std::format!("dev_mode {value:#x}"));
            Ok(())
        }
        fn sleep_us(&mut self, us: u32) {
            self.sleeps.push(us);
        }
        fn now_ms(&self) -> u64 {
            self.read_ms + self.sleeps.iter().map(|us| u64::from(*us)).sum::<u64>() / 1000
        }
        fn gone(&self, error: &Self::Error) -> bool {
            *error == "gone"
        }
    }

    fn image_bytes() -> Vec<u8> {
        let (ilm, dlm) = (0x3800 + 6, 8);
        let mut bytes = std::vec![0u8; 32 + ilm + dlm];
        bytes[0..4].copy_from_slice(&(ilm as u32).to_le_bytes());
        bytes[4..8].copy_from_slice(&(dlm as u32).to_le_bytes());
        bytes
    }

    #[test]
    fn uploads_every_chunk_with_its_dma_window() {
        let bytes = image_bytes();
        let image = Image::parse(&bytes).unwrap();
        let mut chip = Chip::default();
        assert_eq!(upload(&mut chip, &image), Ok(3));
        let ops = &chip.ops;
        assert_eq!(ops[0], std::format!("w {:#x}=0xc00000", CFG | 0x9018));
        assert_eq!(ops[6], "w 0xa6c=0x3");
        assert_eq!(ops[7], std::format!("w {FCE_DMA_ADDR:#x}=0x80000"));
        assert_eq!(ops[8], std::format!("w {FCE_DMA_LEN:#x}=0x38000000"));
        assert_eq!(ops[9], "cmd 0 0 14336");
        assert_eq!(ops[10], std::format!("w {FCE_DMA_ADDR:#x}=0x83800"));
        assert_eq!(ops[11], std::format!("w {FCE_DMA_LEN:#x}=0x80000"));
        assert_eq!(ops[12], "cmd 0 0 6");
        assert_eq!(ops[13], std::format!("w {FCE_DMA_ADDR:#x}=0x110800"));
    }

    #[test]
    fn dma_timeout_stops_the_upload() {
        let bytes = image_bytes();
        let image = Image::parse(&bytes).unwrap();
        let mut chip = Chip {
            dma_never_completes: true,
            ..Chip::default()
        };
        assert_eq!(
            upload(&mut chip, &image),
            Err(LoadError::DmaTimeout { address: 0x08_0000 })
        );
        assert_eq!(chip.ops.iter().filter(|o| o.starts_with("cmd")).count(), 1);
    }

    #[test]
    fn start_patches_rf_then_requests_ivb() {
        let mut chip = Chip::default();
        chip.regs.insert(RF_CTRL, RF_PATCH_BIT | 7);
        assert_eq!(start(&mut chip), Ok(()));
        assert_eq!(chip.ops[0], std::format!("w {FCE_DMA_ADDR:#x}=0x0"));
        assert_eq!(chip.ops[1], std::format!("w {RF_CTRL:#x}=0x7"));
        assert_eq!(chip.ops[2], "dev_mode 0x12");
    }

    #[test]
    fn the_link_stays_busy_while_the_firmware_starts() {
        // Whatever the register says, for the whole time, also when reads fail.
        let mut chip = Chip {
            running_after: Some(3),
            failing: 7..12,
            ..Chip::default()
        };
        assert_eq!(settle(&mut chip), Ok(()));
        assert_eq!(chip.now_ms(), SETTLE_MS);
        assert!(chip.sleeps.iter().all(|us| *us <= 20_000));
        assert_eq!(chip.dma_reads as usize, chip.sleeps.len());
        // The poll goes on without a gap.
        let mut chip = Chip::default();
        assert_eq!(settle(&mut chip), Ok(()));
        assert!(wait_running(&mut chip).is_err());
        assert_eq!(chip.dma_reads as usize, chip.sleeps.len());
        assert!(chip.sleeps.iter().all(|us| *us <= 20_000));
    }

    #[test]
    fn a_receiver_that_does_not_answer_or_is_gone_ends_the_wait() {
        // Each read times out after a second: one is over the time.
        let mut chip = Chip {
            failing: 5..u32::MAX,
            timeout_ms: 1000,
            ..Chip::default()
        };
        assert_eq!(settle(&mut chip), Ok(()));
        assert_eq!(chip.dma_reads, 5);
        assert_eq!(wait_running(&mut chip), Err(LoadError::Io("io")));
        // Unplugged: over at the first read that says so.
        let mut chip = Chip {
            gone_at: Some(5),
            ..Chip::default()
        };
        assert_eq!(settle(&mut chip), Err(LoadError::Io("gone")));
        assert_eq!((chip.dma_reads, chip.sleeps.len()), (5, 4));
    }

    #[test]
    fn waits_for_bit_0() {
        let mut chip = Chip {
            running_after: Some(3),
            ..Chip::default()
        };
        assert_eq!(wait_running(&mut chip), Ok(1));
        let mut chip = Chip::default();
        chip.regs.insert(FCE_DMA_ADDR, 0x8000_0000);
        assert_eq!(
            wait_running(&mut chip),
            Err(LoadError::NotRunning { last: 0x8000_0000 })
        );
    }

    #[test]
    fn warm_reset_order_and_values() {
        let mut chip = Chip {
            mac: 0x7662_3000,
            mtc_ack: true,
            ..Chip::default()
        };
        chip.regs
            .insert(WLAN_FUN_CTRL, WLAN_EN | FRC_WL_ANT_SEL | (1 << 3));
        stop_mac(&mut chip).unwrap();
        let report = reset_to_rom(&mut chip).unwrap();
        assert_eq!(
            report,
            WarmReport {
                mtcmos_ack: true,
                mac_csr0: 0x7662_3000
            }
        );
        let ops = &chip.ops;
        assert_eq!(ops[0], "w 0x1004=0x0");
        assert_eq!(ops[1], "w 0x80=0xd");
        assert_eq!(ops[2], "w 0x80=0x9");
        assert_eq!(ops[3], "w 0x80=0xb");
        assert_eq!(ops.last().map(String::as_str), Some("dev_mode 0x1"));
        assert!(ops.contains(&std::format!("w {:#x}=0x484f", CFG | 0x14)));
        assert!(chip.regs[&RF_CTRL] & (1 << 8) != 0);
        assert!(chip.regs[&RF_CTRL] & (1 << 16) == 0);
    }

    #[test]
    fn mac_not_ready_stops_before_rom_reset() {
        for mac in [0, u32::MAX] {
            let mut chip = Chip {
                mac,
                ..Chip::default()
            };
            assert_eq!(reset_to_rom(&mut chip), Err(LoadError::MacNotReady));
            assert!(!chip.ops.iter().any(|o| o.starts_with("dev_mode")));
        }
    }

    #[test]
    fn transfer_errors_propagate() {
        let mut chip = Chip {
            fail_reads: true,
            ..Chip::default()
        };
        assert_eq!(wait_running(&mut chip), Err(LoadError::Io("io")));
        assert_eq!(reset_to_rom(&mut chip), Err(LoadError::Io("io")));
    }
}
