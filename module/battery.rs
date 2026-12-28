// SPDX-License-Identifier: GPL-2.0-or-later
//! Battery: the first byte of a controller's GIP STATUS message to the
//! values of the kernel's power supply class.
//!
//! Above the GIP layer and independent of any transport. Kind and level
//! follow xone (`bus/protocol.c` `gip_handle_pkt_status`, `driver/common.c`
//! `gip_report_battery`) via ruxone-us `crates/protocol`; the charge bits
//! follow the proposed `xbox_gip` series, and no charging controller was
//! seen yet. Controllers report four levels, no percentage. Pure `core`
//! code, unit-tested on the host.

/// Bit 7: the reporting device is connected (xone `GIP_STATUS_CONNECTED`).
const CONNECTED: u8 = 0x80;
/// Shortest STATUS payload (xone `gip_pkt_status`); longer ones carry the
/// same first byte (seen in a Windows USB capture).
const STATUS_LEN: usize = 4;

// `include/linux/power_supply.h`; `ruxone_battery.c` asserts the values.
const STATUS_UNKNOWN: u8 = 0;
const STATUS_CHARGING: u8 = 1;
const STATUS_DISCHARGING: u8 = 2;
const STATUS_NOT_CHARGING: u8 = 3;
const LEVEL_UNKNOWN: u8 = 0;
const LEVEL_LOW: u8 = 2;
const LEVEL_NORMAL: u8 = 3;
const LEVEL_HIGH: u8 = 4;
const LEVEL_FULL: u8 = 5;
/// The health values are the module's own (`enum ruxone_battery_health`):
/// the kernel's changed between releases.
const HEALTH_UNKNOWN: u8 = 0;
const HEALTH_GOOD: u8 = 1;
const HEALTH_FAILURE: u8 = 2;

/// What the power supply device shows. Mirrors C `struct
/// ruxone_battery_state`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Battery {
    /// `POWER_SUPPLY_STATUS_*`
    pub(crate) status: u8,
    /// `POWER_SUPPLY_CAPACITY_LEVEL_*`
    pub(crate) level: u8,
    pub(crate) health: u8,
    /// False: the controller says it has no battery (USB power).
    pub(crate) present: bool,
}

impl Battery {
    /// Nothing known yet.
    pub(crate) const UNKNOWN: Self = Self {
        status: STATUS_UNKNOWN,
        level: LEVEL_UNKNOWN,
        health: HEALTH_UNKNOWN,
        present: true,
    };

    /// Read a STATUS payload; `None` if it is too short to be one. A
    /// report without the connected flag carries no reading.
    pub(crate) fn from_status(payload: &[u8]) -> Option<Self> {
        if payload.len() < STATUS_LEN {
            return None;
        }
        let byte = payload[0];
        if byte & CONNECTED == 0 {
            return Some(Self::UNKNOWN);
        }
        match (byte >> 2) & 3 {
            0 => Some(Self {
                status: STATUS_NOT_CHARGING,
                present: false,
                ..Self::UNKNOWN
            }),
            // Standard (AA) or rechargeable.
            1 | 2 => {
                let (status, health) = match (byte >> 4) & 3 {
                    0 => (STATUS_DISCHARGING, HEALTH_GOOD),
                    1 => (STATUS_CHARGING, HEALTH_GOOD),
                    2 => (STATUS_UNKNOWN, HEALTH_FAILURE),
                    _ => (STATUS_UNKNOWN, HEALTH_UNKNOWN),
                };
                let level = match byte & 3 {
                    0 => LEVEL_LOW,
                    1 => LEVEL_NORMAL,
                    2 => LEVEL_HIGH,
                    _ => LEVEL_FULL,
                };
                Some(Self {
                    status,
                    level,
                    health,
                    present: true,
                })
            }
            _ => Some(Self::UNKNOWN),
        }
    }
}

/// What the controller runs on. Mirrors C `enum ruxone_battery_type`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    Unknown = 0,
    /// USB power.
    None = 1,
    /// AA cells.
    Standard = 2,
    Rechargeable = 3,
}

impl Kind {
    /// Read a STATUS payload, like [`Battery::from_status`].
    pub(crate) fn from_status(payload: &[u8]) -> Option<Self> {
        if payload.len() < STATUS_LEN {
            return None;
        }
        Some(match (payload[0] & CONNECTED, (payload[0] >> 2) & 3) {
            (CONNECTED, 0) => Self::None,
            (CONNECTED, 1) => Self::Standard,
            (CONNECTED, 2) => Self::Rechargeable,
            _ => Self::Unknown,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_agree_with_the_battery_being_present() {
        for (byte, kind) in [
            (0x83, Kind::None),
            (0x86, Kind::Standard),
            (0x99, Kind::Rechargeable),
            (0x8e, Kind::Unknown),
            (0x06, Kind::Unknown),
            (0x00, Kind::Unknown),
        ] {
            assert_eq!(Kind::from_status(&[byte, 0, 0, 0]), Some(kind));
            assert_eq!(read(byte).present, kind != Kind::None);
        }
        assert_eq!(Kind::from_status(&[0x86, 0, 0]), None);
    }

    fn read(byte: u8) -> Battery {
        Battery::from_status(&[byte, 0, 0, 0]).unwrap()
    }

    #[test]
    fn levels_of_both_battery_kinds() {
        for kind in [0x84, 0x88] {
            for (bits, level) in [
                (0, LEVEL_LOW),
                (1, LEVEL_NORMAL),
                (2, LEVEL_HIGH),
                (3, LEVEL_FULL),
            ] {
                assert_eq!(
                    read(kind | bits),
                    Battery {
                        status: STATUS_DISCHARGING,
                        level,
                        health: HEALTH_GOOD,
                        present: true,
                    }
                );
            }
        }
    }

    #[test]
    fn charge_states() {
        for (bits, status, health) in [
            (0x00, STATUS_DISCHARGING, HEALTH_GOOD),
            (0x10, STATUS_CHARGING, HEALTH_GOOD),
            (0x20, STATUS_UNKNOWN, HEALTH_FAILURE),
            (0x30, STATUS_UNKNOWN, HEALTH_UNKNOWN),
        ] {
            let b = read(0x89 | bits);
            assert_eq!(
                (b.status, b.health, b.level),
                (status, health, LEVEL_NORMAL)
            );
        }
    }

    #[test]
    fn no_battery_unknown_kind_and_not_connected() {
        // Kind 0 (USB power): the level bits mean nothing.
        let none = read(0x83);
        assert!(!none.present);
        assert_eq!(
            (none.status, none.level),
            (STATUS_NOT_CHARGING, LEVEL_UNKNOWN)
        );
        assert_eq!(read(0x8e), Battery::UNKNOWN);
        assert_eq!(read(0x06), Battery::UNKNOWN);
    }

    #[test]
    fn short_and_long_reports() {
        assert_eq!(Battery::from_status(&[]), None);
        assert_eq!(Battery::from_status(&[0x86, 0, 0]), None);
        let mut long = [0xffu8; 35];
        long[0] = 0x86;
        assert_eq!(Battery::from_status(&long), Some(read(0x86)));
    }
}
