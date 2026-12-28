// SPDX-License-Identifier: GPL-2.0-or-later
//! Host unit tests for the module's pure Rust parts (no kernel crate).
//! Run with `scripts/test-protocol.sh`. Items used only by the kernel side
//! are dead code here.
#![allow(dead_code)]

#[path = "../module/address.rs"]
mod address;
#[path = "../module/auth.rs"]
mod auth;
#[path = "../module/battery.rs"]
mod battery;
#[path = "../module/channel.rs"]
mod channel;
#[path = "../module/chatpad.rs"]
mod chatpad;
#[path = "../module/client.rs"]
mod client;
#[path = "../module/closing.rs"]
mod closing;
#[path = "../module/event.rs"]
mod event;
#[path = "../module/fw.rs"]
mod fw;
#[path = "../module/gamepad.rs"]
mod gamepad;
#[path = "../module/gip.rs"]
mod gip;
#[path = "../module/headset.rs"]
mod headset;
#[path = "../module/idle.rs"]
mod idle;
#[path = "../module/light.rs"]
mod light;
#[path = "../module/loader.rs"]
mod loader;
#[path = "../module/loopback.rs"]
mod loopback;
#[path = "../module/mcu.rs"]
mod mcu;
#[path = "../module/power.rs"]
mod power;
#[path = "../module/radio.rs"]
mod radio;
#[path = "../module/status.rs"]
mod status;

/// The GIP layer against the shared protocol fixtures.
mod fixtures;
