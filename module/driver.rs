// SPDX-License-Identifier: GPL-2.0-or-later
//! What one kind of device brings to its input device: [`GipDriver`], with
//! members like those of `struct gip_driver` in the proposed in-kernel
//! `xbox_gip` driver, to make it easier to move a device from one to the
//! other. The value it is implemented for is what `xbox_gip` keeps in
//! `driver_data`. What differs is said here and in docs/architecture.md
//! "Interfaces".

use super::{AbsAxis, InputError, MAX_AXES, MAX_KEYS};
use core::ffi::CStr;

/// Takes the controls of a report as (kind, code, value).
pub(crate) type Put<'a> = &'a mut dyn FnMut(u16, u16, i32);

/// A gamepad ([`Features`](super::Features)), instrument, arcade stick or
/// wheel. The class names are in `DeviceClass::from_name`. `init` of
/// `struct gip_driver` is left to the GIP layer: [`Setup`](super::Setup) asks
/// sticks and wheels what they have, again if they are silent.
pub(crate) trait GipDriver {
    /// Of the input device, also the model name of the battery.
    fn name(&self) -> &'static CStr;

    /// Tell a new input device what it has.
    fn setup_input(&self, input: &mut Capabilities);

    /// An input report (cmd 0x20): every control in it. One that is too
    /// short gives an error and nothing else. The caller syncs.
    fn handle_input_report(&self, bytes: &[u8], put: Put<'_>) -> Result<(), InputError>;

    /// The same for a raw report (cmd 0x0c), which only an Elite Series 2
    /// sends; nothing for any other device.
    fn handle_raw_report(&self, _bytes: &[u8], _put: Put<'_>) -> Result<(), InputError> {
        Ok(())
    }
}

/// The keys and axes to register. More than there is room for are dropped;
/// [`MAX_KEYS`] and [`MAX_AXES`] fit every device.
pub(crate) struct Capabilities {
    keys: [u16; MAX_KEYS],
    nkeys: usize,
    axes: [AbsAxis; MAX_AXES],
    naxes: usize,
}

impl Capabilities {
    pub(crate) const fn new() -> Self {
        Self {
            keys: [0; MAX_KEYS],
            nkeys: 0,
            axes: [AbsAxis {
                code: 0,
                minimum: 0,
                maximum: 0,
                fuzz: 0,
                flat: 0,
            }; MAX_AXES],
            naxes: 0,
        }
    }

    /// `input_set_capability()`.
    pub(crate) fn key(&mut self, code: u16) {
        if let Some(slot) = self.keys.get_mut(self.nkeys) {
            *slot = code;
            self.nkeys += 1;
        }
    }

    /// `input_set_abs_params()`.
    pub(crate) fn abs(&mut self, axis: AbsAxis) {
        if let Some(slot) = self.axes.get_mut(self.naxes) {
            *slot = axis;
            self.naxes += 1;
        }
    }

    pub(crate) fn keys(&self) -> &[u16] {
        &self.keys[..self.nkeys]
    }

    pub(crate) fn axes(&self) -> &[AbsAxis] {
        &self.axes[..self.naxes]
    }
}
