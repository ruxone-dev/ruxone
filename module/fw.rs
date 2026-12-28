// SPDX-License-Identifier: GPL-2.0-or-later
//! Receiver firmware image: header, ILM and DLM segments, upload chunks.
//!
//! Layout (as xone reads `xone_dongle_<pid>.bin`): a 32-byte header with the
//! ILM length (le32 at 0), the DLM length (le32 at 4), build and firmware
//! versions (le16 at 8 and 10) and a 16-byte build time at 16, then the ILM
//! and DLM bytes. ILM goes to 0x080000, DLM to 0x110800, in chunks of at most
//! 0x3800 bytes. Pure `core` code: built into the module and unit-tested on
//! the host with `rustc --test` (see `docs/architecture.md`).

use core::ffi::CStr;

/// The supported receivers (vendor 045e) and the firmware file of each. They
/// differ in nothing else that xone knows of. That the others also have their
/// endpoints on interface 0 is assumed; xone does not look at its number.
pub(crate) const RECEIVERS: [(u16, &CStr); 4] = [
    (0x02fe, c"xone_dongle_02fe.bin"),
    (0x02e6, c"xone_dongle_02e6.bin"),
    (0x02f9, c"xone_dongle_02f9.bin"),
    (0x091e, c"xone_dongle_091e.bin"),
];

/// Whether the beacon counter of the model with this file is known to be right:
/// it was read on hardware on `045e:02fe` only.
pub(crate) fn counts_beacons(name: &CStr) -> bool {
    name == RECEIVERS[0].1
}

/// The firmware file for a receiver's product ID.
pub(crate) fn file_name(product: u16) -> Option<&'static CStr> {
    RECEIVERS.iter().find(|r| r.0 == product).map(|r| r.1)
}

/// Header size in bytes.
pub(crate) const HEADER_SIZE: usize = 32;
/// Largest image accepted.
pub(crate) const MAX_IMAGE_SIZE: usize = 2 * 1024 * 1024;
/// Largest upload chunk (bytes of firmware per bulk transfer).
pub(crate) const CHUNK_SIZE: usize = 0x3800;
/// ILM destination address.
pub(crate) const ILM_BASE: u32 = 0x08_0000;
/// DLM destination address.
pub(crate) const DLM_BASE: u32 = 0x11_0800;
const ILM_END: u32 = 0x09_0000;
const DLM_END: u32 = 0x11_4000;

/// Why an image was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FwError {
    /// Shorter than the header.
    Truncated,
    /// Larger than [`MAX_IMAGE_SIZE`].
    Oversized,
    /// Header lengths do not add up to the file size.
    LengthMismatch,
    /// ILM or DLM is empty.
    EmptySegment,
    /// A segment does not fit its memory.
    DestinationOutOfRange,
}

/// A parsed firmware image borrowing the file's bytes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Image<'a> {
    /// Instruction memory segment.
    pub(crate) ilm: &'a [u8],
    /// Data memory segment.
    pub(crate) dlm: &'a [u8],
    /// Build version from the header.
    pub(crate) build_version: u16,
    /// Firmware version from the header.
    pub(crate) firmware_version: u16,
}

fn le32(bytes: &[u8], at: usize) -> Result<u32, FwError> {
    let b = bytes.get(at..at + 4).ok_or(FwError::Truncated)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

const fn padded(len: usize) -> usize {
    (len + 3) & !3
}

impl<'a> Image<'a> {
    /// Parse and bound-check an image.
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self, FwError> {
        if bytes.len() < HEADER_SIZE {
            return Err(FwError::Truncated);
        }
        if bytes.len() > MAX_IMAGE_SIZE {
            return Err(FwError::Oversized);
        }
        let ilm_len = le32(bytes, 0)? as usize;
        let dlm_len = le32(bytes, 4)? as usize;
        if ilm_len == 0 || dlm_len == 0 {
            return Err(FwError::EmptySegment);
        }
        // Both lengths are below 2^32 and usize is 64-bit in the kernels we
        // build for, but stay checked.
        let end = HEADER_SIZE
            .checked_add(ilm_len)
            .and_then(|n| n.checked_add(dlm_len))
            .ok_or(FwError::Oversized)?;
        if end != bytes.len() {
            return Err(FwError::LengthMismatch);
        }
        // The lengths are at most MAX_IMAGE_SIZE here, so padding and the
        // u32 conversions below cannot overflow.
        let ilm_end = ILM_BASE + padded(ilm_len) as u32;
        let dlm_end = DLM_BASE + padded(dlm_len) as u32;
        if ilm_end > ILM_END || dlm_end > DLM_END {
            return Err(FwError::DestinationOutOfRange);
        }
        Ok(Self {
            ilm: &bytes[HEADER_SIZE..HEADER_SIZE + ilm_len],
            dlm: &bytes[HEADER_SIZE + ilm_len..end],
            build_version: u16::from_le_bytes([bytes[8], bytes[9]]),
            firmware_version: u16::from_le_bytes([bytes[10], bytes[11]]),
        })
    }

    /// Upload chunks: ILM first, then DLM.
    pub(crate) fn chunks(&self) -> Chunks<'a> {
        Chunks {
            ilm: self.ilm,
            dlm: self.dlm,
            in_dlm: false,
            position: 0,
        }
    }
}

/// One upload chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Chunk<'a> {
    /// Destination address in receiver memory.
    pub(crate) address: u32,
    /// Firmware bytes (at most [`CHUNK_SIZE`]).
    pub(crate) data: &'a [u8],
}

impl Chunk<'_> {
    /// Length rounded up to whole 32-bit words, as transferred.
    pub(crate) const fn padded_len(&self) -> usize {
        padded(self.data.len())
    }
}

/// Iterator over the upload chunks of an [`Image`].
pub(crate) struct Chunks<'a> {
    ilm: &'a [u8],
    dlm: &'a [u8],
    in_dlm: bool,
    position: usize,
}

impl<'a> Iterator for Chunks<'a> {
    type Item = Chunk<'a>;

    fn next(&mut self) -> Option<Chunk<'a>> {
        if !self.in_dlm && self.position >= self.ilm.len() {
            self.in_dlm = true;
            self.position = 0;
        }
        let (data, base) = if self.in_dlm {
            (self.dlm, DLM_BASE)
        } else {
            (self.ilm, ILM_BASE)
        };
        if self.position >= data.len() {
            return None;
        }
        let start = self.position;
        let end = data.len().min(start + CHUNK_SIZE);
        self.position = end;
        Some(Chunk {
            // `start` is below the segment bound checked in `parse`.
            address: base + start as u32,
            data: &data[start..end],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(ilm: usize, dlm: usize) -> std::vec::Vec<u8> {
        let mut bytes = std::vec![0u8; HEADER_SIZE + ilm + dlm];
        bytes[0..4].copy_from_slice(&(ilm as u32).to_le_bytes());
        bytes[4..8].copy_from_slice(&(dlm as u32).to_le_bytes());
        bytes[8..10].copy_from_slice(&0x1234u16.to_le_bytes());
        bytes[10..12].copy_from_slice(&0x0102u16.to_le_bytes());
        bytes
    }

    #[test]
    fn each_receiver_has_its_own_file() {
        for (product, name) in RECEIVERS {
            let want = std::format!("xone_dongle_{product:04x}.bin");
            assert_eq!(name.to_str(), Ok(want.as_str()));
            assert_eq!(file_name(product), Some(name));
        }
        // An Xbox One controller, and another MT76x2U adapter.
        assert_eq!(file_name(0x02ea), None);
        assert_eq!(file_name(0x7612), None);
        let counted = RECEIVERS.map(|(_, name)| counts_beacons(name));
        assert_eq!(counted, [true, false, false, false]);
    }

    #[test]
    fn every_list_of_receivers_is_the_same() {
        let main = include_str!("ruxone_main.rs");
        let ids: std::vec::Vec<_> = main
            .split("from_device_interface_number(0x045e, 0x")
            .skip(1)
            .map(|s| (&s[..4], &s[4..8]))
            .collect();
        let files: std::vec::Vec<_> = main
            .split("\"xone_dongle_")
            .skip(1)
            .map(|s| &s[..4])
            .collect();
        let want = RECEIVERS.map(|r| std::format!("{:04x}", r.0));
        // One device table for each kernel variant.
        assert_eq!(ids.len(), 2 * want.len());
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(*id, (want[i % want.len()].as_str(), ", 0)"));
        }
        assert_eq!(files, want);
        let shown = std::format!("\"{}\\n\"", want.join(" "));
        assert!(include_str!("ruxone_receiver.c").contains(&shown));
    }

    #[test]
    fn the_segments_of_all_four_images_fit() {
        for (ilm, dlm) in [
            (0xf010, 0x23ac), // 02fe
            (0xedb8, 0x23a0), // 02e6
            (0xfb3c, 0x23d4), // 02f9
            (0xffb8, 0x23fc), // 091e
        ] {
            let bytes = image(ilm, dlm);
            assert_eq!(Image::parse(&bytes).unwrap().chunks().count(), 6);
        }
    }

    #[test]
    fn parses_the_02fe_layout() {
        // Segment sizes of the 02fe image (61456 + 9132 bytes).
        let bytes = image(61456, 9132);
        let img = Image::parse(&bytes).unwrap();
        assert_eq!((img.ilm.len(), img.dlm.len()), (61456, 9132));
        assert_eq!((img.build_version, img.firmware_version), (0x1234, 0x0102));
        let chunks: std::vec::Vec<_> = img.chunks().collect();
        // ILM: 4 full chunks + 4752 bytes; DLM: one chunk.
        assert_eq!(chunks.len(), 6);
        assert_eq!(chunks[0].address, ILM_BASE);
        assert_eq!(chunks[1].address, ILM_BASE + CHUNK_SIZE as u32);
        assert_eq!(chunks[4].data.len(), 61456 - 4 * CHUNK_SIZE);
        assert_eq!(chunks[5].address, DLM_BASE);
        assert_eq!(chunks[5].data.len(), 9132);
        assert_eq!(chunks[5].padded_len(), 9132);
    }

    #[test]
    fn pads_to_words() {
        let bytes = image(5, 6);
        let img = Image::parse(&bytes).unwrap();
        let chunks: std::vec::Vec<_> = img.chunks().collect();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].padded_len(), 8);
        assert_eq!(chunks[1].padded_len(), 8);
    }

    #[test]
    fn refuses_bad_images() {
        assert_eq!(Image::parse(&[0; 31]).unwrap_err(), FwError::Truncated);
        assert_eq!(
            Image::parse(&image(0, 4)).unwrap_err(),
            FwError::EmptySegment
        );
        assert_eq!(
            Image::parse(&image(4, 0)).unwrap_err(),
            FwError::EmptySegment
        );
        let mut long = image(4, 4);
        long.push(0);
        assert_eq!(Image::parse(&long).unwrap_err(), FwError::LengthMismatch);
        let mut short = image(4, 4);
        short.pop();
        assert_eq!(Image::parse(&short).unwrap_err(), FwError::LengthMismatch);
        assert_eq!(
            Image::parse(&image(0x1_0001, 4)).unwrap_err(),
            FwError::DestinationOutOfRange
        );
        assert_eq!(
            Image::parse(&image(4, 0x3801)).unwrap_err(),
            FwError::DestinationOutOfRange
        );
        let mut huge = image(4, 4);
        huge[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Image::parse(&huge).unwrap_err(), FwError::LengthMismatch);
        assert_eq!(
            Image::parse(&std::vec![0u8; MAX_IMAGE_SIZE + 1]).unwrap_err(),
            FwError::Oversized
        );
    }
}
