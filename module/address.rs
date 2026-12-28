// SPDX-License-Identifier: GPL-2.0-or-later
//! Radio addresses chosen per receiver, as xone's `override_mac`.
//!
//! Some counterfeit receivers share one radio address, so two of them in
//! range disturb each other. The `radio_address` module parameter gives the
//! receiver on a USB port another one:
//!
//! ```text
//! radio_address=3-1.2=62:45:bd:xx:xx:xx,1-4=62:45:bd:xx:xx:xx
//! ```
//!
//! The address is set when the radio starts and lasts until the receiver is
//! released: nothing is written to its EFUSE. Addresses appear in no log
//! line; errors name the entry, not its address. Rules and messages follow
//! ruxone-us `crates/daemon/src/address.rs`. Pure `core` code, unit-tested
//! on the host.

use core::ffi::CStr;

use crate::auth::DIGEST_LEN;

/// SHA-256 of the radio addresses known to be shared by counterfeit
/// receivers (xone's `xone_counterfeit_macs`). Hashed so that the source
/// holds no literal address; this hides nothing from a determined reader.
const COUNTERFEIT: [[u8; DIGEST_LEN]; 1] = [[
    0x67, 0xe3, 0x26, 0x98, 0x68, 0xe1, 0x32, 0xb5, 0xbf, 0x3d, 0x88, 0x42, 0x26, 0xd7, 0xc7, 0x0b,
    0x37, 0x37, 0x39, 0x9d, 0x64, 0x6f, 0x10, 0x79, 0x45, 0xb9, 0x09, 0x85, 0x84, 0x31, 0xba, 0x78,
]];

/// Whether `digest` (SHA-256) is that of an address counterfeit receivers
/// are known to share.
pub(crate) fn is_counterfeit(digest: &[u8; DIGEST_LEN]) -> bool {
    COUNTERFEIT.contains(digest)
}

/// Why the parameter is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Problem {
    /// Not `PORT=ADDRESS`.
    Entry,
    /// Not a USB port such as `3-1.2`.
    Port,
    /// Not six hexadecimal byte pairs separated by colons.
    Address,
    /// A multicast or broadcast address.
    Multicast,
    /// Not `62:45:bX:...`.
    Prefix,
    /// The port is in an earlier entry.
    PortTwice,
    /// The address is in an earlier entry.
    AddressTwice,
}

impl Problem {
    /// For the receiver's status.
    pub(crate) const fn detail(self) -> &'static CStr {
        match self {
            Self::Entry => c"radio_address: an entry is not USB port=address",
            Self::Port => c"radio_address: not a USB port such as 3-1.2",
            Self::Address => c"radio_address: not an address such as 62:45:bd:xx:xx:xx",
            Self::Multicast => c"radio_address: a multicast or broadcast address",
            Self::Prefix => {
                c"radio_address: controllers only connect to addresses from 62:45:b0 to 62:45:bf"
            }
            Self::PortTwice => c"radio_address: the same USB port twice",
            Self::AddressTwice => c"radio_address: the same address twice",
        }
    }
}

/// The address that the parameter `text` sets for the receiver on USB port
/// `port`, if any. Every entry is checked; a problem comes with the number
/// of its entry, from 1.
pub(crate) fn for_port(text: &[u8], port: &[u8]) -> Result<Option<[u8; 6]>, (usize, Problem)> {
    let mut found = None;
    if text.is_empty() {
        return Ok(None);
    }
    for (i, entry) in text.split(|&b| b == b',').enumerate() {
        let at = |problem| (i + 1, problem);
        let (its_port, address) = parse(entry).map_err(at)?;
        // Earlier entries are well-formed.
        for earlier in text.split(|&b| b == b',').take(i) {
            let (p, a) = parse(earlier).map_err(at)?;
            if p == its_port {
                return Err(at(Problem::PortTwice));
            }
            if a == address {
                return Err(at(Problem::AddressTwice));
            }
        }
        if its_port == port {
            found = Some(address);
        }
    }
    Ok(found)
}

fn parse(entry: &[u8]) -> Result<(&[u8], [u8; 6]), Problem> {
    let equals = entry
        .iter()
        .position(|&b| b == b'=')
        .ok_or(Problem::Entry)?;
    let (port, address) = (&entry[..equals], &entry[equals + 1..]);
    if !is_port(port) {
        return Err(Problem::Port);
    }
    Ok((port, parse_address(address)?))
}

/// A USB device's name in sysfs: bus number, `-`, port numbers with dots.
fn is_port(text: &[u8]) -> bool {
    let Some(dash) = text.iter().position(|&b| b == b'-') else {
        return false;
    };
    // As the kernel writes them: no sign, no leading zero.
    let number = |digits: &[u8]| {
        (1..=3).contains(&digits.len())
            && digits[0] != b'0'
            && digits.iter().all(|b| b.is_ascii_digit())
    };
    number(&text[..dash]) && text[dash + 1..].split(|&b| b == b'.').all(number)
}

/// `62:45:bd:12:34:56` (either case). Controllers only accept a receiver
/// with a single device's address and the first bytes 62:45:bX.
fn parse_address(text: &[u8]) -> Result<[u8; 6], Problem> {
    let digit = |b: u8| char::from(b).to_digit(16).ok_or(Problem::Address);
    let mut address = [0u8; 6];
    if text.len() != 17 {
        return Err(Problem::Address);
    }
    for (byte, part) in address.iter_mut().zip(text.chunks(3)) {
        if part.get(2).is_some_and(|&b| b != b':') {
            return Err(Problem::Address);
        }
        // Two digits: at most 0xff.
        *byte = (digit(part[0])? << 4 | digit(part[1])?) as u8;
    }
    if address[0] & 1 != 0 {
        return Err(Problem::Multicast);
    }
    if address[..2] != [0x62, 0x45] || address[2] & 0xf0 != 0xb0 {
        return Err(Problem::Prefix);
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 6] = [0x62, 0x45, 0xbd, 1, 2, 3];

    #[test]
    fn sets_an_address_per_port() {
        let text = b"3-1.2=62:45:bd:01:02:03,1-4=62:45:BF:0a:0B:0c";
        assert_eq!(for_port(text, b"3-1.2"), Ok(Some(A)));
        assert_eq!(
            for_port(text, b"1-4"),
            Ok(Some([0x62, 0x45, 0xbf, 0x0a, 0x0b, 0x0c]))
        );
        assert_eq!(for_port(text, b"1-4.1"), Ok(None));
        assert_eq!(for_port(text, b"3-1"), Ok(None));
        assert_eq!(for_port(b"", b"3-1"), Ok(None));
    }

    #[test]
    fn refuses_bad_entries_whatever_the_port() {
        use Problem::*;
        let cases: [(&[u8], usize, Problem); 22] = [
            (b"3-1", 1, Entry),
            (b"62:45:bd:01:02:03", 1, Entry),
            (b"3-1=62:45:bd:01:02:03,", 2, Entry),
            (b"usb3=62:45:bd:01:02:03", 1, Port),
            (b"3=62:45:bd:01:02:03", 1, Port),
            (b"3-=62:45:bd:01:02:03", 1, Port),
            (b"-1=62:45:bd:01:02:03", 1, Port),
            (b"3-01=62:45:bd:01:02:03", 1, Port),
            (b"3-1:1.0=62:45:bd:01:02:03", 1, Port),
            (b"3-1..2=62:45:bd:01:02:03", 1, Port),
            (b"=62:45:bd:01:02:03", 1, Port),
            (b"3-1=", 1, Address),
            (b"3-1=62:45:bd:01:02", 1, Address),
            (b"3-1=62:45:bd:01:02:03:04", 1, Address),
            (b"3-1=62:45:bd:01:02:0g", 1, Address),
            (b"3-1=62-45-bd-01-02-03", 1, Address),
            (b"3-1=62:45:bd:01:02:+3", 1, Address),
            (b"3-1=63:45:bd:01:02:03", 1, Multicast),
            (b"3-1=ff:ff:ff:ff:ff:ff", 1, Multicast),
            (b"3-1=62:45:c4:01:02:03", 1, Prefix),
            (b"3-1=62:45:bd:01:02:03,3-1=62:45:bd:01:02:04", 2, PortTwice),
            (
                b"3-1=62:45:bd:01:02:03,3-2=62:45:b1:01:02:03,3-3=62:45:BD:01:02:03",
                3,
                AddressTwice,
            ),
        ];
        for (text, entry, problem) in cases {
            // Also for a receiver that no entry names.
            for port in [&b"3-1"[..], b"9-9"] {
                assert_eq!(
                    for_port(text, port),
                    Err((entry, problem)),
                    "{}",
                    std::string::String::from_utf8_lossy(text)
                );
            }
        }
    }

    #[test]
    fn counterfeit_addresses_are_known_by_their_digest() {
        // As in xone's list, hashed.
        let hex = "67e3269868e132b5bf3d884226d7c70b3737399d646f107945b909858431ba78";
        let digest: [u8; DIGEST_LEN] =
            core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
        assert!(is_counterfeit(&digest));
        assert!(!is_counterfeit(&[0; DIGEST_LEN]));
    }
}
