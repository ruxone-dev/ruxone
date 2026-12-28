// SPDX-License-Identifier: GPL-2.0-or-later
//! Host side of GIP controller authentication (GIP command 0x06).
//!
//! A port of xone's `auth/auth.c` auth2 path via ruxone-us `crates/auth`:
//! ECDH on NIST P-256, a SHA-256 transcript hash and a TLS 1.2-style PRF
//! over HMAC-SHA256. The host starts with a version 1 hello as xone and
//! Microsoft's Windows driver do; the controller answers as version 2
//! ("protocol upgrade") and the rest of the exchange is auth2. The RSA-based
//! version 1 path is not implemented.
//!
//! No I/O and no crypto of its own: the primitives come through [`Crypto`]
//! (the kernel's crypto library and KPP API in the module, a test
//! implementation on the host). [`AuthSession`] consumes complete AUTH
//! payloads (after GIP chunk reassembly) and returns the next AUTH payload
//! to send. Pure `core` code, unit-tested on the host.

/// Length of the link key installed in the receiver after authentication.
pub(crate) const KEY_LEN: usize = 16;
/// Largest AUTH payload the host sends (host public key, 82 bytes).
pub(crate) const MAX_HOST_MESSAGE: usize = 82;
/// An uncompressed P-256 public key without its tag: X || Y, big-endian.
pub(crate) const PUBKEY_LEN: usize = 64;
pub(crate) const DIGEST_LEN: usize = 32;
/// A P-256 private key, big-endian.
pub(crate) const PRIVATE_LEN: usize = 32;

const RANDOM_LEN: usize = 32;
const MASTER_LEN: usize = 48;
const TRAILER_LEN: usize = 8;
const HANDSHAKE_HEADER_LEN: usize = 6;
const DATA_HEADER_LEN: usize = 4;
const FULL_HEADER_LEN: usize = HANDSHAKE_HEADER_LEN + DATA_HEADER_LEN;

const CONTEXT_HANDSHAKE: u8 = 0x00;
const CONTEXT_CONTROL: u8 = 0x01;
const CONTROL_COMPLETE: u8 = 0x00;

const OPT_ACKNOWLEDGE: u8 = 0x01;
const OPT_REQUEST: u8 = 0x02;
const OPT_FROM_HOST: u8 = 0x40;
const OPT_FROM_CLIENT: u8 = 0x80;

/// Handshake commands (xone `gip_auth_command_handshake`).
pub(crate) mod command {
    pub(crate) const HOST_HELLO: u8 = 0x01;
    pub(crate) const CLIENT_HELLO: u8 = 0x02;
    pub(crate) const AUTH2_HOST_HELLO: u8 = 0x21;
    pub(crate) const AUTH2_CLIENT_HELLO: u8 = 0x22;
    pub(crate) const AUTH2_CLIENT_CERTIFICATE: u8 = 0x23;
    pub(crate) const AUTH2_CLIENT_PUBKEY: u8 = 0x24;
    pub(crate) const AUTH2_HOST_PUBKEY: u8 = 0x25;
    pub(crate) const AUTH2_HOST_FINISH: u8 = 0x26;
    pub(crate) const AUTH2_CLIENT_FINISH: u8 = 0x27;
    /// Command byte of an acknowledgement from the client.
    pub(crate) const ACKNOWLEDGE: u8 = 0x01;
}

/// Lengths of the client messages the host requests (xone structs).
pub(crate) const V1_CLIENT_HELLO_LEN: usize = RANDOM_LEN + 48;
pub(crate) const CLIENT_HELLO_LEN: usize = RANDOM_LEN + 108 + 32;
pub(crate) const CLIENT_CERTIFICATE_LEN: usize = 4 + 136 + 32 + 20 + 576;
pub(crate) const CLIENT_PUBKEY_LEN: usize = PUBKEY_LEN + 64;
pub(crate) const CLIENT_FINISH_LEN: usize = DIGEST_LEN + 32;

pub(crate) const LABEL_MASTER: &[u8] = b"Master Secret";
pub(crate) const LABEL_HOST_FINISHED: &[u8] = b"Host Finished";
pub(crate) const LABEL_DEVICE_FINISHED: &[u8] = b"Device Finished";
pub(crate) const LABEL_SESSION_KEY: &[u8] =
    b"EXPORTER DAWN data channel session key for controller";

/// The primitives authentication needs. One instance per exchange: it
/// holds the running transcript hash.
pub(crate) trait Crypto {
    /// Fill `out` with random bytes.
    fn random(&mut self, out: &mut [u8]);
    /// Start a new transcript.
    fn transcript_reset(&mut self);
    fn transcript_update(&mut self, data: &[u8]);
    /// The SHA-256 digest of the transcript so far; the transcript
    /// continues (xone exports and re-imports the hash state).
    fn transcript_digest(&mut self, out: &mut [u8; DIGEST_LEN]);
    /// SHA-256 of `data`.
    fn sha256(&mut self, data: &[u8], out: &mut [u8; DIGEST_LEN]);
    /// HMAC-SHA256 under `key` of the concatenation of `parts`.
    fn hmac_sha256(&mut self, key: &[u8], parts: [&[u8]; 3], out: &mut [u8; DIGEST_LEN]);
    /// ECDH on P-256 (xone `gip_auth_compute_ecdh`): our public key for
    /// `private` (a new random key if `None`) and SHA-256 of the X
    /// coordinate of the point shared with `peer`. Fails for a peer key
    /// that is not a valid point; returns a negative errno.
    fn ecdh(
        &mut self,
        private: Option<&[u8; PRIVATE_LEN]>,
        peer: &[u8; PUBKEY_LEN],
        public: &mut [u8; PUBKEY_LEN],
        secret: &mut [u8; DIGEST_LEN],
    ) -> Result<(), i32>;
}

/// Overwrite `bytes` with zeros in a way the compiler keeps.
pub(crate) fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusive reference to a `u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Compare without an early exit on the first difference.
pub(crate) fn equal_ct(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    core::hint::black_box(diff) == 0
}

/// xone `gip_auth_compute_prf`: TLS 1.2 P_SHA256 with seed = label || seed.
pub(crate) fn prf<C: Crypto>(c: &mut C, key: &[u8], label: &[u8], seed: &[u8], out: &mut [u8]) {
    let mut a = [0u8; DIGEST_LEN];
    let mut block = [0u8; DIGEST_LEN];
    c.hmac_sha256(key, [label, seed, &[]], &mut a);
    for chunk in out.chunks_mut(DIGEST_LEN) {
        c.hmac_sha256(key, [&a, label, seed], &mut block);
        chunk.copy_from_slice(&block[..chunk.len()]);
        let previous = a;
        c.hmac_sha256(key, [&previous, &[], &[]], &mut a);
        let mut previous = previous;
        wipe(&mut previous);
    }
    wipe(&mut a);
    wipe(&mut block);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AuthError {
    /// Shorter than its header or than the message it claims to be.
    Truncated,
    /// The client set the error byte in its handshake header.
    ClientError(u8),
    /// The client acknowledged with a command other than 0x01 (xone:
    /// "handshake failed").
    Rejected(u8),
    /// The `test_auth_fail` option.
    TestOption,
    /// A message the session did not ask for, or one after completion.
    Unexpected(u8),
    /// The client answered as version 1 (RSA); not implemented.
    UnsupportedVersion1,
    /// The ECDH step failed (for example: the client's public key is not a
    /// valid P-256 point); the errno from the crypto API.
    Ecdh(i32),
    /// The client's Finished value does not match the transcript.
    TranscriptMismatch,
}

/// One AUTH payload for the host to send.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HostMessage {
    bytes: [u8; MAX_HOST_MESSAGE],
    len: usize,
    ack: bool,
}

impl HostMessage {
    /// The control message "complete" (xone `gip_auth_send_complete`).
    pub(crate) fn complete() -> Self {
        let mut bytes = [0; MAX_HOST_MESSAGE];
        bytes[..2].copy_from_slice(&[CONTEXT_CONTROL, CONTROL_COMPLETE]);
        Self {
            bytes,
            len: 2,
            ack: false,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Whether the GIP header carries the acknowledge option (xone: every
    /// handshake message yes, the final control message no).
    pub(crate) fn wants_ack(&self) -> bool {
        self.ack
    }

    #[cfg(test)]
    /// The handshake command, or `None` for the control message.
    pub(crate) fn command(&self) -> Option<u8> {
        (self.bytes[0] == CONTEXT_HANDSHAKE).then_some(self.bytes[3])
    }
}

/// The 16-byte link key, wiped on drop. Never logged.
pub(crate) struct SessionKey([u8; KEY_LEN]);

impl SessionKey {
    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl core::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionKey(..)")
    }
}

/// What to do after a client message.
#[derive(Debug)]
pub(crate) enum Step {
    /// Send this AUTH payload.
    Send(HostMessage),
    /// The handshake succeeded: send `message` (the control "complete"),
    /// then install `key` for the client (xone order).
    Complete {
        message: HostMessage,
        key: SessionKey,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    /// A host handshake message was sent; waiting for the client's ack.
    AwaitAck(u8),
    /// A client message was requested.
    AwaitData(u8),
    Done,
    Failed,
}

/// One authentication exchange with one controller. Secrets are wiped on
/// drop.
pub(crate) struct AuthSession {
    state: State,
    random_host: [u8; RANDOM_LEN],
    random_client: [u8; RANDOM_LEN],
    master: [u8; MASTER_LEN],
    have_master: bool,
}

impl Drop for AuthSession {
    fn drop(&mut self) {
        wipe(&mut self.master);
        wipe(&mut self.random_host);
        wipe(&mut self.random_client);
    }
}

impl AuthSession {
    /// Start as xone does: a version 1 host hello with a fresh random.
    pub(crate) fn start<C: Crypto>(c: &mut C) -> (Self, HostMessage) {
        let mut session = Self {
            state: State::Failed,
            random_host: [0; RANDOM_LEN],
            random_client: [0; RANDOM_LEN],
            master: [0; MASTER_LEN],
            have_master: false,
        };
        c.transcript_reset();
        c.random(&mut session.random_host);
        // xone gip_auth_pkt_host_hello: random, 4 + 4 unknown bytes (zero).
        let mut body = [0u8; RANDOM_LEN + 8];
        body[..RANDOM_LEN].copy_from_slice(&session.random_host);
        let message = session.send(c, command::HOST_HELLO, &body);
        (session, message)
    }

    #[cfg(test)]
    pub(crate) fn is_complete(&self) -> bool {
        self.state == State::Done
    }

    /// Feed one complete AUTH payload from the client.
    pub(crate) fn receive<C: Crypto>(&mut self, c: &mut C, data: &[u8]) -> Result<Step, AuthError> {
        if self.state == State::Done {
            // A stray message after success does not undo it.
            return Err(AuthError::Unexpected(data.get(3).copied().unwrap_or(0)));
        }
        let result = self.receive_inner(c, data);
        if result.is_err() {
            self.state = State::Failed;
        }
        result
    }

    fn receive_inner<C: Crypto>(&mut self, c: &mut C, data: &[u8]) -> Result<Step, AuthError> {
        let header = data
            .get(..HANDSHAKE_HEADER_LEN)
            .ok_or(AuthError::Truncated)?;
        let (options, error, handshake_command) = (header[1], header[2], header[3]);
        if error != 0 {
            return Err(AuthError::ClientError(error));
        }
        if options & OPT_ACKNOWLEDGE != 0 {
            if handshake_command != command::ACKNOWLEDGE {
                return Err(AuthError::Rejected(handshake_command));
            }
            return self.acknowledged(c);
        }
        if data.len() < FULL_HEADER_LEN {
            return Err(AuthError::Truncated);
        }
        let data_command = data[HANDSHAKE_HEADER_LEN];
        if handshake_command != data_command {
            // xone: "client uses auth v2": reset the transcript and restart
            // with the auth2 hello. Only valid as the answer to our v1 hello.
            if self.state != State::AwaitData(command::CLIENT_HELLO) {
                return Err(AuthError::Unexpected(data_command));
            }
            c.transcript_reset();
            c.random(&mut self.random_host);
            let mut body = [0u8; RANDOM_LEN + 4];
            body[..RANDOM_LEN].copy_from_slice(&self.random_host);
            return Ok(Step::Send(self.send(c, command::AUTH2_HOST_HELLO, &body)));
        }
        if self.state != State::AwaitData(data_command) {
            return Err(AuthError::Unexpected(data_command));
        }
        let payload = &data[FULL_HEADER_LEN..];
        // Transcript input of a received message: from the data header to
        // the end (xone gip_auth_process_pkt_data).
        let hashed = &data[HANDSHAKE_HEADER_LEN..];
        match data_command {
            command::AUTH2_CLIENT_HELLO => {
                let random = payload
                    .get(..RANDOM_LEN)
                    .filter(|_| payload.len() >= CLIENT_HELLO_LEN)
                    .ok_or(AuthError::Truncated)?;
                self.random_client.copy_from_slice(random);
                c.transcript_update(hashed);
                Ok(Step::Send(self.request(
                    command::AUTH2_CLIENT_CERTIFICATE,
                    CLIENT_CERTIFICATE_LEN,
                )))
            }
            command::AUTH2_CLIENT_CERTIFICATE => {
                if payload.len() < CLIENT_CERTIFICATE_LEN {
                    return Err(AuthError::Truncated);
                }
                c.transcript_update(hashed);
                Ok(Step::Send(
                    self.request(command::AUTH2_CLIENT_PUBKEY, CLIENT_PUBKEY_LEN),
                ))
            }
            command::AUTH2_CLIENT_PUBKEY => {
                if payload.len() < CLIENT_PUBKEY_LEN {
                    return Err(AuthError::Truncated);
                }
                let mut client = [0u8; PUBKEY_LEN];
                client.copy_from_slice(&payload[..PUBKEY_LEN]);
                let mut public = [0u8; PUBKEY_LEN];
                let mut secret = [0u8; DIGEST_LEN];
                // The client's message enters the transcript before ours
                // (xone hashes it before its ECDH work sends the host key).
                c.transcript_update(hashed);
                let result = c.ecdh(None, &client, &mut public, &mut secret);
                if let Err(e) = result {
                    wipe(&mut secret);
                    return Err(AuthError::Ecdh(e));
                }
                let mut seed = [0u8; RANDOM_LEN * 2];
                seed[..RANDOM_LEN].copy_from_slice(&self.random_host);
                seed[RANDOM_LEN..].copy_from_slice(&self.random_client);
                prf(c, &secret, LABEL_MASTER, &seed, &mut self.master);
                wipe(&mut secret);
                wipe(&mut seed);
                self.have_master = true;
                Ok(Step::Send(self.send(
                    c,
                    command::AUTH2_HOST_PUBKEY,
                    &public,
                )))
            }
            command::AUTH2_CLIENT_FINISH => {
                let finished = payload
                    .get(..DIGEST_LEN)
                    .filter(|_| payload.len() >= CLIENT_FINISH_LEN)
                    .ok_or(AuthError::Truncated)?;
                // xone verifies against the transcript before this message.
                let mut expected = self.finished(c, LABEL_DEVICE_FINISHED);
                let ok = equal_ct(&expected, finished);
                wipe(&mut expected);
                if !ok {
                    return Err(AuthError::TranscriptMismatch);
                }
                c.transcript_update(hashed);
                let mut seed = [0u8; RANDOM_LEN * 2];
                seed[..RANDOM_LEN].copy_from_slice(&self.random_host);
                seed[RANDOM_LEN..].copy_from_slice(&self.random_client);
                let mut key = SessionKey([0; KEY_LEN]);
                prf(c, &self.master, LABEL_SESSION_KEY, &seed, &mut key.0);
                wipe(&mut seed);
                wipe(&mut self.master);
                self.state = State::Done;
                Ok(Step::Complete {
                    message: HostMessage::complete(),
                    key,
                })
            }
            // The client answered our v1 hello as v1 (RSA path).
            command::CLIENT_HELLO => Err(AuthError::UnsupportedVersion1),
            other => Err(AuthError::Unexpected(other)),
        }
    }

    /// The client acknowledged our last handshake message (xone
    /// gip_auth_handle_pkt_acknowledge).
    fn acknowledged<C: Crypto>(&mut self, c: &mut C) -> Result<Step, AuthError> {
        let State::AwaitAck(last) = self.state else {
            return Err(AuthError::Unexpected(command::ACKNOWLEDGE));
        };
        Ok(Step::Send(match last {
            command::HOST_HELLO => self.request(command::CLIENT_HELLO, V1_CLIENT_HELLO_LEN),
            command::AUTH2_HOST_HELLO => {
                self.request(command::AUTH2_CLIENT_HELLO, CLIENT_HELLO_LEN)
            }
            command::AUTH2_HOST_PUBKEY if self.have_master => {
                let mut finished = self.finished(c, LABEL_HOST_FINISHED);
                let message = self.send(c, command::AUTH2_HOST_FINISH, &finished);
                wipe(&mut finished);
                message
            }
            command::AUTH2_HOST_FINISH => {
                self.request(command::AUTH2_CLIENT_FINISH, CLIENT_FINISH_LEN)
            }
            other => return Err(AuthError::Unexpected(other)),
        }))
    }

    /// PRF over the transcript so far.
    fn finished<C: Crypto>(&self, c: &mut C, label: &[u8]) -> [u8; DIGEST_LEN] {
        let mut hash = [0u8; DIGEST_LEN];
        c.transcript_digest(&mut hash);
        let mut out = [0u8; DIGEST_LEN];
        prf(c, &self.master, label, &hash, &mut out);
        out
    }

    /// A host handshake message (xone gip_auth_send_pkt): full header,
    /// body, 8-byte zero trailer; data header and body enter the transcript.
    fn send<C: Crypto>(&mut self, c: &mut C, cmd: u8, body: &[u8]) -> HostMessage {
        let data_len = DATA_HEADER_LEN + body.len();
        let len = HANDSHAKE_HEADER_LEN + data_len + TRAILER_LEN;
        let mut message = HostMessage {
            bytes: [0; MAX_HOST_MESSAGE],
            len,
            ack: true,
        };
        let b = &mut message.bytes;
        b[0] = CONTEXT_HANDSHAKE;
        b[1] = OPT_ACKNOWLEDGE | OPT_FROM_HOST;
        b[2] = 0;
        b[3] = cmd;
        // Bodies are at most 64 bytes.
        b[4..6].copy_from_slice(&(data_len as u16).to_be_bytes());
        b[6] = cmd;
        b[7] = if cmd >= command::AUTH2_HOST_HELLO {
            2
        } else {
            1
        };
        b[8..10].copy_from_slice(&(body.len() as u16).to_be_bytes());
        b[FULL_HEADER_LEN..FULL_HEADER_LEN + body.len()].copy_from_slice(body);
        c.transcript_update(&b[HANDSHAKE_HEADER_LEN..HANDSHAKE_HEADER_LEN + data_len]);
        self.state = State::AwaitAck(cmd);
        message
    }

    /// A host request for a client message (xone gip_auth_request_pkt).
    fn request(&mut self, cmd: u8, len: usize) -> HostMessage {
        let mut message = HostMessage {
            bytes: [0; MAX_HOST_MESSAGE],
            len: HANDSHAKE_HEADER_LEN + TRAILER_LEN,
            ack: true,
        };
        let b = &mut message.bytes;
        b[0] = CONTEXT_HANDSHAKE;
        b[1] = OPT_REQUEST | OPT_FROM_HOST;
        b[3] = cmd;
        // The longest request (certificate) is 772 bytes.
        b[4..6].copy_from_slice(&((len + DATA_HEADER_LEN) as u16).to_be_bytes());
        self.state = State::AwaitData(cmd);
        message
    }
}

/// The controller's side of the exchange, written from the xone host logic
/// (as ruxone-us `crates/auth` `testing::FakeController`). For the
/// module's loopback self-test and the host tests only: it holds a fixed
/// private key and answers whatever the host asks.
pub(crate) struct SimulatedClient {
    private: [u8; PRIVATE_LEN],
    public: [u8; PUBKEY_LEN],
    random_client: [u8; RANDOM_LEN],
    random_host: [u8; RANDOM_LEN],
    master: [u8; MASTER_LEN],
    complete: bool,
}

/// Largest message the simulated client sends (certificate).
pub(crate) const MAX_CLIENT_MESSAGE: usize = FULL_HEADER_LEN + CLIENT_CERTIFICATE_LEN;

impl Drop for SimulatedClient {
    fn drop(&mut self) {
        wipe(&mut self.private);
        wipe(&mut self.master);
    }
}

impl SimulatedClient {
    /// A client with this private key and random. `c` is the client's own
    /// crypto instance (its transcript is separate from the host's).
    pub(crate) fn new<C: Crypto>(
        c: &mut C,
        private: &[u8; PRIVATE_LEN],
        random_client: &[u8; RANDOM_LEN],
    ) -> Result<Self, i32> {
        let mut public = [0u8; PUBKEY_LEN];
        let mut unused = [0u8; DIGEST_LEN];
        // The public key comes with a shared secret; any valid peer does.
        c.ecdh(Some(private), &kat::GENERATOR, &mut public, &mut unused)?;
        wipe(&mut unused);
        c.transcript_reset();
        Ok(Self {
            private: *private,
            public,
            random_client: *random_client,
            random_host: [0; RANDOM_LEN],
            master: [0; MASTER_LEN],
            complete: false,
        })
    }

    /// The host sent the control "complete".
    pub(crate) fn is_complete(&self) -> bool {
        self.complete
    }

    /// The link key this client derives (after the host's public key).
    pub(crate) fn session_key<C: Crypto>(&self, c: &mut C) -> SessionKey {
        let mut seed = [0u8; RANDOM_LEN * 2];
        seed[..RANDOM_LEN].copy_from_slice(&self.random_host);
        seed[RANDOM_LEN..].copy_from_slice(&self.random_client);
        let mut key = SessionKey([0; KEY_LEN]);
        prf(c, &self.master, LABEL_SESSION_KEY, &seed, &mut key.0);
        key
    }

    fn data<C: Crypto>(
        c: &mut C,
        hs: u8,
        data: u8,
        body: &[u8],
        out: &mut [u8; MAX_CLIENT_MESSAGE],
    ) -> usize {
        let len = FULL_HEADER_LEN + body.len();
        out[..4].copy_from_slice(&[CONTEXT_HANDSHAKE, OPT_FROM_CLIENT | OPT_REQUEST, 0, hs]);
        // Bodies are at most CLIENT_CERTIFICATE_LEN bytes.
        out[4..6].copy_from_slice(&((body.len() + DATA_HEADER_LEN) as u16).to_be_bytes());
        out[6..8].copy_from_slice(&[data, 2]);
        out[8..10].copy_from_slice(&(body.len() as u16).to_be_bytes());
        out[FULL_HEADER_LEN..len].copy_from_slice(body);
        if hs == data {
            c.transcript_update(&out[HANDSHAKE_HEADER_LEN..len]);
        }
        len
    }

    fn finished<C: Crypto>(&self, c: &mut C, label: &[u8]) -> [u8; DIGEST_LEN] {
        let mut hash = [0u8; DIGEST_LEN];
        c.transcript_digest(&mut hash);
        let mut out = [0u8; DIGEST_LEN];
        prf(c, &self.master, label, &hash, &mut out);
        out
    }

    fn host_data<C: Crypto>(c: &mut C, m: &[u8]) -> Result<(), AuthError> {
        let data_len = usize::from(u16::from_be_bytes([m[4], m[5]]));
        let end = HANDSHAKE_HEADER_LEN + data_len;
        c.transcript_update(
            m.get(HANDSHAKE_HEADER_LEN..end)
                .ok_or(AuthError::Truncated)?,
        );
        Ok(())
    }

    /// Answer one host AUTH payload: an acknowledgement for host data, the
    /// requested message for a request, nothing (`Ok(0)`) for the control
    /// message. Returns the length written to `out`. Fails if the host's
    /// Finished value is wrong.
    pub(crate) fn respond<C: Crypto>(
        &mut self,
        c: &mut C,
        host: &[u8],
        out: &mut [u8; MAX_CLIENT_MESSAGE],
    ) -> Result<usize, AuthError> {
        let first = *host.first().ok_or(AuthError::Truncated)?;
        if first == CONTEXT_CONTROL {
            self.complete = true;
            return Ok(0);
        }
        if host.len() < HANDSHAKE_HEADER_LEN {
            return Err(AuthError::Truncated);
        }
        let cmd = host[3];
        if host[1] & OPT_REQUEST != 0 {
            let mut body = [0u8; CLIENT_CERTIFICATE_LEN];
            return Ok(match cmd {
                command::CLIENT_HELLO => {
                    // Answer the v1 hello as v2 (handshake 0x22, data 0x02).
                    Self::data(
                        c,
                        command::AUTH2_CLIENT_HELLO,
                        command::CLIENT_HELLO,
                        &body[..V1_CLIENT_HELLO_LEN],
                        out,
                    )
                }
                command::AUTH2_CLIENT_HELLO => {
                    body[..RANDOM_LEN].copy_from_slice(&self.random_client);
                    Self::data(c, cmd, cmd, &body[..CLIENT_HELLO_LEN], out)
                }
                command::AUTH2_CLIENT_CERTIFICATE => {
                    body.fill(0x5a);
                    Self::data(c, cmd, cmd, &body, out)
                }
                command::AUTH2_CLIENT_PUBKEY => {
                    body[..PUBKEY_LEN].copy_from_slice(&self.public);
                    Self::data(c, cmd, cmd, &body[..CLIENT_PUBKEY_LEN], out)
                }
                command::AUTH2_CLIENT_FINISH => {
                    let finished = self.finished(c, LABEL_DEVICE_FINISHED);
                    body[..DIGEST_LEN].copy_from_slice(&finished);
                    Self::data(c, cmd, cmd, &body[..CLIENT_FINISH_LEN], out)
                }
                other => return Err(AuthError::Unexpected(other)),
            });
        }
        match cmd {
            command::HOST_HELLO => {}
            command::AUTH2_HOST_HELLO => {
                c.transcript_reset();
                let random = host
                    .get(FULL_HEADER_LEN..FULL_HEADER_LEN + RANDOM_LEN)
                    .ok_or(AuthError::Truncated)?;
                self.random_host.copy_from_slice(random);
                Self::host_data(c, host)?;
            }
            command::AUTH2_HOST_PUBKEY => {
                let mut peer = [0u8; PUBKEY_LEN];
                peer.copy_from_slice(
                    host.get(FULL_HEADER_LEN..FULL_HEADER_LEN + PUBKEY_LEN)
                        .ok_or(AuthError::Truncated)?,
                );
                let mut public = [0u8; PUBKEY_LEN];
                let mut secret = [0u8; DIGEST_LEN];
                c.ecdh(Some(&self.private), &peer, &mut public, &mut secret)
                    .map_err(AuthError::Ecdh)?;
                let mut seed = [0u8; RANDOM_LEN * 2];
                seed[..RANDOM_LEN].copy_from_slice(&self.random_host);
                seed[RANDOM_LEN..].copy_from_slice(&self.random_client);
                prf(c, &secret, LABEL_MASTER, &seed, &mut self.master);
                wipe(&mut secret);
                Self::host_data(c, host)?;
            }
            command::AUTH2_HOST_FINISH => {
                let got = host
                    .get(FULL_HEADER_LEN..FULL_HEADER_LEN + DIGEST_LEN)
                    .ok_or(AuthError::Truncated)?;
                let expected = self.finished(c, LABEL_HOST_FINISHED);
                if !equal_ct(&expected, got) {
                    return Err(AuthError::TranscriptMismatch);
                }
                Self::host_data(c, host)?;
            }
            other => return Err(AuthError::Unexpected(other)),
        }
        out[..6].copy_from_slice(&[
            CONTEXT_HANDSHAKE,
            OPT_FROM_CLIENT | OPT_ACKNOWLEDGE,
            0,
            command::ACKNOWLEDGE,
            0,
            0,
        ]);
        Ok(6)
    }
}

/// Known-answer tests of the crypto path. The values come from ruxone-us
/// `crates/auth` (checked there against an independent Python
/// implementation written from xone's C) and published test vectors; the
/// module runs them at every start of a receiver with the kernel's crypto.
pub(crate) mod kat {
    use super::*;

    /// The P-256 base point, X || Y.
    pub(crate) const GENERATOR: [u8; PUBKEY_LEN] = [
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c,
        0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
        0x37, 0xbf, 0x51, 0xf5,
    ];

    const SHA256_ABC: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];

    /// Published TLS 1.2 PRF (SHA-256) vector: secret, seed, first 32 of
    /// the 100 output bytes and the last 4.
    const TLS_SECRET: [u8; 16] = [
        0x9b, 0xbe, 0x43, 0x6b, 0xa9, 0x40, 0xf0, 0x17, 0xb1, 0x76, 0x52, 0x84, 0x9a, 0x71, 0xdb,
        0x35,
    ];
    const TLS_SEED: [u8; 16] = [
        0xa0, 0xba, 0x9f, 0x93, 0x6c, 0xda, 0x31, 0x18, 0x27, 0xa6, 0xf7, 0x96, 0xff, 0xd5, 0x19,
        0x8c,
    ];
    const TLS_OUT_HEAD: [u8; 32] = [
        0xe3, 0xf2, 0x29, 0xba, 0x72, 0x7b, 0xe1, 0x7b, 0x8d, 0x12, 0x26, 0x20, 0x55, 0x7c, 0xd4,
        0x53, 0xc2, 0xaa, 0xb2, 0x1d, 0x07, 0xc3, 0xd4, 0x95, 0x32, 0x9b, 0x52, 0xd4, 0xe6, 0x1e,
        0xdb, 0x5a,
    ];
    const TLS_OUT_TAIL: [u8; 4] = [0x87, 0x34, 0x7b, 0x66];

    /// Host inputs of the exchange: the two host randoms and the ECDH
    /// private key that ruxone-us's deterministic test generator yields.
    const HOST_RANDOM_V1: [u8; 32] = [
        0xae, 0x76, 0x2a, 0x55, 0xab, 0x5f, 0x86, 0x3f, 0xc3, 0x49, 0x4e, 0x94, 0xf4, 0xdc, 0x53,
        0x53, 0x90, 0xc5, 0xec, 0x2c, 0x78, 0x9b, 0x5f, 0x81, 0x1b, 0x78, 0x00, 0x8f, 0xb4, 0x01,
        0x64, 0x8d,
    ];
    const HOST_RANDOM_V2: [u8; 32] = [
        0x2b, 0x1e, 0x55, 0x15, 0x72, 0x67, 0xa0, 0x67, 0xd7, 0x5e, 0x53, 0xba, 0x69, 0xb6, 0xbe,
        0x18, 0xaa, 0xad, 0x7e, 0xcd, 0x74, 0x4a, 0xac, 0x03, 0x71, 0x7a, 0x18, 0x5a, 0x88, 0x4b,
        0x0e, 0xa7,
    ];
    const HOST_PRIVATE: [u8; 32] = [
        0xc5, 0xf6, 0x76, 0x2e, 0xb3, 0x39, 0x36, 0x12, 0x68, 0x0a, 0x9f, 0x1f, 0x5b, 0x4a, 0x20,
        0x6d, 0x7c, 0xae, 0xd7, 0xf3, 0xa4, 0xa1, 0x54, 0x9b, 0x20, 0x1e, 0x54, 0x86, 0x89, 0x8b,
        0x3d, 0xf0,
    ];
    /// Client inputs: a fixed public key and random 0x80..0x9f.
    const CLIENT_PUBLIC: [u8; 64] = [
        0xbd, 0x7c, 0x73, 0xb8, 0x8b, 0x2e, 0x9b, 0x4c, 0xed, 0xa6, 0x20, 0x22, 0xb2, 0xda, 0x8b,
        0xe1, 0x31, 0x93, 0xa5, 0xb5, 0x6e, 0xdc, 0x26, 0xe7, 0xdf, 0x78, 0x42, 0xe2, 0x4c, 0xd0,
        0xb5, 0xeb, 0x06, 0x05, 0xad, 0xa7, 0xbd, 0xa8, 0x3a, 0xc6, 0xa2, 0xb8, 0x0d, 0x7e, 0x31,
        0x40, 0x40, 0xfa, 0x47, 0xff, 0x16, 0xb8, 0x3b, 0xac, 0x85, 0xce, 0xdb, 0x01, 0x44, 0x51,
        0xbb, 0x7c, 0xe7, 0x1a,
    ];
    /// Expected: host public key, SHA-256 of the shared X, host Finished,
    /// the client's Finished the host must accept, and the session key.
    const HOST_PUBLIC: [u8; 64] = [
        0xd5, 0xf8, 0xb8, 0x53, 0xab, 0xc4, 0xb2, 0x3c, 0xdf, 0xef, 0x8c, 0xd0, 0xc2, 0x6b, 0x3f,
        0x30, 0xa9, 0x7b, 0x66, 0x9c, 0xca, 0xe8, 0x85, 0x6b, 0x59, 0x8f, 0x20, 0x94, 0x63, 0xd9,
        0x39, 0xcf, 0x66, 0x5d, 0x7b, 0x33, 0xc1, 0x62, 0x12, 0xad, 0x98, 0x0c, 0xcc, 0x02, 0xc0,
        0x0a, 0x6a, 0x76, 0xb6, 0xef, 0x90, 0x36, 0xa3, 0x1d, 0xdd, 0xa4, 0x68, 0x8d, 0x2a, 0xb6,
        0x5f, 0x8a, 0x97, 0x43,
    ];
    const SHARED_DIGEST: [u8; 32] = [
        0xdc, 0x1e, 0x5b, 0x92, 0x21, 0x21, 0x2b, 0x9b, 0xa5, 0xb9, 0xc2, 0xec, 0x87, 0xc7, 0x4a,
        0x92, 0x7a, 0x3e, 0xfa, 0x95, 0x75, 0xab, 0x53, 0xc0, 0xfc, 0x31, 0x18, 0x8d, 0xcb, 0xa5,
        0x97, 0x2e,
    ];
    const HOST_FINISHED: [u8; 32] = [
        0x4a, 0x62, 0x8a, 0x69, 0x0f, 0xb0, 0x8a, 0x11, 0x81, 0xcf, 0x89, 0x92, 0xa2, 0xf4, 0xbb,
        0xae, 0x43, 0x57, 0x10, 0x48, 0xc4, 0x6d, 0x89, 0x2a, 0x5d, 0xae, 0xc8, 0x3e, 0x1c, 0x06,
        0x79, 0x63,
    ];
    const DEVICE_FINISHED: [u8; 32] = [
        0x04, 0xdf, 0x73, 0x4f, 0xc8, 0x3e, 0x0b, 0x64, 0x43, 0x68, 0x94, 0x77, 0x3c, 0x9b, 0x54,
        0x99, 0x08, 0x0c, 0x80, 0xb0, 0x3f, 0x08, 0xeb, 0x9c, 0x60, 0xb3, 0x85, 0x80, 0x12, 0x92,
        0x02, 0x07,
    ];
    const SESSION_KEY: [u8; 16] = [
        0xd4, 0x16, 0x3b, 0xd6, 0xe9, 0x1c, 0x69, 0x88, 0x02, 0x52, 0x93, 0x29, 0x47, 0x85, 0xf1,
        0x62,
    ];

    /// The primitives: SHA-256, HMAC-SHA256 through the PRF, ECDH with the
    /// fixed host key. Returns the first check that failed.
    pub(crate) fn primitives<C: Crypto>(c: &mut C) -> Result<(), &'static str> {
        let mut digest = [0u8; DIGEST_LEN];
        c.sha256(b"abc", &mut digest);
        if digest != SHA256_ABC {
            return Err("SHA-256");
        }
        let mut out = [0u8; 100];
        prf(c, &TLS_SECRET, b"test label", &TLS_SEED, &mut out);
        if out[..32] != TLS_OUT_HEAD || out[96..] != TLS_OUT_TAIL {
            return Err("HMAC-SHA256 PRF");
        }
        c.transcript_reset();
        c.transcript_update(b"a");
        c.transcript_update(b"bc");
        c.transcript_digest(&mut digest);
        if digest != SHA256_ABC {
            return Err("transcript digest");
        }
        // The digest does not end the transcript.
        c.transcript_update(b"");
        c.transcript_digest(&mut digest);
        if digest != SHA256_ABC {
            return Err("transcript continues");
        }
        let mut public = [0u8; PUBKEY_LEN];
        if c.ecdh(
            Some(&HOST_PRIVATE),
            &CLIENT_PUBLIC,
            &mut public,
            &mut digest,
        )
        .is_err()
        {
            return Err("ECDH failed");
        }
        if public != HOST_PUBLIC {
            return Err("ECDH public key");
        }
        if digest != SHARED_DIGEST {
            return Err("ECDH shared secret");
        }
        let mut bad = CLIENT_PUBLIC;
        bad[63] ^= 1;
        if c.ecdh(None, &bad, &mut public, &mut digest).is_ok() {
            return Err("ECDH accepted a point not on the curve");
        }
        wipe(&mut digest);
        Ok(())
    }

    /// `C` with the fixed host randoms and private key.
    struct Fixed<'a, C> {
        inner: &'a mut C,
        randoms: usize,
    }

    impl<C: Crypto> Crypto for Fixed<'_, C> {
        fn random(&mut self, out: &mut [u8]) {
            let r = if self.randoms == 0 {
                &HOST_RANDOM_V1
            } else {
                &HOST_RANDOM_V2
            };
            self.randoms += 1;
            let n = out.len().min(r.len());
            out[..n].copy_from_slice(&r[..n]);
        }
        fn transcript_reset(&mut self) {
            self.inner.transcript_reset();
        }
        fn transcript_update(&mut self, data: &[u8]) {
            self.inner.transcript_update(data);
        }
        fn transcript_digest(&mut self, out: &mut [u8; DIGEST_LEN]) {
            self.inner.transcript_digest(out);
        }
        fn sha256(&mut self, data: &[u8], out: &mut [u8; DIGEST_LEN]) {
            self.inner.sha256(data, out);
        }
        fn hmac_sha256(&mut self, key: &[u8], parts: [&[u8]; 3], out: &mut [u8; DIGEST_LEN]) {
            self.inner.hmac_sha256(key, parts, out);
        }
        fn ecdh(
            &mut self,
            _private: Option<&[u8; PRIVATE_LEN]>,
            peer: &[u8; PUBKEY_LEN],
            public: &mut [u8; PUBKEY_LEN],
            secret: &mut [u8; DIGEST_LEN],
        ) -> Result<(), i32> {
            self.inner.ecdh(Some(&HOST_PRIVATE), peer, public, secret)
        }
    }

    /// A client message: handshake header, data header (version 2), body.
    fn message(hs: u8, data: u8, body: &[u8], out: &mut [u8; MAX_CLIENT_MESSAGE]) -> usize {
        let len = FULL_HEADER_LEN + body.len();
        out[..4].copy_from_slice(&[0x00, 0xc2, 0x00, hs]);
        out[4..6].copy_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        out[6..8].copy_from_slice(&[data, 2]);
        out[8..10].copy_from_slice(&(body.len() as u16).to_be_bytes());
        out[FULL_HEADER_LEN..len].copy_from_slice(body);
        len
    }

    fn sent(step: Result<Step, AuthError>) -> Result<HostMessage, &'static str> {
        match step {
            Ok(Step::Send(m)) => Ok(m),
            Ok(Step::Complete { .. }) => Err("exchange completed early"),
            Err(_) => Err("exchange failed"),
        }
    }

    /// The whole host side of the exchange through [`AuthSession`] with the
    /// fixed inputs: host public key, host Finished, acceptance of the
    /// reference client Finished and the session key, byte for byte.
    pub(crate) fn exchange<C: Crypto>(inner: &mut C) -> Result<(), &'static str> {
        let c = &mut Fixed { inner, randoms: 0 };
        let ack = [0x00, 0xc1, 0x00, 0x01, 0x00, 0x00];
        let mut m = [0u8; MAX_CLIENT_MESSAGE];
        let mut body = [0u8; CLIENT_CERTIFICATE_LEN];
        let (mut host, hello) = AuthSession::start(c);
        if hello.as_bytes()[10..42] != HOST_RANDOM_V1 {
            return Err("host hello");
        }
        sent(host.receive(c, &ack))?;
        let n = message(0x22, 0x02, &body[..V1_CLIENT_HELLO_LEN], &mut m);
        sent(host.receive(c, &m[..n]))?;
        sent(host.receive(c, &ack))?;
        for (b, i) in body[..RANDOM_LEN].iter_mut().zip(0x80u8..) {
            *b = i;
        }
        let n = message(0x22, 0x22, &body[..CLIENT_HELLO_LEN], &mut m);
        sent(host.receive(c, &m[..n]))?;
        body.fill(0x5a);
        let n = message(0x23, 0x23, &body, &mut m);
        sent(host.receive(c, &m[..n]))?;
        body.fill(0);
        body[..PUBKEY_LEN].copy_from_slice(&CLIENT_PUBLIC);
        let n = message(0x24, 0x24, &body[..CLIENT_PUBKEY_LEN], &mut m);
        let public = sent(host.receive(c, &m[..n]))?;
        if public.as_bytes()[10..74] != HOST_PUBLIC {
            return Err("host public key in the exchange");
        }
        let finished = sent(host.receive(c, &ack))?;
        if finished.as_bytes()[10..42] != HOST_FINISHED {
            return Err("host Finished");
        }
        sent(host.receive(c, &ack))?;
        body.fill(0);
        body[..DIGEST_LEN].copy_from_slice(&DEVICE_FINISHED);
        let n = message(0x27, 0x27, &body[..CLIENT_FINISH_LEN], &mut m);
        match host.receive(c, &m[..n]) {
            Ok(Step::Complete { message, key }) => {
                if message.as_bytes() != [0x01, 0x00] {
                    return Err("final control message");
                }
                if key.as_bytes() != &SESSION_KEY {
                    return Err("session key");
                }
            }
            _ => return Err("reference client Finished refused"),
        }
        // A wrong client Finished is refused.
        let (mut host, _) = AuthSession::start(c);
        let _ = host.receive(c, &[0x00, 0xc1, 0x00, 0x09, 0x00, 0x00]);
        if host.receive(c, &ack).is_ok() {
            return Err("a failed exchange went on");
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::vec::Vec;

    /// SHA-256 (FIPS 180-4), for the host tests only.
    #[derive(Clone)]
    pub(crate) struct Sha256 {
        h: [u32; 8],
        buf: Vec<u8>,
        len: u64,
    }

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    impl Sha256 {
        pub(crate) fn new() -> Self {
            Self {
                h: [
                    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                    0x1f83d9ab, 0x5be0cd19,
                ],
                buf: Vec::new(),
                len: 0,
            }
        }

        fn block(&mut self, b: &[u8]) {
            let mut w = [0u32; 64];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b_, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ (!e & g);
                let t1 = h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b_) ^ (a & c) ^ (b_ & c);
                let t2 = s0.wrapping_add(maj);
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b_;
                b_ = a;
                a = t1.wrapping_add(t2);
            }
            for (x, y) in self.h.iter_mut().zip([a, b_, c, d, e, f, g, h]) {
                *x = x.wrapping_add(y);
            }
        }

        pub(crate) fn update(&mut self, data: &[u8]) {
            self.len += data.len() as u64;
            self.buf.extend_from_slice(data);
            while self.buf.len() >= 64 {
                let b: Vec<u8> = self.buf.drain(..64).collect();
                self.block(&b);
            }
        }

        pub(crate) fn finish(mut self) -> [u8; 32] {
            let bits = self.len * 8;
            self.update(&[0x80]);
            while self.buf.len() != 56 {
                self.update(&[0]);
            }
            self.update(&bits.to_be_bytes());
            let mut out = [0u8; 32];
            for (o, h) in out.chunks_mut(4).zip(self.h) {
                o.copy_from_slice(&h.to_be_bytes());
            }
            out
        }
    }

    pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
        let mut s = Sha256::new();
        s.update(data);
        s.finish()
    }

    pub(crate) fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&sha256(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut inner = Sha256::new();
        inner.update(&k.map(|b| b ^ 0x36));
        for p in parts {
            inner.update(p);
        }
        let mut outer = Sha256::new();
        outer.update(&k.map(|b| b ^ 0x5c));
        outer.update(&inner.finish());
        outer.finish()
    }

    /// Host test crypto: real SHA-256 and HMAC, deterministic "random" and
    /// a stand-in for ECDH (not elliptic-curve math): the public key is a
    /// hash of the private key and the secret a hash of both public keys
    /// in sorted order, so both sides agree. P-256 itself is checked by
    /// the module's known-answer test with the kernel's crypto.
    pub(crate) struct TestCrypto {
        pub(crate) transcript: Sha256,
        pub(crate) counter: u8,
        pub(crate) fail_ecdh: bool,
    }

    impl TestCrypto {
        pub(crate) fn new(seed: u8) -> Self {
            Self {
                transcript: Sha256::new(),
                counter: seed,
                fail_ecdh: false,
            }
        }
    }

    impl Crypto for TestCrypto {
        fn random(&mut self, out: &mut [u8]) {
            for b in out {
                self.counter = self.counter.wrapping_mul(13).wrapping_add(7);
                *b = self.counter;
            }
        }
        fn transcript_reset(&mut self) {
            self.transcript = Sha256::new();
        }
        fn transcript_update(&mut self, data: &[u8]) {
            self.transcript.update(data);
        }
        fn transcript_digest(&mut self, out: &mut [u8; DIGEST_LEN]) {
            *out = self.transcript.clone().finish();
        }
        fn sha256(&mut self, data: &[u8], out: &mut [u8; DIGEST_LEN]) {
            *out = sha256(data);
        }
        fn hmac_sha256(&mut self, key: &[u8], parts: [&[u8]; 3], out: &mut [u8; DIGEST_LEN]) {
            *out = hmac(key, &parts);
        }
        fn ecdh(
            &mut self,
            private: Option<&[u8; PRIVATE_LEN]>,
            peer: &[u8; PUBKEY_LEN],
            public: &mut [u8; PUBKEY_LEN],
            secret: &mut [u8; DIGEST_LEN],
        ) -> Result<(), i32> {
            if self.fail_ecdh || peer[0] == 0xff {
                return Err(-22);
            }
            let mut random = [0u8; PRIVATE_LEN];
            let key = match private {
                Some(k) => k,
                None => {
                    self.random(&mut random);
                    &random
                }
            };
            public[..32].copy_from_slice(&sha256(key));
            let y = sha256(&public[..32]);
            public[32..].copy_from_slice(&y);
            let (lo, hi) = if public[..] <= peer[..] {
                (&public[..], &peer[..])
            } else {
                (&peer[..], &public[..])
            };
            *secret = sha256(&[lo, hi].concat());
            Ok(())
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_sha256_and_prf_match_published_vectors() {
        assert_eq!(
            sha256(b"abc").to_vec(),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            sha256(&[0x61; 1000]).to_vec(),
            hex("41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3")
        );
        let mut c = TestCrypto::new(1);
        let mut out = [0u8; 100];
        prf(
            &mut c,
            &hex("9bbe436ba940f017b17652849a71db35"),
            b"test label",
            &hex("a0ba9f936cda311827a6f796ffd5198c"),
            &mut out,
        );
        assert_eq!(
            out.to_vec(),
            hex(
                "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a\
                 6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab\
                 4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701\
                 87347b66"
            )
        );
        // GIP labels and output lengths, reference values from ruxone-us
        // (Python hmac).
        let seed: Vec<u8> = (64..128).collect();
        let mut master = [0u8; 48];
        prf(
            &mut c,
            &(0..32).collect::<Vec<u8>>(),
            LABEL_MASTER,
            &seed,
            &mut master,
        );
        assert_eq!(
            master.to_vec(),
            hex(
                "3b802b92a8f6f72933ad479e5a727d63493c0533ee9d7587c5d724f319d4283f\
                 42813ec80a62887fe800a242bed6e446"
            )
        );
        let seed: Vec<u8> = (100..164).collect();
        let mut key = [0u8; 16];
        prf(
            &mut c,
            &(0..48).collect::<Vec<u8>>(),
            LABEL_SESSION_KEY,
            &seed,
            &mut key,
        );
        assert_eq!(key.to_vec(), hex("f6651fe6d506cb8b6f40a0a3d8875eab"));
    }

    fn send(step: Result<Step, AuthError>) -> HostMessage {
        match step {
            Ok(Step::Send(m)) => m,
            other => panic!("expected a message: {other:?}"),
        }
    }

    /// Host and simulated client through the whole exchange; returns the
    /// host messages, the final step and both crypto instances.
    fn run(
        tamper: bool,
    ) -> (
        Vec<HostMessage>,
        Result<Step, AuthError>,
        SimulatedClient,
        TestCrypto,
    ) {
        let mut hc = TestCrypto::new(3);
        let mut cc = TestCrypto::new(99);
        let mut client = SimulatedClient::new(&mut cc, &[7; 32], &[0x80; 32]).unwrap();
        let mut sent = Vec::new();
        let mut out = [0u8; MAX_CLIENT_MESSAGE];
        let (mut host, mut m) = AuthSession::start(&mut hc);
        loop {
            sent.push(m.clone());
            let n = client.respond(&mut cc, m.as_bytes(), &mut out).unwrap();
            if tamper && m.command() == Some(command::AUTH2_CLIENT_FINISH) {
                out[FULL_HEADER_LEN] ^= 1;
            }
            match host.receive(&mut hc, &out[..n]) {
                Ok(Step::Send(next)) => m = next,
                other => return (sent, other, client, cc),
            }
        }
    }

    #[test]
    fn full_exchange_matches_windows_layout_and_agrees_on_key() {
        let (sent, result, client, mut cc) = run(false);
        // Header bytes and lengths of every host message in a Windows USB
        // capture (AUTH seq 1..9); bodies here are synthetic.
        let windows: [(&[u8], usize); 9] = [
            (
                &[0x00, 0x41, 0x00, 0x01, 0x00, 0x2c, 0x01, 0x01, 0x00, 0x28],
                58,
            ),
            (
                &[0x00, 0x42, 0x00, 0x02, 0x00, 0x54, 0, 0, 0, 0, 0, 0, 0, 0],
                14,
            ),
            (
                &[0x00, 0x41, 0x00, 0x21, 0x00, 0x28, 0x21, 0x02, 0x00, 0x24],
                54,
            ),
            (
                &[0x00, 0x42, 0x00, 0x22, 0x00, 0xb0, 0, 0, 0, 0, 0, 0, 0, 0],
                14,
            ),
            (
                &[0x00, 0x42, 0x00, 0x23, 0x03, 0x04, 0, 0, 0, 0, 0, 0, 0, 0],
                14,
            ),
            (
                &[0x00, 0x42, 0x00, 0x24, 0x00, 0x84, 0, 0, 0, 0, 0, 0, 0, 0],
                14,
            ),
            (
                &[0x00, 0x41, 0x00, 0x25, 0x00, 0x44, 0x25, 0x02, 0x00, 0x40],
                82,
            ),
            (
                &[0x00, 0x41, 0x00, 0x26, 0x00, 0x24, 0x26, 0x02, 0x00, 0x20],
                50,
            ),
            (
                &[0x00, 0x42, 0x00, 0x27, 0x00, 0x44, 0, 0, 0, 0, 0, 0, 0, 0],
                14,
            ),
        ];
        assert_eq!(sent.len(), windows.len());
        for (i, (m, (header, len))) in sent.iter().zip(windows).enumerate() {
            assert_eq!(m.as_bytes().len(), len, "message {i}");
            assert_eq!(&m.as_bytes()[..header.len()], header, "message {i}");
            assert!(m.wants_ack(), "message {i}");
            assert_eq!(m.as_bytes()[len - 8..], [0; 8], "message {i}");
        }
        let Ok(Step::Complete { message, key }) = result else {
            panic!("handshake should complete: {result:?}");
        };
        assert_eq!(message.as_bytes(), [0x01, 0x00]);
        assert!(!message.wants_ack());
        assert_eq!(message.command(), None);
        assert_eq!(key.as_bytes(), client.session_key(&mut cc).as_bytes());
        assert_eq!(std::format!("{key:?}"), "SessionKey(..)");
    }

    #[test]
    fn known_answer_exchange_logic_with_test_crypto() {
        // The fixed-input exchange needs real P-256 (module self-test);
        // here: the primitives that do not need it.
        let mut c = TestCrypto::new(5);
        assert_eq!(kat::primitives(&mut c), Err("ECDH public key"));
    }

    #[test]
    fn wrong_client_finished_is_rejected() {
        let (_, result, _, _) = run(true);
        assert!(matches!(result, Err(AuthError::TranscriptMismatch)));
    }

    #[test]
    fn errors_and_unexpected_messages_fail_the_session() {
        let mut c = TestCrypto::new(7);
        let (mut host, _) = AuthSession::start(&mut c);
        assert_eq!(
            host.receive(&mut c, &[0x00, 0xc1, 0x05, 0x01, 0, 0]).err(),
            Some(AuthError::ClientError(5))
        );
        let (mut host, _) = AuthSession::start(&mut c);
        assert_eq!(
            host.receive(&mut c, &[0x00, 0xc1, 0x00, 0x09, 0, 0]).err(),
            Some(AuthError::Rejected(9))
        );
        let (mut host, _) = AuthSession::start(&mut c);
        assert_eq!(
            host.receive(&mut c, &[0x00, 0xc1]).err(),
            Some(AuthError::Truncated)
        );
        // A data message before any request.
        let (mut host, _) = AuthSession::start(&mut c);
        let mut m = [0u8; MAX_CLIENT_MESSAGE];
        let n = kat_message(0x24, 0x24, &[0; CLIENT_PUBKEY_LEN], &mut m);
        assert_eq!(
            host.receive(&mut c, &m[..n]).err(),
            Some(AuthError::Unexpected(0x24))
        );
        // Failed sessions stay failed.
        assert_eq!(
            host.receive(&mut c, &[0x00, 0xc1, 0x00, 0x01, 0x00, 0x00])
                .err(),
            Some(AuthError::Unexpected(command::ACKNOWLEDGE))
        );
        // A version 1 client (no upgrade) is not supported.
        let (mut host, _) = AuthSession::start(&mut c);
        host.receive(&mut c, &[0x00, 0xc1, 0x00, 0x01, 0x00, 0x00])
            .unwrap();
        let n = kat_message(0x02, 0x02, &[0; 80], &mut m);
        assert_eq!(
            host.receive(&mut c, &m[..n]).err(),
            Some(AuthError::UnsupportedVersion1)
        );
        // A truncated client hello.
        let (mut host, _) = AuthSession::start(&mut c);
        let ack = [0x00, 0xc1, 0x00, 0x01, 0x00, 0x00];
        host.receive(&mut c, &ack).unwrap();
        let n = kat_message(0x22, 0x02, &[0; 80], &mut m);
        host.receive(&mut c, &m[..n]).unwrap();
        host.receive(&mut c, &ack).unwrap();
        let n = kat_message(0x22, 0x22, &[1; CLIENT_HELLO_LEN - 1], &mut m);
        assert_eq!(
            host.receive(&mut c, &m[..n]).err(),
            Some(AuthError::Truncated)
        );
    }

    #[test]
    fn failed_ecdh_fails_the_session() {
        let mut c = TestCrypto::new(9);
        let ack = [0x00, 0xc1, 0x00, 0x01, 0x00, 0x00];
        let mut m = [0u8; MAX_CLIENT_MESSAGE];
        let (mut host, _) = AuthSession::start(&mut c);
        host.receive(&mut c, &ack).unwrap();
        let n = kat_message(0x22, 0x02, &[0; 80], &mut m);
        host.receive(&mut c, &m[..n]).unwrap();
        host.receive(&mut c, &ack).unwrap();
        let n = kat_message(0x22, 0x22, &[1; CLIENT_HELLO_LEN], &mut m);
        host.receive(&mut c, &m[..n]).unwrap();
        let n = kat_message(0x23, 0x23, &[2; CLIENT_CERTIFICATE_LEN], &mut m);
        host.receive(&mut c, &m[..n]).unwrap();
        let n = kat_message(0x24, 0x24, &[0xff; CLIENT_PUBKEY_LEN], &mut m);
        assert_eq!(
            host.receive(&mut c, &m[..n]).err(),
            Some(AuthError::Ecdh(-22))
        );
    }

    #[test]
    fn wipe_and_compare() {
        let mut b = [1u8, 2, 3];
        wipe(&mut b);
        assert_eq!(b, [0; 3]);
        assert!(equal_ct(&[1, 2], &[1, 2]));
        assert!(!equal_ct(&[1, 2], &[1, 3]));
        assert!(!equal_ct(&[1], &[1, 2]));
    }

    pub(crate) fn kat_message(
        hs: u8,
        data: u8,
        body: &[u8],
        out: &mut [u8; MAX_CLIENT_MESSAGE],
    ) -> usize {
        let len = FULL_HEADER_LEN + body.len();
        out[..4].copy_from_slice(&[0x00, 0xc2, 0x00, hs]);
        out[4..6].copy_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        out[6..8].copy_from_slice(&[data, 2]);
        out[8..10].copy_from_slice(&(body.len() as u16).to_be_bytes());
        out[FULL_HEADER_LEN..len].copy_from_slice(body);
        len
    }
}
