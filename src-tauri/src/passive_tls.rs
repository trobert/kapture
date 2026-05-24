//! TLS 1.3 record decryptor for passive capture. Slices TLS records,
//! parses the handshake plaintext for `(client_random, cipher)`,
//! looks the matching session up in [`KeylogStore`], and AEAD-decrypts
//! `application_data` records into plaintext for the Kafka frame
//! slicer in `passive.rs`. Unsupported: TLS 1.2, 0-RTT, mid-session
//! key updates.

use std::collections::VecDeque;
use std::sync::Arc;

use aes_gcm::aead::Aead;
#[cfg(test)]
use aes_gcm::Nonce;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};
use tls_parser::nom::bytes::streaming::take;
use tls_parser::nom::number::streaming::{be_u24, be_u8};
use tls_parser::nom::{Err as NomErr, IResult};
use tls_parser::{
    parse_tls_handshake_msg_client_hello, parse_tls_handshake_msg_server_hello,
    parse_tls_raw_record, parse_tls_record_header, TlsCipherSuiteID, TlsHandshakeType,
    TlsMessageHandshake, TlsRawRecord, TlsRecordType, TlsVersion,
};
use tracing::{debug, info, warn};

use crate::keylog::{KeylogStore, SessionSecrets};

/// Cipher suites we know how to derive keys for. TLS 1.3 only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AeadSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    Chacha20Poly1305Sha256,
}

impl AeadSuite {
    const fn from_id(id: TlsCipherSuiteID) -> Option<Self> {
        match id.0 {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::Chacha20Poly1305Sha256),
            _ => None,
        }
    }

    const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            // AES-256-GCM and ChaCha20-Poly1305 both want 32-byte keys
            // — same numeric value, distinct constants kept for code
            // clarity (the cipher dispatch in `decrypt` cares about the
            // type, not the length).
            Self::Aes256GcmSha384 | Self::Chacha20Poly1305Sha256 => 32,
        }
    }

    /// Every TLS 1.3 AEAD uses a 12-byte nonce — RFC 8446 §5.3 fixes
    /// the size regardless of cipher. Kept as an associated constant
    /// (rather than a `fn`) so call sites read as `AeadSuite::IV_LEN`.
    const IV_LEN: usize = 12;

    /// AEAD-open one record's ciphertext+tag under `key`/`nonce`. The
    /// per-cipher dispatch lives here so callers don't re-match.
    fn open(self, key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Aes128GcmSha256 => Self::open_with::<Aes128Gcm>(key, nonce, aad, ciphertext),
            Self::Aes256GcmSha384 => Self::open_with::<Aes256Gcm>(key, nonce, aad, ciphertext),
            Self::Chacha20Poly1305Sha256 => {
                Self::open_with::<ChaCha20Poly1305>(key, nonce, aad, ciphertext)
            }
        }
    }

    /// Generic helper for `open` — collapses the per-cipher dispatch.
    /// All three TLS 1.3 ciphers use a 12-byte nonce and implement
    /// `Aead + KeyInit`, so the only thing varying across suites is
    /// the concrete type.
    fn open_with<A>(key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>>
    where
        A: Aead + KeyInit,
    {
        A::new_from_slice(key)
            .ok()?
            .decrypt(
                aes_gcm::aead::Nonce::<A>::from_slice(nonce),
                aes_gcm::aead::Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok()
    }

    /// `HKDF-Expand-Label` per RFC 8446 §7.1. The wire-format
    /// `HkdfLabel` struct is:
    ///   uint16 length
    ///   opaque label<7..255>     // "tls13 " + label
    ///   opaque context<0..255>
    fn hkdf_expand_label(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Option<Vec<u8>> {
        let full_label = {
            let mut v = b"tls13 ".to_vec();
            v.extend_from_slice(label);
            v
        };
        let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
        info.extend_from_slice(&u16::try_from(length).ok()?.to_be_bytes());
        info.push(u8::try_from(full_label.len()).ok()?);
        info.extend_from_slice(&full_label);
        info.push(u8::try_from(context.len()).ok()?);
        info.extend_from_slice(context);
        let mut out = vec![0u8; length];
        match self {
            Self::Aes128GcmSha256 | Self::Chacha20Poly1305Sha256 => {
                Hkdf::<Sha256>::from_prk(secret)
                    .ok()?
                    .expand(&info, &mut out)
                    .ok()?;
            }
            Self::Aes256GcmSha384 => {
                Hkdf::<Sha384>::from_prk(secret)
                    .ok()?
                    .expand(&info, &mut out)
                    .ok()?;
            }
        }
        Some(out)
    }
}

/// Per-direction (client→server or server→client) decryption keys
/// derived from one TLS 1.3 traffic secret. The sequence number is
/// XOR-folded into `iv` on every record decrypt, per RFC 8446 §5.3.
#[derive(Debug, Clone)]
struct DirectionKeys {
    suite: AeadSuite,
    key: Vec<u8>,
    iv: Vec<u8>,
    seq: u64,
}

impl DirectionKeys {
    fn derive(suite: AeadSuite, secret: &[u8]) -> Option<Self> {
        let key = suite.hkdf_expand_label(secret, b"key", &[], suite.key_len())?;
        let iv = suite.hkdf_expand_label(secret, b"iv", &[], AeadSuite::IV_LEN)?;
        Some(Self {
            suite,
            key,
            iv,
            seq: 0,
        })
    }

    /// Per-record nonce: `iv XOR (seq as 64-bit BE, left-padded with
    /// zeros to iv_len)`. RFC 8446 §5.3. Advances `seq` on every
    /// call — caller MUST be in the right key state when invoking,
    /// otherwise the seq counter desyncs from the peer.
    fn next_nonce(&mut self) -> Vec<u8> {
        let seq_bytes = self.seq.to_be_bytes();
        self.seq = self.seq.wrapping_add(1);
        let mut nonce = self.iv.clone();
        let off = nonce.len() - 8;
        for (i, b) in seq_bytes.iter().enumerate() {
            nonce[off + i] ^= b;
        }
        nonce
    }

    /// Decrypt one TLS record's ciphertext+tag using this direction's
    /// keys. Caller MUST have ensured we're in the correct key state
    /// for this record (Handshake vs Application) — `seq` is
    /// unconditionally advanced, so attempting decrypt under the
    /// wrong key permanently desyncs the counter.
    fn decrypt(&mut self, aad: [u8; 5], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let nonce = self.next_nonce();
        self.suite.open(&self.key, &nonce, &aad, ciphertext)
    }
}

/// Sliding state for one direction of a TLS 1.3 flow. After the
/// `ServerHello` → `Finished` flight we transition the keys from
/// `handshake` to `application` so post-Finished payload records
/// decrypt with the right secret.
#[derive(Debug, Default, Clone)]
enum DirectionState {
    /// Before any keys are installed (waiting for handshake parsing
    /// to land `(suite, secrets)` from the keylog).
    #[default]
    NoKeys,
    /// Handshake keys installed, no Finished observed yet. Decrypt
    /// records under these keys; transition to `AwaitingApplicationKeys`
    /// when one such record contains the Finished message
    /// (`handshake_type = 20`).
    Handshake(DirectionKeys),
    /// Finished observed, handshake keys discarded — every record
    /// from here on is application-keyed. Holding for the app
    /// secret to land in the keylog; on arrival, transition to
    /// `Application`.
    AwaitingApplicationKeys,
    /// Application keys installed — this is the steady state for
    /// every record carrying Kafka data.
    Application(DirectionKeys),
    /// Decrypt failed once — stop trying on this direction.
    Aborted,
}

/// Direction the TLS state machine is asked to decrypt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsDir {
    /// Client → server (request side).
    ClientToServer,
    /// Server → client (response side).
    ServerToClient,
}

/// One direction of a TLS flow: state machine + the buffered
/// encrypted records we observed while in `NoKeys` (the keylog
/// watcher hadn't caught up yet). When keys finally install, we
/// drain and replay these in order so a fast loopback handshake
/// doesn't lose the encrypted flight to the 250 ms watcher poll.
#[derive(Debug, Default)]
struct DirectionFlow {
    state: DirectionState,
    /// Bounded queue so a permanently-keyless flow can't consume
    /// unbounded memory.
    pending: VecDeque<([u8; 5], Vec<u8>)>,
    /// One-shot guard for the AEAD-failure warn on this direction.
    /// Per-direction (not per-flow) so a c2s desync doesn't suppress
    /// the s2c warn, and vice versa.
    aead_fail_warned: bool,
}

impl DirectionFlow {
    const fn is_application(&self) -> bool {
        matches!(self.state, DirectionState::Application(_))
    }

    const fn is_aborted(&self) -> bool {
        matches!(self.state, DirectionState::Aborted)
    }

    /// Either decoded already (`Application`) or never will be
    /// (`Aborted`). Used by the caller to gate cross-direction work
    /// that must wait until this direction has resolved one way or
    /// the other.
    const fn is_dispatch_ready(&self) -> bool {
        self.is_application() || self.is_aborted()
    }

    fn buffer(&mut self, header: [u8; 5], body: &[u8]) {
        if self.pending.len() < MAX_PENDING_RECORDS {
            self.pending.push_back((header, body.to_vec()));
        }
    }

    fn take_pending(&mut self) -> VecDeque<([u8; 5], Vec<u8>)> {
        std::mem::take(&mut self.pending)
    }

    /// Transition `Handshake → AwaitingApplicationKeys`. The handshake
    /// keys are dropped: the next record on the wire is
    /// application-keyed, so they will never be used again. No-op
    /// for any other state (re-observed Finished in a later replay
    /// is idempotent).
    fn mark_finished_seen(&mut self) {
        if matches!(self.state, DirectionState::Handshake(_)) {
            self.state = DirectionState::AwaitingApplicationKeys;
        }
    }

    /// Install `Handshake` keys onto a `NoKeys` direction so the
    /// EE/Cert/CertVerify/Finished flight decrypts correctly. The
    /// post-decrypt Finished signal then drives the transition to
    /// `Application`. We always have the handshake secret here: the
    /// flow is only TLS-tracked when we observed `ClientHello`, and
    /// the JVM agent writes the handshake secret before the app one.
    fn install_initial(&mut self, dir: TlsDir, suite: AeadSuite, handshake_secret: Option<&[u8]>) {
        if !matches!(self.state, DirectionState::NoKeys) {
            return;
        }
        let Some(secret) = handshake_secret else {
            return;
        };
        if let Some(keys) = DirectionKeys::derive(suite, secret) {
            info!(?dir, suite = ?suite, "passive_tls: installed Handshake keys");
            self.state = DirectionState::Handshake(keys);
        }
    }

    /// Promote `AwaitingApplicationKeys` → `Application` if the
    /// matching `*_TRAFFIC_SECRET_0` is available. No-op otherwise —
    /// the caller probes both directions on every key event, so each
    /// side promotes the moment its own preconditions are met.
    fn try_promote_to_application(&mut self, dir: TlsDir, suite: AeadSuite, secret: Option<&[u8]>) {
        if !matches!(self.state, DirectionState::AwaitingApplicationKeys) {
            return;
        }
        let Some(secret) = secret else { return };
        if let Some(keys) = DirectionKeys::derive(suite, secret) {
            info!(?dir, "passive_tls: promoted Handshake → Application");
            self.state = DirectionState::Application(keys);
        }
    }

    /// Emit a single `warn!` per direction lifetime when AEAD decrypt
    /// fails. Includes the diagnostics a real desync investigation
    /// would need: cipher suite, sequence number at the attempt,
    /// whether we were under handshake or application keys, and the
    /// `client_random` (so the user can grep the keylog).
    fn warn_aead_failure_once(
        &mut self,
        suite: AeadSuite,
        under_handshake_keys: bool,
        seq: u64,
        dir: TlsDir,
        client_random: Option<[u8; 32]>,
    ) {
        if self.aead_fail_warned {
            return;
        }
        self.aead_fail_warned = true;
        let cr = client_random.as_ref().map(hex::encode);
        warn!(
            ?dir,
            cipher = ?suite,
            seq,
            handshake_keys = under_handshake_keys,
            client_random = ?cr,
            "passive_tls: AEAD decrypt failed, aborting direction (other direction continues)"
        );
    }

    /// Attempt to decrypt one record under this direction's current
    /// keys, advancing the seq counter via `DirectionKeys::decrypt`.
    /// On AEAD failure, emits the one-shot warn and self-transitions
    /// to `Aborted` — the seq counter has already advanced, so
    /// retrying would silently desync further.
    fn try_decrypt(
        &mut self,
        header: [u8; 5],
        body: &[u8],
        dir: TlsDir,
        client_random: Option<[u8; 32]>,
    ) -> DecryptOutcome {
        let was_handshake = matches!(self.state, DirectionState::Handshake(_));
        let keys = match &mut self.state {
            DirectionState::Handshake(keys) | DirectionState::Application(keys) => keys,
            DirectionState::NoKeys | DirectionState::AwaitingApplicationKeys => {
                return DecryptOutcome::NotReady
            }
            DirectionState::Aborted => return DecryptOutcome::Aborted,
        };
        let suite = keys.suite;
        let seq = keys.seq;
        if let Some(plaintext) = keys.decrypt(header, body) {
            DecryptOutcome::Ok(plaintext)
        } else {
            self.state = DirectionState::Aborted;
            self.warn_aead_failure_once(suite, was_handshake, seq, dir, client_random);
            DecryptOutcome::Aborted
        }
    }

    /// Decrypt one TLS record and dispatch on its inner content type:
    /// `application_data` → append to `plaintext_out`; `handshake`
    /// containing Finished → transition to `AwaitingApplicationKeys`.
    /// On `NotReady` (no usable keys yet), the record is buffered
    /// for replay when keys land — the caller doesn't manage that.
    /// Returns `Err(())` when the direction is now dead (failed
    /// decrypt or already aborted); the caller stops iterating.
    fn decrypt_record(
        &mut self,
        header: [u8; 5],
        body: &[u8],
        plaintext_out: &mut bytes::BytesMut,
        dir: TlsDir,
        client_random: Option<[u8; 32]>,
    ) -> Result<(), ()> {
        let plaintext = match self.try_decrypt(header, body, dir, client_random) {
            DecryptOutcome::Ok(plaintext) => plaintext,
            DecryptOutcome::NotReady => {
                self.buffer(header, body);
                return Ok(());
            }
            DecryptOutcome::Aborted => return Err(()),
        };

        let Some(type_pos) = plaintext.iter().rposition(|&b| b != 0) else {
            return Ok(());
        };
        let true_type = TlsRecordType(plaintext[type_pos]);
        let inner = &plaintext[..type_pos];
        match true_type {
            TlsRecordType::ApplicationData => {
                plaintext_out.extend_from_slice(inner);
            }
            TlsRecordType::Handshake if contains_finished_message(inner) => {
                self.mark_finished_seen();
            }
            _ => {}
        }
        Ok(())
    }
}

/// Outcome of one AEAD attempt on a `DirectionFlow`.
enum DecryptOutcome {
    /// `NoKeys`/`AwaitingApplicationKeys` — caller should buffer and
    /// retry on next key event.
    NotReady,
    /// Direction is dead — either was already `Aborted`, or this
    /// attempt just failed AEAD and transitioned. Caller drops the
    /// record and stops iterating.
    Aborted,
    Ok(Vec<u8>),
}

/// One TLS 1.3 session's worth of decryption state. Held inside the
/// `Flow` next to the TCP reassembly buffers.
#[derive(Debug)]
pub struct TlsState {
    keylog: Arc<KeylogStore>,
    /// Set when we parse a `ClientHello` on c2s. Stays `None` for
    /// flows that started mid-stream (no `ClientHello` observed) —
    /// such flows never decrypt; they sit in `NoKeys` forever.
    client_random: Option<[u8; 32]>,
    /// Set when we parse a `ServerHello` on s2c. Same mid-stream
    /// caveat as `client_random`.
    suite: Option<AeadSuite>,
    c2s: DirectionFlow,
    s2c: DirectionFlow,
    /// One-shot guard for the `hello_parse_failed` warn — silent
    /// `ClientHello`/`ServerHello` parse failure would otherwise leave
    /// the flow stuck producing zero plaintext and zero logs.
    hello_parse_warned: bool,
}

/// Cap on records held in the pending queues. ~256 records covers a
/// typical handshake flight + a hundred kafka exchanges; beyond that
/// the keylog probably never arrived and dropping is the right move.
const MAX_PENDING_RECORDS: usize = 256;

impl TlsState {
    #[must_use]
    pub fn new(keylog: Arc<KeylogStore>) -> Self {
        Self {
            keylog,
            client_random: None,
            suite: None,
            c2s: DirectionFlow::default(),
            s2c: DirectionFlow::default(),
            hello_parse_warned: false,
        }
    }

    const fn flow(&self, dir: TlsDir) -> &DirectionFlow {
        match dir {
            TlsDir::ClientToServer => &self.c2s,
            TlsDir::ServerToClient => &self.s2c,
        }
    }

    fn flow_mut(&mut self, dir: TlsDir) -> &mut DirectionFlow {
        match dir {
            TlsDir::ClientToServer => &mut self.c2s,
            TlsDir::ServerToClient => &mut self.s2c,
        }
    }

    /// Drain as many complete TLS records as possible from `buf` (the
    /// per-direction reassembled TCP byte stream). For each
    /// `application_data` record we have keys for, append the
    /// decrypted plaintext to `plaintext_out`. Records we can't or
    /// shouldn't decrypt (handshake, `change_cipher_spec`, missing
    /// keys, …) are silently consumed.
    ///
    /// Returns `true` if the caller should keep this state alive;
    /// `false` if the session is hopeless (e.g. cipher suite we
    /// don't support, or both directions aborted).
    pub fn ingest(
        &mut self,
        dir: TlsDir,
        buf: &mut bytes::BytesMut,
        plaintext_out: &mut bytes::BytesMut,
    ) -> bool {
        use bytes::Buf;
        // This direction is dead but the other may still be decoding —
        // skip parse-and-drop work on every record we'd never use.
        if self.flow(dir).is_aborted() {
            buf.clear();
            return true;
        }
        loop {
            match parse_tls_raw_record(buf) {
                Ok((rest, record)) => {
                    // 5-byte AEAD AAD (RFC 8446 §5.2). parse_tls_raw_record
                    // already validated `buf.len() >= 5`.
                    let mut header = [0u8; 5];
                    header.copy_from_slice(&buf[..5]);
                    self.handle_record(dir, &record, header, plaintext_out);
                    let consumed = buf.len() - rest.len();
                    buf.advance(consumed);
                    if self.c2s.is_aborted() && self.s2c.is_aborted() {
                        return false;
                    }
                }
                Err(NomErr::Incomplete(_)) => break,
                Err(NomErr::Error(e) | NomErr::Failure(e)) => {
                    // Include the first 5 bytes as hex so the failing
                    // record's content_type + length is recoverable
                    // from the log without a pcap replay.
                    let head = hex::encode(&buf[..buf.len().min(5)]);
                    warn!(
                        kind = ?e.code,
                        head,
                        "passive_tls: malformed TLS record, dropping flow"
                    );
                    return false;
                }
            }
        }
        true
    }

    fn handle_record(
        &mut self,
        dir: TlsDir,
        record: &TlsRawRecord<'_>,
        header: [u8; 5],
        plaintext_out: &mut bytes::BytesMut,
    ) {
        match record.hdr.record_type {
            TlsRecordType::Handshake => {
                // Wire `Handshake` (0x16) only carries the pre-keys
                // plaintext flight (ClientHello, ServerHello) — RFC
                // 8446 §5.2 mandates outer type `ApplicationData`
                // for every TLSCiphertext, so EE/Cert/CertVerify/
                // Finished arrive through the `ApplicationData` path
                // and recover their true type from the decrypted
                // inner content type byte.
                self.parse_plaintext_handshake(dir, record.data);
            }
            TlsRecordType::ApplicationData => {
                self.decrypt_application(dir, header, record.data, plaintext_out);
            }
            // ChangeCipherSpec (TLS 1.3 middlebox-traversal noise),
            // Alert, and unknown content types all flow through here.
            // We deliberately don't react to alerts; if a fatal alert
            // is followed by a connection drop, our flow simply ends.
            // Unknown types are silently dropped — defensive.
            _ => {}
        }
    }

    fn parse_plaintext_handshake(&mut self, dir: TlsDir, body: &[u8]) {
        let Ok((_, msg)) = parse_raw_handshake_message(body) else {
            return;
        };
        match msg.hdr.msg_type {
            TlsHandshakeType::ClientHello if dir == TlsDir::ClientToServer => {
                match parse_tls_handshake_msg_client_hello(msg.data) {
                    Ok((_, TlsMessageHandshake::ClientHello(ch))) if ch.random.len() == 32 => {
                        let mut r = [0u8; 32];
                        r.copy_from_slice(ch.random);
                        self.client_random = Some(r);
                    }
                    other => self.warn_hello_parse_failed_once("ClientHello", msg.data, &other),
                }
            }
            TlsHandshakeType::ServerHello if dir == TlsDir::ServerToClient => {
                match parse_tls_handshake_msg_server_hello(msg.data) {
                    Ok((_, TlsMessageHandshake::ServerHello(sh))) => {
                        let suite = AeadSuite::from_id(sh.cipher);
                        if suite.is_none() {
                            debug!(
                                cipher = sh.cipher.0,
                                "passive_tls: unsupported TLS 1.3 cipher suite"
                            );
                        }
                        self.suite = suite;
                        // ServerHello marks the boundary: from here on,
                        // records are encrypted. Try to install keys now
                        // (the keylog might already have them — clients
                        // append the line before they send the first
                        // encrypted record).
                        self.try_install_keys();
                    }
                    other => self.warn_hello_parse_failed_once("ServerHello", msg.data, &other),
                }
            }
            _ => {}
        }
    }

    fn decrypt_application(
        &mut self,
        dir: TlsDir,
        header: [u8; 5],
        body: &[u8],
        plaintext_out: &mut bytes::BytesMut,
    ) {
        // Late key install + late upgrade. The keylog file is written
        // by the JVM agent in two waves: handshake secrets after
        // ServerHello, application secrets after Finished. Our
        // watcher's 250 ms poll lags both. On a fast loopback
        // handshake, by the time we observe encrypted records the
        // wire has often already advanced past the handshake flight.
        let no_keys_before = matches!(self.flow(dir).state, DirectionState::NoKeys);
        // ONLY install on NoKeys here. Do NOT try-promote on Handshake
        // state — `DirectionFlow::decrypt_record` calls
        // `mark_finished_seen` when an inner-handshake record contains
        // Finished, which is the canonical Handshake →
        // AwaitingApplicationKeys transition. The keylog ingest
        // callback also calls try_drain_pending
        // which handles the late-app-secret case.
        if no_keys_before {
            self.try_install_keys();
        }

        // We just transitioned NoKeys → keyed. Drain the buffered
        // records in order BEFORE processing the current one, so the
        // peer's wire sequence (seq=0, 1, 2, …) matches our
        // freshly-installed keys.seq=0 starting from the first
        // buffered record. `decrypt_record` re-buffers any records
        // still `NotReady` (e.g. handshake done but app secret late).
        if no_keys_before && !matches!(self.flow(dir).state, DirectionState::NoKeys) {
            let drained = self.flow_mut(dir).take_pending();
            if !drained.is_empty() {
                info!(
                    ?dir,
                    count = drained.len(),
                    "passive_tls: replaying buffered records after late key install"
                );
                for (h, b) in drained {
                    if self.decrypt_one_record(dir, h, &b, plaintext_out).is_err() {
                        return;
                    }
                }
            }
        }

        // Live record. `decrypt_record` buffers if NoKeys /
        // AwaitingApplicationKeys, decrypts otherwise.
        let _ = self.decrypt_one_record(dir, header, body, plaintext_out);
    }

    /// Promote-then-delegate wrapper around `DirectionFlow::decrypt_record`.
    /// Tries `AwaitingApplicationKeys → Application` first (so a record
    /// that just crossed the Finished boundary decrypts under the new
    /// keys), then forwards. `decrypt_record` handles the rest —
    /// including buffering `NotReady` records into the direction's
    /// pending queue.
    ///
    /// Returns `Ok(())` when the record was consumed (decrypted or
    /// buffered) and `Err(())` when the direction is now dead (AEAD
    /// failure or already aborted) — the caller stops iterating.
    fn decrypt_one_record(
        &mut self,
        dir: TlsDir,
        header: [u8; 5],
        body: &[u8],
        plaintext_out: &mut bytes::BytesMut,
    ) -> Result<(), ()> {
        // Pre-check: if we've seen Finished, the next record is
        // application-keyed — try to promote BEFORE delegating. If
        // the app secret hasn't landed yet, the state stays
        // `AwaitingApplicationKeys` and `decrypt_record` will buffer
        // via its `NotReady` path.
        if matches!(
            self.flow(dir).state,
            DirectionState::AwaitingApplicationKeys
        ) {
            self.try_promote_to_application();
        }
        let cr = self.client_random;
        self.flow_mut(dir)
            .decrypt_record(header, body, plaintext_out, dir, cr)
    }

    /// Install `Handshake` keys onto whichever direction is still
    /// `NoKeys`, using the handshake secret from the keylog so the
    /// EE/Cert/CertVerify/Finished flight decrypts correctly. No-op
    /// for any direction lacking the secret — mid-session attach is
    /// not supported (the flow is only tracked when we observed
    /// `ClientHello`).
    ///
    /// Crucially, does NOT promote `Handshake → Application`; that
    /// transition is driven by `try_promote_to_application` from the
    /// post-Finished signal. The eager-promote path was the original
    /// critical bug.
    /// Warn-once on a `ClientHello`/`ServerHello` parse failure. The
    /// flow is stranded — without the parsed Hello we have no
    /// `client_random`/`suite`, so we can never look up keys. One
    /// log line per flow lifetime so a user grepping the log can
    /// see "TLS observed but never decoded".
    fn warn_hello_parse_failed_once(
        &mut self,
        kind: &'static str,
        content: &[u8],
        other: &impl std::fmt::Debug,
    ) {
        if self.hello_parse_warned {
            return;
        }
        self.hello_parse_warned = true;
        let head = hex::encode(&content[..content.len().min(32)]);
        warn!(
            kind,
            ?other,
            head,
            "passive_tls: Hello parse failed, flow will never decrypt"
        );
    }

    fn try_install_keys(&mut self) {
        let Some(suite) = self.suite else { return };
        let Some(random) = self.client_random else {
            return;
        };
        let Some(secrets): Option<SessionSecrets> = self.keylog.get(&random) else {
            return;
        };
        self.c2s.install_initial(
            TlsDir::ClientToServer,
            suite,
            secrets.client_handshake_traffic_secret.as_deref(),
        );
        self.s2c.install_initial(
            TlsDir::ServerToClient,
            suite,
            secrets.server_handshake_traffic_secret.as_deref(),
        );
    }

    /// Probe both directions for `AwaitingApplicationKeys →
    /// Application` promotion. Each side independently checks its
    /// own state and the corresponding `*_TRAFFIC_SECRET_0` — no-op
    /// for any direction whose preconditions aren't met yet.
    fn try_promote_to_application(&mut self) {
        let Some(suite) = self.suite else { return };
        let Some(random) = self.client_random else {
            return;
        };
        let Some(secrets): Option<SessionSecrets> = self.keylog.get(&random) else {
            return;
        };
        self.c2s.try_promote_to_application(
            TlsDir::ClientToServer,
            suite,
            secrets.client_traffic_secret_0.as_deref(),
        );
        self.s2c.try_promote_to_application(
            TlsDir::ServerToClient,
            suite,
            secrets.server_traffic_secret_0.as_deref(),
        );
    }

    /// `true` once both directions have application-traffic keys —
    /// the typical "ready to decrypt Kafka" state. Derived from the
    /// two `DirectionState` fields rather than stored as a separate
    /// boolean (which used to drift if a mutator forgot to refresh it).
    #[must_use]
    #[allow(dead_code)] // exposed for future per-flow status surfacing
    pub const fn application_ready(&self) -> bool {
        self.c2s.is_application() && self.s2c.is_application()
    }

    /// True when the c2s direction is in a state where requests
    /// (the source of `corr_map` entries) have either been decoded
    /// already (`Application`) or will never be decoded (`Aborted`).
    /// Used by `PassiveInner::drain_pending_flows` to gate s2c
    /// dispatch — without this, the server-side app secret landing
    /// in the keylog first would let us decode responses before
    /// their matching requests, producing `UnknownResponse` rows.
    #[must_use]
    pub const fn c2s_dispatch_ready(&self) -> bool {
        self.c2s.is_dispatch_ready()
    }

    /// Event-driven drain. Called from `PassiveInner` whenever the
    /// keylog watcher signals new secrets have landed. Attempts to
    /// install/upgrade keys for `dir` and replays any buffered
    /// records into `plaintext_out`. Returns `true` if any
    /// plaintext was emitted (caller then slices Kafka frames from
    /// `plaintext_out`).
    pub fn try_drain_pending(&mut self, dir: TlsDir, plaintext_out: &mut bytes::BytesMut) -> bool {
        match &self.flow(dir).state {
            DirectionState::NoKeys => self.try_install_keys(),
            DirectionState::Handshake(_) | DirectionState::AwaitingApplicationKeys => {
                self.try_promote_to_application();
            }
            DirectionState::Application(_) | DirectionState::Aborted => {}
        }
        if matches!(
            self.flow(dir).state,
            DirectionState::NoKeys | DirectionState::Aborted
        ) {
            return false;
        }
        let drained = self.flow_mut(dir).take_pending();
        if drained.is_empty() {
            return false;
        }
        info!(
            ?dir,
            count = drained.len(),
            "passive_tls: keylog-triggered replay of buffered records"
        );
        let before_len = plaintext_out.len();
        // `decrypt_record` re-buffers `NotReady` records into the
        // direction's pending queue, which we just emptied via
        // `take_pending`, so the loop both replays and re-queues in
        // order.
        for (h, b) in drained {
            if self.decrypt_one_record(dir, h, &b, plaintext_out).is_err() {
                break;
            }
        }
        plaintext_out.len() > before_len
    }
}

/// Scan a decrypted handshake-record plaintext for the Finished
/// message (`handshake_type = 20`, RFC 8446 §4.4.4). TLS 1.3 may
/// coalesce multiple handshake messages into one record, so we walk
/// the whole plaintext rather than checking just the first byte.
/// TLS handshake message header (RFC 8446 §4): 1-byte type + 24-bit
/// length. Mirrors `tls_parser::TlsRecordHeader`'s shape but for the
/// handshake layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TlsHandshakeHeader {
    msg_type: TlsHandshakeType,
    /// Body length in bytes. u24 on the wire, widened for ergonomics.
    length: u32,
}

/// One TLS handshake message with its header and unparsed body —
/// the handshake-layer analog of `tls_parser::TlsRawRecord`.
#[derive(Clone, Debug)]
struct TlsRawHandshakeMessage<'a> {
    hdr: TlsHandshakeHeader,
    data: &'a [u8],
}

/// Parse one TLS handshake message per RFC 8446 §4. Returns
/// `(rest, msg)` per nom convention. Fails if the input is shorter
/// than the header or the body extends past the end.
fn parse_raw_handshake_message(i: &[u8]) -> IResult<&[u8], TlsRawHandshakeMessage<'_>> {
    let (i, msg_type) = be_u8(i)?;
    let (i, length) = be_u24(i)?;
    let hdr = TlsHandshakeHeader {
        msg_type: TlsHandshakeType(msg_type),
        length,
    };
    let (i, data) = take(length as usize)(i)?;
    Ok((i, TlsRawHandshakeMessage { hdr, data }))
}

fn contains_finished_message(plaintext: &[u8]) -> bool {
    let mut buf = plaintext;
    while let Ok((rest, msg)) = parse_raw_handshake_message(buf) {
        if msg.hdr.msg_type == TlsHandshakeType::Finished {
            return true;
        }
        buf = rest;
    }
    false
}

/// Heuristic: a TCP byte stream starts with a TLS handshake iff the
/// first record header parses, its type is `Handshake`, and its
/// legacy version field is a known TLS 1.x major. Called once per
/// flow on the first non-empty payload of either direction.
#[must_use]
pub fn looks_like_tls_handshake(first_payload: &[u8]) -> bool {
    let Ok((_, hdr)) = parse_tls_record_header(first_payload) else {
        return false;
    };
    hdr.record_type == TlsRecordType::Handshake
        && matches!(
            hdr.version,
            TlsVersion::Tls10 | TlsVersion::Tls11 | TlsVersion::Tls12 | TlsVersion::Tls13
        )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn looks_like_tls_handshake_recognises_clienthello_prefix() {
        // ContentType=0x16, version=0x0303, length=0x0000 → close enough
        // for the heuristic.
        let bytes = [0x16, 0x03, 0x03, 0x00, 0x00];
        assert!(looks_like_tls_handshake(&bytes));
    }

    #[test]
    fn looks_like_tls_handshake_rejects_random_payload() {
        assert!(!looks_like_tls_handshake(&[0x00, 0x00, 0x00, 0x01, 0x00]));
        assert!(!looks_like_tls_handshake(&[0x16, 0x04, 0x03, 0x00, 0x00]));
        assert!(!looks_like_tls_handshake(&[0x16])); // too short
    }

    #[test]
    fn aead_suite_recognises_three_tls13_standard_ids() {
        assert_eq!(
            AeadSuite::from_id(TlsCipherSuiteID(0x1301)),
            Some(AeadSuite::Aes128GcmSha256)
        );
        assert_eq!(
            AeadSuite::from_id(TlsCipherSuiteID(0x1302)),
            Some(AeadSuite::Aes256GcmSha384)
        );
        assert_eq!(
            AeadSuite::from_id(TlsCipherSuiteID(0x1303)),
            Some(AeadSuite::Chacha20Poly1305Sha256)
        );
        assert_eq!(AeadSuite::from_id(TlsCipherSuiteID(0x009C)), None);
    }

    #[test]
    fn next_nonce_advances_seq_and_xors() {
        let mut keys = DirectionKeys {
            suite: AeadSuite::Aes128GcmSha256,
            key: vec![0u8; 16],
            iv: vec![0u8; 12],
            seq: 0,
        };
        let n0 = keys.next_nonce();
        assert_eq!(n0, vec![0u8; 12]);
        assert_eq!(keys.seq, 1, "next_nonce must advance seq");
        keys.seq = 0x0012_3456;
        let n1 = keys.next_nonce();
        let mut expected = vec![0u8; 12];
        expected[8..12].copy_from_slice(&[0x00, 0x12, 0x34, 0x56]);
        assert_eq!(n1, expected);
        assert_eq!(keys.seq, 0x0012_3457);
    }

    /// Mirror of `DirectionKeys::decrypt` for the encrypt side — used
    /// only by tests to fabricate a TLS 1.3 record we can then feed
    /// back through `TlsState::ingest`.
    fn encrypt_app_record(
        suite: AeadSuite,
        secret: &[u8],
        inner_plaintext: &[u8],
        inner_type: TlsRecordType,
        seq: u64,
    ) -> Vec<u8> {
        use aes_gcm::aead::Aead as _;
        use aes_gcm::KeyInit as _;

        let key = suite
            .hkdf_expand_label(secret, b"key", &[], suite.key_len())
            .unwrap();
        let iv = suite
            .hkdf_expand_label(secret, b"iv", &[], AeadSuite::IV_LEN)
            .unwrap();
        let mut nonce = iv;
        let seq_bytes = seq.to_be_bytes();
        for (i, b) in seq_bytes.iter().enumerate() {
            nonce[4 + i] ^= b;
        }

        let mut inner = inner_plaintext.to_vec();
        inner.push(inner_type.0);

        // total wire length = inner + 16-byte AEAD tag
        let len = u16::try_from(inner.len() + 16).unwrap();
        let aad: [u8; 5] = [0x17, 0x03, 0x03, (len >> 8) as u8, (len & 0xFF) as u8];

        let ciphertext = match suite {
            AeadSuite::Aes128GcmSha256 => Aes128Gcm::new_from_slice(&key)
                .unwrap()
                .encrypt(
                    Nonce::from_slice(&nonce),
                    aes_gcm::aead::Payload {
                        msg: &inner,
                        aad: &aad,
                    },
                )
                .unwrap(),
            AeadSuite::Aes256GcmSha384 => Aes256Gcm::new_from_slice(&key)
                .unwrap()
                .encrypt(
                    Nonce::from_slice(&nonce),
                    aes_gcm::aead::Payload {
                        msg: &inner,
                        aad: &aad,
                    },
                )
                .unwrap(),
            AeadSuite::Chacha20Poly1305Sha256 => ChaCha20Poly1305::new_from_slice(&key)
                .unwrap()
                .encrypt(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    chacha20poly1305::aead::Payload {
                        msg: &inner,
                        aad: &aad,
                    },
                )
                .unwrap(),
        };

        let mut record = Vec::with_capacity(5 + ciphertext.len());
        record.extend_from_slice(&aad);
        record.extend_from_slice(&ciphertext);
        record
    }

    /// Cipher suite that needs 48-byte secrets (SHA384) vs the two
    /// that need 32 (SHA256). Drives the per-suite test secret sizes.
    fn secret_len_for(suite: AeadSuite) -> usize {
        match suite {
            AeadSuite::Aes128GcmSha256 | AeadSuite::Chacha20Poly1305Sha256 => 32,
            AeadSuite::Aes256GcmSha384 => 48,
        }
    }

    /// End-to-end decrypt path for all three TLS 1.3 cipher suites.
    /// Covers the typical real-world case: keylog carries both
    /// handshake and application secrets, our state machine installs
    /// `Application` directly (preferring app secrets when both are
    /// present), and the first record we feed is an `application_data`
    /// payload at app-seq=0.
    fn run_end_to_end_for_suite(suite: AeadSuite) {
        let secret_len = secret_len_for(suite);
        let client_random = [0xAAu8; 32];
        let s2c_handshake = vec![0x11; secret_len];
        let s2c_application = vec![0x22; secret_len];

        let secrets = SessionSecrets {
            // Both secrets present. install_initial installs Handshake
            // first; the post-Finished signal in decrypt_application
            // (`TlsRecordType::Handshake` inner content type under
            // handshake keys) triggers the Handshake → Application
            // promotion, and we then decrypt the app record at app
            // seq=0.
            server_handshake_traffic_secret: Some(s2c_handshake.clone()),
            server_traffic_secret_0: Some(s2c_application.clone()),
            client_handshake_traffic_secret: Some(vec![0x33; secret_len]),
            client_traffic_secret_0: Some(vec![0x44; secret_len]),
            client_random_legacy_master: None,
        };

        let store = Arc::new(KeylogStore::new());
        store.insert_for_test(&client_random, secrets);

        let mut state = TlsState::new(Arc::clone(&store));
        state.client_random = Some(client_random);
        state.suite = Some(suite);
        state.try_install_keys();

        // Handshake-first priority — both directions install Handshake.
        assert!(matches!(state.s2c.state, DirectionState::Handshake(_)));
        assert!(matches!(state.c2s.state, DirectionState::Handshake(_)));

        // Wire sequence on s2c: (1) handshake-typed record under
        // handshake keys (simulates Finished/NewSessionTicket → drives
        // promotion); (2) Kafka frame under app keys, app-seq=0.
        let finished_record = encrypt_app_record(
            suite,
            &s2c_handshake,
            &[0x14, 0x00, 0x00, 0x00],
            TlsRecordType::Handshake,
            0,
        );
        let kafka_frame: Vec<u8> = {
            let body = b"PRODUCE-MOCK-PAYLOAD";
            let mut v = Vec::with_capacity(4 + body.len());
            v.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
            v.extend_from_slice(body);
            v
        };
        let kafka_record = encrypt_app_record(
            suite,
            &s2c_application,
            &kafka_frame,
            TlsRecordType::ApplicationData,
            0,
        );

        let mut tcp_buf = bytes::BytesMut::new();
        tcp_buf.extend_from_slice(&finished_record);
        tcp_buf.extend_from_slice(&kafka_record);
        let mut plaintext_out = bytes::BytesMut::new();
        let alive = state.ingest(TlsDir::ServerToClient, &mut tcp_buf, &mut plaintext_out);

        assert!(alive);
        assert!(tcp_buf.is_empty());
        // Server side must now be in Application after the post-
        // handshake-keyed-record signal triggered the promotion.
        assert!(
            matches!(state.s2c.state, DirectionState::Application(_)),
            "server must promote to Application after handshake-typed inner content"
        );
        assert_eq!(
            &plaintext_out[..],
            &kafka_frame[..],
            "decrypted Kafka frame mismatch for {suite:?}"
        );
    }

    /// Handshake-only keylog: covers the rarer case where the keylog
    /// has only `*_HANDSHAKE_TRAFFIC_SECRET` (no `*_TRAFFIC_SECRET_0`
    /// yet). We install Handshake keys, decrypt the post-Finished
    /// signal under them, advance to `AwaitingApplicationKeys` — then,
    /// without the app secret, we stay there (no application
    /// promotion possible). The flow is still alive but produces no
    /// Kafka plaintext until the app secret lands.
    #[test]
    fn handshake_only_keylog_stays_in_handshake_until_app_secret_lands() {
        let suite = AeadSuite::Aes128GcmSha256;
        let client_random = [0xDDu8; 32];
        let s2c_handshake = vec![0x99; 32];
        let secrets = SessionSecrets {
            server_handshake_traffic_secret: Some(s2c_handshake.clone()),
            client_handshake_traffic_secret: Some(vec![0x88; 32]),
            ..Default::default()
        };
        let store = Arc::new(KeylogStore::new());
        store.insert_for_test(&client_random, secrets);

        let mut state = TlsState::new(Arc::clone(&store));
        state.client_random = Some(client_random);
        state.suite = Some(suite);
        state.try_install_keys();
        assert!(matches!(state.s2c.state, DirectionState::Handshake(_)));

        // Post-Finished signal under handshake keys.
        let finished_record = encrypt_app_record(
            suite,
            &s2c_handshake,
            &[0x14, 0x00, 0x00, 0x00],
            TlsRecordType::Handshake,
            0,
        );
        let mut tcp_buf = bytes::BytesMut::from(&finished_record[..]);
        let mut plaintext_out = bytes::BytesMut::new();
        let alive = state.ingest(TlsDir::ServerToClient, &mut tcp_buf, &mut plaintext_out);
        assert!(alive);
        // Finished observed but app secret missing → AwaitingApplicationKeys.
        assert!(matches!(
            state.s2c.state,
            DirectionState::AwaitingApplicationKeys
        ));
        assert!(
            plaintext_out.is_empty(),
            "no application plaintext should leak from a handshake-typed record"
        );
    }

    #[test]
    fn end_to_end_decrypt_aes128_gcm_sha256() {
        run_end_to_end_for_suite(AeadSuite::Aes128GcmSha256);
    }

    #[test]
    fn end_to_end_decrypt_aes256_gcm_sha384() {
        run_end_to_end_for_suite(AeadSuite::Aes256GcmSha384);
    }

    #[test]
    fn end_to_end_decrypt_chacha20_poly1305() {
        run_end_to_end_for_suite(AeadSuite::Chacha20Poly1305Sha256);
    }

    #[test]
    fn aead_failure_aborts_only_the_failing_direction() {
        // Per-direction abort: a bad record on the server side does
        // NOT touch the client side. The other direction may still
        // decode Kafka records successfully — half a conversation
        // is better than no conversation.
        let suite = AeadSuite::Aes128GcmSha256;
        let client_random = [0xBBu8; 32];
        let secrets = SessionSecrets {
            server_handshake_traffic_secret: Some(vec![0x55; 32]),
            client_handshake_traffic_secret: Some(vec![0x66; 32]),
            ..Default::default()
        };
        let store = Arc::new(KeylogStore::new());
        store.insert_for_test(&client_random, secrets);
        let mut state = TlsState::new(Arc::clone(&store));
        state.client_random = Some(client_random);
        state.suite = Some(suite);
        state.try_install_keys();
        assert!(matches!(state.s2c.state, DirectionState::Handshake(_)));
        assert!(matches!(state.c2s.state, DirectionState::Handshake(_)));

        let mut tcp_buf = bytes::BytesMut::new();
        tcp_buf.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x18]);
        tcp_buf.extend_from_slice(&[0u8; 24]);
        let mut plaintext_out = bytes::BytesMut::new();
        let alive = state.ingest(TlsDir::ServerToClient, &mut tcp_buf, &mut plaintext_out);

        assert!(alive, "single-direction failure should not kill the flow");
        assert!(matches!(state.s2c.state, DirectionState::Aborted));
        assert!(
            !matches!(state.c2s.state, DirectionState::Aborted),
            "client direction must NOT be aborted by a server-side failure"
        );
    }

    /// Late app-secret arrival: after observing Finished while only
    /// the handshake secret is in the keylog, a subsequent keylog
    /// watcher event lands the app secret and `try_drain_pending`
    /// must both promote `AwaitingApplicationKeys → Application` AND
    /// replay the buffered records under the new app keys. This is
    /// the path `AwaitingApplicationKeys` exists for.
    #[test]
    fn try_drain_pending_promotes_and_replays_when_app_secret_arrives() {
        let suite = AeadSuite::Aes128GcmSha256;
        let client_random = [0xEEu8; 32];
        let s2c_handshake = vec![0xA1; 32];
        let s2c_application = vec![0xB2; 32];

        let store = Arc::new(KeylogStore::new());
        store.insert_for_test(
            &client_random,
            SessionSecrets {
                server_handshake_traffic_secret: Some(s2c_handshake.clone()),
                client_handshake_traffic_secret: Some(vec![0x88; 32]),
                ..Default::default()
            },
        );

        let mut state = TlsState::new(Arc::clone(&store));
        state.client_random = Some(client_random);
        state.suite = Some(suite);
        state.try_install_keys();

        // (1) Observe Finished → state advances to AwaitingApplicationKeys
        // (handshake keys discarded), no app secret yet so no promotion.
        let finished_record = encrypt_app_record(
            suite,
            &s2c_handshake,
            &[0x14, 0x00, 0x00, 0x00],
            TlsRecordType::Handshake,
            0,
        );
        let kafka_frame: Vec<u8> = {
            let body = b"LATE-PRODUCE";
            let mut v = Vec::with_capacity(4 + body.len());
            v.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
            v.extend_from_slice(body);
            v
        };
        let kafka_record = encrypt_app_record(
            suite,
            &s2c_application,
            &kafka_frame,
            TlsRecordType::ApplicationData,
            0,
        );

        // (2) Finished + an app-keyed record together in one ingest:
        // the Finished advances state, the app record sees
        // AwaitingApplicationKeys, decrypt_record buffers it.
        let mut tcp_buf = bytes::BytesMut::new();
        tcp_buf.extend_from_slice(&finished_record);
        tcp_buf.extend_from_slice(&kafka_record);
        let mut plaintext_out = bytes::BytesMut::new();
        state.ingest(TlsDir::ServerToClient, &mut tcp_buf, &mut plaintext_out);
        assert!(matches!(
            state.s2c.state,
            DirectionState::AwaitingApplicationKeys
        ));
        assert!(plaintext_out.is_empty(), "app record must be buffered");
        assert_eq!(
            state.s2c.pending.len(),
            1,
            "the kafka record must be in pending"
        );

        // (3) App secret lands (simulates keylog watcher firing).
        store.insert_for_test(
            &client_random,
            SessionSecrets {
                server_handshake_traffic_secret: Some(s2c_handshake),
                server_traffic_secret_0: Some(s2c_application),
                client_handshake_traffic_secret: Some(vec![0x88; 32]),
                ..Default::default()
            },
        );

        // (4) try_drain_pending promotes and replays.
        let emitted = state.try_drain_pending(TlsDir::ServerToClient, &mut plaintext_out);
        assert!(
            emitted,
            "drain must emit plaintext from the replayed record"
        );
        assert!(matches!(state.s2c.state, DirectionState::Application(_)));
        assert_eq!(
            &plaintext_out[..],
            &kafka_frame[..],
            "replayed plaintext must match"
        );
        assert!(state.s2c.pending.is_empty(), "queue drained");
    }

    /// Per-direction warn gate: a c2s desync must not silence the
    /// s2c warn, and vice versa. The gate moved from `TlsState`
    /// (per-flow) to `DirectionFlow` (per-direction) in the refactor,
    /// so each direction's `aead_fail_warned` flips independently.
    #[test]
    fn aead_fail_warn_gate_is_per_direction() {
        let suite = AeadSuite::Aes128GcmSha256;
        let client_random = [0xCCu8; 32];
        let store = Arc::new(KeylogStore::new());
        store.insert_for_test(
            &client_random,
            SessionSecrets {
                server_handshake_traffic_secret: Some(vec![0x11; 32]),
                client_handshake_traffic_secret: Some(vec![0x22; 32]),
                ..Default::default()
            },
        );
        let mut state = TlsState::new(Arc::clone(&store));
        state.client_random = Some(client_random);
        state.suite = Some(suite);
        state.try_install_keys();
        assert!(!state.c2s.aead_fail_warned);
        assert!(!state.s2c.aead_fail_warned);

        let mut bogus = {
            let mut b = bytes::BytesMut::new();
            b.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x18]);
            b.extend_from_slice(&[0u8; 24]);
            b
        };
        let mut plaintext_out = bytes::BytesMut::new();

        // Trigger AEAD failure on c2s — gates the c2s warn only.
        state.ingest(
            TlsDir::ClientToServer,
            &mut bogus.clone(),
            &mut plaintext_out,
        );
        assert!(state.c2s.aead_fail_warned, "c2s warn must be gated");
        assert!(
            !state.s2c.aead_fail_warned,
            "s2c warn must NOT be silenced by c2s failure"
        );

        // Trigger AEAD failure on s2c — independently gates the s2c warn.
        state.ingest(TlsDir::ServerToClient, &mut bogus, &mut plaintext_out);
        assert!(state.s2c.aead_fail_warned, "s2c warn must now be gated");
    }

    /// `ingest` short-circuits when the direction is already
    /// `Aborted`: the buffer is cleared (so the caller's TCP
    /// reassembly state doesn't keep growing) and `true` is returned
    /// so the flow stays alive on behalf of the other direction.
    #[test]
    fn ingest_clears_buf_and_skips_when_direction_is_aborted() {
        let store = Arc::new(KeylogStore::new());
        let mut state = TlsState::new(store);
        state.s2c.state = DirectionState::Aborted;

        let mut tcp_buf = bytes::BytesMut::new();
        // Garbage that would otherwise be parsed as a TLS record header.
        tcp_buf.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x18]);
        tcp_buf.extend_from_slice(&[0u8; 24]);
        let mut plaintext_out = bytes::BytesMut::new();

        let alive = state.ingest(TlsDir::ServerToClient, &mut tcp_buf, &mut plaintext_out);
        assert!(alive, "other direction may still decode — flow stays alive");
        assert!(tcp_buf.is_empty(), "aborted-direction buf must be cleared");
        assert!(plaintext_out.is_empty());
    }

    /// AEAD failure under `Application` keys aborts the direction
    /// the same way as failure under `Handshake` keys. Production
    /// Kafka traffic decrypts under app keys, so this is the path
    /// the abort logic will actually exercise in the wild.
    #[test]
    fn aead_failure_under_application_keys_aborts_direction() {
        let suite = AeadSuite::Aes128GcmSha256;
        let s2c_app = vec![0x77; 32];
        let c2s_app = vec![0x88; 32];
        let store = Arc::new(KeylogStore::new());
        let mut state = TlsState::new(store);
        // Drive both directions into Application directly — the
        // install + promote path is covered by other tests; here we
        // care about the failure behavior in steady state.
        state.s2c.state =
            DirectionState::Application(DirectionKeys::derive(suite, &s2c_app).unwrap());
        state.c2s.state =
            DirectionState::Application(DirectionKeys::derive(suite, &c2s_app).unwrap());

        let mut tcp_buf = bytes::BytesMut::new();
        tcp_buf.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x18]);
        tcp_buf.extend_from_slice(&[0u8; 24]);
        let mut plaintext_out = bytes::BytesMut::new();
        let alive = state.ingest(TlsDir::ServerToClient, &mut tcp_buf, &mut plaintext_out);

        assert!(alive, "other direction stays alive");
        assert!(matches!(state.s2c.state, DirectionState::Aborted));
        assert!(matches!(state.c2s.state, DirectionState::Application(_)));
    }

    /// `contains_finished_message` must reject a truncated message —
    /// header claims a 32-byte body but the body is missing. The
    /// pre-tls-parser implementation accepted this (it checked the
    /// type byte before validating length); the strict nom-based
    /// parser requires `take(length)` to succeed, so the scan
    /// terminates without detecting Finished. In production this is
    /// safe because RFC 8446 §5.2's AEAD tag covers the entire
    /// `TLSInnerPlaintext`, but we pin the behavior to catch any
    /// regression that reintroduces the permissive form.
    #[test]
    fn contains_finished_message_rejects_truncated_finished() {
        let truncated = [0x14, 0x00, 0x00, 0x20];
        assert!(!contains_finished_message(&truncated));
    }

    /// TLS 1.3 coalesces multiple handshake messages into a single
    /// record (RFC 8446 §5.1) — the server's flight typically packs
    /// `EncryptedExtensions` + `Certificate` + `CertificateVerify` +
    /// `Finished`. The scan must walk past the prefix messages and
    /// detect the trailing `Finished`.
    #[test]
    fn contains_finished_message_finds_finished_in_coalesced_messages() {
        // Header per RFC 8446 §4: 1-byte type + u24 length + body.
        let msg = |ty: u8, body: &[u8]| -> Vec<u8> {
            let len = u32::try_from(body.len()).expect("test body fits in u24");
            let mut v = vec![ty];
            v.extend_from_slice(&len.to_be_bytes()[1..]);
            v.extend_from_slice(body);
            v
        };
        let mut plaintext = Vec::new();
        plaintext.extend(msg(0x08, &[])); // EncryptedExtensions
        plaintext.extend(msg(0x0B, &[0u8; 32])); // Certificate
        plaintext.extend(msg(0x0F, &[0u8; 64])); // CertificateVerify
        plaintext.extend(msg(0x14, &[0u8; 32])); // Finished (SHA-256 MAC)
        assert!(contains_finished_message(&plaintext));
    }

    #[test]
    fn hkdf_expand_label_is_deterministic_for_zero_prk() {
        let suite = AeadSuite::Aes128GcmSha256;
        let secret = [0u8; 32];
        let out = suite.hkdf_expand_label(&secret, b"key", &[], 16).unwrap();
        let out2 = suite.hkdf_expand_label(&secret, b"key", &[], 16).unwrap();
        assert_eq!(out.len(), 16);
        assert_eq!(out, out2);
    }

    /// RFC 8448 §3 published test vector — server's handshake write
    /// key + iv derived from `server_handshake_traffic_secret` for the
    /// `TLS_AES_128_GCM_SHA256` simple-1RTT handshake. If this fails,
    /// our `HKDF-Expand-Label` construction is RFC-noncompliant and
    /// will silently produce wrong keys against every real client.
    /// (The end-to-end roundtrip test in this file CAN'T catch that
    /// — both sides would use the same wrong derivation.)
    #[test]
    fn hkdf_expand_label_matches_rfc8448_server_handshake_write_keys() {
        let prk = hex::decode("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
            .unwrap();
        let expected_key = hex::decode("3fce516009c21727d0f2e4e86ee403bc").unwrap();
        let expected_iv = hex::decode("5d313eb2671276ee13000b30").unwrap();

        let key = AeadSuite::Aes128GcmSha256
            .hkdf_expand_label(&prk, b"key", &[], 16)
            .unwrap();
        assert_eq!(
            hex::encode(&key),
            hex::encode(&expected_key),
            "HKDF-Expand-Label key derivation does not match RFC 8448 §3"
        );

        let iv = AeadSuite::Aes128GcmSha256
            .hkdf_expand_label(&prk, b"iv", &[], AeadSuite::IV_LEN)
            .unwrap();
        assert_eq!(
            hex::encode(&iv),
            hex::encode(&expected_iv),
            "HKDF-Expand-Label iv derivation does not match RFC 8448 §3"
        );
    }
}
