//! Per-flow TLS 1.3 record decryptor for the passive capture path.
//!
//! TL;DR: peek the first byte of a new flow; if it's `0x16` (TLS
//! Handshake content type) install a [`TlsState`] alongside the
//! existing TCP-byte buffer. The state machine slices TLS records,
//! parses `ClientHello`/`ServerHello` to learn `(client_random,
//! cipher)`, looks the matching session up in [`KeylogStore`],
//! derives traffic keys via `HKDF-Expand-Label`, and AEAD-decrypts
//! subsequent `application_data` records. Plaintext payloads stream
//! out to the caller, which feeds them into the existing Kafka frame
//! slicer in `passive.rs`.
//!
//! Out of scope for v1:
//! - TLS 1.2 (modern Kafka brokers default to 1.3).
//! - 0-RTT / `early_data`.
//! - Key updates mid-session.
//! - Record-size limits / compression.
//!
//! Failure mode: on any decrypt error we mark the flow as
//! `Aborted` and stop emitting plaintext. Subsequent records on the
//! same flow are dropped silently — we never bubble a decrypt failure
//! up into the capture loop.

use std::collections::VecDeque;
use std::sync::Arc;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};
use tls_parser::{
    parse_tls_handshake_msg_client_hello, parse_tls_handshake_msg_server_hello, TlsCipherSuiteID,
    TlsMessageHandshake,
};
use tracing::{debug, info, warn};

use crate::keylog::{KeylogStore, SessionSecrets};

/// TLS record header is fixed-shape: 1 byte content type, 2 bytes
/// legacy version, 2 bytes length. Total = 5.
const TLS_RECORD_HEADER_LEN: usize = 5;

/// `application_data` content type (post-decrypt: this is what the
/// real plaintext type byte ends up being for Kafka payloads).
const TLS_CONTENT_TYPE_APPLICATION_DATA: u8 = 0x17;
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;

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
        let key = hkdf_expand_label(suite, secret, b"key", &[], suite.key_len())?;
        let iv = hkdf_expand_label(suite, secret, b"iv", &[], AeadSuite::IV_LEN)?;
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
        let payload = aes_gcm::aead::Payload {
            msg: ciphertext,
            aad: &aad,
        };
        let nonce = self.next_nonce();
        match self.suite {
            AeadSuite::Aes128GcmSha256 => Aes128Gcm::new_from_slice(&self.key)
                .ok()?
                .decrypt(Nonce::from_slice(&nonce), payload)
                .ok(),
            AeadSuite::Aes256GcmSha384 => Aes256Gcm::new_from_slice(&self.key)
                .ok()?
                .decrypt(Nonce::from_slice(&nonce), payload)
                .ok(),
            AeadSuite::Chacha20Poly1305Sha256 => ChaCha20Poly1305::new_from_slice(&self.key)
                .ok()?
                .decrypt(chacha20poly1305::Nonce::from_slice(&nonce), payload)
                .ok(),
        }
    }
}

/// `HKDF-Expand-Label` per RFC 8446 §7.1. The wire-format `HkdfLabel`
/// struct is:
///   uint16 length
///   opaque label<7..255>     // "tls13 " + label
///   opaque context<0..255>
fn hkdf_expand_label(
    suite: AeadSuite,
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
    match suite {
        AeadSuite::Aes128GcmSha256 | AeadSuite::Chacha20Poly1305Sha256 => {
            let hk = Hkdf::<Sha256>::from_prk(secret).ok()?;
            hk.expand(&info, &mut out).ok()?;
        }
        AeadSuite::Aes256GcmSha384 => {
            let hk = Hkdf::<Sha384>::from_prk(secret).ok()?;
            hk.expand(&info, &mut out).ok()?;
        }
    }
    Some(out)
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
    /// Handshake keys installed. `finished_seen=true` once we have
    /// successfully decrypted a record under these keys that
    /// contains a `Finished` handshake message (`handshake_type =
    /// 20`). After that boundary the wire's NEXT record on this
    /// direction is application-keyed, and we should promote
    /// (when app secret is available).
    Handshake {
        keys: DirectionKeys,
        finished_seen: bool,
    },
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

/// One TLS 1.3 session's worth of decryption state. Held inside the
/// `Flow` next to the TCP reassembly buffers.
#[derive(Debug)]
pub struct TlsState {
    keylog: Arc<KeylogStore>,
    /// Filled in once the `ClientHello` is observed; needed to look
    /// the session up in the keylog.
    client_random: Option<[u8; 32]>,
    /// Filled in once the `ServerHello` is observed.
    suite: Option<AeadSuite>,
    /// Per-direction keys + sequence numbers.
    c2s: DirectionState,
    s2c: DirectionState,
    /// Captured handshake messages so far, surfaced for diagnostics.
    /// Bounded.
    last_events: VecDeque<&'static str>,
    /// One-shot guard for the `hello_parse_failed` warn — silent
    /// `ClientHello`/`ServerHello` parse failure would otherwise leave
    /// the flow stuck producing zero plaintext and zero logs.
    hello_parse_warned: bool,
    /// One-shot guard for the AEAD-failure warn. Without this, a
    /// busy flow can spam thousands of log lines on a single key
    /// desync.
    aead_fail_warned: bool,
    /// Per-direction encrypted records we observed while in `NoKeys`
    /// (the keylog watcher hadn't caught up yet). When keys finally
    /// install, we drain and replay these in order so a fast
    /// loopback handshake doesn't lose the entire encrypted flight
    /// to the 250 ms watcher poll. Bounded so a permanently-keyless
    /// flow can't consume unbounded memory.
    pending_c2s: VecDeque<([u8; 5], Vec<u8>)>,
    pending_s2c: VecDeque<([u8; 5], Vec<u8>)>,
}

const MAX_EVENT_TRACE: usize = 16;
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
            c2s: DirectionState::NoKeys,
            s2c: DirectionState::NoKeys,
            last_events: VecDeque::with_capacity(MAX_EVENT_TRACE),
            hello_parse_warned: false,
            aead_fail_warned: false,
            pending_c2s: VecDeque::new(),
            pending_s2c: VecDeque::new(),
        }
    }

    fn push_event(&mut self, evt: &'static str) {
        if self.last_events.len() == MAX_EVENT_TRACE {
            self.last_events.pop_front();
        }
        self.last_events.push_back(evt);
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
        while buf.len() >= TLS_RECORD_HEADER_LEN {
            let content_type = buf[0];
            let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            // Sanity: TLS record body capped at 2^14 + 256 (1.3 max).
            if len > (1 << 14) + 256 {
                warn!(
                    content_type,
                    len, "passive_tls: record length absurd, dropping flow"
                );
                return false;
            }
            if buf.len() < TLS_RECORD_HEADER_LEN + len {
                break; // wait for more bytes
            }
            let mut header = [0u8; 5];
            header.copy_from_slice(&buf[..5]);
            let body = buf[TLS_RECORD_HEADER_LEN..TLS_RECORD_HEADER_LEN + len].to_vec();
            buf.advance(TLS_RECORD_HEADER_LEN + len);
            self.handle_record(dir, content_type, header, &body, plaintext_out);
            if matches!(self.c2s, DirectionState::Aborted)
                && matches!(self.s2c, DirectionState::Aborted)
            {
                return false;
            }
        }
        true
    }

    fn handle_record(
        &mut self,
        dir: TlsDir,
        content_type: u8,
        header: [u8; 5],
        body: &[u8],
        plaintext_out: &mut bytes::BytesMut,
    ) {
        match content_type {
            TLS_CONTENT_TYPE_HANDSHAKE => {
                // Plaintext handshake records carry `ClientHello` /
                // `ServerHello`. After `ServerHello` we're supposed
                // to see encrypted handshake records (content_type =
                // 0x16 but actually carry application_data on the
                // wire — pnet sees those as 0x17. Handshake records
                // here are only the pre-keys plaintext flight.)
                self.parse_plaintext_handshake(dir, body);
            }
            TLS_CONTENT_TYPE_APPLICATION_DATA => {
                self.decrypt_application(dir, header, body, plaintext_out);
            }
            // change_cipher_spec (TLS 1.3 middlebox-traversal noise),
            // alert (0x15), and unknown content types all flow through
            // here. We deliberately don't react to alerts; if a fatal
            // alert is followed by a connection drop, our flow simply
            // ends. Unknown types are silently dropped — defensive.
            _ => {}
        }
    }

    fn parse_plaintext_handshake(&mut self, dir: TlsDir, body: &[u8]) {
        // body = HandshakeType(1) + length(3) + content
        if body.len() < 4 {
            return;
        }
        let hs_type = body[0];
        let hs_len = (u32::from(body[1]) << 16) | (u32::from(body[2]) << 8) | u32::from(body[3]);
        let total = 4 + hs_len as usize;
        if body.len() < total {
            return;
        }
        let content = &body[4..total];
        match hs_type {
            0x01 if dir == TlsDir::ClientToServer => {
                match parse_tls_handshake_msg_client_hello(content) {
                    Ok((_, TlsMessageHandshake::ClientHello(ch))) if ch.random.len() == 32 => {
                        let mut r = [0u8; 32];
                        r.copy_from_slice(ch.random);
                        self.client_random = Some(r);
                        self.push_event("client_hello");
                    }
                    other => {
                        // Parse failure here is the kind of silence that
                        // strands the whole flow — without `client_random`
                        // we can never look up keys. Warn once per flow
                        // (`hello_parse_warned` gates) so a user grepping
                        // the log can see "TLS observed but never decoded".
                        if !self.hello_parse_warned {
                            let head = hex::encode(&content[..content.len().min(32)]);
                            warn!(
                                ?other,
                                head,
                                "passive_tls: ClientHello parse failed, flow will never decrypt"
                            );
                            self.hello_parse_warned = true;
                        }
                    }
                }
            }
            0x02 if dir == TlsDir::ServerToClient => {
                match parse_tls_handshake_msg_server_hello(content) {
                    Ok((_, TlsMessageHandshake::ServerHello(sh))) => {
                        let suite = AeadSuite::from_id(sh.cipher);
                        if suite.is_none() {
                            debug!(
                                cipher = sh.cipher.0,
                                "passive_tls: unsupported TLS 1.3 cipher suite"
                            );
                        }
                        self.suite = suite;
                        self.push_event("server_hello");
                        // ServerHello marks the boundary: from here on,
                        // records are encrypted. Try to install keys now
                        // (the keylog might already have them — clients
                        // append the line before they send the first
                        // encrypted record).
                        self.try_install_keys();
                    }
                    other => {
                        if !self.hello_parse_warned {
                            let head = hex::encode(&content[..content.len().min(32)]);
                            warn!(
                                ?other,
                                head,
                                "passive_tls: ServerHello parse failed, flow will never decrypt"
                            );
                            self.hello_parse_warned = true;
                        }
                    }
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
        let state_before = direction_state_kind(self.direction_state(dir));
        // ONLY install on NoKeys here. Do NOT try-promote on Handshake
        // state — the post-Finished signal at the bottom of this
        // function (when inner-content == HANDSHAKE under handshake
        // keys) is the canonical Handshake → Application transition.
        // The keylog ingest callback also calls try_drain_pending
        // which handles the late-app-secret case.
        if matches!(state_before, DirectionStateKind::NoKeys) {
            self.try_install_keys();
        }
        let state_after = direction_state_kind(self.direction_state(dir));

        // If keys still aren't available, buffer this record and bail.
        // When keys finally land on a later call (or on the explicit
        // drain below), we'll replay everything we held.
        if matches!(state_after, DirectionStateKind::NoKeys) {
            let queue = match dir {
                TlsDir::ClientToServer => &mut self.pending_c2s,
                TlsDir::ServerToClient => &mut self.pending_s2c,
            };
            if queue.len() < MAX_PENDING_RECORDS {
                queue.push_back((header, body.to_vec()));
            }
            return;
        }

        // We just transitioned NoKeys → keyed. Drain the buffered
        // records in order BEFORE processing the current one, so the
        // peer's wire sequence (seq=0, 1, 2, …) matches our
        // freshly-installed keys.seq=0 starting from the first
        // buffered record.
        if matches!(state_before, DirectionStateKind::NoKeys) {
            let drained: VecDeque<([u8; 5], Vec<u8>)> = match dir {
                TlsDir::ClientToServer => std::mem::take(&mut self.pending_c2s),
                TlsDir::ServerToClient => std::mem::take(&mut self.pending_s2c),
            };
            if !drained.is_empty() {
                info!(
                    ?dir,
                    count = drained.len(),
                    "passive_tls: replaying buffered records after late key install"
                );
                let mut retain: VecDeque<([u8; 5], Vec<u8>)> = VecDeque::new();
                let mut aborted = false;
                for (h, b) in drained {
                    match self.decrypt_one_record(dir, h, &b, plaintext_out) {
                        Ok(true) => { /* consumed */ }
                        Ok(false) => {
                            // State says "not ready" (e.g. need app
                            // secret) — re-buffer for next event.
                            retain.push_back((h, b));
                        }
                        Err(()) => {
                            // Direction aborted by failed decrypt.
                            aborted = true;
                            break;
                        }
                    }
                }
                match dir {
                    TlsDir::ClientToServer => self.pending_c2s = retain,
                    TlsDir::ServerToClient => self.pending_s2c = retain,
                }
                if aborted {
                    return;
                }
            }
        }

        // Live record path. If the state machine says "not ready"
        // (Handshake{finished_seen:true} with app secret missing,
        // or NoKeys when post-install couldn't help), push to
        // pending so the next keylog event can drive a successful
        // replay.
        match self.decrypt_one_record(dir, header, body, plaintext_out) {
            Ok(true) | Err(()) => {}
            Ok(false) => {
                let queue = match dir {
                    TlsDir::ClientToServer => &mut self.pending_c2s,
                    TlsDir::ServerToClient => &mut self.pending_s2c,
                };
                if queue.len() < MAX_PENDING_RECORDS {
                    queue.push_back((header, body.to_vec()));
                }
            }
        }
    }

    /// Inner decrypt path for a single TLS record. Shared between
    /// the live record path and the replay-from-pending path.
    ///
    /// `is_replay` softens the failure mode: during replay we expect
    /// some records to fail (the encrypted handshake flight we
    /// dropped through is keyed differently than our installed
    /// application keys). Failed replay attempts neither abort the
    /// direction nor advance the seq counter (the latter is enforced
    /// in `DirectionKeys::decrypt` itself), so the next replayed
    /// record retries from the same seq. Live records still abort
    /// on failure.
    /// Decrypt one TLS record. Outcome:
    /// - `Ok(true)`: decrypted + consumed (plaintext appended if app
    ///   data). Caller advances past this record.
    /// - `Ok(false)`: state isn't ready (`NoKeys`, or
    ///   `Handshake{finished_seen:true}` with app secret missing).
    ///   Caller buffers the record for retry on next key event.
    /// - `Err(())`: AEAD failed under correct-by-state keys → genuine
    ///   desync. Caller drops the record; direction is Aborted.
    fn decrypt_one_record(
        &mut self,
        dir: TlsDir,
        header: [u8; 5],
        body: &[u8],
        plaintext_out: &mut bytes::BytesMut,
    ) -> Result<bool, ()> {
        // Pre-check: if we've seen Finished, the next record should
        // be application-keyed. Try to promote BEFORE decrypting;
        // if the app secret isn't available yet, buffer.
        if matches!(
            direction_state_kind(self.direction_state(dir)),
            DirectionStateKind::Handshake
        ) {
            // `if let` pattern across mutable references is awkward
            // here — check the flag first, then call promote.
            let pending_promote = matches!(
                self.direction_state(dir),
                DirectionState::Handshake {
                    finished_seen: true,
                    ..
                }
            );
            if pending_promote {
                self.try_promote_to_application(dir);
                // If still Handshake (app secret missing), buffer.
                if matches!(
                    direction_state_kind(self.direction_state(dir)),
                    DirectionStateKind::Handshake
                ) {
                    return Ok(false);
                }
            }
        }

        // Phase 1: attempt decrypt within a scope that mut-borrows
        // self.{c2s|s2c}. Return outcome via Result so the post-
        // phase can call other &mut self methods (warn, push_event)
        // outside the borrow.
        let outcome: Result<(Vec<u8>, bool), (bool, u64)> = {
            let state = match dir {
                TlsDir::ClientToServer => &mut self.c2s,
                TlsDir::ServerToClient => &mut self.s2c,
            };
            let was_handshake = matches!(state, DirectionState::Handshake { .. });
            let keys = match state {
                DirectionState::Handshake { keys, .. } | DirectionState::Application(keys) => keys,
                DirectionState::NoKeys => return Ok(false),
                DirectionState::Aborted => return Err(()),
            };
            let seq_at_attempt = keys.seq;
            if let Some(pt) = keys.decrypt(header, body) {
                Ok((pt, was_handshake))
            } else {
                *state = DirectionState::Aborted;
                Err((was_handshake, seq_at_attempt))
            }
        };

        let (plaintext, was_handshake_keys) = match outcome {
            Ok(v) => v,
            Err((was_handshake, seq)) => {
                self.warn_aead_failure_once(dir, was_handshake, seq);
                return Err(());
            }
        };

        let Some(type_pos) = plaintext.iter().rposition(|&b| b != 0) else {
            return Ok(true);
        };
        let true_type = plaintext[type_pos];
        let inner = &plaintext[..type_pos];
        match true_type {
            TLS_CONTENT_TYPE_APPLICATION_DATA => {
                plaintext_out.extend_from_slice(inner);
            }
            TLS_CONTENT_TYPE_HANDSHAKE
                if was_handshake_keys && contains_finished_message(inner) =>
            {
                let just_marked = {
                    let state = match dir {
                        TlsDir::ClientToServer => &mut self.c2s,
                        TlsDir::ServerToClient => &mut self.s2c,
                    };
                    match state {
                        DirectionState::Handshake {
                            finished_seen: seen @ false,
                            ..
                        } => {
                            *seen = true;
                            true
                        }
                        _ => false,
                    }
                };
                if just_marked {
                    self.push_event("finished_seen");
                }
            }
            _ => {}
        }
        Ok(true)
    }

    /// Borrow the direction's state. Helper that avoids borrow-checker
    /// gymnastics in callers that also want `&mut self` elsewhere.
    const fn direction_state(&self, dir: TlsDir) -> &DirectionState {
        match dir {
            TlsDir::ClientToServer => &self.c2s,
            TlsDir::ServerToClient => &self.s2c,
        }
    }

    /// Emit a single `warn!` per flow lifetime when AEAD decrypt
    /// fails. Includes the diagnostics a real desync investigation
    /// would need: direction, cipher suite, sequence number at the
    /// attempt, whether we were under handshake or application keys,
    /// and the `client_random` (so the user can grep the keylog).
    fn warn_aead_failure_once(&mut self, dir: TlsDir, under_handshake_keys: bool, seq: u64) {
        if self.aead_fail_warned {
            return;
        }
        self.aead_fail_warned = true;
        let cr = self.client_random.as_ref().map(hex::encode);
        warn!(
            ?dir,
            cipher = ?self.suite,
            seq,
            handshake_keys = under_handshake_keys,
            client_random = ?cr,
            "passive_tls: AEAD decrypt failed, aborting direction (other direction continues)"
        );
    }

    /// Install initial keys onto whichever direction is still
    /// `NoKeys`. Prefers `Handshake` keys (the typical post-ServerHello
    /// landing) so the EE/Cert/CertVerify/Finished flight decrypts
    /// correctly. Falls back to `Application` keys only when the
    /// handshake secret isn't in the keylog at all — that case implies
    /// the user attached the capture mid-session and we missed the
    /// handshake flight on the wire anyway.
    ///
    /// Crucially, does NOT promote `Handshake → Application`; that
    /// transition is driven by `try_promote_to_application` from the
    /// post-Finished signal. The eager-promote path was the original
    /// critical bug.
    fn try_install_keys(&mut self) {
        let Some(suite) = self.suite else { return };
        let Some(random) = self.client_random else {
            return;
        };
        let Some(secrets): Option<SessionSecrets> = self.keylog.get(&random) else {
            return;
        };
        install_initial(
            &mut self.c2s,
            suite,
            &secrets.client_traffic_secret_0,
            &secrets.client_handshake_traffic_secret,
            "c2s",
        );
        install_initial(
            &mut self.s2c,
            suite,
            &secrets.server_traffic_secret_0,
            &secrets.server_handshake_traffic_secret,
            "s2c",
        );
    }

    /// Move one direction from `Handshake { finished_seen: true }`
    /// to `Application`. Requires both: state must already have
    /// observed Finished AND the keylog must carry the matching
    /// `*_TRAFFIC_SECRET_0` line. No-op otherwise.
    fn try_promote_to_application(&mut self, dir: TlsDir) {
        let Some(suite) = self.suite else { return };
        let Some(random) = self.client_random else {
            return;
        };
        let Some(secrets): Option<SessionSecrets> = self.keylog.get(&random) else {
            return;
        };
        let (state, secret) = match dir {
            TlsDir::ClientToServer => (&mut self.c2s, &secrets.client_traffic_secret_0),
            TlsDir::ServerToClient => (&mut self.s2c, &secrets.server_traffic_secret_0),
        };
        // ONLY promote when we've seen Finished. Without that
        // signal, we'd be guessing at the key-rotation boundary
        // and likely jump too early.
        let DirectionState::Handshake {
            finished_seen: true,
            ..
        } = state
        else {
            return;
        };
        if secret.is_empty() {
            return;
        }
        if let Some(keys) = DirectionKeys::derive(suite, secret) {
            info!(?dir, "passive_tls: promoted Handshake → Application");
            *state = DirectionState::Application(keys);
        }
    }

    /// `true` once both directions have application-traffic keys —
    /// the typical "ready to decrypt Kafka" state. Derived from the
    /// two `DirectionState` fields rather than stored as a separate
    /// boolean (which used to drift if a mutator forgot to refresh it).
    #[must_use]
    #[allow(dead_code)] // exposed for future per-flow status surfacing
    pub const fn application_ready(&self) -> bool {
        matches!(self.c2s, DirectionState::Application(_))
            && matches!(self.s2c, DirectionState::Application(_))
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
        matches!(
            self.c2s,
            DirectionState::Application(_) | DirectionState::Aborted
        )
    }

    /// Event-driven drain. Called from `PassiveInner` whenever the
    /// keylog watcher signals new secrets have landed. Attempts to
    /// install/upgrade keys for `dir` and replays any buffered
    /// records into `plaintext_out`. Returns `true` if any
    /// plaintext was emitted (caller then slices Kafka frames from
    /// `plaintext_out`).
    pub fn try_drain_pending(&mut self, dir: TlsDir, plaintext_out: &mut bytes::BytesMut) -> bool {
        match direction_state_kind(self.direction_state(dir)) {
            DirectionStateKind::NoKeys => self.try_install_keys(),
            DirectionStateKind::Handshake => self.try_promote_to_application(dir),
            DirectionStateKind::Application | DirectionStateKind::Aborted => {}
        }
        if matches!(
            direction_state_kind(self.direction_state(dir)),
            DirectionStateKind::NoKeys | DirectionStateKind::Aborted
        ) {
            return false;
        }
        let drained: VecDeque<([u8; 5], Vec<u8>)> = match dir {
            TlsDir::ClientToServer => std::mem::take(&mut self.pending_c2s),
            TlsDir::ServerToClient => std::mem::take(&mut self.pending_s2c),
        };
        if drained.is_empty() {
            return false;
        }
        info!(
            ?dir,
            count = drained.len(),
            "passive_tls: keylog-triggered replay of buffered records"
        );
        let before_len = plaintext_out.len();
        let mut retain: VecDeque<([u8; 5], Vec<u8>)> = VecDeque::new();
        let mut aborted = false;
        for (h, b) in drained {
            match self.decrypt_one_record(dir, h, &b, plaintext_out) {
                Ok(true) => { /* consumed */ }
                Ok(false) => retain.push_back((h, b)),
                Err(()) => {
                    aborted = true;
                    break;
                }
            }
        }
        let _ = aborted;
        match dir {
            TlsDir::ClientToServer => self.pending_c2s = retain,
            TlsDir::ServerToClient => self.pending_s2c = retain,
        }
        plaintext_out.len() > before_len
    }
}

/// Flat projection of `DirectionState` used by `decrypt_application`
/// to decide whether to attempt a late key install — kept separate so
/// it doesn't carry the `DirectionKeys` payload (a copy would be
/// unnecessary).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectionStateKind {
    NoKeys,
    Handshake,
    Application,
    Aborted,
}

const fn direction_state_kind(state: &DirectionState) -> DirectionStateKind {
    match state {
        DirectionState::NoKeys => DirectionStateKind::NoKeys,
        DirectionState::Handshake { .. } => DirectionStateKind::Handshake,
        DirectionState::Application(_) => DirectionStateKind::Application,
        DirectionState::Aborted => DirectionStateKind::Aborted,
    }
}

/// Scan a decrypted handshake-record plaintext for the Finished
/// message (`handshake_type = 20`, RFC 8446 §4.4.4). TLS 1.3 may
/// coalesce multiple handshake messages into one record, so we walk
/// the whole plaintext rather than checking just the first byte.
fn contains_finished_message(plaintext: &[u8]) -> bool {
    let mut i = 0;
    while i + 4 <= plaintext.len() {
        let msg_type = plaintext[i];
        let len = (usize::from(plaintext[i + 1]) << 16)
            | (usize::from(plaintext[i + 2]) << 8)
            | usize::from(plaintext[i + 3]);
        if msg_type == 0x14 {
            return true;
        }
        let total = 4 + len;
        if i + total > plaintext.len() {
            break;
        }
        i += total;
    }
    false
}

/// Initial-keys helper shared by both directions in `try_install_keys`.
/// Prefers `Handshake` keys; falls back to `Application` only when the
/// handshake secret is missing entirely (mid-session attach).
fn install_initial(
    state: &mut DirectionState,
    suite: AeadSuite,
    app_secret: &[u8],
    handshake_secret: &[u8],
    dir_label: &'static str,
) {
    if !matches!(state, DirectionState::NoKeys) {
        return;
    }
    // We only follow flows where we saw the ClientHello (the TLS
    // sniff requires content_type 0x16). Given that, the records
    // we'll buffer are always the encrypted handshake flight first,
    // then app records. Install **Handshake** keys when available
    // and let the post-decrypt HANDSHAKE-typed signal in
    // `decrypt_application` drive the Handshake → Application
    // promotion via `try_promote_to_application`.
    //
    // The `app_secret`-only branch is a defensive fallback: if the
    // keylog ONLY has app secrets (Handshake was somehow skipped or
    // overwritten), at least install Application so we can attempt
    // to decode post-Finished traffic.
    if !handshake_secret.is_empty() {
        if let Some(keys) = DirectionKeys::derive(suite, handshake_secret) {
            info!(dir = dir_label, suite = ?suite, "passive_tls: installed Handshake keys");
            *state = DirectionState::Handshake {
                keys,
                finished_seen: false,
            };
        }
    } else if !app_secret.is_empty() {
        if let Some(keys) = DirectionKeys::derive(suite, app_secret) {
            info!(dir = dir_label, suite = ?suite, "passive_tls: installed Application keys (no handshake secret available)");
            *state = DirectionState::Application(keys);
        }
    }
}

/// Heuristic: a TCP byte stream starts with a TLS handshake iff the
/// first byte is `0x16` (handshake content type) and the legacy
/// version field looks like a known TLS major (`0x03 0x{01..04}`).
/// Called once per flow on the first non-empty payload of either
/// direction.
#[must_use]
pub fn looks_like_tls_handshake(first_payload: &[u8]) -> bool {
    if first_payload.len() < 5 {
        return false;
    }
    if first_payload[0] != TLS_CONTENT_TYPE_HANDSHAKE {
        return false;
    }
    if first_payload[1] != 0x03 {
        return false;
    }
    matches!(first_payload[2], 0x01..=0x04)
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
        inner_type: u8,
        seq: u64,
    ) -> Vec<u8> {
        use aes_gcm::aead::Aead as _;
        use aes_gcm::KeyInit as _;

        let key = hkdf_expand_label(suite, secret, b"key", &[], suite.key_len()).unwrap();
        let iv = hkdf_expand_label(suite, secret, b"iv", &[], AeadSuite::IV_LEN).unwrap();
        let mut nonce = iv;
        let seq_bytes = seq.to_be_bytes();
        for (i, b) in seq_bytes.iter().enumerate() {
            nonce[4 + i] ^= b;
        }

        let mut inner = inner_plaintext.to_vec();
        inner.push(inner_type);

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

        let secrets = crate::keylog::SessionSecrets {
            // Both secrets present. install_initial installs Handshake
            // first; the post-Finished signal in decrypt_application
            // (`TLS_CONTENT_TYPE_HANDSHAKE` inner content under
            // handshake keys) triggers the Handshake → Application
            // promotion, and we then decrypt the app record at app
            // seq=0.
            server_handshake_traffic_secret: s2c_handshake.clone(),
            server_traffic_secret_0: s2c_application.clone(),
            client_handshake_traffic_secret: vec![0x33; secret_len],
            client_traffic_secret_0: vec![0x44; secret_len],
            client_random_legacy_master: Vec::new(),
        };

        let store = Arc::new(KeylogStore::new());
        store.insert_for_test(&client_random, secrets);

        let mut state = TlsState::new(Arc::clone(&store));
        state.client_random = Some(client_random);
        state.suite = Some(suite);
        state.try_install_keys();

        // Handshake-first priority — both directions install Handshake.
        assert!(matches!(state.s2c, DirectionState::Handshake { .. }));
        assert!(matches!(state.c2s, DirectionState::Handshake { .. }));

        // Wire sequence on s2c: (1) handshake-typed record under
        // handshake keys (simulates Finished/NewSessionTicket → drives
        // promotion); (2) Kafka frame under app keys, app-seq=0.
        let finished_record = encrypt_app_record(
            suite,
            &s2c_handshake,
            &[0x14, 0x00, 0x00, 0x20],
            TLS_CONTENT_TYPE_HANDSHAKE,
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
            TLS_CONTENT_TYPE_APPLICATION_DATA,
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
            matches!(state.s2c, DirectionState::Application(_)),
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
    /// signal under them, then — without the app secret — we stay
    /// in Handshake (no application promotion possible). The flow is
    /// still alive but produces no Kafka plaintext until the app
    /// secret lands.
    #[test]
    fn handshake_only_keylog_stays_in_handshake_until_app_secret_lands() {
        let suite = AeadSuite::Aes128GcmSha256;
        let client_random = [0xDDu8; 32];
        let s2c_handshake = vec![0x99; 32];
        let secrets = crate::keylog::SessionSecrets {
            server_handshake_traffic_secret: s2c_handshake.clone(),
            client_handshake_traffic_secret: vec![0x88; 32],
            ..Default::default()
        };
        let store = Arc::new(KeylogStore::new());
        store.insert_for_test(&client_random, secrets);

        let mut state = TlsState::new(Arc::clone(&store));
        state.client_random = Some(client_random);
        state.suite = Some(suite);
        state.try_install_keys();
        assert!(matches!(state.s2c, DirectionState::Handshake { .. }));

        // Post-Finished signal under handshake keys.
        let finished_record = encrypt_app_record(
            suite,
            &s2c_handshake,
            &[0x14, 0x00, 0x00, 0x20],
            TLS_CONTENT_TYPE_HANDSHAKE,
            0,
        );
        let mut tcp_buf = bytes::BytesMut::from(&finished_record[..]);
        let mut plaintext_out = bytes::BytesMut::new();
        let alive = state.ingest(TlsDir::ServerToClient, &mut tcp_buf, &mut plaintext_out);
        assert!(alive);
        // Without app secret, can't promote. Stays in Handshake.
        assert!(matches!(state.s2c, DirectionState::Handshake { .. }));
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
        // is better than no conversation in the common case where
        // we start capture mid-flight and the first record we
        // attempt under our (Application) keys is actually still
        // handshake-keyed on the wire.
        let suite = AeadSuite::Aes128GcmSha256;
        let client_random = [0xBBu8; 32];
        let secrets = crate::keylog::SessionSecrets {
            server_traffic_secret_0: vec![0x55; 32],
            client_traffic_secret_0: vec![0x66; 32],
            ..Default::default()
        };
        let store = Arc::new(KeylogStore::new());
        store.insert_for_test(&client_random, secrets);
        let mut state = TlsState::new(Arc::clone(&store));
        state.client_random = Some(client_random);
        state.suite = Some(suite);
        state.try_install_keys();
        assert!(matches!(state.s2c, DirectionState::Application(_)));
        assert!(matches!(state.c2s, DirectionState::Application(_)));

        let mut tcp_buf = bytes::BytesMut::new();
        tcp_buf.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x18]);
        tcp_buf.extend_from_slice(&[0u8; 24]);
        let mut plaintext_out = bytes::BytesMut::new();
        let alive = state.ingest(TlsDir::ServerToClient, &mut tcp_buf, &mut plaintext_out);

        assert!(alive, "single-direction failure should not kill the flow");
        assert!(matches!(state.s2c, DirectionState::Aborted));
        assert!(
            !matches!(state.c2s, DirectionState::Aborted),
            "client direction must NOT be aborted by a server-side failure"
        );
    }

    #[test]
    fn hkdf_expand_label_is_deterministic_for_zero_prk() {
        let suite = AeadSuite::Aes128GcmSha256;
        let secret = [0u8; 32];
        let out = hkdf_expand_label(suite, &secret, b"key", &[], 16).unwrap();
        let out2 = hkdf_expand_label(suite, &secret, b"key", &[], 16).unwrap();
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

        let key = hkdf_expand_label(AeadSuite::Aes128GcmSha256, &prk, b"key", &[], 16).unwrap();
        assert_eq!(
            hex::encode(&key),
            hex::encode(&expected_key),
            "HKDF-Expand-Label key derivation does not match RFC 8448 §3"
        );

        let iv = hkdf_expand_label(
            AeadSuite::Aes128GcmSha256,
            &prk,
            b"iv",
            &[],
            AeadSuite::IV_LEN,
        )
        .unwrap();
        assert_eq!(
            hex::encode(&iv),
            hex::encode(&expected_iv),
            "HKDF-Expand-Label iv derivation does not match RFC 8448 §3"
        );
    }
}
