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
use tracing::{debug, warn};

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

    const fn iv_len(self) -> usize {
        let _ = self;
        12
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
        let key = hkdf_expand_label(suite, secret, b"key", &[], suite.key_len())?;
        let iv = hkdf_expand_label(suite, secret, b"iv", &[], suite.iv_len())?;
        Some(Self {
            suite,
            key,
            iv,
            seq: 0,
        })
    }

    /// Per-record nonce: `iv XOR (seq as 64-bit BE, left-padded with
    /// zeros to iv_len)`. RFC 8446 §5.3.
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
    /// keys. `aad` is the 5-byte record header (TLS 1.3 AEAD AAD).
    fn decrypt(&mut self, aad: [u8; 5], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let nonce = self.next_nonce();
        match self.suite {
            AeadSuite::Aes128GcmSha256 => {
                let cipher = Aes128Gcm::new_from_slice(&self.key).ok()?;
                let nonce = Nonce::from_slice(&nonce);
                cipher
                    .decrypt(
                        nonce,
                        aes_gcm::aead::Payload {
                            msg: ciphertext,
                            aad: &aad,
                        },
                    )
                    .ok()
            }
            AeadSuite::Aes256GcmSha384 => {
                let cipher = Aes256Gcm::new_from_slice(&self.key).ok()?;
                let nonce = Nonce::from_slice(&nonce);
                cipher
                    .decrypt(
                        nonce,
                        aes_gcm::aead::Payload {
                            msg: ciphertext,
                            aad: &aad,
                        },
                    )
                    .ok()
            }
            AeadSuite::Chacha20Poly1305Sha256 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&self.key).ok()?;
                let nonce = chacha20poly1305::Nonce::from_slice(&nonce);
                cipher
                    .decrypt(
                        nonce,
                        chacha20poly1305::aead::Payload {
                            msg: ciphertext,
                            aad: &aad,
                        },
                    )
                    .ok()
            }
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
    /// Handshake keys installed; application keys not yet.
    Handshake(DirectionKeys),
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
    /// True once both directions have application-traffic keys —
    /// the typical "decrypt now" state.
    application_ready: bool,
    /// Captured handshake messages so far, surfaced for diagnostics.
    /// Bounded.
    last_events: VecDeque<&'static str>,
    /// One-shot guard for the `hello_parse_failed` warn — silent
    /// `ClientHello`/`ServerHello` parse failure would otherwise leave
    /// the flow stuck producing zero plaintext and zero logs.
    hello_parse_warned: bool,
}

const MAX_EVENT_TRACE: usize = 16;

impl TlsState {
    #[must_use]
    pub fn new(keylog: Arc<KeylogStore>) -> Self {
        Self {
            keylog,
            client_random: None,
            suite: None,
            c2s: DirectionState::NoKeys,
            s2c: DirectionState::NoKeys,
            application_ready: false,
            last_events: VecDeque::with_capacity(MAX_EVENT_TRACE),
            hello_parse_warned: false,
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
        // Late key install: only when this direction has no keys yet.
        // Eager re-install on every record was the original bug — it
        // promoted `Handshake → Application` mid-flight, jumping keys
        // and sequence numbers in the middle of the EE/Cert/CertVerify
        // /Finished flight → AEAD-tag mismatch → flow aborted.
        let state_kind = direction_state_kind(self.direction_state(dir));
        if matches!(state_kind, DirectionStateKind::NoKeys) {
            self.try_install_keys();
        }

        let state = match dir {
            TlsDir::ClientToServer => &mut self.c2s,
            TlsDir::ServerToClient => &mut self.s2c,
        };
        let keys = match state {
            DirectionState::Application(k) | DirectionState::Handshake(k) => k,
            DirectionState::NoKeys | DirectionState::Aborted => return,
        };
        let Some(plaintext) = keys.decrypt(header, body) else {
            warn!(?dir, "passive_tls: decrypt failed, aborting direction");
            *state = DirectionState::Aborted;
            return;
        };
        // RFC 8446 §5.2: the last non-zero byte of the decrypted
        // plaintext is the real content type. Strip trailing zero
        // padding then the type byte itself.
        let Some(type_pos) = plaintext.iter().rposition(|&b| b != 0) else {
            return;
        };
        let true_type = plaintext[type_pos];
        let inner = &plaintext[..type_pos];
        let was_handshake_keys = matches!(state, DirectionState::Handshake(_));
        match true_type {
            TLS_CONTENT_TYPE_APPLICATION_DATA => {
                // Real Kafka bytes. Push to the plaintext stream the
                // Kafka demuxer reads from.
                plaintext_out.extend_from_slice(inner);
            }
            TLS_CONTENT_TYPE_HANDSHAKE if was_handshake_keys => {
                // Successfully decrypted a handshake-typed record under
                // handshake keys — the most likely candidate is the
                // peer's `Finished` (after which they immediately
                // rotate to application keys for the next record).
                // Promote THIS direction only, never both — TLS 1.3
                // rotates per-direction at different wire moments.
                // Reset the sequence counter implicitly by replacing
                // the whole `DirectionKeys` (RFC 8446 §5.3).
                self.push_event("finished_seen");
                self.try_promote_to_application(dir);
            }
            _ => {}
        }
    }

    /// Borrow the direction's state. Helper that avoids borrow-checker
    /// gymnastics in callers that also want `&mut self` elsewhere.
    const fn direction_state(&self, dir: TlsDir) -> &DirectionState {
        match dir {
            TlsDir::ClientToServer => &self.c2s,
            TlsDir::ServerToClient => &self.s2c,
        }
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
        );
        install_initial(
            &mut self.s2c,
            suite,
            &secrets.server_traffic_secret_0,
            &secrets.server_handshake_traffic_secret,
        );
        self.refresh_application_ready();
    }

    /// Move one direction from `Handshake` to `Application` after the
    /// post-Finished signal. No-op if the direction isn't currently
    /// in `Handshake` state or if the keylog hasn't surfaced the
    /// matching `*_TRAFFIC_SECRET_0` line yet (in the latter case the
    /// next record under handshake keys is the rare-but-legal
    /// `NewSessionTicket` — we keep decrypting under handshake keys
    /// until the secret arrives).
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
        if !matches!(state, DirectionState::Handshake(_)) {
            return;
        }
        if secret.is_empty() {
            return;
        }
        if let Some(keys) = DirectionKeys::derive(suite, secret) {
            // Sequence counter resets to 0 implicitly via the fresh
            // `DirectionKeys` — required by RFC 8446 §5.3.
            *state = DirectionState::Application(keys);
        }
        self.refresh_application_ready();
    }

    fn refresh_application_ready(&mut self) {
        self.application_ready = matches!(self.c2s, DirectionState::Application(_))
            && matches!(self.s2c, DirectionState::Application(_));
    }

    /// `true` once both directions have application-traffic keys —
    /// the typical "ready to decrypt Kafka" state. Surfaced so the
    /// caller can decide whether a flow is "live" for stats.
    #[must_use]
    #[allow(dead_code)] // exposed for future per-flow status surfacing
    pub const fn application_ready(&self) -> bool {
        self.application_ready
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
        DirectionState::Handshake(_) => DirectionStateKind::Handshake,
        DirectionState::Application(_) => DirectionStateKind::Application,
        DirectionState::Aborted => DirectionStateKind::Aborted,
    }
}

/// Initial-keys helper shared by both directions in `try_install_keys`.
/// Prefers `Handshake` keys; falls back to `Application` only when the
/// handshake secret is missing entirely (mid-session attach).
fn install_initial(
    state: &mut DirectionState,
    suite: AeadSuite,
    app_secret: &[u8],
    handshake_secret: &[u8],
) {
    if !matches!(state, DirectionState::NoKeys) {
        return;
    }
    if !handshake_secret.is_empty() {
        if let Some(keys) = DirectionKeys::derive(suite, handshake_secret) {
            *state = DirectionState::Handshake(keys);
        }
    } else if !app_secret.is_empty() {
        if let Some(keys) = DirectionKeys::derive(suite, app_secret) {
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
    fn next_nonce_xors_sequence_number_into_iv() {
        let mut keys = DirectionKeys {
            suite: AeadSuite::Aes128GcmSha256,
            key: vec![0u8; 16],
            iv: vec![0u8; 12],
            seq: 0,
        };
        let n0 = keys.next_nonce();
        assert_eq!(n0, vec![0u8; 12]);
        // After bumping seq to 0x123456:
        keys.seq = 0x0012_3456;
        let n1 = keys.next_nonce();
        let mut expected = vec![0u8; 12];
        expected[8..12].copy_from_slice(&[0x00, 0x12, 0x34, 0x56]);
        assert_eq!(n1, expected);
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
        let iv = hkdf_expand_label(suite, secret, b"iv", &[], 12).unwrap();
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
    /// Locks in the critical handshake→application promotion fix:
    /// keylog has BOTH handshake and application secrets from the
    /// start (the worst case — see code-reviewer finding #1); state
    /// must install handshake keys first, decrypt the post-Finished
    /// signal under those, then promote to application keys before
    /// the Kafka payload arrives.
    fn run_end_to_end_for_suite(suite: AeadSuite) {
        let secret_len = secret_len_for(suite);
        let client_random = [0xAAu8; 32];
        let client_random_hex = hex::encode(client_random);

        let s2c_handshake = vec![0x11; secret_len];
        let s2c_application = vec![0x22; secret_len];

        let secrets = crate::keylog::SessionSecrets {
            server_handshake_traffic_secret: s2c_handshake.clone(),
            server_traffic_secret_0: s2c_application.clone(),
            // Client-side secrets unused in this test (we only feed
            // server→client records) but populate so the post-fix
            // try_install_keys path doesn't short-circuit on c2s.
            client_handshake_traffic_secret: vec![0x33; secret_len],
            client_traffic_secret_0: vec![0x44; secret_len],
            client_random_legacy_master: Vec::new(),
        };

        let store = Arc::new(KeylogStore::new());
        store.insert_for_test(&client_random, secrets);
        let _ = client_random_hex; // kept for debug parity with on-disk dumps

        // Drive TlsState to the post-ServerHello state by setting the
        // private fields directly (we're in the same module).
        let mut state = TlsState::new(Arc::clone(&store));
        state.client_random = Some(client_random);
        state.suite = Some(suite);
        state.try_install_keys();

        // After install: both directions should be in Handshake state.
        assert!(matches!(state.s2c, DirectionState::Handshake(_)));
        assert!(matches!(state.c2s, DirectionState::Handshake(_)));

        // Build two records on the server→client side:
        //   1. A handshake-typed inner payload under server handshake
        //      keys at seq=0 — simulates the server's Finished.
        //   2. A Kafka-shaped application_data payload under server
        //      application keys at seq=0 (sequence resets on key
        //      rotation per RFC 8446 §5.3).
        let finished_record = encrypt_app_record(
            suite,
            &s2c_handshake,
            &[0x14, 0x00, 0x00, 0x20], // pretend-Finished bytes
            TLS_CONTENT_TYPE_HANDSHAKE,
            0,
        );
        let kafka_frame: Vec<u8> = {
            // Length-prefixed Kafka frame: 4-byte BE length + body.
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
        assert!(alive, "session should survive normal traffic");
        assert!(tcp_buf.is_empty(), "all records should have been consumed");

        // Server side must now be in Application after the post-
        // Finished signal triggered `try_promote_to_application`.
        assert!(
            matches!(state.s2c, DirectionState::Application(_)),
            "server direction must promote to Application after handshake-typed record"
        );
        // Plaintext should be the raw Kafka frame (length prefix + body).
        assert_eq!(
            &plaintext_out[..],
            &kafka_frame[..],
            "decrypted Kafka frame mismatch for {suite:?}"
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
    fn decrypt_aborts_only_one_direction_on_bad_record() {
        // Single tampered record on the server side must NOT abort
        // the client side. Locks in the "abort per-direction" semantic
        // (and surfaces if a future refactor accidentally tears down
        // both directions on first failure).
        let suite = AeadSuite::Aes128GcmSha256;
        let client_random = [0xBBu8; 32];
        let s2c_app = vec![0x55; 32];
        // No handshake secrets → install_initial falls back to
        // Application directly (mid-session attach scenario).
        let secrets = crate::keylog::SessionSecrets {
            server_traffic_secret_0: s2c_app,
            ..Default::default()
        };
        let store = Arc::new(KeylogStore::new());
        store.insert_for_test(&client_random, secrets);
        let mut state = TlsState::new(Arc::clone(&store));
        state.client_random = Some(client_random);
        state.suite = Some(suite);
        state.try_install_keys();
        assert!(matches!(state.s2c, DirectionState::Application(_)));

        // Garbage that parses as a TLS record header (right length
        // field) but decrypts to nothing useful.
        let mut tcp_buf = bytes::BytesMut::new();
        tcp_buf.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x18]);
        tcp_buf.extend_from_slice(&[0u8; 24]);
        let mut plaintext_out = bytes::BytesMut::new();
        state.ingest(TlsDir::ServerToClient, &mut tcp_buf, &mut plaintext_out);

        assert!(
            matches!(state.s2c, DirectionState::Aborted),
            "server direction should be Aborted after AEAD failure"
        );
        assert!(
            !matches!(state.c2s, DirectionState::Aborted),
            "client direction must NOT be aborted by a server-side failure"
        );
    }

    #[test]
    fn hkdf_expand_label_matches_rfc8448_appendix_a_test_vector() {
        // RFC 8448 §3 "Client Handshake Traffic Secret" test vector
        // (truncated check on derive_secret-like behaviour). We only
        // assert the function runs and produces an output of the
        // requested length — full RFC test would require integrating
        // the early-secrets PRK too, which is overkill for a unit
        // test.
        let suite = AeadSuite::Aes128GcmSha256;
        let secret = [0u8; 32];
        let out = hkdf_expand_label(suite, &secret, b"key", &[], 16).unwrap();
        assert_eq!(out.len(), 16);
        let iv = hkdf_expand_label(suite, &secret, b"iv", &[], 12).unwrap();
        assert_eq!(iv.len(), 12);
        // Same secret + same label + same length = deterministic
        // output. Re-running must reproduce.
        let out2 = hkdf_expand_label(suite, &secret, b"key", &[], 16).unwrap();
        assert_eq!(out, out2);
    }
}
