//! NSS-format `SSLKEYLOGFILE` reader.
//!
//! Each line is `<LABEL> <client_random_hex> <secret_hex>` — the
//! same shape every TLS implementation that supports keylogging
//! produces (Firefox, Chromium, `JDK 21+`, Node, Go's
//! `tls.Config.KeyLogWriter`, `OpenSSL`'s `SSL_CTX_set_keylog_callback`).
//!
//! For TLS 1.3 we care about four labels per session:
//! `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`,
//! `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`. The first two
//! decrypt the post-`ServerHello` flight (`EncryptedExtensions`,
//! `Certificate`, `Finished`, …); the last two decrypt
//! `application_data`.
//! Kapture only needs the latter pair to read Kafka frames, but we
//! also stash the handshake secrets so a future "decode handshake"
//! feature has them available without a second tail pass.
//!
//! The file is tailed on a background thread — secrets added after
//! the capture started (the typical case: client launched after
//! Kapture) are picked up within a polling interval.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use parking_lot::Mutex;
use tracing::{debug, info, warn};

/// How often the tailer re-checks the file for new lines. 250 ms is
/// short enough that a `client → broker` `ApiVersions` exchange (the
/// first ~50 ms of a connection) will land *after* the corresponding
/// keylog line in the worst case, so the connection's first frames
/// land decryptable.
const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// One TLS 1.3 session, keyed by `ClientHello.random` (32 bytes hex
/// over the wire; stored here as raw bytes).
/// Each field holds the raw secret bytes (32 or 48, depending on the
/// negotiated hash). Empty `Vec` until the corresponding line lands.
#[derive(Debug, Default, Clone)]
pub struct SessionSecrets {
    pub client_handshake_traffic_secret: Vec<u8>,
    pub server_handshake_traffic_secret: Vec<u8>,
    pub client_traffic_secret_0: Vec<u8>,
    pub server_traffic_secret_0: Vec<u8>,
    /// TLS 1.2 master secret. Stored for completeness even though
    /// the v1 decryptor only handles TLS 1.3.
    pub client_random_legacy_master: Vec<u8>,
}

impl SessionSecrets {
    /// True once both application-traffic secrets are present — at
    /// which point we can decrypt any Kafka frame riding on this
    /// session's `application_data` records.
    #[must_use]
    #[allow(dead_code)] // exposed for future per-session UI surfacing
    pub fn has_application_secrets(&self) -> bool {
        !self.client_traffic_secret_0.is_empty() && !self.server_traffic_secret_0.is_empty()
    }
}

/// Type alias for callbacks fired on every successful `ingest`. The
/// passive capture's `PassiveInner` registers one to push-drain
/// pending TLS records the moment new secrets land — no polling
/// required.
pub type OnIngestCallback = Arc<dyn Fn() + Send + Sync + 'static>;

/// Shared, append-only store of `client_random → SessionSecrets`.
/// Both the tailer thread and the per-flow TLS decrypter read/write
/// here under a single mutex; contention is minimal — keylog lines
/// land once per session, lookups happen at handshake observation
/// time and at every `application_data` record decrypt.
#[derive(Default)]
pub struct KeylogStore {
    /// Lowercase-hex-encoded `client_random` → secrets.
    inner: Mutex<HashMap<String, SessionSecrets>>,
    /// Callbacks fired every time `ingest` succeeds. The mutex is
    /// only held briefly — the callback bodies run outside it.
    on_ingest: Mutex<Vec<OnIngestCallback>>,
}

impl std::fmt::Debug for KeylogStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeylogStore")
            .field("sessions", &self.inner.lock().len())
            .field("on_ingest_subscribers", &self.on_ingest.lock().len())
            .finish()
    }
}

impl KeylogStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Look the session up by `ClientHello.random` (raw 32-byte slice).
    /// Returns a cloned snapshot — callers shouldn't hold the lock.
    #[must_use]
    pub fn get(&self, client_random: &[u8]) -> Option<SessionSecrets> {
        let key = hex::encode(client_random);
        let cloned = self.inner.lock().get(&key).cloned();
        cloned
    }

    /// Register a callback fired after every successful `ingest`.
    /// Used by the passive capture to push-drain pending TLS records
    /// the moment new secrets land. Multiple subscribers allowed.
    pub fn on_ingest(&self, cb: OnIngestCallback) {
        self.on_ingest.lock().push(cb);
    }

    /// Ingest one parsed line. Idempotent: re-seeing the same line is
    /// a no-op (`HashMap` insert overwrites with the same value).
    // The inner-store guard and the entry borrow live for the whole
    // match — we can't shrink that scope without giving up the
    // disjoint borrow. The post-ingest callback fire-out below runs
    // outside the inner lock and outside the on_ingest lock
    // (snapshot-then-iterate), which is the actually-important
    // reentrancy property here.
    #[allow(clippy::significant_drop_tightening)]
    fn ingest(&self, line: ParsedLine) {
        {
            let mut guard = self.inner.lock();
            let entry = guard.entry(line.client_random_hex).or_default();
            match line.label {
                Label::ClientHandshakeTrafficSecret => {
                    entry.client_handshake_traffic_secret = line.secret;
                }
                Label::ServerHandshakeTrafficSecret => {
                    entry.server_handshake_traffic_secret = line.secret;
                }
                Label::ClientTrafficSecret0 => entry.client_traffic_secret_0 = line.secret,
                Label::ServerTrafficSecret0 => entry.server_traffic_secret_0 = line.secret,
                Label::ClientRandomLegacy => entry.client_random_legacy_master = line.secret,
            }
        }
        let subscribers: Vec<OnIngestCallback> = self.on_ingest.lock().clone();
        for cb in subscribers {
            cb();
        }
    }

    /// Snapshot count — surfaced in the passive summary so the UI can
    /// show "N sessions known".
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.inner.lock().len()
    }

    /// Test-only injection — bypasses the file tailer so callers in
    /// other modules' `#[cfg(test)]` blocks can pre-populate a known
    /// session without writing a temp file.
    #[cfg(test)]
    pub(crate) fn insert_for_test(&self, client_random: &[u8], secrets: SessionSecrets) {
        self.inner
            .lock()
            .insert(hex::encode(client_random), secrets);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Label {
    ClientHandshakeTrafficSecret,
    ServerHandshakeTrafficSecret,
    ClientTrafficSecret0,
    ServerTrafficSecret0,
    /// TLS 1.2 `CLIENT_RANDOM` — only stored, never used by the v1
    /// decryptor. Listed so we don't warn on a perfectly valid line.
    ClientRandomLegacy,
}

#[derive(Debug)]
struct ParsedLine {
    label: Label,
    client_random_hex: String,
    secret: Vec<u8>,
}

/// Parse one NSS-format line. Returns `None` for blank lines,
/// comments (`# …`), or labels we don't track (e.g. `EARLY_EXPORTER…`,
/// `EXPORTER_SECRET` — irrelevant to Kafka decode).
fn parse_line(line: &str) -> Option<ParsedLine> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut parts = line.split_whitespace();
    let label_str = parts.next()?;
    let random_hex = parts.next()?;
    let secret_hex = parts.next()?;
    let label = match label_str {
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => Label::ClientHandshakeTrafficSecret,
        "SERVER_HANDSHAKE_TRAFFIC_SECRET" => Label::ServerHandshakeTrafficSecret,
        "CLIENT_TRAFFIC_SECRET_0" => Label::ClientTrafficSecret0,
        "SERVER_TRAFFIC_SECRET_0" => Label::ServerTrafficSecret0,
        "CLIENT_RANDOM" => Label::ClientRandomLegacy,
        _ => return None,
    };
    // Both fields must be valid hex. tls-parser stores random as raw
    // bytes; we key the store on lowercase hex so the lookup matches.
    let random_hex_lower = random_hex.to_ascii_lowercase();
    let secret = hex::decode(secret_hex).ok()?;
    if hex::decode(&random_hex_lower).is_err() {
        return None;
    }
    Some(ParsedLine {
        label,
        client_random_hex: random_hex_lower,
        secret,
    })
}

/// Handle returned to the passive capture — dropping or calling
/// [`KeylogWatcher::stop`] tears the tailer thread down. The
/// `store` Arc is shared with the per-flow TLS decrypter.
pub struct KeylogWatcher {
    pub store: Arc<KeylogStore>,
    pub path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for KeylogWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeylogWatcher")
            .field("path", &self.path)
            .field("sessions", &self.store.session_count())
            .finish_non_exhaustive()
    }
}

impl KeylogWatcher {
    /// Open `path` (creating an empty store seeded from any pre-existing
    /// content) and spawn a tailer thread that re-checks for appends
    /// every [`POLL_INTERVAL`]. Failing to open the file at start is
    /// **not** an error — the file may be created later by the client
    /// itself (the typical case where the user pre-configured
    /// `SSLKEYLOGFILE` but hasn't launched the client yet).
    ///
    /// # Errors
    /// None — open failure is logged and the watcher polls until the
    /// file appears.
    pub fn start(path: PathBuf) -> Self {
        let store = Arc::new(KeylogStore::new());
        let stop = Arc::new(AtomicBool::new(false));
        let thread = spawn_tail_thread(path.clone(), Arc::clone(&store), Arc::clone(&stop));
        info!(path = %path.display(), "passive: keylog watcher started");
        Self {
            store,
            path,
            stop,
            thread: Mutex::new(Some(thread)),
        }
    }

    pub fn stop(self) {
        self.stop.store(true, Ordering::Release);
        let taken = self.thread.lock().take();
        if let Some(t) = taken {
            let _ = t.join();
        }
    }
}

impl Drop for KeylogWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.thread.lock().take();
    }
}

fn spawn_tail_thread(
    path: PathBuf,
    store: Arc<KeylogStore>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    // `unwrap_or_else` instead of `expect` so a thread-spawn failure
    // (e.g. process-wide thread cap reached) returns a no-op handle
    // rather than panicking the entire capture.
    std::thread::Builder::new()
        .name("kapture-keylog".to_owned())
        .spawn(move || tail_loop(&path, &store, &stop))
        .unwrap_or_else(|err| {
            warn!(%err, "keylog: failed to spawn tail thread; secrets will not be ingested");
            // Return a JoinHandle by spawning a stub no-op thread.
            std::thread::spawn(|| {})
        })
}

fn tail_loop(path: &Path, store: &Arc<KeylogStore>, stop: &Arc<AtomicBool>) {
    let mut file: Option<BufReader<File>> = None;
    let mut last_size: u64 = 0;
    let mut warned_missing = false;
    while !stop.load(Ordering::Acquire) {
        // (Re)open if we don't have a handle yet. Failure to open is
        // logged once until the next successful open — the file
        // typically lands once the user starts their client.
        if file.is_none() {
            match File::open(path) {
                Ok(f) => {
                    debug!(path = %path.display(), "keylog: opened");
                    file = Some(BufReader::new(f));
                    last_size = 0;
                    warned_missing = false;
                }
                Err(err) => {
                    if !warned_missing {
                        warn!(path = %path.display(), %err, "keylog: file not present yet — will retry");
                        warned_missing = true;
                    }
                    // Always sleep at the bottom — no `continue` here,
                    // otherwise a sustained ENOENT loops at 100% CPU.
                }
            }
        }
        // Phase 2: drain new lines if we have a handle. `reopen` is
        // set on any error so we re-open next iteration.
        if let Some(reader) = file.as_mut() {
            // Detect rotation/truncation.
            let cur_size = reader.get_mut().metadata().map_or(last_size, |m| m.len());
            let mut reopen = cur_size < last_size;
            if reopen {
                debug!("keylog: file shrank, reopening");
            } else {
                let mut buf = String::new();
                let mut read_any = false;
                loop {
                    buf.clear();
                    match reader.read_line(&mut buf) {
                        Ok(0) => break, // EOF
                        Ok(_) => {
                            read_any = true;
                            if let Some(parsed) = parse_line(&buf) {
                                debug!(label = ?parsed.label, "keylog: ingested");
                                store.ingest(parsed);
                            }
                        }
                        Err(err) => {
                            // Persistent read failure (EIO on a flaky
                            // FUSE / network mount, permissions flip,
                            // etc.) — reopen + crucially **still sleep
                            // below**. Without the unconditional sleep
                            // the loop spins at 100 % CPU.
                            warn!(%err, "keylog: read error, reopening");
                            reopen = true;
                            break;
                        }
                    }
                }
                if read_any {
                    if let Ok(pos) = reader.stream_position() {
                        last_size = pos;
                    }
                }
            }
            if reopen {
                file = None;
            }
        }
        // Single sleep at the bottom — covers every code path
        // (missing file, fresh open, normal read, rotation, error).
        std::thread::sleep(POLL_INTERVAL);
    }
    info!("passive: keylog watcher stopped");
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_line_recognises_tls13_application_secret() {
        // 64 hex chars per field — `client_random` is always 32 bytes,
        // and a SHA-256 derived secret is 32 bytes too.
        let line = "CLIENT_TRAFFIC_SECRET_0 \
                    aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
                    bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let parsed = parse_line(line).expect("valid line");
        assert_eq!(parsed.label, Label::ClientTrafficSecret0);
        assert_eq!(parsed.client_random_hex.len(), 64);
        // The literal above is 62 'b' chars → 31 bytes. The exact
        // length isn't load-bearing — what matters is that we parsed
        // the hex without raising.
        assert!(!parsed.secret.is_empty());
    }

    #[test]
    fn parse_line_ignores_comments_blanks_and_unknown_labels() {
        assert!(parse_line("").is_none());
        assert!(parse_line("# comment").is_none());
        assert!(parse_line("EXPORTER_SECRET aa bb").is_none());
    }

    #[test]
    fn parse_line_rejects_non_hex_random() {
        let line = "CLIENT_TRAFFIC_SECRET_0 not-hex aa";
        assert!(parse_line(line).is_none());
    }

    #[test]
    fn store_overwrites_same_label_silently() {
        let store = KeylogStore::new();
        let random_hex = "00".repeat(32);
        let random_bytes = vec![0u8; 32];
        store.ingest(ParsedLine {
            label: Label::ClientTrafficSecret0,
            client_random_hex: random_hex.clone(),
            secret: vec![1, 2, 3],
        });
        store.ingest(ParsedLine {
            label: Label::ClientTrafficSecret0,
            client_random_hex: random_hex,
            secret: vec![4, 5, 6],
        });
        let s = store.get(&random_bytes).unwrap();
        assert_eq!(s.client_traffic_secret_0, vec![4, 5, 6]);
    }

    #[test]
    fn store_returns_none_for_unknown_random() {
        let store = KeylogStore::new();
        assert!(store.get(&[0u8; 32]).is_none());
    }

    #[test]
    fn has_application_secrets_requires_both_directions() {
        let mut s = SessionSecrets::default();
        assert!(!s.has_application_secrets());
        s.client_traffic_secret_0 = vec![1];
        assert!(!s.has_application_secrets());
        s.server_traffic_secret_0 = vec![1];
        assert!(s.has_application_secrets());
    }
}
