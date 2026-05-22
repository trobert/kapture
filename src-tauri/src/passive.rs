//! Passive (proxyless) packet-capture mode.
//!
//! Opens a NIC through `pnet_datalink`, slices Kafka length-prefixed
//! frames out of reassembled TCP streams, and feeds them into the same
//! `ProtoCorrelator` + `RecordSink` pipeline that the proxy uses. No
//! redirection of the client; the broker sees nothing different.
//!
//! Distinct from `proxy.rs` because there's no rewrite path and no
//! listener fleet — every flow we care about exists naturally on the
//! wire. `PassiveHandle` owns one OS thread (pnet's read loop is
//! blocking) plus the per-flow demuxer state.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use tracing::{debug, info, warn};

use crate::correlator::ProtoCorrelator;
use crate::message::CapturedMessage;
use crate::proto_event::{ProtoDirection, ProtoEvent};
use crate::proxy::{peek_request_header, RequestHeaderPeek, PROTO_PAYLOAD_CAP};
use crate::proxy_handle::RecordSink;
use crate::proxy_records::{
    extract_from_fetch_response, extract_from_produce_request, extract_produce_offsets,
    extracted_to_captured,
};
use crate::proxy_redact::{redact_sasl_authenticate_body, API_KEY_SASL_AUTHENTICATE};
use crate::proxy_topic_ids::TopicIdMap;

/// Max bytes we hold per direction in a flow's reassembly buffer
/// before we drop the flow. 100 MiB is Kafka's `socket.request.max.bytes`
/// ceiling; bigger than that means we either missed a packet or the
/// peer is broken — either way, dropping recovers cleanly when the next
/// connection opens.
const FLOW_BUFFER_CAP: usize = 100 * 1024 * 1024;

/// User-facing capture config. Resolved hostnames + the dynamically
/// discovered broker set live in `WatchedSet`, not here.
#[derive(Debug, Clone)]
pub struct PassiveConfig {
    /// NIC name (`lo0`, `en0`, `eth0`, …) as reported by `list_interfaces`.
    pub interface: String,
    /// Optional initial filter: `(host, port)`. `host` is resolved to one
    /// or more IPs at start. If `None`, we watch every TCP flow on
    /// `default_port` regardless of host — useful when a client picks
    /// the broker dynamically.
    pub initial_target: Option<(String, u16)>,
    /// Fallback port when `initial_target` is `None`. Common value is
    /// `9092`; the UI defaults to it.
    pub default_port: u16,
    /// Optional `SSLKEYLOGFILE`-style keylog file path. When present,
    /// flows that start with a TLS handshake are decrypted using the
    /// matching session secrets; when absent, TLS flows are dropped
    /// (we never try to interpret encrypted bytes as Kafka frames).
    pub keylog_path: Option<std::path::PathBuf>,
}

impl PassiveConfig {
    #[must_use]
    pub const fn new(interface: String, default_port: u16) -> Self {
        Self {
            interface,
            initial_target: None,
            default_port,
            keylog_path: None,
        }
    }

    #[must_use]
    pub fn with_target(mut self, host: String, port: u16) -> Self {
        self.initial_target = Some((host, port));
        self
    }

    #[must_use]
    pub fn with_keylog(mut self, path: std::path::PathBuf) -> Self {
        self.keylog_path = Some(path);
        self
    }
}

/// Diagnostic snapshot — mirrors `ProxySummary`.
#[derive(Debug, Clone)]
pub struct PassiveSummary {
    pub interface: String,
    /// `(host_as_advertised, port)` pairs we've decided to capture.
    /// Stable order (sorted) so the UI doesn't reshuffle each poll.
    pub watched_endpoints: Vec<(String, u16)>,
    pub active_flows: usize,
    /// `Some(path)` when the user pointed us at an SSLKEYLOGFILE for
    /// TLS decryption. `None` means TLS flows pass through opaquely.
    pub keylog_path: Option<String>,
    /// Number of TLS sessions known from the keylog. Reflects what
    /// the keylog watcher has read; only weakly correlated with the
    /// number of TLS flows we're actually decrypting (a flow might
    /// have started before the keylog line landed, or its secrets
    /// might never be written).
    pub keylog_sessions: usize,
}

/// One in-flight request awaiting its matching response, per flow.
#[derive(Debug, Clone, Copy)]
struct PendingRequest {
    header: RequestHeaderPeek,
    sent_at: Instant,
}

impl PendingRequest {
    fn rtt_at(&self, now: Instant) -> f64 {
        now.saturating_duration_since(self.sent_at).as_secs_f64() * 1000.0
    }
}

/// 4-tuple (`client_ip`, `client_port`, `broker_ip`, `broker_port`).
/// We always orient the tuple so that `broker` is on the watched side,
/// regardless of who initiated the TCP. This makes direction inference
/// O(1) on every subsequent packet — no need to re-scan the watched set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub broker_ip: IpAddr,
    pub broker_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowDirection {
    /// Source = client, destination = broker.
    ClientToBroker,
    /// Source = broker, destination = client.
    BrokerToClient,
}

impl FlowDirection {
    /// Pick the per-direction reassembly buffer pair for this
    /// direction. Avoids open-coding the same `match dir { … }` at
    /// every call site in `ingest_segment`.
    fn stream_in(self, flow: &mut Flow) -> &mut DirectionalStream {
        match self {
            Self::ClientToBroker => &mut flow.client_to_broker,
            Self::BrokerToClient => &mut flow.broker_to_client,
        }
    }
}

impl From<FlowDirection> for crate::passive_tls::TlsDir {
    fn from(d: FlowDirection) -> Self {
        match d {
            FlowDirection::ClientToBroker => Self::ClientToServer,
            FlowDirection::BrokerToClient => Self::ServerToClient,
        }
    }
}

/// One reassembly buffer + last-seen TCP sequence number for a single
/// direction. v1 ignores out-of-order segments: a gap drops the flow
/// (the next connection re-opens it cleanly).
///
/// Two buffers per direction when TLS is active: `buffer` is the raw
/// TCP byte stream (encrypted TLS records); `plaintext_buffer` is the
/// post-decrypt stream that the Kafka frame slicer reads from. For
/// plaintext flows, `plaintext_buffer` is unused.
#[derive(Debug, Default)]
struct DirectionalStream {
    /// Next expected absolute TCP sequence number. `None` until the
    /// first segment with payload is seen — that segment anchors the
    /// reassembler. SYN/FIN-only segments don't advance the anchor.
    expected_seq: Option<u32>,
    buffer: BytesMut,
    /// Plaintext bytes the TLS decryptor has emitted on this side.
    /// Empty for non-TLS flows.
    plaintext_buffer: BytesMut,
    /// Set once we've already complained about a gap on this side, so a
    /// noisy flow doesn't drown the log.
    gap_logged: bool,
}

/// Whether a flow carries plaintext Kafka, TLS that we can decrypt, or
/// TLS we've given up on.
#[derive(Debug, Default)]
enum FlowEncryption {
    /// First byte not yet observed — decide on first non-empty payload.
    #[default]
    Unknown,
    /// Plaintext flow — bytes feed the Kafka slicer directly.
    Plaintext,
    /// TLS handshake detected; decryption state held inline. May be
    /// pre-keys (waiting on keylog), post-keys (active), or aborted.
    Tls(Box<crate::passive_tls::TlsState>),
    /// First byte looked like TLS but we have no keylog configured —
    /// flow is dead weight, payload is silently dropped.
    TlsNoKeys,
}

/// All state for one TCP flow.
pub struct Flow {
    /// Full u64 counter, exposed to `extracted_to_captured` which keys
    /// records by their originating proxy/passive connection. The
    /// i32 truncation used in `ProtoEvent` is derived on access via
    /// [`Flow::conn_id_i32`] — keeping a second stored field invited
    /// desync.
    conn_id_full: u64,
    /// Stamped on every emitted `ProtoEvent` so the Brokers tab keeps
    /// aggregating per-broker. For the proxy this is the local listener
    /// port; here we use the broker port directly.
    local_port_hint: u16,
    client_to_broker: DirectionalStream,
    broker_to_client: DirectionalStream,
    /// `corr_id → in-flight request` keyed per flow (Kafka spec
    /// guarantees `corr_id` uniqueness within one TCP connection).
    corr_map: HashMap<i32, PendingRequest>,
    /// Mirrors `proxy::run_pump_with_rewrite::pending_produce` — see
    /// that comment for why Produce records are buffered until the
    /// matching response lands.
    pending_produce: HashMap<i32, Vec<(CapturedMessage, i32, usize)>>,
    encryption: FlowEncryption,
}

impl Flow {
    fn new(conn_id_full: u64, broker_port: u16) -> Self {
        Self {
            conn_id_full,
            local_port_hint: broker_port,
            client_to_broker: DirectionalStream::default(),
            broker_to_client: DirectionalStream::default(),
            corr_map: HashMap::new(),
            pending_produce: HashMap::new(),
            encryption: FlowEncryption::Unknown,
        }
    }

    /// `conn_id_full` masked to the positive i32 range. Mirrors the
    /// proxy's `(corr_id, connection_id)` cross-tab pairing — same
    /// truncation used in `proxy::build_proto_event`.
    fn conn_id_i32(&self) -> i32 {
        i32::try_from(self.conn_id_full & 0x7FFF_FFFF).unwrap_or(i32::MAX)
    }
}

/// The set of endpoints we consider "Kafka brokers". Packets where
/// either side matches an entry get attached to a flow. The set grows
/// as we observe `MetadataResponse` / `FindCoordinator` /
/// `DescribeCluster` (in `crate::passive_capture::handle_response`).
#[derive(Debug, Default)]
pub struct WatchedSet {
    /// Resolved `(ip, port)` pairs — the actual match key on the wire.
    endpoints: HashSet<(IpAddr, u16)>,
    /// `(host_as_advertised, port)` — surfaced in the summary so the
    /// `SidePanel` can show the user which brokers we know about.
    advertised: HashSet<(String, u16)>,
    /// `default_port`: when `Some`, we also match any TCP flow whose
    /// peer port is this, regardless of IP. Used when the user starts
    /// without an explicit host filter — the typical "I just want to
    /// see Kafka on :9092" case.
    catchall_port: Option<u16>,
}

impl WatchedSet {
    fn insert_resolved(&mut self, ip: IpAddr, port: u16) {
        self.endpoints.insert((ip, port));
    }

    fn insert_advertised(&mut self, host: String, port: u16) {
        self.advertised.insert((host, port));
    }

    fn set_catchall_port(&mut self, port: Option<u16>) {
        self.catchall_port = port;
    }

    /// Direction inference for a TCP segment. Returns the orientation
    /// such that the second `(ip, port)` is the broker side, or `None`
    /// if neither endpoint is in the watched set.
    pub fn classify(
        &self,
        src: (IpAddr, u16),
        dst: (IpAddr, u16),
    ) -> Option<(FlowDirection, FlowKey)> {
        if self.is_broker(dst) {
            Some((
                FlowDirection::ClientToBroker,
                FlowKey {
                    client_ip: src.0,
                    client_port: src.1,
                    broker_ip: dst.0,
                    broker_port: dst.1,
                },
            ))
        } else if self.is_broker(src) {
            Some((
                FlowDirection::BrokerToClient,
                FlowKey {
                    client_ip: dst.0,
                    client_port: dst.1,
                    broker_ip: src.0,
                    broker_port: src.1,
                },
            ))
        } else {
            None
        }
    }

    fn is_broker(&self, endpoint: (IpAddr, u16)) -> bool {
        if self.endpoints.contains(&endpoint) {
            return true;
        }
        self.catchall_port.is_some_and(|p| p == endpoint.1)
    }

    pub fn snapshot_advertised(&self) -> Vec<(String, u16)> {
        let mut out: Vec<(String, u16)> = self.advertised.iter().cloned().collect();
        out.sort();
        out
    }
}

/// Pop every complete frame currently sitting in `buf` and return them
/// in order. Errors on a single bad frame so the caller can drop the
/// flow — keeps `ingest_segment` straight-line.
fn drain_frames(buf: &mut BytesMut) -> io::Result<Vec<Bytes>> {
    let mut frames: Vec<Bytes> = Vec::new();
    loop {
        match try_pop_frame(buf) {
            Ok(Some(frame)) => frames.push(frame),
            Ok(None) => return Ok(frames),
            Err(err) => return Err(err),
        }
    }
}

/// Slice one length-prefixed Kafka frame out of the front of `buf` and
/// return its body (without the 4-byte length prefix). The codec
/// elsewhere in the codebase strips the prefix too — keeps the
/// downstream extractors (`extract_from_produce_request`, …) happy.
///
/// Returns `None` when the buffer doesn't yet hold a complete frame.
/// Returns `Err` when the announced length is impossible (zero, or
/// above 100 MiB) — caller drops the flow. Zero-length is rejected
/// because every real Kafka frame carries at least a 4-byte
/// `corr_id`; seeing `len == 0` on the wire means stream desync
/// (we've started decoding bytes that aren't a frame header).
fn try_pop_frame(buf: &mut BytesMut) -> io::Result<Option<Bytes>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zero-length Kafka frame on the wire",
        ));
    }
    if len > 100 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} exceeds 100 MiB ceiling"),
        ));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    buf.advance(4);
    Ok(Some(buf.split_to(len).freeze()))
}

/// Build the `ProtoEvent` for one tapped passive-capture frame. Mirrors
/// `proxy::build_proto_event` byte-for-byte on the wire-side semantics
/// so the inspector renders the same shape for both modes.
fn build_proto_event(dir: FlowDirection, flow: &mut Flow, frame: &[u8]) -> ProtoEvent {
    let body_len_i32 = i32::try_from(frame.len()).unwrap_or(i32::MAX);
    let payload_size = frame.len() + 4;
    let body_take = frame.len().min(PROTO_PAYLOAD_CAP - 4);
    let mut payload = Vec::with_capacity(body_take + 4);
    payload.extend_from_slice(&body_len_i32.to_be_bytes());
    payload.extend_from_slice(&frame[..body_take]);

    match dir {
        FlowDirection::ClientToBroker => {
            let header = peek_request_header(frame);
            if let Some(h) = header {
                flow.corr_map.insert(
                    h.corr_id,
                    PendingRequest {
                        header: h,
                        sent_at: Instant::now(),
                    },
                );
            }
            let api_key_i32 = header.map_or(-1, |h| i32::from(h.api_key));
            let inspector_payload = if api_key_i32 == API_KEY_SASL_AUTHENTICATE {
                redact_sasl_authenticate_body(payload)
            } else {
                payload
            };
            ProtoEvent {
                direction: ProtoDirection::Send,
                api_key: api_key_i32,
                api_version: header.map_or(-1, |h| i32::from(h.api_version)),
                corr_id: header.map_or(0, |h| h.corr_id),
                connection_id: flow.conn_id_i32(),
                local_port: flow.local_port_hint,
                payload_size,
                rtt_ms: 0.0,
                payload: inspector_payload,
                frame_error: None,
            }
        }
        FlowDirection::BrokerToClient => {
            let corr_id = if frame.len() >= 4 {
                i32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]])
            } else {
                0
            };
            let pending = flow.corr_map.remove(&corr_id);
            let rtt_ms = pending.map_or(0.0, |p| p.rtt_at(Instant::now()));
            ProtoEvent {
                direction: ProtoDirection::Recv,
                api_key: pending.map_or(-1, |p| i32::from(p.header.api_key)),
                api_version: pending.map_or(-1, |p| i32::from(p.header.api_version)),
                corr_id,
                connection_id: flow.conn_id_i32(),
                local_port: flow.local_port_hint,
                payload_size,
                rtt_ms,
                payload,
                frame_error: None,
            }
        }
    }
}

/// Shared state owned by `PassiveHandle` and the capture thread.
pub struct PassiveInner {
    pub stop: AtomicBool,
    pub interface_name: String,
    pub watched: Mutex<WatchedSet>,
    pub flows: Mutex<HashMap<FlowKey, Flow>>,
    pub correlator: Arc<ProtoCorrelator>,
    pub record_sink: RecordSink,
    pub topic_ids: Arc<TopicIdMap>,
    /// Monotonic connection-id generator (per session). Truncates
    /// `u64 → i32` the same way the proxy does, for the
    /// `(corr_id, connection_id)` cross-tab key.
    pub next_conn_id: AtomicU64,
    /// Active SSLKEYLOGFILE watcher. `None` when the user didn't
    /// configure one; TLS flows are then silently dropped.
    pub keylog: Option<Arc<crate::keylog::KeylogStore>>,
}

impl std::fmt::Debug for PassiveInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PassiveInner")
            .field("interface_name", &self.interface_name)
            .field("flow_count", &self.flows.lock().len())
            .field("watched", &*self.watched.lock())
            .finish_non_exhaustive()
    }
}

impl PassiveInner {
    /// Promote a brand-new `FlowKey` to a `Flow` entry, or look up the
    /// existing one. Returns the entry's connection id (stable across
    /// the flow's lifetime).
    fn ensure_flow<'a>(
        flows: &'a mut HashMap<FlowKey, Flow>,
        next_conn_id: &AtomicU64,
        key: FlowKey,
    ) -> &'a mut Flow {
        let is_new = !flows.contains_key(&key);
        let flow = flows.entry(key).or_insert_with(|| {
            let raw = next_conn_id.fetch_add(1, Ordering::Relaxed);
            Flow::new(raw, key.broker_port)
        });
        if is_new {
            info!(?key, conn_id = flow.conn_id_full, "passive: new flow");
        }
        flow
    }

    /// Feed one TCP payload slice into the right side of the flow's
    /// reassembler, then drain as many complete Kafka frames as
    /// possible, dispatching each to the correlator + record sink.
    ///
    /// `seq` is the segment's TCP sequence number. Gaps drop the flow.
    ///
    /// The `flows` mutex is held for the whole function — including
    /// across `dispatch_frame` (which calls into the correlator + the
    /// record sink). This mirrors the proxy pump's single-threaded
    /// design: holding briefly is correct, since other capture-thread
    /// callers can't race us (we *are* the capture thread).
    #[allow(clippy::significant_drop_tightening)]
    pub fn ingest_segment(
        self: &Arc<Self>,
        key: FlowKey,
        dir: FlowDirection,
        seq: u32,
        payload: &[u8],
    ) {
        if payload.is_empty() {
            return;
        }
        let mut flows = self.flows.lock();
        let flow = Self::ensure_flow(&mut flows, &self.next_conn_id, key);
        let stream = dir.stream_in(flow);
        if !append_segment(stream, seq, payload, key, dir) {
            flows.remove(&key);
            return;
        }
        // First-byte sniff: decide on the encryption flavour of this
        // flow the moment we have something to look at. Once decided,
        // it sticks for the flow's lifetime. We probe whichever side
        // first carried bytes — typically the client (request) side,
        // but the broker may speak first on some non-Kafka protocols
        // we'd reject downstream anyway.
        if matches!(flow.encryption, FlowEncryption::Unknown) {
            let is_tls =
                crate::passive_tls::looks_like_tls_handshake(&flow.client_to_broker.buffer)
                    || crate::passive_tls::looks_like_tls_handshake(&flow.broker_to_client.buffer);
            if is_tls {
                if let Some(store) = self.keylog.as_ref() {
                    info!(?key, "passive: TLS handshake detected, attaching decryptor");
                    flow.encryption = FlowEncryption::Tls(Box::new(
                        crate::passive_tls::TlsState::new(Arc::clone(store)),
                    ));
                } else {
                    debug!(
                        ?key,
                        "passive: TLS flow but no keylog configured — dropping"
                    );
                    flow.encryption = FlowEncryption::TlsNoKeys;
                }
            } else if flow.client_to_broker.buffer.len() + flow.broker_to_client.buffer.len() >= 5 {
                // We have enough bytes to be confident it's not TLS.
                // Below 5 bytes we leave the encryption state Unknown
                // and try again on the next segment.
                info!(?key, "passive: flow classified as plaintext Kafka");
                flow.encryption = FlowEncryption::Plaintext;
            }
        }

        // Route TCP bytes through the right pipeline. For TLS, run the
        // raw buffer through the decryptor and slice Kafka frames from
        // the plaintext stream it emits; for plaintext, slice frames
        // directly. `TlsNoKeys` is a no-op for frame slicing but we
        // still keep the buffer growing so a future "key arrived
        // mid-flow" retry could replay it (not implemented v1).
        //
        // `Unknown` is the pre-classification window — we MUST NOT
        // slice frames here, or a fragmented `ClientHello` whose
        // first 5 bytes (`0x16 0x03 0x03 LL LL`) decode as a ~369 MiB
        // "Kafka length prefix" would trip the cap and silently kill
        // the flow before the sniff ever ran.
        let frames: Vec<Bytes> = match &mut flow.encryption {
            // Two no-frames states share the same arm body but mean
            // different things: `Unknown` is "wait for more bytes to
            // classify"; `TlsNoKeys` is "TLS observed, no keylog, can
            // never decode." Merging satisfies clippy's
            // identical-arm-bodies lint; the semantic distinction is
            // preserved by the earlier classification logic that
            // routes each flow into the right terminal state.
            FlowEncryption::Unknown | FlowEncryption::TlsNoKeys => Vec::new(),
            FlowEncryption::Plaintext => {
                let stream = dir.stream_in(flow);
                match drain_frames(&mut stream.buffer) {
                    Ok(v) => v,
                    Err(err) => {
                        warn!(?key, ?dir, %err, "passive: malformed frame, dropping flow");
                        flows.remove(&key);
                        return;
                    }
                }
            }
            FlowEncryption::Tls(tls) => {
                let tls_dir: crate::passive_tls::TlsDir = dir.into();
                // Pick the stream from the two flow fields directly
                // rather than `dir.stream_in(flow)` — `tls` already
                // mut-borrows `flow.encryption`, so a whole-`flow`
                // re-borrow via a helper trips the borrow checker.
                // Field accesses on disjoint fields are fine.
                let stream = match dir {
                    FlowDirection::ClientToBroker => &mut flow.client_to_broker,
                    FlowDirection::BrokerToClient => &mut flow.broker_to_client,
                };
                let alive = tls.ingest(tls_dir, &mut stream.buffer, &mut stream.plaintext_buffer);
                if !alive {
                    // Both directions aborted — drop the flow. The
                    // next TCP segment on this 4-tuple will create a
                    // fresh flow; if the wire is still TLS app-data
                    // (`0x17 0x03 0x03 …`) the sniff will misclassify
                    // it as Plaintext and `drain_frames` will trip
                    // the 100 MiB cap with a "malformed frame" warn.
                    // Logged loudly but unavoidable until we either
                    // (a) memo the 4-tuple as "was TLS, don't
                    // reclassify" or (b) widen the sniff to accept
                    // mid-stream content types. Behaviour matches
                    // `ad34f5f` and unblocks decoding for the common
                    // case where Application keys decrypt successfully.
                    debug!(?key, ?dir, "passive: TLS session aborted, dropping flow");
                    flows.remove(&key);
                    return;
                }
                match drain_frames(&mut stream.plaintext_buffer) {
                    Ok(v) => v,
                    Err(err) => {
                        warn!(?key, ?dir, %err, "passive: malformed frame (post-decrypt), dropping flow");
                        flows.remove(&key);
                        return;
                    }
                }
            }
        };

        let Some(flow) = flows.get_mut(&key) else {
            return;
        };
        for frame in frames {
            self.dispatch_frame(flow, dir, &frame);
        }
    }

    /// Build the `ProtoEvent` from one complete Kafka frame, push it
    /// into the correlator, then run the record extractors (Produce
    /// request → buffered; Produce response → flush; Fetch response →
    /// emit) and feed any discovered brokers back into the watched set.
    fn dispatch_frame(self: &Arc<Self>, flow: &mut Flow, dir: FlowDirection, frame: &Bytes) {
        let event = build_proto_event(dir, flow, frame);
        let api_key = i16::try_from(event.api_key).unwrap_or(-1);
        let api_version = i16::try_from(event.api_version).unwrap_or(-1);
        let corr_id = event.corr_id;
        let conn_id = event.connection_id;
        self.correlator.record_event(&event);

        match dir {
            FlowDirection::ClientToBroker if api_key == 0 => {
                let records = extract_from_produce_request(api_version, frame, &self.topic_ids);
                if !records.is_empty() {
                    let mut bucket: Vec<(CapturedMessage, i32, usize)> =
                        Vec::with_capacity(records.len());
                    let mut idx_per_partition: HashMap<i32, usize> = HashMap::new();
                    for rec in records {
                        let partition = rec.partition;
                        let idx = idx_per_partition.entry(partition).or_insert(0);
                        let captured = extracted_to_captured(rec, flow.conn_id_full);
                        bucket.push((captured, partition, *idx));
                        *idx += 1;
                    }
                    flow.pending_produce.insert(corr_id, bucket);
                }
            }
            FlowDirection::BrokerToClient if api_key == 0 => {
                if let Some(bucket) = flow.pending_produce.remove(&corr_id) {
                    let offsets = extract_produce_offsets(api_version, frame, &self.topic_ids);
                    for (mut msg, partition, idx) in bucket {
                        if let Some(&base) = offsets.get(&(msg.topic.clone(), partition)) {
                            let idx_i64 = i64::try_from(idx).unwrap_or(i64::MAX);
                            msg.offset = base.saturating_add(idx_i64);
                        }
                        (self.record_sink)(msg);
                    }
                }
            }
            FlowDirection::BrokerToClient if api_key == 1 => {
                for rec in extract_from_fetch_response(
                    api_version,
                    frame,
                    &self.topic_ids,
                    corr_id,
                    conn_id,
                ) {
                    (self.record_sink)(extracted_to_captured(rec, flow.conn_id_full));
                }
            }
            FlowDirection::BrokerToClient => {
                // Other response APIs we care about for broker
                // discovery: Metadata (3), FindCoordinator (10),
                // DescribeCluster (60). Centralised in
                // `passive_capture::discover_brokers` so the parsing
                // logic lives next to its only caller.
                crate::passive_capture::discover_brokers_in_response(
                    api_key,
                    api_version,
                    frame,
                    &self.topic_ids,
                    self,
                );
            }
            FlowDirection::ClientToBroker => {}
        }
    }

    pub fn summary(&self) -> PassiveSummary {
        let active_flows = self.flows.lock().len();
        let watched_endpoints = self.watched.lock().snapshot_advertised();
        let keylog_sessions = self.keylog.as_ref().map_or(0, |k| k.session_count());
        PassiveSummary {
            interface: self.interface_name.clone(),
            watched_endpoints,
            active_flows,
            keylog_path: None, // populated by PassiveHandle::summary
            keylog_sessions,
        }
    }

    /// Resolve `host:port` to one or more `(IpAddr, port)` pairs and
    /// insert them into the watched set. Quiet on lookup failure — the
    /// passive flow is best-effort and a single host that won't resolve
    /// is no reason to abort the whole capture.
    pub fn watch_host(&self, host: &str, port: u16) {
        let already = {
            let watched = self.watched.lock();
            watched.advertised.contains(&(host.to_owned(), port))
        };
        if already {
            return;
        }
        let resolved: Vec<IpAddr> = match (host, port).to_socket_addrs() {
            Ok(iter) => iter.map(|s| s.ip()).collect(),
            Err(err) => {
                warn!(host, port, %err, "passive: dns resolution failed; broker untracked");
                return;
            }
        };
        {
            let mut watched = self.watched.lock();
            for ip in resolved {
                watched.insert_resolved(ip, port);
            }
            watched.insert_advertised(host.to_owned(), port);
        }
        info!(host, port, "passive: tracking broker endpoint");
    }

    /// Called from the keylog watcher when new secrets land. Iterates
    /// every TLS flow with pending buffered records and drains them
    /// through the Kafka frame slicer. Push-based — no polling.
    ///
    /// We collect the keys up front so the long-lived `flows` mutex
    /// isn't held across `dispatch_frame`, which calls into the
    /// correlator + record sink and can do nontrivial work.
    #[allow(clippy::significant_drop_tightening)]
    pub fn drain_pending_flows(self: &Arc<Self>) {
        let keys: Vec<FlowKey> = self.flows.lock().keys().copied().collect();
        for key in keys {
            // Per-flow work: install/upgrade keys, drain pending, slice
            // Kafka frames. Hold the lock for the slicing-side then
            // drop before dispatching. The two `flows.lock()` calls
            // below are intentional — the slice-side guard expires so
            // the dispatch-side guard can re-acquire cleanly.
            let (frames_c2s, frames_s2c) = {
                let mut flows_guard = self.flows.lock();
                let Some(flow) = flows_guard.get_mut(&key) else {
                    continue;
                };
                let FlowEncryption::Tls(tls) = &mut flow.encryption else {
                    continue;
                };
                // Always attempt to decrypt both directions — the
                // plaintext just accumulates in each side's
                // `plaintext_buffer`.
                let _ = tls.try_drain_pending(
                    crate::passive_tls::TlsDir::ClientToServer,
                    &mut flow.client_to_broker.plaintext_buffer,
                );
                let _ = tls.try_drain_pending(
                    crate::passive_tls::TlsDir::ServerToClient,
                    &mut flow.broker_to_client.plaintext_buffer,
                );
                // Slicing/dispatching is ordered: c2s frames go out
                // first so request corr_ids populate the per-flow
                // corr_map BEFORE any s2c response is dispatched.
                // We HOLD s2c frame slicing until c2s has either
                // promoted to Application (so requests can be
                // decoded) or aborted (so we'll never get them).
                // Without this, the server's app secret landing in
                // the keylog ~2 ms before the client's would cause
                // every response to dispatch as `UnknownResponse`.
                let c2s_ready = tls.c2s_dispatch_ready();
                let c2s =
                    drain_frames(&mut flow.client_to_broker.plaintext_buffer).unwrap_or_default();
                let s2c = if c2s_ready {
                    drain_frames(&mut flow.broker_to_client.plaintext_buffer).unwrap_or_default()
                } else {
                    Vec::new()
                };
                (c2s, s2c)
            };
            if frames_c2s.is_empty() && frames_s2c.is_empty() {
                continue;
            }
            let mut flows_guard = self.flows.lock();
            let Some(flow) = flows_guard.get_mut(&key) else {
                continue;
            };
            for frame in frames_c2s {
                self.dispatch_frame(flow, FlowDirection::ClientToBroker, &frame);
            }
            for frame in frames_s2c {
                self.dispatch_frame(flow, FlowDirection::BrokerToClient, &frame);
            }
        }
    }
}

/// Append a TCP segment to a directional stream. Returns `true` if the
/// stream is still consistent, `false` if the caller should drop the
/// flow (gap, overflow, …).
#[allow(clippy::cast_possible_truncation)]
fn append_segment(
    stream: &mut DirectionalStream,
    seq: u32,
    payload: &[u8],
    key: FlowKey,
    dir: FlowDirection,
) -> bool {
    if let Some(expected) = stream.expected_seq {
        if seq == expected {
            // In-order.
        } else if seq.wrapping_sub(expected) > 0 && seq.wrapping_sub(expected) < (1 << 30) {
            // Forward gap — we missed packets. Drop the flow; the next
            // connection will rebuild it cleanly.
            if !stream.gap_logged {
                warn!(
                    ?key,
                    ?dir,
                    expected,
                    got = seq,
                    "passive: tcp seq gap, dropping flow"
                );
                stream.gap_logged = true;
            }
            return false;
        } else {
            // Retransmit or reorder — older or equal seq. Compute the
            // overlap and skip the bytes already buffered. If the
            // segment is entirely behind `expected`, drop the payload
            // silently (kernel does the same on the receive path).
            let behind = expected.wrapping_sub(seq) as usize;
            if behind >= payload.len() {
                return true;
            }
            let new_bytes = &payload[behind..];
            if stream.buffer.len() + new_bytes.len() > FLOW_BUFFER_CAP {
                warn!(
                    ?key,
                    ?dir,
                    "passive: per-flow buffer cap exceeded, dropping flow"
                );
                return false;
            }
            stream.buffer.extend_from_slice(new_bytes);
            stream.expected_seq = Some(expected.wrapping_add(new_bytes.len() as u32));
            return true;
        }
    } else {
        // First payload-bearing segment on this side. Anchor here.
        stream.expected_seq = Some(seq);
    }
    if stream.buffer.len() + payload.len() > FLOW_BUFFER_CAP {
        warn!(
            ?key,
            ?dir,
            "passive: per-flow buffer cap exceeded, dropping flow"
        );
        return false;
    }
    stream.buffer.extend_from_slice(payload);
    if let Some(exp) = stream.expected_seq.as_mut() {
        *exp = exp.wrapping_add(payload.len() as u32);
    }
    true
}

/// Public handle returned to the caller (commands.rs). Dropping or
/// calling `stop()` tears the capture thread down.
pub struct PassiveHandle {
    inner: Arc<PassiveInner>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// `Some` only when the user passed an `SSLKEYLOGFILE` path; the
    /// watcher's lifetime is tied to the handle so dropping the
    /// session tears down the tail thread too.
    keylog_watcher: Mutex<Option<crate::keylog::KeylogWatcher>>,
}

impl std::fmt::Debug for PassiveHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl PassiveHandle {
    /// Open the NIC, seed the watched set from `config`, spawn the
    /// capture thread, and return.
    ///
    /// # Errors
    /// `NotFound` if the interface doesn't exist.
    /// `PermissionDenied` if the OS rejects the raw-socket / BPF open.
    /// Any other `io::Error` bubbled up from `pnet`.
    pub fn start(
        config: PassiveConfig,
        correlator: Arc<ProtoCorrelator>,
        record_sink: RecordSink,
    ) -> io::Result<Self> {
        let interface = crate::passive_capture::find_interface(&config.interface)?;
        let mut watched = WatchedSet::default();
        match config.initial_target {
            Some((ref host, port)) => {
                let resolved: Vec<IpAddr> = (host.as_str(), port)
                    .to_socket_addrs()
                    .map_err(|err| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("failed to resolve initial target `{host}:{port}`: {err}"),
                        )
                    })?
                    .map(|s| s.ip())
                    .collect();
                for ip in resolved {
                    watched.insert_resolved(ip, port);
                }
                watched.insert_advertised(host.clone(), port);
            }
            None => {
                watched.set_catchall_port(Some(config.default_port));
            }
        }

        // Start the keylog watcher first so any secrets the user
        // pre-populated are read before the first flow lands.
        let keylog_watcher = config
            .keylog_path
            .as_ref()
            .map(|p| crate::keylog::KeylogWatcher::start(p.clone()));
        let keylog_store = keylog_watcher.as_ref().map(|w| Arc::clone(&w.store));

        let inner = Arc::new(PassiveInner {
            stop: AtomicBool::new(false),
            interface_name: config.interface.clone(),
            watched: Mutex::new(watched),
            flows: Mutex::new(HashMap::new()),
            correlator,
            record_sink,
            topic_ids: Arc::new(TopicIdMap::new()),
            next_conn_id: AtomicU64::new(1),
            keylog: keylog_store.clone(),
        });

        // Push-based drain: the keylog watcher fires this callback
        // after every successful line ingest. Held weak so a shutdown
        // that drops the `PassiveHandle` can release `PassiveInner`
        // without the keylog thread keeping it alive.
        if let Some(store) = keylog_store {
            let weak_inner = Arc::downgrade(&inner);
            store.on_ingest(Arc::new(move || {
                if let Some(inner) = weak_inner.upgrade() {
                    inner.drain_pending_flows();
                }
            }));
        }

        let thread = crate::passive_capture::spawn_capture_thread(Arc::clone(&inner), interface)?;
        info!(interface = %config.interface, "passive capture started");
        Ok(Self {
            inner,
            thread: Mutex::new(Some(thread)),
            keylog_watcher: Mutex::new(keylog_watcher),
        })
    }

    #[must_use]
    pub fn summary(&self) -> PassiveSummary {
        let mut s = self.inner.summary();
        s.keylog_path = self
            .keylog_watcher
            .lock()
            .as_ref()
            .map(|w| w.path.display().to_string());
        s
    }

    pub fn stop(self) {
        self.inner.stop.store(true, Ordering::Release);
        let taken = self.thread.lock().take();
        if let Some(t) = taken {
            let _ = t.join();
        }
        let watcher_taken = self.keylog_watcher.lock().take();
        if let Some(w) = watcher_taken {
            w.stop();
        }
        info!(interface = %self.inner.interface_name, "passive capture stopped");
    }
}

impl Drop for PassiveHandle {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::Release);
        // Best-effort: detach. If another Arc owner survives, the
        // thread will exit when the OS read times out and observes
        // the stop flag.
        let _ = self.thread.lock().take();
        let _ = self.keylog_watcher.lock().take();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn try_pop_frame_returns_none_on_short_buffer() {
        let mut buf = BytesMut::from(&[0u8, 0, 0][..]);
        assert!(try_pop_frame(&mut buf).unwrap().is_none());
    }

    #[test]
    fn try_pop_frame_returns_frame_and_advances() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&5u32.to_be_bytes());
        buf.extend_from_slice(b"hello");
        buf.extend_from_slice(&[0xAA, 0xBB]); // leftover bytes
        let frame = try_pop_frame(&mut buf).unwrap().unwrap();
        assert_eq!(&frame[..], b"hello");
        assert_eq!(&buf[..], &[0xAA, 0xBB]);
    }

    #[test]
    fn try_pop_frame_errors_on_huge_length() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(try_pop_frame(&mut buf).is_err());
    }

    #[test]
    fn watched_set_classify_resolves_client_vs_broker() {
        let mut w = WatchedSet::default();
        let broker_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        w.insert_resolved(broker_ip, 9092);

        let (dir, key) = w
            .classify((client_ip, 55555), (broker_ip, 9092))
            .expect("client→broker should classify");
        assert_eq!(dir, FlowDirection::ClientToBroker);
        assert_eq!(key.broker_port, 9092);
        assert_eq!(key.client_ip, client_ip);

        let (dir, _) = w
            .classify((broker_ip, 9092), (client_ip, 55555))
            .expect("broker→client should classify");
        assert_eq!(dir, FlowDirection::BrokerToClient);

        assert!(
            w.classify((client_ip, 12345), (client_ip, 6789)).is_none(),
            "non-broker flow should be ignored"
        );
    }

    #[test]
    fn watched_set_catchall_port_matches_any_ip() {
        let mut w = WatchedSet::default();
        w.set_catchall_port(Some(9092));
        let some_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));
        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let (dir, _) = w
            .classify((client_ip, 50000), (some_ip, 9092))
            .expect("catchall port should match any IP");
        assert_eq!(dir, FlowDirection::ClientToBroker);
    }

    #[test]
    fn append_segment_drops_flow_on_forward_gap() {
        let mut s = DirectionalStream::default();
        let key = FlowKey {
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            client_port: 1,
            broker_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            broker_port: 9092,
        };
        assert!(append_segment(
            &mut s,
            1000,
            b"hello",
            key,
            FlowDirection::ClientToBroker
        ));
        // Gap: expected 1005, got 2000.
        assert!(!append_segment(
            &mut s,
            2000,
            b"world",
            key,
            FlowDirection::ClientToBroker
        ));
    }

    #[test]
    fn append_segment_handles_retransmit_overlap() {
        let mut s = DirectionalStream::default();
        let key = FlowKey {
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            client_port: 1,
            broker_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            broker_port: 9092,
        };
        assert!(append_segment(
            &mut s,
            1000,
            b"hello",
            key,
            FlowDirection::ClientToBroker
        ));
        // Retransmit at seq 998: 2 bytes are before our anchor (which
        // we ignore for the leading part), then 5 new bytes that overlap
        // entirely with what we already buffered.
        assert!(append_segment(
            &mut s,
            998,
            b"xxhello",
            key,
            FlowDirection::ClientToBroker
        ));
        // Buffer must still be just "hello" — no duplication.
        assert_eq!(&s.buffer[..], b"hello");
    }
}
