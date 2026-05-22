//! pnet-backed packet capture thread + broker-discovery helpers for
//! [`crate::passive`].
//!
//! Kept separate from `passive.rs` so the flow / reassembly state lives
//! away from the link-layer parsing concerns. `passive.rs` is testable
//! without opening any real socket; this module is the (un-testable
//! without elevated permissions) glue that turns raw frames into
//! `PassiveInner` ingest calls.

use std::io;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use bytes::Bytes;
use kafka_protocol::messages::{
    ApiKey, DescribeClusterResponse, FindCoordinatorResponse, MetadataResponse, ResponseHeader,
};
use kafka_protocol::protocol::Decodable;
use pnet::datalink::{self, Channel, Config, NetworkInterface};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::TcpPacket;
use pnet::packet::Packet;
use tracing::{info, warn};

use crate::passive::PassiveInner;
use crate::proxy_topic_ids::TopicIdMap;

/// Time the read loop blocks on `rx.next()` before checking the
/// stop flag. 250 ms keeps shutdown latency well under a second
/// without burning a CPU on packet-less interfaces.
const READ_TIMEOUT: Duration = Duration::from_millis(250);

/// Length of the link-layer header pnet hands us on a real Ethernet
/// link. Loopback (macOS lo0) doesn't use this constant directly —
/// pnet's BSD-NULL → fake-Ethernet padding ends up at offset **12**,
/// not 14; see `extract_ip_payload` for the offset-scan fallback.
const LINK_HEADER_LEN: usize = 14;

/// Returned by [`list_interfaces`] — what the Connection dialog
/// renders in its interface dropdown.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceInfo {
    pub name: String,
    /// Pretty display name (Windows uses descriptive names; macOS/Linux
    /// reuse the system name). Falls back to `name` when unset.
    pub description: String,
    pub is_loopback: bool,
    pub is_up: bool,
    /// IPs assigned to the interface. Useful so the user can recognise
    /// "the one on 192.168.1.x" without remembering the system name.
    pub ips: Vec<String>,
}

#[must_use]
pub fn list_interfaces() -> Vec<InterfaceInfo> {
    datalink::interfaces()
        .into_iter()
        .map(|iface| InterfaceInfo {
            description: if iface.description.is_empty() {
                iface.name.clone()
            } else {
                iface.description.clone()
            },
            is_loopback: iface.is_loopback(),
            is_up: iface.is_up(),
            ips: iface
                .ips
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            name: iface.name,
        })
        .collect()
}

/// Look the named interface up.
///
/// # Errors
/// `NotFound` when no interface is registered with that name.
pub fn find_interface(name: &str) -> io::Result<NetworkInterface> {
    datalink::interfaces()
        .into_iter()
        .find(|iface| iface.name == name)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("network interface `{name}` not found"),
            )
        })
}

/// Open a pnet datalink channel on `interface` and spawn an OS thread
/// running the capture loop. Returns the thread's handle so the
/// `PassiveHandle` can `join` on `stop()`.
///
/// # Errors
/// Surface the raw socket / BPF open error verbatim. Most common ones:
/// - `PermissionDenied` (macOS without `chmod /dev/bpf*`, Linux without
///   `CAP_NET_RAW`).
/// - `NotFound` if the interface was unplugged between the dropdown
///   render and the user clicking Start.
pub fn spawn_capture_thread(
    inner: Arc<PassiveInner>,
    interface: NetworkInterface,
) -> io::Result<JoinHandle<()>> {
    let config = Config {
        read_timeout: Some(READ_TIMEOUT),
        write_timeout: Some(READ_TIMEOUT),
        ..Config::default()
    };
    let channel = datalink::channel(&interface, config).map_err(|err| {
        // pnet surfaces several errno variants depending on the failure
        // mode; on macOS BPF, both `EACCES` (PermissionDenied) and
        // `ENOENT` (NotFound) typically mean "no usable /dev/bpf* fd"
        // — same fix either way. Rewrite both into a single actionable
        // message so the user doesn't have to translate errno → action.
        match err.kind() {
            io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound => io::Error::new(
                err.kind(),
                format!(
                    "cannot open `{}` for packet capture ({err}). \
                    macOS: `sudo chmod 666 /dev/bpf*` (BPF needs O_RDWR, so 666 not 644); \
                    Linux: `sudo setcap cap_net_raw,cap_net_admin=eip <kapture-binary>`; \
                    Windows: install Npcap.",
                    interface.name
                ),
            ),
            _ => io::Error::new(
                err.kind(),
                format!("opening `{}` for capture failed: {err}", interface.name),
            ),
        }
    })?;
    let Channel::Ethernet(_, mut rx) = channel else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "interface `{}` returned an unsupported datalink channel kind",
                interface.name
            ),
        ));
    };

    let iface_name = interface.name.clone();
    let is_loopback = interface.is_loopback();
    let thread = std::thread::Builder::new()
        .name(format!("kapture-passive-{iface_name}"))
        .spawn(move || {
            info!(interface = %iface_name, is_loopback, "passive capture thread up");
            loop {
                if inner.stop.load(Ordering::Acquire) {
                    break;
                }
                match rx.next() {
                    Ok(frame) => {
                        handle_link_frame(&inner, frame);
                    }
                    Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                        // Idle interface — recheck stop flag.
                    }
                    Err(err) => {
                        warn!(interface = %iface_name, %err, "passive capture read failed");
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
            info!(interface = %iface_name, "passive capture thread stopped");
        })?;
    Ok(thread)
}

/// Decode one link-layer frame and route its TCP payload (if any) to
/// the flow demuxer.
fn handle_link_frame(inner: &Arc<PassiveInner>, frame: &[u8]) {
    let Some((version, ip_bytes)) = extract_ip_payload(frame) else {
        return;
    };
    match version {
        IpVersion::V4 => {
            let Some(p) = Ipv4Packet::new(ip_bytes) else {
                return;
            };
            if p.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
                return;
            }
            handle_tcp_segment(
                inner,
                IpAddr::V4(p.get_source()),
                IpAddr::V4(p.get_destination()),
                p.payload(),
            );
        }
        IpVersion::V6 => {
            let Some(p) = Ipv6Packet::new(ip_bytes) else {
                return;
            };
            if p.get_next_header() != IpNextHeaderProtocols::Tcp {
                return;
            }
            handle_tcp_segment(
                inner,
                IpAddr::V6(p.get_source()),
                IpAddr::V6(p.get_destination()),
                p.payload(),
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpVersion {
    V4,
    V6,
}

/// Pull the IP packet out of a link-layer frame. Returns the version
/// it parsed and the IP payload slice.
///
/// On real Ethernet (every platform) the 14-byte header carries an
/// ethertype telling us IPv4 vs IPv6.
///
/// On macOS lo0, pnet wraps the 4-byte `BSD NULL` loopback header into
/// a fake Ethernet-shaped prefix — but its buffer-offset math
/// (`(14-4).next_multiple_of(4)`) rounds up to **12**, not 10, so the
/// IP packet actually lands at offset 12 in the returned slice, not
/// 14. The ethertype field at [12..14] reads as the IP version + IHL
/// byte (0x45xx for IPv4) instead of 0x0800. We can't rely on the
/// ethertype field at all on loopback, so we fall through to scanning
/// candidate payload offsets ({14, 12, 4, 0}) for a valid IP version
/// nibble. Order matters: 14 is correct for real Ethernet (incl.
/// Linux loopback), 12 is the macOS pnet loopback quirk, 4 is raw
/// `BSD NULL`, 0 is for raw-IP datalinks.
fn extract_ip_payload(frame: &[u8]) -> Option<(IpVersion, &[u8])> {
    if frame.len() < LINK_HEADER_LEN {
        // Could still be a raw-IP datalink — try offset 0 only.
        return classify_at_offset(frame, 0);
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype == 0x0800 {
        return Some((IpVersion::V4, &frame[LINK_HEADER_LEN..]));
    }
    if ethertype == 0x86DD {
        return Some((IpVersion::V6, &frame[LINK_HEADER_LEN..]));
    }
    for &off in &[LINK_HEADER_LEN, 12_usize, 4_usize, 0_usize] {
        if let Some(hit) = classify_at_offset(frame, off) {
            return Some(hit);
        }
    }
    None
}

/// Plausibility check at one candidate offset: look at the IP version
/// nibble, plus a cheap sanity test (IHL ≥ 5 for IPv4) to dodge false
/// positives on payload bytes that happen to start with `0x4x`.
fn classify_at_offset(frame: &[u8], off: usize) -> Option<(IpVersion, &[u8])> {
    if frame.len() <= off {
        return None;
    }
    let b = frame[off];
    let version = b >> 4;
    match version {
        4 => {
            let ihl = b & 0x0F;
            if ihl < 5 {
                return None;
            }
            Some((IpVersion::V4, &frame[off..]))
        }
        6 => Some((IpVersion::V6, &frame[off..])),
        _ => None,
    }
}

fn handle_tcp_segment(inner: &Arc<PassiveInner>, src: IpAddr, dst: IpAddr, tcp_bytes: &[u8]) {
    let Some(tcp) = TcpPacket::new(tcp_bytes) else {
        return;
    };
    let src_port = tcp.get_source();
    let dst_port = tcp.get_destination();
    let classified = {
        let watched = inner.watched.lock();
        watched.classify((src, src_port), (dst, dst_port))
    };
    let Some((dir, key)) = classified else {
        return;
    };
    let payload = tcp.payload();
    if payload.is_empty() {
        return;
    }
    inner.ingest_segment(key, dir, tcp.get_sequence(), payload);
}

/// Decode broker-discovery responses (`Metadata`, `FindCoordinator`,
/// `DescribeCluster`) and feed the discovered `(host, port)` pairs back
/// into the watched set. Also records `(topic_id, name)` pairs from
/// Metadata responses so Fetch v13+ records resolve their topic names
/// (same job as `proxy_rewrite::rewrite_metadata` does, minus the
/// rewrite — we're passive).
///
/// Silent on any decode failure: this is best-effort discovery and a
/// malformed frame must never break the capture loop.
pub fn discover_brokers_in_response(
    api_key: i16,
    api_version: i16,
    frame: &Bytes,
    topic_ids: &TopicIdMap,
    inner: &Arc<PassiveInner>,
) {
    let Ok(key) = ApiKey::try_from(api_key) else {
        return;
    };
    match key {
        ApiKey::Metadata => decode_metadata(api_version, frame, topic_ids, inner),
        ApiKey::FindCoordinator => decode_find_coordinator(api_version, frame, inner),
        ApiKey::DescribeCluster => decode_describe_cluster(api_version, frame, inner),
        _ => {}
    }
}

fn decode_metadata(version: i16, frame: &Bytes, topic_ids: &TopicIdMap, inner: &Arc<PassiveInner>) {
    let mut buf = frame.clone();
    let header_version = ApiKey::Metadata.response_header_version(version);
    if ResponseHeader::decode(&mut buf, header_version).is_err() {
        return;
    }
    let Ok(resp) = MetadataResponse::decode(&mut buf, version) else {
        return;
    };
    for topic in &resp.topics {
        if let Some(name) = topic.name.as_ref() {
            topic_ids.record(topic.topic_id, name.0.to_string());
        }
    }
    for broker in &resp.brokers {
        let host = broker.host.to_string();
        let Ok(port) = u16::try_from(broker.port) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        inner.watch_host(&host, port);
    }
}

fn decode_find_coordinator(version: i16, frame: &Bytes, inner: &Arc<PassiveInner>) {
    let mut buf = frame.clone();
    let header_version = ApiKey::FindCoordinator.response_header_version(version);
    if ResponseHeader::decode(&mut buf, header_version).is_err() {
        return;
    }
    let Ok(resp) = FindCoordinatorResponse::decode(&mut buf, version) else {
        return;
    };
    if version <= 3 {
        let host = resp.host.to_string();
        if let Ok(port) = u16::try_from(resp.port) {
            if port != 0 && !host.is_empty() {
                inner.watch_host(&host, port);
            }
        }
    } else {
        for c in &resp.coordinators {
            let host = c.host.to_string();
            let Ok(port) = u16::try_from(c.port) else {
                continue;
            };
            if port == 0 || host.is_empty() {
                continue;
            }
            inner.watch_host(&host, port);
        }
    }
}

fn decode_describe_cluster(version: i16, frame: &Bytes, inner: &Arc<PassiveInner>) {
    let mut buf = frame.clone();
    let header_version = ApiKey::DescribeCluster.response_header_version(version);
    if ResponseHeader::decode(&mut buf, header_version).is_err() {
        return;
    }
    let Ok(resp) = DescribeClusterResponse::decode(&mut buf, version) else {
        return;
    };
    for broker in &resp.brokers {
        let host = broker.host.to_string();
        let Ok(port) = u16::try_from(broker.port) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        inner.watch_host(&host, port);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn list_interfaces_returns_at_least_loopback() {
        let ifaces = list_interfaces();
        assert!(
            ifaces.iter().any(|i| i.is_loopback),
            "expected at least one loopback interface; got {ifaces:?}"
        );
    }

    #[test]
    fn find_interface_round_trips_for_real_loopback() {
        let name = list_interfaces()
            .into_iter()
            .find(|i| i.is_loopback)
            .map(|i| i.name)
            .expect("a loopback interface exists");
        let iface = find_interface(&name).unwrap();
        assert_eq!(iface.name, name);
    }

    #[test]
    fn find_interface_errors_on_unknown_name() {
        let err = find_interface("definitely-not-an-interface").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn extract_ip_payload_detects_ipv4_from_ethernet() {
        let mut frame = vec![0u8; 14];
        frame[12] = 0x08;
        frame[13] = 0x00; // ethertype IPv4
        frame.extend_from_slice(&[0x45, 0x00]); // start of IPv4 header
        let (v, payload) = extract_ip_payload(&frame).unwrap();
        assert_eq!(v, IpVersion::V4);
        assert_eq!(payload[0], 0x45);
    }

    #[test]
    fn extract_ip_payload_falls_back_to_ip_version_nibble_on_loopback() {
        // Simulate pnet macOS loopback output: 14 zero bytes then IPv4
        // header starting with 0x4X (version=4, ihl=5).
        let mut frame = vec![0u8; 14];
        frame.extend_from_slice(&[0x45, 0x00, 0x00, 0x28]); // dummy IPv4 header start
        let (v, payload) = extract_ip_payload(&frame).unwrap();
        assert_eq!(v, IpVersion::V4);
        assert_eq!(payload[0], 0x45);

        // IPv6 variant.
        let mut frame6 = vec![0u8; 14];
        frame6.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        let (v, _) = extract_ip_payload(&frame6).unwrap();
        assert_eq!(v, IpVersion::V6);
    }

    #[test]
    fn extract_ip_payload_returns_none_on_short_or_unknown() {
        assert!(
            extract_ip_payload(&[0u8; 14]).is_none(),
            "exactly 14 bytes → no payload"
        );
        let mut frame = vec![0u8; 14];
        frame.extend_from_slice(&[0xFF]); // not 4 or 6 in the version nibble
        assert!(extract_ip_payload(&frame).is_none());
    }

    #[test]
    fn extract_ip_payload_handles_macos_pnet_loopback_quirk() {
        // pnet's macOS BPF backend places the IP packet at offset 12,
        // not 14. The first 12 bytes are zero; byte 12 is the IPv4
        // version+IHL byte (0x45). If we ever go back to assuming a
        // fixed 14-byte prefix this test catches it.
        let mut frame = vec![0u8; 12];
        // Minimal IPv4 header (version=4, ihl=5).
        frame.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x28, // version/ihl, dscp, total length
            0x00, 0x00, 0x40, 0x00, // id, flags+frag
            0x40, 0x06, 0x00, 0x00, // ttl, proto=TCP, checksum
            127, 0, 0, 1, // src
            127, 0, 0, 1, // dst
        ]);
        let (v, payload) = extract_ip_payload(&frame).expect("loopback IPv4 must classify");
        assert_eq!(v, IpVersion::V4);
        assert_eq!(payload[0], 0x45, "payload must start at IP version byte");
        assert_eq!(payload[9], 0x06, "TCP protocol byte at IP offset 9");
    }
}
