//! Pure-Rust L2/L3 Ethernet II and IPv4 TAP egress filter (`MN-0.2` / `MN-1`).
//!
//! Enforces `AirgapLocal` total sealing, MAC/IP anti-spoofing, VLAN tag rejection, private/IMDS
//! destination blocking, explicit `(dst_ip, dst_port, proto)` allowlists, and window rate limits.

/// Fixed byte width of an Ethernet II frame header.
pub const ETH_HEADER_BYTES: usize = 14;

/// Minimum byte width of an IPv4 header (`IHL = 5`).
pub const IPV4_MIN_HEADER_BYTES: usize = 20;

/// EtherType for IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;

/// EtherType for IEEE 802.1Q VLAN tags (forbidden in microVM TAP egress).
pub const ETHERTYPE_VLAN_8021Q: u16 = 0x8100;

/// EtherType for IEEE 802.1ad QinQ VLAN tags (forbidden in microVM TAP egress).
pub const ETHERTYPE_VLAN_8021AD: u16 = 0x88A8;

/// IP protocol number for TCP.
pub const IP_PROTO_TCP: u8 = 6;

/// IP protocol number for UDP.
pub const IP_PROTO_UDP: u8 = 17;

/// Maximum untagged Ethernet II frame length in bytes.
pub const MAX_FRAME_BYTES: usize = 1514;

/// Typed errors returned by Ethernet/IPv4 TAP parsing and egress filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetTapError {
    AirgapSealed,
    FrameTooShortOrLong,
    VlanTagForbidden,
    UnsupportedEthertype,
    InvalidIpv4Header,
    MacSpoofRejected,
    IpSpoofRejected,
    UnsupportedTransportProto,
    PrivateOrMetadataBlocked,
    DestinationNotAllowlisted,
    RateLimitExceeded,
}

/// Decoded L2/L3/L4 header fields from one Ethernet II + IPv4 TCP/UDP frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedTapPacket {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub frame_bytes: usize,
}

/// One explicit egress allowlist rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowRule {
    pub dst_ip: [u8; 4],
    pub dst_port: u16,
    pub proto: u8,
}

/// Builds a canonical Ethernet II + IPv4 + L4 port-header frame for conformance and testing.
#[allow(clippy::too_many_arguments)]
pub fn build_eth_ipv4_l4_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ip_total_len = (IPV4_MIN_HEADER_BYTES + 4 + payload.len()) as u16;
    let mut out = Vec::with_capacity(ETH_HEADER_BYTES + ip_total_len as usize);
    out.extend_from_slice(&dst_mac);
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    // Minimal 20-byte IPv4 header.
    out.push(0x45); // version=4, ihl=5
    out.push(0x00); // DSCP/ECN
    out.extend_from_slice(&ip_total_len.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // identification
    out.extend_from_slice(&0u16.to_be_bytes()); // flags/fragment offset
    out.push(64); // TTL
    out.push(proto);
    out.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    out.extend_from_slice(&src_ip);
    out.extend_from_slice(&dst_ip);
    // L4 source and destination ports.
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parses and validates an untagged Ethernet II + IPv4 TCP/UDP frame.
pub fn parse_eth_ipv4_l4_frame(frame: &[u8]) -> Result<ParsedTapPacket, NetTapError> {
    if frame.len() < ETH_HEADER_BYTES + IPV4_MIN_HEADER_BYTES + 4 || frame.len() > MAX_FRAME_BYTES {
        return Err(NetTapError::FrameTooShortOrLong);
    }
    let mut dst_mac = [0u8; 6];
    let mut src_mac = [0u8; 6];
    dst_mac.copy_from_slice(&frame[0..6]);
    src_mac.copy_from_slice(&frame[6..12]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype == ETHERTYPE_VLAN_8021Q || ethertype == ETHERTYPE_VLAN_8021AD {
        return Err(NetTapError::VlanTagForbidden);
    }
    if ethertype != ETHERTYPE_IPV4 {
        return Err(NetTapError::UnsupportedEthertype);
    }

    let ip = &frame[ETH_HEADER_BYTES..];
    let version = ip[0] >> 4;
    let ihl_bytes = usize::from(ip[0] & 0x0F) * 4;
    if version != 4 || ihl_bytes < IPV4_MIN_HEADER_BYTES {
        return Err(NetTapError::InvalidIpv4Header);
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len < ihl_bytes + 4 || total_len > ip.len() {
        return Err(NetTapError::InvalidIpv4Header);
    }
    let proto = ip[9];
    if proto != IP_PROTO_TCP && proto != IP_PROTO_UDP {
        return Err(NetTapError::UnsupportedTransportProto);
    }
    let mut src_ip = [0u8; 4];
    let mut dst_ip = [0u8; 4];
    src_ip.copy_from_slice(&ip[12..16]);
    dst_ip.copy_from_slice(&ip[16..20]);
    let l4 = &ip[ihl_bytes..];
    let src_port = u16::from_be_bytes([l4[0], l4[1]]);
    let dst_port = u16::from_be_bytes([l4[2], l4[3]]);

    Ok(ParsedTapPacket {
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        proto,
        src_port,
        dst_port,
        frame_bytes: frame.len(),
    })
}

/// Returns true for private, loopback, link-local/IMDS, CGNAT, multicast, or reserved IPv4 ranges.
pub const fn is_forbidden_destination_ip(ip: [u8; 4]) -> bool {
    let [a, b, _, _] = ip;
    a == 0
        || a == 10
        || (a == 100 && b >= 64 && b <= 127)
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && b >= 16 && b <= 31)
        || (a == 192 && b == 168)
        || a >= 224
}

/// Fail-closed Ethernet/IPv4 egress filter attached to a guest microVM TAP device.
pub struct TapEgressFilter {
    airgap_local: bool,
    guest_mac: [u8; 6],
    guest_ip: [u8; 4],
    allowlist: Vec<AllowRule>,
    max_packets_per_window: u32,
    max_bytes_per_window: u64,
    sent_packets: u32,
    sent_bytes: u64,
}

impl TapEgressFilter {
    /// Creates a new fail-closed TAP egress filter.
    pub fn new(
        airgap_local: bool,
        guest_mac: [u8; 6],
        guest_ip: [u8; 4],
        allowlist: Vec<AllowRule>,
        max_packets_per_window: u32,
        max_bytes_per_window: u64,
    ) -> Self {
        Self {
            airgap_local,
            guest_mac,
            guest_ip,
            allowlist,
            max_packets_per_window,
            max_bytes_per_window,
            sent_packets: 0,
            sent_bytes: 0,
        }
    }

    /// Inspects one guest-emitted Ethernet frame and admits only policy-compliant packets.
    pub fn inspect_egress(&mut self, frame: &[u8]) -> Result<ParsedTapPacket, NetTapError> {
        if self.airgap_local {
            return Err(NetTapError::AirgapSealed);
        }
        let pkt = parse_eth_ipv4_l4_frame(frame)?;
        if pkt.src_mac != self.guest_mac {
            return Err(NetTapError::MacSpoofRejected);
        }
        if pkt.src_ip != self.guest_ip {
            return Err(NetTapError::IpSpoofRejected);
        }
        if is_forbidden_destination_ip(pkt.dst_ip) {
            return Err(NetTapError::PrivateOrMetadataBlocked);
        }
        let allowed = self
            .allowlist
            .iter()
            .any(|r| r.dst_ip == pkt.dst_ip && r.dst_port == pkt.dst_port && r.proto == pkt.proto);
        if !allowed {
            return Err(NetTapError::DestinationNotAllowlisted);
        }
        let next_pkts = self.sent_packets.saturating_add(1);
        let next_bytes = self.sent_bytes.saturating_add(pkt.frame_bytes as u64);
        if next_pkts > self.max_packets_per_window || next_bytes > self.max_bytes_per_window {
            return Err(NetTapError::RateLimitExceeded);
        }
        self.sent_packets = next_pkts;
        self.sent_bytes = next_bytes;
        Ok(pkt)
    }

    /// Resets packet and byte rate-limit counters for the next window.
    pub fn reset_rate_window(&mut self) {
        self.sent_packets = 0;
        self.sent_bytes = 0;
    }
}

/// Machine-readable report produced by [`run_net_tap_conformance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetTapConformanceReport {
    pub eth_ipv4_codec_and_allowlisted_egress_ok: bool,
    pub airgap_mode_blocks_all_egress: bool,
    pub imds_rfc1918_and_loopback_blocked: bool,
    pub mac_ip_spoof_and_vlan_tag_rejected: bool,
    pub rate_limit_and_unlisted_port_blocked: bool,
    pub all_passed: bool,
}

/// Executes the deterministic Ethernet/IPv4 TAP egress filter conformance suite.
pub fn run_net_tap_conformance() -> Result<NetTapConformanceReport, NetTapError> {
    let guest_mac = [0x02, 0x4D, 0x4E, 0x00, 0x00, 0x01];
    let gw_mac = [0x02, 0x4D, 0x4E, 0x00, 0x00, 0xFE];
    let guest_ip = [10, 42, 0, 2];
    let allowed_ip = [203, 0, 113, 10];
    let rules = vec![AllowRule {
        dst_ip: allowed_ip,
        dst_port: 443,
        proto: IP_PROTO_TCP,
    }];

    let valid = build_eth_ipv4_l4_frame(
        guest_mac,
        gw_mac,
        guest_ip,
        allowed_ip,
        IP_PROTO_TCP,
        51_234,
        443,
        b"ping",
    );
    let mut filter = TapEgressFilter::new(false, guest_mac, guest_ip, rules.clone(), 2, 128);
    let parsed = filter.inspect_egress(&valid)?;
    let eth_ipv4_codec_and_allowlisted_egress_ok =
        parsed.dst_ip == allowed_ip && parsed.dst_port == 443 && parsed.proto == IP_PROTO_TCP;

    let mut airgap = TapEgressFilter::new(true, guest_mac, guest_ip, rules, 10, 4096);
    let airgap_mode_blocks_all_egress =
        airgap.inspect_egress(&valid) == Err(NetTapError::AirgapSealed);

    let imds = build_eth_ipv4_l4_frame(
        guest_mac,
        gw_mac,
        guest_ip,
        [169, 254, 169, 254],
        IP_PROTO_TCP,
        51_234,
        80,
        b"meta",
    );
    let rfc1918 = build_eth_ipv4_l4_frame(
        guest_mac,
        gw_mac,
        guest_ip,
        [192, 168, 1, 1],
        IP_PROTO_TCP,
        51_234,
        443,
        b"lan",
    );
    let loopback = build_eth_ipv4_l4_frame(
        guest_mac,
        gw_mac,
        guest_ip,
        [127, 0, 0, 1],
        IP_PROTO_TCP,
        51_234,
        443,
        b"lo",
    );
    let imds_rfc1918_and_loopback_blocked = filter.inspect_egress(&imds)
        == Err(NetTapError::PrivateOrMetadataBlocked)
        && filter.inspect_egress(&rfc1918) == Err(NetTapError::PrivateOrMetadataBlocked)
        && filter.inspect_egress(&loopback) == Err(NetTapError::PrivateOrMetadataBlocked);

    let spoof_mac = build_eth_ipv4_l4_frame(
        [0x02, 0x99, 0x99, 0x00, 0x00, 0x01],
        gw_mac,
        guest_ip,
        allowed_ip,
        IP_PROTO_TCP,
        51_234,
        443,
        b"x",
    );
    let spoof_ip = build_eth_ipv4_l4_frame(
        guest_mac,
        gw_mac,
        [10, 42, 0, 99],
        allowed_ip,
        IP_PROTO_TCP,
        51_234,
        443,
        b"x",
    );
    let mut vlan = valid.clone();
    vlan[12..14].copy_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
    let mac_ip_spoof_and_vlan_tag_rejected = filter.inspect_egress(&spoof_mac)
        == Err(NetTapError::MacSpoofRejected)
        && filter.inspect_egress(&spoof_ip) == Err(NetTapError::IpSpoofRejected)
        && filter.inspect_egress(&vlan) == Err(NetTapError::VlanTagForbidden);

    let wrong_port = build_eth_ipv4_l4_frame(
        guest_mac,
        gw_mac,
        guest_ip,
        allowed_ip,
        IP_PROTO_TCP,
        51_234,
        8080,
        b"x",
    );
    let _ = filter.inspect_egress(&valid)?;
    let rate_limit_and_unlisted_port_blocked = filter.inspect_egress(&wrong_port)
        == Err(NetTapError::DestinationNotAllowlisted)
        && filter.inspect_egress(&valid) == Err(NetTapError::RateLimitExceeded);

    let all_passed = eth_ipv4_codec_and_allowlisted_egress_ok
        && airgap_mode_blocks_all_egress
        && imds_rfc1918_and_loopback_blocked
        && mac_ip_spoof_and_vlan_tag_rejected
        && rate_limit_and_unlisted_port_blocked;

    Ok(NetTapConformanceReport {
        eth_ipv4_codec_and_allowlisted_egress_ok,
        airgap_mode_blocks_all_egress,
        imds_rfc1918_and_loopback_blocked,
        mac_ip_spoof_and_vlan_tag_rejected,
        rate_limit_and_unlisted_port_blocked,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_cgnat_multicast_icmp_and_truncated_frames() {
        assert!(is_forbidden_destination_ip([100, 64, 0, 1]));
        assert!(is_forbidden_destination_ip([224, 0, 0, 1]));
        assert!(is_forbidden_destination_ip([172, 16, 0, 1]));
        assert!(!is_forbidden_destination_ip([203, 0, 113, 10]));

        assert_eq!(
            parse_eth_ipv4_l4_frame(&[0u8; 10]),
            Err(NetTapError::FrameTooShortOrLong)
        );
        let icmp = build_eth_ipv4_l4_frame(
            [1; 6],
            [2; 6],
            [10, 0, 0, 2],
            [203, 0, 113, 10],
            1, // ICMP
            0,
            0,
            b"echo",
        );
        assert_eq!(
            parse_eth_ipv4_l4_frame(&icmp),
            Err(NetTapError::UnsupportedTransportProto)
        );
    }

    #[test]
    fn net_tap_conformance_passes() -> Result<(), NetTapError> {
        let report = run_net_tap_conformance()?;
        assert!(report.all_passed);
        assert!(report.eth_ipv4_codec_and_allowlisted_egress_ok);
        assert!(report.airgap_mode_blocks_all_egress);
        assert!(report.imds_rfc1918_and_loopback_blocked);
        assert!(report.mac_ip_spoof_and_vlan_tag_rejected);
        assert!(report.rate_limit_and_unlisted_port_blocked);
        Ok(())
    }
}
